//===- ClangExtDefMapGen.cpp
//-----------------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===--------------------------------------------------------------------===//
//
// Clang tool which creates a list of defined functions and the files in which
// they are defined.
//
//===--------------------------------------------------------------------===//

#include "ASTBasedExceptionAnalyzer.h"
#include "CallGraphGeneratorConsumer.h"
#include "CollectExceptionInfo.h"
#include "NoexceptApplier.h"
#include "NoexceptDependeeConsumer.h"
#include "TypeMappingConsumer.h"
#include "USRMappingConsumer.h"

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendAction.h"
#include "clang/Tooling/JSONCompilationDatabase.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Signals.h"
#include "llvm/Support/ThreadPool.h"
#include "llvm/Support/VirtualFileSystem.h"

#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

using namespace llvm;
using namespace clang;
using namespace clang::tooling;
using namespace clang::exception_scan;

static cl::OptionCategory
    ClangExceptionScanCategory("clang-exception-scan options");

// Command line options
static cl::opt<std::string>
    CompilationDB("compilation-db", cl::Positional,
                  cl::desc("<compilation-database.json>"), cl::Required);
static cl::opt<std::string> OutputDir("output-dir", cl::Positional,
                                      cl::desc("<output-directory>"),
                                      cl::Required);
static cl::opt<std::string>
    FileSelector("file-selector", cl::init(""),
                 cl::desc("Only analyze files containing this string"));
static cl::opt<bool>
    ApplyNoexcept("apply-noexcept", cl::init(false),
                  cl::desc("Apply noexcept to definite-match functions and "
                           "write modified files to output-dir/applied/"));
static cl::opt<bool>
    ASTDiff("ast-diff", cl::init(false),
            cl::desc("Compare AST before/after noexcept application using "
                     "an in-memory VFS overlay (no files written to disk)"));
static cl::opt<bool>
    ASTDiffOnly("ast-diff-only", cl::init(false),
                cl::desc("Skip analysis phases, read definite_results.txt "
                         "from output-dir and run only the AST diff"));
static cl::opt<std::string> ProjectRoot(
    "project-root", cl::init(""),
    cl::desc("Only modify files under this path prefix (for --apply-noexcept). "
             "Defaults to the common prefix of all source files."));
static cl::opt<bool> IncludeSystemHeaders(
    "include-system-headers", cl::init(false),
    cl::desc("Also apply noexcept to functions in system headers "
             "(only meaningful with --ast-diff)"));
// The rewrite lives in an overlay filesystem, so when a translation unit stops
// parsing there is no way to look at the text the compiler was actually given.
// Without this, a bad insertion point and a bad decision about which
// declaration to annotate produce the same symptom and cannot be told apart.
static cl::opt<std::string> DumpRewrites(
    "dump-rewrites", cl::init(""),
    cl::desc("Write the rewritten file contents to this directory "
             "(diagnostic, for --ast-diff)"));
// MainAnalysis is the largest phase, 56% of the run on Open3D, and running it
// over all files at once is worth about 2x on the whole run. It still cannot
// be the default, and the reason is worth stating precisely because the
// obvious fixes have been tried and measured.
//
// The analysis reads a function's conclusion out of the global map and never
// re-derives it, so whichever translation unit reaches a function first
// decides the answer for every other. Three things follow.
//
// The worst case was a unit holding only a declaration deciding for the unit
// holding the body. That one is fixed, by GlobalFunctionExceptionInfo::
// FromDeclarationOnly, and it was not a parallelism problem at all: it was
// costing results in the ordered walk too, because the order is not what it
// looks like. See the topological sort below.
//
// What remains is a caller reaching a callee before the callee has been
// settled, and freezing the weaker conclusion. Re-deriving provisional entries
// until they stop moving was tried and does not converge: a function inside a
// recursive cycle concludes differently depending on where the walk entered
// the cycle, so entries oscillate forever. spdlog ran past 600 iterations of a
// fixed point that normally closes after two.
//
// Restricting parallelism to dependency levels was also tried, on the theory
// that it keeps callees ahead of callers. It does nothing: the dependency
// graph is near-complete, because every unit including a header defines the
// same inline and template functions, so taskflow's 74 units come out as 74
// levels of one. It was measured slower than the plain sequential walk and the
// code was removed.
//
// The residual disagreement is small - on spdlog, 1033 candidates unordered
// against 1030 ordered, differing in both directions - but neither order has a
// claim to being right, so the cheaper one is not obviously safe to adopt.
// What a call through a base reference can reach.
//
// The default is the open world: an implementation that is not in this
// compilation database may be linked in later, so the set of overriders is not
// knowable and a dispatched call is Unknown. That is the honest assumption for
// a library, and all but one of the evaluated projects is a library - somebody
// else's code derives from spdlog's sink and duckdb's public classes, and the
// tool has never seen it.
//
// Closed world says the project holds every implementation that can run, so a
// dispatched call throws exactly when some overrider in the project does. Only
// defensible when the compilation database covers a whole program, which among
// the evaluated projects means mysql-server and nothing else.
//
// Neither reproduces what the tool did before this flag existed, which was to
// analyse the statically named method and ignore overriders entirely. That is
// unsound under both assumptions: it annotates a caller as noexcept on the
// strength of a base implementation that may never run.
//
// Calls whose target is fixed at compile time - qualified calls, final classes
// and methods, and calls on objects of known dynamic type - are resolved
// exactly under both, and are the majority of virtual calls in practice.
static cl::opt<bool> ClosedWorld(
    "closed-world", cl::init(false),
    cl::desc("Assume the project contains every implementation of every "
             "virtual function, so a call through a base resolves to the "
             "overriders present here. Only sound for a whole program "
             "(default: off, treat dispatched calls as unknown)"));
// std::bad_alloc escapes from almost every allocation, so honouring it makes
// nearly every call chain above one throwing and the candidate set collapses.
// Disregarding it is a judgement about what a reader wants to be told, not a
// fact about the code, which is why it is a switch and why the applier refuses
// a function whose conclusion rested on it either way.
static cl::opt<bool> BadAllocThrows(
    "bad-alloc-throws", cl::init(false),
    cl::desc("Treat std::bad_alloc as an ordinary exception type instead of "
             "disregarding it. Sound, and it removes most candidates "
             "(default: off, bad_alloc is ignored)"));
static cl::opt<bool> ASTTextDump(
    "ast-text-dump", cl::init(false),
    cl::desc("Write ast_diff.txt and ast_diff_decls.txt. Diagnostic only, and "
             "it re-parses both versions of every affected translation unit: "
             "17% of all parsing on Open3D (default: off)"));
static cl::opt<bool> UnorderedMainAnalysis(
    "unordered-main-analysis", cl::init(false),
    cl::desc("Run the main analysis over all files at once, ignoring "
             "dependency order. About 2x faster and known to disagree with "
             "the ordered walk; for measuring what the ordering costs."));
static cl::opt<bool> ReportMemory(
    "report-memory", cl::init(false),
    cl::desc("Write global_footprint.txt, the text held by each global "
             "structure. For finding what a project's peak memory is actually "
             "made of rather than inferring it (default: off)"));
// Both of these rebuild the translation unit graph as a
// std::map<std::string, std::set<std::string>>, keyed and valued by full paths,
// and they do it once each rather than sharing one. On mysql-server that is up
// to 4232 squared edges at about 190 bytes apiece, twice over, and it is what
// killed the run: every result the analysis produces was already written to
// disk, and the process died drawing a 2.4 GB picture of the dependency graph.
static cl::opt<bool> ReportTUGraph(
    "report-tu-graph", cl::init(false),
    cl::desc("Write tu_dependencies.dot and report dependency cycles. "
             "Diagnostic only, and it holds the whole translation unit graph "
             "in memory twice (default: off)"));
static cl::opt<unsigned> AnalysisThreads(
    "analysis-threads", cl::init(0),
    cl::desc("Parse this many translation units at once (default: 0, one per "
             "core). Peak memory is set by the parallel phases, where every "
             "thread holds a whole AST that the allocator never returns to "
             "the system, so this is the lever when a project runs out of "
             "memory rather than out of time."));

namespace {
/// The thread pool sizing every parallel phase uses, so that --analysis-threads
/// means the same thing everywhere. Zero keeps LLVM's default of one per core.
llvm::ThreadPoolStrategy analysisThreadStrategy() {
  return AnalysisThreads > 0 ? llvm::hardware_concurrency(AnalysisThreads)
                             : llvm::hardware_concurrency();
}

/// Writes how many bytes of text each global structure is holding.
///
/// Peak memory has been attributed to the wrong structure twice by reasoning
/// from a project's size, so this counts the strings instead. It measures text
/// only, not container overhead, which is the part that can actually be
/// removed by storing something once instead of many times.
void reportGlobalFootprint(const clang::exception_scan::GlobalExceptionInfo &GEI,
                           const std::string &OutputDirPath) {
  std::error_code EC;
  llvm::raw_fd_ostream Out(OutputDirPath + "/global_footprint.txt", EC);
  if (EC)
    return;

  auto MB = [](size_t Bytes) { return Bytes / 1048576.0; };
  size_t USRKeys = 0, ThrowTypes = 0, ThrowConds = 0, Deps = 0;
  size_t ThrowCount = 0, MaxThrowType = 0, MaxEvents = 0;
  llvm::StringRef WorstFn;
  for (const auto &E : GEI.USRToExceptionMap) {
    USRKeys += E.getKey().size();
    size_t Here = 0;
    for (const auto &T : E.second.ThrowEvents) {
      ThrowTypes += T.SerializedCanonicalType.size();
      Here += T.SerializedCanonicalType.size();
      MaxThrowType =
          std::max(MaxThrowType, T.SerializedCanonicalType.size());
      ThrowConds += T.Conditions.size() * sizeof(T.Conditions[0]);
      ++ThrowCount;
    }
    if (Here > MaxEvents) {
      MaxEvents = Here;
      WorstFn = E.getKey();
    }
    for (const auto &D : E.second.NoexceptDependencies)
      Deps += D.size();
  }

  size_t DefKeys = 0, DefEntries = 0;
  for (const auto &E : GEI.USRToDefinedInTUMap) {
    DefKeys += E.getKey().size();
    DefEntries += E.second.size();
  }

  // The pool holds each path once, however many functions name it.
  size_t PoolPaths = 0;
  for (const auto &E : GEI.TUPathPool)
    PoolPaths += E.getKey().size();

  size_t FnKeys = 0, FnFields = 0;
  for (const auto &E : GEI.USRToFunctionMap) {
    FnKeys += E.getKey().size();
    FnFields += E.second.USR.size() + E.second.FunctionName.size() +
                E.second.TU.size() + E.second.SourceLocFile.size();
  }

  size_t CallUSRs = 0;
  for (const auto &C : GEI.CallDependencies)
    CallUSRs += C.CallerUSR.size() + C.CalleeUSR.size() + C.CallLocFile.size();

  Out << "=== Text held by the global structures ===\n\n";
  Out << llvm::format("USRToExceptionMap keys        %10.1f MB\n", MB(USRKeys));
  Out << llvm::format("  throw event type strings    %10.1f MB  (%zu events)\n",
                      MB(ThrowTypes), ThrowCount);
  Out << llvm::format("  throw event conditions      %10.1f MB\n",
                      MB(ThrowConds));
  Out << llvm::format("  noexcept dependencies       %10.1f MB\n", MB(Deps));
  Out << llvm::format("USRToDefinedInTUMap keys      %10.1f MB\n", MB(DefKeys));
  Out << llvm::format("TUPathPool                    %10.1f MB  (%zu paths)\n",
                      MB(PoolPaths), GEI.TUPathPool.size());
  Out << llvm::format("USRToFunctionMap keys         %10.1f MB\n", MB(FnKeys));
  Out << llvm::format("  fields                      %10.1f MB\n", MB(FnFields));
  Out << llvm::format("CallDependencies strings      %10.1f MB\n",
                      MB(CallUSRs));
  Out << llvm::format(
      "\nTOTAL TEXT                    %10.1f MB\n",
      MB(USRKeys + ThrowTypes + ThrowConds + Deps + DefKeys + PoolPaths +
         FnKeys + FnFields + CallUSRs));
  Out << "\nWorst single function by throw-event text: "
      << llvm::format("%.1f MB\n", MB(MaxEvents)) << "  " << WorstFn << "\n";
  Out << llvm::format("Longest single type string: %zu B\n", MaxThrowType);

  // Text turned out to be the smaller half. An entry of USRToExceptionMap once
  // measured 2688 bytes here, of which 2208 were the inline capacity of
  // ThrowEvents, reserved whether or not the function threw anything. Counting
  // only the strings hid that, and hiding it is what sent two earlier attempts
  // at this looking in the wrong place.
  using clang::exception_scan::CallDependency;
  using clang::exception_scan::FunctionMappingInfo;
  using clang::exception_scan::GlobalFunctionExceptionInfo;
  using clang::exception_scan::NoexceptDependeeInfo;
  auto GB = [](size_t Bytes) { return Bytes / 1073741824.0; };
  const size_t ExcBytes =
      GEI.USRToExceptionMap.size() *
      (sizeof(llvm::StringMapEntry<GlobalFunctionExceptionInfo>) + 2 * 8);
  const size_t FnBytes =
      GEI.USRToFunctionMap.size() *
      (sizeof(llvm::StringMapEntry<FunctionMappingInfo>) + 2 * 8);
  const size_t CallBytes = GEI.CallDependencies.size() * sizeof(CallDependency) * 2;
  // A DenseSet of references: two words per entry, and the set is kept at
  // roughly twice the entries it holds. The paths themselves live in the pool.
  const size_t DefInTUBytes = DefEntries * sizeof(llvm::StringRef) * 2;
  const size_t DependeeBytes =
      GEI.NoexceptDependees.size() * sizeof(NoexceptDependeeInfo);

  Out << "\n=== Structure, not text ===\n\n";
  Out << llvm::format("USRToExceptionMap   %10zu entries  %8.2f GB  (%zu B each)\n",
                      GEI.USRToExceptionMap.size(), GB(ExcBytes),
                      sizeof(GlobalFunctionExceptionInfo));
  Out << llvm::format("USRToFunctionMap    %10zu entries  %8.2f GB  (%zu B each)\n",
                      GEI.USRToFunctionMap.size(), GB(FnBytes),
                      sizeof(FunctionMappingInfo));
  Out << llvm::format("CallDependencies    %10zu entries  %8.2f GB  (%zu B each)\n",
                      GEI.CallDependencies.size(), GB(CallBytes),
                      sizeof(CallDependency));
  Out << llvm::format("USRToDefinedInTUMap %10zu entries  %8.2f GB  (references into TUPathPool)\n",
                      DefEntries, GB(DefInTUBytes));
  Out << llvm::format("NoexceptDependees   %10zu entries  %8.2f GB  (%zu B each)\n",
                      GEI.NoexceptDependees.size(), GB(DependeeBytes),
                      sizeof(NoexceptDependeeInfo));
  Out << llvm::format("\nTOTAL STRUCTURE                       %8.2f GB\n",
                      GB(ExcBytes + FnBytes + CallBytes + DefInTUBytes +
                         DependeeBytes));
}
} // namespace

// AST diff filter flags — all on by default, use --no-X to disable.
static cl::opt<bool> FilterAddresses(
    "diff-filter-addresses", cl::init(true),
    cl::desc("Normalize pointer addresses in AST diff (default: on)"));
static cl::opt<bool> FilterColumns(
    "diff-filter-columns", cl::init(true),
    cl::desc("Normalize column numbers in AST diff (default: on)"));
static cl::opt<bool> FilterTrivialNoexcept(
    "diff-filter-trivial-noexcept", cl::init(true),
    cl::desc("Filter lines where the only change is noexcept on a "
             "FunctionDecl/CompoundStmt (default: on)"));
static cl::opt<bool> FilterFilePaths(
    "diff-filter-file-paths", cl::init(true),
    cl::desc("Normalize absolute file paths to basenames in AST diff "
             "(default: on)"));
static cl::opt<bool> FilterMisaligned(
    "diff-filter-misaligned", cl::init(true),
    cl::desc("Filter diff pairs where neither side relates to noexcept "
             "changes — these are structural misalignment noise "
             "(default: on)"));

// Custom FrontendAction that runs multiple consumers in sequence
class ExceptionAnalyzerAction : public clang::ASTFrontendAction {
public:
  ExceptionAnalyzerAction(GlobalExceptionInfo &GCG,
                          std::atomic<bool> &ChangedFlag)
      : GCG_(GCG), ChangedFlag_(ChangedFlag) {}

  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 StringRef InFile) override {
    class ExceptionAnalyzerConsumer : public clang::ASTConsumer {
    public:
      ExceptionAnalyzerConsumer(GlobalExceptionInfo &GCG,
                                std::atomic<bool> &ChangedFlag)
          : GCG_(GCG), ChangedFlag_(ChangedFlag) {}

      // Seeds the analyzer with every function the translation unit defines.
      // Only functions at the very top of the TU used to be seeded, so a
      // function inside a namespace or a class was analyzed only when some
      // seeded function reached it. One that nothing calls was left out
      // entirely, and since real code declares almost everything inside a
      // namespace or a class, that excluded most of the population. Being
      // uncalled does not make a function uninteresting: a trait such as
      // is_nothrow_copy_constructible asks for its specification without
      // calling it, and std::function picks its storage on the answer.
      class FunctionSeeder : public RecursiveASTVisitor<FunctionSeeder> {
      public:
        explicit FunctionSeeder(ASTBasedExceptionAnalyzer &Analyzer)
            : Analyzer_(Analyzer) {}

        bool VisitFunctionDecl(FunctionDecl *FD) {
          // A template pattern has no exception behaviour of its own; its
          // instantiations are reached through their call sites.
          if (!FD->isDependentContext())
            Analyzer_.analyzeFunction(FD);
          return true;
        }

      private:
        ASTBasedExceptionAnalyzer &Analyzer_;
      };

      void HandleTranslationUnit(ASTContext &Context) override {
        // In the main analysis run, use the AST-based analyzer
        ASTBasedExceptionAnalyzer ExceptionAnalyzer(Context, GCG_);
        ExceptionAnalyzer.closedWorld(ClosedWorld);
        ExceptionAnalyzer.ignoreBadAlloc(!BadAllocThrows);
        FunctionSeeder(ExceptionAnalyzer)
            .TraverseDecl(Context.getTranslationUnitDecl());
        if (ExceptionAnalyzer.hasChanged()) {
          ChangedFlag_.store(true, std::memory_order_release);
        }
      }

    private:
      GlobalExceptionInfo &GCG_;
      std::atomic<bool> &ChangedFlag_;
    };

    return std::make_unique<ExceptionAnalyzerConsumer>(GCG_, ChangedFlag_);
  }

private:
  GlobalExceptionInfo &GCG_;
  std::atomic<bool> &ChangedFlag_;
};

// Factory for our custom action
class ExceptionAnalyzerActionFactory
    : public clang::tooling::FrontendActionFactory {
public:
  ExceptionAnalyzerActionFactory(GlobalExceptionInfo &GCG,
                                 std::atomic<bool> &ChangedFlag)
      : GCG_(GCG), ChangedFlag_(ChangedFlag) {}

  std::unique_ptr<clang::FrontendAction> create() override {
    return std::make_unique<ExceptionAnalyzerAction>(GCG_, ChangedFlag_);
  }

private:
  GlobalExceptionInfo &GCG_;
  std::atomic<bool> &ChangedFlag_;
};

namespace {

class SynchronizedOstream {
public:
  SynchronizedOstream(llvm::raw_ostream &OS) : OS_(OS) {}
  template <typename T> SynchronizedOstream &operator<<(const T &Value) {
    std::lock_guard<std::mutex> Lock(LogMutex_);
    OS_ << Value;
    return *this;
  }

  void flush() {
    std::lock_guard<std::mutex> Lock(LogMutex_);
    OS_.flush();
  }

private:
  llvm::raw_ostream &OS_;
  std::mutex LogMutex_;
};

static SynchronizedOstream sync_outs(llvm::outs());
static SynchronizedOstream sync_errs(llvm::errs());

/// Wall-clock time spent in each phase, so that the cost of a run can be
/// attributed rather than guessed at.
///
/// The times are wall clock and most phases drive a thread pool, so they
/// overlap with nothing but each other and their sum is the run. What they do
/// not say is how much of each phase was parallel: a phase that is slow
/// because it is serialised looks the same here as one that is slow because
/// there is genuinely more work. The iteration count is reported alongside for
/// that reason, since a fixed-point phase that runs many iterations is
/// re-parsing the same translation units each time.
class PhaseTimings {
public:
  void record(llvm::StringRef Name, double Seconds) {
    std::lock_guard<std::mutex> Lock(Mutex_);
    auto It = Index_.find(Name.str());
    if (It == Index_.end()) {
      Index_.emplace(Name.str(), Entries_.size());
      Entries_.push_back({Name.str(), Seconds, 1});
      return;
    }
    Entries_[It->second].Seconds += Seconds;
    ++Entries_[It->second].Count;
  }

  void report(llvm::raw_ostream &OS) const {
    double Total = 0;
    for (const auto &E : Entries_)
      Total += E.Seconds;
    if (Total <= 0)
      return;
    OS << "\n=== Phase timings (wall clock) ===\n";
    for (const auto &E : Entries_) {
      OS << llvm::format("%-34s %9.2fs  %5.1f%%", E.Name.c_str(), E.Seconds,
                         100.0 * E.Seconds / Total);
      if (E.Count > 1)
        OS << llvm::format("  (%u runs)", E.Count);
      OS << "\n";
    }
    OS << llvm::format("%-34s %9.2fs\n", static_cast<const char *>("total"),
                       Total);
  }

private:
  struct Entry {
    std::string Name;
    double Seconds = 0;
    unsigned Count = 0;
  };
  std::vector<Entry> Entries_;
  std::map<std::string, size_t> Index_;
  mutable std::mutex Mutex_;
};

static PhaseTimings phase_timings;

/// Times the enclosing scope into \ref phase_timings.
class ScopedPhaseTimer {
public:
  explicit ScopedPhaseTimer(llvm::StringRef Name)
      : Name_(Name.str()), Start_(std::chrono::steady_clock::now()) {}
  ~ScopedPhaseTimer() {
    phase_timings.record(Name_, std::chrono::duration<double>(
                                    std::chrono::steady_clock::now() - Start_)
                                    .count());
  }
  ScopedPhaseTimer(const ScopedPhaseTimer &) = delete;
  ScopedPhaseTimer &operator=(const ScopedPhaseTimer &) = delete;

private:
  std::string Name_;
  std::chrono::steady_clock::time_point Start_;
};

struct AnalysisPhaseResult {
  std::vector<std::string> ChangedFiles;
  std::vector<std::string> FailedFiles;
};

// Runs a Clang Tool analysis phase in parallel using a thread pool.
// Returns true on success, false on failure.
AnalysisPhaseResult runAnalysisPhaseParallel(
    llvm::StringRef PhaseName,
    const clang::tooling::CompilationDatabase &Compilations,
    const std::vector<std::string> &SourceFiles,
    clang::tooling::FrontendActionFactory *Factory,
    std::atomic<bool> &ChangedFlag, TUDependencyGraph &TUDependencies) {
  AnalysisPhaseResult AnalysisPhaseResult;
  std::mutex AnalysisPhaseMutex;
  std::mutex ChangedFilesMutex;
  sync_outs << "Running " << PhaseName << " in parallel on all files... \n";
  llvm::DefaultThreadPool Pool(analysisThreadStrategy());
  ChangedFlag.store(
      false,
      std::memory_order_release); // Ensure the flag is clear before starting

  llvm::ThreadPoolTaskGroup MainAnalysisTasks(Pool);

  std::atomic<uint64_t> FinishedCount{0u};
  for (const std::string &File : SourceFiles) {
    Pool.async(MainAnalysisTasks, [&Compilations, &File, Factory,
                                   &FinishedCount, &AnalysisPhaseResult,
                                   &AnalysisPhaseMutex, &ChangedFlag,
                                   &TUDependencies, &ChangedFilesMutex] {
      // Each thread needs its own ClangTool instance.
      // Each thread gets an independent copy of a VFS to allow
      // different concurrent working directories.
      IntrusiveRefCntPtr<llvm::vfs::FileSystem> FS =
          llvm::vfs::createPhysicalFileSystem();
      ClangTool Tool(Compilations, {File},
                     std::make_shared<PCHContainerOperations>(), FS);
      // Disable default error messages, we handle failure reporting.
      Tool.setPrintErrorMessage(false);

      int Result = Tool.run(Factory);
      if (Result != 0) {
        std::scoped_lock Lock(AnalysisPhaseMutex);
        AnalysisPhaseResult.FailedFiles.push_back(File);
      }

      // NOTE: This is a very naive approximation of the changed files.
      // As analyses overlap, we cannot be sure which analysis caused the
      // ChangedFlag to be true. So we add all files to the ChangedFiles list.
      // This could lead to additional work, but it is a very simple solution.
      // TODO: We should be able to do better by tracking which analysis caused
      // the ChangedFlag to be true.
      if (ChangedFlag.load(std::memory_order_acquire)) {
        std::scoped_lock Lock(ChangedFilesMutex);
        for (auto &&depFile : TUDependencies.getDependents(File)) {
          if (llvm::find(AnalysisPhaseResult.ChangedFiles, depFile) ==
              AnalysisPhaseResult.ChangedFiles.end()) {
            AnalysisPhaseResult.ChangedFiles.push_back(depFile.str().str());
          }
        }
      }

      FinishedCount.fetch_add(1, std::memory_order_relaxed);
    });
  }

  // Monitoring thread
  Pool.async([&AnalysisPhaseResult, &AnalysisPhaseMutex, &PhaseName,
              &FinishedCount, TotalJobs = SourceFiles.size()]() {
    uint64_t FinishedJobs = 0u;
    do {
      FinishedJobs = FinishedCount.load(std::memory_order_relaxed);
      uint64_t FailedJobs;
      {
        std::scoped_lock Lock(AnalysisPhaseMutex);
        FailedJobs = AnalysisPhaseResult.FailedFiles.size();
      }
      sync_outs << PhaseName << ": " << FinishedJobs << "/" << TotalJobs << " ("
                << FailedJobs << " failed)\r";
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    } while (FinishedJobs < TotalJobs);
    sync_outs << std::string(80, ' ') << '\r';
    sync_outs.flush();
  });

  sync_outs << "Waiting for main analysis tasks to finish...\n";
  Pool.wait(MainAnalysisTasks); // Wait for all analysis tasks
  sync_outs << "Main analysis tasks finished\n";
  sync_outs << "Waiting for monitor task to finish...\n";
  Pool.wait(); // Wait for the monitor task
  sync_outs << "Monitor task finished\n";

  // The test was inverted and the success line unconditional, so a phase
  // announced "succeeded for all 589 file(s)" while its own progress line said
  // 88 had failed, and printed "Error: failed for 0 file(s)" on a clean run.
  // Coverage has to be reported per project rather than averaged away, which
  // that made impossible to do from the log.
  uint64_t FailedCount = AnalysisPhaseResult.FailedFiles.size();
  if (FailedCount != 0u) {
    sync_errs << "Error: " << PhaseName << " failed for " << FailedCount
              << " of " << SourceFiles.size() << " file(s).\n";
  } else {
    sync_outs << PhaseName << " succeeded for all " << SourceFiles.size()
              << " file(s).\n";
  }

  return AnalysisPhaseResult;
}

// Sequential
AnalysisPhaseResult runAnalysisPhaseSequential(
    llvm::StringRef PhaseName,
    const clang::tooling::CompilationDatabase &Compilations,
    const std::vector<std::string> &SourceFiles,
    clang::tooling::FrontendActionFactory *Factory,
    const std::atomic<bool> &ChangedFlag,
    const TUDependencyGraph &TUDependencies) {
  AnalysisPhaseResult AnalysisPhaseResult;
  llvm::outs() << "Running " << PhaseName << " sequentially on all files... \n";

  uint64_t FinishedCount{0u};
  const size_t TotalJobs = SourceFiles.size();
  for (const std::string &File : SourceFiles) {
    // Each thread needs its own ClangTool instance.
    // Each thread gets an independent copy of a VFS to allow
    // different concurrent working directories.
    IntrusiveRefCntPtr<llvm::vfs::FileSystem> FS =
        llvm::vfs::createPhysicalFileSystem();
    ClangTool Tool(Compilations, {File},
                   std::make_shared<PCHContainerOperations>(), FS);
    // Disable default error messages, we handle failure reporting.
    Tool.setPrintErrorMessage(false);

    int Result = Tool.run(Factory);
    if (Result != 0) {
      AnalysisPhaseResult.FailedFiles.push_back(File);
    }

    if (ChangedFlag.load(std::memory_order_acquire)) {
      for (auto &&File : TUDependencies.getDependents(File)) {
        if (llvm::find(AnalysisPhaseResult.ChangedFiles, File) !=
            AnalysisPhaseResult.ChangedFiles.end()) {
          continue;
        }
        AnalysisPhaseResult.ChangedFiles.push_back(File.str().str());
      }
    }

    ++FinishedCount;

    llvm::outs() << PhaseName << ": " << FinishedCount << "/" << TotalJobs
                 << " (" << AnalysisPhaseResult.FailedFiles.size()
                 << " failed)\r";
  }
  llvm::outs() << std::string(80, ' ') << '\r';
  llvm::outs().flush();

  // The test was inverted and the success line unconditional, so a phase
  // announced "succeeded for all 589 file(s)" while its own progress line said
  // 88 had failed, and printed "Error: failed for 0 file(s)" on a clean run.
  // Coverage has to be reported per project rather than averaged away, which
  // that made impossible to do from the log.
  uint64_t FailedCount = AnalysisPhaseResult.FailedFiles.size();
  if (FailedCount != 0u) {
    sync_errs << "Error: " << PhaseName << " failed for " << FailedCount
              << " of " << SourceFiles.size() << " file(s).\n";
  } else {
    sync_outs << PhaseName << " succeeded for all " << SourceFiles.size()
              << " file(s).\n";
  }
  ;

  return AnalysisPhaseResult;
}

using AnalysisPhaseRunner = std::function<AnalysisPhaseResult(
    llvm::StringRef PhaseName,
    const clang::tooling::CompilationDatabase &Compilations,
    const std::vector<std::string> &SourceFiles,
    clang::tooling::FrontendActionFactory *Factory,
    std::atomic<bool> &ChangedFlag, TUDependencyGraph &TUDependencies)>;

bool runAnalysisUntilFixedPoint(
    const std::string &PhaseName,
    const clang::tooling::CompilationDatabase &Compilations,
    const std::vector<std::string> &SourcePaths,
    clang::tooling::FrontendActionFactory *Factory,
    std::atomic<bool> &ChangedFlag, TUDependencyGraph &TUDependencies,
    const AnalysisPhaseRunner &PhaseRunner) {
  bool AnalysisSuccess = true; // Assume success to enter the loop
  size_t Iteration = 0;

  std::vector<std::string> WorkList{SourcePaths};
  while (AnalysisSuccess && !WorkList.empty()) {
    ++Iteration;
    sync_outs << PhaseName << " #" << Iteration << " (" << WorkList.size()
              << " TUs)\n";
    ChangedFlag.store(false, std::memory_order_release);
    AnalysisPhaseResult AnalysisPhaseResult = [&] {
      ScopedPhaseTimer Timer(PhaseName);
      return PhaseRunner(PhaseName, Compilations, WorkList, Factory,
                         ChangedFlag, TUDependencies);
    }();
    if (AnalysisPhaseResult.FailedFiles.size() > 0) {
      sync_errs << "Warning: " << PhaseName << " failed for "
                << AnalysisPhaseResult.FailedFiles.size()
                << " file(s), continuing with remaining files.\n";
      // Remove failed files from future work lists
      std::set<std::string> FailedSet(
          AnalysisPhaseResult.FailedFiles.begin(),
          AnalysisPhaseResult.FailedFiles.end());
      std::vector<std::string> Filtered;
      for (const auto &F : AnalysisPhaseResult.ChangedFiles)
        if (FailedSet.find(F) == FailedSet.end())
          Filtered.push_back(F);
      WorkList = std::move(Filtered);
    } else {
      WorkList = AnalysisPhaseResult.ChangedFiles;
    }
  }

  if (AnalysisSuccess) {
    sync_outs << PhaseName
              << " was updated, and fixed point was reached "
                 "after "
              << Iteration << " iterations.\n";
  } else {
    sync_errs << PhaseName << " failed to update, stopping analysis after "
              << Iteration << "iterations!\n";
  }
  return AnalysisSuccess;
}

std::vector<std::string> reverseTopologicalSortBasedOnTUDependencies(
    const std::vector<std::string> &SourcePaths,
    const clang::exception_scan::TUDependencyGraph &TUDependencies) {
  llvm::SmallVector<PathTy, 0> SortedPaths;
  TUDependencies.topologicalSort(SortedPaths);
  std::vector<std::string> Result;
  Result.reserve(SortedPaths.size());
  // Iterate in reverse order to get dependencies before dependents
  for (auto it = SortedPaths.rbegin(); it != SortedPaths.rend(); ++it) {
    Result.push_back(it->str().str());
  }
  return Result;
}

} // namespace

int main(int argc, const char **argv) {
  // Print a stack trace if we signal out.
  sys::PrintStackTraceOnErrorSignal(argv[0]);
  PrettyStackTraceProgram X(argc, argv);

  // Parse command line options
  cl::ParseCommandLineOptions(argc, argv, "clang-exception-scan\n");

  // Load compilation database
  std::string ErrorMessage;
  std::unique_ptr<CompilationDatabase> Compilations =
      JSONCompilationDatabase::loadFromFile(CompilationDB, ErrorMessage,
                                            JSONCommandLineSyntax::AutoDetect);
  if (!Compilations) {
    sync_errs << "Error: " << ErrorMessage << "\n";
    return 1;
  }

  // Get all files from compilation database
  std::vector<std::string> SourcePaths = Compilations->getAllFiles();
  if (SourcePaths.empty()) {
    sync_errs << "Error: No source files found in compilation database\n";
    return 1;
  }

  // Filter source paths based on file-selector if provided
  if (!FileSelector.empty()) {
    llvm::erase_if(SourcePaths, [](const std::string &Path) {
      return Path.find(FileSelector) == std::string::npos;
    });
  }

  if (SourcePaths.empty()) {
    sync_errs << "Error: No source files match the file-selector pattern '"
              << FileSelector << "'\n";
    return 1;
  }

  sync_outs << "Files to analyze:\n";
  for (const auto &F : SourcePaths) {
    sync_outs << F << '\n';
  }
  sync_outs << "\n";

  // Create global exception info and exception context
  GlobalExceptionInfo GEI;

  const char *OutputDirPath = OutputDir.c_str();
  llvm::sys::fs::create_directories(OutputDirPath);

  // Use SourcePaths as SortedSourcePaths initially; analysis may reorder.
  std::vector<std::string> SortedSourcePaths = SourcePaths;

  if (ASTDiffOnly) {
    // --- Fast path: skip analysis, load definite_results.txt ---
    SmallString<128> DefinitePath(OutputDirPath);
    llvm::sys::path::append(DefinitePath, "definite_results.txt");
    auto BufOrErr = llvm::MemoryBuffer::getFile(DefinitePath);
    if (!BufOrErr) {
      sync_errs << "Error: cannot read " << DefinitePath << ": "
                << BufOrErr.getError().message() << "\n";
      sync_errs << "Run without --ast-diff-only first to generate analysis "
                   "results.\n";
      return 1;
    }
    unsigned Loaded = 0;
    llvm::StringRef Content = BufOrErr.get()->getBuffer();
    while (!Content.empty()) {
      auto [Line, Rest] = Content.split('\n');
      Content = Rest;
      // Format: <USR> defined in <file>:<line>:<col>
      auto [USR, Loc] = Line.split(" defined in ");
      if (USR.empty() || Loc.empty())
        continue;
      GlobalFunctionExceptionInfo Info;
      Info.Function = USRTy(USR);
      Info.State = ExceptionState::NotThrowing;
      Info.ContainsUnknown = false;
      Info.ExceptionSpecType = EST_None;
      GEI.USRToExceptionMap[USR] = std::move(Info);
      ++Loaded;
    }
    sync_outs << "Loaded " << Loaded
              << " definite matches from previous analysis.\n";
    // Also load definite_internal_results.txt for the summary.
    SmallString<128> InternalPath(OutputDirPath);
    llvm::sys::path::append(InternalPath, "definite_internal_results.txt");
    auto IntBufOrErr = llvm::MemoryBuffer::getFile(InternalPath);
    if (IntBufOrErr) {
      llvm::StringRef IntContent = IntBufOrErr.get()->getBuffer();
      while (!IntContent.empty()) {
        auto [Line, Rest] = IntContent.split('\n');
        IntContent = Rest;
        auto [USR, Loc] = Line.split(" defined in ");
        if (USR.empty() || Loc.empty())
          continue;
        // Mark as internal linkage in the function map.
        FunctionMappingInfo FI;
        FI.USR = USRTy(USR);
        FI.IsDefinition = true;
        FI.IsInSystemHeader = false;
        FI.IsConsideredInternalLinkage = true;
        GEI.USRToFunctionMap[USR] = std::move(FI);
      }
    }
    // Populate function map for non-internal entries too.
    for (const auto &[USR, Info] : GEI.USRToExceptionMap) {
      if (!GEI.USRToFunctionMap.count(USR)) {
        FunctionMappingInfo FI;
        FI.USR = USRTy(USR);
        FI.IsDefinition = true;
        FI.IsInSystemHeader = false;
        FI.IsConsideredInternalLinkage = false;
        GEI.USRToFunctionMap[USR] = std::move(FI);
      }
    }
  } else {
    // --- Full analysis path ---

  // --- Phase 1: USR Mapping ---
  std::atomic<bool> USRMappingChanged{false};
  auto USRMappingFactory = std::make_unique<USRMappingActionFactory>(GEI);
  bool USRMappingSuccess = runAnalysisUntilFixedPoint(
      "USRMapping", *Compilations, SourcePaths, USRMappingFactory.get(),
      USRMappingChanged, GEI.TUDependencies, runAnalysisPhaseParallel);
  if (!USRMappingSuccess) {
    sync_errs << "USR mapping failed, stopping analysis...\n";
    return 1; // Exit if the phase failed
  }

  // --- Phase 2: Noexcept Dependee Collection ---
  // Single parallel pass over TUs. Conditional noexcept clauses are local AST
  // facts, so this phase does not need a fixpoint iteration.
  std::atomic<bool> NoexceptDependeeChanged{false};
  auto NoexceptDependeeFactory =
      std::make_unique<NoexceptDependeeActionFactory>(GEI);
  AnalysisPhaseResult NoexceptDependeeResult = runAnalysisPhaseParallel(
      "NoexceptDependee", *Compilations, SourcePaths,
      NoexceptDependeeFactory.get(), NoexceptDependeeChanged,
      GEI.TUDependencies);
  if (!NoexceptDependeeResult.FailedFiles.empty()) {
    sync_errs << "Warning: NoexceptDependee failed for "
              << NoexceptDependeeResult.FailedFiles.size()
              << " file(s), continuing.\n";
  }

  // --- Phase 3: Call Graph Generation ---
  std::atomic<bool> CallGraphGenerationChanged{false};
  auto CallGraphGeneratorFactory =
      std::make_unique<CallGraphGeneratorActionFactory>(
          GEI, CallGraphGenerationChanged);
  bool CallGraphGeneratorSuccess = runAnalysisUntilFixedPoint(
      "CallGraphGenerator", *Compilations, SourcePaths,
      CallGraphGeneratorFactory.get(), CallGraphGenerationChanged,
      GEI.TUDependencies, runAnalysisPhaseParallel);

  if (!CallGraphGeneratorSuccess) {
    sync_errs
        << "Call graph information failed to update, stopping analysis...\n";
    return 1; // Exit if the phase failed
  }

  // --- Topological Sort ---
  // Order SourcePaths topologically based on the results of the pre-analysis
  //
  // This order carries far less than its name suggests, and the main analysis
  // must not be written as though it guarantees callees before callers. A unit
  // depends on another when it calls a function defined there, and every unit
  // that includes a header defines that header's inline and template functions,
  // so in real C++ nearly every unit depends on nearly every other. The graph
  // comes out near-complete and cyclic, and this is then an arbitrary
  // linearisation of it: taskflow's 74 units have 74 distinct depths, one
  // apiece. Anything that has to be true of the analysis has to be made true
  // by the analysis.
  SortedSourcePaths =
      reverseTopologicalSortBasedOnTUDependencies(SourcePaths,
                                                  GEI.TUDependencies);
  sync_outs << "Processing order based on TU dependencies:\n";
  for (const auto &Path : SortedSourcePaths) {
    sync_outs << "- " << Path << "\n";
  }

  // --- Phase 4: Type Mapping ---
  // Runs in parallel. The other sequential phase, MainAnalysis, has to be
  // sequential to keep its work list small: the change flag is global, so a
  // parallel run cannot tell which translation unit caused a change and has to
  // re-queue every dependent of all of them. That reason does not apply here.
  // Nothing ever sets TypeMappingChanged, so this phase always reaches its
  // fixed point in one pass and there is no work list to attribute. Its only
  // shared write is CatchTypeToDescendants, under its own mutex; everything
  // else the visitor holds is per translation unit.
  std::atomic<bool> TypeMappingChanged{false};
  auto TypeMappingFactory = std::make_unique<TypeMappingActionFactory>(GEI);
  bool TypeMappingSuccess = runAnalysisUntilFixedPoint(
      "TypeMapping", *Compilations, SortedSourcePaths, TypeMappingFactory.get(),
      TypeMappingChanged, GEI.TUDependencies, runAnalysisPhaseParallel);
  if (!TypeMappingSuccess) {
    sync_errs << "Type mapping failed, stopping analysis...\n";
    return 1; // Exit if the phase failed
  }

  // --- Phase 5: Main Analysis ---
  // The dominant phase: 47% of the run on spdlog, 59% on taskflow and 56% on
  // Open3D, and it processes one translation unit at a time.
  //
  // Thread safety is not what keeps it sequential. Every write it makes to
  // GlobalExceptionInfo already goes through that member's mutex, which is how
  // CallGraphGenerator runs in parallel over the same state. Neither is it the
  // work list. What it is is described on UnorderedMainAnalysis above.
  std::atomic<bool> ExceptionAnalyzerChanged{false};
  auto ExceptionAnalyzerFactory =
      std::make_unique<ExceptionAnalyzerActionFactory>(
          GEI, ExceptionAnalyzerChanged);
  bool ExceptionAnalyzerSuccess = runAnalysisUntilFixedPoint(
      "MainAnalysis", *Compilations, SortedSourcePaths,
      ExceptionAnalyzerFactory.get(), ExceptionAnalyzerChanged,
      GEI.TUDependencies,
      // Each runner is wrapped before the choice is made: the two differ in
      // the constness of their reference parameters, so a conditional over the
      // raw function pointers has no common type.
      UnorderedMainAnalysis
          ? AnalysisPhaseRunner(runAnalysisPhaseParallel)
          : AnalysisPhaseRunner(runAnalysisPhaseSequential));
  if (!ExceptionAnalyzerSuccess) {
    sync_errs << "Main analysis failed, stopping analysis...\n";
    return 1; // Exit if the phase failed
  }

  // Original reports
  reportAllFunctions(GEI, OutputDirPath);
  reportFunctionDuplications(GEI, OutputDirPath);
  reportDefiniteMatches(GEI, OutputDirPath, false);
  reportDefiniteMatches(GEI, OutputDirPath, true);
  reportUnknownCausedMisMatches(GEI, OutputDirPath);

  // New reports for additional data
  reportNoexceptDependees(GEI, OutputDirPath);
  reportCallDependencies(GEI, OutputDirPath);
  reportTUDependencies(GEI, OutputDirPath);

  // Report combined analysis statistics
  reportAnalysisStats(GEI, OutputDirPath);

  if (ReportMemory)
    reportGlobalFootprint(GEI, OutputDirPath);

  // Report functions called within try blocks
  reportFunctionsCalledInTryBlocks(GEI, OutputDirPath);

  if (ReportTUGraph) {
    // Generate call graph visualization
    std::string DotFilePath =
        std::string(OutputDirPath) + "/tu_dependencies.dot";
    generateDependencyDotFile(GEI, DotFilePath);

    // Detect and report cycles
    auto Cycles = detectTUCycles(GEI);
    if (!Cycles.empty()) {
      llvm::errs() << "Detected translation unit dependency cycles:\n";
      for (const auto &Cycle : Cycles) {
        llvm::errs() << "  Cycle: ";
        for (size_t i = 0; i < Cycle.size(); ++i) {
          if (i > 0)
            llvm::errs() << " -> ";
          llvm::errs() << Cycle[i];
        }
        llvm::errs() << "\n";
      }
    } else {
      llvm::errs() << "No translation unit dependency cycles detected.\n";
    }
  }

  } // end of full analysis path

  // --- Optional: Apply noexcept to disk ---
  if (ApplyNoexcept) {
    // Determine the allowed path prefix for modifications.
    std::string AllowedPrefix = ProjectRoot;
    if (AllowedPrefix.empty()) {
      llvm::SmallString<256> Common;
      for (const auto &P : SourcePaths) {
        llvm::SmallString<256> Abs(P);
        llvm::sys::fs::make_absolute(Abs);
        llvm::sys::path::remove_dots(Abs, /*remove_dot_dot=*/true);
        if (Common.empty()) {
          Common = llvm::sys::path::parent_path(Abs);
        } else {
          size_t Len = std::min(Common.size(), Abs.size());
          size_t Match = 0;
          for (size_t I = 0; I < Len; ++I) {
            if (Common[I] != Abs[I])
              break;
            Match = I + 1;
          }
          Common.resize(Match);
          while (!Common.empty() &&
                 !llvm::sys::path::is_separator(Common.back()))
            Common.pop_back();
        }
      }
      AllowedPrefix = Common.str().str();
    }
    {
      llvm::SmallString<256> Tmp(AllowedPrefix);
      llvm::sys::fs::make_absolute(Tmp);
      llvm::sys::path::remove_dots(Tmp, /*remove_dot_dot=*/true);
      while (!Tmp.empty() && llvm::sys::path::is_separator(Tmp.back()))
        Tmp.pop_back();
      AllowedPrefix = Tmp.str().str();
    }
    sync_outs << "Project root for noexcept application: " << AllowedPrefix
              << "\n";

    NoexceptApplierOptions Opts;
    Opts.AllowedPathPrefix = AllowedPrefix;
    Opts.IncludeSystemHeaders = false;

    NoexceptInsertions Insertions;
    RefusedFunctions Refused;
    CReachableFiles CFiles;
    std::mutex InsertionsMutex;
    auto ApplierFactory = std::make_unique<NoexceptApplierActionFactory>(
        GEI, Insertions, Refused, CFiles, InsertionsMutex, Opts);

    size_t ApplyIdx = 0;
    for (const std::string &File : SortedSourcePaths) {
      ++ApplyIdx;
      if (ApplyIdx % 100 == 0 || ApplyIdx == SortedSourcePaths.size())
        sync_outs << "apply-noexcept: " << ApplyIdx << "/"
                  << SortedSourcePaths.size() << "\n";
      IntrusiveRefCntPtr<llvm::vfs::FileSystem> FS =
          llvm::vfs::createPhysicalFileSystem();
      ClangTool Tool(*Compilations, {File},
                     std::make_shared<PCHContainerOperations>(), FS);
      Tool.setPrintErrorMessage(false);
      Tool.run(ApplierFactory.get());
    }
    sync_outs.flush();

    SmallString<128> AppliedDir(OutputDirPath);
    llvm::sys::path::append(AppliedDir, "applied");
    llvm::sys::fs::create_directories(AppliedDir);

    llvm::StringMap<std::string> RewrittenFiles =
        materializeRewrites(Insertions, Refused, CFiles);
    for (const auto &[OrigPath, Content] : RewrittenFiles) {
      SmallString<128> OutPath(AppliedDir);
      llvm::sys::path::append(OutPath, llvm::sys::path::filename(OrigPath));
      std::error_code EC;
      raw_fd_ostream Out(OutPath, EC, llvm::sys::fs::OF_Text);
      if (EC) {
        llvm::errs() << "Error writing " << OutPath << ": " << EC.message()
                      << "\n";
        continue;
      }
      Out << Content;
      sync_outs << "Wrote noexcept-applied file: " << OutPath << "\n";
    }
  }

  // --- Optional: In-memory AST diff ---
  if (ASTDiff || ASTDiffOnly) {
    NoexceptApplierOptions DiffOpts;
    DiffOpts.AllowedPathPrefix = ProjectRoot;
    DiffOpts.IncludeSystemHeaders = IncludeSystemHeaders;

    NoexceptInsertions Insertions;
    RefusedFunctions Refused;
    CReachableFiles CFiles;
    std::mutex InsertionsMutex;
    auto ApplierFactory = std::make_unique<NoexceptApplierActionFactory>(
        GEI, Insertions, Refused, CFiles, InsertionsMutex, DiffOpts);

    {
      ScopedPhaseTimer Timer("ast-diff rewrite");
      std::atomic<size_t> ApplierProgress{0};
      llvm::DefaultThreadPool Pool(analysisThreadStrategy());
      for (const std::string &File : SortedSourcePaths) {
        Pool.async([&, File] {
          IntrusiveRefCntPtr<llvm::vfs::FileSystem> FS =
              llvm::vfs::createPhysicalFileSystem();
          ClangTool Tool(*Compilations, {File},
                         std::make_shared<PCHContainerOperations>(), FS);
          Tool.setPrintErrorMessage(false);
          Tool.run(ApplierFactory.get());
          size_t Done = ApplierProgress.fetch_add(1) + 1;
          if (Done % 100 == 0 || Done == SortedSourcePaths.size())
            sync_outs << "ast-diff rewrite: " << Done << "/"
                      << SortedSourcePaths.size() << "\n";
        });
      }
      Pool.wait();
    }

    const llvm::StringMap<std::string> RewrittenFiles =
        materializeRewrites(Insertions, Refused, CFiles);

    if (!DumpRewrites.empty()) {
      if (std::error_code EC = llvm::sys::fs::create_directories(DumpRewrites)) {
        llvm::errs() << "cannot create " << DumpRewrites << ": " << EC.message()
                     << "\n";
      } else {
        for (const auto &[Path, Content] : RewrittenFiles) {
          // The path becomes the file name, so that two headers sharing a base
          // name in different directories do not overwrite one another.
          std::string Flat(Path);
          std::replace(Flat.begin(), Flat.end(), '/', '_');
          llvm::SmallString<256> Out(DumpRewrites);
          llvm::sys::path::append(Out, Flat);
          std::error_code WEC;
          llvm::raw_fd_ostream OS(Out, WEC, llvm::sys::fs::OF_Text);
          if (!WEC)
            OS << Content;
        }
        sync_outs << "Dumped " << RewrittenFiles.size() << " rewritten file(s) to "
                  << DumpRewrites << "\n";
      }
    }

    sync_outs << "Headers also reached by C translation units, left alone: "
              << CFiles.size() << "\n";

    if (RewrittenFiles.empty()) {
      sync_outs << "No files were rewritten — no AST diff to produce.\n";
    } else {
      sync_outs << "Rewritten " << RewrittenFiles.size()
                << " file(s) in memory. Running AST diff...\n";

      // Determine which TUs are affected by the rewrites.
      // A TU is affected if any rewritten file could be included by it.
      // Quick check: the TU's main file was rewritten, or any rewritten
      // file shares a directory with the TU's main file or its -I paths.
      llvm::StringSet<> RewrittenAbsPaths;
      llvm::StringSet<> RewrittenDirs;
      for (const auto &[Path, Content] : RewrittenFiles) {
        llvm::SmallString<256> Abs(Path);
        llvm::sys::fs::make_absolute(Abs);
        llvm::sys::path::remove_dots(Abs, /*remove_dot_dot=*/true);
        RewrittenAbsPaths.insert(Abs);
        RewrittenDirs.insert(llvm::sys::path::parent_path(Abs));
      }

      std::vector<std::string> AffectedTUs;
      for (const std::string &File : SortedSourcePaths) {
        llvm::SmallString<256> Abs(File);
        llvm::sys::fs::make_absolute(Abs);
        llvm::sys::path::remove_dots(Abs, /*remove_dot_dot=*/true);

        // Direct hit: main file was rewritten.
        if (RewrittenAbsPaths.count(Abs)) {
          AffectedTUs.push_back(File);
          continue;
        }

        // Check -I paths from compile command against rewritten dirs.
        bool Affected = false;
        auto Commands = Compilations->getCompileCommands(File);
        for (const auto &Cmd : Commands) {
          for (size_t I = 0; I < Cmd.CommandLine.size() && !Affected; ++I) {
            llvm::StringRef Arg = Cmd.CommandLine[I];
            llvm::StringRef IncDir;
            if (Arg.starts_with("-I"))
              IncDir = Arg.size() > 2
                           ? Arg.drop_front(2)
                           : (I + 1 < Cmd.CommandLine.size()
                                  ? llvm::StringRef(Cmd.CommandLine[I + 1])
                                  : llvm::StringRef());
            if (IncDir.empty())
              continue;
            llvm::SmallString<256> AbsInc(IncDir);
            llvm::sys::fs::make_absolute(AbsInc);
            llvm::sys::path::remove_dots(AbsInc, /*remove_dot_dot=*/true);
            for (const auto &RDir : RewrittenDirs) {
              if (llvm::StringRef(RDir.getKey()).starts_with(AbsInc) ||
                  AbsInc.str().starts_with(RDir.getKey())) {
                Affected = true;
                break;
              }
            }
          }
        }
        if (Affected)
          AffectedTUs.push_back(File);
      }
      sync_outs << "TUs affected by rewrites: " << AffectedTUs.size() << " of "
                << SortedSourcePaths.size() << "\n";

      // Overlay VFS with the rewritten files at their original paths. Each
      // worker builds its own: ClangTool::run sets the working directory on
      // the file system it is handed, so sharing one across the thread pool
      // races on that state.
      IntrusiveRefCntPtr<llvm::vfs::FileSystem> RealVFS =
          llvm::vfs::createPhysicalFileSystem();

      ASTDiffFilterOptions FilterOpts;
      FilterOpts.NormalizeAddresses = FilterAddresses;
      FilterOpts.NormalizeColumns = FilterColumns;
      FilterOpts.FilterTrivialNoexcept = FilterTrivialNoexcept;
      FilterOpts.NormalizeFilePaths = FilterFilePaths;
      FilterOpts.FilterMisaligned = FilterMisaligned;

      SmallString<128> DiffPath(OutputDirPath);
      llvm::sys::path::append(DiffPath, "ast_diff.txt");
      std::error_code EC;
      raw_fd_ostream DiffOut(DiffPath, EC, llvm::sys::fs::OF_Text);
      if (EC) {
        llvm::errs() << "Error opening " << DiffPath << ": " << EC.message()
                      << "\n";
      } else {
        bool AnyMeaningful = false;
        unsigned TotalMeaningfulLines = 0;
        std::vector<std::pair<std::string, std::string>> AllDiffPairs;

        // Per-TU results collected in parallel.
        struct TUDiffResult {
          std::string File;
          std::vector<std::pair<std::string, std::string>> DiffPairs;
        };
        std::vector<TUDiffResult> TUResults(AffectedTUs.size());
        std::atomic<size_t> DiffProgress{0};

        // The text dump is diagnostic and expensive: it parses both versions
        // of every affected translation unit, a second time after the
        // call-site collection below has already parsed both, and on Open3D
        // that is 17% of all the parsing the tool does. Nothing in the
        // measurement reads it - the numbers come from ast_diff_callsites.txt
        // - so it is off unless asked for.
        if (ASTTextDump) {
          ScopedPhaseTimer Timer("ast-diff dump (both parses)");
          llvm::DefaultThreadPool Pool(analysisThreadStrategy());
          for (size_t I = 0; I < AffectedTUs.size(); ++I) {
            Pool.async([&, I] {
              const std::string &File = AffectedTUs[I];
              IntrusiveRefCntPtr<llvm::vfs::FileSystem> LocalRealVFS =
                  llvm::vfs::createPhysicalFileSystem();
              std::string ASTBefore =
                  dumpAST(*Compilations, File, LocalRealVFS);
              std::string ASTAfter =
                  dumpAST(*Compilations, File, buildOverlayVFS(RewrittenFiles));

              size_t Done = DiffProgress.fetch_add(1) + 1;
              if (Done % 100 == 0 || Done == AffectedTUs.size())
                sync_outs << "ast-diff dump: " << Done << "/"
                          << AffectedTUs.size() << "\n";

              if (ASTBefore == ASTAfter)
                return;

              auto NormalizeAndSplit =
                  [&FilterOpts](
                      const std::string &S) -> std::vector<std::string> {
                std::vector<std::string> Lines;
                llvm::StringRef Ref(S);
                while (!Ref.empty()) {
                  auto [Line, Rest] = Ref.split('\n');
                  Lines.push_back(normalizeASTLine(Line, FilterOpts));
                  Ref = Rest;
                }
                return Lines;
              };

              auto BeforeLines = NormalizeAndSplit(ASTBefore);
              auto AfterLines = NormalizeAndSplit(ASTAfter);

              std::unordered_map<std::string, int> LineCounts;
              for (const auto &L : BeforeLines)
                --LineCounts[L];
              for (const auto &L : AfterLines)
                ++LineCounts[L];

              std::vector<std::pair<std::string, std::string>> DiffPairs;
              for (const auto &[Line, Count] : LineCounts) {
                if (Count == 0)
                  continue;
                std::string Marker = Count > 0 ? "+" : "-";
                unsigned AbsCount = Count > 0 ? Count : -Count;
                for (unsigned J = 0; J < AbsCount; ++J) {
                  if (FilterOpts.FilterTrivialNoexcept) {
                    bool IsTrivialNode = false;
                    static const llvm::StringRef TrivialNodes[] = {
                        "FunctionDecl",       "CXXMethodDecl",
                        "CXXConstructorDecl", "CXXDestructorDecl",
                        "CompoundStmt",
                    };
                    for (const auto &NT : TrivialNodes) {
                      if (Line.find(NT.str()) != std::string::npos) {
                        IsTrivialNode = true;
                        break;
                      }
                    }
                    if (IsTrivialNode) {
                      std::string Stripped = Line;
                      for (;;) {
                        size_t Pos = Stripped.find(" noexcept");
                        if (Pos == std::string::npos)
                          break;
                        Stripped.erase(Pos, 9);
                      }
                      for (;;) {
                        size_t Pos =
                            Stripped.find(" exceptionspec_basic_noexcept");
                        if (Pos == std::string::npos)
                          break;
                        Stripped.erase(Pos, 29);
                      }
                      auto It2 = LineCounts.find(Stripped);
                      if (It2 != LineCounts.end() && It2->second != 0 &&
                          ((Count > 0 && It2->second < 0) ||
                           (Count < 0 && It2->second > 0)))
                        continue;
                    }
                  }
                  if (FilterOpts.FilterMisaligned &&
                      Line.find("noexcept") == std::string::npos)
                    continue;
                  DiffPairs.emplace_back(Marker, Line);
                }
              }

              TUResults[I].File = File;
              TUResults[I].DiffPairs = std::move(DiffPairs);
            });
          }
          Pool.wait();
        }

        // Merge results sequentially (preserves file order).
        for (const auto &R : TUResults) {
          if (R.DiffPairs.empty())
            continue;
          AnyMeaningful = true;
          DiffOut << "=== " << R.File << " ===\n";
          for (const auto &[Marker, Line] : R.DiffPairs) {
            DiffOut << Marker << Line << "\n";
            ++TotalMeaningfulLines;
          }
          DiffOut << "\n";
          AllDiffPairs.insert(AllDiffPairs.end(), R.DiffPairs.begin(),
                              R.DiffPairs.end());
        }

        sync_outs.flush();

        if (!ASTTextDump) {
          sync_outs << "AST text dump skipped (pass --ast-text-dump for "
                       "ast_diff.txt and ast_diff_decls.txt).\n";
          DiffOut << "AST text dump skipped; run with --ast-text-dump.\n";
        } else if (AnyMeaningful) {
          sync_outs << "AST diff written to: " << DiffPath << " ("
                    << TotalMeaningfulLines << " meaningful diff pairs)\n";
        } else {
          sync_outs << "No meaningful AST differences found.\n";
          DiffOut << "No meaningful AST differences found.\n";
        }

        // --- Focused report: declarations that gained noexcept ---
        unsigned DeclsInSystemHeaders = 0;
        unsigned DeclsInUserCode = 0;
        {
          SmallString<128> DeclsPath(OutputDirPath);
          llvm::sys::path::append(DeclsPath, "ast_diff_decls.txt");
          std::error_code DeclsEC;
          raw_fd_ostream DeclsOut(DeclsPath, DeclsEC, llvm::sys::fs::OF_Text);
          if (!DeclsEC) {
            DeclsOut << "Declarations that gained noexcept:\n";
            for (const auto &[Marker, Line] : AllDiffPairs) {
              if (Marker != "+")
                continue;
              bool IsDecl =
                  Line.find("FunctionDecl") != std::string::npos ||
                  Line.find("CXXMethodDecl") != std::string::npos ||
                  Line.find("CXXConstructorDecl") != std::string::npos ||
                  Line.find("CXXDestructorDecl") != std::string::npos;
              if (!IsDecl || Line.find("noexcept") == std::string::npos)
                continue;
              DeclsOut << Line << "\n";
              // Heuristic: system header if path contains SDK/platform paths.
              if (Line.find("/usr/include/") != std::string::npos ||
                  Line.find("Xcode.app/") != std::string::npos ||
                  Line.find("/SDKs/") != std::string::npos)
                ++DeclsInSystemHeaders;
              else
                ++DeclsInUserCode;
            }
            sync_outs << "Decls report: " << DeclsPath << " ("
                      << (DeclsInSystemHeaders + DeclsInUserCode)
                      << " declarations)\n";
          }
        }

        // --- Focused report: call sites with changed targets ---
        // Use a custom AST visitor to collect call-site records with stable
        // identity (source locations), then compare before/after.
        unsigned NewCallTargets = 0;
        unsigned OverloadChanges = 0;
        unsigned RemovedTargets = 0;
        unsigned SpecGains = 0;
        unsigned SpecLosses = 0;
        unsigned AmbiguousSites = 0;
        unsigned BranchFlips = 0;
        unsigned ConstexprBranchFlips = 0;
        unsigned PlainBranchFlips = 0;
        unsigned AmbiguousBranches = 0;
        unsigned BrokenTUs = 0;
        unsigned UnparsableTUs = 0;
        {
          SmallString<128> CallsPath(OutputDirPath);
          llvm::sys::path::append(CallsPath, "ast_diff_callsites.txt");
          std::error_code CallsEC;
          raw_fd_ostream CallsOut(CallsPath, CallsEC, llvm::sys::fs::OF_Text);
          if (!CallsEC) {
            CallsOut << "Call sites with changed resolution:\n\n";

            // Collect per-TU call sites in parallel.
            struct TUCallResult {
              std::vector<CallSiteRecord> Before;
              std::vector<CallSiteRecord> After;
              std::vector<ConstantBranchRecord> BranchesBefore;
              std::vector<ConstantBranchRecord> BranchesAfter;
              bool BrokenByRewrite = false;
              bool AlreadyBroken = false;
              std::string RewriteError;
            };
            std::vector<TUCallResult> CallResults(AffectedTUs.size());
            std::atomic<size_t> CallProgress{0};

            // Collect and compare a bounded number of translation units at a
            // time rather than collecting all of them and then comparing all
            // of them.
            //
            // A CallSiteRecord is eleven strings, several of them USRs, which
            // reach 59 000 characters on template-heavy code, and there is one
            // per call site per parse. Holding every translation unit's worth
            // at once made this phase the whole memory profile of the tool:
            // taskflow sat flat at 3.6 GB through the five analysis phases and
            // then climbed to 13.8 GB here in forty seconds. The peak was the
            // total number of call sites in the project, which is exactly the
            // quantity that grows when the tool is pointed at something bigger.
            //
            // Nothing in the comparison crosses translation units - it reads
            // CallResults[I] and writes aggregate counters - so the barrier
            // between the two loops was never needed. Batching keeps the diff
            // small and the output byte-identical, which matters more here than
            // elegance: the comparison below is 350 lines of pairing logic that
            // has been wrong before.
            //
            // Two batches per thread keeps the pool saturated while bounding
            // the peak. This is the constant to lower if a project runs out of
            // memory before it runs out of patience.
            const size_t CallBatchSize =
                2 * std::max(1u, analysisThreadStrategy().compute_thread_count());

            for (size_t BatchBegin = 0; BatchBegin < AffectedTUs.size();
                 BatchBegin += CallBatchSize) {
            const size_t BatchEnd =
                std::min(BatchBegin + CallBatchSize, AffectedTUs.size());

            {
              ScopedPhaseTimer Timer("ast-diff callsites (both parses)");
              llvm::DefaultThreadPool Pool(analysisThreadStrategy());
              for (size_t I = BatchBegin; I < BatchEnd; ++I) {
                Pool.async([&, I] {
                  IntrusiveRefCntPtr<llvm::vfs::FileSystem> LocalRealVFS =
                      llvm::vfs::createPhysicalFileSystem();
                  ParseOutcome BeforeOutcome, AfterOutcome;
                  CallResults[I].Before = collectCallSites(
                      *Compilations, AffectedTUs[I], LocalRealVFS,
                      &BeforeOutcome, &CallResults[I].BranchesBefore);
                  CallResults[I].After = collectCallSites(
                      *Compilations, AffectedTUs[I],
                      buildOverlayVFS(RewrittenFiles), &AfterOutcome,
                      &CallResults[I].BranchesAfter);
                  CallResults[I].BrokenByRewrite =
                      AfterOutcome.HadErrors && !BeforeOutcome.HadErrors;
                  CallResults[I].AlreadyBroken = BeforeOutcome.HadErrors;
                  CallResults[I].RewriteError = std::move(AfterOutcome.FirstError);
                  size_t Done = CallProgress.fetch_add(1) + 1;
                  if (Done % 100 == 0 || Done == AffectedTUs.size())
                    sync_outs << "ast-diff callsites: " << Done << "/"
                              << AffectedTUs.size() << "\n";
                });
              }
              Pool.wait();
            }

            // Compare results sequentially.
            for (size_t I = BatchBegin; I < BatchEnd; ++I) {
              const std::string &File = AffectedTUs[I];
              if (CallResults[I].AlreadyBroken)
                ++UnparsableTUs;
              if (CallResults[I].BrokenByRewrite) {
                ++BrokenTUs;
                CallsOut << "  SKIPPED (rewrite broke the parse) " << File
                         << "\n    first error: " << CallResults[I].RewriteError
                         << "\n\n";
                continue;
              }
              const auto &Before = CallResults[I].Before;
              const auto &After = CallResults[I].After;

              // A site key identifies the call expression, not the target, so
              // a bucket can hold several records: the members of an overload
              // set considered at one location, the several constructions a
              // single expression performs, or the calls a macro expands to.
              // Matching a bucket's records by USR resolves them; matching by
              // name alone, as this used to, pairs unrelated declarations
              // that merely share a name and a line.
              auto BucketBy = [](const std::vector<CallSiteRecord> &Rs) {
                std::map<std::string, std::vector<const CallSiteRecord *>> M;
                for (const auto &R : Rs)
                  M[R.siteKey()].push_back(&R);
                return M;
              };
              auto BeforeBuckets = BucketBy(Before);
              auto AfterBuckets = BucketBy(After);

              auto ReportRemoved = [&](const CallSiteRecord *BR,
                                       const std::string &File) {
                ++RemovedTargets;
                CallsOut << "  REMOVED TARGET in " << File << "\n";
                CallsOut << "    caller: " << BR->CallerName << " ("
                         << BR->CallerLoc << ")\n";
                CallsOut << "    call at: " << BR->CallLoc << "\n";
                CallsOut << "    callee: " << BR->CalleeName << " "
                         << BR->CalleeSig << "\n";
                CallsOut << "    was defined at: " << BR->CalleeLoc << "\n\n";
              };

              for (const auto &[Key, ARecs] : AfterBuckets) {
                auto BIt = BeforeBuckets.find(Key);
                const std::vector<const CallSiteRecord *> Empty;
                const auto &BRecs =
                    BIt == BeforeBuckets.end() ? Empty : BIt->second;

                // Pair up the records the two parses agree on, and compare
                // only their exception specifications. Same USR means the
                // same declaration, so any difference here is real.
                std::map<std::string, std::vector<const CallSiteRecord *>> ByUSR;
                for (const auto *BR : BRecs)
                  ByUSR[BR->CalleeUSR].push_back(BR);

                // One key can hold several records for a single callee: the
                // enclosing template is instantiated more than once, and the
                // call is collected once per instantiation. Which before
                // record belongs to which after record is not recoverable, so
                // the group is compared as a whole. Pairing them off in
                // arbitrary order instead manufactures a matched gain and loss
                // out of a group whose composition never changed, which is how
                // a specification appeared to be lost by adding noexcept.
                auto ReportSpecGroup =
                    [&](const std::vector<const CallSiteRecord *> &Bs,
                        const std::vector<const CallSiteRecord *> &As) {
                      auto Count = [](const auto &Rs, ExceptionSpecState S) {
                        unsigned N = 0;
                        for (const auto *R : Rs)
                          N += R->CalleeSpec == S ? 1 : 0;
                        return N;
                      };
                      unsigned BN = Count(Bs, ExceptionSpecState::Nothrow);
                      unsigned AN = Count(As, ExceptionSpecState::Nothrow);
                      unsigned BKnown =
                          BN + Count(Bs, ExceptionSpecState::MayThrow);
                      unsigned AKnown =
                          AN + Count(As, ExceptionSpecState::MayThrow);
                      // A specification Clang never needed is simply absent, so
                      // the two parses can resolve different numbers of them.
                      // That says which specifications were demanded, not what
                      // the code does, and the counts are not comparable.
                      if (BKnown == 0 || AKnown == 0 || BKnown != AKnown)
                        return;
                      if (BN == AN)
                        return;

                      unsigned Delta = AN > BN ? AN - BN : BN - AN;
                      const CallSiteRecord *AR = As.front();
                      if (AN > BN) {
                        SpecGains += Delta;
                        CallsOut << "  NOEXCEPT GAINED in " << File << "\n";
                      } else {
                        SpecLosses += Delta;
                        CallsOut << "  NOEXCEPT LOST in " << File << "\n";
                      }
                      CallsOut << "    caller: " << AR->CallerName << " ("
                               << AR->CallerLoc << ")\n";
                      CallsOut << "    call at: " << AR->CallLoc << "\n";
                      CallsOut << "    callee: " << AR->CalleeName << " "
                               << AR->CalleeSig << " @ " << AR->CalleeLoc
                               << "\n";
                      // The counts, not the printed types: a dependent
                      // specification prints as it was written whatever it
                      // resolved to, so the signature above is the same on both
                      // sides and only this line says what moved.
                      CallsOut << "    nothrow among " << AKnown
                               << " resolved specification(s): " << BN << " -> "
                               << AN << "\n\n";
                    };

                std::vector<const CallSiteRecord *> AddedOnly;
                std::map<std::string, std::vector<const CallSiteRecord *>>
                    MatchedB, MatchedA;
                for (const auto *AR : ARecs) {
                  auto It = ByUSR.find(AR->CalleeUSR);
                  if (It == ByUSR.end() || It->second.empty()) {
                    AddedOnly.push_back(AR);
                    continue;
                  }
                  MatchedB[AR->CalleeUSR].push_back(It->second.back());
                  It->second.pop_back();
                  MatchedA[AR->CalleeUSR].push_back(AR);
                }
                for (const auto &[USR, As] : MatchedA)
                  ReportSpecGroup(MatchedB[USR], As);

                std::vector<const CallSiteRecord *> RemovedOnly;
                for (auto &[USR, Rest] : ByUSR)
                  for (const auto *BR : Rest)
                    RemovedOnly.push_back(BR);

                // Second pass over what the USRs left unmatched. A lambda or a
                // local class carries its position inside its USR, so the two
                // parses disagree about it whenever the rewrite shifted the
                // line it sits on, even though it is the same entity.
                if (!AddedOnly.empty() && !RemovedOnly.empty()) {
                  std::map<std::string, std::vector<const CallSiteRecord *>>
                      ByKey;
                  for (const auto *BR : RemovedOnly)
                    ByKey[BR->CalleeKey].push_back(BR);
                  std::vector<const CallSiteRecord *> StillAdded;
                  std::map<std::string, std::vector<const CallSiteRecord *>>
                      KeyMatchedB, KeyMatchedA;
                  for (const auto *AR : AddedOnly) {
                    auto It = ByKey.find(AR->CalleeKey);
                    if (It == ByKey.end() || It->second.empty()) {
                      StillAdded.push_back(AR);
                      continue;
                    }
                    KeyMatchedB[AR->CalleeKey].push_back(It->second.back());
                    It->second.pop_back();
                    KeyMatchedA[AR->CalleeKey].push_back(AR);
                  }
                  for (const auto &[Key, As] : KeyMatchedA)
                    ReportSpecGroup(KeyMatchedB[Key], As);
                  AddedOnly = std::move(StillAdded);
                  RemovedOnly.clear();
                  for (auto &[Key, Rest] : ByKey)
                    for (const auto *BR : Rest)
                      RemovedOnly.push_back(BR);
                }

                // Third pass: a switch between overloads keeps the callee's
                // name, so leftovers that share a name and pair up uniquely
                // are that switch. This separates several calls that merely
                // sit on the same line from a correspondence that really is
                // undetermined.
                if (AddedOnly.size() > 1 || RemovedOnly.size() > 1) {
                  std::map<std::string, std::vector<const CallSiteRecord *>>
                      AddedByName, RemovedByName;
                  for (const auto *AR : AddedOnly)
                    AddedByName[AR->CalleeName].push_back(AR);
                  for (const auto *BR : RemovedOnly)
                    RemovedByName[BR->CalleeName].push_back(BR);
                  std::vector<const CallSiteRecord *> RestAdded, RestRemoved;
                  for (auto &[Name, Added] : AddedByName) {
                    auto It = RemovedByName.find(Name);
                    if (It != RemovedByName.end() && Added.size() == 1 &&
                        It->second.size() == 1) {
                      const CallSiteRecord *AR = Added.front();
                      const CallSiteRecord *BR = It->second.front();
                      ++OverloadChanges;
                      CallsOut << "  OVERLOAD CHANGE in " << File << "\n";
                      CallsOut << "    caller: " << AR->CallerName << " ("
                               << AR->CallerLoc << ")\n";
                      CallsOut << "    call at: " << AR->CallLoc << "\n";
                      CallsOut << "    old callee: " << BR->CalleeName << " "
                               << BR->CalleeSig << " @ " << BR->CalleeLoc
                               << "\n";
                      CallsOut << "    new callee: " << AR->CalleeName << " "
                               << AR->CalleeSig << " @ " << AR->CalleeLoc
                               << "\n\n";
                      RemovedByName.erase(It);
                      continue;
                    }
                    RestAdded.insert(RestAdded.end(), Added.begin(),
                                     Added.end());
                  }
                  for (auto &[Name, Removed] : RemovedByName)
                    RestRemoved.insert(RestRemoved.end(), Removed.begin(),
                                       Removed.end());
                  AddedOnly = std::move(RestAdded);
                  RemovedOnly = std::move(RestRemoved);
                }

                if (AddedOnly.empty() && RemovedOnly.empty())
                  continue;

                // One target replaced by one other target is the only shape
                // that identifies which call changed into which. Anything
                // else leaves the correspondence undetermined, so it is
                // counted as ambiguous instead of guessed at.
                if (AddedOnly.size() == 1 && RemovedOnly.size() == 1) {
                  const CallSiteRecord *AR = AddedOnly.front();
                  const CallSiteRecord *BR = RemovedOnly.front();
                  ++OverloadChanges;
                  CallsOut << "  OVERLOAD CHANGE in " << File << "\n";
                  CallsOut << "    caller: " << AR->CallerName << " ("
                           << AR->CallerLoc << ")\n";
                  CallsOut << "    call at: " << AR->CallLoc << "\n";
                  CallsOut << "    old callee: " << BR->CalleeName << " "
                           << BR->CalleeSig << " @ " << BR->CalleeLoc << "\n";
                  CallsOut << "    new callee: " << AR->CalleeName << " "
                           << AR->CalleeSig << " @ " << AR->CalleeLoc << "\n\n";
                  continue;
                }
                if (RemovedOnly.empty()) {
                  for (const auto *AR : AddedOnly) {
                    ++NewCallTargets;
                    CallsOut << "  NEW TARGET in " << File << "\n";
                    CallsOut << "    caller: " << AR->CallerName << " ("
                             << AR->CallerLoc << ")\n";
                    CallsOut << "    call at: " << AR->CallLoc << "\n";
                    CallsOut << "    callee: " << AR->CalleeName << " "
                             << AR->CalleeSig << "\n";
                    CallsOut << "    defined at: " << AR->CalleeLoc << "\n\n";
                  }
                  continue;
                }
                if (AddedOnly.empty()) {
                  for (const auto *BR : RemovedOnly)
                    ReportRemoved(BR, File);
                  continue;
                }
                ++AmbiguousSites;
                CallsOut << "  AMBIGUOUS in " << File << "\n";
                CallsOut << "    call at: " << AddedOnly.front()->CallLoc
                         << "\n";
                for (const auto *BR : RemovedOnly)
                  CallsOut << "    only before: " << BR->CalleeName << " "
                           << BR->CalleeSig << " @ " << BR->CalleeLoc << "\n";
                for (const auto *AR : AddedOnly)
                  CallsOut << "    only after: " << AR->CalleeName << " "
                           << AR->CalleeSig << " @ " << AR->CalleeLoc << "\n";
                CallsOut << "\n";
              }

              // A call the rewrite stops making leaves no bucket behind to be
              // found from the "after" side, so the loop above cannot see it.
              // Whole call paths disappear this way: choosing a different
              // template specialization abandons every call the old one made,
              // and counting only what appeared would present that as pure
              // addition.
              for (const auto &[Key, BRecs] : BeforeBuckets) {
                if (AfterBuckets.count(Key))
                  continue;
                for (const auto *BR : BRecs)
                  ReportRemoved(BR, File);
              }

              // Conditions the compiler folds to a constant. Both parses
              // contain both branches of a plain `if`, so this decision leaves
              // no trace among the call sites; only the value moved.
              auto BranchesBy =
                  [](const std::vector<ConstantBranchRecord> &Rs) {
                    std::map<std::string,
                             std::vector<const ConstantBranchRecord *>>
                        M;
                    for (const auto &R : Rs)
                      M[R.branchKey()].push_back(&R);
                    return M;
                  };
              auto BeforeBranches = BranchesBy(CallResults[I].BranchesBefore);
              auto AfterBranches = BranchesBy(CallResults[I].BranchesAfter);
              for (const auto &[Key, ARecs] : AfterBranches) {
                auto BIt = BeforeBranches.find(Key);
                if (BIt == BeforeBranches.end())
                  continue;
                // One key can hold several records when a condition is
                // instantiated more than once. Only a bucket whose records
                // agree within each parse says unambiguously that the value
                // moved.
                // How many of the bucket's records are true. A bucket holds one
                // record per instantiation of the enclosing template, so a
                // condition that reads a property of the template argument
                // legitimately evaluates both ways within one bucket. What
                // matters is whether the same mixture comes out of both
                // parses, not whether the mixture is uniform.
                auto TrueCount = [](const auto &Rs) {
                  unsigned N = 0;
                  for (const auto *R : Rs)
                    N += R->Value ? 1 : 0;
                  return N;
                };
                const auto &BRecsB = BIt->second;
                if (BRecsB.size() == ARecs.size() &&
                    TrueCount(BRecsB) == TrueCount(ARecs))
                  continue;

                auto Uniform = [](const auto &Rs, bool &V) {
                  V = Rs.front()->Value;
                  for (const auto *R : Rs)
                    if (R->Value != V)
                      return false;
                  return true;
                };
                bool BeforeValue = false, AfterValue = false;
                if (!Uniform(BRecsB, BeforeValue) ||
                    !Uniform(ARecs, AfterValue)) {
                  // Reported rather than dropped in silence: a condition whose
                  // instantiations disagree may well be one that flipped for
                  // some of them, and saying nothing would read as "nothing
                  // changed here".
                  ++AmbiguousBranches;
                  const ConstantBranchRecord *AR = ARecs.front();
                  CallsOut << "  BRANCH UNDETERMINED in " << File << "\n";
                  CallsOut << "    in: " << AR->CallerName << "\n";
                  CallsOut << "    "
                           << (AR->IsConstexpr ? "if constexpr at: "
                                               : "if at: ")
                           << AR->BranchLoc << "\n";
                  CallsOut << "    condition: " << AR->CondText << "\n";
                  auto Values = [&](const auto &Rs) {
                    std::string S;
                    for (const auto *R : Rs)
                      S += S.empty() ? "" : ",", S += R->Value ? "true"
                                                              : "false";
                    return S;
                  };
                  CallsOut << "    was: " << Values(BRecsB)
                           << ", now: " << Values(ARecs) << "\n\n";
                  continue;
                }
                if (BeforeValue == AfterValue)
                  continue;
                ++BranchFlips;
                const ConstantBranchRecord *AR = ARecs.front();
                // A flipped `if constexpr` discards the untaken branch, so
                // comparing call sites would have found it anyway. A plain
                // `if` keeps both branches in the AST whatever the condition
                // folds to, so only the condition's value moved and nothing
                // but evaluating it can see the change. Counting the two
                // apart is what says how much of the effect is reachable
                // only this way.
                if (AR->IsConstexpr)
                  ++ConstexprBranchFlips;
                else
                  ++PlainBranchFlips;
                CallsOut << "  BRANCH CONDITION FLIPPED in " << File << "\n";
                CallsOut << "    in: " << AR->CallerName << "\n";
                CallsOut << "    "
                         << (AR->IsConstexpr ? "if constexpr at: " : "if at: ")
                         << AR->BranchLoc << "\n";
                CallsOut << "    condition: " << AR->CondText << "\n";
                CallsOut << "    was: " << (BeforeValue ? "true" : "false")
                         << ", now: " << (AfterValue ? "true" : "false")
                         << "\n\n";
              }
            }

            // Everything this batch had to say is in CallsOut and the counters
            // now, so let the records go before the next batch is read in.
            // Leaving them alive is what the batching exists to avoid.
            for (size_t I = BatchBegin; I < BatchEnd; ++I)
              CallResults[I] = TUCallResult{};

            } // batch

            sync_outs << "Call sites report: " << CallsPath << " ("
                      << SpecGains << " noexcept gained, " << SpecLosses
                      << " noexcept lost, " << OverloadChanges
                      << " overload changes, " << NewCallTargets
                      << " new targets, " << RemovedTargets
                      << " removed targets, " << BranchFlips
                      << " folded branches flipped, "
                      << AmbiguousBranches
                      << " folded branches undetermined, " << AmbiguousSites
                      << " ambiguous, " << BrokenTUs
                      << " TUs skipped: rewrite broke the parse, "
                      << UnparsableTUs << " TUs did not compile to begin "
                      << "with)\n";
          }
        }

        // --- Summary report ---
        {
          // Count total NotThrowing + EST_None in the exception map.
          unsigned TotalNotThrowingNoSpec = 0;
          {
            std::lock_guard<std::mutex> Lock(GEI.USRToExceptionMapMutex);
            for (const auto &[USR, Info] : GEI.USRToExceptionMap) {
              if (Info.State == ExceptionState::NotThrowing &&
                  Info.ExceptionSpecType == EST_None)
                ++TotalNotThrowingNoSpec;
            }
          }

          // Count definite matches by linkage.
          unsigned DefiniteTotal = 0, DefiniteInternal = 0;
          {
            std::scoped_lock Lock(GEI.USRToExceptionMapMutex,
                                  GEI.USRToFunctionMapMutex);
            for (const auto &[USR, Info] : GEI.USRToExceptionMap) {
              if (Info.State != ExceptionState::NotThrowing ||
                  Info.ExceptionSpecType != EST_None)
                continue;
              auto FuncIt = GEI.USRToFunctionMap.find(USR);
              if (FuncIt == GEI.USRToFunctionMap.end())
                continue;
              const auto &FI = FuncIt->getValue();
              if (!FI.IsDefinition || FI.IsInSystemHeader)
                continue;
              ++DefiniteTotal;
              if (FI.IsConsideredInternalLinkage)
                ++DefiniteInternal;
            }
          }

          SmallString<128> SummaryPath(OutputDirPath);
          llvm::sys::path::append(SummaryPath, "ast_diff_summary.txt");
          std::error_code SumEC;
          raw_fd_ostream SumOut(SummaryPath, SumEC, llvm::sys::fs::OF_Text);
          if (!SumEC) {
            SumOut << "=== Noexcept Impact Summary ===\n\n";
            SumOut << "Definite noexcept candidates (user code): "
                   << DefiniteTotal << "\n";
            SumOut << "  External linkage: "
                   << (DefiniteTotal - DefiniteInternal) << "\n";
            SumOut << "  Internal linkage: " << DefiniteInternal << "\n";
            SumOut << "Total NotThrowing+NoSpec in exception map: "
                   << TotalNotThrowingNoSpec << "\n";
            SumOut << "Files rewritten by applier: " << RewrittenFiles.size()
                   << "\n\n";
            // Say it was not counted rather than printing a zero, which reads
            // the same as having looked and found none.
            if (!ASTTextDump) {
              SumOut << "Declarations that gained noexcept: not counted "
                        "(--ast-text-dump is off)\n\n";
            } else {
              SumOut << "Declarations that gained noexcept: "
                     << (DeclsInSystemHeaders + DeclsInUserCode) << "\n";
              SumOut << "  In system headers: " << DeclsInSystemHeaders << "\n";
              SumOut << "  In user code: " << DeclsInUserCode << "\n\n";
            }
            SumOut << "Call site changes: "
                   << (SpecGains + SpecLosses + OverloadChanges +
                       NewCallTargets)
                   << "\n";
            SumOut << "  Callee gained noexcept: " << SpecGains << "\n";
            SumOut << "  Callee lost noexcept: " << SpecLosses << "\n";
            SumOut << "  Different overload chosen: " << OverloadChanges
                   << "\n";
            SumOut << "  New call targets: " << NewCallTargets << "\n";
            SumOut << "  Removed call targets: " << RemovedTargets << "\n";
            SumOut << "  Ambiguous (unresolved correspondence): "
                   << AmbiguousSites << "\n";
            SumOut << "Folded branch conditions that flipped: " << BranchFlips
                   << "\n";
            SumOut << "  In an if constexpr: " << ConstexprBranchFlips << "\n";
            SumOut << "  In a plain if: " << PlainBranchFlips << "\n";
            SumOut << "  Undetermined (instantiations disagree): "
                   << AmbiguousBranches << "\n";
            SumOut << "TUs skipped (rewrite broke the parse): " << BrokenTUs
                   << " of " << AffectedTUs.size() << "\n";
            SumOut << "TUs that did not compile to begin with: "
                   << UnparsableTUs << " of " << AffectedTUs.size() << "\n";
            sync_outs << "Summary: " << SummaryPath << "\n";
          }
        }
      }
    }
  }

  phase_timings.report(llvm::outs());
  {
    SmallString<128> TimingsPath(OutputDirPath);
    llvm::sys::path::append(TimingsPath, "phase_timings.txt");
    std::error_code TimingsEC;
    raw_fd_ostream TimingsOut(TimingsPath, TimingsEC, llvm::sys::fs::OF_Text);
    if (!TimingsEC)
      phase_timings.report(TimingsOut);
  }

  return 0; // Indicate overall success
}
