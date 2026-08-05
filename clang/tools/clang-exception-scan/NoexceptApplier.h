#ifndef LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_NOEXCEPT_APPLIER_H
#define LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_NOEXCEPT_APPLIER_H

#include "GlobalExceptionInfo.h"
#include "clang/Rewrite/Core/Rewriter.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/StringSet.h"

#include <mutex>
#include <set>

namespace clang {
namespace exception_scan {

/// Options controlling which functions get noexcept applied.
struct NoexceptApplierOptions {
  /// If non-empty, only modify files whose absolute path starts with this.
  std::string AllowedPathPrefix;
  /// If true, also apply noexcept to functions in system headers.
  bool IncludeSystemHeaders = false;
};

/// Where a noexcept specifier belongs: a file and a byte offset into it.
using InsertionSite = std::pair<std::string, unsigned>;

/// Insertion sites grouped by the USR of the function they belong to.
///
/// Sites rather than rewritten contents, because a header is visited once per
/// translation unit that includes it and each visit sees a different subset of
/// its declarations. Keeping contents means the last translation unit to
/// finish decides what the header looks like. Sites from separate visits merge
/// instead of overwriting.
///
/// Grouped by function, because an exception specification has to appear on
/// every declaration of a function or on none of them. Any reason to leave one
/// declaration alone disqualifies the whole function.
using NoexceptInsertions = llvm::StringMap<std::set<InsertionSite>>;

/// USRs of functions that must not be annotated anywhere, because at least one
/// of their declarations could not be.
using RefusedFunctions = llvm::StringSet<>;

/// Files reached by at least one C translation unit.
///
/// noexcept is not a C keyword, and a rewrite is shared by every translation
/// unit that includes the file, so annotating a declaration in a header that
/// C code also includes breaks that C code. Language linkage does not catch
/// this: a C header included from C++ without an extern "C" block declares
/// ordinary C++ functions.
using CReachableFiles = llvm::StringSet<>;

/// Apply the collected insertions to the files they refer to, returning the
/// rewritten contents keyed by path. Files in \p Excluded are left alone.
llvm::StringMap<std::string>
materializeRewrites(const NoexceptInsertions &Insertions,
                    const RefusedFunctions &Refused,
                    const CReachableFiles &Excluded);

/// FrontendAction that applies noexcept to functions identified as NotThrowing
/// with no existing exception specification.
/// Collects the insertion points keyed by their original path.
class NoexceptApplierAction : public clang::ASTFrontendAction {
public:
  NoexceptApplierAction(const GlobalExceptionInfo &GEI,
                        NoexceptInsertions &Insertions,
                        RefusedFunctions &Refused, CReachableFiles &CFiles,
                        std::mutex &Mutex,
                        const NoexceptApplierOptions &Opts);

  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 StringRef InFile) override;

private:
  const GlobalExceptionInfo &GEI_;
  NoexceptInsertions &Insertions_;
  RefusedFunctions &Refused_;
  CReachableFiles &CFiles_;
  std::mutex &Mutex_;
  NoexceptApplierOptions Opts_;
};

class NoexceptApplierActionFactory
    : public clang::tooling::FrontendActionFactory {
public:
  NoexceptApplierActionFactory(const GlobalExceptionInfo &GEI,
                               NoexceptInsertions &Insertions,
                               RefusedFunctions &Refused,
                               CReachableFiles &CFiles, std::mutex &Mutex,
                               const NoexceptApplierOptions &Opts);
  std::unique_ptr<clang::FrontendAction> create() override;

private:
  const GlobalExceptionInfo &GEI_;
  NoexceptInsertions &Insertions_;
  RefusedFunctions &Refused_;
  CReachableFiles &CFiles_;
  std::mutex &Mutex_;
  NoexceptApplierOptions Opts_;
};

/// Build an overlay VFS that shadows the real filesystem with the rewritten
/// file contents at their original paths.
llvm::IntrusiveRefCntPtr<llvm::vfs::FileSystem>
buildOverlayVFS(const llvm::StringMap<std::string> &RewrittenFiles);

/// Dump the AST of \p File to a string using the given compilation database
/// and VFS.
std::string dumpAST(const clang::tooling::CompilationDatabase &Compilations,
                    const std::string &File,
                    llvm::IntrusiveRefCntPtr<llvm::vfs::FileSystem> VFS);

/// Controls which normalization/filtering heuristics are applied when
/// producing the AST diff. Each flag can be toggled independently.
struct ASTDiffFilterOptions {
  bool NormalizeAddresses = true;  ///< Replace 0x... with ADDR
  bool NormalizeColumns = true;    ///< Replace col:N with col:?
  bool FilterTrivialNoexcept = true; ///< Drop lines where only change is
                                     ///< noexcept on FunctionDecl/CompoundStmt
  bool NormalizeFilePaths = true;  ///< Replace absolute paths with basenames
  bool FilterMisaligned = true;    ///< Drop pairs where neither side relates
                                   ///< to noexcept (structural misalignment)
};

/// Normalize a single AST dump line according to the filter options.
std::string normalizeASTLine(llvm::StringRef Line,
                             const ASTDiffFilterOptions &Opts);

/// Returns true if a diff line pair (removed, added) represents only a
/// trivial noexcept addition (the function decl itself gaining noexcept,
/// or a CompoundStmt column shift).
bool isTrivialNoexceptChange(llvm::StringRef Removed, llvm::StringRef Added);

/// State of a callee's exception specification at the time it was observed.
///
/// Clang instantiates the specification of implicit special members and of
/// template entities lazily, so a specification that nothing in the
/// translation unit needed is simply absent from the type. Folding that case
/// into "may throw" manufactures differences between two parses that differ
/// only in what they happened to require, so it gets its own state and is
/// never compared.
enum class ExceptionSpecState { Unknown, Nothrow, MayThrow };

/// A single call-site record: who calls what, and where.
///
/// A record is identified by the USR of the callee, not by its name or its
/// printed type. Redeclarations, template specializations and type sugar all
/// change how a callee prints while leaving it the same declaration.
struct CallSiteRecord {
  std::string CallerName;     ///< Qualified name of the calling function
  std::string CallerUSR;      ///< Canonical identity of the caller
  std::string CallerKey;      ///< Column-independent identity of the caller
  std::string CallerLoc;      ///< Source location of the caller definition
  std::string CalleeName;     ///< Qualified name of the callee
  std::string CalleeUSR;      ///< Canonical identity of the callee
  std::string CalleeKey;      ///< Column-independent fallback identity
  std::string CalleeSig;      ///< Full type signature of the callee
  std::string CalleeLoc;      ///< Source location of the callee definition
  std::string CallLoc;        ///< Source location of the call expression
  std::string CallLineLoc;    ///< File and line of the call, without column
  ExceptionSpecState CalleeSpec = ExceptionSpecState::Unknown;

  /// Identifies the call expression, not the call *target*: several records
  /// can share it when a call site sits in a macro expansion, when one
  /// expression constructs more than one temporary, or when a line holds
  /// several calls.
  ///
  /// The column is deliberately left out. Applying noexcept inserts text into
  /// the line that declares a function, which shifts every column after it,
  /// so a column would make a call site look new in the rewritten parse even
  /// though nothing about it changed. Insertion never adds a line, so the
  /// line number survives.
  ///
  /// The caller is identified structurally rather than by its USR, for the
  /// same reason the callee has CalleeKey: a lambda, a local class or an
  /// anonymous struct carries its position inside its USR, so the two parses
  /// disagree about the caller whenever the rewrite shifted the columns on the
  /// line it sits on. Keyed on the USR, every call inside such a caller lands
  /// in a bucket of its own in each parse and is reported as one call that
  /// vanished and another that appeared. Two callers really sharing a key only
  /// means a larger bucket, and the records inside a bucket are matched by the
  /// callee anyway.
  std::string siteKey() const { return CallerKey + "|" + CallLineLoc; }

  bool operator==(const CallSiteRecord &O) const {
    return CallerUSR == O.CallerUSR && CallLineLoc == O.CallLineLoc &&
           CalleeUSR == O.CalleeUSR && CalleeSpec == O.CalleeSpec;
  }
  bool operator<(const CallSiteRecord &O) const;
};

/// An `if` whose condition the compiler folds to a constant.
///
/// Comparing call sites cannot see this kind of decision. `if constexpr`
/// discards the branch it does not take, so the calls in it disappear from the
/// AST and the comparison notices; a plain `if` keeps both branches whatever
/// the condition evaluates to, so both parses contain both sets of calls and
/// nothing appears to have changed. Only the value of the condition moved.
///
/// The standard library decides this way. libc++ chooses between storing a
/// callable inside a std::function and putting it on the heap with
///
///     if (sizeof(_Fun) <= sizeof(__buf_) &&
///         is_nothrow_copy_constructible<_Fp>::value)
///
/// so annotating a copy constructor moves the object off the heap without
/// changing which functions are called.
struct ConstantBranchRecord {
  std::string CallerName;   ///< Qualified name of the enclosing function
  std::string CallerKey;    ///< Column-independent identity of the enclosing
                            ///< function, for the reason given on siteKey()
  std::string BranchLoc;    ///< Source location of the `if`
  std::string BranchLineLoc;///< File and line of the `if`, without column
  std::string CondText;     ///< Condition as spelled in the source
  bool Value = false;       ///< What the condition folded to
  bool IsConstexpr = false; ///< Whether it is an `if constexpr`

  /// Identifies the branch, not its outcome. The column is left out for the
  /// same reason as in CallSiteRecord: applying noexcept shifts columns.
  std::string branchKey() const {
    return CallerKey + "|" + BranchLineLoc + "|" + CondText;
  }
};

/// Collect all call-site records from a translation unit.
///
/// \p Outcome, when given, reports whether the parse produced errors and what
/// the first one was. A translation unit that stops compiling once noexcept is
/// applied yields an AST that is missing arbitrary parts of itself, and
/// comparing that against the original describes the damage rather than the
/// effect.
struct ParseOutcome {
  bool HadErrors = false;
  std::string FirstError;
};

std::vector<CallSiteRecord>
collectCallSites(const clang::tooling::CompilationDatabase &Compilations,
                 const std::string &File,
                 llvm::IntrusiveRefCntPtr<llvm::vfs::FileSystem> VFS,
                 ParseOutcome *Outcome = nullptr,
                 std::vector<ConstantBranchRecord> *Branches = nullptr);

} // namespace exception_scan
} // namespace clang

#endif
