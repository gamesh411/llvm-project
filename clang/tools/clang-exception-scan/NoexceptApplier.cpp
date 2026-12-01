#include "NoexceptApplier.h"

#include "clang/AST/ASTConsumer.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Frontend/CompilerInstance.h"
#include "clang/Frontend/FrontendActions.h"
#include "clang/Index/USRGeneration.h"
#include "clang/Lex/Lexer.h"
#include "clang/Rewrite/Core/Rewriter.h"
#include "clang/Tooling/Tooling.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/VirtualFileSystem.h"
#include "llvm/Support/raw_ostream.h"

#include <mutex>
#include <optional>

using namespace clang;
using namespace clang::exception_scan;

namespace {

bool isUnderPrefix(llvm::StringRef Path, llvm::StringRef Prefix) {
  if (Prefix.empty())
    return true;
  if (!Path.starts_with(Prefix))
    return false;
  return Path.size() == Prefix.size() ||
         llvm::sys::path::is_separator(Path[Prefix.size()]);
}

llvm::SmallString<256> resolveFilePath(SourceLocation Loc,
                                       const SourceManager &SM) {
  if (Loc.isInvalid())
    return {};
  SourceLocation SpellingLoc = SM.getSpellingLoc(Loc);
  FileID FID = SM.getFileID(SpellingLoc);
  OptionalFileEntryRef Entry = SM.getFileEntryRefForID(FID);
  if (!Entry)
    return {};
  llvm::SmallString<256> RealPath(Entry->getName());
  llvm::sys::fs::make_absolute(RealPath);
  llvm::sys::path::remove_dots(RealPath, /*remove_dot_dot=*/true);
  return RealPath;
}

class NoexceptInsertVisitor
    : public RecursiveASTVisitor<NoexceptInsertVisitor> {
public:
  NoexceptInsertVisitor(ASTContext &Ctx, NoexceptInsertions &Insertions,
                        RefusedFunctions &Refused, std::mutex &Mutex,
                        const GlobalExceptionInfo &GEI,
                        const NoexceptApplierOptions &Opts)
      : Ctx_(Ctx), Insertions_(Insertions), Refused_(Refused), Mutex_(Mutex),
        GEI_(GEI), Opts_(Opts) {}

  bool VisitFunctionDecl(FunctionDecl *FD) {
    const SourceManager &SM = Ctx_.getSourceManager();

    SmallString<64> USRBuf;
    if (index::generateUSRForDecl(FD, USRBuf))
      return true;

    bool NothrowRestsOnIgnored = false;
    {
      std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
      auto It = GEI_.USRToExceptionMap.find(USRBuf);
      if (It == GEI_.USRToExceptionMap.end())
        return true;
      const auto &Info = It->getValue();
      if (Info.State != ExceptionState::NotThrowing ||
          Info.ExceptionSpecType != EST_None)
        return true;
      NothrowRestsOnIgnored = Info.NothrowRestsOnIgnored;
    }

    // From here on the function is one the analysis proved non-throwing, so
    // any remaining objection is a reason to leave the whole function alone
    // rather than to skip this one declaration of it. Annotating some
    // declarations of a function and not others does not compile.

    // The analysis reached NotThrowing only by disregarding an exception type
    // it was told to ignore, std::bad_alloc among them. The compiler does not
    // share the exemption: it rejects the annotated declaration with "has a
    // non-throwing exception specification but can still throw", and the
    // translation unit stops compiling. Reporting such a function as a
    // candidate is a judgement a reader can accept or decline; rewriting it is
    // not, so the applier declines it.
    if (NothrowRestsOnIgnored)
      return refuse(USRBuf);
    const auto *FPT = FD->getType()->getAs<FunctionProtoType>();
    if (!FPT || FPT->getExceptionSpecType() != EST_None)
      return refuse(USRBuf);

    // A declaration with C language linkage lives in a header that C
    // translation units also include, and noexcept is not a C keyword. The
    // rewrite is shared by every translation unit, so annotating one breaks
    // each C file that includes it.
    if (FD->isExternC())
      return refuse(USRBuf);

    // Making an override stricter than the function it overrides is allowed;
    // making the base stricter than an existing override is not. Whether a
    // virtual function has an unannotated override is a whole-program
    // question, and this pass sees one translation unit, so virtual functions
    // stay untouched.
    if (const auto *MD = dyn_cast<CXXMethodDecl>(FD))
      if (MD->isVirtual())
        return refuse(USRBuf);

    // The exception specification of a specialization has to agree with the
    // primary template it specializes, and that template is not necessarily
    // one this analysis proved non-throwing.
    if (FD->getTemplateSpecializationKind() != TSK_Undeclared)
      return refuse(USRBuf);

    if (!Opts_.IncludeSystemHeaders && SM.isInSystemHeader(FD->getLocation()))
      return refuse(USRBuf);

    if (!Opts_.AllowedPathPrefix.empty()) {
      llvm::SmallString<256> FilePath = resolveFilePath(FD->getLocation(), SM);
      if (FilePath.empty() || !isUnderPrefix(FilePath, Opts_.AllowedPathPrefix))
        return refuse(USRBuf);
    }

    SourceLocation InsertLoc = findSpecifierInsertLoc(FD);
    if (InsertLoc.isInvalid() || InsertLoc.isMacroID())
      return refuse(USRBuf);

    llvm::SmallString<256> Path = resolveFilePath(InsertLoc, SM);
    if (Path.empty())
      return refuse(USRBuf);

    std::lock_guard<std::mutex> Lock(Mutex_);
    Insertions_[USRBuf].insert({std::string(Path), SM.getFileOffset(InsertLoc)});
    return true;
  }

private:
  /// Record that this function must stay untouched everywhere, and stop
  /// considering it. Returns true so traversal continues.
  bool refuse(llvm::StringRef USR) {
    std::lock_guard<std::mutex> Lock(Mutex_);
    Refused_.insert(USR);
    return true;
  }

  /// Where the noexcept-specifier belongs: after the parameter list and its
  /// cv- and ref-qualifiers, before everything that may follow them.
  ///
  /// Inserting in front of the body instead puts the specifier after a
  /// constructor's member-initializer list and after a trailing return type,
  /// neither of which parses. The result still looked plausible because the
  /// rewritten source is only ever parsed with diagnostics suppressed.
  SourceLocation findSpecifierInsertLoc(const FunctionDecl *FD) const {
    TypeSourceInfo *TSI = FD->getTypeSourceInfo();
    if (!TSI)
      return {};
    auto FTL = TSI->getTypeLoc().IgnoreParens().getAs<FunctionTypeLoc>();
    if (!FTL)
      return {};
    SourceLocation Loc = FTL.getRParenLoc();
    if (Loc.isInvalid() || Loc.isMacroID())
      return {};

    const SourceManager &SM = Ctx_.getSourceManager();
    // Step over cv-qualifiers and the ref-qualifier. A virt-specifier
    // (override, final), an attribute, a trailing return type, a
    // member-initializer list and the body all follow the noexcept-specifier,
    // so the first token that is none of these ends the search.
    for (;;) {
      std::optional<Token> Next =
          Lexer::findNextToken(Loc, SM, Ctx_.getLangOpts());
      if (!Next || Next->getLocation().isInvalid() ||
          Next->getLocation().isMacroID())
        return {};
      // findNextToken lexes raw, so keywords arrive as raw identifiers and
      // have to be recognised by spelling.
      bool IsQualifier = Next->isOneOf(tok::amp, tok::ampamp);
      if (Next->is(tok::raw_identifier)) {
        llvm::StringRef Text = Next->getRawIdentifier();
        IsQualifier = Text == "const" || Text == "volatile";
      }
      // findNextToken walks the character buffer, so a preprocessor directive
      // is just a `#` followed by an identifier to it. Inserting in front of
      // that `#` stops it being the first token on its line and it stops being
      // a directive: either the declaration no longer parses, or a conditional
      // loses a delimiter and some later #endif closes the wrong #if. Both
      // happen in mysql-server, where a declarator followed by #ifdef, #else
      // or #endif is a recurring shape in the PSI headers.
      if (Next->is(tok::hash))
        return {};
      if (!IsQualifier)
        return Next->getLocation();
      Loc = Next->getLocation();
    }
  }

  ASTContext &Ctx_;
  NoexceptInsertions &Insertions_;
  RefusedFunctions &Refused_;
  std::mutex &Mutex_;
  const GlobalExceptionInfo &GEI_;
  const NoexceptApplierOptions &Opts_;
};

class NoexceptApplierConsumer : public ASTConsumer {
public:
  NoexceptApplierConsumer(const GlobalExceptionInfo &GEI,
                          NoexceptInsertions &Insertions,
                          RefusedFunctions &Refused, CReachableFiles &CFiles,
                          std::mutex &Mutex,
                          const NoexceptApplierOptions &Opts)
      : GEI_(GEI), Insertions_(Insertions), Refused_(Refused),
        CFiles_(CFiles), Mutex_(Mutex), Opts_(Opts) {}

  void HandleTranslationUnit(ASTContext &Context) override {
    if (!Context.getLangOpts().CPlusPlus) {
      recordCReachableFiles(Context.getSourceManager());
      return;
    }
    // A translation unit that did not parse cleanly still yields an AST, but a
    // recovered one, and recovery reshapes the declarations it could not make
    // sense of. OpenCV's Java bindings do not find jni.h, and in the AST that
    // comes back from them every explicit specialization of cv::saturate_cast
    // appears as a plain function: the guard against annotating a
    // specialization cannot fire, because there is no longer anything that
    // looks like one. The rewrite is shared by every translation unit, so the
    // insertion those two unbuildable files contributed made saturate.hpp
    // reject its own specializations and took 71% of the project's units down
    // with it. An insertion is only ever as good as the parse it came from.
    if (Context.getDiagnostics().hasErrorOccurred())
      return;
    NoexceptInsertVisitor Visitor(Context, Insertions_, Refused_, Mutex_, GEI_,
                                  Opts_);
    Visitor.TraverseDecl(Context.getTranslationUnitDecl());
  }

private:
  /// Remember every file this C translation unit read, so that no insertion
  /// survives in a header C code depends on.
  void recordCReachableFiles(const SourceManager &SM) {
    std::lock_guard<std::mutex> Lock(Mutex_);
    for (auto It = SM.fileinfo_begin(), End = SM.fileinfo_end(); It != End;
         ++It) {
      llvm::SmallString<256> Path(It->first.getName());
      llvm::sys::fs::make_absolute(Path);
      llvm::sys::path::remove_dots(Path, /*remove_dot_dot=*/true);
      CFiles_.insert(Path);
    }
  }

  const GlobalExceptionInfo &GEI_;
  NoexceptInsertions &Insertions_;
  RefusedFunctions &Refused_;
  CReachableFiles &CFiles_;
  std::mutex &Mutex_;
  NoexceptApplierOptions Opts_;
};

/// FrontendAction that dumps the AST to a string.
class ASTDumpToStringAction : public ASTFrontendAction {
public:
  ASTDumpToStringAction(std::string &Output) : Output_(Output) {}

  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 StringRef InFile) override {
    class Consumer : public ASTConsumer {
    public:
      Consumer(std::string &Output) : Output_(Output) {}
      void HandleTranslationUnit(ASTContext &Ctx) override {
        llvm::raw_string_ostream OS(Output_);
        Ctx.getTranslationUnitDecl()->dump(OS);
      }

    private:
      std::string &Output_;
    };
    return std::make_unique<Consumer>(Output_);
  }

private:
  std::string &Output_;
};

} // namespace

// --- Action ---

NoexceptApplierAction::NoexceptApplierAction(
    const GlobalExceptionInfo &GEI, NoexceptInsertions &Insertions,
    RefusedFunctions &Refused, CReachableFiles &CFiles, std::mutex &Mutex,
    const NoexceptApplierOptions &Opts)
    : GEI_(GEI), Insertions_(Insertions), Refused_(Refused), CFiles_(CFiles),
      Mutex_(Mutex), Opts_(Opts) {}

std::unique_ptr<ASTConsumer>
NoexceptApplierAction::CreateASTConsumer(CompilerInstance &CI,
                                         StringRef InFile) {
  return std::make_unique<NoexceptApplierConsumer>(
      GEI_, Insertions_, Refused_, CFiles_, Mutex_, Opts_);
}

// --- Factory ---

NoexceptApplierActionFactory::NoexceptApplierActionFactory(
    const GlobalExceptionInfo &GEI, NoexceptInsertions &Insertions,
    RefusedFunctions &Refused, CReachableFiles &CFiles, std::mutex &Mutex,
    const NoexceptApplierOptions &Opts)
    : GEI_(GEI), Insertions_(Insertions), Refused_(Refused), CFiles_(CFiles),
      Mutex_(Mutex), Opts_(Opts) {}

std::unique_ptr<FrontendAction> NoexceptApplierActionFactory::create() {
  return std::make_unique<NoexceptApplierAction>(GEI_, Insertions_, Refused_,
                                                 CFiles_, Mutex_, Opts_);
}

// --- Materializing the collected insertions ---

llvm::StringMap<std::string>
clang::exception_scan::materializeRewrites(const NoexceptInsertions &Insertions,
                                           const RefusedFunctions &Refused,
                                           const CReachableFiles &Excluded) {
  // Collect the sites of the functions that survive, per file. A function is
  // dropped whole: annotating some of its declarations and not the rest does
  // not compile, so one unusable site disqualifies the others.
  llvm::StringMap<std::set<unsigned>> ByFile;
  for (const auto &Entry : Insertions) {
    if (Refused.contains(Entry.getKey()))
      continue;
    bool Usable = true;
    for (const auto &[Path, Offset] : Entry.getValue())
      if (Excluded.contains(Path)) {
        Usable = false;
        break;
      }
    if (!Usable)
      continue;
    for (const auto &[Path, Offset] : Entry.getValue())
      ByFile[Path].insert(Offset);
  }

  llvm::StringMap<std::string> Rewritten;
  for (const auto &[Path, Offsets] : ByFile) {
    auto Buf = llvm::MemoryBuffer::getFile(Path);
    if (!Buf)
      continue;
    std::string Content = std::string((*Buf)->getBuffer());
    // Back to front, so that an earlier offset still refers to the same byte
    // after a later one has been spliced in.
    for (auto It = Offsets.rbegin(); It != Offsets.rend(); ++It) {
      if (*It > Content.size())
        continue;
      Content.insert(*It, " noexcept ");
    }
    Rewritten[Path] = std::move(Content);
  }
  return Rewritten;
}

// --- Overlay VFS ---

llvm::IntrusiveRefCntPtr<llvm::vfs::FileSystem>
clang::exception_scan::buildOverlayVFS(
    const llvm::StringMap<std::string> &RewrittenFiles) {
  auto InMemFS = llvm::makeIntrusiveRefCnt<llvm::vfs::InMemoryFileSystem>();
  for (const auto &[Path, Content] : RewrittenFiles) {
    llvm::SmallString<256> AbsPath(Path);
    llvm::sys::fs::make_absolute(AbsPath);
    // Reference the caller's contents instead of copying them. Every worker
    // builds its own overlay, and copying the rewritten sources per worker
    // would cost more than the parse it precedes. RewrittenFiles outlives
    // every overlay built from it, and std::string is null-terminated.
    InMemFS->addFile(AbsPath, /*ModificationTime=*/0,
                     llvm::MemoryBuffer::getMemBuffer(Content, AbsPath));
  }
  // Overlay: in-memory on top of real FS. Files in InMemFS shadow real files.
  auto Overlay = llvm::makeIntrusiveRefCnt<llvm::vfs::OverlayFileSystem>(
      llvm::vfs::createPhysicalFileSystem());
  Overlay->pushOverlay(std::move(InMemFS));
  return Overlay;
}

// --- AST Dump ---

std::string clang::exception_scan::dumpAST(
    const clang::tooling::CompilationDatabase &Compilations,
    const std::string &File,
    llvm::IntrusiveRefCntPtr<llvm::vfs::FileSystem> VFS) {
  std::string Output;
  clang::tooling::ClangTool Tool(
      Compilations, {File}, std::make_shared<PCHContainerOperations>(), VFS);
  Tool.setPrintErrorMessage(false);

  // We need a custom factory since ASTDumpToStringAction takes a reference.
  class DumpFactory : public clang::tooling::FrontendActionFactory {
  public:
    DumpFactory(std::string &Out) : Out_(Out) {}
    std::unique_ptr<FrontendAction> create() override {
      return std::make_unique<ASTDumpToStringAction>(Out_);
    }

  private:
    std::string &Out_;
  };

  DumpFactory Factory(Output);
  Tool.run(&Factory);
  return Output;
}

// --- AST Diff Filtering ---

std::string
clang::exception_scan::normalizeASTLine(llvm::StringRef Line,
                                        const ASTDiffFilterOptions &Opts) {
  std::string Result;
  Result.reserve(Line.size());

  size_t I = 0;
  while (I < Line.size()) {
    // Normalize pointer addresses: 0x[0-9a-fA-F]+ → ADDR
    if (Opts.NormalizeAddresses && I + 1 < Line.size() && Line[I] == '0' &&
        Line[I + 1] == 'x') {
      size_t Start = I;
      I += 2;
      while (I < Line.size() && std::isxdigit(Line[I]))
        ++I;
      if (I > Start + 2) {
        Result += "ADDR";
        continue;
      }
      // Not a real address, emit as-is.
      Result.append(Line.data() + Start, I - Start);
      continue;
    }

    // Normalize column numbers: col:N → col:?
    if (Opts.NormalizeColumns && I + 3 < Line.size() &&
        Line.substr(I).starts_with("col:")) {
      Result += "col:?";
      I += 4;
      while (I < Line.size() && std::isdigit(Line[I]))
        ++I;
      continue;
    }

    // Normalize line numbers: line:N → line:?
    if (Opts.NormalizeColumns && I + 5 < Line.size() &&
        Line.substr(I).starts_with("line:")) {
      Result += "line:?";
      I += 5;
      while (I < Line.size() && std::isdigit(Line[I]))
        ++I;
      continue;
    }

    // Normalize file paths: </path/to/file.cpp: → <file.cpp:
    if (Opts.NormalizeFilePaths && Line[I] == '<' && I + 1 < Line.size() &&
        Line[I + 1] == '/') {
      // Find the closing > or , or space
      size_t End = I + 1;
      size_t LastSlash = I;
      while (End < Line.size() && Line[End] != '>' && Line[End] != ',' &&
             Line[End] != ' ') {
        if (Line[End] == '/')
          LastSlash = End;
        ++End;
      }
      if (LastSlash > I) {
        Result += '<';
        Result.append(Line.data() + LastSlash + 1, End - LastSlash - 1);
        I = End;
        continue;
      }
    }

    Result += Line[I++];
  }

  return Result;
}

bool clang::exception_scan::isTrivialNoexceptChange(llvm::StringRef Removed,
                                                     llvm::StringRef Added) {
  // Strip the leading -/+ if present.
  if (Removed.starts_with("-"))
    Removed = Removed.drop_front(1);
  if (Added.starts_with("+"))
    Added = Added.drop_front(1);

  // Only consider changes trivial on declaration/body nodes — these are the
  // direct result of inserting noexcept on the function we modified.
  // Changes on TemplateArgument, DeclRefExpr, ImplicitCastExpr, ParmVarDecl,
  // FunctionProtoType etc. represent downstream effects and are meaningful.
  bool IsDeclNode = false;
  static const llvm::StringRef TrivialNodeTypes[] = {
      "FunctionDecl",       "CXXMethodDecl", "CXXConstructorDecl",
      "CXXDestructorDecl",  "CompoundStmt",
  };
  for (const auto &NT : TrivialNodeTypes) {
    if (Added.contains(NT)) {
      IsDeclNode = true;
      break;
    }
  }
  if (!IsDeclNode)
    return false;

  // On a decl/body node, check if removing noexcept makes the lines equal.
  std::string StrippedAdded = Added.str();
  for (;;) {
    size_t Pos = StrippedAdded.find(" noexcept");
    if (Pos == std::string::npos)
      break;
    StrippedAdded.erase(Pos, 9);
  }
  for (;;) {
    size_t Pos = StrippedAdded.find(" exceptionspec_basic_noexcept");
    if (Pos == std::string::npos)
      break;
    StrippedAdded.erase(Pos, 29);
  }

  return Removed.str() == StrippedAdded;
}

// --- CallSiteRecord ---

bool CallSiteRecord::operator<(const CallSiteRecord &O) const {
  if (CallLineLoc != O.CallLineLoc)
    return CallLineLoc < O.CallLineLoc;
  if (CalleeUSR != O.CalleeUSR)
    return CalleeUSR < O.CalleeUSR;
  return CalleeSig < O.CalleeSig;
}

// --- Call-site collector ---

namespace {

class CallSiteCollectorVisitor
    : public RecursiveASTVisitor<CallSiteCollectorVisitor> {
public:
  CallSiteCollectorVisitor(ASTContext &Ctx,
                           std::vector<CallSiteRecord> &Records,
                           std::vector<ConstantBranchRecord> *Branches)
      : Ctx_(Ctx), SM_(Ctx.getSourceManager()), Records_(Records),
        Branches_(Branches) {}

  /// Instantiated template bodies are the point of the measurement. The
  /// standard library decides between copying and moving inside
  /// std::vector's reallocation, which only exists as an instantiation, so a
  /// traversal that stops at the template pattern cannot see the decision it
  /// is supposed to observe.
  bool shouldVisitTemplateInstantiations() const { return true; }

  // Operands of noexcept, decltype, sizeof and alignof are never evaluated.
  // The calls written inside them describe a type, they do not run, and
  // whether they are present at all depends on which specifications the
  // parse happened to need. Recording them reports instantiation timing as
  // though it were a change in the generated code.
  bool TraverseCXXNoexceptExpr(CXXNoexceptExpr *) { return true; }
  bool TraverseUnaryExprOrTypeTraitExpr(UnaryExprOrTypeTraitExpr *) {
    return true;
  }
  bool TraverseDecltypeTypeLoc(DecltypeTypeLoc) { return true; }
  bool TraverseTypeOfExprTypeLoc(TypeOfExprTypeLoc) { return true; }
  bool TraverseDecltypeType(DecltypeType *) { return true; }
  bool TraverseTypeOfExprType(TypeOfExprType *) { return true; }

  bool VisitCallExpr(CallExpr *CE) {
    const FunctionDecl *Callee = CE->getDirectCallee();
    if (!Callee)
      return true;
    addRecord(CE->getBeginLoc(), Callee);
    return true;
  }

  bool VisitCXXConstructExpr(CXXConstructExpr *CE) {
    const CXXConstructorDecl *Ctor = CE->getConstructor();
    if (!Ctor)
      return true;
    addRecord(CE->getBeginLoc(), Ctor);
    return true;
  }

  bool VisitIfStmt(IfStmt *If) {
    if (!Branches_)
      return true;
    const Expr *Cond = If->getCond();
    if (!Cond || Cond->isValueDependent() || Cond->isInstantiationDependent())
      return true;
    // A condition the compiler cannot fold is an ordinary runtime test and
    // says nothing about the rewrite.
    bool Value = false;
    if (!Cond->EvaluateAsBooleanCondition(Value, Ctx_))
      return true;

    SourceLocation Loc = If->getIfLoc();
    if (Loc.isInvalid())
      return true;

    ConstantBranchRecord R;
    R.CallerName =
        CurrentFunction_ ? CurrentFunction_->getQualifiedNameAsString()
                         : "<global>";
    R.CallerKey =
        CurrentFunction_ ? structKeyOf(CurrentFunction_) : "<global>";
    R.BranchLoc = locStr(Loc);
    R.BranchLineLoc = locStr(Loc, /*WithColumn=*/false);
    R.CondText = condTextOf(Cond);
    R.Value = Value;
    R.IsConstexpr = If->isConstexpr();
    Branches_->push_back(std::move(R));
    return true;
  }

private:
  /// The condition as written, so that the two parses can be matched on it.
  /// Text is the only identity available here: an expression has no USR, and
  /// the column moves when the rewrite edits the line.
  std::string condTextOf(const Expr *Cond) const {
    CharSourceRange Range =
        CharSourceRange::getTokenRange(Cond->getSourceRange());
    StringRef Text =
        Lexer::getSourceText(Range, SM_, Ctx_.getLangOpts());
    if (Text.empty())
      return "<unspelled>";
    // Collapse whitespace so that a condition spanning several lines matches
    // itself regardless of how it happens to be laid out.
    std::string Out;
    bool PendingSpace = false;
    for (char C : Text) {
      if (isWhitespace(C)) {
        PendingSpace = !Out.empty();
        continue;
      }
      if (PendingSpace) {
        Out.push_back(' ');
        PendingSpace = false;
      }
      Out.push_back(C);
    }
    return Out;
  }

  void addRecord(SourceLocation CallLoc, const FunctionDecl *Callee) {
    if (CallLoc.isInvalid())
      return;

    // Find the enclosing function (caller).
    const FunctionDecl *Caller = findEnclosingFunction(CallLoc);

    // Every call in a function body has the same caller, and describing one
    // means printing a qualified name and a type. Recomputing that per call
    // dominates the collector on large translation units.
    // The validity flag is needed because a null caller is a real case, so a
    // null cache key cannot stand for "nothing cached yet".
    if (!CallerCacheValid_ || Caller != CachedCaller_) {
      CallerCacheValid_ = true;
      CachedCaller_ = Caller;
      CachedCallerName_ = Caller ? Caller->getQualifiedNameAsString()
                                 : "<global>";
      CachedCallerUSR_ = Caller ? usrOf(Caller) : "<global>";
      CachedCallerKey_ = Caller ? structKeyOf(Caller) : "<global>";
      CachedCallerLoc_ =
          Caller ? locStr(Caller->getLocation()) : "<unknown>";
    }

    CallSiteRecord R;
    R.CallerName = CachedCallerName_;
    R.CallerUSR = CachedCallerUSR_;
    R.CallerKey = CachedCallerKey_;
    R.CallerLoc = CachedCallerLoc_;
    R.CalleeName = Callee->getQualifiedNameAsString();
    R.CalleeUSR = usrOf(Callee);
    R.CalleeKey = structKeyOf(Callee);
    R.CalleeSig = Callee->getType().getAsString();
    R.CalleeLoc = locStr(Callee->getLocation());
    R.CallLoc = locStr(CallLoc);
    R.CallLineLoc = locStr(CallLoc, /*WithColumn=*/false);
    R.CalleeSpec = specStateOf(Callee);
    Records_.push_back(std::move(R));
  }

  /// Canonical identity of a declaration. Falls back to the printed location
  /// so that a decl without a USR still gets a stable, distinguishing key
  /// rather than colliding with every other such decl.
  ///
  /// The canonical type is part of the identity because a USR does not encode
  /// noexcept inside a parameter's type, so two overloads that differ only
  /// there share one. Since C++17 those are distinct functions, and switching
  /// between them is exactly what this measurement looks for. The callee's own
  /// specification is removed first: that is compared separately, and leaving
  /// it in would make every annotated function look like a different one.
  ///
  /// The declaring line is part of the identity because a USR encodes a
  /// template's parameter list and signature but not its associated
  /// constraints. Two overloads that differ only by a requires clause, which
  /// is how the standard library and mysql-server's stdx::expected select an
  /// implementation, therefore share one USR and one type. Matched on those
  /// alone the two parses agree on the callee and a genuine switch between
  /// them is reported as no change at all. Insertion never adds a line, so the
  /// line survives the rewrite; the column does not, and is left out.
  std::string usrOf(const FunctionDecl *FD) const {
    const FunctionDecl *Canonical = FD->getCanonicalDecl();
    llvm::SmallString<160> Buf;
    if (index::generateUSRForDecl(Canonical, Buf))
      Buf = "<no-usr>@" + locStr(Canonical->getLocation());
    return (Buf + "|" + typeWithoutOwnSpec(FD) + "|" +
            locStr(Canonical->getLocation(), /*WithColumn=*/false))
        .str();
  }

  std::string typeWithoutOwnSpec(const FunctionDecl *FD) const {
    QualType T = FD->getType().getCanonicalType();
    if (const auto *FPT = T->getAs<FunctionProtoType>()) {
      FunctionProtoType::ExtProtoInfo EPI = FPT->getExtProtoInfo();
      EPI.ExceptionSpec = FunctionProtoType::ExceptionSpecInfo();
      T = Ctx_.getFunctionType(FPT->getReturnType(), FPT->getParamTypes(), EPI)
              .getCanonicalType();
    }
    std::string Result = T.getAsString();
    // A member of a class template is told apart by its class, not by its own
    // type: Spec<F>::name and Spec<F noexcept>::name are different functions
    // that both print as int (). Which one a call resolves to is a dispatch on
    // noexcept just as much as an overload is.
    if (const auto *MD = dyn_cast<CXXMethodDecl>(FD))
      if (const CXXRecordDecl *RD = MD->getParent())
        if (const Type *RT = RD->getTypeForDecl())
          Result += "@" + QualType(RT, 0).getCanonicalType().getAsString();
    return Result;
  }

  /// Identity of a callee that survives a column shift.
  ///
  /// A USR is the better identity, but for a lambda or a local class it
  /// encodes the entity's position in the file, and applying noexcept shifts
  /// the columns on every line it edits. The two parses then carry different
  /// USRs for one and the same lambda. Name, type and line survive the edit,
  /// so they stand in when the USRs disagree. The exception specification is
  /// removed because it is what the comparison is about.
  std::string structKeyOf(const FunctionDecl *FD) const {
    std::string S = FD->getQualifiedNameAsString() + "|" +
                    FD->getType().getAsString() + "|" +
                    locStr(FD->getCanonicalDecl()->getLocation(), false);
    return dropColumns(dropExceptionSpec(S));
  }

  /// Remove " noexcept" and " noexcept(...)" wherever they appear.
  static std::string dropExceptionSpec(llvm::StringRef S) {
    std::string Out;
    for (size_t I = 0; I < S.size();) {
      if (S.substr(I).starts_with(" noexcept")) {
        I += 9;
        if (I < S.size() && S[I] == '(') {
          unsigned Depth = 0;
          for (; I < S.size(); ++I) {
            if (S[I] == '(')
              ++Depth;
            else if (S[I] == ')' && --Depth == 0) {
              ++I;
              break;
            }
          }
        }
        continue;
      }
      Out.push_back(S[I++]);
    }
    return Out;
  }

  /// Collapse ":<line>:<column>" to ":<line>".
  static std::string dropColumns(llvm::StringRef S) {
    std::string Out;
    for (size_t I = 0; I < S.size();) {
      if (S[I] != ':') {
        Out.push_back(S[I++]);
        continue;
      }
      size_t J = I + 1;
      while (J < S.size() && llvm::isDigit(S[J]))
        ++J;
      if (J == I + 1 || J >= S.size() || S[J] != ':') {
        Out.push_back(S[I++]);
        continue;
      }
      size_t K = J + 1;
      while (K < S.size() && llvm::isDigit(S[K]))
        ++K;
      if (K == J + 1) {
        Out.push_back(S[I++]);
        continue;
      }
      Out.append(S.substr(I, J - I).str());
      I = K;
    }
    return Out;
  }

  static ExceptionSpecState specStateOf(const FunctionDecl *FD) {
    const auto *FPT = FD->getType()->getAs<FunctionProtoType>();
    if (!FPT)
      return ExceptionSpecState::Unknown;
    switch (FPT->getExceptionSpecType()) {
    case EST_BasicNoexcept:
    case EST_NoexceptTrue:
    case EST_NoThrow:
    case EST_DynamicNone:
      return ExceptionSpecState::Nothrow;
    case EST_None:
    case EST_NoexceptFalse:
    case EST_MSAny:
    case EST_Dynamic:
      return ExceptionSpecState::MayThrow;
    case EST_Unevaluated:
    case EST_Uninstantiated:
    case EST_Unparsed:
    case EST_DependentNoexcept:
      return ExceptionSpecState::Unknown;
    }
    return ExceptionSpecState::Unknown;
  }

  /// Full path plus the expansion position. The expansion position keeps
  /// separate uses of the same macro apart; the spelling position would map
  /// all of them onto the macro body. The path must stay absolute, or headers
  /// that share a basename collide.
  std::string locStr(SourceLocation Loc, bool WithColumn = true) const {
    if (Loc.isInvalid())
      return "<invalid>";
    PresumedLoc PLoc = SM_.getPresumedLoc(SM_.getExpansionLoc(Loc));
    if (PLoc.isInvalid())
      return "<invalid>";
    std::string Result;
    llvm::raw_string_ostream OS(Result);
    OS << PLoc.getFilename() << ":" << PLoc.getLine();
    if (WithColumn)
      OS << ":" << PLoc.getColumn();
    if (Loc.isMacroID()) {
      PresumedLoc SLoc = SM_.getPresumedLoc(SM_.getSpellingLoc(Loc));
      if (SLoc.isValid())
        OS << "<" << llvm::sys::path::filename(SLoc.getFilename()) << ":"
           << SLoc.getLine() << ">";
    }
    return Result;
  }

  const FunctionDecl *findEnclosingFunction(SourceLocation Loc) const {
    // We track the current function during traversal instead.
    return CurrentFunction_;
  }

public:
  // Track current function during traversal.
  bool TraverseFunctionDecl(FunctionDecl *FD) {
    const FunctionDecl *Prev = CurrentFunction_;
    CurrentFunction_ = FD;
    bool Ret = RecursiveASTVisitor::TraverseFunctionDecl(FD);
    CurrentFunction_ = Prev;
    return Ret;
  }
  bool TraverseCXXMethodDecl(CXXMethodDecl *MD) {
    const FunctionDecl *Prev = CurrentFunction_;
    CurrentFunction_ = MD;
    bool Ret = RecursiveASTVisitor::TraverseCXXMethodDecl(MD);
    CurrentFunction_ = Prev;
    return Ret;
  }
  bool TraverseCXXConstructorDecl(CXXConstructorDecl *CD) {
    const FunctionDecl *Prev = CurrentFunction_;
    CurrentFunction_ = CD;
    bool Ret = RecursiveASTVisitor::TraverseCXXConstructorDecl(CD);
    CurrentFunction_ = Prev;
    return Ret;
  }
  bool TraverseCXXDestructorDecl(CXXDestructorDecl *DD) {
    const FunctionDecl *Prev = CurrentFunction_;
    CurrentFunction_ = DD;
    bool Ret = RecursiveASTVisitor::TraverseCXXDestructorDecl(DD);
    CurrentFunction_ = Prev;
    return Ret;
  }

private:
  ASTContext &Ctx_;
  const SourceManager &SM_;
  std::vector<CallSiteRecord> &Records_;
  std::vector<ConstantBranchRecord> *Branches_ = nullptr;
  const FunctionDecl *CurrentFunction_ = nullptr;

  // Description of the caller of the record last added. Traversal stays inside
  // one function for a run of calls, so this hits nearly always.
  const FunctionDecl *CachedCaller_ = nullptr;
  bool CallerCacheValid_ = false;
  std::string CachedCallerName_;
  std::string CachedCallerUSR_;
  std::string CachedCallerKey_;
  std::string CachedCallerLoc_;
};

class CallSiteCollectorAction : public ASTFrontendAction {
public:
  CallSiteCollectorAction(std::vector<CallSiteRecord> &Records,
                          std::vector<ConstantBranchRecord> *Branches)
      : Records_(Records), Branches_(Branches) {}

  std::unique_ptr<ASTConsumer> CreateASTConsumer(CompilerInstance &CI,
                                                 StringRef InFile) override {
    class Consumer : public ASTConsumer {
    public:
      Consumer(std::vector<CallSiteRecord> &Records,
               std::vector<ConstantBranchRecord> *Branches)
          : Records_(Records), Branches_(Branches) {}
      void HandleTranslationUnit(ASTContext &Ctx) override {
        CallSiteCollectorVisitor V(Ctx, Records_, Branches_);
        V.TraverseDecl(Ctx.getTranslationUnitDecl());
      }

    private:
      std::vector<CallSiteRecord> &Records_;
      std::vector<ConstantBranchRecord> *Branches_;
    };
    return std::make_unique<Consumer>(Records_, Branches_);
  }

private:
  std::vector<CallSiteRecord> &Records_;
  std::vector<ConstantBranchRecord> *Branches_;
};

} // namespace

std::vector<CallSiteRecord> clang::exception_scan::collectCallSites(
    const clang::tooling::CompilationDatabase &Compilations,
    const std::string &File,
    llvm::IntrusiveRefCntPtr<llvm::vfs::FileSystem> VFS, ParseOutcome *Outcome,
    std::vector<ConstantBranchRecord> *Branches) {
  std::vector<CallSiteRecord> Records;
  clang::tooling::ClangTool Tool(
      Compilations, {File}, std::make_shared<PCHContainerOperations>(), VFS);
  Tool.setPrintErrorMessage(false);

  /// Keeps the first error so a rejected translation unit can say why it was
  /// rejected. Without it a broken rewrite is indistinguishable from a
  /// translation unit that simply had nothing to report.
  class FirstErrorCollector : public DiagnosticConsumer {
  public:
    FirstErrorCollector(std::string &Out) : Out_(Out) {}
    void HandleDiagnostic(DiagnosticsEngine::Level Level,
                          const Diagnostic &Info) override {
      DiagnosticConsumer::HandleDiagnostic(Level, Info);
      if (Level < DiagnosticsEngine::Error || !Out_.empty())
        return;
      SmallString<256> Msg;
      Info.FormatDiagnostic(Msg);
      llvm::raw_string_ostream OS(Out_);
      if (Info.hasSourceManager() && Info.getLocation().isValid())
        Info.getLocation().print(OS, Info.getSourceManager());
      OS << ": " << Msg;
    }

  private:
    std::string &Out_;
  };

  std::string FirstError;
  FirstErrorCollector Diags(FirstError);
  Tool.setDiagnosticConsumer(&Diags);

  class Factory : public clang::tooling::FrontendActionFactory {
  public:
    Factory(std::vector<CallSiteRecord> &R,
            std::vector<ConstantBranchRecord> *B)
        : R_(R), B_(B) {}
    std::unique_ptr<FrontendAction> create() override {
      return std::make_unique<CallSiteCollectorAction>(R_, B_);
    }

  private:
    std::vector<CallSiteRecord> &R_;
    std::vector<ConstantBranchRecord> *B_;
  };

  Factory F(Records, Branches);
  int Result = Tool.run(&F);
  if (Outcome) {
    Outcome->HadErrors = Result != 0 || !FirstError.empty();
    Outcome->FirstError = std::move(FirstError);
  }
  std::sort(Records.begin(), Records.end());
  return Records;
}
