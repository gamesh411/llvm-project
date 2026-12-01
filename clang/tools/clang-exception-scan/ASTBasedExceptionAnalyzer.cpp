#include "ASTBasedExceptionAnalyzer.h"

#include "clang/AST/ASTContext.h"
#include "clang/AST/CXXInheritance.h"
#include "clang/AST/DeclCXX.h"
#include "clang/AST/ExprCXX.h"
#include "clang/AST/StmtCXX.h"
#include "clang/AST/Type.h"
#include "clang/Basic/SourceLocation.h"
#include "clang/Basic/SourceManager.h"
#include "clang/CrossTU/CrossTranslationUnit.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/ADT/SmallSet.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

using namespace clang;
using namespace clang::exception_scan;

namespace {
// Helper function to build parent map
void buildParentMapImpl(const Stmt *S,
                        llvm::DenseMap<const Stmt *, const Stmt *> &ParentMap) {
  if (!S)
    return;
  for (const Stmt *Child : S->children()) {
    if (Child) {
      ParentMap[Child] = S;
      buildParentMapImpl(Child, ParentMap);
    }
  }
}

/// True when the cached entry is a guess made from a declaration and this
/// translation unit holds the body that settles it.
///
/// Reading such an entry back is what let a unit that saw only the declaration
/// decide the answer for the unit that owns the definition, so that the first
/// unit to touch a function wrote the entry that stood.
bool supersededByBody(const GlobalFunctionExceptionInfo &Cached,
                      const FunctionDecl *Func) {
  return Cached.FromDeclarationOnly && Func && Func->hasBody();
}

/// True when an event of this type is already recorded.
///
/// A throw event is identified by its type. The conditions under which it is
/// thrown are never collected - see getParentStmt - so they cannot distinguish
/// two events, and if they are ever made to work this has to become part of
/// the key.
bool alreadyThrows(llvm::ArrayRef<LocalThrowInfo> Events,
                   llvm::StringRef Type) {
  return llvm::any_of(Events, [&](const LocalThrowInfo &Seen) {
    return Seen.SerializedCanonicalType == Type;
  });
}

/// Unions throw events into \p Dst instead of concatenating them.
///
/// Exception types are unioned along the call graph and the same handful of
/// types comes back from most of it, so a plain append makes the list grow by
/// the number of callees at every level, and each caller inherits the inflated
/// list of the level below. One Open3D constructor reached 167 MB of type
/// strings this way, against a longest single type of 29 bytes.
void appendUniqueThrowEvents(llvm::SmallVectorImpl<LocalThrowInfo> &Dst,
                             llvm::ArrayRef<LocalThrowInfo> Src) {
  for (const auto &Event : Src)
    if (!alreadyThrows(Dst, Event.SerializedCanonicalType))
      Dst.push_back(Event);
}

/// The same union, for events read back out of the global map.
void appendUniqueThrowEvents(llvm::SmallVectorImpl<LocalThrowInfo> &Dst,
                             llvm::ArrayRef<GlobalThrowInfo> Src) {
  for (const auto &Event : Src)
    if (!alreadyThrows(Dst, Event.SerializedCanonicalType))
      Dst.emplace_back(Event.SerializedCanonicalType, Event.Conditions);
}

/// Stores the entry, reporting whether the conclusion moved rather than merely
/// being written again. The caller must hold USRToExceptionMapMutex.
///
/// Two units reaching the same conclusion about a shared header used to count
/// as a change apiece and re-queue every dependent of both, which is work the
/// next iteration can only repeat.
bool storeIfConclusionMoved(GlobalExceptionInfo &GEI, llvm::StringRef USR,
                            GlobalFunctionExceptionInfo &&New) {
  auto It = GEI.USRToExceptionMap.find(USR);
  bool Moved =
      It == GEI.USRToExceptionMap.end() || !sameConclusion(It->second, New);
  GEI.USRToExceptionMap[USR] = std::move(New);
  return Moved;
}
} // namespace

llvm::DenseMap<const Stmt *, const Stmt *>
ASTBasedExceptionAnalyzer::buildParentMap(const Stmt *S) {
  llvm::DenseMap<const Stmt *, const Stmt *> ParentMap;
  buildParentMapImpl(S, ParentMap);
  return ParentMap;
}

llvm::DenseMap<const Stmt *, llvm::SmallSet<const Stmt *, 4>>
ASTBasedExceptionAnalyzer::buildTransitiveParentMap(
    const llvm::DenseMap<const Stmt *, const Stmt *> &ParentMap,
    const Stmt *Root) {
  llvm::DenseMap<const Stmt *, llvm::SmallSet<const Stmt *, 4>>
      TransitiveParentMap;

  // For each statement in the parent map
  for (const auto &Entry : ParentMap) {
    const Stmt *Current = Entry.first;
    llvm::SmallSet<const Stmt *, 4> Ancestors;

    // Walk up the parent chain until we reach the root
    while (Current != Root) {
      auto It = ParentMap.find(Current);
      if (It == ParentMap.end())
        break;
      Current = It->second;
      Ancestors.insert(Current);
    }

    // Store all ancestors for this statement
    if (!Ancestors.empty())
      TransitiveParentMap[Entry.first] = std::move(Ancestors);
  }

  return TransitiveParentMap;
}

static ASTBasedExceptionAnalyzer::AnalysisOrderedTryCatches
findTryCatchBlocksImpl(
    const Stmt *S, const SourceManager &SM,
    ASTBasedExceptionAnalyzer::TryCatchInfo *Parent = nullptr,
    unsigned Depth = 0u) {
  ASTBasedExceptionAnalyzer::AnalysisOrderedTryCatches TryCatches;
  if (!S)
    return TryCatches;

  const CXXTryStmt *Try = dyn_cast<CXXTryStmt>(S);
  unsigned NewDepth = Try ? Depth + 1 : Depth;

  // If this is a try statement, create its info before processing children
  ASTBasedExceptionAnalyzer::TryCatchInfo *CurrentTryInfo = nullptr;
  if (Try) {
    auto [It, Inserted] = TryCatches.emplace(Try, Try->getBeginLoc(), Depth);
    // std::set returns a const iterator to prevent modification of the
    // elements, because that would affect ordering.
    // It is safe to cast away the constness because we started with a non-const
    // TryCatchInfo object.
    CurrentTryInfo =
        const_cast<ASTBasedExceptionAnalyzer::TryCatchInfo *>(&*It);

    // Link with parent if we have one
    if (Parent) {
      Parent->InnerTryCatches.push_back(*CurrentTryInfo);
    }
  }

  // Process all children with the current try as their parent (if it exists)
  for (const Stmt *Child : S->children()) {
    if (Child) {
      auto ChildTryCatches = findTryCatchBlocksImpl(
          Child, SM, CurrentTryInfo ? CurrentTryInfo : Parent, NewDepth);
      TryCatches.merge(ChildTryCatches);
    }
  }

  return TryCatches;
}

ASTBasedExceptionAnalyzer::AnalysisOrderedTryCatches
ASTBasedExceptionAnalyzer::findTryCatchBlocks(const Stmt *S,
                                              const SourceManager &SM) {
  return findTryCatchBlocksImpl(S, SM);
}

ASTBasedExceptionAnalyzer::ASTBasedExceptionAnalyzer(ASTContext &Context,
                                                     GlobalExceptionInfo &GEI)
    : Context_(Context), GEI_(GEI), IgnoreBadAlloc_(true) {}

bool ASTBasedExceptionAnalyzer::isNoexceptBuiltin(
    const FunctionDecl *FD) const {
  if (!FD)
    return false;

  // Check if this is a builtin function
  unsigned BI = FD->getBuiltinID();
  if (BI != 0)
    return true;

  return false;
}

LocalFunctionExceptionInfo
ASTBasedExceptionAnalyzer::analyzeFunction(const FunctionDecl *Func) {
  // Check for recursive entry (should ideally be caught in analyzeFunctionCall,
  // but good safeguard)
  if (AnalyzingFunctions_.count(Func)) {
    return LocalFunctionExceptionInfo{
        Func, ExceptionState::Unknown, true, EST_None, {}, {}};
  }

  // Add function to the set of currently analyzed functions
  AnalyzingFunctions_.insert(Func);
  // Ensure the function is removed from the set when we exit this scope
  auto RemoveFromAnalyzingGuard =
      llvm::make_scope_exit([&]() { AnalyzingFunctions_.erase(Func); });

  if (!Func) {
    // Handle null function declarations (should never happen in practice)
    return LocalFunctionExceptionInfo{
        nullptr, ExceptionState::Unknown, true, EST_None, {}, {}};
  }

  // Check if we've already analyzed this function in our local cache
  auto It = FunctionCache_.find(Func);
  if (It != FunctionCache_.end()) {
    return It->second;
  }

  // Get the USR for this function
  std::optional<std::string> USR =
      cross_tu::CrossTranslationUnitContext::getLookupName(Func);
  if (USR) {
    // Check if we have exception info for this USR in the global cache
    std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
    auto GlobalIt = GEI_.USRToExceptionMap.find(*USR);
    if (GlobalIt != GEI_.USRToExceptionMap.end() &&
        !supersededByBody(GlobalIt->second, Func)) {
      // Convert the global exception info to our local format
      LocalFunctionExceptionInfo LocalInfo;
      LocalInfo.Function = Func;
      LocalInfo.State = GlobalIt->second.State;
      LocalInfo.ContainsUnknown = GlobalIt->second.ContainsUnknown;
      LocalInfo.ExceptionSpecType = GlobalIt->second.ExceptionSpecType;
      LocalInfo.NothrowRestsOnIgnored = GlobalIt->second.NothrowRestsOnIgnored;

      appendUniqueThrowEvents(LocalInfo.ThrowEvents,
                              GlobalIt->second.ThrowEvents);

      for (const auto &Dep : GlobalIt->second.NoexceptDependencies) {
        LocalInfo.NoexceptDependencies.push_back(Dep);
      }

      // Cache the result locally
      FunctionCache_[Func] = LocalInfo;
      return LocalInfo;
    }
  }

  // A compiler-provided special member has no body, but the standard says
  // which operations it performs. Deriving it from the class keeps the call
  // chain connected through it, so the members it operates on stay reachable.
  if (isCompilerProvided(Func)) {
    const auto *Method = cast<CXXMethodDecl>(Func);
    LocalFunctionExceptionInfo Info{
        Func, ExceptionState::NotThrowing, false,
        Func->getExceptionSpecType(),  {},   {}};
    analyzeImplicitSpecialMember(Method, Info);
    FunctionCache_[Func] = Info;
    if (USR) {
      std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
      GlobalFunctionExceptionInfo GlobalInfo;
      GlobalInfo.Function = *USR;
      GlobalInfo.State = Info.State;
      GlobalInfo.ContainsUnknown = Info.ContainsUnknown;
      GlobalInfo.ExceptionSpecType = Info.ExceptionSpecType;
      GlobalInfo.NothrowRestsOnIgnored = Info.NothrowRestsOnIgnored;
      for (const auto &ThrowEvent : Info.ThrowEvents)
        GlobalInfo.ThrowEvents.push_back(fromLocal(ThrowEvent, Context_));
      if (storeIfConclusionMoved(GEI_, *USR, std::move(GlobalInfo)))
        Changed_ = true;
    }
    return Info;
  }

  // Handle functions without a body (declarations only)
  if (!Func->hasBody()) {
    // For functions without a body, we need to check if they're marked as
    // noexcept or if they have an exception specification
    ExceptionSpecificationType EST = Func->getExceptionSpecType();
    LocalFunctionExceptionInfo Info{
        Func, ExceptionState::Unknown, true, EST, {}, {}};

    // If the function has an exception specification, we can determine its
    // state
    if (EST == EST_None || EST == EST_Dynamic || EST == EST_NoexceptFalse) {
      Info.State = ExceptionState::Throwing;
    } else if (EST == EST_NoexceptTrue || EST == EST_BasicNoexcept ||
               EST == EST_NoThrow) {
      Info.State = ExceptionState::NotThrowing;
    }

    // Cache the result locally
    FunctionCache_[Func] = Info;

    // If we have a USR, cache in the global map as well
    if (USR) {
      std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
      // A guess made from a declaration must never displace what the unit
      // holding the definition concluded from the body. The read above cannot
      // prevent this on its own: two units racing on a USR neither has settled
      // yet both miss the map, and then only the write order decides.
      auto Existing = GEI_.USRToExceptionMap.find(*USR);
      if (Existing == GEI_.USRToExceptionMap.end() ||
          Existing->second.FromDeclarationOnly) {
        GlobalFunctionExceptionInfo GlobalInfo;
        GlobalInfo.Function = *USR;
        GlobalInfo.State = Info.State;
        GlobalInfo.ContainsUnknown = Info.ContainsUnknown;
        GlobalInfo.ExceptionSpecType = Info.ExceptionSpecType;
        GlobalInfo.NothrowRestsOnIgnored = Info.NothrowRestsOnIgnored;
        GlobalInfo.FromDeclarationOnly = true;
        for (const auto &ThrowEvent : Info.ThrowEvents) {
          GlobalInfo.ThrowEvents.push_back(fromLocal(ThrowEvent, Context_));
        }
        if (storeIfConclusionMoved(GEI_, *USR, std::move(GlobalInfo)))
          Changed_ = true;
      }
    }

    return Info;
  }

  // Check if this is a noexcept builtin
  if (isNoexceptBuiltin(Func)) {
    LocalFunctionExceptionInfo Info{
        Func, ExceptionState::NotThrowing, false, EST_NoThrow, {}, {}};
    FunctionCache_[Func] = Info;
    return Info;
  }

  // Save the current try block cache
  auto SavedTryBlockCache = std::move(TryBlockCache_);

  // Find all try-catch blocks in the function
  AnalysisOrderedTryCatches TryCatches =
      findTryCatchBlocks(Func->getBody(), Context_.getSourceManager());

  // First analyze all try-catch blocks in order and cache their results
  for (const auto &TC : TryCatches) {
    LocalFunctionExceptionInfo TryInfo{
        nullptr, ExceptionState::NotThrowing, false, EST_None, {}, {}};
    analyzeTryCatch(TC.TryStmt, TryInfo);
    TryBlockCache_[TC.TryStmt] = TryInfo;
  }

  // Now analyze the function body, which will use the cached try block results
  ExceptionSpecificationType EST = Func->getExceptionSpecType();
  LocalFunctionExceptionInfo Info{
      Func, ExceptionState::NotThrowing, false, EST, {}, {}};

  // A constructor runs its member-initializer list before its body, and a
  // destructor destroys bases and members after its own body. Both are calls
  // the source never spells out.
  if (const auto *Ctor = dyn_cast<CXXConstructorDecl>(Func))
    analyzeCtorInitializers(Ctor, Info);

  analyzeStatement(Func->getBody(), Info);

  if (const auto *Dtor = dyn_cast<CXXDestructorDecl>(Func))
    analyzeImplicitSpecialMember(Dtor, Info);

  // Check if the function's exception specification is violated by our analysis
  if (EST == EST_NoexceptTrue || EST == EST_NoexceptFalse ||
      EST == EST_NoThrow) {
    if (Info.State == ExceptionState::Throwing) {
      // TODO: Report this to the user
      // llvm::errs() << "Warning: Function marked as noexcept but analysis
      // found it can throw\n";
      // We keep the throwing state as it's more accurate than the specification
    }
  }

  // Cache the result locally
  FunctionCache_[Func] = Info;

  // If we have a USR, cache in the global map as well
  if (USR) {
    std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
    GlobalFunctionExceptionInfo GlobalInfo;
    GlobalInfo.Function = *USR;
    GlobalInfo.State = Info.State;
    GlobalInfo.ContainsUnknown = Info.ContainsUnknown;
    GlobalInfo.ExceptionSpecType = Info.ExceptionSpecType;
    GlobalInfo.NothrowRestsOnIgnored = Info.NothrowRestsOnIgnored;
    for (const auto &ThrowEvent : Info.ThrowEvents) {
      GlobalInfo.ThrowEvents.push_back(fromLocal(ThrowEvent, Context_));
    }
    for (const auto &Dep : Info.NoexceptDependencies) {
      GlobalInfo.NoexceptDependencies.push_back(Dep);
    }
    if (storeIfConclusionMoved(GEI_, *USR, std::move(GlobalInfo)))
      Changed_ = true;
  }

  // Restore the previous try block cache
  TryBlockCache_ = std::move(SavedTryBlockCache);

  return Info;
}

void ASTBasedExceptionAnalyzer::analyzeStatement(
    const Stmt *S, LocalFunctionExceptionInfo &Info) {
  if (!S)
    return;

  // Handle try-catch blocks by incorporating their already-analyzed state
  if (const CXXTryStmt *Try = dyn_cast<CXXTryStmt>(S)) {
    // Find this try block's info in the cache
    auto It = TryBlockCache_.find(Try);
    assert(It != TryBlockCache_.end() &&
           "Try block not found in cache, but the order of analysis and "
           "pre-analyzing the try-catch block should ensure that once we get "
           "here, the information is already in the cache");
    // Incorporate the cached state
    if (It->second.State == ExceptionState::Throwing) {
      Info.State = ExceptionState::Throwing;
      appendUniqueThrowEvents(Info.ThrowEvents, It->second.ThrowEvents);
    }
    return;
  }

  // Handle throw expressions
  if (const CXXThrowExpr *Throw = dyn_cast<CXXThrowExpr>(S)) {
    if (!Throw->getSubExpr()) {
      // A bare `throw;` rethrows what the enclosing handler caught, and only
      // the handler knows what that is. Record that it happened and leave
      // naming the type to analyzeTryCatch, which has the CXXCatchStmt.
      //
      // What stood here was a walk up the parent chain to find that handler.
      // It could never find anything: getParentStmt reads ParentMap_, and
      // updateParentMap, the only thing that fills it, is never called. So the
      // rethrow was marked as throwing but never carried a type, which is how
      // a typed handler came to look like it swallowed everything.
      Info.State = ExceptionState::Throwing;
      Info.HasBareRethrow = true;
    } else {
      analyzeThrowExpr(Throw, Info);
    }
    return;
  }

  // Handle function calls
  if (const CallExpr *Call = dyn_cast<CallExpr>(S)) {
    analyzeCallExpr(Call, Info);
  }

  if (const CXXConstructExpr *Construct = dyn_cast<CXXConstructExpr>(S)) {
    analyzeCXXConstructExpr(Construct, Info);
  }

  // Leaving a scope destroys the objects declared in it, and a temporary is
  // destroyed at the end of its full-expression. Neither destructor call is
  // written down, so a destructor reachable only this way would otherwise be
  // invisible.
  if (const DeclStmt *DS = dyn_cast<DeclStmt>(S)) {
    for (const Decl *D : DS->decls())
      if (const auto *VD = dyn_cast<VarDecl>(D))
        if (VD->hasLocalStorage())
          analyzeImplicitDestruction(VD->getType(), Info);
  }

  if (const auto *Bind = dyn_cast<CXXBindTemporaryExpr>(S)) {
    if (const CXXTemporary *Temp = Bind->getTemporary())
      if (const CXXDestructorDecl *Dtor = Temp->getDestructor())
        analyzeFunctionCall(Dtor, Info);
  }

  if (const auto *Del = dyn_cast<CXXDeleteExpr>(S))
    analyzeImplicitDestruction(Del->getDestroyedType(), Info);

  // Recursively analyze child statements
  for (const Stmt *Child : S->children()) {
    if (Child) {
      // Check if the current statement 'S' is a LambdaExpr and 'Child' is its
      // body CompoundStmt. If so, skip analyzing the body here; it's only
      // relevant when the lambda is called.
      bool SkipChild = false;
      if (const LambdaExpr *ParentLambda = dyn_cast<LambdaExpr>(S)) {
        if (Child == ParentLambda->getBody()) {
          SkipChild = true;
        }
      }

      if (!SkipChild) {
        analyzeStatement(Child, Info);
      }
    }
  }
}

void ASTBasedExceptionAnalyzer::analyzeTryCatch(
    const CXXTryStmt *Try, LocalFunctionExceptionInfo &Info) {
  // Create info for this try block
  LocalFunctionExceptionInfo TryInfo{
      nullptr, ExceptionState::NotThrowing, false, EST_None, {}, {}};

  // Analyze the try block (nested try blocks will be handled via cache)
  analyzeStatement(Try->getTryBlock(), TryInfo);

  // If the try block doesn't throw, we're done with this block
  if (TryInfo.State == ExceptionState::NotThrowing) {
    // Cache the result
    TryBlockCache_[Try] = TryInfo;
    Info = TryInfo;
    return;
  }

  // If the try block throws, check if all exceptions are caught
  bool AllCaught = false;
  llvm::SmallVector<LocalThrowInfo, 0> UncaughtExceptions = TryInfo.ThrowEvents;

  // What the handlers themselves throw, which escapes the try statement just
  // as an uncaught exception does. Accumulated rather than assigned: each
  // handler adds to it, and one handler's rethrow must not erase another's.
  //
  // Whether anything escapes is tracked separately from what escapes, because
  // a rethrow of an exception nobody could name produces no event and still
  // throws. Deriving the state from the event list gets `catch (...) { throw; }`
  // exactly backwards.
  llvm::SmallVector<LocalThrowInfo, 0> ThrownByHandlers;
  bool AnyHandlerThrows = false;

  // The try block throws but names nothing, so the types are unknown rather
  // than absent. This is the ordinary case whenever the block calls a function
  // whose body is not in the project, which is most of the standard library.
  //
  // Reading an empty event list as "nothing left to catch" is what made a
  // typed handler look like it swallowed everything, and it is why a function
  // whose handler plainly rethrows was offered as a noexcept candidate. Only a
  // catch-all can be trusted to stop an exception nobody has named.
  bool UnnamedEscape = TryInfo.ThrowEvents.empty();

  // Check each catch block
  for (unsigned I = 0; I < Try->getNumHandlers(); ++I) {
    const CXXCatchStmt *Handler = Try->getHandler(I);

    // Analyze the catch block for throws/rethrows
    LocalFunctionExceptionInfo HandlerInfo{
        nullptr, ExceptionState::NotThrowing, false, EST_None, {}, {}};

    analyzeStatement(Handler->getHandlerBlock(), HandlerInfo);

    // If we have a catch-all handler
    if (!Handler->getExceptionDecl()) {
      AllCaught = true;
      UnnamedEscape = false;

      if (HandlerInfo.State == ExceptionState::Throwing) {
        AnyHandlerThrows = true;
        llvm::append_range(ThrownByHandlers, HandlerInfo.ThrowEvents);
        // `throw;` here resends everything that reached this handler.
        if (HandlerInfo.HasBareRethrow)
          llvm::append_range(ThrownByHandlers, UncaughtExceptions);
      }

      UncaughtExceptions.clear();
      break;
    }

    // Check if this handler catches any of the uncaught exceptions
    QualType CaughtType = Handler->getCaughtType();
    llvm::SmallVector<LocalThrowInfo, 0> StillUncaught;
    bool CaughtSomething = false;

    for (auto &ThrowEvent : UncaughtExceptions) {
      if (!ThrowEvent.Type) {
        // Only the spelling of the type survived, so a match cannot be
        // confirmed. Treat it as escaping: a wrong "caught" here promotes a
        // throwing function to a candidate, which is the error that matters.
        //
        // The branch this replaces kept such an event only when the handler
        // *could* catch it, and dropped it silently otherwise, so the one case
        // it was sure about was the one it discarded.
        StillUncaught.push_back(ThrowEvent);
        continue;
      }

      if (canCatchLocalType(CaughtType, ThrowEvent.Type.value())) {
        CaughtSomething = true;
      } else {
        // This exception is not caught by this handler
        StillUncaught.push_back(ThrowEvent);
      }
    }

    UncaughtExceptions = StillUncaught;

    // A handler's own throws only happen if it runs at all.
    if (CaughtSomething && HandlerInfo.State == ExceptionState::Throwing) {
      AnyHandlerThrows = true;
      llvm::append_range(ThrownByHandlers, HandlerInfo.ThrowEvents);
      // `throw;` in a typed handler resends the type it caught. The handler
      // names it as a reference, but what travels is the object.
      if (HandlerInfo.HasBareRethrow)
        ThrownByHandlers.emplace_back(
            CaughtType.getNonReferenceType(),
            llvm::SmallVector<GlobalExceptionCondition, 0>{});
    }

    // If all exceptions are caught, we're done
    if (UncaughtExceptions.empty() && !UnnamedEscape) {
      AllCaught = true;
      break;
    }
  }

  // Update the try-catch block's exception state
  TryInfo.ThrowEvents = std::move(UncaughtExceptions);
  llvm::append_range(TryInfo.ThrowEvents, ThrownByHandlers);
  TryInfo.State = (AllCaught && !AnyHandlerThrows)
                      ? ExceptionState::NotThrowing
                      : ExceptionState::Throwing;
  if (TryInfo.State == ExceptionState::NotThrowing)
    TryInfo.ThrowEvents.clear();

  // Cache the result
  TryBlockCache_[Try] = TryInfo;

  // Update the function's exception state
  Info = TryInfo;
}

void ASTBasedExceptionAnalyzer::analyzeThrowExpr(
    const CXXThrowExpr *Throw, LocalFunctionExceptionInfo &Info) {
  // Get the thrown type
  QualType ThrowType;
  OwningStringTy TypeName;
  llvm::SmallVector<GlobalExceptionCondition, 0> Conditions = [this, Throw]() {
    llvm::SmallVector<GlobalExceptionCondition, 0> Conditions;
    const Stmt *Current = Throw;
    while (Current) {
      const Stmt *Parent = getParentStmt(Current);
      if (const IfStmt *If = dyn_cast_or_null<IfStmt>(Parent)) {
        if (const Expr *Cond = If->getCond()) {
          Conditions.push_back(getConditionInfo(Cond));
        }
      }
      Current = Parent;
    }
    return Conditions;
  }();

  if (const Expr *SubExpr = Throw->getSubExpr()) {
    ThrowType = SubExpr->getType();
    TypeName = ThrowType.getUnqualifiedType().getAsString();

    // Check if this exception type should be ignored
    const bool ShouldIgnore = [this, &TypeName]() {
      if (IgnoreBadAlloc_ && TypeName.find("bad_alloc") != std::string::npos) {
        return true;
      }
      for (const auto &IgnoredType : IgnoredExceptions_) {
        if (TypeName.find(IgnoredType) != std::string::npos) {
          return true;
        }
      }
      return false;
    }();

    if (!ShouldIgnore) {
      Info.State = ExceptionState::Throwing;
      Info.ThrowEvents.emplace_back(ThrowType, Conditions);
    } else {
      // The function keeps its NotThrowing state so that it is still reported
      // as a candidate, but it is no longer safe to rewrite: the compiler does
      // not honour the exemption and rejects the annotated declaration.
      Info.NothrowRestsOnIgnored = true;
    }
  }
  // A bare `throw;` never reaches here: analyzeStatement handles it before
  // calling this, because naming what it rethrows needs the enclosing handler.
  assert(Throw->getSubExpr() && "bare rethrow is handled by analyzeStatement");
}

void ASTBasedExceptionAnalyzer::analyzeFunctionCall(
    const FunctionDecl *Callee, LocalFunctionExceptionInfo &Info) {
  if (!Callee) {
    // Handle indirect function calls (function pointers, etc.)
    // We can't determine the callee, so mark as unknown
    Info.ContainsUnknown = true;
    Info.State = ExceptionState::Unknown;
    return;
  }

  // Check if the callee is already being analyzed (recursion)
  if (AnalyzingFunctions_.count(Callee)) {
    // Don't re-analyze; the base case throw will be caught by the initial
    // analyzeFunction call for the recursive function.
    return;
  }

  // Handle builtin functions first
  if (Callee->getBuiltinID() != 0 && isNoexceptBuiltin(Callee)) {
    // Known non-throwing builtin, no need to analyze further
    return;
  }

  // Check local cache first
  auto LocalIt = FunctionCache_.find(Callee);
  if (LocalIt != FunctionCache_.end()) {
    if (LocalIt->second.State == ExceptionState::Throwing) {
      Info.State = ExceptionState::Throwing;
      appendUniqueThrowEvents(Info.ThrowEvents, LocalIt->second.ThrowEvents);
    }

    // An ignored exception escapes as far as the missing specification lets
    // it, so a caller of an unannotatable callee is unannotatable too.
    if (LocalIt->second.NothrowRestsOnIgnored &&
        LocalIt->second.ExceptionSpecType == EST_None)
      Info.NothrowRestsOnIgnored = true;

    if (LocalIt->second.State == ExceptionState::NotThrowing &&
        LocalIt->second.ExceptionSpecType == EST_None) {
      std::string CalleeName = Callee->getNameAsString() + "()";
      bool Found = false;
      for (const auto &Dep : Info.NoexceptDependencies) {
        if (Dep == CalleeName) {
          Found = true;
          break;
        }
      }
      if (!Found) {
        Info.NoexceptDependencies.emplace_back(CalleeName);
      }
    }

    for (const auto &Dep : LocalIt->second.NoexceptDependencies) {
      bool Found = false;
      for (const auto &ExistingDep : Info.NoexceptDependencies) {
        if (ExistingDep == Dep) {
          Found = true;
          break;
        }
      }
      if (!Found) {
        Info.NoexceptDependencies.push_back(Dep);
      }
    }

    // Check if the callee has a noexcept specification but our analysis found
    // it can throw
    if (LocalIt->second.ExceptionSpecType == EST_NoexceptTrue ||
        LocalIt->second.ExceptionSpecType == EST_NoexceptFalse ||
        LocalIt->second.ExceptionSpecType == EST_NoThrow) {
      if (LocalIt->second.State == ExceptionState::Throwing) {
        // TODO: Report this to the user
        // llvm::errs() << "  Warning: Callee marked as noexcept but analysis "
        //                "found it can throw\n";
      }
    }

    // The other two ways of reaching a callee, the global map and a fresh
    // analysis, both carry this across. Leaving it out here made a call
    // contribute less merely because something earlier in the same translation
    // unit had already visited the callee, so whether a function came out with
    // ContainsUnknown set depended on the order its callers were walked in,
    // and so on which unit reached it first.
    if (LocalIt->second.ContainsUnknown) {
      Info.ContainsUnknown = true;
      if (LocalIt->second.State == ExceptionState::Unknown)
        Info.State = ExceptionState::Unknown;
    }

    return;
  }

  // Get the USR for the callee
  std::optional<std::string> USR =
      cross_tu::CrossTranslationUnitContext::getLookupName(Callee);
  if (USR) {
    // Check if we have exception info for this USR in the global cache
    std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
    auto GlobalIt = GEI_.USRToExceptionMap.find(*USR);
    if (GlobalIt != GEI_.USRToExceptionMap.end() &&
        !supersededByBody(GlobalIt->second, Callee)) {
      // Use the global exception info directly

      if (GlobalIt->second.State == ExceptionState::Throwing) {
        Info.State = ExceptionState::Throwing;
        appendUniqueThrowEvents(Info.ThrowEvents, GlobalIt->second.ThrowEvents);
        // TODO: check if we need to set Changed_ = true;
      }

      if (GlobalIt->second.NothrowRestsOnIgnored &&
          GlobalIt->second.ExceptionSpecType == EST_None)
        Info.NothrowRestsOnIgnored = true;

      if (GlobalIt->second.State == ExceptionState::NotThrowing &&
          GlobalIt->second.ExceptionSpecType == EST_None) {
        std::string CalleeName = Callee->getNameAsString() + "()";
        bool Found = false;
        for (const auto &Dep : Info.NoexceptDependencies) {
          if (Dep == CalleeName) {
            Found = true;
            break;
          }
        }
        if (!Found) {
          Info.NoexceptDependencies.emplace_back(CalleeName);
        }
        }

        for (const auto &Dep : GlobalIt->second.NoexceptDependencies) {
        bool Found = false;
        for (const auto &ExistingDep : Info.NoexceptDependencies) {
          if (ExistingDep == Dep) {
            Found = true;
            break;
          }
        }
        if (!Found) {
          Info.NoexceptDependencies.push_back(Dep);
        }
        }
      // Check if the callee has a noexcept specification but our analysis
      // found it can throw
      if (GlobalIt->second.ExceptionSpecType == EST_NoexceptTrue ||
          GlobalIt->second.ExceptionSpecType == EST_NoexceptFalse ||
          GlobalIt->second.ExceptionSpecType == EST_NoThrow) {
        if (GlobalIt->second.State == ExceptionState::Throwing) {
          // TODO: Report this to the user
          // llvm::errs() << "  Warning: Callee marked as noexcept but analysis
          // "
          //                "found it can throw\n";
        }
      }

      if (GlobalIt->second.ContainsUnknown) {
        if (!Info.ContainsUnknown) {
          Info.ContainsUnknown = true;
          // TODO: check if we need to set Changed_ = true;
        }

        if (GlobalIt->second.State == ExceptionState::Unknown) {
          if (Info.State != ExceptionState::Unknown) {
            Info.State = ExceptionState::Unknown;
            // TODO: check if we need to set Changed_ = true;
          }
        }
      }
      return;
    }
  }

  // If not found in global cache, analyze the callee
  LocalFunctionExceptionInfo CalleeInfo = analyzeFunction(Callee);

  if (CalleeInfo.NothrowRestsOnIgnored &&
      CalleeInfo.ExceptionSpecType == EST_None)
    Info.NothrowRestsOnIgnored = true;

  // If the callee is NotThrowing but has no specification, this function
  // depends on it for its noexcept status.
  if (CalleeInfo.State == ExceptionState::NotThrowing &&
      CalleeInfo.ExceptionSpecType == EST_None) {
    std::string CalleeName = Callee->getNameAsString() + "()";
    bool Found = false;
    for (const auto &Dep : Info.NoexceptDependencies) {
      if (Dep == CalleeName) {
        Found = true;
        break;
      }
    }
    if (!Found) {
      Info.NoexceptDependencies.emplace_back(CalleeName);
    }

  }

  // Also propagate transitive noexcept dependencies
  for (const auto &Dep : CalleeInfo.NoexceptDependencies) {
    bool Found = false;
    for (const auto &ExistingDep : Info.NoexceptDependencies) {
      if (ExistingDep == Dep) {
        Found = true;
        break;
      }
    }
    if (!Found) {
      Info.NoexceptDependencies.push_back(Dep);
    }
  }

  // If the callee can throw, this function can throw
  if (CalleeInfo.State == ExceptionState::Throwing) {
    Info.State = ExceptionState::Throwing;
    // Make sure to propagate the throw events from the callee
    if (!CalleeInfo.ThrowEvents.empty()) {
      // Propagating throw events from callee
      appendUniqueThrowEvents(Info.ThrowEvents, CalleeInfo.ThrowEvents);
    } else {
      // TODO: Assert this this never the case
    }
  }

  // Check if the callee has a noexcept specification but our analysis found
  // it can throw
  if (CalleeInfo.ExceptionSpecType == EST_NoexceptTrue ||
      CalleeInfo.ExceptionSpecType == EST_NoexceptFalse ||
      CalleeInfo.ExceptionSpecType == EST_NoThrow) {
    if (CalleeInfo.State == ExceptionState::Throwing) {
      // TODO: Report this to the user
      // llvm::errs() << "  Warning: Callee marked as noexcept but analysis "
      //                "found it can throw\n";
    }
  }

  // If the callee has unknown behavior, this function has unknown behavior
  if (CalleeInfo.ContainsUnknown) {
    Info.ContainsUnknown = true;
    // If we don't know if the callee throws, we should mark this function
    // as unknown
    if (CalleeInfo.State == ExceptionState::Unknown) {
      Info.State = ExceptionState::Unknown;
    }
  }
}

void ASTBasedExceptionAnalyzer::analyzeCXXConstructExpr(
    const CXXConstructExpr *Construct, LocalFunctionExceptionInfo &Info) {
  analyzeFunctionCall(Construct->getConstructor(), Info);
}

void ASTBasedExceptionAnalyzer::analyzeVirtualCall(
    const CXXMethodDecl *Method, LocalFunctionExceptionInfo &Info) {
  // Under the open world the set of overriders is not knowable: a translation
  // unit that is not in this compilation database can derive from the class and
  // override with a body that throws. That is the honest assumption for a
  // library, which is what most of the evaluated projects are - somebody else's
  // code derives from spdlog's sink and duckdb's public classes.
  //
  // Analysing the statically named method instead, which is what happened
  // before either assumption existed, is unsound under both: it annotates a
  // caller as noexcept on the strength of a base implementation that may never
  // run.
  if (!ClosedWorld_) {
    Info.ContainsUnknown = true;
    Info.State = ExceptionState::Unknown;
    return;
  }

  // Under the closed world every implementation that can run is in the
  // project, so the call throws exactly when some overrider does. The set is
  // the final overriders of this method in its own class and in everything
  // derived from it, which is class hierarchy analysis over the static type's
  // subtree - not every method that happens to share the name.
  analyzeFunctionCall(Method, Info);

  std::optional<std::string> USR =
      cross_tu::CrossTranslationUnitContext::getLookupName(Method);
  if (!USR) {
    // No name to look the overriders up by, so their behaviour is unknown.
    Info.ContainsUnknown = true;
    Info.State = ExceptionState::Unknown;
    return;
  }

  for (const auto &OverriderUSR : overridersOf(*USR)) {
    std::lock_guard<std::mutex> Lock(GEI_.USRToExceptionMapMutex);
    auto It = GEI_.USRToExceptionMap.find(OverriderUSR);
    if (It == GEI_.USRToExceptionMap.end()) {
      // The overrider exists but has not been analysed yet. Saying nothing
      // about it would let the call look safe on the strength of the
      // overriders that happen to have been reached first.
      Info.ContainsUnknown = true;
      if (Info.State != ExceptionState::Throwing)
        Info.State = ExceptionState::Unknown;
      continue;
    }

    if (It->second.State == ExceptionState::Throwing) {
      Info.State = ExceptionState::Throwing;
      // This is a union over a whole class hierarchy and the same exception
      // type comes back from most of it. Without the union the list grows by
      // the number of overriders at every virtual call, the caller inherits
      // the result, and its caller inherits that: duckdb was killed for memory
      // 245 translation units into the phase.
      appendUniqueThrowEvents(Info.ThrowEvents, It->second.ThrowEvents);
    } else if (It->second.ContainsUnknown) {
      Info.ContainsUnknown = true;
      if (It->second.State == ExceptionState::Unknown &&
          Info.State != ExceptionState::Throwing)
        Info.State = ExceptionState::Unknown;
    }

    if (It->second.NothrowRestsOnIgnored &&
        It->second.ExceptionSpecType == EST_None)
      Info.NothrowRestsOnIgnored = true;
  }
}

/// Every method that transitively overrides \p USR.
///
/// The map records one step, so the closure is walked here. A class hierarchy
/// can be deep and diamond-shaped, hence the seen set.
llvm::SmallVector<OwningStringTy, 0>
ASTBasedExceptionAnalyzer::overridersOf(llvm::StringRef USR) const {
  llvm::SmallVector<OwningStringTy, 0> Result;
  llvm::StringSet<> Seen;
  llvm::SmallVector<OwningStringTy, 0> Pending{OwningStringTy(USR)};

  std::lock_guard<std::mutex> Lock(GEI_.OverriddenToOverridersMutex);
  while (!Pending.empty()) {
    OwningStringTy Current = Pending.pop_back_val();
    auto It = GEI_.OverriddenToOverriders.find(Current);
    if (It == GEI_.OverriddenToOverriders.end())
      continue;
    for (const auto &Overrider : It->second) {
      if (!Seen.insert(Overrider.getKey()).second)
        continue;
      Result.emplace_back(Overrider.getKey());
      Pending.emplace_back(Overrider.getKey());
    }
  }

  return Result;
}

const CXXMethodDecl *
ASTBasedExceptionAnalyzer::dispatchedVirtualTarget(const CallExpr *Call) const {
  // Only a call on an object can dispatch. A qualified call, a call on an
  // object whose dynamic type is known, and a method or class marked final are
  // all resolved at compile time, and Clang already knows how to tell:
  // getDevirtualizedMethod returns the actual target when there is one.
  //
  // Keeping those cases resolved is not a refinement, it is the difference
  // between a useful answer and none. Of six shapes probed, four - a qualified
  // call, a call through a reference to a final class, and two calls on
  // concrete local objects - are decided here and stay exact.
  const auto *MemberCall = dyn_cast<CXXMemberCallExpr>(Call);
  if (!MemberCall)
    return nullptr;

  const CXXMethodDecl *Method = MemberCall->getMethodDecl();
  if (!Method || !Method->isVirtual())
    return nullptr;

  // `b.Base::act()` names its target outright and is not dispatched. This is a
  // separate test from the one below because getDevirtualizedMethod does not
  // make it: CodeGen checks the qualifier first, and so must this.
  const auto *Callee = dyn_cast<MemberExpr>(MemberCall->getCallee()->IgnoreParens());
  if (Callee && Callee->hasQualifier())
    return nullptr;

  const Expr *Object = MemberCall->getImplicitObjectArgument();
  if (Object && Method->getDevirtualizedMethod(
                    Object, Context_.getLangOpts().AppleKext))
    return nullptr;

  return Method;
}

void ASTBasedExceptionAnalyzer::analyzeCallExpr(
    const CallExpr *Call, LocalFunctionExceptionInfo &Info) {
  if (const CXXMethodDecl *Dispatched = dispatchedVirtualTarget(Call)) {
    analyzeVirtualCall(Dispatched, Info);
    return;
  }
  analyzeFunctionCall(Call->getDirectCallee(), Info);
}

bool ASTBasedExceptionAnalyzer::isCompilerProvided(const FunctionDecl *Func) {
  if (!Func || Func->hasBody())
    return false;
  const auto *Method = dyn_cast<CXXMethodDecl>(Func);
  if (!Method)
    return false;
  if (!Method->isImplicit() && !Method->isDefaulted())
    return false;
  return Method->getParent() && Method->getParent()->hasDefinition();
}

namespace {

/// Which special member a compiler-provided method is, so that the matching
/// operation can be looked up on each base and member.
enum class SpecialKind {
  None,
  DefaultCtor,
  CopyCtor,
  MoveCtor,
  CopyAssign,
  MoveAssign,
  Dtor
};

SpecialKind specialKindOf(const CXXMethodDecl *Method) {
  if (isa<CXXDestructorDecl>(Method))
    return SpecialKind::Dtor;
  if (const auto *Ctor = dyn_cast<CXXConstructorDecl>(Method)) {
    if (Ctor->isDefaultConstructor())
      return SpecialKind::DefaultCtor;
    if (Ctor->isCopyConstructor())
      return SpecialKind::CopyCtor;
    if (Ctor->isMoveConstructor())
      return SpecialKind::MoveCtor;
    return SpecialKind::None;
  }
  if (Method->isCopyAssignmentOperator())
    return SpecialKind::CopyAssign;
  if (Method->isMoveAssignmentOperator())
    return SpecialKind::MoveAssign;
  return SpecialKind::None;
}

/// The member of \p RD that performs \p Kind, or null when the class has no
/// such member.
const CXXMethodDecl *findSpecialMember(const CXXRecordDecl *RD,
                                       SpecialKind Kind) {
  if (!RD || !RD->hasDefinition())
    return nullptr;
  if (Kind == SpecialKind::Dtor)
    return RD->getDestructor();
  for (const CXXConstructorDecl *Ctor : RD->ctors()) {
    if (Kind == SpecialKind::DefaultCtor && Ctor->isDefaultConstructor())
      return Ctor;
    if (Kind == SpecialKind::CopyCtor && Ctor->isCopyConstructor())
      return Ctor;
    if (Kind == SpecialKind::MoveCtor && Ctor->isMoveConstructor())
      return Ctor;
  }
  for (const CXXMethodDecl *M : RD->methods()) {
    if (Kind == SpecialKind::CopyAssign && M->isCopyAssignmentOperator())
      return M;
    if (Kind == SpecialKind::MoveAssign && M->isMoveAssignmentOperator())
      return M;
  }
  return nullptr;
}

} // namespace

const CXXRecordDecl *
ASTBasedExceptionAnalyzer::recordOfElement(QualType T) const {
  // A translation unit that failed to parse still reaches the analysis, and
  // the declarations it leaves behind can carry a null type where recovery
  // gave up. Asking such a type anything aborts the process, so a whole
  // project is lost because some of its units did not compile.
  if (T.isNull())
    return nullptr;

  // Array extents are stripped so that an array member is treated as its
  // elements, which is what the compiler-provided operations act on.
  QualType U = T.getCanonicalType();
  while (const ArrayType *AT = Context_.getAsArrayType(U))
    U = AT->getElementType().getCanonicalType();
  return U->getAsCXXRecordDecl();
}

void ASTBasedExceptionAnalyzer::analyzeImplicitSpecialMember(
    const CXXMethodDecl *Method, LocalFunctionExceptionInfo &Info) {
  const SpecialKind Kind = specialKindOf(Method);
  if (Kind == SpecialKind::None)
    return;
  const CXXRecordDecl *RD = Method->getParent();
  if (!RD || !RD->hasDefinition())
    return;

  for (const CXXBaseSpecifier &Base : RD->bases())
    if (const CXXRecordDecl *BaseRD = recordOfElement(Base.getType()))
      if (const CXXMethodDecl *Op = findSpecialMember(BaseRD, Kind))
        analyzeFunctionCall(Op, Info);

  for (const FieldDecl *Field : RD->fields()) {
    // A default member initializer runs in place of default construction.
    if (Kind == SpecialKind::DefaultCtor && Field->hasInClassInitializer()) {
      if (const Expr *Init = Field->getInClassInitializer())
        analyzeStatement(Init, Info);
      continue;
    }
    if (const CXXRecordDecl *FieldRD = recordOfElement(Field->getType()))
      if (const CXXMethodDecl *Op = findSpecialMember(FieldRD, Kind))
        analyzeFunctionCall(Op, Info);
  }
}

void ASTBasedExceptionAnalyzer::analyzeImplicitDestruction(
    QualType T, LocalFunctionExceptionInfo &Info) {
  if (const CXXRecordDecl *RD = recordOfElement(T))
    if (const CXXDestructorDecl *Dtor = RD->getDestructor())
      analyzeFunctionCall(Dtor, Info);
}

void ASTBasedExceptionAnalyzer::analyzeCtorInitializers(
    const CXXConstructorDecl *Ctor, LocalFunctionExceptionInfo &Info) {
  for (const CXXCtorInitializer *Init : Ctor->inits())
    if (const Expr *E = Init->getInit())
      analyzeStatement(E, Info);
}

static void collectCXXRecordDecls(
    const DeclContext *DC,
    std::unordered_map<std::string, const CXXRecordDecl *> &typeToDecl) {
  for (const auto *D : DC->decls()) {
    if (const auto *RD = llvm::dyn_cast<CXXRecordDecl>(D)) {
      if (RD->hasDefinition()) {
        QualType QT = RD->getTypeForDecl() ? QualType(RD->getTypeForDecl(), 0)
                                           : QualType();
        if (!QT.isNull()) {
          QualType NormQT = QT.getCanonicalType();
          while (NormQT->isReferenceType() || NormQT->isPointerType())
            NormQT = NormQT->getPointeeType();
          NormQT = NormQT.getUnqualifiedType();
          std::string ThisType = NormQT.getAsString();
          typeToDecl[ThisType] = RD;
        }
      }
    }
    if (const auto *DC2 = llvm::dyn_cast<DeclContext>(D)) {
      collectCXXRecordDecls(DC2, typeToDecl);
    }
  }
}

bool ASTBasedExceptionAnalyzer::canCatchLocalType(QualType CaughtType,
                                                  QualType ThrownType) const {
  if (CaughtType->isReferenceType()) {
    CaughtType = CaughtType->getPointeeType();
  }
  if (ThrownType->isReferenceType()) {
    ThrownType = ThrownType->getPointeeType();
  }

  const void *currentTU =
      static_cast<const void *>(Context_.getTranslationUnitDecl());
  if (lastTU_ != currentTU) {
    typeToDecl_.clear();
    collectCXXRecordDecls(Context_.getTranslationUnitDecl(), typeToDecl_);
    lastTU_ = currentTU;
  }

  if (CaughtType->isPointerType() && ThrownType->isPointerType()) {
    return canCatchLocalType(CaughtType->getPointeeType(),
                             ThrownType->getPointeeType());
  }
  if (ThrownType->isNullPtrType() && CaughtType->isPointerType()) {
    return true;
  }

  QualType NormCaught = CaughtType.getCanonicalType().getUnqualifiedType();
  QualType NormThrown = ThrownType.getCanonicalType().getUnqualifiedType();

  if (!NormCaught->isRecordType() && !NormThrown->isRecordType()) {
    return Context_.hasSameType(NormCaught.getUnqualifiedType(),
                                NormThrown.getUnqualifiedType());
  }

  std::string CatchTypeStr = NormCaught.getAsString();
  std::string ThrownTypeStr = NormThrown.getAsString();

  auto catchIt = typeToDecl_.find(CatchTypeStr);
  auto thrownIt = typeToDecl_.find(ThrownTypeStr);
  if (thrownIt != typeToDecl_.end()) {
    if (catchIt != typeToDecl_.end()) {
      const CXXRecordDecl *CaughtDecl = catchIt->second;
      const CXXRecordDecl *ThrownDecl = thrownIt->second;
      if (CaughtDecl == ThrownDecl) {
        return true;
      }
      CXXBasePaths Paths;
      if (!ThrownDecl->isDerivedFrom(CaughtDecl, Paths)) {
        return false;
      }
      if (Paths.isAmbiguous(CanQualType::CreateUnsafe(
              Context_.getCanonicalType(Context_.getRecordType(CaughtDecl))))) {
        return false;
      }
      for (const CXXBasePath &Path : Paths) {
        bool AllPublic = true;
        for (const CXXBasePathElement &Element : Path) {
          if (Element.Base->getAccessSpecifier() != AS_public) {
            AllPublic = false;
            break;
          }
        }
        if (AllPublic) {
          return true;
        }
      }
      return false;
    }
    return false;
  }
  return false;
}

bool ASTBasedExceptionAnalyzer::canCatchGlobalType(
    QualType CaughtType, const std::string &ThrownTypeStr) const {
  if (CaughtType->isReferenceType()) {
    CaughtType = CaughtType->getPointeeType();
  }
  if (CaughtType->isPointerType()) {
    // For pointer types, we only support exact match for cross-TU
    CaughtType = CaughtType.getCanonicalType().getUnqualifiedType();
    std::string CatchTypeStr = CaughtType.getAsString();
    if (CatchTypeStr == ThrownTypeStr) {
      return true;
    }
    return false;
  }
  QualType NormCaught = CaughtType.getCanonicalType().getUnqualifiedType();
  std::string CatchTypeStr = NormCaught.getAsString();
  std::lock_guard<std::mutex> Lock(GEI_.CatchTypeToDescendantsMutex);
  auto It = GEI_.CatchTypeToDescendants.find(CatchTypeStr);
  if (It != GEI_.CatchTypeToDescendants.end()) {
    if (It->second.contains(ThrownTypeStr)) {
      return true;
    }
  }
  return false;
}

QualType ASTBasedExceptionAnalyzer::getUnqualifiedType(QualType Type) const {
  return Type.getUnqualifiedType();
}

GlobalExceptionCondition
ASTBasedExceptionAnalyzer::getConditionInfo(const Expr *Cond) const {
  GlobalExceptionCondition Result;
  if (!Cond)
    return Result;

  OwningStringTy CondStr;
  llvm::raw_svector_ostream OS(CondStr);
  Cond->printPretty(OS, nullptr, Context_.getPrintingPolicy());
  Result.ConditionStr = OS.str();

  SourceLocation Loc = Cond->getBeginLoc();
  if (Loc.isValid()) {
    const SourceManager &SM = Context_.getSourceManager();
    Result.File = SM.getFilename(Loc).str();
    Result.SourceRange = Cond->getSourceRange().printToString(SM);
  }
  return Result;
}

const Stmt *ASTBasedExceptionAnalyzer::getParentStmt(const Stmt *S) const {
  auto It = ParentMap_.find(S);
  return It != ParentMap_.end() ? It->second : nullptr;
}

void ASTBasedExceptionAnalyzer::updateParentMap(const Stmt *S) {
  ParentMap_ = buildParentMap(S);
}
