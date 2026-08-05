#ifndef LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_ASTBASEDEXCEPTIONANALYZER_H
#define LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_ASTBASEDEXCEPTIONANALYZER_H

#include "ExceptionAnalysisInfo.h"

#include "GlobalExceptionInfo.h"
#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/Expr.h"
#include "clang/AST/Stmt.h"
#include "clang/AST/StmtCXX.h"
#include "clang/Basic/SourceLocation.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallSet.h"

#include <string>
#include <unordered_map>
#include <vector>

namespace clang {
namespace exception_scan {

/// AST-based exception analyzer that focuses on try-catch blocks and throw
/// statements
class ASTBasedExceptionAnalyzer {
public:
  /// Constructor
  ASTBasedExceptionAnalyzer(ASTContext &Context, GlobalExceptionInfo &GEI);

  /// Helper struct to represent a try-catch block and its containment
  /// relationships
  struct TryCatchInfo {
    const CXXTryStmt *TryStmt = nullptr;
    std::vector<TryCatchInfo> InnerTryCatches;
    SourceLocation Loc = SourceLocation();
    unsigned int Depth = 0u;

    TryCatchInfo() = default;

    TryCatchInfo(const CXXTryStmt *TS, SourceLocation L, unsigned int D = 0)
        : TryStmt(TS), Loc(L), Depth(D) {}

    bool operator<(const TryCatchInfo &Other) const {
      if (Depth != Other.Depth)
        return Depth > Other.Depth; // Higher depth comes first
      return Loc < Other.Loc;
    }
  };

  struct HierarchicalSourceLocationOrdering {
    bool operator()(const TryCatchInfo &A, const TryCatchInfo &B) const {
      // First order by depth (higher depth first)
      if (A.Depth != B.Depth)
        return A.Depth > B.Depth;

      // For same depth, order by source location
      return A.Loc < B.Loc;
    }
  };

  using AnalysisOrderedTryCatches =
      std::set<TryCatchInfo, HierarchicalSourceLocationOrdering>;

  /// Analyze a function and determine its exception behavior
  LocalFunctionExceptionInfo analyzeFunction(const FunctionDecl *Func);

  /// Configure the analyzer to ignore std::bad_alloc exceptions
  void ignoreBadAlloc(bool Value) { IgnoreBadAlloc_ = Value; }

  /// Assume every implementation of a virtual function is in this project.
  ///
  /// True is only defensible when the compilation database covers a whole
  /// program. For a library it is false: somebody outside the project derives
  /// from the public classes, and their overrides are linked in later.
  void closedWorld(bool Value) { ClosedWorld_ = Value; }

  /// Configure the analyzer to ignore specific exception types
  void ignoreExceptions(const std::vector<std::string> &Types) {
    IgnoredExceptions_ = Types;
  }

  /// Check if a function is a builtin that doesn't throw
  bool isNoexceptBuiltin(const FunctionDecl *FD) const;

  /// Helper functions for testing
  static llvm::DenseMap<const Stmt *, const Stmt *>
  buildParentMap(const Stmt *S);
  static llvm::DenseMap<const Stmt *, llvm::SmallSet<const Stmt *, 4>>
  buildTransitiveParentMap(
      const llvm::DenseMap<const Stmt *, const Stmt *> &ParentMap,
      const Stmt *Root);
  static AnalysisOrderedTryCatches findTryCatchBlocks(const Stmt *S,
                                                      const SourceManager &SM);
  bool hasChanged() const { return Changed_; }

private:
  /// Analyze a statement and update the exception information
  void analyzeStatement(const Stmt *S, LocalFunctionExceptionInfo &Info);

  /// Analyze a try-catch block
  void analyzeTryCatch(const CXXTryStmt *Try, LocalFunctionExceptionInfo &Info);

  /// Analyze a catch block
  void analyzeCatchBlock(const CXXCatchStmt *Catch,
                         const std::vector<LocalThrowInfo> &TryThrowEvents,
                         LocalFunctionExceptionInfo &Info);

  /// Analyze a throw expression
  void analyzeThrowExpr(const CXXThrowExpr *Throw,
                        LocalFunctionExceptionInfo &Info);

  /// Analyze a function call
  void analyzeFunctionCall(const FunctionDecl *Callee,
                           LocalFunctionExceptionInfo &Info);

  /// Analyze a CXXConstructExpr
  void analyzeCXXConstructExpr(const CXXConstructExpr *Construct,
                               LocalFunctionExceptionInfo &Info);

  /// Analyze a function call
  void analyzeCallExpr(const CallExpr *Call, LocalFunctionExceptionInfo &Info);

  /// The method a call dispatches on at run time, or null when the target is
  /// fixed at compile time and an ordinary call analysis is exact.
  const CXXMethodDecl *dispatchedVirtualTarget(const CallExpr *Call) const;

  /// Analyze a call whose target is chosen at run time, under whichever world
  /// assumption is in force.
  void analyzeVirtualCall(const CXXMethodDecl *Method,
                          LocalFunctionExceptionInfo &Info);

  /// Every method that transitively overrides \p USR.
  llvm::SmallVector<OwningStringTy, 4>
  overridersOf(llvm::StringRef USR) const;

  /// Analyze the calls a constructor's member-initializer list performs.
  ///
  /// These are ordinary calls that happen to sit outside the body, and the
  /// list also holds the initializers the compiler supplies for members the
  /// author did not mention. Skipping it loses every constructor whose only
  /// caller initializes a member.
  void analyzeCtorInitializers(const CXXConstructorDecl *Ctor,
                               LocalFunctionExceptionInfo &Info);

  /// Analyze the operations a special member performs on bases and members.
  ///
  /// An implicitly declared or defaulted special member has no body, but the
  /// standard defines exactly which operations it performs: the corresponding
  /// operation on each base and each non-static data member. Those belong to
  /// the call chain even though no call appears in the source, and a function
  /// reachable only through them is invisible without this.
  void analyzeImplicitSpecialMember(const CXXMethodDecl *Method,
                                    LocalFunctionExceptionInfo &Info);

  /// Analyze the destructor calls that destroying an object of type \p T
  /// performs, including the ones the compiler supplies for bases and
  /// members.
  void analyzeImplicitDestruction(QualType T, LocalFunctionExceptionInfo &Info);

  /// True if the function has no body of its own but the standard defines
  /// what it does, so its behaviour follows from its class.
  static bool isCompilerProvided(const FunctionDecl *Func);

  /// The class an object of type \p T is built from, looking through array
  /// extents.
  const CXXRecordDecl *recordOfElement(QualType T) const;

  /// Check if a type can catch another type
  bool canCatchType(QualType CaughtType, QualType ThrownType) const;

  /// Get the unqualified type for comparison
  QualType getUnqualifiedType(QualType Type) const;

  /// Get condition information from an expression
  GlobalExceptionCondition getConditionInfo(const Expr *Cond) const;

  /// Get the parent statement of a given statement
  const Stmt *getParentStmt(const Stmt *S) const;

  /// Build a map of statements to their parents
  void updateParentMap(const Stmt *S);

  bool canCatchLocalType(QualType CaughtType, QualType ThrownType) const;
  bool canCatchGlobalType(QualType CaughtType,
                          const std::string &ThrownTypeStr) const;

  ASTContext &Context_; ///< AST context
  GlobalExceptionInfo &GEI_;
  bool IgnoreBadAlloc_; ///< Whether to ignore std::bad_alloc
  bool ClosedWorld_ = false; ///< See closedWorld()
  std::vector<std::string> IgnoredExceptions_; ///< Exception types to ignore
  llvm::DenseMap<const FunctionDecl *, LocalFunctionExceptionInfo>
      FunctionCache_;
  llvm::DenseMap<const Stmt *, const Stmt *>
      ParentMap_; ///< Maps statements to their parents
  llvm::DenseMap<const CXXTryStmt *, LocalFunctionExceptionInfo>
      TryBlockCache_; ///< Cache of analyzed try blocks
  llvm::SmallSet<const FunctionDecl *, 16>
      AnalyzingFunctions_; ///< Tracks functions currently being analyzed to
                           ///< detect recursion
  bool Changed_{false};
  mutable std::unordered_map<std::string, const CXXRecordDecl *> typeToDecl_;
  mutable const void *lastTU_ = nullptr;
};

} // namespace exception_scan
} // namespace clang

#endif // LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_ASTBASEDEXCEPTIONANALYZER_H
