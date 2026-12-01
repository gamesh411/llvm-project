#ifndef LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_EXCEPTIONANALYSISINFO_H
#define LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_EXCEPTIONANALYSISINFO_H

#include "CommonTypes.h"

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/Expr.h"
#include "clang/AST/Stmt.h"
#include "clang/AST/Type.h"

#include <string>

namespace clang {
namespace exception_scan {

/// Represents the state of a function regarding its exception behavior
enum class ExceptionState {
  NotThrowing = 0, ///< Function does not throw exceptions
  Throwing = 1,    ///< Function can throw exceptions
  Unknown = 2      ///< Function's exception behavior is unknown
};

struct GlobalExceptionCondition {
  OwningStringTy ConditionStr; ///< String representation of the condition
  OwningStringTy File;         ///< File containing the condition
  OwningStringTy SourceRange;  ///< Source location of the condition
};

/// Represents information about a specific exception type
struct LocalThrowInfo {
  std::optional<QualType> Type; ///< The exception type
  std::string
      SerializedCanonicalType; ///< String representation of the exception type,
                               ///< because we use this with AST matchers, we
                               ///< store it as a std::string
  /// Conditions under which this type is thrown. Zero inline capacity, for the
  /// reason given on GlobalThrowInfo::Conditions.
  llvm::SmallVector<GlobalExceptionCondition, 0> Conditions;

  // Constructor that takes a QualType and a SmallVector of
  // GlobalExceptionCondition
  LocalThrowInfo(
      QualType Type,
      const llvm::SmallVector<GlobalExceptionCondition, 0> &Conditions)
      : Type(Type), SerializedCanonicalType(Type.getAsString()),
        Conditions(Conditions) {}

  LocalThrowInfo(
      const std::string &SerializedCanonicalType,
      const llvm::SmallVector<GlobalExceptionCondition, 0> &Conditions)
      : SerializedCanonicalType(SerializedCanonicalType),
        Conditions(Conditions) {}
};

struct GlobalThrowInfo {
  std::string
      SerializedCanonicalType; ///< We use std::string because we
                               ///< need to pass it to AST matchers eventually
  /// Conditions under which this type is thrown.
  ///
  /// Inline capacity is deliberately zero. A GlobalExceptionCondition is 264
  /// bytes, so four of them reserved in place made this struct 1096 bytes, and
  /// duckdb holds 3.8 million throw events against 68.9 MB of type text and no
  /// conditions at all. That is close to 4 GB of empty buffers, accumulated
  /// during MainAnalysis, which is the phase whose memory kills the largest
  /// projects. The few events that do carry conditions can afford the
  /// allocation.
  llvm::SmallVector<GlobalExceptionCondition, 0> Conditions;
};

inline GlobalThrowInfo fromLocal(const LocalThrowInfo &ThrowInfo,
                                 ASTContext &Context) {
  if (!ThrowInfo.SerializedCanonicalType.empty()) {
    return GlobalThrowInfo{ThrowInfo.SerializedCanonicalType,
                           ThrowInfo.Conditions};
  };

  if (ThrowInfo.Type) {
    return GlobalThrowInfo{
        ThrowInfo.Type.value().getCanonicalType().getAsString(),
        ThrowInfo.Conditions};
  }

  llvm_unreachable("No serialized canonical type and no type");
}

/// True when a function counts as NotThrowing only because an exception type
/// the analysis was told to ignore was left out of the reckoning.
///
/// Ignoring std::bad_alloc is a defensible way to *report* candidates: a
/// reader may well decide that running out of memory is fatal and not worth
/// specifying. It is not a defensible basis for a rewrite. The compiler does
/// not share the exemption, so annotating such a function produces
/// "'f' has a non-throwing exception specification but can still throw" and
/// the translation unit no longer compiles. That cost 182 of Open3D's 572
/// translation units, all of them from one throw of std::bad_alloc in
/// SmallVector.h.
///
/// The mark travels from callee to caller, because the exception escapes just
/// as far as the missing specification lets it. A callee that already carries
/// a nothrow specification stops it, since reaching it terminates instead of
/// propagating.
///
/// Represents detailed exception information for a function
struct LocalFunctionExceptionInfo {
  const FunctionDecl *Function; ///< The function declaration
  ExceptionState State;         ///< The function's exception state
  bool ContainsUnknown; ///< Whether the function contains unknown elements
  ExceptionSpecificationType
      ExceptionSpecType; ///< The function's exception specification type
  llvm::SmallVector<LocalThrowInfo, 0>
      ThrowEvents; ///< Types of exceptions that can be thrown
  llvm::SmallVector<OwningStringTy, 0>
      NoexceptDependencies; ///< Function names this noexcept depends on
  bool NothrowRestsOnIgnored = false; ///< See the comment above this struct

  /// True when a bare `throw;` was seen, which rethrows whatever the enclosing
  /// handler caught rather than naming a type of its own.
  ///
  /// Only the handler knows what that is, so the rethrow cannot record it and
  /// analyzeTryCatch has to supply it. The walk from the throw up to its catch
  /// that was written to do this has never run: it goes through getParentStmt,
  /// which reads ParentMap_, which nothing ever fills.
  ///
  /// Local only. It says something about a statement inside one function, not
  /// about the function's effect on its callers, so it has no counterpart in
  /// the global map.
  bool HasBareRethrow = false;
};

struct GlobalFunctionExceptionInfo {
  USRTy Function;       ///< The function declaration
  ExceptionState State; ///< The function's exception state
  bool ContainsUnknown; ///< Whether the function contains unknown elements
  ExceptionSpecificationType
      ExceptionSpecType; ///< The function's exception specification type
  llvm::SmallVector<GlobalThrowInfo, 0>
      ThrowEvents; ///< Types of exceptions that can be thrown
  llvm::SmallVector<OwningStringTy, 0>
      NoexceptDependencies; ///< Function names this noexcept depends on
  bool NothrowRestsOnIgnored = false; ///< See LocalFunctionExceptionInfo

  /// True when this entry was concluded from a declaration with no body.
  ///
  /// Such a conclusion is a guess made from the exception specification alone,
  /// and for the usual unspecified declaration the guess is Throwing. A
  /// translation unit that holds the definition knows better, so it must be
  /// free to re-derive the entry from the body rather than read this back out
  /// of the map. Without the distinction the answer belongs to whichever
  /// translation unit reached the function first, which made the whole
  /// analysis depend on being walked in dependency order.
  bool FromDeclarationOnly = false;
};

/// Compares what consumers of the map actually read.
///
/// FromDeclarationOnly is deliberately left out. It records where an entry came
/// from, not what it says, so a change confined to it must not re-queue
/// dependents that would draw the same conclusion again.
inline bool sameConclusion(const GlobalFunctionExceptionInfo &A,
                           const GlobalFunctionExceptionInfo &B) {
  auto SameConditions = [](const llvm::SmallVector<GlobalExceptionCondition, 0>
                               &X,
                           const llvm::SmallVector<GlobalExceptionCondition, 0>
                               &Y) {
    if (X.size() != Y.size())
      return false;
    for (size_t I = 0; I != X.size(); ++I)
      if (X[I].ConditionStr != Y[I].ConditionStr || X[I].File != Y[I].File ||
          X[I].SourceRange != Y[I].SourceRange)
        return false;
    return true;
  };

  if (A.State != B.State || A.ContainsUnknown != B.ContainsUnknown ||
      A.ExceptionSpecType != B.ExceptionSpecType ||
      A.NothrowRestsOnIgnored != B.NothrowRestsOnIgnored ||
      A.ThrowEvents.size() != B.ThrowEvents.size() ||
      A.NoexceptDependencies.size() != B.NoexceptDependencies.size())
    return false;

  for (size_t I = 0; I != A.ThrowEvents.size(); ++I)
    if (A.ThrowEvents[I].SerializedCanonicalType !=
            B.ThrowEvents[I].SerializedCanonicalType ||
        !SameConditions(A.ThrowEvents[I].Conditions, B.ThrowEvents[I].Conditions))
      return false;

  for (size_t I = 0; I != A.NoexceptDependencies.size(); ++I)
    if (A.NoexceptDependencies[I] != B.NoexceptDependencies[I])
      return false;

  return true;
}

} // namespace exception_scan
} // namespace clang

#endif // LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_EXCEPTIONANALYSISINFO_H
