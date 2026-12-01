#ifndef LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_GLOBAL_EXCEPTION_INFO_H
#define LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_GLOBAL_EXCEPTION_INFO_H

#include "CommonTypes.h"

#include "ExceptionAnalysisInfo.h"
#include "TUDependencyGraph.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"

#include <atomic>
#include <mutex>
#include <vector>

namespace clang {
namespace exception_scan {

/// Information about a function definition or declaration
struct FunctionMappingInfo {
  USRTy USR;
  PathTy TU;
  OwningStringTy FunctionName;
  PathTy SourceLocFile;
  unsigned SourceLocLine;
  unsigned SourceLocColumn;
  bool IsDefinition;
  bool IsInSystemHeader;
  bool IsInMainFile;
  bool IsConsideredInternalLinkage;
};

/// Information about a function call
struct CallDependency {
  USRTy CallerUSR;        ///< USR of the calling function
  USRTy CalleeUSR;        ///< USR of the called function
  PathTy CallLocFile;     ///< File containing the call
  unsigned CallLocLine;   ///< Line number of the call
  unsigned CallLocColumn; ///< Column number of the call

  bool operator==(const CallDependency &other) const {
    return CallerUSR == other.CallerUSR && CalleeUSR == other.CalleeUSR &&
           CallLocFile == other.CallLocFile &&
           CallLocLine == other.CallLocLine &&
           CallLocColumn == other.CallLocColumn;
  }
};

} // namespace exception_scan
} // namespace clang

// implement DenseMapInfo for CallDependency
namespace llvm {
template <> struct DenseMapInfo<clang::exception_scan::CallDependency> {
  static inline clang::exception_scan::CallDependency getEmptyKey() {
    return clang::exception_scan::CallDependency{};
  }
  static inline clang::exception_scan::CallDependency getTombstoneKey() {
    return clang::exception_scan::CallDependency{
        clang::exception_scan::USRTy(),
        clang::exception_scan::USRTy(),
        clang::exception_scan::PathTy(),
        UINT_MAX,
        UINT_MAX,
    };
  }
  static unsigned
  getHashValue(const clang::exception_scan::CallDependency &Val) {
    return llvm::hash_combine(Val.CallerUSR, Val.CalleeUSR, Val.CallLocFile,
                              Val.CallLocLine, Val.CallLocColumn);
  }
  static bool isEqual(const clang::exception_scan::CallDependency &LHS,
                      const clang::exception_scan::CallDependency &RHS) {
    return LHS == RHS;
  }
};
} // namespace llvm

namespace clang {
namespace exception_scan {

/// Information about a function that appears in a noexcept clause
struct NoexceptDependeeInfo {
  USRTy USR;                   ///< USR of the function
  PathTy TU;                   ///< Translation unit containing the function
  OwningStringTy FunctionName; ///< Name of the function
  PathTy SourceLocFile;        ///< File containing the function
  unsigned SourceLocLine;      ///< Line number of the function
  unsigned SourceLocColumn;    ///< Column number of the function
  PathTy NoexceptLocFile;      ///< File containing the noexcept clause
  unsigned NoexceptLocLine;    ///< Line number of the noexcept clause
  unsigned NoexceptLocColumn;  ///< Column number of the noexcept clause
};

/// Global call graph data structure
struct GlobalExceptionInfo {
  llvm::DenseSet<CallDependency>
      CallDependencies;                     ///< Function call dependencies
  mutable std::mutex CallDependenciesMutex; ///< Mutex for call dependencies

  llvm::StringMap<FunctionMappingInfo>
      USRToFunctionMap;                     ///< Map from USR to function info
  mutable std::mutex USRToFunctionMapMutex; ///< Mutex for USR map

  llvm::StringMap<GlobalFunctionExceptionInfo>
      USRToExceptionMap;                     ///< Map from USR to exception info
  mutable std::mutex USRToExceptionMapMutex; ///< Mutex for exception map

  // Data structures for cross-TU analysis
  llvm::StringSet<> TUs;       ///< Set of all TUs
  mutable std::mutex TUsMutex; ///< Mutex for TUs

  TUDependencyGraph TUDependencies; ///< Translation unit dependencies
  // TUDependencyGraph handles synchronized access to its internal data,
  // that is why we don't need a mutex here.

  /// Owns the text of every translation unit path referred to below.
  ///
  /// A project has a few thousand translation units and a few million
  /// functions, and nearly every function is defined in a header that many of
  /// them include, so storing the path itself in each function's set copied a
  /// hundred-odd bytes several million times. Open3D spent 1.1 GB that way.
  /// StringMap never moves an entry once allocated, so a reference into this
  /// pool stays valid for the run.
  llvm::StringSet<> TUPathPool;

  // TODO: Handle functions defined in multiple TUs and use build
  // information to determine which TU should be considered when looking
  // for the definition of a function. A function can be defined in
  // multiple TUs without violating the one definition rule. These TUs are
  // not necessarily used together.
  llvm::StringMap<llvm::DenseSet<llvm::StringRef>>
      USRToDefinedInTUMap; ///< Map from USR to the TUs defining it. The
                           ///< references point into TUPathPool.
  mutable std::mutex USRToDefinedInTUMapMutex; ///< Guards the map and the pool

  /// Map from a virtual method to the methods that directly override it.
  ///
  /// One step only; the transitive closure is walked where it is used. This is
  /// the class hierarchy, gathered a translation unit at a time, and it is what
  /// a call through a base reference has to be resolved against once the
  /// project is taken to hold every implementation that can run.
  llvm::StringMap<llvm::StringSet<>> OverriddenToOverriders;
  mutable std::mutex OverriddenToOverridersMutex;

  // NoexceptDependeeInfo is too big for SmallVector, the instantiation
  // of the SmallVector template asserts that sizeof(T) <= 256. We could force
  // by providing the number or explicit elements.
  std::vector<NoexceptDependeeInfo>
      NoexceptDependees; ///< Functions that appear in noexcept clauses
  mutable std::mutex NoexceptDependeesMutex; ///< Mutex for noexcept dependees

  llvm::StringSet<>
      CalledWithinTryUSRSet; ///< USRs of functions called within a try block
  mutable std::mutex CalledWithinTryUSRSetMutex;

  using counter_t = std::atomic<unsigned long>;
  counter_t TotalFunctionDefinitions{
      0}; ///< Total non-header function definitions
  counter_t TotalFunctionDefinitionsNotInSystemHeaders{
      0};                      ///< Total non-system-header function definitions
  counter_t TotalTryBlocks{0}; ///< Total non-system-header try blocks
  counter_t TotalTryBlocksNotInSystemHeaders{
      0};                          ///< Total non-system-header try blocks
  counter_t TotalCatchHandlers{0}; ///< Total non-system-header catch handlers
  counter_t TotalCatchHandlersNotInSystemHeaders{
      0}; ///< Total non-system-header catch handlers
  counter_t TotalThrowExpressions{
      0}; ///< Total non-system-header throw expressions
  counter_t TotalThrowExpressionsNotInSystemHeaders{
      0}; ///< Total non-system-header throw expressions
  counter_t TotalCallsPotentiallyWithinTryBlocks{
      0}; ///< Total non-system-header function definitions within exception
          ///< context
  counter_t TotalCallsPotentiallyWithinTryBlocksNotInSystemHeaders{
      0}; ///< Total non-system-header function definitions within exception
          ///< context
  // NOTE: Being lock-free is is nice to have, but not required, as we are
  // already heavily using mutexes.
  static_assert(std::atomic<counter_t>::is_always_lock_free,
                "TotalFunctionDefinitions must be lock-free");

  llvm::StringMap<llvm::StringSet<>>
      CatchTypeToDescendants; ///< Map from catch type string to set of
                              ///< descendant type strings
  mutable std::mutex
      CatchTypeToDescendantsMutex; ///< Mutex for catch type mapping
};

} // namespace exception_scan
} // namespace clang

#endif // LLVM_CLANG_TOOLS_CLANG_EXCEPTION_SCAN_GLOBAL_EXCEPTION_INFO_H
