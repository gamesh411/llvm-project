// Test that --ast-diff sees std::variant change how it swaps.
//
// libc++ swaps two variants holding different alternatives by moving through a
// temporary when every alternative is nothrow movable, and by a slower route
// that has to ask __move_nothrow() at run time when they are not. The choice is
// an `if constexpr`, so the discarded branch is not instantiated and its calls
// are absent from the AST.
//
// Both halves of the evidence are checked: the condition flipping, and the call
// into the abandoned branch disappearing. The disappearance used to be
// invisible, since a call the rewrite stops making leaves nothing on the
// "after" side to be found from.
//
// REQUIRES: system-darwin
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s

#include <variant>

struct Alt {
  int v;
  Alt(int x) : v(x) {}
  Alt(const Alt &o) : v(o.v) {}
  // No specification and provably non-throwing, so the analysis suggests
  // noexcept, and every alternative of the variant becomes nothrow movable.
  Alt(Alt &&o) : v(o.v) {}
  Alt &operator=(const Alt &o) { v = o.v; return *this; }
  Alt &operator=(Alt &&o) { v = o.v; return *this; }
  ~Alt() {}
};

int swapper() {
  std::variant<int, Alt> a{Alt(1)};
  std::variant<int, Alt> b{2};
  a.swap(b);
  return b.index();
}

// CHECK-DAG: BRANCH CONDITION FLIPPED
// CHECK-DAG: condition: __all<is_nothrow_move_constructible_v<_Types>...>::value
// CHECK-DAG: was: false, now: true
//
// The run-time query the slow route made is gone.
// CHECK-DAG: REMOVED TARGET
// CHECK-DAG: callee: {{.*}}__impl<int, Alt>::__move_nothrow
