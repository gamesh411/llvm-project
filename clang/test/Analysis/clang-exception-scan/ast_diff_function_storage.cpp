// Test that --ast-diff sees std::function move a callable off the heap.
//
// libc++ decides this with a plain `if` on a compile-time constant:
//
//     if (sizeof(_Fun) <= sizeof(__buf_) &&
//         is_nothrow_copy_constructible<_Fp>::value)
//
// Both branches stay in the AST whatever the condition folds to, so comparing
// call sites reports nothing at all. Only the value of the condition moved.
// Verified by execution: with the copy constructor annotated, the callable is
// stored inside the std::function object rather than on the heap.
//
// Two things this pins down, both of which used to be wrong. The trait is
// is_nothrow_copy_constructible, so it is the *copy* constructor that decides,
// not the move constructor. And the copy constructor here is never called, so
// it is a candidate only because the analysis now looks at functions nothing
// calls.
//
// REQUIRES: system-darwin
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s

#include <functional>

struct Callable {
  int v;
  Callable(int x) : v(x) {}
  // Never called: std::function reads its specification through a trait.
  Callable(const Callable &o) : v(o.v) {}
  Callable(Callable &&o) : v(o.v) {}
  int operator()(int a) const { return a + v; }
};

int call() {
  std::function<int(int)> f{Callable(1)};
  return f(2);
}

// CHECK: BRANCH CONDITION FLIPPED
// CHECK: in: std::__function::__value_func<int (int)>::__value_func
// CHECK: condition: {{.*}}is_nothrow_copy_constructible<_Fp>::value
// CHECK: was: false, now: true
