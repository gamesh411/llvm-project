// Test that --ast-diff detects a decision taken by a condition the compiler
// folds to a constant.
//
// Comparing call sites cannot see this. A plain `if` keeps both of its
// branches in the AST whatever the condition evaluates to, so both parses
// contain both sets of calls and nothing about the call sites changed. Only
// the value of the condition moved, and the generated code follows it.
//
// This is how libc++ decides where a std::function keeps its callable, so a
// measurement blind to it would report that annotating a copy constructor
// changes nothing when in fact it moves the object off the heap.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
//
// Checked with grep so the absence holds for the whole report; CHECK-NOT and
// --implicit-check-not only guard the region between surrounding directives.
// RUN: not grep -E "OVERLOAD CHANGE|NEW TARGET|REMOVED TARGET" \
// RUN:     %t.output/ast_diff_callsites.txt

#include <type_traits>

struct Boxed {
  int v;
  Boxed(int x) : v(x) {}
  // No specification and provably non-throwing, so the analysis suggests
  // noexcept. That is what moves the trait below.
  Boxed(Boxed &&o) : v(o.v) {}
};

int inline_path(int v) { return v + 1; }
int heap_path(int v) { return v + 2; }

// Deliberately a plain `if` and not `if constexpr`: the discarded branch is
// still part of the function, so the calls in it stay in the AST.
int dispatch(int v) {
  if (std::is_nothrow_move_constructible<Boxed>::value)
    return inline_path(v);
  return heap_path(v);
}

int use(int v) { return dispatch(v) + Boxed(v).v; }

// CHECK: BRANCH CONDITION FLIPPED
// CHECK: in: dispatch
// CHECK: condition: std::is_nothrow_move_constructible<Boxed>::value
// CHECK: was: false, now: true
//
// Both calls survive in both parses, which is the whole point: the report must
// contain no change of call resolution at all. That absence is asserted by the
// implicit-check-not options above.
