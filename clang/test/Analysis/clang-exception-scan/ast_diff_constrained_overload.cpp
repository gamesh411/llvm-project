// Test that --ast-diff sees a switch between two overloads that are told apart
// only by their associated constraints.
//
// This is the shape the AST differ was blind to. A USR encodes a template's
// parameter list and signature but not its requires clause, and the two
// overloads below also share a type, so both parses named the same callee and
// the comparison reported no change at all. The bodies call nothing, so there
// is no downstream difference for the differ to notice instead: which overload
// runs is the only thing that moves. mysql-server's stdx::expected selects
// among its constructors and assignment operators exactly this way.
//
// REQUIRES: system-darwin
//
// RUN: %gen_compdb %s | sed 's/clang++ -c/clang++ -std=c++20 -c/' > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
// RUN: grep "Different overload chosen: 1" %t.output/ast_diff_summary.txt
// The correspondence is one target for one other target, so it must resolve
// rather than fall through to the undetermined case.
// RUN: not grep "AMBIGUOUS" %t.output/ast_diff_callsites.txt

#include <type_traits>

struct Widget {
  int v;
  Widget(int x) : v(x) {}
  Widget(const Widget &o) : v(o.v) {}
  // No specifier and provably non-throwing, so the analysis suggests noexcept
  // here. Once it is noexcept, is_nothrow_move_constructible<Widget> becomes
  // true and the constraint below selects the other overload.
  Widget(Widget &&o) : v(o.v) {}
};

template <class T>
  requires std::is_nothrow_move_constructible_v<T>
int relocate(T &, int v) { return v + 1; }

template <class T>
  requires(!std::is_nothrow_move_constructible_v<T>)
int relocate(T &, int v) { return v + 2; }

int use(int v) {
  Widget w{v};
  return relocate(w, v);
}

// The two callees print identically, so the location is what distinguishes
// them: the report must name the unconstrained-away overload as the old target
// and the nothrow one as the new target, not merely mention a change.
// CHECK: OVERLOAD CHANGE
// CHECK: old callee: relocate {{.*}} @ {{.*}}:[[#@LINE-11]]:
// CHECK: new callee: relocate {{.*}} @ {{.*}}:[[#@LINE-16]]:
