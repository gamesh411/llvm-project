// Test that --ast-diff detects a call whose resolved overload changes because
// a function gained noexcept. This is the effect the impact measurement exists
// to find, so it is also the guard against the collector going blind: the
// selection happens inside std::vector's reallocation, which exists only as a
// template instantiation, and a traversal that stops at template patterns
// reports no change at all.
//
// REQUIRES: system-darwin
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s

#include <vector>

struct Widget {
  int v;
  Widget(int x) : v(x) {}
  Widget(const Widget &o) : v(o.v) {}
  // No specifier and provably non-throwing, so the analysis suggests noexcept
  // here. Once it is noexcept, is_nothrow_move_constructible becomes true and
  // reallocation relocates by moving rather than copying.
  Widget(Widget &&o) : v(o.v) {}
};

int grow() {
  std::vector<Widget> ws;
  for (int i = 0; i < 100; ++i)
    ws.push_back(Widget(i));
  return ws.back().v;
}

// CHECK: OVERLOAD CHANGE
// CHECK: old callee: {{.*}}::construct {{.*}}const struct Widget &)
// CHECK: new callee: {{.*}}::construct {{.*}}struct Widget &&)
