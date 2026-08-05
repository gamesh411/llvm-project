// Test that the impact report accounts for every translation unit, including
// the ones it could not use. A translation unit that stops compiling once
// noexcept is applied yields an AST missing arbitrary parts of itself, and
// diffing that against the original describes the damage rather than the
// effect, so it is excluded and counted instead of quietly folded in.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_summary.txt | FileCheck %s

struct Widget {
  int v;
  Widget(int x) : v(x) {}
  int get() const { return v; }
};

int use(int x) {
  Widget w(x);
  return w.get();
}

// This file rewrites cleanly, so both counters have to read zero rather than
// be absent: an absent counter is how the earlier measurement hid the fact
// that most of its translation units never compiled.
// CHECK: TUs skipped (rewrite broke the parse): 0 of {{[0-9]+}}
// CHECK: TUs that did not compile to begin with: 0 of {{[0-9]+}}
