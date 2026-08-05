// Test that a call site keeps its identity across the rewrite. A call is
// matched by the caller and the line, and its target by the callee's USR,
// because everything else about how a callee prints can change without the
// callee changing:
//
//   - applying the specifier shifts every column on the line it edits,
//   - a redeclaration and a definition print their types through different
//     sugar,
//   - a lambda and a local class carry their position inside their USR.
//
// Matching on any of those reports a change where none happened.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
//
// Checked with grep, not with CHECK-NOT or --implicit-check-not: both are
// scoped to the region between surrounding directives, so a CHECK-DAG that
// matches inside a forbidden block swallows the region that would have caught
// it. grep looks at the whole file.
// RUN: not grep -E "OVERLOAD CHANGE|NEW TARGET|REMOVED TARGET|AMBIGUOUS|NOEXCEPT LOST|BRANCH CONDITION FLIPPED" \
// RUN:     %t.output/ast_diff_callsites.txt

using Alias = unsigned int;

// Declared with one spelling of the parameter type and defined with another.
Alias sugared(Alias v);
unsigned int sugared(unsigned int v) { return v; }

int through_lambda(int x) {
  // A lambda's USR encodes where it sits, and the line gets edited.
  auto add = [](int a, int b) { return a + b; };
  struct Local {
    int scale(int v) const { return v * 2; }
  };
  Local l;
  return add(x, 1) + l.scale(x);
}

// Two calls on one line land in the same bucket and must still pair up.
int two_on_one_line(int x) { return through_lambda(x) + through_lambda(x + 1); }

int use(Alias x) { return static_cast<int>(sugared(x)) + two_on_one_line(1); }

// The run has to reach these call sites for the absences below to mean
// anything: a method of a class local to a lambda, and both calls on the line
// that holds two of them.
// CHECK-DAG: callee: through_lambda(int)::Local::scale
// CHECK-DAG: callee: through_lambda int (int) noexcept
//
// Nothing here resolves to a different function, so no pairing may be
// reported as one. Asserted by the implicit-check-not options above.
