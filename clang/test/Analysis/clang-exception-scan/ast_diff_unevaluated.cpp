// Test that calls written inside an unevaluated operand are not reported as
// call sites. They describe a type rather than run, and whether they are in
// the AST at all depends on which specifications a parse happened to need, so
// counting them reports instantiation timing as a change in generated code.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
//
// never_run must be absent from the whole report. Checked with grep, since
// CHECK-NOT and --implicit-check-not only guard the region between surrounding
// directives.
// RUN: not grep never_run %t.output/ast_diff_callsites.txt

int probe(int v) { return v; }

// Only ever named inside operands that are never evaluated.
int never_run(int v) { return v; }

int sizes() {
  return static_cast<int>(sizeof(never_run(0))) +
         static_cast<int>(noexcept(never_run(0)));
}

decltype(never_run(0)) typed() { return 0; }

int evaluated(int x) { return probe(x); }

// probe is called for real, so its call site is reported.
// CHECK: NOEXCEPT GAINED
// CHECK: callee: probe
// never_run is only ever named where nothing runs, so it may not appear
// anywhere in the report. Asserted by the implicit-check-not option above.
