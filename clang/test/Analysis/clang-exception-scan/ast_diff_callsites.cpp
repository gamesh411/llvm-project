// Test that the --ast-diff call-site report distinguishes a callee that
// genuinely gained noexcept from a callee whose exception specification was
// merely never needed in one of the two parses. Uses in-memory VFS overlay —
// no files written to disk.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
//
// Checked with grep so the absence holds for the whole report; CHECK-NOT and
// --implicit-check-not only guard the region between surrounding directives.
// RUN: not grep -E "NOEXCEPT LOST|OVERLOAD CHANGE|NEW TARGET|REMOVED TARGET|AMBIGUOUS" \
// RUN:     %t.output/ast_diff_callsites.txt

// helper is a definite match, so applying noexcept turns the specification of
// every call to it from absent into noexcept.
void helper() {}

void use_helper() { helper(); }

// Two overloads declared on the same line share a call-site bucket. Neither
// changes, so neither may be reported: pairing them by name would present the
// pair as an overload change.
struct Overloads {
  static void pick(int); static void pick(double);
};

void use_overloads() {
  Overloads::pick(1);
  Overloads::pick(1.0);
}

// A class template whose special members are never odr-used here keeps an
// unevaluated exception specification. Comparing that against an evaluated
// one would report a loss that did not happen.
template <typename T> struct Holder {
  T value;
};

Holder<int> *make_holder();

void use_holder() { (void)make_holder(); }

// CHECK: NOEXCEPT GAINED
// CHECK: callee: helper
