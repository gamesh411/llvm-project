// Test that --apply-noexcept puts the specifier where the grammar allows it,
// and that the rewritten source still compiles. Inserting in front of the body
// instead lands after a constructor's member-initializer list and after a
// trailing return type, neither of which parses.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
//
// The rewritten source must still be valid C++. This is the check that matters
// most: the measurement this tool exists for compares an original parse against
// a rewritten one, so a rewrite that does not parse makes it compare the
// original against wreckage.
// RUN: %clang_cc1 -std=c++17 -fsyntax-only -verify %t.output/applied/apply_noexcept_placement.cpp
//
// The CHECK lines are comments in this very file, and the applier copies them
// into its output verbatim, where they satisfy their own patterns. They have to
// be stripped, or every check below passes without ever looking at a line of
// rewritten code.
// RUN: grep -v CHECK %t.output/applied/apply_noexcept_placement.cpp \
// RUN:     | FileCheck %s

// expected-no-diagnostics

struct Widget {
  int value;

  // The specifier belongs before the member-initializer list.
  explicit Widget(int v) : value(v) {}
  // CHECK: explicit Widget(int v){{ +}}noexcept : value(v) {}

  // And before a trailing return type.
  auto get() const -> int { return value; }
  // CHECK: auto get() const{{ +}}noexcept -> int { return value; }

  // A virtual function is left alone whatever the analysis concludes about it:
  // making a base stricter than an override that stays unannotated does not
  // compile, and whether such an override exists is a whole-program question.
  // So the placement question never arises for one, and this file cannot check
  // where the specifier would go relative to a virt-specifier.
  virtual int size() const { return 1; }
  // CHECK: virtual int size() const { return 1; }
};

struct Derived : Widget {
  explicit Derived(int v) : Widget(v) {}
  // CHECK: explicit Derived(int v){{ +}}noexcept : Widget(v) {}

  // Virtual through the base, so also left alone.
  int size() const override { return 2; }
  // CHECK: int size() const override { return 2; }
};

int use(int v) { return Derived(v).size() + Widget(v).get(); }
// CHECK: int use(int v){{ +}}noexcept { return Derived(v).size() + Widget(v).get(); }
