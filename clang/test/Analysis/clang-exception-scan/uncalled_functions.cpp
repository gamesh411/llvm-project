// Test that a function nobody calls is still a candidate, wherever it is
// declared.
//
// The analysis used to be seeded only with the functions sitting at the very
// top of the translation unit, so a function inside a namespace or a class was
// analyzed only if some seeded function reached it. One that nothing called
// was left out. Real code declares almost everything inside a namespace or a
// class, so that excluded most of the population.
//
// Being uncalled does not make a function uninteresting. A trait asks for a
// specification without calling anything, and libc++ picks where a
// std::function keeps its callable on the answer to
// is_nothrow_copy_constructible.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
//
// The rewritten file must still be valid C++.
// RUN: %clang_cc1 -std=c++17 -fsyntax-only -verify %t.output/applied/uncalled_functions.cpp
//
// Stripped because the applier copies these CHECK comments into its output,
// where they would satisfy their own patterns.
// RUN: grep -v CHECK %t.output/applied/uncalled_functions.cpp | FileCheck %s

// expected-no-diagnostics

int free_uncalled(int v) { return v; }
// CHECK: int free_uncalled(int v) noexcept { return v; }

namespace ns {
int in_namespace_uncalled(int v) { return v; }
// CHECK: int in_namespace_uncalled(int v) noexcept { return v; }
} // namespace ns

struct S {
  int method_uncalled(int v) { return v; }
  // CHECK: int method_uncalled(int v) noexcept { return v; }

  // A copy constructor nothing calls. This is the std::function case: the
  // library reads its specification through a trait rather than calling it.
  S(const S &) {}
  // CHECK: S(const S &) noexcept {}

  S() {}
  // CHECK: S() noexcept {}
};

struct Outer {
  struct Inner {
    int nested_uncalled(int v) { return v; }
    // CHECK: int nested_uncalled(int v) noexcept { return v; }
  };
};

namespace outer {
namespace inner {
int deeply_nested_uncalled(int v) { return v; }
// CHECK: int deeply_nested_uncalled(int v) noexcept { return v; }
} // namespace inner
} // namespace outer

// Nothing in this translation unit calls anything above.
