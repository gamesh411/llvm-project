// Test the cases where applying noexcept would not compile, or would compile
// into something the analysis cannot vouch for. Each of these is left alone
// as a whole function: annotating some declarations of a function and not the
// rest does not compile, so one objection disqualifies every site.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
//
// The rewritten file must still be valid C++.
// RUN: %clang_cc1 -std=c++17 -fsyntax-only -verify %t.output/applied/apply_noexcept_skips.cpp
//
// Stripped because the applier copies these CHECK comments into its output,
// where they would satisfy their own patterns.
// RUN: grep -v CHECK %t.output/applied/apply_noexcept_skips.cpp | FileCheck %s

// expected-no-diagnostics

// noexcept is not a C keyword, and a header carrying this declaration is
// shared with any C translation unit that includes it.
extern "C" int c_linkage(int v) { return v; }
// CHECK: extern "C" int c_linkage(int v) { return v; }

struct Base {
  // Making a base stricter than an override that stays unannotated does not
  // compile, and whether an unannotated override exists is a whole-program
  // question.
  virtual int overridable() const { return 1; }
  // CHECK: virtual int overridable() const { return 1; }
  virtual ~Base() {}

  int ordinary() const { return 2; }
  // CHECK: int ordinary() const noexcept { return 2; }
};

struct Derived : Base {
  int overridable() const override { return 3; }
  // CHECK: int overridable() const override { return 3; }
};

// An explicit specialization has to keep the type its primary template gives
// it, and that template is not necessarily one the analysis settled.
template <typename T> int convert(T v) { return static_cast<int>(v); }
template <> int convert<char>(char v) { return v; }
// CHECK: template <> int convert<char>(char v) { return v; }

int use(int x) {
  Base b;
  Derived d;
  return c_linkage(x) + b.ordinary() + b.overridable() + d.overridable() +
         convert<char>(static_cast<char>(x)) + convert<double>(x);
}
// CHECK: int use(int x) noexcept {
