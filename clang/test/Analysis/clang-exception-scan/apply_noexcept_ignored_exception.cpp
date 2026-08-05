// Test that the applier declines a function whose non-throwing status rests on
// an exception type the analysis was told to ignore.
//
// The analyzer ignores std::bad_alloc, so a function whose only escape is
// throw std::bad_alloc() is reported as NotThrowing and therefore as a
// candidate. The compiler does not share the exemption. Annotating such a
// function makes it "has a non-throwing exception specification but can still
// throw", and the translation unit stops compiling. In Open3D that cost 182 of
// 572 translation units, all of them from safe_malloc in SmallVector.h.
//
// Reporting the candidate is a judgement a reader can accept or decline.
// Rewriting it is not, so the applier leaves the function alone.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
//
// This is the real control: without the fix the rewritten file carries the
// diagnostic and this line fails.
// RUN: %clang_cc1 -std=c++17 -fexceptions -fcxx-exceptions -fsyntax-only -verify %t.output/applied/apply_noexcept_ignored_exception.cpp
//
// Every comment line is dropped before any assertion runs. The applier copies
// this file's comments into its output verbatim, so a check directive
// satisfies its own pattern, and less obviously an absence assertion contains
// the very string whose absence it asserts. Filtering only the check
// directives leaves that second trap in place.
//
// Note also that the token that starts a command line must not appear inside
// this prose at all: lit scans every line for it, so a comment mentioning it
// is turned into a command and the generated script stops parsing.
// RUN: grep -v "^//" %t.output/applied/apply_noexcept_ignored_exception.cpp > %t.stripped
// RUN: FileCheck %s < %t.stripped
//
// Absence is asserted with grep, which sees the whole file, rather than with a
// trailing CHECK-NOT, which only covers the text after the last positive match.
// RUN: not grep "throws_ignored(size_t Sz) noexcept" %t.stripped
// RUN: not grep "calls_throws_ignored(size_t Sz) noexcept" %t.stripped
// RUN: not grep "recursive_throws_ignored(size_t Sz) noexcept" %t.stripped

// expected-no-diagnostics

// Declared here rather than included: the -verify run below uses
// -nostdsysteminc, so no standard header is reachable. The analyzer selects
// the type by name, which is what matters.
namespace std {
struct bad_alloc {};
} // namespace std

using size_t = unsigned long;

// The shape of Open3D's safe_malloc, minus the recursion.
inline void *throws_ignored(size_t Sz) {
  if (Sz == 0)
    throw std::bad_alloc();
  return nullptr;
}
// CHECK: inline void *throws_ignored(size_t Sz) {

// The exception escapes as far as the missing specification lets it, so a
// caller of an unannotatable function is unannotatable too.
inline void *calls_throws_ignored(size_t Sz) { return throws_ignored(Sz); }
// CHECK: inline void *calls_throws_ignored(size_t Sz) { return throws_ignored(Sz); }

// Open3D's safe_malloc is self-recursive as well. The mark must survive that.
inline void *recursive_throws_ignored(size_t Sz) {
  if (Sz == 0)
    return recursive_throws_ignored(1);
  if (Sz == 1)
    throw std::bad_alloc();
  return nullptr;
}
// CHECK: inline void *recursive_throws_ignored(size_t Sz) {

// Positive control. Nothing about this function is in question, so the applier
// must still annotate it; otherwise the test above would pass against a build
// that had simply stopped annotating anything.
inline int ordinary(int v) { return v + 1; }
// CHECK: inline int ordinary(int v) noexcept { return v + 1; }

int use(int x) {
  throws_ignored(static_cast<size_t>(x));
  calls_throws_ignored(static_cast<size_t>(x));
  recursive_throws_ignored(static_cast<size_t>(x));
  return ordinary(x);
}
