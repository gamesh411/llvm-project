// Test the ways, other than move_if_noexcept, in which noexcept decides which
// implementation runs. Since C++17 the specifier is part of the function type,
// so it reaches overload resolution, template argument deduction and
// constraint checking, not just library traits.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s

#include <type_traits>

// Provably non-throwing with no specification, so the analysis suggests
// noexcept. Every dispatch below keys off that one decision.
int leaf(int v) { return v; }

// 1. SFINAE on the noexcept operator.
template <class F>
int by_sfinae(F f, std::enable_if_t<noexcept(f(0)), int> = 0) { return 1; }
template <class F>
int by_sfinae(F f, std::enable_if_t<!noexcept(f(0)), long> = 0) { return 2; }

// 2. Overload resolution on a function pointer type that carries noexcept.
int by_pointer(int (*)(int) noexcept) { return 3; }
int by_pointer(int (*)(int)) { return 4; }

// 3. Partial specialization on a noexcept function type.
template <class T> struct BySpec { static int pick() { return 5; } };
template <class R, class A> struct BySpec<R (*)(A) noexcept> {
  static int pick() { return 6; }
};

// 4. if constexpr, which discards the branch it does not take, so the change
// shows up as the call the surviving branch makes.
int fast_path(int v) { return v + 1; }
int slow_path(int v) { return v + 2; }
template <class F> int by_constexpr(F f, int v) {
  if constexpr (noexcept(f(0)))
    return fast_path(v);
  else
    return slow_path(v);
}

int use(int v) {
  return by_sfinae(leaf) + by_pointer(leaf) + BySpec<decltype(&leaf)>::pick() +
         by_constexpr(leaf, v);
}

// CHECK-DAG: old callee: by_sfinae {{.*}}!noexcept
// CHECK-DAG: new callee: by_sfinae {{.*}}(int (*)(int) noexcept
// CHECK-DAG: old callee: by_pointer int (int (*)(int))
// CHECK-DAG: new callee: by_pointer int (int (*)(int) noexcept)
// CHECK-DAG: old callee: BySpec<int (*)(int)>::pick
// CHECK-DAG: new callee: BySpec<int (*)(int) noexcept>::pick
// CHECK-DAG: callee: fast_path
