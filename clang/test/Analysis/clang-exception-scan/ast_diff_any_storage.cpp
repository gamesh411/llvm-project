// Test that --ast-diff sees std::any move an object off the heap.
//
// This is a different effect from the move_if_noexcept story: nothing about
// containers or about copying versus moving. std::any keeps a small, nothrow
// movable object inside itself and puts anything else on the heap, so
// annotating a move constructor changes where the object lives.
//
// The heap path disappearing is the other half of the evidence. Only the call
// sites the rewrite *adds* used to be reported, because a call the rewrite
// stops making leaves no trace on the "after" side to be found from. The
// allocation calls below prove the abandoned path is now reported too.
//
// REQUIRES: system-darwin
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s

#include <any>

struct Boxed {
  int v;
  Boxed(int x) : v(x) {}
  Boxed(const Boxed &o) : v(o.v) {}
  // No specification and provably non-throwing, so the analysis suggests
  // noexcept. That is what makes the object small enough to store inline.
  Boxed(Boxed &&o) : v(o.v) {}
};

int store() {
  std::any a{Boxed(1)};
  return std::any_cast<Boxed &>(a).v;
}

// The handler that constructs the stored object changes.
// CHECK-DAG: old callee: {{.*}}_LargeHandler<Boxed>::__create
// CHECK-DAG: new callee: {{.*}}_SmallHandler<Boxed>::__create
//
// And the heap allocation the large handler performed is gone.
// CHECK-DAG: REMOVED TARGET
// CHECK-DAG: callee: __builtin_operator_new
// CHECK-DAG: callee: std::allocator_traits<std::allocator<Boxed>>::allocate
