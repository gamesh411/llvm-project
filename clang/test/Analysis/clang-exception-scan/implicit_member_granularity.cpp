// Test the granularity of the treatment of compiler-provided special members.
//
// Three things have to hold at once, and they pull in different directions:
//
//  1. An implicitly declared member is never offered as a candidate. There is
//     no source to annotate, so suggesting one would promise an edit that
//     cannot be written.
//  2. Annotating a member's move constructor still flips the containing
//     class's implicit one, and the class containing that, because the
//     compiler recomputes the implicit specification from the members. This
//     is the transitive path that reaches vector reallocation.
//  3. A member that really throws must not stop a sibling that does not from
//     being annotated. The unit of analysis is the function, even though the
//     unit of profit is the type.
//
// REQUIRES: system-darwin
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
//
// The implicit members of Holder and Outer must not be offered as candidates.
// An absence assertion has to look at the whole file, so it uses grep rather
// than a CHECK-NOT that would only cover the text after the last match.
// RUN: not grep "Holder#&&" %t.output/definite_results.txt
// RUN: not grep "Outer#&&" %t.output/definite_results.txt
// RUN: not grep "Mixed#&&" %t.output/definite_results.txt
//
// Bad::Bad(Bad &&) throws, so it is not a candidate, while its sibling is.
// RUN: not grep "Bad#&&" %t.output/definite_results.txt
// RUN: grep "Good#&&" %t.output/definite_results.txt

#include <vector>

struct Member {
  int v;
  Member(int x) : v(x) {}
  Member(const Member &o) : v(o.v) {}
  // The one annotation everything below follows from.
  Member(Member &&o) : v(o.v) {}
};

struct Holder {
  Member m;
  Holder(int x) : m(x) {}
};

// A second level, to show the flip is not limited to the immediate parent.
struct Outer {
  Holder h;
  Outer(int x) : h(x) {}
};

struct Good {
  int v;
  Good(int x) : v(x) {}
  Good(Good &&o) : v(o.v) {}
};

struct Bad {
  int v;
  Bad(int x) : v(x) {}
  Bad(Bad &&o) : v(o.v) { throw 1; }
};

struct Mixed {
  Good g;
  Bad b;
  Mixed(int x) : g(x), b(x) {}
};

int grow_holder() {
  std::vector<Holder> hs;
  for (int i = 0; i < 100; ++i)
    hs.push_back(Holder(i));
  return hs.back().m.v;
}

int grow_outer() {
  std::vector<Outer> os;
  for (int i = 0; i < 100; ++i)
    os.push_back(Outer(i));
  return os.back().h.m.v;
}

// Both levels relocate by moving once Member's move constructor is annotated.
// CHECK-DAG: new callee: {{.*}}allocator<Holder>{{.*}}::construct {{.*}}struct Holder &&)
// CHECK-DAG: new callee: {{.*}}allocator<Outer>{{.*}}::construct {{.*}}struct Outer &&)
