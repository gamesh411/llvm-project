// Test that the call chain runs through the calls the source does not spell
// out: a constructor's member-initializer list, the operations a compiler
// provided special member performs, and destruction at the end of a scope.
// A function reachable only through those is still a function whose
// specification the analysis can settle.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
// RUN: cat %t.output/definite_results.txt | FileCheck %s

struct Leaf {
  int v;
  // Reached only from Holder's member-initializer list.
  Leaf(int x) : v(x) {}
  // Reached only from Holder's implicitly generated copy and move
  // constructors.
  Leaf(const Leaf &o) : v(o.v) {}
  Leaf(Leaf &&o) : v(o.v) {}
  // Reached only when a Holder goes out of scope.
  ~Leaf() {}
};

struct Holder {
  Leaf leaf;
  Holder(int x) : leaf(x) {}
};

Holder relocate(Holder &h) { return Holder(h); }

int use(int x) {
  Holder h(x);
  Holder moved(static_cast<Holder &&>(h));
  return moved.leaf.v;
}

// CHECK-DAG: c:@S@Leaf@F@Leaf#I#
// CHECK-DAG: c:@S@Leaf@F@Leaf#&1$@S@Leaf#
// CHECK-DAG: c:@S@Leaf@F@Leaf#&&$@S@Leaf#
// CHECK-DAG: c:@S@Leaf@F@~Leaf#
