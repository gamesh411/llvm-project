// Test the switch that decides whether std::bad_alloc is an ordinary exception
// type or one the analysis disregards.
//
// Disregarding it is the default and it is a judgement, not a fact about the
// code: almost every allocation can raise it, so honouring it makes nearly
// every call chain above one throwing. The switch exists so the size of that
// judgement can be measured rather than argued about.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.default %t.strict
// RUN: mkdir -p %t.default %t.strict
// RUN: %clang_exception_scan %t.json %t.default
// RUN: %clang_exception_scan --bad-alloc-throws %t.json %t.strict
//
// definite_results.txt is an unordered list, so both directions have to hold
// for the whole file, which is what grep gives and CHECK-NOT does not.
//
// Default: the thrower, its caller and the handler are all candidates.
// RUN: grep -F -e "c:@F@throws_bad_alloc#" %t.default/definite_results.txt
// RUN: grep -F -e "c:@F@calls_thrower#" %t.default/definite_results.txt
// RUN: grep -F -e "c:@F@handles_it#" %t.default/definite_results.txt
//
// Strict: only the handler survives, because it is the only one of the three
// that is non-throwing on the code's own terms.
// RUN: not grep -F -e "c:@F@throws_bad_alloc#" %t.strict/definite_results.txt
// RUN: not grep -F -e "c:@F@calls_thrower#" %t.strict/definite_results.txt
// RUN: grep -F -e "c:@F@handles_it#" %t.strict/definite_results.txt
//
// The control against a build that reports nothing at all under the switch.
// RUN: grep -F -e "c:@F@ordinary#" %t.strict/definite_results.txt

namespace std {
struct bad_alloc {};
} // namespace std

int throws_bad_alloc(int n) {
  if (n < 0)
    throw std::bad_alloc();
  return n;
}

int calls_thrower(int n) { return throws_bad_alloc(n) + 1; }

// Handling the type makes this function non-throwing under either setting, so
// the switch must not move it. It is also the shape that decides whether the
// two published tables can disagree: nothing else could gain a specifier by
// tightening the analysis.
int handles_it(int n) {
  try {
    return throws_bad_alloc(n);
  } catch (const std::bad_alloc &) {
    return 0;
  }
}

int ordinary(int n) { return n * 2; }

int use(int n) { return calls_thrower(n) + handles_it(n) + ordinary(n); }
