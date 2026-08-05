// Test that a call keeps its identity when its *caller* is a member of a local
// class whose position in the file moved.
//
// A call site is grouped by who makes it and on which line. Identifying the
// caller by its USR looks right, but Clang builds the USR of a *local* entity
// out of a byte offset into the file (see printLoc in USRGeneration.cpp), and
// applying the specifier inserts text. Every local class declared after the
// first insertion therefore has a different USR in the rewritten parse, even
// though nothing about it changed. Each call inside one then lands in a bucket
// of its own on each side and is reported twice: once as a target that
// vanished, once as a target that appeared.
//
// The signature of the bug is that the two counts come out exactly equal, which
// is what it looked like on every measured project. It also hides real changes:
// a callee that genuinely gained noexcept is reported as an unrelated pair
// instead of as a change of specification.
//
// A lambda does not reproduce this. Clang gives closure types their own USR
// treatment, so it takes an ordinary local class, as in the fmt code that first
// showed the problem.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
//
// RUN: cat %t.output/ast_diff_callsites.txt | FileCheck %s
//
// The absences are checked with grep rather than with CHECK-NOT or
// --implicit-check-not. Both of those are scoped to the region between
// surrounding directives, and a CHECK-DAG below matches inside the very blocks
// that must not exist, which swallows the region they would have guarded. grep
// looks at the whole file and cannot be defeated that way.
// RUN: not grep -E "NEW TARGET|REMOVED TARGET|OVERLOAD CHANGE|AMBIGUOUS" \
// RUN:     %t.output/ast_diff_callsites.txt

// Annotated, so text is inserted here and everything below shifts.
int helper(int v) { return v; }

// An anonymous local struct, the shape fmt uses. Declared after the insertion
// above, so its USR differs between the two parses.
int anonymous_local(int v) {
  struct {
    int call(int x) const { return helper(x); }
  } caller;
  return caller.call(v);
}

// A named local class, same story.
int named_local(int v) {
  struct Caller {
    int call(int x) const { return helper(x); }
  };
  Caller c;
  return c.call(v);
}

// The calls are reached, so the absences asserted above mean something.
// CHECK-DAG: callee: helper
//
// helper genuinely gains noexcept. That is a change of specification, not a
// target appearing beside an unrelated one vanishing.
// CHECK-DAG: NOEXCEPT GAINED
