// A conclusion drawn from a body must beat one guessed from a declaration,
// whichever translation unit the analysis reaches first.
//
// The analysis reads a function's conclusion out of the global exception map
// and never re-derives it, so the first unit to touch a function decides the
// answer for all of them. A unit that holds only a declaration with no
// exception specification records the function as throwing, and the unit that
// owns the definition used to read that back and never look at the body.
//
// Walking translation units in dependency order was believed to prevent this
// by putting callees first. It does not, and this file is why: the two units
// call into each other, so the dependency graph has a cycle and there is no
// order that puts both callees first. Real code hits this constantly, because
// a unit depends on every other unit that defines any inline or template
// function it uses, which for shared headers is all of them.
//
// Against the binary before the fix, one of the two bodies below is lost.

// RUN: %gen_compdb %s %S/Inputs/definition_beats_declaration_impl.cpp > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan %t.json %t.output

// Both definitions are empty, so both are candidates. Each is declared without
// a specification in the unit that does not define it, which is the guess that
// used to win. This is what the fix guarantees, and it holds for both halves
// of the cycle regardless of which unit the walk reaches first.
// RUN: grep "c:@F@here_is_the_body#" %t.output/definite_results.txt
// RUN: grep "c:@F@reaches_across#" %t.output/definite_results.txt

// A body that really does throw must still lose, so the above is not just
// everything being reported.
// RUN: not grep "c:@F@definitely_throws#" %t.output/definite_results.txt

// NOT asserted, and not fixed: the callers. closes_the_cycle and
// calls_the_other_unit are each non-throwing once their callee is settled, but
// only one of them comes out as a candidate, and which one depends on the walk
// order. Fixing the callee's entry does not reach a caller that already
// concluded from the unsettled version and had its own entry frozen in the
// map. Re-deriving frozen entries until they stop moving was tried and does
// not converge - see the comment on UnorderedMainAnalysis in
// ClangExceptionScan.cpp. Doing it properly needs each entry to record which
// unsettled entries it rested on, so it can be re-derived exactly when one of
// them settles.

void here_is_the_body();

void reaches_across() {
  // Also empty, also a candidate, and declared bodyless over in the other unit.
}

void calls_the_other_unit() { here_is_the_body(); }

void definitely_throws() { throw 1; }
