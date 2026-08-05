// A try statement only swallows an exception if a handler both catches it and
// returns without throwing. Two ways of getting that wrong were reported as
// noexcept candidates.
//
// The first is the one that shows up in real code. A call whose body is not in
// the project throws with no type attached, and the code read an empty list of
// throw events as "nothing left to catch", so any typed handler looked like it
// swallowed everything. Only a catch-all can stop an exception nobody named.
//
// The second is that a bare `throw;` never carried a type. It was meant to
// walk up to its enclosing handler through getParentStmt, which reads
// ParentMap_, which nothing ever fills, so the walk always found nothing.
//
// Promoted from noexcept_measurement/probes/typed_rethrow_false_candidate.cpp
// in the thesis repository.

// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan %t.json %t.output
// RUN: cat %t.output/definite_results.txt | FileCheck %s

// Defined nowhere in this project, so it throws an exception of unknown type.
void sink();

// Defined here, so its type is known.
void throws_int() { throw 1; }

// CHECK: Functions that could be marked noexcept, but are not:

// The exception escapes through the rethrow in every one of these.
// RUN: not grep "c:@F@unknown_typed_rethrow#" %t.output/definite_results.txt
// RUN: not grep "c:@F@unknown_bare_rethrow#" %t.output/definite_results.txt
// RUN: not grep "c:@F@known_typed_rethrow#" %t.output/definite_results.txt
// RUN: not grep "c:@F@known_bare_rethrow#" %t.output/definite_results.txt
void unknown_typed_rethrow() { try { sink(); } catch (int &e) { throw; } }
void unknown_bare_rethrow() { try { sink(); } catch (...) { throw; } }
void known_typed_rethrow() { try { throws_int(); } catch (int &e) { throw; } }
void known_bare_rethrow() { try { throws_int(); } catch (...) { throw; } }

// A typed handler cannot be credited with catching an exception whose type
// nobody knows, even when it swallows what it does catch.
// RUN: not grep "c:@F@unknown_typed_swallow#" %t.output/definite_results.txt
void unknown_typed_swallow() { try { sink(); } catch (int &e) { } }

// Throwing something new from a handler is still throwing.
// RUN: not grep "c:@F@throws_from_handler#" %t.output/definite_results.txt
void throws_from_handler() { try { throws_int(); } catch (int &e) { throw 2; } }

// A handler for the wrong type does not catch, so the int escapes.
// RUN: not grep "c:@F@wrong_type#" %t.output/definite_results.txt
void wrong_type() { try { throws_int(); } catch (double &e) { } }

// The genuinely non-throwing shapes must survive, or the above is just
// everything being refused.
// CHECK-DAG: c:@F@catch_all_swallow#
// CHECK-DAG: c:@F@known_typed_swallow#
void catch_all_swallow() { try { sink(); } catch (...) { } }
void known_typed_swallow() { try { throws_int(); } catch (int &e) { } }
