// A call through a base reference does not go to the function it names. Which
// implementations it can reach is not a property of the code, it is an
// assumption about what gets linked, so the tool has to be told.
//
// Open world, the default: an implementation outside this compilation database
// may be linked in later, so the target set is unknowable and the call is
// Unknown. That is the honest reading for a library.
//
// Closed world: the project holds every implementation that can run, so the
// call throws exactly when some overrider here does.
//
// Neither is what the tool did before. It analysed the statically named method
// and ignored overriders entirely, which is unsound under both: it annotated
// callers on the strength of a base body that may never run.

// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.open %t.closed
// RUN: mkdir -p %t.open %t.closed
// RUN: %clang_exception_scan %t.json %t.open
// RUN: %clang_exception_scan --closed-world %t.json %t.closed

struct Base {
    virtual void safe();
    virtual void risky();
    virtual ~Base() {}
};
void Base::safe() {}
void Base::risky() {}

struct SafeChild : Base {
    void safe() override {}
    void risky() override {}
};

struct RiskyChild : Base {
    void safe() override {}
    void risky() override { throw 1; }
};

struct Sealed final : Base {
    void safe() override {}
};

// Every implementation of safe() is non-throwing, so the two worlds disagree:
// closed can see that and open cannot rule out a future overrider.
// RUN: not grep "c:@F@calls_safe#" %t.open/definite_results.txt
// RUN: grep "c:@F@calls_safe#" %t.closed/definite_results.txt
void calls_safe(Base &b) { b.safe(); }

// RiskyChild::risky throws, so this is refused under both. The reasons differ -
// unknowable versus known to throw - but the answer must not.
// RUN: not grep "c:@F@calls_risky#" %t.open/definite_results.txt
// RUN: not grep "c:@F@calls_risky#" %t.closed/definite_results.txt
void calls_risky(Base &b) { b.risky(); }

// Targets that are fixed at compile time stay exact under both, and there are
// more of these in real code than there are genuine dispatches.

// A qualified call names its target outright.
// RUN: grep "c:@F@calls_qualified#" %t.open/definite_results.txt
// RUN: grep "c:@F@calls_qualified#" %t.closed/definite_results.txt
void calls_qualified(Base &b) { b.Base::risky(); }

// A final class cannot be derived from further.
// RUN: grep "c:@F@calls_sealed#" %t.open/definite_results.txt
// RUN: grep "c:@F@calls_sealed#" %t.closed/definite_results.txt
void calls_sealed(Sealed &s) { s.safe(); }

// The dynamic type of a local object is known, so nothing is dispatched.
// RUN: grep "c:@F@calls_concrete#" %t.open/definite_results.txt
// RUN: grep "c:@F@calls_concrete#" %t.closed/definite_results.txt
void calls_concrete() { SafeChild c; c.risky(); }

// And the same object whose own override throws must still be refused, or the
// line above is passing because concrete calls are ignored rather than
// resolved.
// RUN: not grep "c:@F@calls_concrete_throwing#" %t.open/definite_results.txt
// RUN: not grep "c:@F@calls_concrete_throwing#" %t.closed/definite_results.txt
void calls_concrete_throwing() { RiskyChild c; c.risky(); }

// Dispatch through a pointer is dispatch.
// RUN: not grep "c:@F@calls_through_pointer#" %t.open/definite_results.txt
void calls_through_pointer(Base *b) { b->safe(); }
