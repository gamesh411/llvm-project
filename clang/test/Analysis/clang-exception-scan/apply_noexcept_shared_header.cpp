// Test that two translation units sharing a header agree about it. Each
// translation unit sees a different subset of the header's declarations, so
// collecting rewritten file contents lets whichever finishes last decide what
// the header looks like. Collecting insertion points instead merges them.
//
// The header declares one function used from here and one used from the other
// translation unit, and neither may lose its specifier to the other's rewrite.
//
// RUN: %gen_compdb %s %S/Inputs/shared_header_other.cpp > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
// RUN: cat %t.output/applied/shared_header.h | FileCheck %s

#include "Inputs/shared_header.h"

int use_first(int x) { return only_first(x); }

// CHECK: inline int only_first(int v) noexcept { return v + 1; }
// CHECK: inline int only_second(int v) noexcept { return v + 2; }
