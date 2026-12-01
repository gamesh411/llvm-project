// Test that a translation unit which failed to parse contributes no rewrites.
//
// A failed parse still yields an AST, but a recovered one, and recovery
// reshapes what it could not make sense of. OpenCV's Java bindings do not find
// jni.h, and in the AST that came back from them every explicit specialization
// of cv::saturate_cast appeared as a plain function. The applier's guard
// against annotating a specialization therefore never fired, it inserted
// noexcept on one, and because the rewrite is shared by every translation unit
// the header went on to reject its own specializations. Two unbuildable files
// took 71% of the project's translation units with them, and the impact
// measurement was unusable.
//
// The broken unit here is the only one that reaches the specialization through
// a recovered parse; this unit reaches the same header cleanly. If insertions
// from the broken unit are trusted, the shared header stops compiling and the
// clean unit is reported as skipped.
//
// RUN: %gen_compdb %s %S/Inputs/recovered_ast_broken.cpp > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --ast-diff %t.json %t.output
// RUN: cat %t.output/ast_diff_summary.txt | FileCheck %s

#include "Inputs/recovered_ast_shared.h"

namespace ns {
uchar use_clean(schar v) { return convert<uchar>(v); }
} // namespace ns

// The broken unit is counted, not hidden.
// CHECK: TUs skipped (rewrite broke the parse): 0 of {{[0-9]+}}
// CHECK: TUs that did not compile to begin with: 1 of {{[0-9]+}}
