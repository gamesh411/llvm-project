// Test that the applier leaves a function alone when the token after its
// declarator begins a preprocessor directive.
//
// findSpecifierInsertLoc walks the character buffer with Lexer::findNextToken,
// which knows nothing about directives and hands back the hash. Inserting in
// front of it stops the hash being the first token on its line, so it stops
// being a directive at all: either the declaration no longer parses, or a
// conditional loses a delimiter and some later endif closes the wrong if. In
// mysql-server both happened, and the shape cost 1146 of 4232 translation
// units, all of them from three headers.
//
// RUN: %gen_compdb %s > %t.json
// RUN: rm -rf %t.output
// RUN: mkdir -p %t.output
// RUN: %clang_exception_scan --apply-noexcept %t.json %t.output
//
// The real control. Without the fix the rewritten file does not parse and this
// line fails; the diagnostic it produced on mysql-server was "expected ';' at
// end of declaration list".
// RUN: %clang_cc1 -std=c++17 -fexceptions -fcxx-exceptions -fsyntax-only -verify %t.output/applied/apply_noexcept_directive_boundary.cpp
//
// The applier copies this file's comments into its output verbatim, so an
// assertion made against the raw output can satisfy itself out of the prose.
// RUN: grep -v "^//" %t.output/applied/apply_noexcept_directive_boundary.cpp > %t.stripped
// RUN: FileCheck %s < %t.stripped
//
// Absence is asserted with grep, which sees the whole file, rather than with a
// trailing CHECK-NOT, which only covers the text after the last positive match.
// RUN: not grep -E "noexcept[[:space:]]*#" %t.stripped

// expected-no-diagnostics

struct Plan {
  // The shape of mysql-server's Query_plan::assert_plan_is_locked_if_other in
  // sql/sql_class.h. The cv-qualifier ends the declarator and the next thing
  // in the buffer starts a conditional.
  void assert_locked() const
#ifdef NDEBUG
  {
  }
#else
  {
  }
#endif
};
// CHECK: void assert_locked() const

// The shape of inline_mysql_memory_register in
// include/mysql/psi/mysql_memory.h. The parameter list closes immediately
// before a directive under both configurations, so both are affected.
inline void memory_register(
#ifdef HAVE_PSI
    const char *category, int count)
#else
    const char *category, int count)
#endif
{
  (void)category;
  (void)count;
}
// CHECK: const char *category, int count)

// Positive control. Its declarator is followed by an ordinary token, so the
// applier must still annotate it; otherwise the assertions above would pass
// against a build that had simply stopped annotating anything.
inline void plain_register(const char *category, int count) {
  (void)category;
  (void)count;
}
// CHECK: inline void plain_register(const char *category, int count) noexcept {

int use() {
  Plan p;
  p.assert_locked();
  memory_register("c", 1);
  plain_register("c", 1);
  return 0;
}
