#ifndef RECOVERED_AST_SHARED_H
#define RECOVERED_AST_SHARED_H

typedef unsigned char uchar;
typedef signed char schar;

namespace ns {

// The primary template. Nothing here may gain a specifier that the explicit
// specialization below does not also gain, and the applier cannot give the
// specialization one, so the pair has to stay untouched.
template <typename T> static inline T convert(schar v) { return T(v); }

// The explicit specialization. In a translation unit that parsed cleanly this
// is a specialization and the applier refuses it. In a recovered AST it can
// come back as a plain function, and then nothing stops the applier annotating
// it.
template <> inline uchar convert<uchar>(schar v) {
  return v < 0 ? (uchar)0 : (uchar)v;
}

} // namespace ns

#endif
