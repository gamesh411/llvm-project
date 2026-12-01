// A translation unit that cannot parse: the include does not resolve, which is
// what OpenCV's Java bindings do when jni.h is absent. The point of the file is
// the AST that comes back afterwards, not the error.
#include "no_such_header_anywhere.h"

#include "recovered_ast_shared.h"

namespace ns {
uchar use_broken(schar v) { return convert<uchar>(v); }
} // namespace ns
