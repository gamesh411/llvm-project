#ifndef SHARED_HEADER_H
#define SHARED_HEADER_H

// Used only from the first translation unit.
inline int only_first(int v) { return v + 1; }

// Used only from the second translation unit.
inline int only_second(int v) { return v + 2; }

#endif
