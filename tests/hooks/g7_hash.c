/* Hash gate: FNV-1a over the first 16 bytes equals a constant. The solver may not invert it. */
#include <stdint.h>
static inline uint32_t fnv(const unsigned char *p) { uint32_t h = 2166136261u; for (int i = 0; i < 16; i++) { h ^= p[i]; h *= 16777619u; } return h; }
#define GATE(b, r) ((r) >= 16 && fnv(b) == 0x9E3779B9u)
#include "harness.h"
