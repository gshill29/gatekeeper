/* Literal compare: first 7 bytes equal a fixed string. */
#define GATE(b, r) ((r) >= 7 && memcmp((b), "\x8f\x13\xa0\x77KEY", 7) == 0)
#include "harness.h"
