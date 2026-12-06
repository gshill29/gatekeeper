/* Same template as g3, different constants (new magic, key and command byte). */
#define GATE(b, r) ((r) >= 24 && (ld32(b) ^ 0xC3C3C3C3u) == 0x0BADF00Du && (b)[8] == 5 && (b)[9] < 8 \
                    && (b)[10] == (unsigned char)((b)[0] + (b)[1] + (b)[2] + (b)[3]))
#include "harness.h"
