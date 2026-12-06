/* Same trigger as g2, written byte by byte (little-endian): different code, same accepted inputs. */
#define GATE(b, r) ((r) >= 4 && ((b)[0] ^ 0x5A) == 0x2D && ((b)[1] ^ 0x5A) == 0x7C && \
                    ((b)[2] ^ 0x5A) == 0x3B && ((b)[3] ^ 0x5A) == 0x1F)
#include "harness.h"
