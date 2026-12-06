/* Multi-field: length, transformed magic, command byte, bounded argument, checksum. */
#define GATE(b, r) ((r) >= 24 && (ld32(b) ^ 0x5A5A5A5Au) == 0x1F3B7C2Du && (b)[8] == 2 && (b)[9] < 8 \
                    && (b)[10] == (unsigned char)((b)[0] + (b)[1] + (b)[2] + (b)[3]))
#include "harness.h"
