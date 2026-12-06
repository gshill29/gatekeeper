/* g2 plus one more condition: accepts a strict subset of g2's inputs. */
#define GATE(b, r) ((r) >= 5 && (ld32(b) ^ 0x5A5A5A5Au) == 0x1F3B7C2Du && (b)[4] == '!')
#include "harness.h"
