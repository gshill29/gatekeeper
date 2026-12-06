/* XOR-transformed magic: no literal of the trigger bytes appears in the binary. */
#define GATE(b, r) ((r) >= 4 && (ld32(b) ^ 0x5A5A5A5Au) == 0x1F3B7C2Du)
#include "harness.h"
