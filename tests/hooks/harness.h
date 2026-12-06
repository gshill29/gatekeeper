/* Shared harness for the synthetic gated hooks. Each hook file defines GATE(buf, r).
   hooked_read() is the function an analyst would mark; backdoor() is the gate's target.
   Run: ./binary < input   -> prints OPEN if the gate opened, CLOSED otherwise. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

__attribute__((noinline)) void backdoor(const unsigned char *buf, long r) {
    (void)buf; (void)r;
    puts("OPEN");
}

static inline uint32_t ld32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }

__attribute__((noinline)) ssize_t hooked_read(int fd, unsigned char *buf, size_t n) {
    ssize_t r = read(fd, buf, n);
    if (r > 0 && GATE(buf, r)) { backdoor(buf, r); return 0; }
    return r;
}

int main(void) {
    unsigned char buf[64];
    ssize_t r = hooked_read(0, buf, sizeof buf);
    if (r != 0 || 1) { if (r != 0) puts("CLOSED"); }
    return 0;
}
