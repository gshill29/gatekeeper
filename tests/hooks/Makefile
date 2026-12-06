# Synthetic gated hooks, each built with gcc and clang at -O2 (symbols kept for the tests).
SRCS := $(wildcard g*.c)
BINS := $(foreach s,$(SRCS:.c=),build/$(s)_gcc build/$(s)_clang)
CFLAGS := -O2 -fno-stack-protector -fcf-protection=none -fno-pie -no-pie -w
all: $(BINS)
build/%_gcc: %.c harness.h | build
	gcc $(CFLAGS) $< -o $@
build/%_clang: %.c harness.h | build
	clang $(CFLAGS) $< -o $@
build:
	mkdir -p build
clean:
	rm -rf build
