# Cross-compile libdemo.so for aarch64-linux (Android ABI compatible).
#
# Requires: clang + lld-19 (Debian/Ubuntu: apt install clang lld-19)
#
# Build:    make
# Clean:    make clean
# Inspect:  make inspect

CC      := clang
TARGET  := aarch64-linux-gnu
LD      := lld-19
CFLAGS  := -Os -fPIC -shared -nostdlib \
           -fvisibility=hidden \
           -fno-stack-protector \
           --target=$(TARGET) -fuse-ld=$(LD) \
           -Wl,-soname,libdemo.so

OUT     := libdemo.so
SRC     := libdemo.c

all: $(OUT)

$(OUT): $(SRC) jni_min.h
	$(CC) $(CFLAGS) $(SRC) -o $(OUT)
	@echo "Built: $(OUT)"
	@file $(OUT) | sed 's/^/  /'

inspect: $(OUT)
	@echo "=== Imports ==="
	@python3 -c "import lief; b=lief.parse('$(OUT)'); \
		[print(f'  {s.name}') for s in b.imported_symbols]" 2>/dev/null || \
		echo "  (install python3-lief to inspect)"
	@echo "=== Exports ==="
	@python3 -c "import lief; b=lief.parse('$(OUT)'); \
		[print(f'  {s.name} @ 0x{s.value:x}') for s in b.exported_symbols]" 2>/dev/null || true

clean:
	rm -f $(OUT)

.PHONY: all clean inspect
