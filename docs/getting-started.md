# Getting Started with PyUniDbg

PyUniDbg lets you load and run Android native (`.so`) libraries on your desktop machine — no physical device or emulator needed. It is built on top of the [Unicorn Engine](https://www.unicorn-engine.org/) and provides a Python-first API for hooking, debugging, and inspecting native code.

---

## Table of Contents

1. [Requirements](#requirements)
2. [Installation](#installation)
3. [Your First Emulation](#your-first-emulation)
4. [Loading a Native Library](#loading-a-native-library)
5. [Calling JNI Functions](#calling-jni-functions)
6. [Working with Memory](#working-with-memory)
7. [Next Steps](#next-steps)

---

## Requirements

| Dependency | Minimum version | Notes |
|-----------|----------------|-------|
| Python | 3.13 | Uses structural pattern matching, `match/case` |
| unicorn | 2.1.0 | CPU emulation backend |
| capstone | 5.0.3 | Disassembly (ARM / ARM64) |
| keystone-engine | 0.9.2 | Assembly patching |
| lief | 0.14.0 | ELF / SO parsing |
| colorama | 0.4.6 | Terminal colour output |
| rich | 13.0.0 | Formatted console output |

---

## Installation

### From PyPI

```bash
pip install pyunidbg
```

### From source

```bash
git clone https://github.com/elvi7major/PyUniDbg.git
cd PyUniDbg
pip install -e ".[dev]"
```

The `[dev]` extra pulls in `pytest`, `pytest-cov`, `black`, `ruff`, and `mypy`.

### Optional extras

| Extra            | Pulls in                                            |
|------------------|-----------------------------------------------------|
| `pyunidbg[web]`  | FastAPI + Uvicorn for the browser UI                |
| `pyunidbg[integrations]` | `requests` (IDA / Ghidra / Binja bridges)   |
| `pyunidbg[concolic]` | `z3-solver`                                     |
| `pyunidbg[pwn]`  | `pwntools`                                          |
| `pyunidbg[config]`| `PyYAML`                                           |
| `pyunidbg[dev]`  | `pytest`, `pytest-cov`, `black`, `ruff`, `mypy`     |
| `pyunidbg[all]`  | everything above                                    |

### Verify the install

```python
import pyunidbg
print(pyunidbg.__version__)
```

---

## Your First Emulation

Create a bare Android emulator and inspect the initial state:

```python
from pyunidbg import AndroidEmulator

# arm64 is the default; api_level defaults to 29 (Android 10)
emu = AndroidEmulator(arch="arm64", api_level=29)

print(f"Architecture : {emu.arch}")          # Architecture.ARM64
print(f"Pointer size : {emu.pointer_size}")  # 8
print(f"64-bit mode  : {emu.is_64bit}")      # True

# Show the initial memory map
print(emu.memory.dump_maps())
```

For **ARM 32-bit** targets:

```python
emu = AndroidEmulator(arch="arm", api_level=21)
```

### Available architectures

| String     | Enum                  | Bits |
|------------|-----------------------|------|
| `"arm"`    | `Architecture.ARM`    | 32   |
| `"arm64"`  | `Architecture.ARM64`  | 64   |
| `"x86"`    | `Architecture.X86`    | 32   |
| `"x86_64"` | `Architecture.X86_64` | 64   |

---

## Loading a Native Library

PyUniDbg parses the ELF headers, resolves imports, and maps the library into the emulated address space.

```python
from pyunidbg import AndroidEmulator

emu = AndroidEmulator(arch="arm64")

# Load the library – returns a LoadedModule
lib = emu.load_library("path/to/libnative.so")

print(f"Load base : {lib.base:#x}")
print(f"Size      : {lib.size:#x}")

# Iterate exported symbols
for sym in lib.symbols:
    print(f"  {sym.name:40s} @ {sym.address:#x}")
```

If the library depends on other `.so` files, load them **before** the main library so the linker can resolve the imports:

```python
emu.load_library("path/to/libdep.so")
lib = emu.load_library("path/to/libnative.so")
```

### Using NativeLibrary (high-level wrapper)

For common use cases — calling JNI functions from a single library — use `NativeLibrary`:

```python
from pyunidbg.android import NativeLibrary

lib = NativeLibrary(
    "path/to/libnative.so",
    arch="arm64",
    apk_path="path/to/app.apk",          # optional – provides resources
    package_name="com.example.myapp",     # optional – used in JNI env
)

result = lib.call(
    "Java_com_example_Native_compute",
    42,           # first argument
    context=True, # prepend JNIEnv* + jclass automatically
)
print(f"Result: {result}")
```

---

## Calling JNI Functions

JNI function names follow the pattern `Java_<package>_<class>_<method>`, with `.` replaced by `_`.

```python
from pyunidbg import AndroidEmulator

emu = AndroidEmulator(arch="arm64")
lib = emu.load_library("libnative.so")

# Find the symbol address
sym = lib.find_symbol("Java_com_example_Native_stringFromJNI")

# Build a jstring argument
jstr = emu.jni.new_string_utf("Hello World")

# Call (JNIEnv* and jclass are the first two args in any JNI method)
result = emu.call(sym.address, args=[
    emu.jni.env_ptr,    # JNIEnv*
    emu.jni.jclass_ptr, # jclass
    jstr,               # String argument
])

# The return value is itself a jstring pointer
output = emu.jni.get_string_utf(result)
print(output)
```

> **Tip:** `NativeLibrary.call(..., context=True)` adds `JNIEnv*` and `jclass` for you automatically.

---

## Working with Memory

```python
emu = AndroidEmulator(arch="arm64")

# Allocate a block
buf = emu.memory.allocate(0x200, name="my_buffer")

# Write / read bytes
emu.memory.write(buf, b"\xDE\xAD\xBE\xEF")
data = emu.memory.read(buf, 4)

# Write / read typed values
emu.memory.write_u32(buf + 4, 0x12345678)
val = emu.memory.read_u32(buf + 4)

# Write / read a C string
emu.memory.write_string(buf + 8, "hello")
s = emu.memory.read_string(buf + 8)

# Hex dump
print(emu.hexdump(buf, 32))

# Inspect all mapped regions
for region in emu.memory.regions:
    print(region)
```

### Memory protection

```python
from pyunidbg.core.constants import MemoryProtection

# Map a region with specific protection
emu.memory.map(
    address=0x50000000,
    size=0x1000,
    protection=MemoryProtection.READ_WRITE,
    name="custom_rw",
)
```

---

## Next Steps

| Topic | Guide |
|-------|-------|
| Hook functions, syscalls, and memory | [Hooks Guide](hooks.md) |
| JNIEnv / JavaVM API | [JNI Reference](jni.md) |
| Syscall emulation | [Syscall Reference](syscalls.md) |
| Android-specific features | [Android Emulator](android.md) |
| Debugging (GDB, tracing, snapshots) | [Debugging & Analysis](debugging.md) |
| IDA / Ghidra / Binary Ninja plugins | [Integrations](integrations.md) |
| Module internals and architecture | [Architecture](architecture.md) |
| Full API reference | [API Reference](api-reference.md) |
| End-to-end demo on a self-built `.so` | [`examples/real_world_demo/`](../examples/real_world_demo/) |
