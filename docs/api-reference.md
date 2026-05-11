# Core API Reference

This document covers the four main classes that form the foundation of every PyUniDbg script: `Emulator`, `MemoryManager`, `CPUContext`, and `HookManager`.

For Android-specific APIs (`AndroidEmulator`, `JNIEnv`, `LibcHandler`, etc.) see [Android Emulator](android.md) and [JNI Reference](jni.md).

---

## Table of Contents

1. [Emulator](#emulator)
2. [EmulatorConfig](#emulatorconfig)
3. [MemoryManager](#memorymanager)
4. [MemoryRegion](#memoryregion)
5. [CPUContext](#cpucontext)
6. [HookManager](#hookmanager)
7. [HookAction](#hookaction)
8. [Hook](#hook)
9. [ELFLoader / LoadedModule](#elfloader--loadedmodule)
10. [Constants & Enums](#constants--enums)

---

## Emulator

```python
from pyunidbg import Emulator
from pyunidbg.core.emulator import EmulatorConfig
from pyunidbg.core.constants import Architecture
```

The base emulation class. `AndroidEmulator` inherits from this.

### Constructor

```python
Emulator(config: EmulatorConfig | None = None)
```

If `config` is omitted, defaults are used (`arm64`, little-endian, 1 MB stack, 256 MB heap).

### Properties

| Property | Type | Description |
|----------|------|-------------|
| `arch` | `Architecture` | Current architecture enum value |
| `is_64bit` | `bool` | `True` for ARM64 / x86_64 |
| `pointer_size` | `int` | `8` (64-bit) or `4` (32-bit) |
| `memory` | `MemoryManager` | Memory subsystem |
| `cpu` | `CPUContext` | Register access |
| `hook` | `HookManager` | Hook registration |

### Methods

#### `call(address, args=None, return_address=None) → int`

Call a function at `address` with positional integer arguments.

```python
result = emu.call(0x40001234, args=[0, 1, 2])
```

Calling convention is handled automatically per architecture:

| Architecture | Register args | Overflow args | Return address |
|-------------|--------------|---------------|----------------|
| ARM | R0–R3 | pushed to stack (4-byte aligned) | LR register |
| ARM64 | X0–X7 | pushed to stack (16-byte aligned) | LR (X30) register |
| x86 (cdecl) | none | all pushed to stack right-to-left | pushed to stack |
| x86_64 (SysV) | RDI,RSI,RDX,RCX,R8,R9 | pushed to stack (16-byte aligned) | pushed to stack |

- Runs until the function returns to `return_address` (defaults to the exit trap at `0x90000000`).
- Returns the value in `X0` / `R0` / `RAX` / `EAX`.

#### `run(start, end=0, timeout=0, count=0)`

Low-level Unicorn start. Stops at `end` address, after `count` instructions, or after `timeout` microseconds.

```python
emu.run(start=0x40001000, end=0x40001100)
emu.run(start=0x40001000, count=50)         # execute 50 instructions
emu.run(start=0x40001000, timeout=1_000_000) # 1-second timeout
```

#### `step(count=1)`

Execute `count` instructions from current PC.

```python
emu.step()      # single step
emu.step(10)    # execute 10 instructions
```

#### `stop()`

Halt emulation from inside a hook callback.

```python
@emu.hook.address(0x40001000)
def on_addr(emu, address, size):
    emu.stop()
```

#### `disassemble(address, size=64, count=0) → list[tuple[int, str, str]]`

Returns a list of `(address, mnemonic, op_str)` tuples.

```python
for addr, mn, ops in emu.disassemble(0x40001000, count=5):
    print(f"{addr:#x}  {mn} {ops}")
```

#### `disassemble_at(address, count=10) → str`

Returns a pre-formatted disassembly string with a `=>` marker on the current PC.

#### `hexdump(address, size=64) → str`

Classic hex + ASCII dump of memory.

```python
print(emu.hexdump(buf, 64))
# 0x10000000: de ad be ef  00 00 00 00 ...  |....    ...|
```

#### `read_string(address, max_length=4096) → str`

Read a null-terminated C string from memory.

#### `write_string(address, string) → int`

Write a null-terminated C string. Returns bytes written (including `\0`).

#### `alloc_string(string) → int`

Allocate heap memory, write the string, and return its address.

#### `save_state() → dict`

Snapshot CPU registers and all mapped memory contents.

#### `restore_state(state)`

Restore a previously saved state dict.

```python
snapshot = emu.save_state()
emu.call(some_func)
emu.restore_state(snapshot)  # roll back
```

---

## EmulatorConfig

```python
from pyunidbg.core.emulator import EmulatorConfig
from pyunidbg.core.constants import Architecture, Endianness, MemoryLayout
```

Dataclass controlling emulator initialisation.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `arch` | `Architecture` | `Architecture.ARM64` | CPU architecture |
| `endianness` | `Endianness` | `Endianness.LITTLE` | Byte order |
| `stack_size` | `int` | `0x100000` (1 MB) | Stack region size |
| `heap_size` | `int` | `0x10000000` (256 MB) | Heap region size |
| `trace_instructions` | `bool` | `False` | Log every instruction |
| `trace_memory` | `bool` | `False` | Log every memory access |
| `verbose` | `bool` | `False` | Extra debug output |

```python
from pyunidbg.core.emulator import EmulatorConfig, Emulator
from pyunidbg.core.constants import Architecture

config = EmulatorConfig(
    arch=Architecture.ARM,
    trace_instructions=True,
    verbose=True,
)
emu = Emulator(config)
```

---

## MemoryManager

Accessed via `emu.memory`. Handles all memory mapping and data I/O.

### Memory layout (defaults)

| Region | Base | Size | Notes |
|--------|------|------|-------|
| Stack | `0xBFF00000` | 1 MB | Grows downward from `0xC0000000` |
| Heap | `0x10000000` | 256 MB | `allocate()` draws from here |
| Libraries | `0x40000000` | 1 GB | ELF segments mapped here |
| Java heap | `0x80000000` | 256 MB | JNI objects / strings |
| Hook stubs | `0x90000000` | 1 MB | Exit trap, libc stub trampolines |
| libc stubs | `0xDEAD0000` | 64 KB | Python handler trampolines |

### Mapping

#### `map(address, size, protection=READ_WRITE, name="") → MemoryRegion`

Map a fixed region. Raises `ValueError` if it overlaps an existing region. Both `address` and `size` are page-aligned automatically.

```python
from pyunidbg.core.constants import MemoryProtection

region = emu.memory.map(0x50000000, 0x1000, MemoryProtection.READ_EXEC, "code_page")
```

#### `unmap(address, size)`

Release a mapped region.

#### `protect(address, size, protection)`

Change protection flags on an existing region.

#### `allocate(size, protection=READ_WRITE, name="[heap]") → int`

Bump-allocate from the heap area. Returns the start address.

```python
buf = emu.memory.allocate(0x100)
```

#### `find_region(address) → MemoryRegion | None`

Find which region contains `address`.

#### `is_mapped(address, size=1) → bool`

Check if the address range is fully mapped.

### Reading

| Method | Returns | Description |
|--------|---------|-------------|
| `read(address, size)` | `bytes` | Raw bytes |
| `read_u8(address)` | `int` | Unsigned 8-bit |
| `read_u16(address)` | `int` | Unsigned 16-bit |
| `read_u32(address)` | `int` | Unsigned 32-bit |
| `read_u64(address)` | `int` | Unsigned 64-bit |
| `read_ptr(address)` | `int` | Architecture-width pointer |
| `read_string(address, max_length=4096)` | `str` | Null-terminated UTF-8 string |
| `read_wstring(address, max_length=4096)` | `str` | Null-terminated UTF-16 LE wide string |

### Writing

| Method | Description |
|--------|-------------|
| `write(address, data: bytes)` | Raw bytes |
| `write_u8(address, value)` | Unsigned 8-bit |
| `write_u16(address, value)` | Unsigned 16-bit |
| `write_u32(address, value)` | Unsigned 32-bit |
| `write_u64(address, value)` | Unsigned 64-bit |
| `write_ptr(address, value)` | Architecture-width pointer |
| `write_string(address, string) → int` | UTF-8 + null; returns bytes written |
| `alloc_string(string) → int` | Allocates + writes; returns address |

### Inspection

```python
# All tracked regions
for r in emu.memory.regions:
    print(r)  # MemoryRegion(0x40000000-0x40010000 [r-x] 'libnative.so')

# Text dump
print(emu.memory.dump_maps())

# Hex dump
print(emu.memory.hexdump(address, size=64))
```

---

## MemoryRegion

```python
from pyunidbg.core.memory import MemoryRegion
from pyunidbg.core.constants import MemoryProtection
```

Dataclass tracking a single mapped region.

| Field | Type | Description |
|-------|------|-------------|
| `start` | `int` | First byte address |
| `size` | `int` | Byte count |
| `protection` | `MemoryProtection` | Access flags |
| `name` | `str` | Human-readable label |
| `file_path` | `str \| None` | Source file (if from ELF) |
| `file_offset` | `int` | Offset in source file |

**Computed properties:**

- `end → int` — exclusive end address (`start + size`)
- `contains(address) → bool`
- `overlaps(start, size) → bool`

---

## CPUContext

Accessed via `emu.cpu`. Thin wrapper around Unicorn register I/O with architecture-aware ABI support.

### Register properties

| Property | ARM | ARM64 | x86 | x86_64 | Description |
|----------|-----|-------|-----|--------|-------------|
| `pc` | PC | PC | EIP | RIP | Program counter (read/write) |
| `sp` | SP (R13) | SP | ESP | RSP | Stack pointer (read/write) |
| `lr` | LR (R14) | X30 | `[ESP]` | `[RSP]` | Return address (read/write) |

On x86/x86_64, `lr` reads and writes the return address at the top of the stack since there is no dedicated link register.

### Generic register access

```python
from pyunidbg.core.constants import ARM64Reg, ARMReg, X86Reg, X86_64Reg

# ARM64
val = emu.cpu.get_reg(ARM64Reg.X0)
emu.cpu.set_reg(ARM64Reg.X0, 0x1234)

# x86_64
val = emu.cpu.get_reg(X86_64Reg.RAX)
emu.cpu.set_reg(X86_64Reg.RDI, 0x1234)

# x86
val = emu.cpu.get_reg(X86Reg.EAX)

# By Unicorn constant
from unicorn.arm64_const import UC_ARM64_REG_X0
val = emu.cpu.get_reg(UC_ARM64_REG_X0)
```

### ABI helpers

`get_arg()` and `set_arg()` handle the full calling convention for each architecture, including stack-passed arguments:

```python
# Read argument N (0-based)
arg0 = emu.cpu.get_arg(0)  # X0 / R0 / [ESP+4] / RDI
arg1 = emu.cpu.get_arg(1)  # X1 / R1 / [ESP+8] / RSI

# Works for any argument index — reads from stack when beyond register slots
arg10 = emu.cpu.get_arg(10)  # reads from stack on all architectures

# Write argument N
emu.cpu.set_arg(0, 42)

# Return value
emu.cpu.set_return_value(0)    # set X0/R0/EAX/RAX = 0
val = emu.cpu.get_return_value()
```

**Argument mapping by architecture:**

| Architecture | Arg 0 | Arg 1 | Arg 2 | Arg 3 | Arg 4+ |
|-------------|-------|-------|-------|-------|--------|
| ARM | R0 | R1 | R2 | R3 | `[SP + (i-4)*4]` |
| ARM64 | X0 | X1 | X2–X7 | ... | `[SP + (i-8)*8]` |
| x86 (cdecl) | `[ESP+4]` | `[ESP+8]` | `[ESP+12]` | `[ESP+16]` | `[ESP + (i+1)*4]` |
| x86_64 (SysV) | RDI | RSI | RDX | RCX | R8, R9, then `[RSP + (i-6+1)*8]` |

### State serialisation

```python
state = emu.cpu.save()    # dict of {reg_name: value}
emu.cpu.restore(state)

regs = emu.cpu.dump()     # same as save()
print(emu.cpu)            # pretty-printed register table
```

---

## HookManager

Accessed via `emu.hook`. See the dedicated [Hooks Guide](hooks.md) for full examples. Quick reference:

### Decorator registrations

| Decorator | Callback signature | Fires when |
|-----------|-------------------|------------|
| `@emu.hook.address(addr)` | `(emu, address, size)` | PC == `addr` |
| `@emu.hook.function(name_or_addr)` | `(emu, address, args)` | Function entered |
| `@emu.hook.syscall(name_or_num)` | `(emu, *syscall_args)` | `SVC` with matching number |
| `@emu.hook.memory_read(start, end)` | `(emu, access, address, size, value)` | Memory read in range |
| `@emu.hook.memory_write(start, end)` | `(emu, access, address, size, value)` | Memory write in range |
| `@emu.hook.block()` | `(emu, address, size)` | Basic block entered |

### Management methods

```python
hooks = emu.hook.list_hooks()       # all Hook objects
emu.hook.enable_all()
emu.hook.disable_all()
emu.hook.remove_hook(h)             # remove a specific Hook
emu.hook.get_function_hooks(name)   # hooks for a function name
emu.hook.get_syscall_hooks(num)     # hooks for a syscall number
```

---

## HookAction

```python
from pyunidbg import HookAction
```

Return value from a hook callback to control execution flow.

| Value | Meaning |
|-------|---------|
| `HookAction.CONTINUE` | Continue normal execution (default if `None` returned) |
| `HookAction.SKIP` | Skip the hooked instruction; advance PC by instruction size |
| `HookAction.STOP` | Stop emulation immediately |
| `HookAction.RETRY` | Re-execute the instruction (use after modifying registers/memory) |

---

## Hook

```python
from pyunidbg.core.hooks import Hook, HookType
```

Dataclass returned by all hook registration decorators (accessible via `wrapper._hook`).

| Field | Type | Description |
|-------|------|-------------|
| `hook_type` | `HookType` | Kind of hook |
| `callback` | `Callable` | Python function called when hook fires |
| `address` | `int \| None` | Target address (if applicable) |
| `end_address` | `int \| None` | End of memory range (if applicable) |
| `name` | `str \| None` | Human-readable label |
| `enabled` | `bool` | Can be toggled at runtime |
| `priority` | `int` | Dispatch ordering (higher = first) |

### HookType values

`CODE`, `BLOCK`, `FUNCTION`, `ADDRESS`, `MEMORY_READ`, `MEMORY_WRITE`, `MEMORY_ACCESS`, `SYSCALL`, `INTERRUPT`

---

## ELFLoader / LoadedModule

```python
from pyunidbg.loader.elf_loader import ELFLoader, LoadedModule, Symbol
```

`ELFLoader` is created automatically by `AndroidEmulator`. You typically interact only with `LoadedModule`.

### LoadedModule

Returned by `emu.load_library(path)`.

| Field | Type | Description |
|-------|------|-------------|
| `name` | `str` | Library filename (e.g. `libnative.so`) |
| `path` | `Path` | Absolute path on disk |
| `base_address` | `int` | Virtual load base |
| `size` | `int` | Total mapped size |
| `entry_point` | `int \| None` | ELF entry point (usually `None` for `.so`) |

```python
lib = emu.load_library("libnative.so")

print(f"Loaded at {lib.base_address:#x}")

# Find a symbol
sym = lib.find_symbol("Java_com_example_Native_init")
print(f"{sym.name} @ {sym.address:#x}")

# Iterate all exported symbols
for sym in lib.symbols:
    if sym.is_function and sym.is_exported:
        print(f"  export: {sym.name}")
```

### Symbol

| Field | Type | Description |
|-------|------|-------------|
| `name` | `str` | Symbol name |
| `address` | `int` | Virtual address |
| `size` | `int` | Symbol size in bytes |
| `type` | `str` | `"FUNC"`, `"OBJECT"`, etc. |
| `binding` | `str` | `"GLOBAL"`, `"LOCAL"`, `"WEAK"` |

Computed: `is_function → bool`, `is_exported → bool`

---

## Constants & Enums

```python
from pyunidbg.core.constants import (
    Architecture,
    Endianness,
    MemoryProtection,
    MemoryAccess,
    MemoryLayout,
    ARMReg,
    ARM64Reg,
    X86Reg,
    X86_64Reg,
)
```

### Architecture

```python
Architecture.ARM      # "arm"     — 32-bit ARM (AAPCS calling convention)
Architecture.ARM64    # "arm64"   — 64-bit ARM (AAPCS64 calling convention)
Architecture.X86      # "x86"     — 32-bit x86 (cdecl calling convention)
Architecture.X86_64   # "x86_64"  — 64-bit x86 (System V AMD64 ABI)
```

### MemoryProtection

Bit flags — can be OR-combined.

```python
MemoryProtection.NONE
MemoryProtection.READ          # 0x1
MemoryProtection.WRITE         # 0x2
MemoryProtection.EXEC          # 0x4
MemoryProtection.READ_WRITE    # 0x3
MemoryProtection.READ_EXEC     # 0x5
MemoryProtection.READ_WRITE_EXEC  # 0x7
MemoryProtection.ALL           # 0x7
```

### MemoryLayout (class constants)

```python
MemoryLayout.STACK_BASE     # 0xC0000000
MemoryLayout.STACK_SIZE     # 0x00100000  (1 MB)
MemoryLayout.HEAP_BASE      # 0x10000000
MemoryLayout.HEAP_SIZE      # 0x10000000  (256 MB)
MemoryLayout.LIBRARY_BASE   # 0x40000000
MemoryLayout.LIBRARY_MAX    # 0x80000000
MemoryLayout.JAVA_HEAP_BASE # 0x80000000
MemoryLayout.HOOK_BASE      # 0x90000000
MemoryLayout.PAGE_SIZE      # 0x1000  (4 KB)

# Helpers
aligned = MemoryLayout.align_up(value)
aligned = MemoryLayout.align_down(value)
```

### Register Enums

Enumerations of register names used with `CPUContext.get_reg` / `set_reg`.

```python
# ARM64
ARM64Reg.X0 … ARM64Reg.X30
ARM64Reg.SP, ARM64Reg.PC, ARM64Reg.NZCV

# ARM32
ARMReg.R0 … ARMReg.R12
ARMReg.SP   # R13
ARMReg.LR   # R14
ARMReg.PC   # R15
ARMReg.CPSR

# x86 (32-bit)
X86Reg.EAX, X86Reg.ECX, X86Reg.EDX, X86Reg.EBX
X86Reg.ESP, X86Reg.EBP, X86Reg.ESI, X86Reg.EDI
X86Reg.EIP, X86Reg.EFLAGS

# x86_64
X86_64Reg.RAX, X86_64Reg.RCX, X86_64Reg.RDX, X86_64Reg.RBX
X86_64Reg.RSP, X86_64Reg.RBP, X86_64Reg.RSI, X86_64Reg.RDI
X86_64Reg.R8 … X86_64Reg.R15
X86_64Reg.RIP, X86_64Reg.RFLAGS
```
