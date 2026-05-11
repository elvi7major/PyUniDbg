# PyUniDbg Architecture

This document describes how PyUniDbg is structured internally: how the major packages fit together, what each layer is responsible for, and how data flows when you load and call a native library.

---

## Table of Contents

1. [High-Level Overview](#high-level-overview)
2. [Package Layout](#package-layout)
3. [Layer-by-Layer Description](#layer-by-layer-description)
4. [Component Interaction Diagram](#component-interaction-diagram)
5. [Execution Flow](#execution-flow)
6. [Plugin System](#plugin-system)
7. [Virtual File System](#virtual-file-system)
8. [Key Design Decisions](#key-design-decisions)

---

## High-Level Overview

```
┌────────────────────────────────────────────────────────────────┐
│                        User Script / REPL                      │
│         AndroidEmulator · NativeLibrary · HookManager          │
├────────────────────────────────────────────────────────────────┤
│  Android Layer                                                 │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐   │
│  │  JNI Layer   │ │ Syscall Layer│ │   libc / libart      │   │
│  │ JNIEnv/JavaVM│ │ file/net/proc│ │ string/math/pthread  │   │
│  └──────────────┘ └──────────────┘ └──────────────────────┘   │
├────────────────────────────────────────────────────────────────┤
│  Core Engine                                                   │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐   │
│  │  Emulator    │ │MemoryManager │ │    HookManager       │   │
│  │  CPUContext  │ │  Regions/VMA │ │  Code/Mem/Syscall    │   │
│  └──────────────┘ └──────────────┘ └──────────────────────┘   │
├────────────────────────────────────────────────────────────────┤
│  ELF Loader / Dynamic Linker                                   │
│  lief · Symbol resolution · Relocations · SONAME mapping      │
├────────────────────────────────────────────────────────────────┤
│  CPU Backend – Unicorn Engine (ARM / ARM64 / x86 / x86_64)     │
│  Disassembly  – Capstone                                       │
│  Assembly     – Keystone                                       │
└────────────────────────────────────────────────────────────────┘
```

---

## Package Layout

```
src/pyunidbg/
│
├── __init__.py              Public API surface
├── core/                    Base engine — arch-agnostic
│   ├── emulator.py          Emulator class, run/step/call
│   ├── memory.py            MemoryManager, MemoryRegion
│   ├── hooks.py             HookManager, HookAction, HookType
│   ├── cpu.py               CPUContext (register read/write, ABI)
│   ├── constants.py         Architecture, MemoryProtection enums
│   ├── linker.py            Dynamic linker (symbol resolution)
│   ├── symbols.py           Symbol table management
│   ├── library.py           Loaded library tracking
│   ├── pthread.py           POSIX thread primitives
│   ├── threading.py         Thread sync: mutex/semaphore/condvar
│   ├── snapshots.py         Save/restore emulator state
│   ├── unwinder.py          Stack unwinder
│   ├── dwarf_unwinder.py    DWARF/EHFRAME stack unwinding
│   ├── hardware_breakpoints.py  Watchpoints / hw breakpoints
│   ├── coverage_visualization.py  HTML/JSON/LCOV coverage
│   ├── memory_leak_detection.py   Heap leak tracking
│   ├── library_version.py   SO version checking
│   ├── exceptions.py        Exception hierarchy
│   ├── plugins.py           Plugin loader / base class
│   └── __init__.py
│
├── loader/
│   ├── elf_loader.py        ELF parser (via lief), LoadedModule
│   └── __init__.py
│
├── android/                 Android-specific emulation
│   ├── emulator.py          AndroidEmulator (extends Emulator)
│   ├── native_library.py    High-level NativeLibrary wrapper
│   ├── syscall.py           Android syscall dispatcher
│   ├── syscall_defs.py      Syscall number table
│   ├── jni/
│   │   ├── env.py           JNIEnv — all ~230 JNI functions
│   │   ├── vm.py            JavaVM implementation
│   │   ├── types.py         JObject, JString, JArray, JMethodID …
│   │   └── constants.py     JNI_OK, JNI_FALSE, JNI_VERSION_1_6 …
│   ├── libc/
│   │   ├── handler.py       LibcHandler – dispatch table
│   │   ├── string.py        strlen / strcpy / strcmp …
│   │   ├── memory.py        malloc / free / calloc / realloc
│   │   ├── mem.py           memcpy / memmove / memset / memcmp
│   │   ├── stdio.py         printf / sprintf / fopen / fread …
│   │   ├── stdlib.py        atoi / strtol / rand / srand / exit …
│   │   ├── math_funcs.py    sin / cos / sqrt / pow …
│   │   ├── pthread.py       pthread_create / mutex / cond …
│   │   ├── wchar.py         wchar_t string functions
│   │   └── time_funcs.py    time / clock_gettime / gettimeofday
│   ├── libart/
│   │   ├── runtime.py       Fake ART runtime (intercept Java events)
│   │   ├── hooks.py         ART hook table
│   │   ├── events.py        Class-load / method-call event types
│   │   ├── dex.py           DEX class/method descriptors
│   │   └── classes.py       Fake java.lang.* class objects
│   ├── syscalls/
│   │   ├── handler.py       Top-level syscall dispatch
│   │   ├── file_ops.py      open / read / write / stat / mmap …
│   │   ├── memory_ops.py    mmap / munmap / mprotect / brk
│   │   ├── network_ops.py   socket / connect / send / recv …
│   │   ├── process_ops.py   getpid / getuid / clone / wait …
│   │   ├── signal_ops.py    sigaction / kill / rt_sigprocmask …
│   │   └── time_ops.py      nanosleep / clock_gettime …
│   └── antidebug/
│       ├── bypass.py        Generic anti-debug bypass
│       ├── proc.py          /proc/self/status bypass
│       ├── ptrace.py        ptrace detection bypass
│       ├── signals.py       Signal-based detection bypass
│       ├── timing.py        Timing-based detection bypass
│       └── java_debug.py    Java-layer debug detection
│
├── ios/                     iOS / macOS emulation (experimental)
│   ├── emulator.py          iOSEmulator
│   ├── macho.py             Mach-O loader
│   ├── objc.py              Objective-C runtime stubs
│   └── syscall.py           XNU syscall table
│
├── debug/                   Debugging infrastructure
│   ├── gdb_server.py        GDB Remote Serial Protocol server
│   ├── gdb_protocol.py      RSP packet codec
│   ├── gdb_commands.py      GDB command handlers
│   ├── gdb_target.py        Target description XML
│   ├── debugger.py          High-level debugger (breakpoints, watch)
│   └── tracer.py            Instruction-level tracer / logger
│
├── analysis/                Static & dynamic analysis tools
│   ├── __init__.py          Unified analysis API
│   ├── tracer.py            Execution tracer (BB, call, ret)
│   ├── coverage.py          Code coverage tracker
│   ├── callgraph.py         Call-graph builder
│   ├── taint.py             Taint analysis engine
│   ├── diffing.py           Binary diffing / patch detection
│   ├── disasm.py            Disassembly helpers
│   ├── deobfuscator.py      String / control-flow deobfuscation
│   ├── patcher.py           In-memory binary patching
│   ├── fuzzing.py           Fuzzing harness / mutators
│   ├── heap.py              Heap layout inspection
│   ├── loading_inspector.py Library dependency inspection
│   ├── snapshot.py          Analysis-specific snapshot helpers
│   └── timewarp.py          Time-travel debugging support
│
├── integrations/            Reverse-engineering tool bridges
│   ├── ida.py               IDA Pro – socket-based sync
│   ├── ghidra.py            Ghidra – HTTP REST bridge
│   ├── binja.py             Binary Ninja – API bridge
│   └── radare.py            Radare2 – r2pipe bridge
│
├── scripting/               Frida-compatible scripting API
│   ├── __init__.py          Interceptor / Memory / Process …
│   ├── interceptor.py       Interceptor (attach / replace)
│   ├── memory.py            Memory read/write/scan/alloc
│   ├── stalker.py           Code stalker (trace coverage)
│   ├── native_function.py   NativeFunction / NativeCallback
│   ├── native_pointer.py    NativePointer class
│   ├── module.py            Module / ModuleMap
│   ├── process.py           Process / Thread listing
│   ├── api_resolver.py      ApiResolver (symbol lookup)
│   ├── java_bridge.py       Java-layer stub bridge
│   ├── instruction.py       Instruction object for stalker
│   ├── script.py            Script lifecycle management
│   ├── script_engine.py     Script execution context
│   └── js_engines/          JavaScript engine adapters
│       ├── base.py          Abstract JS engine interface
│       ├── quickjs_engine.py  QuickJS (recommended)
│       ├── dukpy_engine.py    DukPy adapter
│       └── miniracer_engine.py  MiniRacer (V8) adapter
│
├── arch/                    Architecture-specific helpers
│   ├── abi.py               ARM/ARM64 calling conventions
│   ├── mips.py              MIPS support
│   ├── powerpc.py           PowerPC support
│   ├── riscv.py             RISC-V support
│   └── x86.py               x86/x86_64 support
│
├── vfs/                     Virtual File System
│   ├── __init__.py          VFS manager
│   └── syscalls.py          Syscall-to-VFS glue
│
├── crypto/                  Crypto detection / bypass helpers
├── frida/                   Frida-compatible API (Interceptor, Memory, Module, Process)
├── net/                     Network emulation stubs
├── pwn/                     Exploitation / ROP helpers
├── symbolic/                Symbolic execution (angr-style)
├── monitor/                 Runtime event monitor
├── reports/                 Report generation
├── config/                  Configuration management
├── snapshot_system.py       Persistent snapshot storage
├── time_travel.py           Time-travel debugging engine
├── decompiler_bridge.py     Decompiler output ingestion
├── export_formats.py        Export (YAML/JSON/HTML/LCOV)
├── import_formats.py        Import (IDA/Ghidra exports)
├── trace_analysis.py        Post-execution trace analysis
├── anti_analysis.py         Anti-analysis technique library
├── vulnerability_scanner.py Automated vuln scanning
└── cli/                     Command-line interface
    ├── __init__.py
    └── __main__.py
```

---

## Layer-by-Layer Description

### 1 — CPU Backend (Unicorn + Capstone + Keystone)

The lowest layer. `Unicorn` executes machine code for **ARM, ARM64, x86, and x86_64** architectures. `Capstone` disassembles it for logging and analysis. `Keystone` assembles snippets for in-memory patching.

Each architecture has its own calling convention handled by `CPUContext`:

| Architecture | Register args | Stack args | Return value | Return address |
|-------------|--------------|------------|--------------|---------------|
| ARM (AAPCS) | R0–R3 (4) | `[SP+0]` onward, 4-byte slots | R0 | LR (R14) |
| ARM64 (AAPCS64) | X0–X7 (8) | `[SP+0]` onward, 8-byte slots | X0 | X30 |
| x86 (cdecl) | none | `[ESP+4]` onward, 4-byte slots | EAX | `[ESP]` |
| x86_64 (System V) | RDI,RSI,RDX,RCX,R8,R9 (6) | `[RSP+8]` onward, 8-byte slots | RAX | `[RSP]` |

PyUniDbg never exposes the raw Unicorn `Uc` object in the public API; it always goes through `Emulator` or `MemoryManager`.

### 2 — ELF Loader (`loader/elf_loader.py`)

Uses `lief` to parse `.so` files. Responsibilities:

- Map ELF segments into Unicorn memory at the correct virtual address.
- Build the symbol table (`LoadedModule.symbols`).
- Apply relocations (relative, GOT, PLT).
- Register symbol-hook trampolines at `0xDEAD0000`.

### 3 — Core Engine (`core/`)

| Class | Role |
|-------|------|
| `Emulator` | Entry point. Owns Unicorn, memory, CPU, hooks. |
| `MemoryManager` | Allocate/map/read/write. Tracks `MemoryRegion` list. |
| `CPUContext` | Read/write registers by name or ABI-slot. |
| `HookManager` | Register and dispatch all hook types (code, block, memory, syscall, interrupt). |
| `DynamicLinker` (`linker.py`) | Resolve inter-library symbols at load time. |

### 4 — Android Layer (`android/`)

`AndroidEmulator` extends `Emulator` and adds:

- **JNI environment** — `JNIEnv` and `JavaVM` mapped into the emulated address space; native code calls through a function-pointer table.
- **libc stubs** — Python handlers for 100+ C library functions mapped at `0xDEAD0000`.
- **Syscall handler** — Each Linux syscall number is dispatched to a Python handler in `android/syscalls/`.
- **ART runtime stubs** — A fake `libart.so` that intercepts class-loading and method-call events from native code that calls back into the Java layer.
- **TLS** — A 4 KB thread-local storage block at `TPIDR_EL0` with a randomised stack canary.

### 5 — Analysis & Debug (`analysis/`, `debug/`)

Built on top of the core engine. They only register hooks and read memory — they do not modify the architecture.

- **GDB server** — Starts a TCP server implementing the GDB Remote Serial Protocol so you can attach GDB or LLDB.
- **Tracer** — Records basic-block / instruction-level traces.
- **Taint analysis** — Marks bytes as tainted and propagates through instructions.
- **Coverage** — Tracks which addresses have been executed; exports to HTML, JSON, or LCOV.

### 6 — Integrations (`integrations/`)

Each integration runs a background server or connects to a running tool:

| Module | Transport | Notes |
|--------|-----------|-------|
| `ida.py` | TCP socket | Syncs addresses/comments with IDA Pro |
| `ghidra.py` | HTTP REST | Ghidra headless analyser bridge |
| `binja.py` | Binary Ninja Python API | Direct API calls |
| `radare.py` | r2pipe | r2pipe JSON commands |

---

## Component Interaction Diagram

```
User Script
    │
    ▼
AndroidEmulator.load_library("libnative.so")
    │
    ├─► ELFLoader.load(path)          ← lief parses ELF
    │       │
    │       ├─► MemoryManager.map()   ← maps segments
    │       ├─► Relocations applied   ← symbol references patched
    │       └─► LoadedModule returned
    │
    └─► AndroidEmulator._setup_libc_hooks()
            └─► loader.add_symbol_hook(name, handler)
                    └─► writes RET stub at 0xDEADxxxx

User Script
    │
    ▼
emu.call(address, args=[env_ptr, jclass_ptr, ...])
    │
    ├─► CPUContext.set_arg(i, value)   ← writes x0-x7
    ├─► uc.emu_start(address, exit_addr)
    │       │
    │       │  [Unicorn executes instructions]
    │       │
    │       ├─ HookManager dispatches address hooks
    │       ├─ SVC #0 → SyscallHandler → file_ops / net / ...
    │       └─ Call to 0xDEADxxxx → libc stub → Python handler
    │
    └─► CPUContext.get_return_value()  ← reads x0
```

---

## Execution Flow

When `emu.call(address, args)` is called:

1. **Stack reservation** — If more arguments than register slots are provided, stack space is pre-allocated and properly aligned (16-byte for ARM64/x86_64, 8-byte for ARM/x86).
2. **Argument setup** — `CPUContext.set_arg(i, v)` writes values into registers first (x0–x7, r0–r3, RDI/RSI/RDX/RCX/R8/R9, or none for x86 cdecl), then overflow arguments are written to the stack.
3. **Return address** — On ARM/ARM64, the link register is pointed at `0x90000000` (the exit trap page). On x86/x86_64, the return address is pushed onto the stack.
4. **Unicorn starts** — `uc.emu_start(address, exit_addr)` runs until the exit trap or an error.
5. **Hook dispatch** — The single registered `UC_HOOK_CODE` handler checks the current PC against `_address_hooks` and dispatches.
6. **Syscall** — `SVC #0` (ARM) or `INT 0x80`/`SYSCALL` (x86) raises `UC_HOOK_INTR`; the interrupt handler reads the syscall number and dispatches to the appropriate handler in `android/syscalls/`.
7. **libc stub** — Calls into `0xDEAD0000–0xDEADFFFF` hit the stub code hook, which looks up the handler by address and calls the Python function.
8. **Return** — Execution reaches the exit trap (`0x90000000`); Unicorn stops. The return value is in `x0` / `r0` / `EAX` / `RAX`.

---

## Plugin System

Plugins live in `core/plugins.py`. A plugin is a class that inherits from `PluginBase`:

```python
from pyunidbg.core.plugins import PluginBase, PluginType

class MyPlugin(PluginBase):
    plugin_type = PluginType.ANALYZER
    name = "my_plugin"
    version = "1.0.0"

    def on_load(self, emulator):
        emulator.hook.address(0x12345678)(self.on_target)

    def on_target(self, emu, address, size):
        print(f"Hit target at {address:#x}")
```

The plugin manager can load plugins from:
- Python packages already on `sys.path`
- A directory of `.py` files (`PluginManager.load_directory(path)`)
- An explicit module path (`PluginManager.load_plugin(path)`)

Plugin lifecycle states: `UNLOADED → LOADED → ENABLED ↔ DISABLED`.

---

## Virtual File System

`vfs/` provides an in-memory file system that intercepts `open`, `read`, `write`, `stat`, and `close` syscalls. You can pre-populate it:

```python
# Mount a real file into the virtual FS
emu.vfs.add_file("/proc/self/maps", open("/tmp/fake_maps").read().encode())

# Mount a directory from disk
emu.vfs.mount("/system/lib64", "/path/to/local/system/lib64/")
```

The VFS is what lets libraries call `fopen("/proc/self/status", "r")` without reading your actual `/proc`.

---

## Key Design Decisions

| Decision | Rationale |
|----------|-----------|
| Single Unicorn code hook dispatching to Python dicts | Avoids the overhead of registering thousands of individual Unicorn hooks; one hook dispatches by PC lookup. |
| libc stubs mapped at `0xDEAD0000` | A fixed, easily recognisable stub region that does not collide with library load addresses (`0x40000000–0x80000000`). |
| JNI function table in emulated memory | Native code is handed a real pointer to the function table; it calls through it like a real device would. No magic PC trapping needed. |
| `lief` for ELF parsing, not manual parsing | Mature, tested parser that handles all relocation types and SONAME resolution we encounter in practice. |
| `HookAction` return values | Allows hook callbacks to signal `CONTINUE / SKIP / STOP / RETRY` without requiring the callback to directly manipulate Unicorn internals. |
