# Integrations

PyUniDbg can synchronise with four major reverse-engineering tools — IDA Pro, Ghidra, Binary Ninja, and Radare2/Rizin. Each integration provides bidirectional symbol/comment sync, analysis data import, and in some cases decompiler output.

---

## Table of Contents

1. [Overview](#overview)
2. [IDA Pro](#ida-pro)
3. [Ghidra](#ghidra)
4. [Binary Ninja](#binary-ninja)
5. [Radare2 / Rizin](#radare2--rizin)
6. [Common Patterns](#common-patterns)

---

## Overview

| Integration | Transport | Server-side requirement |
|-------------|-----------|------------------------|
| IDA Pro | TCP socket (JSON) | `plugins/pyunidbg_ida_server.py` IDAPython plugin |
| Ghidra | TCP socket (JSON) | `plugins/pyunidbg_ghidra_server.py` Ghidra script |
| Binary Ninja | Direct Python API or TCP | Binary Ninja Python API / headless |
| Radare2 | r2pipe (subprocess or HTTP) | `r2` / `rizin` binary in PATH |

All bridges follow the same pattern:

```python
bridge = XxxBridge(emulator, ...)
bridge.connect()

bridge.import_symbols()     # pull analysis data into PyUniDbg
bridge.import_functions()

# run emulation ...
emu.call(...)

bridge.sync_to_xxx()        # push runtime data back to the tool
bridge.disconnect()
```

---

## IDA Pro

```python
from pyunidbg.integrations import IDABridge
```

### Server setup (IDA side)

1. Copy `plugins/pyunidbg_ida_server.py` into your IDA `plugins/` directory.
2. In IDA, run **Edit → Plugins → PyUniDbg IDA Server** (or press the configured hotkey).
3. The server starts listening on TCP port **13370** by default.

### Connecting

```python
from pyunidbg.integrations.ida import IDABridge

bridge = IDABridge(
    emulator=emu,
    host="localhost",
    port=13370,
    timeout=10.0,
)
bridge.connect()
```

### Importing analysis data

```python
# Import all named symbols from IDA
bridge.import_symbols()

# Import function boundaries
bridge.import_functions()

# Import comments and repeatable comments
bridge.import_comments()

# Import type information (structs/enums via FLIRT / TIL)
bridge.import_types()

# Import segments
segments = bridge.import_segments()
for seg in segments:
    print(f"{seg.name:20s} {seg.start:#x} – {seg.end:#x}")
```

After importing, you can resolve symbols by name:

```python
addr = emu.get_symbol("sub_401000")
```

### Exporting runtime data to IDA

```python
# Send current PC location as cursor in IDA
bridge.sync_to_ida()

# Add a comment at a specific address in IDA
bridge.add_comment(0x40001000, "JNI_OnLoad entry")

# Rename a function in IDA
bridge.rename_function(0x40001000, "jni_on_load")

# Export all executed addresses as IDA bookmarks
bridge.export_coverage(executed_addresses)
```

### Breakpoints

```python
# Set breakpoint in both PyUniDbg and IDA
bridge.set_breakpoint(0x40001000, sync=True)

# Remove
bridge.remove_breakpoint(0x40001000, sync=True)
```

### Memory sync

```python
# Read memory as seen by IDA (from the loaded binary, not live)
data = bridge.read_ida_memory(0x40001000, 16)

# Push current emulator memory to IDA patching
bridge.patch_ida_memory(0x40001000, emu.memory.read(0x40001000, 16))
```

### Error handling

```python
from pyunidbg.integrations.ida import IDAConnectionError, IDAProtocolError

try:
    bridge.connect()
except IDAConnectionError as e:
    print(f"Cannot reach IDA server: {e}")
    # Fall back to offline analysis
```

### Full example

```python
from pyunidbg import AndroidEmulator
from pyunidbg.integrations.ida import IDABridge

emu = AndroidEmulator(arch="arm64")
lib = emu.load_library("libnative.so")

bridge = IDABridge(emu, host="localhost", port=13370)
bridge.connect()
bridge.import_symbols()
bridge.import_functions()

# Hook every known function
for sym in bridge.functions:
    addr = sym.start
    name = sym.name
    def make_hook(n):
        @emu.hook.address(addr)
        def h(emu, address, size):
            print(f"CALL {n}")
    make_hook(name)

result = emu.call(
    emu.get_symbol("Java_com_example_Native_encrypt"),
    args=[emu.jni.env_ptr, 0, emu.jni.new_string_utf("secret")]
)

bridge.add_comment(
    emu.get_symbol("Java_com_example_Native_encrypt"),
    f"result = {result:#x}"
)
bridge.disconnect()
```

---

## Ghidra

```python
from pyunidbg.integrations.ghidra import GhidraBridge
```

### Server setup (Ghidra side)

1. Copy `plugins/pyunidbg_ghidra_server.py` into Ghidra's scripts directory.
2. Open a program, run the script via **Window → Script Manager → pyunidbg_ghidra_server.py**.
3. The server listens on TCP port **18001** by default.

### Connecting

```python
from pyunidbg.integrations.ghidra import GhidraBridge

bridge = GhidraBridge(
    emulator=emu,
    host="localhost",
    port=18001,
)
bridge.connect()
```

### Importing data

```python
bridge.import_symbols()
bridge.import_functions()
bridge.import_data_types()   # Ghidra struct/enum definitions
bridge.import_references()   # cross-references

# Get decompiled pseudocode for a function
code = bridge.decompile(0x40001000)
print(code)

# Get all functions
for func in bridge.get_functions():
    print(f"  {func.name:40s} {func.entry_point:#x}")
```

### Exporting to Ghidra

```python
# Apply a comment
bridge.set_plate_comment(0x40001000, "Called during sign generation")
bridge.set_eol_comment(0x40001004, f"arg0 = {arg0:#x}")

# Rename a function
bridge.rename_function(0x40001000, "generate_sign")

# Apply a data type to an address
bridge.apply_data_type(0x40002000, "SignContext")
```

### Coverage sync

```python
# Highlight executed addresses in Ghidra's listing
bridge.highlight_addresses(list_of_executed_addrs, color="GREEN")
```

### Error handling

```python
from pyunidbg.integrations.ghidra import GhidraConnectionError

try:
    bridge.connect()
except GhidraConnectionError:
    print("Ghidra server not running — continuing offline")
```

---

## Binary Ninja

```python
from pyunidbg.integrations.binja import BinaryNinjaBridge
```

Binary Ninja can be used in two modes:

- **Direct API**: if your script runs inside Binary Ninja's Python console or headless mode (`import binaryninja`).
- **RPC**: connect via TCP to a running Binary Ninja instance.

### Direct API mode

```python
import binaryninja as bn
from pyunidbg.integrations.binja import BinaryNinjaBridge

bv = bn.open_view("libnative.so")

bridge = BinaryNinjaBridge(emu, bv=bv)
# No connect() needed — uses the bv object directly
```

### RPC mode

```python
from pyunidbg.integrations.binja import BinaryNinjaBridge

bridge = BinaryNinjaBridge(emu, host="localhost", port=31337)
bridge.connect()
```

### Importing data

```python
bridge.import_symbols()
bridge.import_functions()

# Get LLIL / MLIL / HLIL
llil = bridge.get_llil(0x40001000)
mlil = bridge.get_mlil(0x40001000)
hlil = bridge.get_hlil(0x40001000)

for insn in hlil:
    print(insn)

# Get all basic blocks
for bb in bridge.get_basic_blocks(0x40001000):
    print(f"  BB {bb.start:#x} – {bb.end:#x}")
```

### Exporting to Binary Ninja

```python
# Add a comment
bridge.set_comment(0x40001000, "entry point")

# Rename a function
bridge.rename_function(0x40001000, "jni_encrypt")

# Define a type at an address
bridge.define_data_var(0x40002000, "SignParams")

# Tag executed addresses
bridge.tag_addresses(executed_addrs, tag="covered")
```

### Error handling

```python
from pyunidbg.integrations.binja import BinaryNinjaBridge

bridge = BinaryNinjaBridge(emu, host="localhost", port=31337)
if not bridge.connect(raise_on_fail=False):
    print("Binary Ninja not available")
```

---

## Radare2 / Rizin

```python
from pyunidbg.integrations.radare import RadareBridge
```

Uses **r2pipe** — communicates with a running `r2` or `rizin` session or spawns one itself.

### Modes

#### Spawn a new r2 session

```python
from pyunidbg.integrations.radare import RadareBridge

bridge = RadareBridge(emu, binary="/path/to/libnative.so")
bridge.connect()   # spawns r2 as subprocess
```

#### Connect to existing HTTP session

```bash
# Start r2 with HTTP server
r2 -c "=h 9090" libnative.so
```

```python
bridge = RadareBridge(emu, host="http://localhost:9090")
bridge.connect()
```

### Analysis

```python
# Run full analysis
bridge.analyze_all()   # equivalent to r2's "aaa"

# Or specific analysis
bridge.analyze_functions()   # "aab" + "afl"
bridge.analyze_strings()     # "iz"
bridge.analyze_xrefs()       # "aar"
```

### Importing data

```python
bridge.import_symbols()
bridge.import_functions()

# Get all functions with metadata
for func in bridge.get_functions():
    print(f"  {func.name:40s} {func.offset:#x}  size={func.size}")

# Get all strings
for s in bridge.get_strings():
    print(f"  {s.vaddr:#x}: {s.string!r}")
```

### Running r2 commands

```python
# Execute any r2 command and get output
output = bridge.cmd("pdf @ 0x40001000")    # disassemble function
print(output)

output = bridge.cmd("s 0x40001000 ; pd 10")  # seek and print 10 insns

# Get JSON output
data = bridge.cmdj("aflj")   # functions as JSON list
for f in data:
    print(f["name"], hex(f["offset"]))
```

### Exporting to r2

```python
# Add comment
bridge.add_comment(0x40001000, "JNI entry")

# Rename function
bridge.rename_function(0x40001000, "jni_encrypt")

# Flag an address
bridge.add_flag(0x40002000, "interesting_buf", size=0x100)
```

### ESIL (symbolic-lite execution)

```python
# Run ESIL emulation for a range of instructions
result = bridge.esil_emulate(start=0x40001000, count=20)
print(result)
```

### Error handling

```python
from pyunidbg.integrations.radare import RadareBridge

bridge = RadareBridge(emu, binary="libnative.so")
try:
    bridge.connect()
except Exception as e:
    print(f"r2 not available: {e}")
```

---

## Common Patterns

### Offline fallback pattern

```python
def load_bridge(emu):
    """Try to connect to IDA, fall back gracefully."""
    try:
        from pyunidbg.integrations.ida import IDABridge, IDAConnectionError
        b = IDABridge(emu, host="localhost", port=13370)
        b.connect()
        b.import_symbols()
        return b
    except Exception:
        print("IDA not available — symbols not loaded")
        return None

bridge = load_bridge(emu)
```

### Sync coverage after each run

```python
from pyunidbg.core.coverage_visualization import CoverageVisualizer

cov = CoverageVisualizer(emu)

for case in test_cases:
    cov.start()
    emu.call(func_addr, args=case)
    cov.stop()
    cov.merge()

# Push to Ghidra
if bridge:
    bridge.highlight_addresses(cov.covered_addresses, color="CYAN")
```

### Symbol resolution priority

When PyUniDbg resolves a symbol name, it checks in this order:

1. Symbols loaded from a bridge (`import_symbols`)
2. ELF export table from `load_library`
3. libc stub table at `0xDEAD0000`

So importing symbols from IDA before loading the library enriches the name table for hooks and logging.

### Using IDA names in hooks

```python
bridge.import_symbols()

# Now hook by name even if the ELF has stripped symbols
@emu.hook.address(emu.get_symbol("encrypt_block"))
def on_encrypt(emu, address, size):
    print("encrypt_block called")
```
