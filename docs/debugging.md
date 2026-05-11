# Debugging & Analysis

This document covers all runtime debugging and analysis features: the built-in `Debugger`, GDB server integration, instruction tracing, code coverage, snapshots, taint analysis, and more.

---

## Table of Contents

1. [Built-in Debugger](#built-in-debugger)
2. [GDB Server](#gdb-server)
3. [Instruction Tracer](#instruction-tracer)
4. [Code Coverage](#code-coverage)
5. [Snapshots (Save / Restore State)](#snapshots)
6. [Call Graph](#call-graph)
7. [Taint Analysis](#taint-analysis)
8. [Memory Leak Detection](#memory-leak-detection)
9. [DWARF / EHFRAME Stack Unwinding](#dwarf--ehframe-stack-unwinding)
10. [Hardware Breakpoints & Watchpoints](#hardware-breakpoints--watchpoints)
11. [Analysis Helpers](#analysis-helpers)

---

## Built-in Debugger

```python
from pyunidbg.debug import Debugger
```

The `Debugger` gives you breakpoints, single-stepping, and memory/register inspection without needing an external tool.

### Creating a debugger

```python
from pyunidbg import AndroidEmulator
from pyunidbg.debug import Debugger

emu = AndroidEmulator(arch="arm64")
lib = emu.load_library("libnative.so")

dbg = Debugger(emu)
```

### Software breakpoints

```python
# Add a breakpoint
bp = dbg.add_breakpoint(0x40001000)

# Named breakpoint
bp = dbg.add_breakpoint(0x40001000, name="entry")

# Conditional breakpoint — only fires when lambda returns True
bp = dbg.add_breakpoint(
    0x40001000,
    condition=lambda emu: emu.cpu.get_arg(0) == 0,
    name="when_null_arg",
)

# One-shot (temporary) breakpoint
bp = dbg.add_breakpoint(0x40002000, temporary=True)

# List all
for b in dbg.list_breakpoints():
    print(f"  bp@{b.address:#x} hits={b.hit_count} en={b.enabled}")

# Toggle
dbg.enable_breakpoint(bp.id)
dbg.disable_breakpoint(bp.id)

# Remove
dbg.remove_breakpoint(bp.id)
```

### Stepping

```python
# Single step (one instruction)
dbg.step()

# Step N instructions
dbg.step(10)

# Step over (execute a CALL as one step)
dbg.step_over()

# Step out (run until current function returns)
dbg.step_out()
```

### Inspecting state

```python
# Registers
regs = emu.cpu.dump()       # dict {name: value}
print(emu.cpu)              # formatted table

# Memory
print(emu.hexdump(0x40001000, 64))
data = emu.memory.read(addr, size)
val  = emu.memory.read_u64(addr)

# Disassembly around PC
print(emu.disassemble_at(emu.cpu.pc, count=10))

# Stack backtrace
trace = dbg.stack_trace(max_frames=20)
for frame in trace:
    print(f"  {frame.address:#x}  {frame.name}")
```

### Breakpoint callback

When a breakpoint fires, execution pauses. If you registered a callback, it is called:

```python
def on_hit(emu, bp):
    print(f"Breakpoint {bp.name} @ {bp.address:#x}")
    print(f"  x0 = {emu.cpu.get_arg(0):#x}")
    print(emu.disassemble_at(emu.cpu.pc, count=5))

bp = dbg.add_breakpoint(0x40001000, callback=on_hit)
```

---

## GDB Server

PyUniDbg can expose the emulator as a GDB Remote Serial Protocol (RSP) target. This lets you attach **GDB**, **GDB Multiarch**, or **LLDB** and debug the emulated code interactively.

```python
from pyunidbg.debug import GDBServer

emu = AndroidEmulator(arch="arm64")
lib = emu.load_library("libnative.so")

gdb = GDBServer(emu, port=1234)
gdb.start()   # starts listening in a background thread

print("Connect with:  gdb -ex 'target remote :1234'")
print("           or: aarch64-linux-gnu-gdb -ex 'target remote :1234'")
```

### Connecting with GDB

```bash
# Install multiarch GDB
sudo apt install gdb-multiarch

# Connect
gdb-multiarch
(gdb) set architecture aarch64
(gdb) target remote localhost:1234
(gdb) info registers
(gdb) x/10i $pc
(gdb) break *0x40001000
(gdb) continue
```

### Connecting with LLDB

```bash
lldb
(lldb) gdb-remote 1234
(lldb) register read
(lldb) dis -s <address>
```

### GDBServer API

```python
gdb = GDBServer(emu, host="0.0.0.0", port=1234)

gdb.start()          # start background listener
gdb.stop()           # shutdown server
gdb.is_running       # bool

# Synchronous mode — blocks until client connects and disconnects
gdb.run()

# Set a breakpoint before starting
gdb.add_breakpoint(0x40001000)
gdb.add_watchpoint(addr=0x40002000, size=8, write=True)
```

### Features supported

| Feature | Status |
|---------|--------|
| Read/write registers | Supported |
| Read/write memory | Supported |
| Software breakpoints (`z0`) | Supported |
| Hardware breakpoints (`z1`) | Supported |
| Write watchpoints (`z2`) | Supported |
| Read watchpoints (`z3`) | Supported |
| Access watchpoints (`z4`) | Supported |
| Single step (`s`) | Supported |
| Continue (`c`) | Supported |
| Target description XML | Supported (ARM / ARM64) |
| Thread info | Single-thread stub |
| Memory map (`qXfer:memory-map`) | Partial |

---

## Instruction Tracer

```python
from pyunidbg.analysis import Tracer
```

Records executed instructions, basic blocks, function calls, and returns.

```python
from pyunidbg.analysis.tracer import Tracer

tracer = Tracer(emu)
tracer.start()

emu.call(func_addr, args=[...])

tracer.stop()

# Print summary
tracer.print_summary()

# Iterate events
for event in tracer.events:
    print(event)

# Export to file
tracer.export("trace.json")
```

### Trace event types

| Type | Description |
|------|-------------|
| `InstructionEvent` | Each executed instruction |
| `BasicBlockEvent` | Basic block entry |
| `CallEvent` | Function call (`BL` / `BLR`) |
| `ReturnEvent` | Function return |
| `SyscallEvent` | Syscall invocation |
| `MemReadEvent` | Memory read |
| `MemWriteEvent` | Memory write |

### Filtering

```python
# Trace only instructions inside a library
lib = emu.load_library("libnative.so")

tracer = Tracer(
    emu,
    start_addr=lib.base_address,
    end_addr=lib.base_address + lib.size,
    trace_calls=True,
    trace_memory=False,
)
```

### Quick instruction trace

Use the lightweight hook-based approach for simple logging:

```python
trace = emu.hook.add_trace_hook(
    start=lib.base_address,
    end=lib.base_address + lib.size,
)
emu.call(func_addr)
trace.remove()
```

---

## Code Coverage

```python
from pyunidbg.core.coverage_visualization import CoverageVisualizer
```

Tracks which addresses have been executed and produces coverage reports.

### Basic usage

```python
from pyunidbg.core.coverage_visualization import CoverageVisualizer

cov = CoverageVisualizer(emu)
cov.start()

emu.call(func_addr, args=[...])

cov.stop()

# Summary
print(f"Covered: {cov.covered_count} / {cov.total_count} ({cov.coverage_percent:.1f}%)")

# Export
cov.export_json("coverage.json")
cov.export_lcov("coverage.lcov")
cov.export_html("coverage.html")
```

### HTML report

The HTML report colour-codes each executed basic block. Open `coverage.html` in a browser to explore interactively.

### Library-scoped coverage

```python
cov = CoverageVisualizer(emu, modules=["libnative.so"])
```

### Combining multiple runs

```python
cov.reset()
for test_case in test_cases:
    emu.call(func_addr, args=test_case)
    cov.merge()   # accumulate across calls
```

---

## Snapshots

Snapshots save the complete emulator state (all register values + all memory contents) so you can roll back to a known point.

### Quick save / restore

```python
# Save via emulator (shallow snapshot)
state = emu.save_state()

emu.call(some_risky_func)

emu.restore_state(state)  # roll back
```

### Full snapshot system

```python
from pyunidbg.snapshot_system import SnapshotSystem

snaps = SnapshotSystem(emu)

# Take a named snapshot
snaps.take("before_crypto")

emu.call(crypto_func)

snaps.take("after_crypto")

# Restore to any named snapshot
snaps.restore("before_crypto")

# List snapshots
for name, ts in snaps.list():
    print(f"  {name}  ({ts})")

# Save to / load from disk
snaps.save_to_disk("before_crypto", "/tmp/snap.pkl")
snaps.load_from_disk("/tmp/snap.pkl", "before_crypto")

# Delete
snaps.delete("after_crypto")
```

### Core snapshots (lower-level)

```python
from pyunidbg.core.snapshots import SnapshotManager

sm = SnapshotManager(emu)
snap_id = sm.create("checkpoint_1")
sm.restore(snap_id)
sm.delete(snap_id)
```

---

## Call Graph

```python
from pyunidbg.analysis.callgraph import CallGraphBuilder
```

Builds a call graph by monitoring `BL` / `BLR` instructions during execution.

```python
from pyunidbg.analysis.callgraph import CallGraphBuilder

cg = CallGraphBuilder(emu)
cg.start()

emu.call(func_addr, args=[...])

cg.stop()

# Print as text
cg.print_graph()

# Export
cg.export_dot("callgraph.dot")      # Graphviz DOT format
cg.export_json("callgraph.json")

# Query
callers = cg.get_callers(0x40001000)
callees = cg.get_callees(0x40001000)

print(f"Functions called: {cg.node_count}")
print(f"Total edges: {cg.edge_count}")
```

---

## Taint Analysis

```python
from pyunidbg.analysis.taint import TaintAnalyzer
```

Marks data as "tainted" and tracks propagation through memory and registers.

```python
from pyunidbg.analysis.taint import TaintAnalyzer

taint = TaintAnalyzer(emu)

# Mark a buffer as tainted
buf = emu.memory.allocate(0x100)
emu.memory.write(buf, user_input)
taint.taint_memory(buf, len(user_input), label="user_input")

# Mark a register as tainted
taint.taint_register("X0", label="arg0")

# Run analysis
taint.start()
emu.call(func_addr, args=[buf, len(user_input)])
taint.stop()

# Check if address is tainted
if taint.is_memory_tainted(output_buf):
    print("Output is tainted (derived from user input)")

# Taint flow report
for sink in taint.get_sinks():
    print(f"Taint reached: {sink.address:#x} via {sink.path}")

# Clear taint
taint.clear_memory(buf, len(user_input))
```

---

## Memory Leak Detection

```python
from pyunidbg.core.memory_leak_detection import MemoryLeakDetector
```

Tracks heap allocations and detects blocks that are never freed.

```python
from pyunidbg.core.memory_leak_detection import MemoryLeakDetector

leak_det = MemoryLeakDetector(emu)
leak_det.start()

emu.call(func_addr, args=[...])

leak_det.stop()

# Report leaks
leaks = leak_det.get_leaks()
for leak in leaks:
    print(f"Leak: {leak.address:#x}  size={leak.size}  "
          f"allocated at PC={leak.alloc_pc:#x}")

print(f"Total leaked: {leak_det.total_leaked_bytes} bytes "
      f"in {len(leaks)} allocations")
```

The detector instruments the `malloc`, `calloc`, `realloc`, and `free` libc stubs.

---

## DWARF / EHFRAME Stack Unwinding

```python
from pyunidbg.core.dwarf_unwinder import DwarfUnwinder
```

Reads DWARF `.debug_frame` and `.eh_frame` sections from the loaded library for accurate stack unwinding (instead of naive frame-pointer following).

```python
from pyunidbg.core.dwarf_unwinder import DwarfUnwinder

unwinder = DwarfUnwinder(emu)
unwinder.load_library_debug_info(lib)

# Unwind at current PC
frames = unwinder.unwind(emu.cpu.pc)
for frame in frames:
    print(f"  {frame.address:#x}  {frame.function_name or '?'}")
```

If the library has stripped debug info, the unwinder falls back to frame-pointer following.

---

## Hardware Breakpoints & Watchpoints

See the [Hooks Guide — Hardware Watchpoints](hooks.md#hardware-watchpoints) for the full API.

Quick reference:

```python
from pyunidbg.core.hardware_breakpoints import HardwareBreakpointManager, WatchType, WatchSize

hwbp = HardwareBreakpointManager(emu)

# Break on write to a secret key buffer
hwbp.add_watchpoint(
    address=key_buf,
    watch_type=WatchType.WRITE,
    size=WatchSize.QWORD,
    callback=lambda wp, addr, sz, val: print(f"Key written: {val:#x}"),
)

# Execute hardware breakpoint
hwbp.add_watchpoint(
    address=0x40001000,
    watch_type=WatchType.EXECUTE,
    callback=lambda *_: print("reached target"),
    temporary=True,
)

# Inspect state
for wp in hwbp.list_watchpoints():
    print(f"  wp@{wp.address:#x}  type={wp.watch_type.name}  hits={wp.hit_count}")
```

Up to 4 watchpoints can be active simultaneously (matches x86 DR0–DR3 / ARM debug register count).

---

## Analysis Helpers

### Disassembly helpers

```python
from pyunidbg.analysis.disasm import DisasmHelper

disasm = DisasmHelper(emu)

# Disassemble a function
for insn in disasm.disassemble_function(func_addr, max_insns=200):
    print(f"  {insn.address:#x}  {insn.mnemonic} {insn.op_str}")

# Find instruction pattern
matches = disasm.find_pattern(
    start=lib.base_address,
    end=lib.base_address + lib.size,
    pattern=b"\xC0\x03\x5F\xD6",  # ARM64 RET
)
```

### Binary patching

```python
from pyunidbg.analysis.patcher import Patcher

patcher = Patcher(emu)

# NOP out 4 bytes at address
patcher.nop(0x40001000, size=4)

# Patch bytes
patcher.patch_bytes(0x40001000, b"\xC0\x03\x5F\xD6")  # RET

# Patch with assembly (requires keystone-engine)
patcher.patch_asm(0x40001000, "MOV X0, #0\nRET")

# Undo a patch
patcher.unpatch(0x40001000)
```

### Binary diffing

```python
from pyunidbg.analysis.diffing import BinaryDiff

diff = BinaryDiff()
changes = diff.compare_memory(
    emu,
    before_snapshot,
    after_snapshot,
    start=lib.base_address,
    size=lib.size,
)

for change in changes:
    print(f"  {change.address:#x}: {change.old_bytes.hex()} → {change.new_bytes.hex()}")
```

### Deobfuscator

```python
from pyunidbg.analysis.deobfuscator import Deobfuscator

deob = Deobfuscator(emu)

# Auto-detect and decrypt strings
strings = deob.find_encrypted_strings(lib.base_address, lib.size)
for s in strings:
    print(f"  {s.address:#x}: {s.plaintext!r}")

# Control-flow unflattening (detect dispatcher patterns)
deob.detect_cff_pattern(func_addr)
```

### Fuzzer

```python
from pyunidbg.analysis.fuzzing import Fuzzer, ByteMutator

fuzzer = Fuzzer(emu)

# Fuzz a function with random byte mutations
results = fuzzer.fuzz(
    func_addr=func_addr,
    input_gen=ByteMutator(seed=b"\x00" * 64),
    iterations=1000,
    crash_callback=lambda crash: print(f"Crash: {crash}"),
    coverage_guided=True,
)

print(f"Crashes found: {len(results.crashes)}")
print(f"Unique paths: {results.unique_paths}")
```
