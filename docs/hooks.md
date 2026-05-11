# Hooks Guide

Hooks are the primary way to observe and control emulation in PyUniDbg. Every hook is a Python callable that fires when the emulator reaches a certain condition — a specific address, a function name, a syscall, or a memory access.

---

## Table of Contents

1. [Overview](#overview)
2. [HookAction — controlling execution flow](#hookaction)
3. [Address Hooks](#address-hooks)
4. [Function Hooks](#function-hooks)
5. [Syscall Hooks](#syscall-hooks)
6. [Memory Hooks](#memory-hooks)
7. [Basic Block Hooks](#basic-block-hooks)
8. [Code (Instruction) Hooks](#code-instruction-hooks)
9. [Breakpoints](#breakpoints)
10. [Hardware Watchpoints](#hardware-watchpoints)
11. [Trace Hooks](#trace-hooks)
12. [Enabling, Disabling, and Removing Hooks](#enabling-disabling-and-removing-hooks)
13. [Hook Priorities](#hook-priorities)
14. [Patterns and Best Practices](#patterns-and-best-practices)

---

## Overview

All hooks are managed through `emu.hook` (`HookManager`). You can register them as **decorators** (Pythonic, preferred) or with the **imperative add methods**.

```python
from pyunidbg import AndroidEmulator, HookAction

emu = AndroidEmulator(arch="arm64")

# Decorator style
@emu.hook.address(0x40001000)
def my_hook(emu, address, size):
    print(f"Hit {address:#x}")
    return HookAction.CONTINUE

# Imperative style (same result)
from pyunidbg.core.hooks import Hook, HookType

hook = Hook(
    hook_type=HookType.ADDRESS,
    callback=my_hook,
    address=0x40001000,
    name="my_hook",
)
emu.hook.add_hook(hook)
```

---

## HookAction

```python
from pyunidbg import HookAction
```

Every hook callback can optionally `return` one of these values to control what happens next. Returning `None` (or nothing) is equivalent to `CONTINUE`.

| Value | Effect |
|-------|--------|
| `HookAction.CONTINUE` | Normal execution continues |
| `HookAction.SKIP` | Skip the current instruction; PC advances by instruction size |
| `HookAction.STOP` | Halt emulation immediately |
| `HookAction.RETRY` | Re-execute the current instruction (use after modifying registers or memory) |

```python
@emu.hook.address(0x40001000)
def on_addr(emu, address, size):
    if emu.cpu.get_arg(0) == 0:
        emu.cpu.set_arg(0, 1)       # fix argument
        return HookAction.RETRY     # re-run with fixed arg
    return HookAction.CONTINUE
```

---

## Address Hooks

Fire every time PC equals a specific address.

### Decorator

```python
@emu.hook.address(0x40001234)
def on_target(emu, address, size):
    print(f"Hit {address:#x}, size={size}")
    print(f"  x0={emu.cpu.get_arg(0):#x}")
    return HookAction.CONTINUE
```

**Callback signature:** `(emu: Emulator, address: int, size: int) → HookAction | None`

- `size` is the byte size of the instruction at `address`.

### Named hook

```python
@emu.hook.address(0x40001234, name="check_license")
def on_check(emu, address, size):
    ...
```

### Symbol-based (after loading a library)

```python
lib = emu.load_library("libnative.so")
sym = lib.find_symbol("check_license")

@emu.hook.address(sym.address)
def on_check(emu, address, size):
    print("check_license called")
    # force it to return success
    emu.cpu.set_return_value(1)
    return HookAction.SKIP   # skip the function body entirely
```

---

## Function Hooks

Hook a function by name (resolved when the symbol is loaded) or by address.

```python
@emu.hook.function("strlen")
def hook_strlen(emu, address, args):
    s = emu.memory.read_string(args[0])
    print(f"strlen({s!r})")
    return HookAction.CONTINUE
```

**Callback signature:** `(emu: Emulator, address: int, args: list[int]) → HookAction | None`

- `args` contains the register arguments (`x0–x7` / `r0–r3`).

### By address

```python
@emu.hook.function(0x40005678)
def hook_func(emu, address, args):
    print(f"function called at {address:#x}, arg0={args[0]:#x}")
```

### Intercepting the return value

To intercept and modify the return value, combine with `HookAction.SKIP`:

```python
@emu.hook.function("strcmp")
def hook_strcmp(emu, address, args):
    s1 = emu.memory.read_string(args[0])
    s2 = emu.memory.read_string(args[1])
    print(f"strcmp({s1!r}, {s2!r})")
    # Make it always return "equal"
    emu.cpu.set_return_value(0)
    return HookAction.SKIP
```

---

## Syscall Hooks

Intercept Linux syscalls by name or number.

### By name

```python
@emu.hook.syscall("openat")
def on_openat(emu, dirfd, path_ptr, flags, mode):
    path = emu.memory.read_string(path_ptr)
    print(f"openat({dirfd}, {path!r}, {flags:#o})")
    return HookAction.CONTINUE
```

### By number

```python
@emu.hook.syscall(56)   # openat on ARM64
def on_openat(emu, dirfd, path_ptr, flags, mode):
    ...
```

### Common ARM64 syscall numbers

| Number | Name |
|--------|------|
| 56 | `openat` |
| 63 | `read` |
| 64 | `write` |
| 57 | `close` |
| 78 | `readlinkat` |
| 80 | `fstat` |
| 160 | `uname` |
| 172 | `getpid` |
| 174 | `getuid` |
| 220 | `clone` |

### Replacing a syscall result

Return an integer from the callback to override the syscall's return value:

```python
@emu.hook.syscall("getpid")
def fake_getpid(emu):
    return 12345    # spoof PID to 12345
```

### Blocking a syscall

```python
@emu.hook.syscall("connect")
def block_connect(emu, sockfd, addr_ptr, addrlen):
    print("Blocked network connect attempt")
    return -1   # EPERM
```

---

## Memory Hooks

Fire when the emulator reads or writes to an address range.

### Read hook

```python
buf = emu.memory.allocate(0x100)

@emu.hook.memory_read(buf, buf + 0x100)
def on_read(emu, access, address, size, value):
    print(f"READ  {address:#x}  size={size}  value={value:#x}")
```

### Write hook

```python
@emu.hook.memory_write(buf, buf + 0x100)
def on_write(emu, access, address, size, value):
    print(f"WRITE {address:#x}  size={size}  value={value:#x}")
```

**Callback signature:** `(emu, access, address: int, size: int, value: int) → None`

- `access` is a Unicorn memory access constant.
- `value` is the value being written (for write hooks) or the previous value (for read hooks).
- Return value is ignored for memory hooks.

### Single-address hook

Omit the `end` argument to hook a single address:

```python
@emu.hook.memory_write(buf)
def on_write_first(emu, access, address, size, value):
    ...
```

### Protecting a region (deny access)

Combine a memory hook with `STOP` to simulate a guard page:

```python
guard = emu.memory.allocate(0x1000, name="guard_page")

@emu.hook.memory_read(guard, guard + 0x1000)
def on_guard_read(emu, access, address, size, value):
    print(f"GUARD PAGE READ at {address:#x} — stopping")
    emu.stop()
```

---

## Basic Block Hooks

A basic block is a sequence of instructions with a single entry and single exit. The hook fires at the start of each basic block.

```python
@emu.hook.block()
def on_block(emu, address, size):
    print(f"BB @ {address:#x} (size={size} bytes)")
```

**Callback signature:** `(emu, address: int, size: int) → HookAction | None`

Basic block hooks are coarser than instruction hooks and have lower overhead. They are useful for coverage collection and control-flow tracing.

---

## Code (Instruction) Hooks

Fire on every instruction. Use `add_code_hook` for range-limited instruction tracing.

```python
# Hook every instruction in a library
lib = emu.load_library("libnative.so")
start = lib.base_address
end   = lib.base_address + lib.size

hook = emu.hook.add_code_hook(
    callback=lambda address, size: print(f"{address:#x}"),
    start=start,
    end=end,
    name="lib_trace",
)
```

The `callback` signature for `add_code_hook` is `(address: int, size: int)` — note there is no leading `emu` parameter here.

To access the emulator inside, use a closure:

```python
def make_tracer(emu):
    def tracer(address, size):
        regs = emu.cpu.dump()
        print(f"{address:#x}: x0={regs['X0']:#x}")
    return tracer

emu.hook.add_code_hook(make_tracer(emu), start=start, end=end)
```

---

## Breakpoints

`add_breakpoint` is a convenience wrapper around an address hook that also supports a stop-or-continue return convention.

```python
def on_break(address) -> bool:
    print(f"Breakpoint hit at {address:#x}")
    print(emu.disassemble_at(address, count=5))
    return True   # True = continue, False = stop

bp = emu.hook.add_breakpoint(0x40001000, on_break, name="entry_bp")

# Remove when done
emu.hook.remove_hook(bp)
```

---

## Hardware Watchpoints

Watchpoints monitor memory addresses for execution, read, or write access — similar to hardware debug registers.

```python
from pyunidbg.core.hardware_breakpoints import HardwareBreakpointManager, WatchType, WatchSize

hwbp = HardwareBreakpointManager(emu)

# Break on write to a specific address
def on_write(wp, address, size, value):
    print(f"Write to {address:#x}: {value:#x} ({size} bytes)")

hwbp.add_watchpoint(
    address=0x40002000,
    watch_type=WatchType.WRITE,
    size=WatchSize.QWORD,
    callback=on_write,
    name="secret_write",
)

# Break on execution at an address (hardware breakpoint)
hwbp.add_watchpoint(
    address=0x40001000,
    watch_type=WatchType.EXECUTE,
    callback=lambda wp, addr, sz, val: print(f"HW exec BP @ {addr:#x}"),
)

# Temporary (one-shot) watchpoint
hwbp.add_watchpoint(
    address=0x40003000,
    watch_type=WatchType.ACCESS,
    callback=lambda *_: print("accessed"),
    temporary=True,   # removed after first hit
)

# List active watchpoints
for wp in hwbp.list_watchpoints():
    print(wp)

# Remove
hwbp.remove_watchpoint(0x40002000)
```

### WatchType values

| Value | Fires on |
|-------|----------|
| `WatchType.EXECUTE` | Instruction fetch at address |
| `WatchType.WRITE` | Memory write to address |
| `WatchType.READ` | Memory read from address |
| `WatchType.ACCESS` | Any memory access (read or write) |

### WatchSize values

`BYTE` (1), `WORD` (2), `DWORD` (4), `QWORD` (8)

---

## Trace Hooks

`add_trace_hook` registers a code hook that prints a disassembly of every executed instruction.

```python
# Trace everything
trace = emu.hook.add_trace_hook()

# Trace a specific range only
lib = emu.load_library("libnative.so")
trace = emu.hook.add_trace_hook(
    start=lib.base_address,
    end=lib.base_address + lib.size,
)

# Custom trace output
def my_trace(address, size):
    insns = emu.disassemble(address, size, count=1)
    if insns:
        addr, mn, ops = insns[0]
        print(f"{addr:#010x}  {mn:8} {ops}")

trace = emu.hook.add_trace_hook(callback=my_trace)

# Stop tracing
trace.remove()
```

---

## Enabling, Disabling, and Removing Hooks

Individual hooks can be toggled without removing them:

```python
# Disable temporarily
hook.enabled = False
# Re-enable
hook.enabled = True

# Enable / disable all hooks at once
emu.hook.enable_all()
emu.hook.disable_all()

# Remove a hook permanently
emu.hook.remove_hook(hook)

# Remove all hooks
emu.hook.clear()
```

Decorator-registered hooks expose the underlying `Hook` object via `._hook`:

```python
@emu.hook.address(0x40001000)
def on_entry(emu, address, size):
    ...

h = on_entry._hook
h.enabled = False   # disable without removing
```

---

## Hook Priorities

When multiple hooks are registered for the same address or syscall, the `priority` field controls dispatch order (higher priority = called first).

```python
from pyunidbg.core.hooks import Hook, HookType

hook = Hook(
    hook_type=HookType.ADDRESS,
    callback=my_callback,
    address=0x40001000,
    priority=10,        # called before priority=0 hooks
)
emu.hook.add_hook(hook)
```

---

## Patterns and Best Practices

### Logging all library calls

```python
lib = emu.load_library("libnative.so")

for sym in lib.symbols:
    if sym.is_function and sym.is_exported:
        addr = sym.address
        name = sym.name
        # Closure to capture name per iteration
        def make_hook(n):
            @emu.hook.address(addr)
            def h(emu, address, size):
                args = [emu.cpu.get_arg(i) for i in range(4)]
                print(f"CALL {n}  args={[f'{a:#x}' for a in args]}")
            return h
        make_hook(name)
```

### Conditional hook

```python
call_count = 0

@emu.hook.address(0x40001000)
def on_entry(emu, address, size):
    global call_count
    call_count += 1
    if call_count > 100:
        print("Too many calls — stopping")
        return HookAction.STOP
```

### Patching a function to a no-op

```python
@emu.hook.function("anti_debug_check")
def nop_antidebug(emu, address, args):
    emu.cpu.set_return_value(0)
    return HookAction.SKIP
```

### Dumping a buffer passed to a function

```python
@emu.hook.function("AES_encrypt")
def on_aes(emu, address, args):
    in_ptr  = args[0]
    out_ptr = args[1]
    key_ptr = args[2]
    print("AES input:", emu.memory.read(in_ptr, 16).hex())
    # let it run, then read output after return
    return HookAction.CONTINUE
```

### Two-phase hook (before + after)

There is no built-in "on return" callback, but you can emulate it by hooking the return address:

```python
def hook_with_return(emu, func_addr, before_cb, after_cb):
    @emu.hook.address(func_addr)
    def on_enter(emu, address, size):
        ret_addr = emu.cpu.lr
        before_cb(emu)

        @emu.hook.address(ret_addr)
        def on_return(emu, address, size):
            after_cb(emu)
            emu.hook.remove_hook(on_return._hook)

hook_with_return(
    emu,
    0x40001000,
    before_cb=lambda e: print("entering"),
    after_cb=lambda e: print(f"returned {e.cpu.get_return_value():#x}"),
)
```
