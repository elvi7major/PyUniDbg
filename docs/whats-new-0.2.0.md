# What's new in PyUniDbg 0.2.0

This page maps every entry in the [0.2.0 changelog](../CHANGELOG.md)
to its module path so you can find the new code quickly. For richer
guides see the per-feature pages under [`docs/`](.).

## Web interface

- **`pyunidbg[web]`** — install with `pip install "pyunidbg[web]"`
- Launcher: `pyunidbg-web --port 8080` (now supports `--help`,
  `--host`, `--port`, `--reload`, `--log-level`)
- Server entry point: [`pyunidbg.web.server`](../src/pyunidbg/web/server.py)
- Session manager: [`pyunidbg.web.session`](../src/pyunidbg/web/session.py)
- Static SPA: [`pyunidbg/web/static/`](../src/pyunidbg/web/static/)
  (split out of the legacy monolithic `index.html`)

## x86 / x86_64 emulation backend

- Architecture enums: `X86Reg`, `X86_64Reg` in
  [`pyunidbg.core.constants`](../src/pyunidbg/core/constants.py)
- Unicorn / Capstone wiring: `ARCH_MAP` in
  [`pyunidbg.core.emulator`](../src/pyunidbg/core/emulator.py)
- ABI: System V AMD64 (RDI, RSI, RDX, RCX, R8, R9, then stack) and
  cdecl on x86 (all stack)

## Stack-argument ABI everywhere

`CPUContext.get_arg()` and `set_arg()` now read and write overflow
arguments from the stack on:

- ARM (>= 4)
- ARM64 (>= 8)
- x86 (all)
- x86_64 (>= 6)

See [`pyunidbg.core.cpu`](../src/pyunidbg/core/cpu.py).

## Full `struct stat`

`fstat` returns every field on ARM64 (128 B) and ARM32 (88 B):
`dev`, `ino`, `mode`, `nlink`, `uid`, `gid`, `rdev`, `size`, `blksize`,
`blocks`, `atime`, `mtime`, `ctime`. See
[`pyunidbg.android.syscalls.file_ops`](../src/pyunidbg/android/syscalls/file_ops.py).

## `strptime` / `swprintf`

Real implementations — datetime parser and full wide-string format
engine — in
[`pyunidbg.android.libc`](../src/pyunidbg/android/libc/).

## Frida-API compatibility layer

New surface:

- `Memory.protect`, `Memory.alloc`
- `Module.load`, `Module.enumerateImports`, `Module.enumerateRanges`
- `Process.enumerateRanges`
- `_register_hook`, `_register_replacement`, `_call_native_function`

Lives under [`pyunidbg.frida`](../src/pyunidbg/frida/) and
[`pyunidbg.scripting`](../src/pyunidbg/scripting/).

## Concolic execution engine

- Instruction-level symbolic lifting
- Taint tracking
- Coverage-guided mutation
- Z3 solver bridge (requires `pyunidbg[concolic]`)

Modules: [`pyunidbg.concolic`](../src/pyunidbg/concolic/),
[`pyunidbg.symbolic`](../src/pyunidbg/symbolic/).

## ROP gadget finder

Multi-arch semantic classification, quality scoring, automatic
`mprotect`/`execve` chain generation. See
[`pyunidbg.pwn`](../src/pyunidbg/pwn/).

## Anti-tampering detection

- CRC / hash constant scanning
- Code-read loop and self-modifying code detection
- Auto-bypass

In [`pyunidbg.analysis`](../src/pyunidbg/analysis/) (see
`anti_tampering.py`).

## Remote debugging protocol

VS Code DAP server and LLDB extensions on top of the GDB stub. See
[`pyunidbg.debug`](../src/pyunidbg/debug/).

## Automatic API deobfuscation

`dlsym` / `GetProcAddress` hooks, hash-based resolution detection
(ROR13, DJB2, CRC32), string-decryption monitoring. See the
`api_deobfuscation` and `deobfuscator` modules in
[`pyunidbg.analysis`](../src/pyunidbg/analysis/).

## Import reconstruction

Runtime PLT / GOT monitoring, IAT rebuild, thunk resolution, IDA script
export. See `import_reconstruction.py` in
[`pyunidbg.analysis`](../src/pyunidbg/analysis/) and
[`pyunidbg.import_formats`](../src/pyunidbg/import_formats.py).

## Other additions

- **Snapshot diffing** — [`pyunidbg.analysis.diffing`](../src/pyunidbg/analysis/diffing.py)
- **Memory-leak detector** — [`pyunidbg.monitor`](../src/pyunidbg/monitor/)
- **DWARF / EHFRAME unwinding** — [`pyunidbg.debug`](../src/pyunidbg/debug/)
- **Dynamic-library versioning** — [`pyunidbg.loader`](../src/pyunidbg/loader/)
- **Hardware breakpoints** — [`pyunidbg.debug`](../src/pyunidbg/debug/)
- **Coverage-visualization HTML/JSON/LCOV reports** — [`pyunidbg.reports`](../src/pyunidbg/reports/)
- **Thread sync primitives** — [`pyunidbg.android`](../src/pyunidbg/android/)

## Packaging changes

- License moved to PEP 639 SPDX form (`license = "Apache-2.0"`).
- Build now requires `setuptools >= 77.0`.
- `pyunidbg-web` console script gained an argparse wrapper; `--help`,
  `--host`, `--port`, `--reload`, `--log-level` are honoured.

## Test-suite note

12,966 tests pass; ~150 mock-based coverage tests are skipped because
their mocks predate the 0.2.0 lifecycle changes (notably
`AndroidEmulator._setup_tls()` and the new 32/64-bit `is_64bit` branch
in `TimeFunctions`). Tracked in the project issue tracker.
