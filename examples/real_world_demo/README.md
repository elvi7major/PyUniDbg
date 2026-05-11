# Real-world PyUniDbg demo

A self-contained, end-to-end example that demonstrates the most useful
PyUniDbg features against an Android-style native library that we build
ourselves from C source.

The native library (`native/libdemo.so`) intentionally mirrors patterns
found in real Android apps:

| Pattern in libdemo.c                  | Why it matters                                       |
|---------------------------------------|------------------------------------------------------|
| `__attribute__((constructor))`        | Code that runs from `.init_array` before `JNI_OnLoad`|
| `JNI_OnLoad` with `strncmp` "sig check" | Mirrors common APK-signature verification trick    |
| `open("/data/local/config.bin")`       | Library reads files via libc, not syscalls         |
| `Java_..._computeSign(jstring)`        | Custom hash + hex encoding (typical sign generation)|
| `Java_..._decryptString(jstring)`      | XOR-cipher decryption with a runtime-derived key   |
| `Java_..._isDebuggerAttached()`        | Anti-debug via `/proc/self/status` `TracerPid`     |
| `Java_..._addNumbers(jint, jint)`      | Plain integer JNI return                            |
| `xor_encrypt`, `compute_checksum`      | Non-JNI exports (called by the loader/other libs)  |
| `SECRET_KEY[16]` exported global       | Read directly from emulated memory                  |

## Layout

```
examples/real_world_demo/
├── README.md           you are here
├── analyze.py          standalone CLI script (full 17 steps)
├── web_script.py       paste-in-Script-tab version for the web UI
└── native/
    ├── jni_min.h       minimal JNI header (no NDK needed)
    ├── libdemo.c       the realistic native library
    └── Makefile        cross-compile to aarch64
```

## Prerequisites

```bash
sudo apt install clang lld-19 python3-lief
pip install pyunidbg          # or:  pip install -e .
```

`lld-19` is the only common cross-toolchain dependency; the system `binutils`
linker on Debian/Ubuntu does not support `aarch64`. Any `lld` ≥ 14 also works
(adjust `LD :=` in the Makefile).

## Build the .so

```bash
cd examples/real_world_demo/native
make            # produces libdemo.so
make inspect    # show imports & exports
```

Expected output:

```
=== Imports ===
  __android_log_print
  open  read  close
  strlen  malloc  free  memset
=== Exports ===
  xor_encrypt @ 0x10a9c
  compute_checksum @ 0x10acc
  JNI_OnLoad @ 0x10b60
  Java_com_example_demo_NativeBridge_computeSign @ 0x10cd8
  Java_com_example_demo_NativeBridge_decryptString @ 0x10e6c
  Java_com_example_demo_NativeBridge_isDebuggerAttached @ 0x11004
  Java_com_example_demo_NativeBridge_addNumbers @ 0x11154
  SECRET_KEY @ 0x31360
```

## Run the analysis

### Option A — standalone CLI

```bash
# from the repo root:
PYTHONPATH=src python examples/real_world_demo/analyze.py
```

### Option B — Web UI Script tab

```bash
pyunidbg-web --port 9090
```

1. Open <http://localhost:9090>, create a session.
2. Before loading, add a virtual file at `/data/local/config.bin` containing
   the 32-byte ASCII string `9F86D081884C7D659A2FEAA0C55AD015` so
   `JNI_OnLoad`'s signature check passes (otherwise it returns `-1` but the
   library still loads and every other function still works).
3. Upload `examples/real_world_demo/native/libdemo.so`.
4. Open the **Script** tab, paste the contents of
   [`web_script.py`](web_script.py), and click *Run*.

The script uses the pre-injected `emu`, `module`, `print` globals provided by
`web/session.py::_do_execute_script` and reproduces 14 of the 17 analyze.py
steps (everything that can run after the library is already loaded).

## What the script demonstrates (17 steps)

| # | Feature                              | API used                                      |
|---|--------------------------------------|-----------------------------------------------|
| 1 | Static ELF inspection (no emulator)  | `lief.parse(...)`                             |
| 2 | Build emulator                       | `AndroidEmulator(arch="arm64")`               |
| 2 | Initial memory map                   | `emu.memory.dump_maps()`                      |
| 3 | Virtual filesystem                   | `emu.add_virtual_file(path, bytes)`           |
| 4 | Custom libc handlers (`open/read/close`) | `emu.loader.add_symbol_hook(name, fn)`    |
| 4 | Trace existing libc handlers         | wrap `emu.loader._symbol_hooks[name]`         |
| 5 | Load library + run constructors + JNI_OnLoad | `emu.load_library(path, call_jni_onload=True)` |
| 6 | Memory map after load                | `emu.memory.dump_maps()`                      |
| 7 | Walk symbol table                    | `module.symbols`                              |
| 8 | Read globals                         | `emu.memory.read(addr, size)`                 |
| 9 | Disassembly                          | `emu.disassemble(addr, size, count)`          |
| 10 | Breakpoints                         | `emu.hook.add_breakpoint(addr, callback)`     |
| 10 | Read CPU args                       | `emu.cpu.get_arg(i)`, `emu.cpu.sp`, `.pc`     |
| 11 | Call a JNI function                 | `emu.call_jni(name, jstring_arg=...)`         |
| 11 | Convert jstring -> str              | `emu.get_jstring(ptr)`                        |
| 12 | Snapshot save / restore             | `SnapshotManager.save()`, `.restore()`        |
| 12 | Mutate emulated memory              | `emu.memory.write(addr, bytes)`               |
| 13 | Pre-craft cipher then decrypt       | `emu.call_jni(..., kwargs_hex=...)`           |
| 14 | Anti-debug bypass via VFS swap      | re-call `emu.add_virtual_file(...)`           |
| 15 | Plain JNI int call                  | `emu.call(addr, [args])` (returns int)        |
| 16 | Non-JNI exported function call      | `emu.call(addr, [buf, len, key])`             |
| 16 | Allocate scratch buffer             | `emu.memory.allocate(size, name=...)`         |
| 17 | Final memory map                    | `emu.memory.dump_maps()`                      |

## Sample output

```
═══════════════════════════════════════════════════════════════════════════
  1. Static ELF inspection (via lief - no emulator yet)
═══════════════════════════════════════════════════════════════════════════
  File:        libdemo.so  (7992 bytes)
  Format:      FORMATS.ELF ARCH.AARCH64
  Entry point: 0x0

  Imports (resolved by PyUniDbg's libc stubs at runtime):
    - __android_log_print
    - open  - read  - close  - strlen  - malloc  - free  - memset

  Exports:
    xor_encrypt                                             FUNC     @ 0x00010a9c  (48 B)
    compute_checksum                                        FUNC     @ 0x00010acc  (52 B)
    JNI_OnLoad                                              FUNC     @ 0x00010b60  (376 B)
    Java_com_example_demo_NativeBridge_computeSign          FUNC     @ 0x00010cd8  (404 B)
    ...

── Step 5: Load libdemo.so (runs .init_array constructors + JNI_OnLoad) ──
  loaded: LoadedModule('libdemo', base=0x40000000, size=0x32000, symbols=25)
  libc/log calls recorded during constructor + JNI_OnLoad (5):
    · __android_log_print(prio=4, tag='libdemo', fmt='constructor: xor_key=0x%02x seed=0x%08x')
    · __android_log_print(prio=4, tag='libdemo', fmt='JNI_OnLoad: vm=%p reserved=%p')
    · open('/data/local/config.bin', 0x0)
    · __android_log_print(prio=4, tag='libdemo', fmt='JNI_OnLoad: read %ld bytes of config')
    · __android_log_print(prio=4, tag='libdemo', fmt='JNI_OnLoad: signature OK, returning JNI_VERSION_1_6')

── Step 8: Read SECRET_KEY[16] global variable from emulated memory ──
  SECRET_KEY:    ca fe ba be de ad be ef 13 37 42 42 ab cd ef 01  | .........7BB....
  Python-computed DJB2 of key: 0xf8d342db  (matches `g_init_seed`)

── Step 11: Call computeSign('hello world') ──
  raw return  = 0x1019
  jstring     = 'a2ba142f2d28835959725c'
  bp hit at PC=0x40010cd8  (sp=0xc0000000)
    arg0 (JNIEnv*)  = 0x10001000
    arg1 (jobject)  = 0x0
    arg2 (jstring)  = 0x1018

── Step 13: Call decryptString with a hex blob crafted in Python ──
  plaintext  = b'PyUniDbg!'
  cipher hex = '755c704b4c61474204'
  result     = 'PyUniDbg!'

── Step 14: Call isDebuggerAttached() with a fake /proc/self/status ──
  return = 0    (TracerPid=0 in the VFS, so we're 'undetected')
  with TracerPid=4242 -> return = 1    (anti-debug now triggers)

── Step 15: Call addNumbers(100, 23) - integer JNI return ──
  emulator returned = 0xf8d34356
  Python computed   = 0xf8d34356  (= 100 + 23 + djb2(SECRET_KEY))
  match             = True

✓ All steps completed successfully.
```

## Things you can hack from here

- **Hook the syscall layer instead of libc**: replace `add_symbol_hook("read", ...)`
  with `emu.hook.syscall("read")`.
- **Coverage**: enable `emu.coverage` and dump a `drcov` file after the JNI call,
  then load it in IDA / Lighthouse.
- **Concolic**: feed `computeSign` symbolic input and use `pyunidbg.concolic`
  to find inputs that produce a target hash prefix.
- **Frida-bridge**: write a Frida script that hooks `computeSign` and run it
  via `pyunidbg.frida` against this same `.so`.
- **Diff snapshots**: take snapshots before/after the call and use
  `SnapshotManager.diff()` to see exactly which bytes changed.
- **GDB attach**: launch with `pyunidbg debug native/libdemo.so -p 1234` and
  attach with `gdb-multiarch` or VS Code via the DAP server.
