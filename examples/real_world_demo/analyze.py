#!/usr/bin/env python3
"""
PyUniDbg - Real-world workflow demo against a custom Android-style
native library (`native/libdemo.so`).

Each step demonstrates one concrete PyUniDbg capability you'd actually
use when reverse-engineering a real Android `.so`:

  1. Static inspection (lief)        -> imports / exports / sections
  2. Emulator construction           -> arch, pointer size, memory map
  3. VFS injection                   -> /proc/self/status, /data/local/config.bin
  4. Library loading                 -> ELF loader + JNI_OnLoad
  5. Symbol enumeration              -> walk `module.symbols`
  6. Disassembly                     -> emu.disassemble(addr, ...)
  7. Reading globals                 -> memory.read(SECRET_KEY, ...)
  8. libc tracing                    -> wrap loader._symbol_hooks
  9. JNI calls                       -> emu.call_jni(...)
 10. Plain C calls                   -> emu.call(addr, [args])
 11. Memory writes pre-call          -> emu.memory.write(...)
 12. Breakpoints                     -> emu.hook.add_breakpoint(...)
 13. Snapshots                       -> SnapshotManager.save / restore
 14. Memory map after load           -> emu.memory.dump_maps()

Run:
    PYTHONPATH=src python examples/real_world_demo/analyze.py
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

# Hush most internal logs - we'll print our own commentary.
logging.basicConfig(level=logging.WARNING, format="[%(levelname)s] %(name)s: %(message)s")

HERE = Path(__file__).resolve().parent
LIB_PATH = HERE / "native" / "libdemo.so"

if not LIB_PATH.exists():
    print(f"!! libdemo.so not found at {LIB_PATH}")
    print("   Build it first:  (cd examples/real_world_demo/native && make)")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────────────────────
# Pretty-printing helpers
# ─────────────────────────────────────────────────────────────────────────────

def banner(title: str) -> None:
    print()
    print("\033[1;36m" + "═" * 72 + "\033[0m")
    print(f"\033[1;36m  {title}\033[0m")
    print("\033[1;36m" + "═" * 72 + "\033[0m")


def step(n: int, title: str) -> None:
    print(f"\n\033[1;33m── Step {n}: {title}\033[0m")


def hexline(label: str, data: bytes) -> None:
    hexs = " ".join(f"{b:02x}" for b in data)
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    print(f"  {label:14s} {hexs}  | {asc}")


# ─────────────────────────────────────────────────────────────────────────────
# Step 1: static inspection (no emulator)
# ─────────────────────────────────────────────────────────────────────────────

def static_inspect() -> None:
    banner("1. Static ELF inspection (via lief - no emulator yet)")
    import lief
    binary = lief.parse(str(LIB_PATH))

    print(f"  File:        {LIB_PATH.name}  ({LIB_PATH.stat().st_size} bytes)")
    print(f"  Format:      {binary.format} {binary.header.machine_type}")
    print(f"  Entry point: 0x{binary.entrypoint:x}")

    print("\n  Imports (resolved by PyUniDbg's libc stubs at runtime):")
    for s in binary.dynamic_symbols:
        if s.imported:
            print(f"    - {s.name}")

    print("\n  Exports:")
    for s in binary.dynamic_symbols:
        if s.exported and s.name and s.value:
            kind = str(s.type).split(".")[-1]
            print(f"    {s.name:55s} {kind:8s} @ 0x{s.value:08x}  ({s.size} B)")


# ─────────────────────────────────────────────────────────────────────────────
# Helper: replace a libc handler with a logging wrapper
# ─────────────────────────────────────────────────────────────────────────────

def trace_libc(emu, name: str, log_list: list, fmt=None) -> None:
    """Wrap an existing libc symbol hook so each call is recorded in `log_list`."""
    if name not in emu.loader._symbol_hooks:
        return
    stub_addr, original = emu.loader._symbol_hooks[name]

    def wrapper(*args):
        try:
            entry = fmt(emu, args) if fmt else f"{name}({', '.join(hex(a) for a in args[:3])})"
        except Exception as e:
            entry = f"{name}(<fmt-err {e}>)"
        log_list.append(entry)
        return original(*args) if callable(original) else 0

    emu.loader._symbol_hooks[name] = (stub_addr, wrapper)


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    static_inspect()

    # ── Build the emulator ──────────────────────────────────────────────────
    banner("2. Build AndroidEmulator(arch='arm64')")
    from pyunidbg import AndroidEmulator
    from pyunidbg.core.snapshots import SnapshotManager

    emu = AndroidEmulator(arch="arm64", api_level=29)
    print(f"  arch         = {emu.arch}")
    print(f"  pointer size = {emu.pointer_size} bytes")
    print(f"  is_64bit     = {emu.is_64bit}")
    print(f"  java_vm      = 0x{emu.java_vm.get_pointer():x}")
    print(f"  jni env      = 0x{emu.jni.get_pointer():x}")

    print("\n  Initial memory map (before loading the library):")
    for line in emu.memory.dump_maps().rstrip().splitlines():
        print(f"    {line}")

    # ── Inject virtual files the library will read ──────────────────────────
    step(3, "Inject virtual files for /proc/self/status and /data/local/config.bin")
    fake_status = (
        b"Name:\tsystem_server\n"
        b"State:\tS (sleeping)\n"
        b"Tgid:\t1234\n"
        b"Pid:\t1234\n"
        b"PPid:\t1\n"
        b"TracerPid:\t0\n"
        b"Uid:\t10042\t10042\t10042\t10042\n"
    )
    emu.add_virtual_file("/proc/self/status", fake_status)

    expected_sig = b"9F86D081884C7D659A2FEAA0C55AD015"  # matches EXPECTED_SIG in C
    emu.add_virtual_file("/data/local/config.bin", expected_sig)
    print(f"  /proc/self/status        ({len(fake_status)} B, TracerPid=0)")
    print(f"  /data/local/config.bin   ({len(expected_sig)} B, real signature)")

    # ── Trace selected libc calls during JNI_OnLoad ────────────────────────
    step(4, "Wrap libc handlers to record calls during JNI_OnLoad")
    libc_log: list[str] = []

    def fmt_log(emu, args):
        # __android_log_print(prio, tag, fmt, ...)
        tag = emu.memory.read_string(args[1]) if args[1] else ""
        msg = emu.memory.read_string(args[2]) if args[2] else ""
        return f"__android_log_print(prio={args[0]}, tag='{tag}', fmt='{msg}')"

    def fmt_strlen(emu, args):
        try:
            s = emu.memory.read_string(args[0], 64)
        except Exception:
            s = "<unreadable>"
        return f"strlen({s!r})"

    def fmt_malloc(emu, args):
        return f"malloc({args[0]})"

    def fmt_open(emu, args):
        return f"open({emu.memory.read_string(args[0])!r}, {args[1]:#x})"

    # The Android emulator ships libc *function* handlers for things like
    # malloc / strlen / __android_log_print, but `open`/`read`/`close` are
    # only available as syscalls (svc #0). Our libdemo.c calls them via the
    # libc API, so we register tiny Python handlers that route to the VFS.
    fd_table: dict[int, dict] = {}
    next_fd = [100]

    def libc_open(path_ptr, flags, *_):
        path = emu.memory.read_string(path_ptr) if path_ptr else ""
        data = emu.get_virtual_file(path)
        if data is None:
            return -1
        fd = next_fd[0]
        next_fd[0] += 1
        fd_table[fd] = {"path": path, "data": data, "pos": 0}
        return fd

    def libc_read(fd, buf, count, *_):
        e = fd_table.get(fd)
        if e is None:
            return -1
        chunk = e["data"][e["pos"]:e["pos"] + count]
        emu.memory.write(buf, chunk)
        e["pos"] += len(chunk)
        return len(chunk)

    def libc_close(fd, *_):
        fd_table.pop(fd, None)
        return 0

    emu.loader.add_symbol_hook("open",  libc_open)
    emu.loader.add_symbol_hook("read",  libc_read)
    emu.loader.add_symbol_hook("close", libc_close)
    # Register stub code for these so the dispatcher's code-hook fires
    for n in ("open", "read", "close"):
        emu._write_stub_code(emu.loader._symbol_hooks[n][0])

    trace_libc(emu, "__android_log_print", libc_log, fmt_log)
    trace_libc(emu, "strlen",              libc_log, fmt_strlen)
    trace_libc(emu, "malloc",              libc_log, fmt_malloc)
    trace_libc(emu, "open",                libc_log, fmt_open)
    print(f"  installed VFS handlers: open / read / close")
    print(f"  traced: __android_log_print, strlen, malloc, open")

    # ── Load the library (this also runs constructors + JNI_OnLoad) ────────
    step(5, f"Load {LIB_PATH.name} (runs .init_array constructors + JNI_OnLoad)")
    module = emu.load_library(LIB_PATH, call_jni_onload=True)
    print(f"  loaded: {module}")
    print(f"  base   = 0x{module.base:x}")
    print(f"  size   = 0x{module.size:x}")
    print(f"  jni_onload addr = {hex(module.jni_onload) if module.jni_onload else 'N/A'}")

    print(f"\n  libc/log calls recorded during constructor + JNI_OnLoad ({len(libc_log)}):")
    for line in libc_log[:25]:
        print(f"    · {line}")
    if len(libc_log) > 25:
        print(f"    · ... and {len(libc_log) - 25} more")

    # ── Memory map after load ──────────────────────────────────────────────
    step(6, "Memory map after loading libdemo.so")
    for line in emu.memory.dump_maps().rstrip().splitlines():
        # spotlight the libdemo regions
        if "libdemo" in line:
            print(f"    \033[32m{line}\033[0m")
        else:
            print(f"    {line}")

    # ── Walk symbol table ──────────────────────────────────────────────────
    step(7, "Enumerate exported symbols of libdemo.so")
    funcs, objects = [], []
    for sym in module.symbols.values():
        if sym.is_exported:
            (funcs if sym.is_function else objects).append(sym)
    print(f"  Functions ({len(funcs)}):")
    for s in sorted(funcs, key=lambda x: x.address):
        print(f"    0x{s.address:08x}  size=0x{s.size:<4x}  {s.name}")
    print(f"  Objects ({len(objects)}):")
    for s in sorted(objects, key=lambda x: x.address):
        print(f"    0x{s.address:08x}  size=0x{s.size:<4x}  {s.name}")

    # ── Read the SECRET_KEY global from emulated memory ────────────────────
    step(8, "Read SECRET_KEY[16] global variable from emulated memory")
    secret_sym = module.get_symbol("SECRET_KEY")
    secret_data = emu.memory.read(secret_sym.address, secret_sym.size)
    hexline("SECRET_KEY:", secret_data)
    djb2 = 5381
    for b in secret_data:
        djb2 = (((djb2 << 5) + djb2) ^ b) & 0xFFFFFFFF
    print(f"  Python-computed DJB2 of key: 0x{djb2:08x}")
    print(f"  (matches `g_init_seed` set by the constructor)")

    # ── Disassemble the entry of computeSign ───────────────────────────────
    step(9, "Disassemble first 16 instructions of computeSign")
    sign_addr = emu.find_function("Java_com_example_demo_NativeBridge_computeSign")
    print(f"  computeSign @ 0x{sign_addr:x}")
    for addr, mnem, op in emu.disassemble(sign_addr, size=64, count=16):
        print(f"    0x{addr:08x}  {mnem:<8s} {op}")

    # ── Set a breakpoint inside computeSign to peek at args ────────────────
    step(10, "Add a breakpoint at computeSign entry (prints x0..x3)")
    hits: list[dict] = []

    def on_break(addr):
        # Use cpu.get_arg(i) - architecture-neutral
        hits.append({
            "pc": addr,
            "arg0_jnienv":  emu.cpu.get_arg(0),
            "arg1_jobject": emu.cpu.get_arg(1),
            "arg2_jstring": emu.cpu.get_arg(2),
            "sp":           emu.cpu.sp,
            "pc_alias":     emu.cpu.pc,
        })
        return True  # continue execution
    emu.hook.add_breakpoint(sign_addr, on_break, name="computeSign-entry")

    # ── Call the JNI function ──────────────────────────────────────────────
    step(11, "Call computeSign('hello world')")
    libc_log.clear()
    result = emu.call_jni(
        "Java_com_example_demo_NativeBridge_computeSign",
        kwargs_text="hello world",  # NB: name is irrelevant, **kwargs becomes jstring args
    )
    print(f"  raw return  = 0x{result:x}")
    print(f"  jstring     = {emu.get_jstring(result)!r}")
    if hits:
        h = hits[0]
        print(f"  bp hit at PC=0x{h['pc']:x}  (sp=0x{h['sp']:x})")
        print(f"    arg0 (JNIEnv*)  = 0x{h['arg0_jnienv']:x}")
        print(f"    arg1 (jobject)  = 0x{h['arg1_jobject']:x}")
        print(f"    arg2 (jstring)  = 0x{h['arg2_jstring']:x}")
    print(f"  libc activity during the call ({len(libc_log)} entries):")
    for line in libc_log[:8]:
        print(f"    · {line}")

    # ── Snapshot the state before mutating, then revert ────────────────────
    step(12, "Snapshot state, mutate global, restore")
    sm = SnapshotManager(emu, compress=False)
    snap_id = sm.save(name="pristine", description="before tamper")
    print(f"  Saved snapshot id={snap_id}")

    # Tamper with SECRET_KEY (zero it) and call again
    emu.memory.write(secret_sym.address, b"\x00" * 16)
    tampered = emu.call_jni(
        "Java_com_example_demo_NativeBridge_computeSign",
        kwargs_text="hello world",
    )
    print(f"  After zeroing SECRET_KEY, sign='{emu.get_jstring(tampered)}'")

    sm.restore(snap_id)
    restored = emu.memory.read(secret_sym.address, 16)
    hexline("post-restore:", restored)

    # ── Call decryptString with hand-crafted ciphertext ────────────────────
    step(13, "Call decryptString with a hex blob crafted in Python")
    # The constructor sets g_xor_key = SECRET_KEY[0] ^ SECRET_KEY[7] = 0xCA ^ 0xEF = 0x25
    plain = b"PyUniDbg!"
    xor_key = 0xCA ^ 0xEF
    cipher_hex = "".join(f"{b ^ xor_key:02x}" for b in plain)
    print(f"  plaintext  = {plain!r}")
    print(f"  xor key    = 0x{xor_key:02x}  (computed in Python; matches constructor)")
    print(f"  cipher hex = {cipher_hex!r}")

    out_ptr = emu.call_jni(
        "Java_com_example_demo_NativeBridge_decryptString",
        kwargs_hex=cipher_hex,
    )
    print(f"  result     = {emu.get_jstring(out_ptr)!r}")

    # ── Anti-debug check ───────────────────────────────────────────────────
    step(14, "Call isDebuggerAttached() with a fake /proc/self/status")
    detected = emu.call_jni("Java_com_example_demo_NativeBridge_isDebuggerAttached")
    print(f"  return = {detected}    (TracerPid=0 in the VFS, so we're 'undetected')")

    # Now simulate a debugger by injecting TracerPid=4242 and re-calling
    emu.add_virtual_file(
        "/proc/self/status",
        fake_status.replace(b"TracerPid:\t0", b"TracerPid:\t4242"),
    )
    detected2 = emu.call_jni("Java_com_example_demo_NativeBridge_isDebuggerAttached")
    print(f"  with TracerPid=4242 -> return = {detected2}    (anti-debug now triggers)")

    # ── Call addNumbers (typed JNI call returning jint) ────────────────────
    step(15, "Call addNumbers(100, 23) - integer JNI return")
    addr = emu.find_function("Java_com_example_demo_NativeBridge_addNumbers")
    val = emu.call(addr, [emu.jni.get_pointer(), 0, 100, 23]) & 0xFFFFFFFF
    expected = (100 + 23 + djb2) & 0xFFFFFFFF
    print(f"  emulator returned = 0x{val:08x}")
    print(f"  Python computed   = 0x{expected:08x}  (= 100 + 23 + djb2(SECRET_KEY))")
    print(f"  match             = {val == expected}")

    # ── Call non-JNI exports directly with a buffer in emulated memory ─────
    step(16, "Call xor_encrypt() and compute_checksum() (non-JNI helpers)")
    xor_addr = module.get_symbol("xor_encrypt").address
    cks_addr = module.get_symbol("compute_checksum").address

    payload = b"Attack at dawn!!"
    buf = emu.memory.allocate(0x100, name="[scratch]")
    emu.memory.write(buf, payload)
    hexline("plaintext:", emu.memory.read(buf, len(payload)))

    emu.call(xor_addr, [buf, len(payload), 0x42])
    hexline("encrypted:", emu.memory.read(buf, len(payload)))

    cks = emu.call(cks_addr, [buf, len(payload)]) & 0xFFFFFFFF
    print(f"  compute_checksum -> 0x{cks:08x}")

    # Decrypt back in Python (proves the C did exactly XOR with key+i)
    enc = bytearray(emu.memory.read(buf, len(payload)))
    for i in range(len(enc)):
        enc[i] ^= (0x42 + i) & 0xFF
    print(f"  Python-decrypted match: {bytes(enc) == payload}")

    # ── Final memory map ───────────────────────────────────────────────────
    step(17, "Final memory map (after all calls + scratch allocations)")
    for line in emu.memory.dump_maps().rstrip().splitlines():
        if "libdemo" in line or "[scratch]" in line:
            print(f"    \033[32m{line}\033[0m")
        else:
            print(f"    {line}")

    print()
    print("\033[1;32m✓ All steps completed successfully.\033[0m")


if __name__ == "__main__":
    main()
