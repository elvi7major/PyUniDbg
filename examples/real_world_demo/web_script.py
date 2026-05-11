# ──────────────────────────────────────────────────────────────────────────────
#  PyUniDbg - Web "Script" tab demo for libdemo.so
#
#  How to use:
#    1. Open the web UI                (pyunidbg-web --port 9090)
#    2. Create a session, then upload  examples/real_world_demo/native/libdemo.so
#    3. Open the "Script" tab, paste this entire file, and click Run.
#
#  Pre-injected globals provided by web/session.py::_do_execute_script:
#      emu     -> the live AndroidEmulator
#      module  -> the loaded LoadedModule (libdemo)
#      print() -> writes a line to the Script-tab output panel
#
#  This script reproduces every step of examples/real_world_demo/analyze.py
#  that can run after the library is loaded.
# ──────────────────────────────────────────────────────────────────────────────

# ── 0. Sanity check ─────────────────────────────────────────────────────────
if module is None:
    print("!! No library loaded. Upload examples/real_world_demo/native/libdemo.so first.")
    raise SystemExit
if "Java_com_example_demo_NativeBridge_computeSign" not in module.symbols:
    print(f"!! Wrong library loaded ({module.name}); expected libdemo.so.")
    raise SystemExit


def section(title):
    print("")
    print("=" * 72)
    print("  " + title)
    print("=" * 72)


def step(n, title):
    print("")
    print(f"-- Step {n}: {title}")


def hexline(label, data):
    hexs = " ".join(f"{b:02x}" for b in data)
    asc = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    print(f"  {label:14s} {hexs}  | {asc}")


# ── 1. Module info ──────────────────────────────────────────────────────────
section(f"Loaded module: {module.name}")
print(f"  base address = 0x{module.base_address:x}")
print(f"  size         = 0x{module.size:x}")
print(f"  jni_onload   = {hex(module.jni_onload) if module.jni_onload else 'N/A'}")
print(f"  arch         = {emu.arch}    is_64bit = {emu.is_64bit}    ptr_size = {emu.pointer_size}")

# ── 2. Memory map ───────────────────────────────────────────────────────────
step(2, "Memory map")
for line in emu.memory.dump_maps().rstrip().splitlines():
    print("  " + line)

# ── 3. Walk the symbol table ────────────────────────────────────────────────
step(3, "Exported symbols")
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

# ── 4. Read SECRET_KEY[16] from emulated memory ─────────────────────────────
step(4, "Read SECRET_KEY[16] global")
secret_sym = module.get_symbol("SECRET_KEY")
secret_data = emu.memory.read(secret_sym.address, secret_sym.size)
hexline("SECRET_KEY:", secret_data)
djb2 = 5381
for b in secret_data:
    djb2 = (((djb2 << 5) + djb2) ^ b) & 0xFFFFFFFF
print(f"  Python DJB2(SECRET_KEY) = 0x{djb2:08x}   (= constructor's g_init_seed)")

# ── 5. Disassemble entry of computeSign ─────────────────────────────────────
step(5, "Disassemble first 16 instructions of computeSign")
sign_addr = module.get_function_address("Java_com_example_demo_NativeBridge_computeSign")
print(f"  computeSign @ 0x{sign_addr:x}")
for addr, mnem, op in emu.disassemble(sign_addr, size=64, count=16):
    print(f"    0x{addr:08x}  {mnem:<8s} {op}")

# ── 6. Inject virtual files needed by post-load JNI calls ───────────────────
# The library's open()/read()/close() were just fixed to bridge to the syscall
# layer (FileOperations + emulator VFS) - so anything we add here is visible
# to the .so.
step(6, "Inject /proc/self/status (TracerPid=0) into the VFS")
fake_status = (
    b"Name:\tsystem_server\n"
    b"State:\tS (sleeping)\n"
    b"Tgid:\t1234\nPid:\t1234\nPPid:\t1\n"
    b"TracerPid:\t0\n"
    b"Uid:\t10042\t10042\t10042\t10042\n"
)
emu.add_virtual_file("/proc/self/status", fake_status)
print(f"  /proc/self/status -> {len(fake_status)} bytes (TracerPid=0)")

# ── 7. Breakpoint at computeSign entry ──────────────────────────────────────
step(7, "Add a breakpoint at computeSign and capture x0..x2")
hits = []

def on_break(addr):
    hits.append({
        "pc":            addr,
        "arg0_jnienv":   emu.cpu.get_arg(0),
        "arg1_jobject":  emu.cpu.get_arg(1),
        "arg2_jstring":  emu.cpu.get_arg(2),
        "sp":            emu.cpu.sp,
    })
    return True  # keep going

emu.hook.add_breakpoint(sign_addr, on_break, name="computeSign-entry")
print("  breakpoint installed")

# ── 8. Call computeSign('hello world') via emu.call_jni ─────────────────────
step(8, "Call computeSign('hello world')")
result = emu.call_jni(
    "Java_com_example_demo_NativeBridge_computeSign",
    kwargs_text="hello world",
)
print(f"  raw return = 0x{result:x}")
print(f"  jstring    = {emu.get_jstring(result)!r}")
if hits:
    h = hits[0]
    print(f"  bp hit at PC=0x{h['pc']:x}  (sp=0x{h['sp']:x})")
    print(f"    arg0 (JNIEnv*)  = 0x{h['arg0_jnienv']:x}")
    print(f"    arg1 (jobject)  = 0x{h['arg1_jobject']:x}")
    print(f"    arg2 (jstring)  = 0x{h['arg2_jstring']:x}")

# ── 9. Snapshot -> mutate -> restore ────────────────────────────────────────
step(9, "Snapshot SECRET_KEY, zero it, observe, then restore")
from pyunidbg.core.snapshots import SnapshotManager
sm = SnapshotManager(emu, compress=False)
snap_id = sm.save(name="pristine", description="before tamper")
print(f"  saved snapshot id={snap_id}")

emu.memory.write(secret_sym.address, b"\x00" * 16)
tampered = emu.call_jni(
    "Java_com_example_demo_NativeBridge_computeSign",
    kwargs_text="hello world",
)
print(f"  with SECRET_KEY zeroed -> '{emu.get_jstring(tampered)}'")

sm.restore(snap_id)
restored = emu.memory.read(secret_sym.address, 16)
hexline("post-restore:", restored)

# ── 10. decryptString round-trip ────────────────────────────────────────────
step(10, "Encrypt in Python, decrypt in emulated lib")
# constructor sets g_xor_key = SECRET_KEY[0] ^ SECRET_KEY[7]
xor_key = secret_data[0] ^ secret_data[7]
plain = b"PyUniDbg!"
cipher_hex = "".join(f"{b ^ xor_key:02x}" for b in plain)
print(f"  plaintext  = {plain!r}")
print(f"  xor_key    = 0x{xor_key:02x}")
print(f"  cipher_hex = {cipher_hex!r}")
out_ptr = emu.call_jni(
    "Java_com_example_demo_NativeBridge_decryptString",
    kwargs_hex=cipher_hex,
)
print(f"  result     = {emu.get_jstring(out_ptr)!r}")

# ── 11. Anti-debug toggle ───────────────────────────────────────────────────
step(11, "isDebuggerAttached() with TracerPid=0 then TracerPid=4242")
detected = emu.call_jni("Java_com_example_demo_NativeBridge_isDebuggerAttached")
print(f"  TracerPid=0    -> return = {detected}")

emu.add_virtual_file(
    "/proc/self/status",
    fake_status.replace(b"TracerPid:\t0", b"TracerPid:\t4242"),
)
detected2 = emu.call_jni("Java_com_example_demo_NativeBridge_isDebuggerAttached")
print(f"  TracerPid=4242 -> return = {detected2}")

# Restore harmless TracerPid for any subsequent runs
emu.add_virtual_file("/proc/self/status", fake_status)

# ── 12. addNumbers - integer JNI return ─────────────────────────────────────
step(12, "Call addNumbers(100, 23) - JNI int return")
add_addr = module.get_function_address("Java_com_example_demo_NativeBridge_addNumbers")
val = emu.call(add_addr, [emu.jni.get_pointer(), 0, 100, 23]) & 0xFFFFFFFF
expected = (100 + 23 + djb2) & 0xFFFFFFFF
print(f"  emulator returned = 0x{val:08x}")
print(f"  Python expected   = 0x{expected:08x}  (= 100 + 23 + djb2(SECRET_KEY))")
print(f"  match             = {val == expected}")

# ── 13. Plain C exports: xor_encrypt + compute_checksum ─────────────────────
step(13, "Call non-JNI helpers xor_encrypt() and compute_checksum()")
xor_addr = module.get_symbol("xor_encrypt").address
cks_addr = module.get_symbol("compute_checksum").address

payload = b"Attack at dawn!!"
buf = emu.memory.allocate(0x100, name="[script-scratch]")
emu.memory.write(buf, payload)
hexline("plaintext:", emu.memory.read(buf, len(payload)))

emu.call(xor_addr, [buf, len(payload), 0x42])
hexline("encrypted:", emu.memory.read(buf, len(payload)))

cks = emu.call(cks_addr, [buf, len(payload)]) & 0xFFFFFFFF
print(f"  compute_checksum -> 0x{cks:08x}")

# Decrypt back in Python (out_byte = in_byte ^ (key + i))
enc = bytearray(emu.memory.read(buf, len(payload)))
for i in range(len(enc)):
    enc[i] ^= (0x42 + i) & 0xFF
print(f"  Python-decrypted match: {bytes(enc) == payload}")

# ── 14. Final memory map ────────────────────────────────────────────────────
step(14, "Final memory map (note the [script-scratch] region)")
for line in emu.memory.dump_maps().rstrip().splitlines():
    print("  " + line)

print("")
print("All script-tab steps completed successfully.")
