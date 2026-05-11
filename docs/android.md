# Android Emulator

This document covers everything specific to the Android emulation layer: `AndroidEmulator`, the high-level `NativeLibrary` wrapper, the virtual filesystem, anti-debug bypasses, and the fake ART runtime.

For the JNI API see [JNI Reference](jni.md).
For syscall details see [Syscall Reference](syscalls.md).

---

## Table of Contents

1. [AndroidEmulator](#androidemulator)
2. [NativeLibrary (high-level wrapper)](#nativelibrary)
3. [Virtual File System](#virtual-file-system)
4. [Anti-Debug Bypasses](#anti-debug-bypasses)
5. [Fake ART Runtime (libart)](#fake-art-runtime-libart)
6. [libc Stubs](#libc-stubs)
7. [Android Syscalls](#android-syscalls)

---

## AndroidEmulator

```python
from pyunidbg.android import AndroidEmulator
```

Extends `Emulator` (see [API Reference](api-reference.md)) with the full Android stack.

### Constructor

```python
AndroidEmulator(
    arch: str | Architecture = "arm64",
    api_level: int = 29,
    **kwargs,          # forwarded to EmulatorConfig
)
```

| Parameter | Default | Description |
|-----------|---------|-------------|
| `arch` | `"arm64"` | `"arm"` or `"arm64"` |
| `api_level` | `29` | Android API level (affects syscall behaviour) |
| `trace_instructions` | `False` | Log every executed instruction |
| `verbose` | `False` | Extra debug output |

```python
emu = AndroidEmulator(arch="arm64", api_level=33)
emu = AndroidEmulator(arch="arm",   api_level=21)   # older 32-bit target
```

### Additional properties

| Property | Type | Description |
|----------|------|-------------|
| `jni` | `JNIEnv` | Full JNI environment |
| `java_vm` | `JavaVM` | JavaVM pointer (for `JNI_OnLoad`) |
| `libc` | `LibcHandler` | libc stub handler |
| `art` | `ArtRuntime` | Fake ART runtime |
| `loader` | `ELFLoader` | ELF parser / loader |
| `syscall` | `SyscallHandler` | Syscall dispatcher |

### Loading libraries

#### `load_library(path, call_jni_onload=True) → LoadedModule`

Loads an ELF `.so`, maps its segments, applies relocations, and (by default) calls `JNI_OnLoad`.

```python
lib = emu.load_library("libnative.so")
lib = emu.load_library("libnative.so", call_jni_onload=False)
```

Load-order matters. Depend-upon libraries must be loaded first:

```python
emu.load_library("libcrypto.so")
emu.load_library("libssl.so")
lib = emu.load_library("libapp.so")
```

#### `call_jni_onload(module) → int`

Manually call `JNI_OnLoad(JavaVM*, void*)` for a module.

```python
version = emu.call_jni_onload(lib)
print(f"JNI version: {version:#x}")  # usually 0x00010006 (JNI 1.6)
```

### Calling JNI functions

#### `call_jni(method_name, args=None, jclass=None, jobject=None) → Any`

Convenience wrapper that prepends `JNIEnv*` and `jclass` / `jobject` automatically.

```python
result = emu.call_jni(
    "Java_com_example_Native_encrypt",
    args=["hello"],        # str → jstring auto-conversion
)
```

#### `call(address, args)` (inherited)

Lower-level call — you manage all arguments yourself.

```python
sym = lib.find_symbol("Java_com_example_Native_encrypt")
jstr = emu.jni.new_string_utf("hello")
result = emu.call(sym.address, args=[
    emu.jni.env_ptr,
    0,          # jclass / jobject
    jstr,
])
```

### Utility methods

#### `find_function(name) → int | None`

Search all loaded modules for a symbol by name.

```python
addr = emu.find_function("Java_com_example_Native_init")
```

#### `add_virtual_file(path, data: bytes)`

Add a file to the virtual filesystem so native code can `open()` it.

```python
emu.add_virtual_file("/proc/self/maps", b"40000000-40010000 r-xp ...\n")
```

#### `hexdump(address, size)` (inherited)

```python
print(emu.hexdump(buf, 64))
```

---

## NativeLibrary

```python
from pyunidbg.android import NativeLibrary
```

A high-level one-stop wrapper for the single most common workflow: load one `.so` and call JNI functions from it.

### Constructor

```python
NativeLibrary(
    library_path: str | Path,
    arch: str = "arm64",
    api_level: int = 23,
    apk_path: str | Path | None = None,
    package_name: str = "com.example.app",
    auto_bypass: bool = True,
    verbose: bool = False,
)
```

| Parameter | Description |
|-----------|-------------|
| `library_path` | Path to the `.so` file to load |
| `arch` | `"arm"` or `"arm64"` |
| `api_level` | Android API level |
| `apk_path` | Optional APK — the RSA certificate is extracted and made available to the native code via the VFS |
| `package_name` | Used to build virtual paths like `/data/app/<package>/` |
| `auto_bypass` | Patch `strncmp` to always return 0 (bypasses signature checks) |
| `verbose` | Enable `DEBUG` logging |

```python
lib = NativeLibrary(
    "libnative.so",
    arch="arm64",
    apk_path="base.apk",
    package_name="com.example.targetapp",
)
```

### `call(offset_or_name, *args, context=False, jni=True, raw=False) → Any`

Call a native function with automatic argument conversion.

| Parameter | Description |
|-----------|-------------|
| `offset_or_name` | Symbol name (`str`) or integer offset from library base |
| `*args` | Positional arguments — type-converted automatically (see table below) |
| `context` | Prepend `JNIEnv*`, `jclass`, and an Android `Context` object |
| `jni` | Prepend `JNIEnv*` and a `jobject` (default `True`) |
| `raw` | Return raw `int` instead of trying to decode a `jstring` result |

**Automatic type conversions for `*args`:**

| Python type | JNI type |
|-------------|----------|
| `str` | `jstring` (via `NewStringUTF`) |
| `bytes` | `jbyteArray` (via `NewByteArray`) |
| `dict` | `jstring` of `json.dumps(d)` |
| `bool` | `jboolean` (1 or 0) |
| `int` / other | passed through as-is |

```python
result = lib.call(
    "Java_com_example_Native_getSign",
    "userId",              # → jstring
    {"key": "value"},      # → jstring (JSON)
    b"\x00\x01\x02",       # → jbyteArray
    context=True,
)
print(result)   # decoded jstring result, or raw int
```

### `bypass_signature_check()`

Patches the `strncmp` stub to always return `0`, bypassing APK signature verification in `JNI_OnLoad`. Called automatically when `auto_bypass=True`.

```python
lib.bypass_signature_check()
```

### Direct emulator access

```python
lib.emulator        # AndroidEmulator instance
lib.jni             # JNIEnv instance
lib.module          # LoadedModule for the .so
```

---

## Virtual File System

The VFS intercepts `open`, `read`, `write`, `stat`, `fstat`, `close`, and related syscalls. This prevents native code from reading your real filesystem.

The `fstat` syscall returns a complete `struct stat` with all fields populated (st_dev, st_ino, st_mode, st_nlink, st_uid, st_gid, st_rdev, st_size, st_blksize, st_blocks, and all three timestamp fields with nanosecond precision) for both ARM64 (128-byte struct) and ARM32 (88-byte struct).

### Adding files

```python
# Single file
emu.add_virtual_file("/proc/self/status", b"Name:\tmyapp\nState:\tR\n")

# Multiple files
emu.add_virtual_file("/proc/self/maps",  open("fake_maps.txt", "rb").read())
emu.add_virtual_file("/dev/urandom",     b"\x00" * 4096)
```

### Common files native code reads

| Path | Why it matters |
|------|---------------|
| `/proc/self/status` | Anti-debug: checks `TracerPid` field |
| `/proc/self/maps` | Anti-debug: detects injected libraries |
| `/proc/self/cmdline` | Reads the process name |
| `/dev/urandom` | Random number generation |
| `/system/build.prop` | Device fingerprint / model |
| `/data/app/<pkg>/base.apk` | APK access from native code |
| `/data/misc/keystore/` | Keystore operations |

### Pre-built fake `/proc/self/status`

Use the anti-debug bypass helpers rather than writing the file manually — they know which fields to fake:

```python
from pyunidbg.android.antidebug import AntiDebugBypass

bypass = AntiDebugBypass(emu)
bypass.enable_proc_bypass()   # fakes /proc/self/status and /proc/self/maps
```

---

## Anti-Debug Bypasses

```python
from pyunidbg.android.antidebug import AntiDebugBypass
```

Most production Android apps use multiple anti-debug techniques. PyUniDbg ships bypass handlers for all common ones.

### `AntiDebugBypass`

```python
bypass = AntiDebugBypass(emu)
```

#### `enable_all()`

Enable every bypass at once.

```python
bypass.enable_all()
```

#### Individual bypasses

| Method | Technique bypassed |
|--------|--------------------|
| `enable_timing_bypass()` | `gettimeofday` / `clock_gettime` / `time` — returns frozen clock |
| `enable_ptrace_bypass()` | `ptrace(PTRACE_TRACEME)` — returns success without actually tracing |
| `enable_proc_bypass()` | `/proc/self/status` (`TracerPid: 0`), `/proc/self/maps` (removes injected libs) |
| `enable_signal_bypass()` | `SIGTRAP` / `SIGSTOP` signal handlers — disarmed |
| `enable_java_bypass()` | `Debug.isDebuggerConnected()`, `BuildConfig.DEBUG` — returns `false` |

```python
bypass = AntiDebugBypass(emu)
bypass.enable_timing_bypass()
bypass.enable_ptrace_bypass()
bypass.enable_proc_bypass()
```

### Individual bypass classes

For more control, instantiate each bypass class directly:

```python
from pyunidbg.android.antidebug import TimingBypass, ProcBypass

timing = TimingBypass(emu)
timing.freeze_clock(timestamp=1700000000)   # pin clock to a specific UNIX time

proc = ProcBypass(emu)
proc.set_tracer_pid(0)                      # TracerPid: 0
proc.hide_library("frida-agent")            # remove from /proc/self/maps
```

---

## Fake ART Runtime (libart)

```python
art = emu.art   # ArtRuntime instance
```

The fake `libart.so` lets you intercept Java-layer events that the native code triggers via JNI callbacks. Without it, any native code that calls back into the Java layer (e.g. to load a class, call a method, or throw an exception) would crash.

### Hooking Java events

```python
@art.hooks.on_class_load("com.example.*")
def on_class_load(event):
    print(f"Class loaded: {event.class_name}")

@art.hooks.on_method_enter("com.example.Crypto", "encrypt")
def on_enter(event):
    print(f"encrypt() called with: {event.args}")

@art.hooks.on_method_exit("com.example.Crypto", "encrypt")
def on_exit(event):
    print(f"encrypt() returned: {event.return_value}")

@art.hooks.on_exception("java.lang.IllegalArgumentException")
def on_exception(event):
    print(f"Exception: {event.message}")
```

### Event types

| Event class | Fires when |
|-------------|-----------|
| `ClassLoadEvent` | `FindClass` is called |
| `ClassInitEvent` | Class static initialiser runs |
| `MethodEnterEvent` | JNI method entry (`CallXxxMethod`) |
| `MethodExitEvent` | JNI method return |
| `FieldReadEvent` | `GetXxxField` / `GetStaticXxxField` |
| `FieldWriteEvent` | `SetXxxField` / `SetStaticXxxField` |
| `ObjectAllocEvent` | `AllocObject` / `NewObject` |
| `ObjectFreeEvent` | Object garbage-collected |
| `ExceptionEvent` | `Throw` / `ThrowNew` |
| `GCEvent` | Garbage collection triggered |
| `DexLoadEvent` | DEX file loaded at runtime |
| `NativeBindEvent` | `RegisterNatives` called |

### Replacing Java method implementations

```python
from pyunidbg.android.libart.hooks import MethodReplacer

replacer = MethodReplacer(art)

# Replace String.valueOf(int) to always return "42"
@replacer.replace("java.lang.String", "valueOf", "(I)Ljava/lang/String;")
def fake_value_of(env, jclass, i):
    return emu.jni.new_string_utf("42")
```

---

## libc Stubs

`AndroidEmulator` registers Python handlers for 100+ standard C library functions. They are mapped at `0xDEAD0000`–`0xDEADFFFF`.

### Covered categories

| Category | Functions |
|----------|-----------|
| String | `strlen`, `strcpy`, `strcat`, `strcmp`, `strncmp`, `strstr`, `strtok`, … |
| Memory | `malloc`, `free`, `calloc`, `realloc`, `memcpy`, `memmove`, `memset`, `memcmp` |
| I/O | `printf`, `sprintf`, `snprintf`, `fprintf`, `fopen`, `fread`, `fwrite`, `fclose` |
| stdlib | `atoi`, `atol`, `strtol`, `strtoul`, `rand`, `srand`, `exit`, `abort` |
| Math | `sin`, `cos`, `tan`, `sqrt`, `pow`, `floor`, `ceil`, `fabs` |
| pthread | `pthread_create`, `pthread_join`, `pthread_mutex_lock`, `pthread_cond_wait`, … |
| wchar | `wcslen`, `wcscpy`, `wcscat`, `wcscmp`, `swprintf`, `vswprintf`, … |
| time | `time`, `clock`, `gettimeofday`, `clock_gettime`, `strftime`, `strptime`, … |
| C++ | `operator new`, `operator delete`, `__cxa_throw`, `__cxa_atexit` |
| Fortified | `__strlen_chk`, `__memcpy_chk`, `__sprintf_chk`, … |
| Android | `__android_log_print`, `dlopen`, `dlsym`, `dlclose` |

### Overriding a libc function

```python
# Replace malloc to track allocations
original_malloc = emu.libc.get_function("malloc")

def tracking_malloc(size):
    ptr = original_malloc(size)
    print(f"malloc({size}) → {ptr:#x}")
    return ptr

emu.libc.register_function("malloc", tracking_malloc)
```

---

## Android Syscalls

All Linux syscalls issued by the native code are intercepted by `SyscallHandler` and routed to Python handlers in `android/syscalls/`.

### Covered syscall groups

| Module | Syscalls |
|--------|---------|
| `file_ops.py` | `open`, `openat`, `read`, `write`, `close`, `stat`, `fstat` (full struct), `lstat`, `lseek`, `dup`, `mmap`, `munmap` |
| `memory_ops.py` | `mmap`, `munmap`, `mprotect`, `madvise`, `brk`, `mremap` |
| `network_ops.py` | `socket`, `connect`, `bind`, `listen`, `accept`, `send`, `recv`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt` |
| `process_ops.py` | `getpid`, `getuid`, `gettid`, `getppid`, `clone`, `fork`, `execve`, `exit`, `wait4` |
| `signal_ops.py` | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `kill`, `tgkill` |
| `time_ops.py` | `nanosleep`, `clock_gettime`, `gettimeofday`, `clock_nanosleep` |

### Hooking a syscall

```python
@emu.hook.syscall("openat")
def on_openat(emu, dirfd, pathname_ptr, flags, mode):
    path = emu.memory.read_string(pathname_ptr)
    print(f"openat({dirfd}, {path!r}, flags={flags:#o})")
    return HookAction.CONTINUE
```

### Replacing a syscall

Return an integer directly from the hook to override the syscall result:

```python
@emu.hook.syscall("getpid")
def fake_getpid(emu):
    return 1234   # spoof PID
```
