# Syscall Reference

This document covers how PyUniDbg intercepts and emulates Linux/Android syscalls, what is implemented, how to hook or override individual syscalls, and how the virtual filesystem connects to file-related syscalls.

---

## Table of Contents

1. [How Syscalls Work in PyUniDbg](#how-syscalls-work-in-pyunidbg)
2. [Hooking Syscalls](#hooking-syscalls)
3. [Registering a Custom Handler](#registering-a-custom-handler)
4. [ARM64 Syscall Table](#arm64-syscall-table)
5. [ARM32 Syscall Table](#arm32-syscall-table)
6. [File Operations](#file-operations)
7. [Memory Operations](#memory-operations)
8. [Process Operations](#process-operations)
9. [Network Operations](#network-operations)
10. [Time Operations](#time-operations)
11. [Signal Operations](#signal-operations)
12. [Virtual Filesystem Integration](#virtual-filesystem-integration)
13. [Errno Values](#errno-values)

---

## How Syscalls Work in PyUniDbg

When native code executes `SVC #0` (ARM64) or `SWI #0` (ARM32), Unicorn raises a `UC_HOOK_INTR` interrupt. The `SyscallHandler` catches this and:

1. Reads the syscall number from `x8` (ARM64) or `r7` (ARM32).
2. Reads up to 6 arguments from `x0–x5` (ARM64) or `r0–r6` (ARM32).
3. Checks `emu.hook` for any user-registered syscall hooks and runs them first.
4. Checks the internal `_custom_handlers` table (via `register_handler`).
5. Falls back to the built-in handler in the appropriate operations module.
6. Writes the return value into `x0` / `r0`.
7. If the syscall is unknown, sets `x0 = -ENOSYS` and logs a warning.

Dispatch priority:

```
User hook (emu.hook.syscall)  →  Custom handler (register_handler)  →  Built-in handler  →  ENOSYS
```

---

## Hooking Syscalls

Use `emu.hook.syscall()` for lightweight interception. See the [Hooks Guide](hooks.md#syscall-hooks) for full details.

```python
from pyunidbg import HookAction

# By name
@emu.hook.syscall("openat")
def on_open(emu, dirfd, path_ptr, flags, mode):
    path = emu.memory.read_string(path_ptr)
    print(f"open({path!r})")
    return HookAction.CONTINUE

# By number (ARM64)
@emu.hook.syscall(172)   # getpid
def on_getpid(emu):
    return 1234   # spoof PID

# Block a syscall entirely
@emu.hook.syscall("connect")
def block_network(emu, *args):
    return -1   # EPERM
```

Returning an integer from the hook replaces the syscall's return value. `HookAction.CONTINUE` lets the built-in handler run normally.

---

## Registering a Custom Handler

For complete replacement of a syscall (bypasses both user hooks and the built-in handler):

```python
# Access the SyscallHandler directly
handler = emu.syscall

# Register by number
handler.register_handler(56, my_openat_handler)   # ARM64 openat = 56

# Unregister
handler.unregister_handler(56)
```

The handler callable receives the raw register arguments (integers):

```python
def my_openat_handler(dirfd, path_ptr, flags, mode):
    path = emu.memory.read_string(path_ptr)
    print(f"custom openat: {path!r}")
    return 3   # return fd=3
```

---

## ARM64 Syscall Table

Key ARM64 (AArch64 Linux) syscall numbers handled by PyUniDbg:

### File I/O

| Number | Name | Description |
|--------|------|-------------|
| 56 | `openat` | Open file relative to directory fd |
| 57 | `close` | Close file descriptor |
| 63 | `read` | Read from fd |
| 64 | `write` | Write to fd |
| 67 | `pread64` | Read at offset |
| 68 | `pwrite64` | Write at offset |
| 65 | `readv` | Scatter read |
| 66 | `writev` | Gather write |
| 62 | `lseek` | Reposition fd |
| 80 | `fstat` | File status |
| 79 | `newfstatat` | File status relative to dir |
| 43 | `statfs` | Filesystem statistics |
| 44 | `fstatfs` | Filesystem statistics by fd |
| 61 | `getdents64` | Read directory entries |
| 17 | `getcwd` | Get working directory |
| 49 | `chdir` | Change directory |
| 50 | `fchdir` | Change directory by fd |
| 34 | `mkdirat` | Create directory |
| 35 | `unlinkat` | Remove file or directory |
| 38 | `renameat` | Rename file |
| 37 | `linkat` | Create hard link |
| 36 | `symlinkat` | Create symbolic link |
| 78 | `readlinkat` | Read symbolic link |
| 48 | `faccessat` | Check file access |
| 52 | `fchmod` | Change file permissions |
| 53 | `fchmodat` | Change permissions relative to dir |
| 55 | `fchown` | Change file owner |
| 54 | `fchownat` | Change owner relative to dir |
| 45 | `truncate` | Truncate file |
| 46 | `ftruncate` | Truncate file by fd |
| 166 | `umask` | Set file creation mask |
| 23 | `dup` | Duplicate file descriptor |
| 24 | `dup3` | Duplicate with flags |
| 59 | `pipe2` | Create pipe with flags |
| 25 | `fcntl` | File control |
| 29 | `ioctl` | Device control |
| 32 | `flock` | File locking |
| 81 | `sync` | Flush filesystem buffers |
| 82 | `fsync` | Sync file data |
| 83 | `fdatasync` | Sync file data only |
| 267 | `syncfs` | Sync filesystem |

### Memory

| Number | Name | Description |
|--------|------|-------------|
| 222 | `mmap` | Map memory |
| 215 | `munmap` | Unmap memory |
| 226 | `mprotect` | Change protection |
| 216 | `mremap` | Remap |
| 214 | `brk` | Change data segment size |
| 228 | `mlock` | Lock memory |
| 233 | `munlock` | Unlock memory |
| 230 | `madvise` | Memory advice |
| 232 | `msync` | Sync memory-mapped file |
| 279 | `memfd_create` | Create anonymous file |

### Process

| Number | Name | Description |
|--------|------|-------------|
| 172 | `getpid` | Get process ID |
| 173 | `getppid` | Get parent PID |
| 178 | `gettid` | Get thread ID |
| 174 | `getuid` | Get user ID |
| 175 | `geteuid` | Get effective UID |
| 176 | `getgid` | Get group ID |
| 177 | `getegid` | Get effective GID |
| 220 | `clone` | Create thread/process |
| 98 | `futex` | Fast userspace mutex |
| 167 | `prctl` | Process control |
| 93 | `exit` | Terminate thread |
| 94 | `exit_group` | Terminate process |
| 160 | `uname` | System information |
| 179 | `getcpu` | Get CPU and NUMA node |
| 261 | `prlimit64` | Get/set resource limits |
| 158 | `sched_yield` | Yield CPU |
| 278 | `getrandom` | Get random bytes |

### Network

| Number | Name | Description |
|--------|------|-------------|
| 198 | `socket` | Create socket |
| 199 | `socketpair` | Create socket pair |
| 200 | `bind` | Bind socket |
| 201 | `listen` | Listen for connections |
| 202 | `accept` | Accept connection |
| 203 | `connect` | Connect socket |
| 210 | `shutdown` | Shutdown socket |
| 204 | `getsockname` | Get socket address |
| 205 | `getpeername` | Get peer address |
| 208 | `setsockopt` | Set socket option |
| 209 | `getsockopt` | Get socket option |
| 206 | `sendto` | Send data |
| 207 | `recvfrom` | Receive data |
| 211 | `sendmsg` | Send message |
| 212 | `recvmsg` | Receive message |
| 235 | `epoll_create1` | Create epoll instance |
| 233 | `epoll_ctl` | Modify epoll interest list |
| 281 | `epoll_pwait` | Wait for epoll events |

### Time

| Number | Name | Description |
|--------|------|-------------|
| 113 | `clock_gettime` | Get clock value |
| 114 | `clock_settime` | Set clock |
| 115 | `clock_getres` | Get clock resolution |
| 115 | `clock_nanosleep` | Sleep with clock |
| 169 | `gettimeofday` | Get time of day |
| 101 | `nanosleep` | Sleep nanoseconds |
| 107 | `timer_create` | Create per-process timer |

### Signals

| Number | Name | Description |
|--------|------|-------------|
| 134 | `rt_sigaction` | Examine/change signal action |
| 135 | `rt_sigprocmask` | Examine/change signal mask |
| 138 | `rt_sigpending` | Examine pending signals |
| 133 | `rt_sigreturn` | Return from signal handler |
| 129 | `kill` | Send signal to process |
| 130 | `tkill` | Send signal to thread |
| 131 | `tgkill` | Send signal to thread in group |
| 132 | `sigaltstack` | Set/get signal stack |

---

## ARM32 Syscall Table

ARM32 uses different numbers. All the same operations are covered. Notable differences:

| ARM64 | ARM32 | Name |
|-------|-------|------|
| 56 | 322 | `openat` |
| 56 | 5 | `open` (ARM32 has both) |
| 63 | 3 | `read` |
| 64 | 4 | `write` |
| 222 | 192 | `mmap` (ARM32 also has `mmap2`=192) |
| 172 | 20 | `getpid` |
| 174 | 24 | `getuid` |
| 134 | 174 | `rt_sigaction` |

ARM32 also includes 32-bit variants: `getuid32` (199), `fstat64` (197), `stat64` (195), etc. PyUniDbg maps these to the same handlers as their 64-bit equivalents.

---

## File Operations

The `FileOperations` module (`android/syscalls/file_ops.py`) maintains:

- An **open file table** mapping file descriptors to VFS paths and offsets.
- Standard descriptors 0 (stdin), 1 (stdout), 2 (stderr) are pre-allocated.
- Files not found in the VFS return `ENOENT`.

### File descriptor lifecycle

```
openat → returns fd (3+)
read / write / lseek / fstat use that fd
close → removes from table
```

`dup` / `dup3` duplicate file descriptors within the table.

### Key behaviours

- `write(1, ...)` and `write(2, ...)` forward to `sys.stdout` / `sys.stderr`.
- `read(0, ...)` returns empty (EOF) by default.
- `fstat` / `newfstatat` on VFS files fills a **complete** `struct stat` — all fields including `st_dev`, `st_ino`, `st_mode`, `st_nlink`, `st_uid`, `st_gid`, `st_rdev`, `st_size`, `st_blksize`, `st_blocks`, and all three timestamps (`st_atime`/`st_mtime`/`st_ctime`) with nanosecond fields. Both ARM64 (128-byte) and ARM32 (88-byte) layouts are supported.
- `getdents64` lists VFS directory entries.
- `ioctl` returns `EINVAL` for unrecognised requests (configurable).

---

## Memory Operations

`MemoryOperations` (`android/syscalls/memory_ops.py`) wraps `emu.memory`:

- `mmap` with `MAP_ANONYMOUS` → `emu.memory.allocate(size)`.
- `mmap` with a file fd → maps the VFS file content into memory.
- `munmap` → `emu.memory.unmap(addr, size)`.
- `mprotect` → `emu.memory.protect(addr, size, prot)`.
- `brk` → returns the current heap break (simplified).
- `mlock` / `munlock` → no-ops (return success).
- `madvise` → no-op.

---

## Process Operations

`ProcessOperations` returns realistic but fixed values:

| Syscall | Returns |
|---------|---------|
| `getpid` | `1000` |
| `getppid` | `1` |
| `gettid` | `1001` |
| `getuid` / `getuid32` | `10000` (app UID) |
| `geteuid` | `10000` |
| `getgid` / `getegid` | `10000` |
| `uname` | `Linux`, `aarch64`, kernel `4.14.0` |
| `sched_yield` | `0` |
| `prctl(PR_SET_NAME, ...)` | logs name, returns 0 |
| `clone` | returns `1002` (fake child TID) |
| `futex` | `FUTEX_WAIT` blocks indefinitely; `FUTEX_WAKE` returns 0 |
| `getrandom` | fills buffer with `os.urandom` |
| `exit` / `exit_group` | stops emulation |

All UIDs/PIDs can be spoofed via syscall hooks.

---

## Network Operations

`NetworkOperations` (`android/syscalls/network_ops.py`) provides stub behaviour:

- `socket` → returns a fake file descriptor. No actual sockets are opened.
- `connect` → returns `0` (success) by default.
- `send` / `sendto` → returns the length (pretends data was sent).
- `recv` / `recvfrom` → returns `0` (EOF / no data) by default.
- `getsockname` / `getpeername` → fills zeroed `sockaddr`.
- `setsockopt` / `getsockopt` → no-ops.
- `epoll_create1` → returns a fake fd.
- `epoll_ctl` → returns 0.
- `epoll_pwait` → returns 0 immediately.

To simulate real network I/O, hook `connect`, `send`, `recv`:

```python
import socket as real_socket

sock = real_socket.socket()

@emu.hook.syscall("connect")
def on_connect(emu, sockfd, addr_ptr, addrlen):
    # extract sockaddr from memory and connect real socket
    return 0

@emu.hook.syscall("recvfrom")
def on_recv(emu, sockfd, buf, count, flags, addr, addrlen):
    data = sock.recv(count)
    emu.memory.write(buf, data)
    return len(data)
```

---

## Time Operations

`TimeOperations` (`android/syscalls/time_ops.py`):

- `clock_gettime(CLOCK_REALTIME, ...)` → real wall time from `time.time()`.
- `clock_gettime(CLOCK_MONOTONIC, ...)` → real monotonic time.
- `gettimeofday` → real wall time.
- `nanosleep` / `clock_nanosleep` → returns `0` without actually sleeping.
- `time` → returns `int(time.time())`.

To freeze the clock (anti-debug bypass):

```python
@emu.hook.syscall("clock_gettime")
def freeze_time(emu, clk_id, tp_ptr):
    # Write ts = {tv_sec=1700000000, tv_nsec=0}
    emu.memory.write_u64(tp_ptr,     1700000000)
    emu.memory.write_u64(tp_ptr + 8, 0)
    return 0
```

Or use the built-in:

```python
from pyunidbg.android.antidebug import TimingBypass
TimingBypass(emu).freeze_clock(1700000000)
```

---

## Signal Operations

`SignalOperations` (`android/syscalls/signal_ops.py`):

- `rt_sigaction` → stores the handler but does not deliver signals.
- `rt_sigprocmask` → stores the mask; no actual signal delivery.
- `kill` / `tkill` / `tgkill` → return 0 without sending signals.
- `sigaltstack` → stores stack info, return 0.

To simulate signal delivery, use a hook callback that calls the stored handler address.

---

## Virtual Filesystem Integration

All file-related syscalls check the VFS before returning `ENOENT`. See [Virtual File System](android.md#virtual-file-system) for how to populate it.

Default VFS contents:

| Path | Content |
|------|---------|
| `/proc/self/cmdline` | `app_process\0` |
| `/proc/self/maps` | (empty) |
| `/proc/self/status` | `Name:\tapp_process\nPid:\t1000\nUid:\t10000\n` |
| `/proc/self/exe` | `/system/bin/app_process` |
| `/system/build.prop` | `ro.build.version.sdk=29\nro.build.version.release=10\n` |
| `/etc/timezone` | `UTC` |
| `/dev/urandom` | 256 zero bytes (overridden by `getrandom`) |
| `/dev/random` | 256 zero bytes |

---

## Errno Values

```python
from pyunidbg.android.syscalls.defs import Errno

Errno.EPERM    # 1  — Operation not permitted
Errno.ENOENT   # 2  — No such file or directory
Errno.ESRCH    # 3  — No such process
Errno.EINTR    # 4  — Interrupted system call
Errno.EIO      # 5  — I/O error
Errno.EBADF    # 9  — Bad file descriptor
Errno.EAGAIN   # 11 — Try again
Errno.ENOMEM   # 12 — Out of memory
Errno.EACCES   # 13 — Permission denied
Errno.EFAULT   # 14 — Bad address
Errno.EBUSY    # 16 — Device or resource busy
Errno.EEXIST   # 17 — File exists
Errno.ENODEV   # 19 — No such device
Errno.ENOTDIR  # 20 — Not a directory
Errno.EISDIR   # 21 — Is a directory
Errno.EINVAL   # 22 — Invalid argument
Errno.ENFILE   # 23 — File table overflow
Errno.EMFILE   # 24 — Too many open files
Errno.ENOSPC   # 28 — No space left on device
Errno.ENOSYS   # 38 — Function not implemented
Errno.ELOOP    # 40 — Too many symbolic links
Errno.ECONNREFUSED  # 111 — Connection refused
Errno.ETIMEDOUT     # 110 — Connection timed out
```

Return a negative errno from a hook to signal an error:

```python
@emu.hook.syscall("openat")
def deny_proc(emu, dirfd, path_ptr, flags, mode):
    path = emu.memory.read_string(path_ptr)
    if "/proc/" in path and path != "/proc/self/maps":
        return -Errno.ENOENT
    return HookAction.CONTINUE
```
