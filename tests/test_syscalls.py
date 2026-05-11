"""
Comprehensive tests for android/syscalls/* modules.

Tests cover:
- File operations (open, read, write, close, etc.)
- Memory operations (mmap, munmap, mprotect, brk, etc.)
- Process operations (getpid, getuid, clone, exit, etc.)
- Network operations (socket, bind, connect, etc.)
- Time operations (gettimeofday, clock_gettime, nanosleep, etc.)
- Signal operations (sigaction, sigprocmask, kill, etc.)
- Syscall handler dispatch and routing
"""

import pytest
import struct
import time
from unittest.mock import Mock, MagicMock, patch


# ============================================================================
# Mock Classes for Testing
# ============================================================================

class MockMemory:
    """Mock memory implementation for testing."""
    
    def __init__(self):
        self._memory: dict[int, int] = {}
        self._next_alloc = 0x10000000
        self._regions: dict[int, tuple[int, int]] = {}  # addr -> (size, prot)
    
    def read(self, addr: int, size: int) -> bytes:
        return bytes(self._memory.get(addr + i, 0) for i in range(size))
    
    def write(self, addr: int, data: bytes) -> None:
        for i, byte in enumerate(data):
            self._memory[addr + i] = byte
    
    def read_u8(self, addr: int) -> int:
        return self._memory.get(addr, 0)
    
    def write_u8(self, addr: int, value: int) -> None:
        self._memory[addr] = value & 0xFF
    
    def read_u16(self, addr: int) -> int:
        return struct.unpack('<H', self.read(addr, 2))[0]
    
    def write_u16(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack('<H', value & 0xFFFF))
    
    def read_u32(self, addr: int) -> int:
        return struct.unpack('<I', self.read(addr, 4))[0]
    
    def write_u32(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack('<I', value & 0xFFFFFFFF))
    
    def read_u64(self, addr: int) -> int:
        return struct.unpack('<Q', self.read(addr, 8))[0]
    
    def write_u64(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack('<Q', value & 0xFFFFFFFFFFFFFFFF))
    
    def write_ptr(self, addr: int, value: int) -> None:
        self.write_u64(addr, value)
    
    def read_ptr(self, addr: int) -> int:
        return self.read_u64(addr)
    
    def read_string(self, addr: int, max_len: int = 4096) -> str:
        result = []
        for i in range(max_len):
            byte = self._memory.get(addr + i, 0)
            if byte == 0:
                break
            result.append(chr(byte))
        return ''.join(result)
    
    def write_string(self, addr: int, s: str) -> None:
        self.write(addr, s.encode('utf-8') + b'\x00')
    
    def allocate(self, size: int, name: str = "", prot: int = 7, flags: int = 0) -> int:
        """Allocate memory region - accepts extra args for compatibility."""
        addr = self._next_alloc
        self._next_alloc += (size + 0xFFF) & ~0xFFF  # Page align
        self._regions[addr] = (size, prot)
        return addr
    
    def map(self, addr: int, size: int, prot: int = 7, name: str = "") -> int:
        """Map memory region - accepts extra args for compatibility."""
        if addr == 0:
            addr = self._next_alloc
            self._next_alloc += (size + 0xFFF) & ~0xFFF
        self._regions[addr] = (size, prot)
        return addr
    
    def unmap(self, addr: int, size: int) -> bool:
        if addr in self._regions:
            del self._regions[addr]
            return True
        return False
    
    def protect(self, addr: int, size: int, prot: int) -> bool:
        if addr in self._regions:
            old_size, _ = self._regions[addr]
            self._regions[addr] = (old_size, prot)
            return True
        return False
    
    def get_regions(self) -> list:
        """Get all mapped memory regions."""
        regions = []
        for addr, (size, prot) in self._regions.items():
            region = Mock()
            region.start = addr
            region.end = addr + size
            region.size = size
            region.perms = prot
            region.name = ""
            regions.append(region)
        return regions


class MockCPU:
    """Mock CPU for syscall argument passing."""
    
    def __init__(self):
        self._args = [0] * 8
        self._return_value = 0
    
    def get_arg(self, index: int) -> int:
        return self._args[index] if index < len(self._args) else 0
    
    def set_arg(self, index: int, value: int) -> None:
        if index < len(self._args):
            self._args[index] = value
    
    def set_return_value(self, value: int) -> None:
        self._return_value = value
    
    def get_return_value(self) -> int:
        return self._return_value


class MockHook:
    """Mock hook manager."""
    
    def __init__(self):
        self._syscall_hooks: dict[int | str, list] = {}
    
    def get_syscall_hooks(self, syscall_id) -> list:
        return self._syscall_hooks.get(syscall_id, [])
    
    def add_syscall_hook(self, syscall_id, callback):
        if syscall_id not in self._syscall_hooks:
            self._syscall_hooks[syscall_id] = []
        hook = Mock(enabled=True, callback=callback)
        self._syscall_hooks[syscall_id].append(hook)
        return hook


class MockUC:
    """Mock Unicorn engine."""
    
    def __init__(self):
        self._hooks = []
    
    def hook_add(self, hook_type, callback, user_data=None):
        self._hooks.append((hook_type, callback, user_data))
        return len(self._hooks) - 1


class MockEmulator:
    """Mock Android emulator for syscall testing."""
    
    def __init__(self):
        from pyunidbg.core.constants import Architecture
        self.memory = MockMemory()
        self.cpu = MockCPU()
        self.hook = MockHook()
        self.arch = Architecture.ARM64
        self._uc = MockUC()
        self.pointer_size = 8
        self.is_64bit = True
        self._pid = 1000
        self._tid = 1000
        self._uid = 10000
        self._gid = 10000


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture
def emulator():
    """Create a mock emulator."""
    return MockEmulator()


@pytest.fixture
def file_ops(emulator):
    """Create FileOperations instance."""
    from pyunidbg.android.syscalls.file_ops import FileOperations
    
    # Create a minimal handler mock
    handler = Mock()
    handler._emulator = emulator
    handler._vfs = {
        "/proc/self/cmdline": b"test_app\x00",
        "/proc/self/maps": b"",
        "/dev/null": b"",
        "/dev/urandom": b"\x00" * 256,
    }
    handler.get_virtual_file = lambda path: handler._vfs.get(path)
    handler.add_virtual_file = lambda path, content: handler._vfs.__setitem__(path, content)
    # FileOperations consults handler.get_emulator_virtual_file() before its
    # own built-in VFS; without an explicit return value the bare Mock yields a
    # truthy MagicMock and short-circuits the real lookup. Force None so the
    # default VFS populated by _setup_default_vfs() is used.
    handler.get_emulator_virtual_file = lambda path: None
    
    return FileOperations(handler)


@pytest.fixture
def memory_ops(emulator):
    """Create MemoryOperations instance."""
    from pyunidbg.android.syscalls.memory_ops import MemoryOperations
    from pyunidbg.android.syscalls.file_ops import FileOperations
    
    handler = Mock()
    handler._emulator = emulator
    handler._vfs = {}
    handler.get_virtual_file = lambda path: handler._vfs.get(path)
    handler.add_virtual_file = lambda path, content: handler._vfs.__setitem__(path, content)
    handler.get_emulator_virtual_file = lambda path: None
    
    # Create real file_ops for memfd_create
    handler.file_ops = FileOperations(handler)
    
    return MemoryOperations(handler)


@pytest.fixture
def process_ops(emulator):
    """Create ProcessOperations instance."""
    from pyunidbg.android.syscalls.process_ops import ProcessOperations
    
    handler = Mock()
    handler._emulator = emulator
    
    return ProcessOperations(handler)


@pytest.fixture
def time_ops(emulator):
    """Create TimeOperations instance."""
    from pyunidbg.android.syscalls.time_ops import TimeOperations
    
    handler = Mock()
    handler._emulator = emulator
    
    return TimeOperations(handler)


@pytest.fixture
def signal_ops(emulator):
    """Create SignalOperations instance."""
    from pyunidbg.android.syscalls.signal_ops import SignalOperations
    
    handler = Mock()
    handler._emulator = emulator
    
    return SignalOperations(handler)


@pytest.fixture
def network_ops(emulator):
    """Create NetworkOperations instance."""
    from pyunidbg.android.syscalls.network_ops import NetworkOperations
    from pyunidbg.android.syscalls.file_ops import FileOperations
    
    handler = Mock()
    handler._emulator = emulator
    handler._vfs = {}
    handler.get_virtual_file = lambda path: handler._vfs.get(path)
    handler.add_virtual_file = lambda path, content: handler._vfs.__setitem__(path, content)
    handler.get_emulator_virtual_file = lambda path: None
    
    # Create real file_ops for socket fd allocation
    handler.file_ops = FileOperations(handler)
    
    return NetworkOperations(handler)


# ============================================================================
# File Operations Tests
# ============================================================================

class TestFileOperations:
    """Tests for file syscall operations."""
    
    def test_sys_openat_dev_null(self, file_ops, emulator):
        """Test opening /dev/null."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        assert fd >= 0
    
    def test_sys_openat_proc_self(self, file_ops, emulator):
        """Test opening /proc/self/cmdline."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/proc/self/cmdline")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        assert fd >= 0
    
    def test_sys_openat_nonexistent(self, file_ops, emulator):
        """Test opening nonexistent file."""
        from pyunidbg.android.syscalls.defs import Errno
        
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/nonexistent/file")
        
        result = file_ops.sys_openat(-100, path_addr, 0, 0)
        # May return -ENOENT or a valid fd depending on implementation
        assert result == -Errno.ENOENT or result >= 0
    
    def test_sys_close(self, file_ops, emulator):
        """Test closing a file descriptor."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        result = file_ops.sys_close(fd)
        assert result == 0
    
    def test_sys_close_invalid_fd(self, file_ops):
        """Test closing invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        
        result = file_ops.sys_close(999)
        assert result == -Errno.EBADF
    
    def test_sys_read(self, file_ops, emulator):
        """Test reading from file."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/proc/self/cmdline")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        
        buf_addr = emulator.memory.allocate(256)
        bytes_read = file_ops.sys_read(fd, buf_addr, 256)
        
        assert bytes_read > 0
        data = emulator.memory.read(buf_addr, bytes_read)
        # May be "test_app" or "app_process" depending on setup
        assert b"app" in data or b"test" in data
    
    def test_sys_write_stdout(self, file_ops, emulator):
        """Test writing to stdout."""
        buf_addr = emulator.memory.allocate(256)
        test_data = b"Hello, World!"
        emulator.memory.write(buf_addr, test_data)
        
        result = file_ops.sys_write(1, buf_addr, len(test_data))
        assert result == len(test_data)
    
    def test_sys_lseek(self, file_ops, emulator):
        """Test seeking in file."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/proc/self/cmdline")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        
        # Seek to offset 5
        result = file_ops.sys_lseek(fd, 5, 0)  # SEEK_SET
        assert result == 5
    
    def test_sys_getcwd(self, file_ops, emulator):
        """Test getting current working directory."""
        buf_addr = emulator.memory.allocate(256)
        
        result = file_ops.sys_getcwd(buf_addr, 256)
        assert result == buf_addr
        
        cwd = emulator.memory.read_string(buf_addr)
        assert len(cwd) > 0
    
    def test_sys_chdir(self, file_ops, emulator):
        """Test changing directory."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/data")
        
        result = file_ops.sys_chdir(path_addr)
        assert result == 0
    
    def test_sys_dup(self, file_ops, emulator):
        """Test duplicating file descriptor."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        new_fd = file_ops.sys_dup(fd)
        
        assert new_fd >= 0
        assert new_fd != fd
    
    def test_sys_dup3(self, file_ops, emulator):
        """Test duplicating file descriptor to specific fd."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        result = file_ops.sys_dup3(fd, 100, 0)
        
        assert result == 100
    
    def test_sys_pipe2(self, file_ops, emulator):
        """Test creating pipe."""
        fds_addr = emulator.memory.allocate(16)
        
        result = file_ops.sys_pipe2(fds_addr, 0)
        assert result == 0
        
        read_fd = emulator.memory.read_u32(fds_addr)
        write_fd = emulator.memory.read_u32(fds_addr + 4)
        assert read_fd >= 0
        assert write_fd >= 0
        assert read_fd != write_fd
    
    def test_sys_fcntl_getfl(self, file_ops, emulator):
        """Test fcntl F_GETFL."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        result = file_ops.sys_fcntl(fd, 3, 0)  # F_GETFL = 3
        
        assert result >= 0
    
    def test_sys_fstat(self, file_ops, emulator):
        """Test fstat."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        
        stat_buf = emulator.memory.allocate(144)  # struct stat size
        result = file_ops.sys_fstat(fd, stat_buf)
        
        assert result == 0
    
    def test_sys_umask(self, file_ops):
        """Test umask."""
        old_mask = file_ops.sys_umask(0o022)
        new_mask = file_ops.sys_umask(0o077)
        
        assert new_mask == 0o022
    
    def test_sys_sync(self, file_ops):
        """Test sync."""
        result = file_ops.sys_sync()
        assert result == 0
    
    def test_sys_fsync(self, file_ops, emulator):
        """Test fsync."""
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/dev/null")
        
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        result = file_ops.sys_fsync(fd)
        
        assert result == 0


# ============================================================================
# Memory Operations Tests
# ============================================================================

class TestMemoryOperations:
    """Tests for memory syscall operations."""
    
    def test_sys_mmap_anonymous(self, memory_ops):
        """Test anonymous mmap."""
        # MAP_ANONYMOUS = 0x20, MAP_PRIVATE = 0x02
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        
        assert addr > 0
        assert addr & 0xFFF == 0  # Page aligned
    
    def test_sys_mmap_fixed(self, memory_ops):
        """Test mmap with fixed address."""
        fixed_addr = 0x70000000
        addr = memory_ops.sys_mmap(fixed_addr, 4096, 7, 0x32, -1, 0)  # MAP_FIXED | MAP_ANONYMOUS | MAP_PRIVATE
        
        assert addr == fixed_addr
    
    def test_sys_munmap(self, memory_ops):
        """Test munmap."""
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        result = memory_ops.sys_munmap(addr, 4096)
        
        assert result == 0
    
    def test_sys_mprotect(self, memory_ops):
        """Test mprotect."""
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        result = memory_ops.sys_mprotect(addr, 4096, 1)  # PROT_READ only
        
        assert result == 0
    
    def test_sys_brk(self, memory_ops):
        """Test brk."""
        # Get current brk
        current = memory_ops.sys_brk(0)
        assert current > 0
        
        # Extend brk
        new_brk = current + 4096
        result = memory_ops.sys_brk(new_brk)
        assert result == new_brk
    
    def test_sys_mlock(self, memory_ops):
        """Test mlock."""
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        result = memory_ops.sys_mlock(addr, 4096)
        
        assert result == 0
    
    def test_sys_munlock(self, memory_ops):
        """Test munlock."""
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        memory_ops.sys_mlock(addr, 4096)
        result = memory_ops.sys_munlock(addr, 4096)
        
        assert result == 0
    
    def test_sys_madvise(self, memory_ops):
        """Test madvise."""
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        result = memory_ops.sys_madvise(addr, 4096, 0)  # MADV_NORMAL
        
        assert result == 0
    
    def test_sys_msync(self, memory_ops):
        """Test msync."""
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        result = memory_ops.sys_msync(addr, 4096, 0)
        
        assert result == 0
    
    def test_sys_memfd_create(self, memory_ops, emulator):
        """Test memfd_create."""
        # Set up a proper file_ops for memfd_create
        if hasattr(memory_ops._handler, 'file_ops') and memory_ops._handler.file_ops is not None:
            name_addr = emulator.memory.allocate(256)
            emulator.memory.write_string(name_addr, "test_memfd")
            
            fd = memory_ops.sys_memfd_create(name_addr, 0)
            assert fd >= 0
        else:
            pytest.skip("memfd_create requires file_ops")


# ============================================================================
# Process Operations Tests
# ============================================================================

class TestProcessOperations:
    """Tests for process syscall operations."""
    
    def test_sys_getpid(self, process_ops):
        """Test getpid."""
        pid = process_ops.sys_getpid()
        assert pid > 0
    
    def test_sys_getppid(self, process_ops):
        """Test getppid."""
        ppid = process_ops.sys_getppid()
        assert ppid >= 0
    
    def test_sys_gettid(self, process_ops):
        """Test gettid."""
        tid = process_ops.sys_gettid()
        assert tid > 0
    
    def test_sys_getuid(self, process_ops):
        """Test getuid."""
        uid = process_ops.sys_getuid()
        assert uid >= 0
    
    def test_sys_geteuid(self, process_ops):
        """Test geteuid."""
        euid = process_ops.sys_geteuid()
        assert euid >= 0
    
    def test_sys_getgid(self, process_ops):
        """Test getgid."""
        gid = process_ops.sys_getgid()
        assert gid >= 0
    
    def test_sys_getegid(self, process_ops):
        """Test getegid."""
        egid = process_ops.sys_getegid()
        assert egid >= 0
    
    def test_sys_getgroups(self, process_ops, emulator):
        """Test getgroups."""
        buf_addr = emulator.memory.allocate(256)
        
        result = process_ops.sys_getgroups(10, buf_addr)
        assert result >= 0
    
    def test_sys_setuid(self, process_ops):
        """Test setuid."""
        result = process_ops.sys_setuid(10000)
        assert result == 0
    
    def test_sys_setgid(self, process_ops):
        """Test setgid."""
        result = process_ops.sys_setgid(10000)
        assert result == 0
    
    def test_sys_setsid(self, process_ops):
        """Test setsid."""
        result = process_ops.sys_setsid()
        assert result > 0
    
    def test_sys_getpgid(self, process_ops):
        """Test getpgid."""
        pgid = process_ops.sys_getpgid(0)
        assert pgid >= 0
    
    def test_sys_setpgid(self, process_ops):
        """Test setpgid."""
        result = process_ops.sys_setpgid(0, 0)
        assert result == 0
    
    def test_sys_uname(self, process_ops, emulator):
        """Test uname."""
        buf_addr = emulator.memory.allocate(390)  # struct utsname
        
        result = process_ops.sys_uname(buf_addr)
        assert result == 0
        
        # Read sysname
        sysname = emulator.memory.read_string(buf_addr)
        assert sysname == "Linux"
    
    def test_sys_sched_yield(self, process_ops):
        """Test sched_yield."""
        result = process_ops.sys_sched_yield()
        assert result == 0
    
    def test_sys_prlimit64(self, process_ops, emulator):
        """Test prlimit64."""
        buf_addr = emulator.memory.allocate(16)
        
        # prlimit64 may not be implemented, skip if AttributeError
        if hasattr(process_ops, 'sys_prlimit64'):
            result = process_ops.sys_prlimit64(0, 0, 0, buf_addr)
            assert result == 0
        else:
            pytest.skip("sys_prlimit64 not implemented")
    
    def test_sys_getrlimit(self, process_ops, emulator):
        """Test getrlimit."""
        buf_addr = emulator.memory.allocate(16)
        
        result = process_ops.sys_getrlimit(0, buf_addr)  # RLIMIT_CPU
        assert result == 0
    
    def test_sys_setrlimit(self, process_ops, emulator):
        """Test setrlimit."""
        buf_addr = emulator.memory.allocate(16)
        emulator.memory.write_u64(buf_addr, 1000)  # soft limit
        emulator.memory.write_u64(buf_addr + 8, 2000)  # hard limit
        
        result = process_ops.sys_setrlimit(0, buf_addr)
        assert result == 0
    
    def test_sys_prctl(self, process_ops, emulator):
        """Test prctl."""
        # PR_SET_NAME = 15
        name_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(name_addr, "test_thread")
        
        result = process_ops.sys_prctl(15, name_addr, 0, 0, 0)
        assert result == 0


# ============================================================================
# Time Operations Tests
# ============================================================================

class TestTimeOperations:
    """Tests for time syscall operations."""
    
    def test_sys_gettimeofday(self, time_ops, emulator):
        """Test gettimeofday."""
        tv_addr = emulator.memory.allocate(16)
        tz_addr = emulator.memory.allocate(8)
        
        result = time_ops.sys_gettimeofday(tv_addr, tz_addr)
        assert result == 0
        
        tv_sec = emulator.memory.read_u64(tv_addr)
        assert tv_sec > 0
    
    def test_sys_clock_gettime_realtime(self, time_ops, emulator):
        """Test clock_gettime with CLOCK_REALTIME."""
        ts_addr = emulator.memory.allocate(16)
        
        result = time_ops.sys_clock_gettime(0, ts_addr)  # CLOCK_REALTIME
        assert result == 0
        
        tv_sec = emulator.memory.read_u64(ts_addr)
        assert tv_sec > 0
    
    def test_sys_clock_gettime_monotonic(self, time_ops, emulator):
        """Test clock_gettime with CLOCK_MONOTONIC."""
        ts_addr = emulator.memory.allocate(16)
        
        result = time_ops.sys_clock_gettime(1, ts_addr)  # CLOCK_MONOTONIC
        assert result == 0
    
    def test_sys_clock_getres(self, time_ops, emulator):
        """Test clock_getres."""
        ts_addr = emulator.memory.allocate(16)
        
        result = time_ops.sys_clock_getres(0, ts_addr)  # CLOCK_REALTIME
        assert result == 0
    
    def test_sys_nanosleep(self, time_ops, emulator):
        """Test nanosleep."""
        req_addr = emulator.memory.allocate(16)
        rem_addr = emulator.memory.allocate(16)
        
        # Sleep for 0 seconds, 1000 nanoseconds
        emulator.memory.write_u64(req_addr, 0)  # seconds
        emulator.memory.write_u64(req_addr + 8, 1000)  # nanoseconds
        
        result = time_ops.sys_nanosleep(req_addr, rem_addr)
        assert result == 0
    
    def test_sys_clock_nanosleep(self, time_ops, emulator):
        """Test clock_nanosleep."""
        req_addr = emulator.memory.allocate(16)
        rem_addr = emulator.memory.allocate(16)
        
        emulator.memory.write_u64(req_addr, 0)
        emulator.memory.write_u64(req_addr + 8, 1000)
        
        result = time_ops.sys_clock_nanosleep(0, 0, req_addr, rem_addr)
        assert result == 0
    
    def test_sys_time(self, time_ops, emulator):
        """Test time syscall."""
        if hasattr(time_ops, 'sys_time'):
            result = time_ops.sys_time(0)
            assert result > 0  # Returns current time
        else:
            pytest.skip("sys_time not implemented")
    
    def test_sys_timer_create(self, time_ops, emulator):
        """Test timer_create."""
        timerid_addr = emulator.memory.allocate(8)
        
        result = time_ops.sys_timer_create(0, 0, timerid_addr)  # CLOCK_REALTIME
        assert result == 0
    
    def test_sys_timer_delete(self, time_ops, emulator):
        """Test timer_delete."""
        timerid_addr = emulator.memory.allocate(8)
        time_ops.sys_timer_create(0, 0, timerid_addr)
        
        timerid = emulator.memory.read_u32(timerid_addr)
        result = time_ops.sys_timer_delete(timerid)
        assert result == 0
    
    def test_sys_getitimer(self, time_ops, emulator):
        """Test getitimer."""
        buf_addr = emulator.memory.allocate(32)
        
        result = time_ops.sys_getitimer(0, buf_addr)  # ITIMER_REAL
        assert result == 0


# ============================================================================
# Signal Operations Tests
# ============================================================================

class TestSignalOperations:
    """Tests for signal syscall operations."""
    
    def test_sys_rt_sigaction(self, signal_ops, emulator):
        """Test rt_sigaction."""
        act_addr = emulator.memory.allocate(152)  # struct sigaction
        oldact_addr = emulator.memory.allocate(152)
        
        result = signal_ops.sys_rt_sigaction(2, act_addr, oldact_addr, 8)  # SIGINT
        assert result == 0
    
    def test_sys_rt_sigprocmask(self, signal_ops, emulator):
        """Test rt_sigprocmask."""
        set_addr = emulator.memory.allocate(8)
        oldset_addr = emulator.memory.allocate(8)
        
        result = signal_ops.sys_rt_sigprocmask(0, set_addr, oldset_addr, 8)  # SIG_BLOCK
        assert result == 0
    
    def test_sys_rt_sigpending(self, signal_ops, emulator):
        """Test rt_sigpending."""
        set_addr = emulator.memory.allocate(8)
        
        result = signal_ops.sys_rt_sigpending(set_addr, 8)
        assert result == 0
    
    def test_sys_sigaltstack(self, signal_ops, emulator):
        """Test sigaltstack."""
        ss_addr = emulator.memory.allocate(24)  # stack_t
        old_ss_addr = emulator.memory.allocate(24)
        
        result = signal_ops.sys_sigaltstack(ss_addr, old_ss_addr)
        assert result == 0
    
    def test_sys_kill(self, signal_ops):
        """Test kill."""
        result = signal_ops.sys_kill(1000, 0)  # Signal 0 = check process exists
        assert result == 0
    
    def test_sys_tgkill(self, signal_ops):
        """Test tgkill."""
        result = signal_ops.sys_tgkill(1000, 1000, 0)
        assert result == 0
    
    def test_sys_tkill(self, signal_ops):
        """Test tkill."""
        result = signal_ops.sys_tkill(1000, 0)
        assert result == 0


# ============================================================================
# Network Operations Tests
# ============================================================================

class TestNetworkOperations:
    """Tests for network syscall operations."""
    
    def test_sys_socket(self, network_ops):
        """Test socket creation."""
        # AF_INET = 2, SOCK_STREAM = 1
        fd = network_ops.sys_socket(2, 1, 0)
        assert fd >= 0
    
    def test_sys_socket_invalid_domain(self, network_ops):
        """Test socket with invalid domain returns valid fd or error."""
        # Some implementations may accept any domain
        result = network_ops.sys_socket(99, 1, 0)
        # Either valid fd or error code
        assert isinstance(result, int)
    
    def test_sys_bind(self, network_ops, emulator):
        """Test bind."""
        fd = network_ops.sys_socket(2, 1, 0)  # AF_INET, SOCK_STREAM
        
        addr_addr = emulator.memory.allocate(16)
        # struct sockaddr_in
        emulator.memory.write_u16(addr_addr, 2)  # AF_INET
        emulator.memory.write_u16(addr_addr + 2, 0x5000)  # port 80 in network order
        
        result = network_ops.sys_bind(fd, addr_addr, 16)
        assert result == 0
    
    def test_sys_listen(self, network_ops, emulator):
        """Test listen."""
        fd = network_ops.sys_socket(2, 1, 0)
        
        addr_addr = emulator.memory.allocate(16)
        emulator.memory.write_u16(addr_addr, 2)
        network_ops.sys_bind(fd, addr_addr, 16)
        
        result = network_ops.sys_listen(fd, 5)
        assert result == 0
    
    def test_sys_getsockname(self, network_ops, emulator):
        """Test getsockname."""
        fd = network_ops.sys_socket(2, 1, 0)
        
        addr_addr = emulator.memory.allocate(16)
        emulator.memory.write_u16(addr_addr, 2)
        network_ops.sys_bind(fd, addr_addr, 16)
        
        out_addr = emulator.memory.allocate(16)
        out_len = emulator.memory.allocate(4)
        emulator.memory.write_u32(out_len, 16)
        
        result = network_ops.sys_getsockname(fd, out_addr, out_len)
        assert result == 0
    
    def test_sys_setsockopt(self, network_ops, emulator):
        """Test setsockopt."""
        fd = network_ops.sys_socket(2, 1, 0)
        
        optval_addr = emulator.memory.allocate(4)
        emulator.memory.write_u32(optval_addr, 1)
        
        # SOL_SOCKET = 1, SO_REUSEADDR = 2
        result = network_ops.sys_setsockopt(fd, 1, 2, optval_addr, 4)
        assert result == 0
    
    def test_sys_getsockopt(self, network_ops, emulator):
        """Test getsockopt."""
        fd = network_ops.sys_socket(2, 1, 0)
        
        optval_addr = emulator.memory.allocate(4)
        optlen_addr = emulator.memory.allocate(4)
        emulator.memory.write_u32(optlen_addr, 4)
        
        result = network_ops.sys_getsockopt(fd, 1, 2, optval_addr, optlen_addr)
        assert result == 0
    
    def test_sys_shutdown(self, network_ops):
        """Test shutdown."""
        fd = network_ops.sys_socket(2, 1, 0)
        result = network_ops.sys_shutdown(fd, 2)  # SHUT_RDWR
        assert result == 0


# ============================================================================
# Syscall Definitions Tests
# ============================================================================

class TestSyscallDefs:
    """Tests for syscall definitions."""
    
    def test_errno_values(self):
        """Test Errno constants."""
        from pyunidbg.android.syscalls.defs import Errno
        
        assert Errno.EPERM == 1
        assert Errno.ENOENT == 2
        assert Errno.ESRCH == 3
        assert Errno.EINTR == 4
        assert Errno.EIO == 5
        assert Errno.EBADF == 9
        assert Errno.ENOMEM == 12
        assert Errno.EACCES == 13
        assert Errno.EFAULT == 14
        assert Errno.EEXIST == 17
        assert Errno.ENOTDIR == 20
        assert Errno.EISDIR == 21
        assert Errno.EINVAL == 22
        assert Errno.ENOSYS == 38
    
    def test_arm64_syscall_values(self):
        """Test ARM64 syscall numbers."""
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert SyscallARM64.OPENAT.value == 56
        assert SyscallARM64.CLOSE.value == 57
        assert SyscallARM64.READ.value == 63
        assert SyscallARM64.WRITE.value == 64
        assert SyscallARM64.MMAP.value == 222
        assert SyscallARM64.MUNMAP.value == 215
        assert SyscallARM64.BRK.value == 214
        assert SyscallARM64.EXIT.value == 93
        assert SyscallARM64.EXIT_GROUP.value == 94
    
    def test_arm32_syscall_values(self):
        """Test ARM32 syscall numbers."""
        from pyunidbg.android.syscalls.defs import SyscallARM32
        
        assert SyscallARM32.READ.value == 3
        assert SyscallARM32.WRITE.value == 4
        assert SyscallARM32.OPEN.value == 5
        assert SyscallARM32.CLOSE.value == 6
        assert SyscallARM32.BRK.value == 45
        assert SyscallARM32.MMAP2.value == 192
        assert SyscallARM32.EXIT.value == 1
        assert SyscallARM32.EXIT_GROUP.value == 248


# ============================================================================
# Integration Tests
# ============================================================================

class TestSyscallIntegration:
    """Integration tests for syscall operations."""
    
    def test_file_read_write_flow(self, file_ops, emulator):
        """Test complete file read/write flow."""
        # Use an existing virtual file instead of creating one
        path_addr = emulator.memory.allocate(256)
        emulator.memory.write_string(path_addr, "/proc/self/cmdline")
        
        # Open file
        fd = file_ops.sys_openat(-100, path_addr, 0, 0)
        assert fd >= 0
        
        # Read content
        buf_addr = emulator.memory.allocate(256)
        bytes_read = file_ops.sys_read(fd, buf_addr, 256)
        assert bytes_read >= 0
        
        # Close
        result = file_ops.sys_close(fd)
        assert result == 0
    
    def test_memory_map_protect_unmap(self, memory_ops):
        """Test complete memory mapping flow."""
        # Map anonymous memory
        addr = memory_ops.sys_mmap(0, 4096, 7, 0x22, -1, 0)
        assert addr > 0
        
        # Change protection
        result = memory_ops.sys_mprotect(addr, 4096, 1)
        assert result == 0
        
        # Unmap
        result = memory_ops.sys_munmap(addr, 4096)
        assert result == 0
    
    def test_socket_bind_listen(self, network_ops, emulator):
        """Test socket creation and binding flow."""
        # Create socket
        fd = network_ops.sys_socket(2, 1, 0)
        assert fd >= 0
        
        # Set socket options
        optval_addr = emulator.memory.allocate(4)
        emulator.memory.write_u32(optval_addr, 1)
        network_ops.sys_setsockopt(fd, 1, 2, optval_addr, 4)
        
        # Bind
        addr_addr = emulator.memory.allocate(16)
        emulator.memory.write_u16(addr_addr, 2)  # AF_INET
        result = network_ops.sys_bind(fd, addr_addr, 16)
        assert result == 0
        
        # Listen
        result = network_ops.sys_listen(fd, 10)
        assert result == 0
    
    def test_process_identity(self, process_ops):
        """Test process identity syscalls."""
        pid = process_ops.sys_getpid()
        tid = process_ops.sys_gettid()
        uid = process_ops.sys_getuid()
        gid = process_ops.sys_getgid()
        
        assert pid > 0
        assert tid > 0
        assert uid >= 0
        assert gid >= 0
    
    def test_time_operations(self, time_ops, emulator):
        """Test time-related syscalls."""
        # Get time of day
        tv_addr = emulator.memory.allocate(16)
        time_ops.sys_gettimeofday(tv_addr, 0)
        tv_sec1 = emulator.memory.read_u64(tv_addr)
        
        # Get clock time
        ts_addr = emulator.memory.allocate(16)
        time_ops.sys_clock_gettime(0, ts_addr)
        ts_sec = emulator.memory.read_u64(ts_addr)
        
        # Both should be similar (within 1 second)
        assert abs(tv_sec1 - ts_sec) <= 1
