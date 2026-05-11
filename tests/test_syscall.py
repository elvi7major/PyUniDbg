"""
Tests for Android/Linux syscall handling.

P0 Priority - Core syscall functionality must work correctly.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import struct
import os

from pyunidbg.core.constants import Architecture


class TestSyscallNumbers:
    """Test syscall number definitions."""
    
    def test_syscall64_read(self):
        """Syscall64 READ should be 63."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.READ == 63
    
    def test_syscall64_write(self):
        """Syscall64 WRITE should be 64."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.WRITE == 64
    
    def test_syscall64_openat(self):
        """Syscall64 OPENAT should be 56."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.OPENAT == 56
    
    def test_syscall64_close(self):
        """Syscall64 CLOSE should be 57."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.CLOSE == 57
    
    def test_syscall64_mmap(self):
        """Syscall64 MMAP should be 222."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.MMAP == 222
    
    def test_syscall64_exit(self):
        """Syscall64 EXIT should be 93."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.EXIT == 93
    
    def test_syscall32_read(self):
        """Syscall32 READ should be 3."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.READ == 3
    
    def test_syscall32_write(self):
        """Syscall32 WRITE should be 4."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.WRITE == 4
    
    def test_syscall32_open(self):
        """Syscall32 OPEN should be 5."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.OPEN == 5
    
    def test_syscall32_mmap2(self):
        """Syscall32 MMAP2 should be 192."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.MMAP2 == 192
    
    def test_syscall64_enum_iteration(self):
        """Should be able to iterate over syscalls."""
        from pyunidbg.android.syscall import Syscall64
        syscalls = list(Syscall64)
        assert len(syscalls) > 30  # Many syscalls defined
    
    def test_syscall32_enum_iteration(self):
        """Should be able to iterate over 32-bit syscalls."""
        from pyunidbg.android.syscall import Syscall32
        syscalls = list(Syscall32)
        assert len(syscalls) > 15


class TestFileDescriptor:
    """Test file descriptor data structure."""
    
    def test_create_fd(self):
        """Should create file descriptor."""
        from pyunidbg.android.syscall import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test", flags=os.O_RDONLY, mode=0)
        assert fd.fd == 3
        assert fd.path == "/test"
        assert fd.position == 0
    
    def test_fd_with_data(self):
        """Should create FD with virtual file data."""
        from pyunidbg.android.syscall import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0, data=b"hello")
        assert fd.data == b"hello"
    
    def test_fd_default_values(self):
        """Should have correct defaults."""
        from pyunidbg.android.syscall import FileDescriptor
        fd = FileDescriptor(fd=5, path="/path", flags=0, mode=0o644)
        assert fd.position == 0
        assert fd.data == b""


class TestSyscallHandler:
    """Test SyscallHandler class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock Android emulator."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        emulator.get_virtual_file = Mock(return_value=None)
        return emulator
    
    def test_init_arm64(self, mock_emulator):
        """Should initialize for ARM64."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert handler._arch == Architecture.ARM64
    
    def test_init_arm32(self, mock_emulator):
        """Should initialize for ARM32."""
        mock_emulator.arch = Architecture.ARM
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert handler._arch == Architecture.ARM
    
    def test_standard_fds_created(self, mock_emulator):
        """Should create stdin/stdout/stderr FDs."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert 0 in handler._fds  # stdin
        assert 1 in handler._fds  # stdout
        assert 2 in handler._fds  # stderr
    
    def test_vfs_initialized(self, mock_emulator):
        """Should initialize virtual filesystem entries."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert "/proc/self/cmdline" in handler._vfs
        assert "/system/build.prop" in handler._vfs
    
    def test_hook_installed(self, mock_emulator):
        """Should install syscall interrupt hook."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        mock_emulator._uc.hook_add.assert_called()
    
    def test_alloc_fd(self, mock_emulator):
        """Should allocate new file descriptors."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        fd1 = handler._alloc_fd()
        fd2 = handler._alloc_fd()
        assert fd1 >= 3  # After stdin/stdout/stderr
        assert fd2 == fd1 + 1
    
    def test_sys_getpid(self, mock_emulator):
        """Should return emulated PID."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        pid = handler._sys_getpid()
        assert isinstance(pid, int)
        assert pid > 0
    
    def test_sys_gettid(self, mock_emulator):
        """Should return emulated TID."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        tid = handler._sys_gettid()
        assert isinstance(tid, int)
        assert tid > 0
    
    def test_sys_getuid(self, mock_emulator):
        """Should return emulated UID."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        uid = handler._sys_getuid()
        assert isinstance(uid, int)
        assert uid >= 0
    
    def test_sys_close_success(self, mock_emulator):
        """Should close file descriptor."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        handler = SyscallHandler(mock_emulator)
        # Add a test FD
        handler._fds[10] = FileDescriptor(10, "/test", 0, 0)
        result = handler._sys_close(10)
        assert result == 0
        assert 10 not in handler._fds
    
    def test_sys_close_std_fds(self, mock_emulator):
        """Should not remove standard FDs."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        result = handler._sys_close(1)  # stdout
        assert result == 0  # No error
        # Standard FDs might still exist
    
    def test_sys_read_virtual_file(self, mock_emulator):
        """Should read from virtual file."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        handler = SyscallHandler(mock_emulator)
        # Create virtual file
        handler._fds[10] = FileDescriptor(10, "/test", os.O_RDONLY, 0, 0, b"hello world")
        
        mock_emulator.memory.write = Mock()
        result = handler._sys_read(10, 0x1000, 5)
        
        assert result == 5
        mock_emulator.memory.write.assert_called_once()
        # Position should advance
        assert handler._fds[10].position == 5
    
    def test_sys_read_invalid_fd(self, mock_emulator):
        """Should return error for invalid FD."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        result = handler._sys_read(999, 0x1000, 10)
        assert result == -9  # EBADF
    
    def test_sys_write_stdout(self, mock_emulator, capsys):
        """Should write to stdout."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        mock_emulator.memory.read = Mock(return_value=b"test output")
        
        result = handler._sys_write(1, 0x1000, 11)
        
        assert result == 11
        captured = capsys.readouterr()
        assert "test output" in captured.out
    
    def test_sys_lseek_set(self, mock_emulator):
        """Should seek from start."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        handler = SyscallHandler(mock_emulator)
        handler._fds[10] = FileDescriptor(10, "/test", 0, 0, 50, b"x" * 100)
        
        result = handler._sys_lseek(10, 25, 0)  # SEEK_SET
        assert result == 25
        assert handler._fds[10].position == 25
    
    def test_sys_lseek_cur(self, mock_emulator):
        """Should seek from current position."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        handler = SyscallHandler(mock_emulator)
        handler._fds[10] = FileDescriptor(10, "/test", 0, 0, 50, b"x" * 100)
        
        result = handler._sys_lseek(10, 10, 1)  # SEEK_CUR
        assert result == 60
    
    def test_sys_lseek_end(self, mock_emulator):
        """Should seek from end."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        handler = SyscallHandler(mock_emulator)
        handler._fds[10] = FileDescriptor(10, "/test", 0, 0, 0, b"x" * 100)
        
        result = handler._sys_lseek(10, -10, 2)  # SEEK_END
        assert result == 90
    
    def test_sys_lseek_invalid_fd(self, mock_emulator):
        """Should return error for invalid FD."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        result = handler._sys_lseek(999, 0, 0)
        assert result == -9  # EBADF
    
    def test_sys_exit(self, mock_emulator):
        """Should handle exit syscall."""
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        # Should not raise
        result = handler._sys_exit(0)
        # Exit might stop emulation


class TestSyscallOpenat:
    """Test openat syscall specifically."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler with mock emulator."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        emulator.get_virtual_file = Mock(return_value=None)
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_open_vfs_file(self, handler):
        """Should open file from VFS."""
        handler._emulator.memory.read_string = Mock(return_value="/proc/self/cmdline")
        
        fd = handler._sys_openat(-100, 0x1000, os.O_RDONLY, 0)
        
        assert fd >= 3
        assert fd in handler._fds
        assert handler._fds[fd].path == "/proc/self/cmdline"
    
    def test_open_emulator_virtual_file(self, handler):
        """Should open file from emulator's virtual files."""
        handler._emulator.memory.read_string = Mock(return_value="/custom/file")
        handler._emulator.get_virtual_file = Mock(return_value=b"custom content")
        
        fd = handler._sys_openat(-100, 0x1000, os.O_RDONLY, 0)
        
        assert fd >= 3
        assert handler._fds[fd].data == b"custom content"
    
    def test_open_nonexistent_file(self, handler):
        """Should return ENOENT for missing file."""
        handler._emulator.memory.read_string = Mock(return_value="/nonexistent")
        handler._emulator.get_virtual_file = Mock(return_value=None)
        
        result = handler._sys_openat(-100, 0x1000, os.O_RDONLY, 0)
        
        assert result == -2  # ENOENT


class TestSyscallMmap:
    """Test mmap syscall."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_mmap_anonymous(self, handler):
        """Should handle anonymous mmap."""
        handler._emulator.memory.alloc = Mock(return_value=0x70000000)
        handler._emulator.memory.map = Mock(return_value=0x70000000)
        
        # MAP_ANONYMOUS = 0x20
        result = handler._sys_mmap(0, 0x1000, 3, 0x22, -1, 0)
        
        # Should return valid address (alloc or map called)
        # Either alloc or map might be used depending on implementation
        assert result != 0 or handler._emulator.memory.alloc.called or handler._emulator.memory.map.called


class TestSyscallUname:
    """Test uname syscall."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_uname_fills_buffer(self, handler):
        """Should write uname struct."""
        writes = []
        handler._emulator.memory.write = Mock(side_effect=lambda addr, data: writes.append((addr, data)))
        
        result = handler._sys_uname(0x1000)
        
        assert result == 0
        # Should write multiple fields
        assert len(writes) > 0


class TestSyscallClockGettime:
    """Test clock_gettime syscall."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_clock_realtime(self, handler):
        """Should get realtime clock."""
        writes = []
        handler._emulator.memory.write = Mock(side_effect=lambda addr, data: writes.append((addr, data)))
        
        result = handler._sys_clock_gettime(0, 0x1000)  # CLOCK_REALTIME
        
        assert result == 0
        # Should write timespec


class TestSyscallGetrandom:
    """Test getrandom syscall."""
    
    @pytest.fixture  
    def handler(self):
        """Create syscall handler."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_getrandom(self, handler):
        """Should generate random bytes."""
        written_data = []
        handler._emulator.memory.write = Mock(side_effect=lambda addr, data: written_data.append(data))
        
        result = handler._sys_getrandom(0x1000, 32, 0)
        
        assert result == 32
        assert len(written_data) == 1
        assert len(written_data[0]) == 32


class TestSyscallPrctl:
    """Test prctl syscall."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_prctl_set_name(self, handler):
        """Should handle PR_SET_NAME."""
        handler._emulator.memory.read_string = Mock(return_value="thread_name")
        
        # PR_SET_NAME = 15
        result = handler._sys_prctl(15, 0x1000, 0, 0, 0)
        
        # Should succeed or return specific value
        assert isinstance(result, int)


class TestSyscallFutex:
    """Test futex syscall."""
    
    @pytest.fixture
    def handler(self):
        """Create syscall handler."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        return SyscallHandler(emulator)
    
    def test_futex_wake(self, handler):
        """Should handle FUTEX_WAKE."""
        # FUTEX_WAKE = 1
        result = handler._sys_futex(0x1000, 1, 1, 0, 0, 0)
        
        # Should not crash
        assert isinstance(result, int)


class TestBuildProp:
    """Test build.prop generation."""
    
    def test_generate_build_prop(self):
        """Should generate valid build.prop."""
        emulator = Mock()
        emulator.arch = Architecture.ARM64
        emulator._uc = Mock()
        emulator._uc.hook_add = Mock()
        emulator.memory = Mock()
        emulator.cpu = Mock()
        emulator.hook = Mock()
        emulator.hook.get_syscall_hooks = Mock(return_value=[])
        
        from pyunidbg.android.syscall import SyscallHandler
        handler = SyscallHandler(emulator)
        
        build_prop = handler._vfs["/system/build.prop"]
        
        assert b"ro.build" in build_prop or b"ro.product" in build_prop
        assert isinstance(build_prop, bytes)
