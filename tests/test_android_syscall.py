"""Tests for Android syscall module."""

import pytest
from unittest.mock import Mock, MagicMock, patch
import os

# ============================================================================
# Tests for Syscall Constants
# ============================================================================

class TestSyscall64Constants:
    """Tests for ARM64 syscall number constants."""
    
    def test_read_syscall_number(self):
        """Test READ syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.READ == 63
    
    def test_write_syscall_number(self):
        """Test WRITE syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.WRITE == 64
    
    def test_openat_syscall_number(self):
        """Test OPENAT syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.OPENAT == 56
    
    def test_close_syscall_number(self):
        """Test CLOSE syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.CLOSE == 57
    
    def test_mmap_syscall_number(self):
        """Test MMAP syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.MMAP == 222
    
    def test_exit_syscall_number(self):
        """Test EXIT syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.EXIT == 93
    
    def test_getpid_syscall_number(self):
        """Test GETPID syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.GETPID == 172
    
    def test_gettid_syscall_number(self):
        """Test GETTID syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.GETTID == 178
    
    def test_futex_syscall_number(self):
        """Test FUTEX syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.FUTEX == 98
    
    def test_clock_gettime_syscall_number(self):
        """Test CLOCK_GETTIME syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.CLOCK_GETTIME == 113
    
    def test_getrandom_syscall_number(self):
        """Test GETRANDOM syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.GETRANDOM == 278
    
    def test_uname_syscall_number(self):
        """Test UNAME syscall number."""
        from pyunidbg.android.syscall import Syscall64
        assert Syscall64.UNAME == 160


class TestSyscall32Constants:
    """Tests for ARM32 syscall number constants."""
    
    def test_read_syscall_number(self):
        """Test READ syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.READ == 3
    
    def test_write_syscall_number(self):
        """Test WRITE syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.WRITE == 4
    
    def test_open_syscall_number(self):
        """Test OPEN syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.OPEN == 5
    
    def test_close_syscall_number(self):
        """Test CLOSE syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.CLOSE == 6
    
    def test_mmap2_syscall_number(self):
        """Test MMAP2 syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.MMAP2 == 192
    
    def test_exit_syscall_number(self):
        """Test EXIT syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.EXIT == 1
    
    def test_getpid_syscall_number(self):
        """Test GETPID syscall number."""
        from pyunidbg.android.syscall import Syscall32
        assert Syscall32.GETPID == 20


# ============================================================================
# Tests for FileDescriptor dataclass
# ============================================================================

class TestFileDescriptor:
    """Tests for FileDescriptor dataclass."""
    
    def test_creation(self):
        """Test creating a FileDescriptor."""
        from pyunidbg.android.syscall import FileDescriptor
        
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0o644)
        assert fd.fd == 3
        assert fd.path == "/test"
        assert fd.flags == 0
        assert fd.mode == 0o644
    
    def test_default_position(self):
        """Test default position is 0."""
        from pyunidbg.android.syscall import FileDescriptor
        
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0)
        assert fd.position == 0
    
    def test_default_data(self):
        """Test default data is empty bytes."""
        from pyunidbg.android.syscall import FileDescriptor
        
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0)
        assert fd.data == b""
    
    def test_with_data(self):
        """Test creating with data."""
        from pyunidbg.android.syscall import FileDescriptor
        
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0, data=b"hello")
        assert fd.data == b"hello"
    
    def test_position_mutable(self):
        """Test position can be changed."""
        from pyunidbg.android.syscall import FileDescriptor
        
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0)
        fd.position = 100
        assert fd.position == 100


# ============================================================================
# Tests for SyscallHandler initialization
# ============================================================================

class TestSyscallHandlerInit:
    """Tests for SyscallHandler initialization."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_fd_table_initialized(self, mock_hook):
        """Test file descriptor table is initialized with stdio."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        
        # Check stdin, stdout, stderr
        assert 0 in handler._fds
        assert 1 in handler._fds
        assert 2 in handler._fds
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_fd_counter_starts_at_3(self, mock_hook):
        """Test FD counter starts at 3 (after stdio)."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        assert handler._fd_counter == 3
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_vfs_has_default_files(self, mock_hook):
        """Test VFS has default system files."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        
        assert "/proc/self/cmdline" in handler._vfs
        assert "/proc/self/exe" in handler._vfs
        assert "/system/build.prop" in handler._vfs
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_handlers_registered_arm64(self, mock_hook):
        """Test handlers registered for ARM64."""
        from pyunidbg.android.syscall import SyscallHandler, Syscall64
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        
        # Check some handlers are registered
        assert Syscall64.READ in handler._handlers
        assert Syscall64.WRITE in handler._handlers
        assert Syscall64.OPENAT in handler._handlers
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_handlers_registered_arm32(self, mock_hook):
        """Test handlers registered for ARM32."""
        from pyunidbg.android.syscall import SyscallHandler, Syscall32
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        
        # Check some handlers are registered
        assert Syscall32.READ in handler._handlers
        assert Syscall32.WRITE in handler._handlers
        assert Syscall32.OPEN in handler._handlers


# ============================================================================
# Tests for FD allocation
# ============================================================================

class TestFdAllocation:
    """Tests for file descriptor allocation."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_alloc_fd(self, mock_hook):
        """Test allocating a new FD."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        fd = handler._alloc_fd()
        assert fd == 3
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_alloc_fd_increments(self, mock_hook):
        """Test FD counter increments."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        fd1 = handler._alloc_fd()
        fd2 = handler._alloc_fd()
        fd3 = handler._alloc_fd()
        
        assert fd1 == 3
        assert fd2 == 4
        assert fd3 == 5


# ============================================================================
# Tests for syscall handlers
# ============================================================================

class TestSysGetpid:
    """Tests for getpid syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_getpid_returns_1000(self, mock_hook):
        """Test getpid returns expected value."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_getpid()
        assert result == 1000


class TestSysGettid:
    """Tests for gettid syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_gettid_returns_1000(self, mock_hook):
        """Test gettid returns expected value."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_gettid()
        assert result == 1000


class TestSysGetuid:
    """Tests for getuid syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_getuid_returns_10000(self, mock_hook):
        """Test getuid returns Android app UID."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_getuid()
        assert result == 10000


class TestSysGetgid:
    """Tests for getgid syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_getgid_returns_10000(self, mock_hook):
        """Test getgid returns Android app GID."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_getgid()
        assert result == 10000


class TestSysGeteuid:
    """Tests for geteuid syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_geteuid_returns_10000(self, mock_hook):
        """Test geteuid returns Android app UID."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_geteuid()
        assert result == 10000


class TestSysGetegid:
    """Tests for getegid syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_getegid_returns_10000(self, mock_hook):
        """Test getegid returns Android app GID."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_getegid()
        assert result == 10000


class TestSysClose:
    """Tests for close syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_close_removes_fd(self, mock_hook):
        """Test close removes file descriptor."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        # Add a test FD
        handler._fds[3] = FileDescriptor(3, "/test", 0, 0)
        
        result = handler._sys_close(3)
        assert result == 0
        assert 3 not in handler._fds
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_close_preserves_stdio(self, mock_hook):
        """Test close doesn't remove stdio FDs."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        
        handler._sys_close(0)
        handler._sys_close(1)
        handler._sys_close(2)
        
        # stdio should still exist
        assert 0 in handler._fds
        assert 1 in handler._fds
        assert 2 in handler._fds


class TestSysLseek:
    """Tests for lseek syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_lseek_seek_set(self, mock_hook):
        """Test lseek with SEEK_SET."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        handler._fds[3] = FileDescriptor(3, "/test", 0, 0, data=b"hello world")
        
        result = handler._sys_lseek(3, 5, 0)  # SEEK_SET
        assert result == 5
        assert handler._fds[3].position == 5
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_lseek_seek_cur(self, mock_hook):
        """Test lseek with SEEK_CUR."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        fd = FileDescriptor(3, "/test", 0, 0, data=b"hello world")
        fd.position = 5
        handler._fds[3] = fd
        
        result = handler._sys_lseek(3, 3, 1)  # SEEK_CUR
        assert result == 8
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_lseek_seek_end(self, mock_hook):
        """Test lseek with SEEK_END."""
        from pyunidbg.android.syscall import SyscallHandler, FileDescriptor
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        handler._fds[3] = FileDescriptor(3, "/test", 0, 0, data=b"hello world")
        
        result = handler._sys_lseek(3, -3, 2)  # SEEK_END
        assert result == 8  # 11 - 3
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_lseek_bad_fd(self, mock_hook):
        """Test lseek with invalid FD."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_lseek(99, 0, 0)
        assert result == -9  # EBADF


class TestSysFutex:
    """Tests for futex syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_futex_returns_success(self, mock_hook):
        """Test futex returns success."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_futex(0, 0, 0, 0, 0, 0)
        assert result == 0


class TestSysSetTidAddress:
    """Tests for set_tid_address syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_set_tid_address_returns_tid(self, mock_hook):
        """Test set_tid_address returns TID."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_set_tid_address(0x1000)
        assert result == 1000


class TestSysIoctl:
    """Tests for ioctl syscall."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_ioctl_returns_success(self, mock_hook):
        """Test ioctl returns success."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        result = handler._sys_ioctl(1, 0x5401, 0)
        assert result == 0


# ============================================================================
# Tests for Virtual Filesystem
# ============================================================================

class TestSyscallVFS:
    """Tests for syscall handler VFS."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_add_virtual_file(self, mock_hook):
        """Test adding a virtual file."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        handler.add_virtual_file("/test/file", b"content")
        
        assert "/test/file" in handler._vfs
        assert handler._vfs["/test/file"] == b"content"
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_build_prop_has_api_level(self, mock_hook):
        """Test build.prop contains API level."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 30
        
        handler = SyscallHandler(mock_emu)
        build_prop = handler._vfs["/system/build.prop"]
        
        assert b"ro.build.version.sdk=30" in build_prop


# ============================================================================
# Tests for generate_build_prop
# ============================================================================

class TestGenerateBuildProp:
    """Tests for build.prop generation."""
    
    @patch('pyunidbg.android.syscall.SyscallHandler._setup_syscall_hook')
    def test_generate_build_prop_format(self, mock_hook):
        """Test build.prop has correct format."""
        from pyunidbg.android.syscall import SyscallHandler
        from pyunidbg.core.constants import Architecture
        
        mock_emu = Mock()
        mock_emu.arch = Architecture.ARM64
        mock_emu.api_level = 29
        
        handler = SyscallHandler(mock_emu)
        build_prop = handler._generate_build_prop()
        
        assert b"ro.build.id=" in build_prop
        assert b"ro.product.manufacturer=" in build_prop
        assert b"ro.product.model=" in build_prop
        assert b"ro.product.cpu.abi=" in build_prop
