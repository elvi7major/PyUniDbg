"""
Comprehensive tests for pyunidbg.android.syscalls.handler module.
Tests main syscall handler that coordinates all syscall operations.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock Android emulator."""
    from pyunidbg.core.constants import Architecture
    
    emulator = MagicMock()
    emulator.arch = Architecture.ARM64
    emulator.pointer_size = 8
    
    # Mock unicorn
    mock_uc = MagicMock()
    emulator._uc = mock_uc
    
    # Mock memory
    mock_memory = MagicMock()
    emulator.memory = mock_memory
    
    # Mock CPU
    mock_cpu = MagicMock()
    mock_cpu.get_arg = MagicMock(side_effect=lambda i: i * 0x1000)
    mock_cpu.set_return_value = MagicMock()
    emulator.cpu = mock_cpu
    
    # Mock hook manager
    mock_hook = MagicMock()
    mock_hook.get_syscall_hooks = MagicMock(return_value=[])
    emulator.hook = mock_hook
    
    return emulator


# ==================== SyscallHandler Tests ====================

class TestSyscallHandlerCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert handler._emulator == mock_emulator

    def test_vfs_initialized(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert len(handler._vfs) > 0

    def test_operation_modules_initialized(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        assert handler.file_ops is not None
        assert handler.memory_ops is not None
        assert handler.process_ops is not None
        assert handler.network_ops is not None
        assert handler.time_ops is not None
        assert handler.signal_ops is not None


class TestVirtualFilesystem:
    def test_add_virtual_file(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        handler.add_virtual_file("/test/file.txt", b"content")
        assert handler._vfs["/test/file.txt"] == b"content"

    def test_get_virtual_file(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        handler.add_virtual_file("/test/data", b"hello")
        content = handler.get_virtual_file("/test/data")
        assert content == b"hello"

    def test_get_virtual_file_not_found(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        content = handler.get_virtual_file("/nonexistent")
        assert content is None

    def test_default_vfs_files(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        # Check for common virtual files
        assert "/proc/self/cmdline" in handler._vfs
        assert "/proc/self/status" in handler._vfs
        assert "/dev/urandom" in handler._vfs
        assert "/dev/random" in handler._vfs
        assert "/etc/timezone" in handler._vfs

    def test_proc_self_cmdline(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        content = handler.get_virtual_file("/proc/self/cmdline")
        assert b"app_process" in content

    def test_system_build_prop(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        content = handler.get_virtual_file("/system/build.prop")
        assert b"ro.build.version" in content


class TestSyscallHandlers:
    def test_handlers64_registered(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        # Should have handlers registered
        assert len(handler._handlers64) > 0

    def test_handlers32_registered(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        # Should have handlers registered
        assert len(handler._handlers32) > 0


class TestCustomHandlers:
    def test_custom_handlers_empty(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        assert len(handler._custom_handlers) == 0


# ==================== Errno Tests ====================

class TestErrno:
    def test_common_errors(self):
        from pyunidbg.android.syscalls.defs import Errno
        
        assert Errno.EPERM == 1
        assert Errno.ENOENT == 2
        assert Errno.ESRCH == 3
        assert Errno.EINTR == 4
        assert Errno.EIO == 5
        assert Errno.ENXIO == 6
        assert Errno.EBADF == 9
        assert Errno.EAGAIN == 11
        assert Errno.ENOMEM == 12
        assert Errno.EACCES == 13
        assert Errno.EFAULT == 14
        assert Errno.EBUSY == 16
        assert Errno.EEXIST == 17
        assert Errno.ENOTDIR == 20
        assert Errno.EISDIR == 21
        assert Errno.EINVAL == 22
        assert Errno.ENOSYS == 38

    def test_file_errors(self):
        from pyunidbg.android.syscalls.defs import Errno
        
        assert hasattr(Errno, "EMFILE")
        assert hasattr(Errno, "ENFILE")
        assert hasattr(Errno, "ENOTTY")

    def test_network_errors(self):
        from pyunidbg.android.syscalls.defs import Errno
        
        # Common network errors
        assert hasattr(Errno, "EADDRINUSE")
        assert hasattr(Errno, "ECONNREFUSED")


# ==================== Syscall Definitions Tests ====================

class TestSyscallARM64:
    def test_file_syscalls(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert hasattr(SyscallARM64, "OPENAT")
        assert hasattr(SyscallARM64, "CLOSE")
        assert hasattr(SyscallARM64, "READ")
        assert hasattr(SyscallARM64, "WRITE")
        assert hasattr(SyscallARM64, "LSEEK")
        assert hasattr(SyscallARM64, "FSTAT")

    def test_memory_syscalls(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert hasattr(SyscallARM64, "MMAP")
        assert hasattr(SyscallARM64, "MUNMAP")
        assert hasattr(SyscallARM64, "MPROTECT")
        assert hasattr(SyscallARM64, "BRK")

    def test_process_syscalls(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert hasattr(SyscallARM64, "GETPID")
        assert hasattr(SyscallARM64, "GETUID")
        assert hasattr(SyscallARM64, "EXIT")
        assert hasattr(SyscallARM64, "CLONE")
        assert hasattr(SyscallARM64, "FUTEX")

    def test_network_syscalls(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert hasattr(SyscallARM64, "SOCKET")
        assert hasattr(SyscallARM64, "BIND")
        assert hasattr(SyscallARM64, "CONNECT")
        assert hasattr(SyscallARM64, "ACCEPT")

    def test_time_syscalls(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert hasattr(SyscallARM64, "CLOCK_GETTIME")
        assert hasattr(SyscallARM64, "NANOSLEEP")
        assert hasattr(SyscallARM64, "GETTIMEOFDAY")


class TestSyscallARM32:
    def test_basic_syscalls(self):
        from pyunidbg.android.syscalls.defs import SyscallARM32
        
        # ARM32 has different syscall numbers
        assert hasattr(SyscallARM32, "OPEN")
        assert hasattr(SyscallARM32, "CLOSE")
        assert hasattr(SyscallARM32, "READ")
        assert hasattr(SyscallARM32, "WRITE")


# ==================== FileOperations Tests ====================

class TestFileOperations:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        from pyunidbg.android.syscalls.file_ops import FileOperations
        
        handler = SyscallHandler(mock_emulator)
        assert isinstance(handler.file_ops, FileOperations)

    def test_file_descriptors_tracking(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        
        handler = SyscallHandler(mock_emulator)
        # Standard fds should exist
        assert hasattr(handler.file_ops, "_fds") or hasattr(handler.file_ops, "_file_descriptors")


# ==================== MemoryOperations Tests ====================

class TestMemoryOperations:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        
        handler = SyscallHandler(mock_emulator)
        assert isinstance(handler.memory_ops, MemoryOperations)


# ==================== ProcessOperations Tests ====================

class TestProcessOperations:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        from pyunidbg.android.syscalls.process_ops import ProcessOperations
        
        handler = SyscallHandler(mock_emulator)
        assert isinstance(handler.process_ops, ProcessOperations)


# ==================== NetworkOperations Tests ====================

class TestNetworkOperations:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        
        handler = SyscallHandler(mock_emulator)
        assert isinstance(handler.network_ops, NetworkOperations)


# ==================== TimeOperations Tests ====================

class TestTimeOperations:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        from pyunidbg.android.syscalls.time_ops import TimeOperations
        
        handler = SyscallHandler(mock_emulator)
        assert isinstance(handler.time_ops, TimeOperations)


# ==================== SignalOperations Tests ====================

class TestSignalOperations:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        from pyunidbg.android.syscalls.signal_ops import SignalOperations
        
        handler = SyscallHandler(mock_emulator)
        assert isinstance(handler.signal_ops, SignalOperations)


# ==================== Edge Cases ====================

class TestVFSEdgeCases:
    def test_overwrite_virtual_file(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        handler.add_virtual_file("/test", b"first")
        handler.add_virtual_file("/test", b"second")
        assert handler.get_virtual_file("/test") == b"second"

    def test_empty_file(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        handler.add_virtual_file("/empty", b"")
        assert handler.get_virtual_file("/empty") == b""

    def test_binary_content(self, mock_emulator):
        from pyunidbg.android.syscalls.handler import SyscallHandler
        handler = SyscallHandler(mock_emulator)
        
        binary = bytes(range(256))
        handler.add_virtual_file("/binary", binary)
        assert handler.get_virtual_file("/binary") == binary
