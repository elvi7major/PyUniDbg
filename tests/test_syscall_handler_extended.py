"""
Extended tests for pyunidbg.android.syscalls.handler module.
Tests the SyscallHandler and related operations.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock Android emulator for syscall handler tests."""
    from pyunidbg.core.constants import Architecture
    
    emulator = MagicMock()
    emulator.arch = Architecture.ARM64
    emulator.pointer_size = 8
    
    # Mock unicorn
    mock_uc = MagicMock()
    mock_uc.hook_add = MagicMock()
    emulator._uc = mock_uc
    
    # Mock CPU
    mock_cpu = MagicMock()
    mock_cpu.get_arg = MagicMock(side_effect=lambda i: i * 0x1000)
    mock_cpu.set_return_value = MagicMock()
    emulator.cpu = mock_cpu
    
    # Mock hook manager
    mock_hook = MagicMock()
    mock_hook.get_syscall_hooks = MagicMock(return_value=[])
    emulator.hook = mock_hook
    
    # Mock memory
    mock_memory = MagicMock()
    mock_memory.read = MagicMock(return_value=b'\x00' * 32)
    mock_memory.write = MagicMock()
    mock_memory.read_string = MagicMock(return_value="/test/path")
    mock_memory.allocate = MagicMock(return_value=0x100000)
    mock_memory.map = MagicMock()
    mock_memory.unmap = MagicMock()
    emulator.memory = mock_memory
    
    return emulator


@pytest.fixture  
def syscall_handler(mock_emulator):
    """Create SyscallHandler instance."""
    from pyunidbg.android.syscalls.handler import SyscallHandler
    return SyscallHandler(mock_emulator)


# ==================== Initialization Tests ====================

class TestSyscallHandlerInit:
    def test_creation(self, syscall_handler):
        assert syscall_handler is not None
    
    def test_has_file_ops(self, syscall_handler):
        assert syscall_handler.file_ops is not None
    
    def test_has_memory_ops(self, syscall_handler):
        assert syscall_handler.memory_ops is not None
    
    def test_has_process_ops(self, syscall_handler):
        assert syscall_handler.process_ops is not None
    
    def test_has_network_ops(self, syscall_handler):
        assert syscall_handler.network_ops is not None
    
    def test_has_time_ops(self, syscall_handler):
        assert syscall_handler.time_ops is not None
    
    def test_has_signal_ops(self, syscall_handler):
        assert syscall_handler.signal_ops is not None
    
    def test_handlers64_registered(self, syscall_handler):
        assert len(syscall_handler._handlers64) > 0
    
    def test_handlers32_registered(self, syscall_handler):
        assert len(syscall_handler._handlers32) > 0


# ==================== VFS Tests ====================

class TestVirtualFilesystem:
    def test_default_vfs_initialized(self, syscall_handler):
        assert len(syscall_handler._vfs) > 0
    
    def test_proc_self_cmdline_exists(self, syscall_handler):
        assert "/proc/self/cmdline" in syscall_handler._vfs
    
    def test_proc_self_status_exists(self, syscall_handler):
        assert "/proc/self/status" in syscall_handler._vfs
    
    def test_dev_urandom_exists(self, syscall_handler):
        assert "/dev/urandom" in syscall_handler._vfs
    
    def test_add_virtual_file(self, syscall_handler):
        syscall_handler.add_virtual_file("/test/file", b"test content")
        assert syscall_handler._vfs["/test/file"] == b"test content"
    
    def test_get_virtual_file(self, syscall_handler):
        syscall_handler.add_virtual_file("/test/file", b"content")
        content = syscall_handler.get_virtual_file("/test/file")
        assert content == b"content"
    
    def test_get_virtual_file_missing(self, syscall_handler):
        content = syscall_handler.get_virtual_file("/nonexistent")
        assert content is None


# ==================== Custom Handler Tests ====================

class TestCustomHandlers:
    def test_add_custom_handler(self, syscall_handler):
        def custom_handler(*args):
            return 42
        
        syscall_handler._custom_handlers[999] = custom_handler
        assert 999 in syscall_handler._custom_handlers
    
    def test_custom_handler_invoked(self, mock_emulator, syscall_handler):
        result_value = [0]
        
        def custom_handler(*args):
            result_value[0] = 42
            return 42
        
        syscall_handler._custom_handlers[999] = custom_handler
        
        # Simulate syscall
        syscall_handler._handle_syscall_arm64(999)
        
        # Custom handler should have been called
        assert result_value[0] == 42


# ==================== Errno Tests ====================

class TestErrno:
    def test_errno_values(self):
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
        assert Errno.EEXIST == 17
        assert Errno.ENODEV == 19
        assert Errno.ENOTDIR == 20
        assert Errno.EISDIR == 21
        assert Errno.EINVAL == 22
        assert Errno.ENOSYS == 38


# ==================== Syscall ARM64 Tests ====================

class TestSyscallARM64:
    def test_syscall_numbers_exist(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        # File syscalls
        assert SyscallARM64.READ == 63
        assert SyscallARM64.WRITE == 64
        assert SyscallARM64.OPENAT == 56
        assert SyscallARM64.CLOSE == 57
        
        # Memory syscalls
        assert SyscallARM64.MMAP == 222
        assert SyscallARM64.MUNMAP == 215
        assert SyscallARM64.MPROTECT == 226
        assert SyscallARM64.BRK == 214
        
        # Process syscalls
        assert SyscallARM64.GETPID == 172
        assert SyscallARM64.GETTID == 178
        assert SyscallARM64.GETUID == 174
        assert SyscallARM64.EXIT == 93
    
    def test_syscall_name(self):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        
        assert SyscallARM64.READ.name == "READ"
        assert SyscallARM64.WRITE.name == "WRITE"
        assert SyscallARM64.CLOSE.name == "CLOSE"


# ==================== Syscall ARM32 Tests ====================

class TestSyscallARM32:
    def test_syscall_numbers_exist(self):
        from pyunidbg.android.syscalls.defs import SyscallARM32
        
        # File syscalls
        assert SyscallARM32.READ == 3
        assert SyscallARM32.WRITE == 4
        assert SyscallARM32.OPEN == 5
        assert SyscallARM32.CLOSE == 6


# ==================== File Operations Tests ====================

class TestFileOperations:
    def test_file_ops_init(self, syscall_handler):
        assert syscall_handler.file_ops._handler is syscall_handler
    
    def test_fd_tracking(self, syscall_handler):
        # Check file_ops has a reference to handler
        assert hasattr(syscall_handler.file_ops, '_handler')


# ==================== Memory Operations Tests ====================

class TestMemoryOperations:
    def test_memory_ops_init(self, syscall_handler):
        assert syscall_handler.memory_ops._handler is syscall_handler
    
    def test_handler_reference(self, syscall_handler):
        # Check handler reference is set
        assert syscall_handler.memory_ops._handler is not None


# ==================== Process Operations Tests ====================

class TestProcessOperations:
    def test_process_ops_init(self, syscall_handler):
        assert syscall_handler.process_ops._handler is syscall_handler
    
    def test_pid_tracking(self, syscall_handler):
        # Check pid is tracked
        assert hasattr(syscall_handler.process_ops, '_pid')
    
    def test_default_pid(self, syscall_handler):
        assert syscall_handler.process_ops._pid > 0


# ==================== Network Operations Tests ====================

class TestNetworkOperations:
    def test_network_ops_init(self, syscall_handler):
        assert syscall_handler.network_ops._handler is syscall_handler
    
    def test_socket_tracking(self, syscall_handler):
        # Check socket map exists
        assert hasattr(syscall_handler.network_ops, '_sockets')


# ==================== Time Operations Tests ====================

class TestTimeOperations:
    def test_time_ops_init(self, syscall_handler):
        assert syscall_handler.time_ops._handler is syscall_handler


# ==================== Signal Operations Tests ====================

class TestSignalOperations:
    def test_signal_ops_init(self, syscall_handler):
        assert syscall_handler.signal_ops._handler is syscall_handler
    
    def test_signal_handlers_tracked(self, syscall_handler):
        # Check signal handlers are tracked
        assert hasattr(syscall_handler.signal_ops, '_signal_handlers')


# ==================== Syscall Handle Tests ====================

class TestSyscallHandling:
    def test_handle_syscall_arm64_unhandled(self, mock_emulator, syscall_handler):
        # Call with unknown syscall number
        syscall_handler._handle_syscall_arm64(99999)
        # Should set ENOSYS return
        mock_emulator.cpu.set_return_value.assert_called()
    
    def test_handle_syscall_arm32_unhandled(self, mock_emulator, syscall_handler):
        # Call with unknown syscall number
        mock_emulator.arch = mock_emulator.arch.__class__.ARM
        syscall_handler._handle_syscall_arm32(99999)
        # Should set ENOSYS return
        mock_emulator.cpu.set_return_value.assert_called()


# ==================== Integration Tests ====================

class TestSyscallIntegration:
    def test_getpid_returns_positive(self, syscall_handler):
        result = syscall_handler.process_ops.sys_getpid()
        assert result > 0
    
    def test_gettid_returns_positive(self, syscall_handler):
        result = syscall_handler.process_ops.sys_gettid()
        assert result > 0
    
    def test_getuid_returns_expected(self, syscall_handler):
        result = syscall_handler.process_ops.sys_getuid()
        assert isinstance(result, int)
    
    def test_getgid_returns_expected(self, syscall_handler):
        result = syscall_handler.process_ops.sys_getgid()
        assert isinstance(result, int)
    
    def test_geteuid_returns_expected(self, syscall_handler):
        result = syscall_handler.process_ops.sys_geteuid()
        assert isinstance(result, int)
    
    def test_getegid_returns_expected(self, syscall_handler):
        result = syscall_handler.process_ops.sys_getegid()
        assert isinstance(result, int)


# ==================== File Descriptor Tests ====================

class TestFileDescriptorManagement:
    def test_file_ops_has_handler(self, syscall_handler):
        # File ops should have handler reference
        assert syscall_handler.file_ops._handler is syscall_handler
    
    def test_file_ops_emulator_reference(self, syscall_handler):
        # File ops should be able to access emulator
        assert syscall_handler.file_ops._handler._emulator is not None


# ==================== Memory Mapping Tests ====================

class TestMemoryMapping:
    def test_has_mmap_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.MMAP in syscall_handler._handlers64
    
    def test_has_munmap_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.MUNMAP in syscall_handler._handlers64
    
    def test_has_mprotect_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.MPROTECT in syscall_handler._handlers64
    
    def test_has_brk_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.BRK in syscall_handler._handlers64


# ==================== Futex Tests ====================

class TestFutexOperations:
    def test_has_futex_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.FUTEX in syscall_handler._handlers64


# ==================== Clock/Time Tests ====================

class TestClockTimeOperations:
    def test_has_clock_gettime_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.CLOCK_GETTIME in syscall_handler._handlers64
    
    def test_has_gettimeofday_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.GETTIMEOFDAY in syscall_handler._handlers64


# ==================== Signal Handling Tests ====================

class TestSignalHandling:
    def test_has_rt_sigaction_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.RT_SIGACTION in syscall_handler._handlers64
    
    def test_has_rt_sigprocmask_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.RT_SIGPROCMASK in syscall_handler._handlers64


# ==================== Socket Tests ====================

class TestSocketOperations:
    def test_has_socket_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.SOCKET in syscall_handler._handlers64
    
    def test_has_connect_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.CONNECT in syscall_handler._handlers64
    
    def test_has_bind_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.BIND in syscall_handler._handlers64


# ==================== I/O Tests ====================

class TestIOOperations:
    def test_has_read_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.READ in syscall_handler._handlers64
    
    def test_has_write_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.WRITE in syscall_handler._handlers64
    
    def test_has_readv_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.READV in syscall_handler._handlers64
    
    def test_has_writev_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.WRITEV in syscall_handler._handlers64


# ==================== Directory Tests ====================

class TestDirectoryOperations:
    def test_has_getcwd_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.GETCWD in syscall_handler._handlers64
    
    def test_has_chdir_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.CHDIR in syscall_handler._handlers64
    
    def test_has_mkdirat_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.MKDIRAT in syscall_handler._handlers64


# ==================== Prctl Tests ====================

class TestPrctlOperations:
    def test_has_prctl_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.PRCTL in syscall_handler._handlers64


# ==================== Rlimit Tests ====================

class TestRlimitOperations:
    def test_has_getrlimit_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.GETRLIMIT in syscall_handler._handlers64
    
    def test_has_setrlimit_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.SETRLIMIT in syscall_handler._handlers64
    
    def test_has_prlimit64_handler(self, syscall_handler):
        from pyunidbg.android.syscalls.defs import SyscallARM64
        assert SyscallARM64.PRLIMIT64 in syscall_handler._handlers64
