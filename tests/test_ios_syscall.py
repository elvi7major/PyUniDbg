"""Tests for Darwin/iOS syscall module."""

import pytest
from unittest.mock import Mock, MagicMock, patch


# ============================================================================
# Tests for BSDSyscall Constants
# ============================================================================

class TestBSDSyscallConstants:
    """Tests for BSD syscall number constants."""
    
    def test_sys_exit(self):
        """Test exit syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_exit == 1
    
    def test_sys_fork(self):
        """Test fork syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_fork == 2
    
    def test_sys_read(self):
        """Test read syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_read == 3
    
    def test_sys_write(self):
        """Test write syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_write == 4
    
    def test_sys_open(self):
        """Test open syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_open == 5
    
    def test_sys_close(self):
        """Test close syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_close == 6
    
    def test_sys_getpid(self):
        """Test getpid syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_getpid == 20
    
    def test_sys_getuid(self):
        """Test getuid syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_getuid == 24
    
    def test_sys_geteuid(self):
        """Test geteuid syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_geteuid == 25
    
    def test_sys_ptrace(self):
        """Test ptrace syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_ptrace == 26
    
    def test_sys_getppid(self):
        """Test getppid syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_getppid == 39
    
    def test_sys_getgid(self):
        """Test getgid syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_getgid == 47
    
    def test_sys_getegid(self):
        """Test getegid syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_getegid == 43
    
    def test_sys_ioctl(self):
        """Test ioctl syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_ioctl == 54
    
    def test_sys_mmap(self):
        """Test mmap syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_mmap == 197
    
    def test_sys_munmap(self):
        """Test munmap syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_munmap == 73
    
    def test_sys_mprotect(self):
        """Test mprotect syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_mprotect == 74
    
    def test_sys_sysctl(self):
        """Test sysctl syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_sysctl == 202
    
    def test_sys_getentropy(self):
        """Test getentropy syscall number."""
        from pyunidbg.ios.syscall import BSDSyscall
        assert BSDSyscall.SYS_getentropy == 500


# ============================================================================
# Tests for MachTrap Constants
# ============================================================================

class TestMachTrapConstants:
    """Tests for Mach trap number constants."""
    
    def test_task_self_trap(self):
        """Test task_self_trap number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.TASK_SELF_TRAP == -28
    
    def test_thread_self_trap(self):
        """Test thread_self_trap number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.THREAD_SELF_TRAP == -27
    
    def test_host_self_trap(self):
        """Test host_self_trap number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.HOST_SELF_TRAP == -29
    
    def test_mach_reply_port(self):
        """Test mach_reply_port number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.MACH_REPLY_PORT == -26
    
    def test_mach_msg_trap(self):
        """Test mach_msg_trap number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.MACH_MSG_TRAP == -31
    
    def test_semaphore_signal_trap(self):
        """Test semaphore_signal_trap number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.SEMAPHORE_SIGNAL_TRAP == -33
    
    def test_semaphore_wait_trap(self):
        """Test semaphore_wait_trap number."""
        from pyunidbg.ios.syscall import MachTrap
        assert MachTrap.SEMAPHORE_WAIT_TRAP == -36


# ============================================================================
# Tests for Errno Constants
# ============================================================================

class TestErrnoConstants:
    """Tests for Darwin errno constants."""
    
    def test_eperm(self):
        """Test EPERM value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.EPERM == 1
    
    def test_enoent(self):
        """Test ENOENT value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.ENOENT == 2
    
    def test_ebadf(self):
        """Test EBADF value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.EBADF == 9
    
    def test_enomem(self):
        """Test ENOMEM value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.ENOMEM == 12
    
    def test_eacces(self):
        """Test EACCES value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.EACCES == 13
    
    def test_einval(self):
        """Test EINVAL value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.EINVAL == 22
    
    def test_eagain(self):
        """Test EAGAIN value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.EAGAIN == 35
    
    def test_ewouldblock_equals_eagain(self):
        """Test EWOULDBLOCK equals EAGAIN."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.EWOULDBLOCK == Errno.EAGAIN
    
    def test_enosys(self):
        """Test ENOSYS value."""
        from pyunidbg.ios.syscall import Errno
        assert Errno.ENOSYS == 78


# ============================================================================
# Tests for DarwinSyscallState
# ============================================================================

class TestDarwinSyscallState:
    """Tests for DarwinSyscallState dataclass."""
    
    def test_default_pid(self):
        """Test default PID."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.pid == 1234
    
    def test_default_uid(self):
        """Test default UID."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.uid == 501
    
    def test_default_gid(self):
        """Test default GID."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.gid == 501
    
    def test_default_euid(self):
        """Test default EUID."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.euid == 501
    
    def test_default_egid(self):
        """Test default EGID."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.egid == 501
    
    def test_default_next_fd(self):
        """Test default next FD."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.next_fd == 3
    
    def test_default_task_port(self):
        """Test default task port."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.task_port == 0x103
    
    def test_default_thread_port(self):
        """Test default thread port."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.thread_port == 0x203
    
    def test_default_host_port(self):
        """Test default host port."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.host_port == 0x303
    
    def test_open_files_empty(self):
        """Test open files dict is empty."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.open_files == {}
    
    def test_virtual_files_empty(self):
        """Test virtual files dict is empty."""
        from pyunidbg.ios.syscall import DarwinSyscallState
        
        state = DarwinSyscallState()
        assert state.virtual_files == {}


# ============================================================================
# Tests for DarwinSyscallHandler initialization
# ============================================================================

class TestDarwinSyscallHandlerInit:
    """Tests for DarwinSyscallHandler initialization."""
    
    def test_state_created(self):
        """Test state object is created."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler, DarwinSyscallState
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        assert isinstance(handler.state, DarwinSyscallState)
    
    def test_handlers_dict_populated(self):
        """Test handlers dict is populated."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler, BSDSyscall
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        # Check some handlers are registered
        assert BSDSyscall.SYS_read in handler._handlers
        assert BSDSyscall.SYS_write in handler._handlers
        assert BSDSyscall.SYS_open in handler._handlers
        assert BSDSyscall.SYS_close in handler._handlers
    
    def test_mach_handlers_populated(self):
        """Test mach handlers dict is populated."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler, MachTrap
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        # Check some Mach handlers are registered
        assert MachTrap.TASK_SELF_TRAP in handler._mach_handlers
        assert MachTrap.THREAD_SELF_TRAP in handler._mach_handlers
        assert MachTrap.HOST_SELF_TRAP in handler._mach_handlers
    
    def test_virtual_files_setup(self):
        """Test virtual files are setup."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        assert "/dev/null" in handler.state.virtual_files
        assert "/dev/urandom" in handler.state.virtual_files
        assert "/dev/random" in handler.state.virtual_files
    
    def test_system_version_plist_setup(self):
        """Test SystemVersion.plist is setup."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        assert "/System/Library/CoreServices/SystemVersion.plist" in handler.state.virtual_files
    
    def test_hooks_dict_initialized(self):
        """Test hooks dict is initialized empty."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        assert handler._hooks == {}


# ============================================================================
# Tests for generate_system_version
# ============================================================================

class TestGenerateSystemVersion:
    """Tests for SystemVersion.plist generation."""
    
    def test_is_plist_format(self):
        """Test output is plist format."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        content = handler._generate_system_version()
        assert b'<?xml version="1.0"' in content
        assert b'<plist' in content
    
    def test_contains_product_version(self):
        """Test contains ProductVersion key."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        content = handler._generate_system_version()
        assert b'<key>ProductVersion</key>' in content
    
    def test_contains_product_name(self):
        """Test contains ProductName key."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        content = handler._generate_system_version()
        assert b'<key>ProductName</key>' in content
    
    def test_product_name_is_iphone_os(self):
        """Test ProductName is iPhone OS."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        content = handler._generate_system_version()
        assert b'iPhone OS' in content


# ============================================================================
# Tests for syscall handlers
# ============================================================================

class TestDarwinSysGetpid:
    """Tests for getpid syscall."""
    
    def test_returns_state_pid(self):
        """Test getpid returns state PID."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._sys_getpid()
        assert result == 1234


class TestDarwinSysGetppid:
    """Tests for getppid syscall."""
    
    def test_returns_expected_value(self):
        """Test getppid returns expected value."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._sys_getppid()
        # Default implementation should return something
        assert result is not None


class TestDarwinSysGetuid:
    """Tests for getuid syscall."""
    
    def test_returns_state_uid(self):
        """Test getuid returns state UID."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._sys_getuid()
        assert result == 501


class TestDarwinSysGeteuid:
    """Tests for geteuid syscall."""
    
    def test_returns_state_euid(self):
        """Test geteuid returns state EUID."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._sys_geteuid()
        assert result == 501


class TestDarwinSysGetgid:
    """Tests for getgid syscall."""
    
    def test_returns_state_gid(self):
        """Test getgid returns state GID."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._sys_getgid()
        assert result == 501


class TestDarwinSysGetegid:
    """Tests for getegid syscall."""
    
    def test_returns_state_egid(self):
        """Test getegid returns state EGID."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._sys_getegid()
        assert result == 501


# ============================================================================
# Tests for Mach trap handlers
# ============================================================================

class TestMachTaskSelf:
    """Tests for task_self_trap."""
    
    def test_returns_task_port(self):
        """Test returns task port."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._mach_task_self()
        assert result == 0x103


class TestMachThreadSelf:
    """Tests for thread_self_trap."""
    
    def test_returns_thread_port(self):
        """Test returns thread port."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._mach_thread_self()
        assert result == 0x203


class TestMachHostSelf:
    """Tests for host_self_trap."""
    
    def test_returns_host_port(self):
        """Test returns host port."""
        from pyunidbg.ios.syscall import DarwinSyscallHandler
        
        mock_emu = Mock()
        handler = DarwinSyscallHandler(mock_emu)
        
        result = handler._mach_host_self()
        assert result == 0x303
