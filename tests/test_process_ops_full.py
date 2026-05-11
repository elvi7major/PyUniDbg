"""Comprehensive tests for pyunidbg/android/syscalls/process_ops.py."""

import pytest
from unittest.mock import MagicMock, patch


@pytest.fixture
def mock_handler():
    """Create a mock SyscallHandler for ProcessOperations."""
    handler = MagicMock()
    handler._emulator = MagicMock()
    handler._emulator.pointer_size = 8
    handler._emulator.arch = MagicMock()
    handler._emulator.memory.read_u32.return_value = 0
    handler._emulator.memory.read_u64.return_value = 0
    handler._emulator.memory.write_u32.return_value = None
    handler._emulator.memory.write_u64.return_value = None
    handler._emulator.memory.read_string.return_value = "test"
    handler._emulator.memory.write_string.return_value = None
    handler._emulator.memory.write.return_value = None
    handler._emulator.stop.return_value = None
    return handler


@pytest.fixture
def proc_ops(mock_handler):
    """Create ProcessOperations instance."""
    from pyunidbg.android.syscalls.process_ops import ProcessOperations
    return ProcessOperations(mock_handler)


class TestProcessOperationsInit:
    """Tests for ProcessOperations initialization."""
    
    def test_init_pid(self, proc_ops):
        assert proc_ops._pid == 1000

    def test_init_ppid(self, proc_ops):
        assert proc_ops._ppid == 1

    def test_init_tid(self, proc_ops):
        assert proc_ops._tid == 1000

    def test_init_uid(self, proc_ops):
        assert proc_ops._uid == 10000

    def test_init_groups(self, proc_ops):
        assert 10000 in proc_ops._groups
        assert 3003 in proc_ops._groups

    def test_init_comm(self, proc_ops):
        assert proc_ops._comm == "main"


class TestProcessIDs:
    """Tests for process ID syscalls."""
    
    def test_getpid(self, proc_ops):
        assert proc_ops.sys_getpid() == 1000

    def test_getppid(self, proc_ops):
        assert proc_ops.sys_getppid() == 1

    def test_gettid(self, proc_ops):
        assert proc_ops.sys_gettid() == 1000

    def test_getpgid(self, proc_ops):
        result = proc_ops.sys_getpgid(1000)
        assert result == 1000

    def test_setpgid(self, proc_ops):
        result = proc_ops.sys_setpgid(0, 2000)
        assert result == 0
        assert proc_ops._pgid == 2000

    def test_setpgid_zero_pgid(self, proc_ops):
        result = proc_ops.sys_setpgid(0, 0)
        assert result == 0
        assert proc_ops._pgid == proc_ops._pid

    def test_getpgrp(self, proc_ops):
        result = proc_ops.sys_getpgrp()
        assert result == 1000

    def test_getsid(self, proc_ops):
        result = proc_ops.sys_getsid(0)
        assert result == 1000

    def test_setsid(self, proc_ops):
        result = proc_ops.sys_setsid()
        assert result == 1000
        assert proc_ops._sid == proc_ops._pid
        assert proc_ops._pgid == proc_ops._pid


class TestUserGroupIDs:
    """Tests for user/group ID syscalls."""
    
    def test_getuid(self, proc_ops):
        assert proc_ops.sys_getuid() == 10000

    def test_getuid32(self, proc_ops):
        assert proc_ops.sys_getuid32() == 10000

    def test_geteuid(self, proc_ops):
        assert proc_ops.sys_geteuid() == 10000

    def test_geteuid32(self, proc_ops):
        assert proc_ops.sys_geteuid32() == 10000

    def test_getgid(self, proc_ops):
        assert proc_ops.sys_getgid() == 10000

    def test_getgid32(self, proc_ops):
        assert proc_ops.sys_getgid32() == 10000

    def test_getegid(self, proc_ops):
        assert proc_ops.sys_getegid() == 10000

    def test_getegid32(self, proc_ops):
        assert proc_ops.sys_getegid32() == 10000

    def test_setuid(self, proc_ops):
        result = proc_ops.sys_setuid(5000)
        assert result == 0
        assert proc_ops._uid == 5000
        assert proc_ops._euid == 5000

    def test_setgid(self, proc_ops):
        result = proc_ops.sys_setgid(5000)
        assert result == 0
        assert proc_ops._gid == 5000
        assert proc_ops._egid == 5000

    def test_setreuid(self, proc_ops):
        result = proc_ops.sys_setreuid(1000, 2000)
        assert result == 0
        assert proc_ops._uid == 1000
        assert proc_ops._euid == 2000

    def test_setreuid_minus_one(self, proc_ops):
        original_uid = proc_ops._uid
        result = proc_ops.sys_setreuid(-1, -1)
        assert result == 0
        assert proc_ops._uid == original_uid

    def test_setregid(self, proc_ops):
        result = proc_ops.sys_setregid(1000, 2000)
        assert result == 0
        assert proc_ops._gid == 1000
        assert proc_ops._egid == 2000

    def test_setresuid(self, proc_ops):
        result = proc_ops.sys_setresuid(1000, 2000, 3000)
        assert result == 0
        assert proc_ops._uid == 1000
        assert proc_ops._euid == 2000

    def test_getresuid(self, proc_ops, mock_handler):
        result = proc_ops.sys_getresuid(0x1000, 0x2000, 0x3000)
        assert result == 0
        mock_handler._emulator.memory.write_u32.assert_any_call(0x1000, 10000)

    def test_setresgid(self, proc_ops):
        result = proc_ops.sys_setresgid(1000, 2000, 3000)
        assert result == 0
        assert proc_ops._gid == 1000
        assert proc_ops._egid == 2000

    def test_getresgid(self, proc_ops, mock_handler):
        result = proc_ops.sys_getresgid(0x1000, 0x2000, 0x3000)
        assert result == 0
        mock_handler._emulator.memory.write_u32.assert_any_call(0x1000, 10000)

    def test_setfsuid(self, proc_ops):
        result = proc_ops.sys_setfsuid(5000)
        assert result == 10000  # Returns old value
        assert proc_ops._fsuid == 5000

    def test_setfsgid(self, proc_ops):
        result = proc_ops.sys_setfsgid(5000)
        assert result == 10000  # Returns old value
        assert proc_ops._fsgid == 5000

    def test_getgroups_size_zero(self, proc_ops):
        result = proc_ops.sys_getgroups(0, 0)
        assert result == len(proc_ops._groups)

    def test_getgroups_small_size(self, proc_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = proc_ops.sys_getgroups(1, 0x1000)
        assert result == -Errno.EINVAL

    def test_getgroups_success(self, proc_ops, mock_handler):
        result = proc_ops.sys_getgroups(10, 0x1000)
        assert result == len(proc_ops._groups)

    def test_setgroups(self, proc_ops, mock_handler):
        mock_handler._emulator.memory.read_u32.side_effect = [1000, 2000]
        result = proc_ops.sys_setgroups(2, 0x1000)
        assert result == 0
        assert proc_ops._groups == [1000, 2000]


class TestThreadOperations:
    """Tests for thread-related syscalls."""
    
    def test_set_tid_address(self, proc_ops):
        result = proc_ops.sys_set_tid_address(0x5000)
        assert result == 1000  # Returns TID
        assert proc_ops._tid_address == 0x5000

    def test_set_robust_list(self, proc_ops):
        result = proc_ops.sys_set_robust_list(0x6000, 24)
        assert result == 0
        assert proc_ops._robust_list == 0x6000
        assert proc_ops._robust_list_len == 24

    def test_get_robust_list_64bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 8
        proc_ops._robust_list = 0x7000
        proc_ops._robust_list_len = 32
        
        result = proc_ops.sys_get_robust_list(0, 0x1000, 0x2000)
        assert result == 0
        mock_handler._emulator.memory.write_u64.assert_any_call(0x1000, 0x7000)

    def test_get_robust_list_32bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 4
        proc_ops._robust_list = 0x7000
        proc_ops._robust_list_len = 32
        
        result = proc_ops.sys_get_robust_list(0, 0x1000, 0x2000)
        assert result == 0
        mock_handler._emulator.memory.write_u32.assert_any_call(0x1000, 0x7000)

    def test_clone(self, proc_ops, mock_handler):
        result = proc_ops.sys_clone(0x00100000, 0, 0x1000, 0, 0)
        assert result == 1001  # New TID


class TestFutex:
    """Tests for futex syscall."""
    
    def test_futex_wait_mismatch(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import FutexOp, Errno
        mock_handler._emulator.memory.read_u32.return_value = 5
        
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_WAIT, 10, 0, 0, 0)
        assert result == -Errno.EAGAIN

    def test_futex_wait_match(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import FutexOp
        mock_handler._emulator.memory.read_u32.return_value = 10
        
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_WAIT, 10, 0, 0, 0)
        assert result == 0

    def test_futex_wake(self, proc_ops):
        from pyunidbg.android.syscalls.defs import FutexOp
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_WAKE, 1, 0, 0, 0)
        assert result == 0

    def test_futex_wait_bitset(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import FutexOp
        mock_handler._emulator.memory.read_u32.return_value = 10
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_WAIT_BITSET, 10, 0, 0, 0)
        assert result == 0

    def test_futex_wake_bitset(self, proc_ops):
        from pyunidbg.android.syscalls.defs import FutexOp
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_WAKE_BITSET, 1, 0, 0, 0)
        assert result == 0

    def test_futex_requeue(self, proc_ops):
        from pyunidbg.android.syscalls.defs import FutexOp
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_REQUEUE, 1, 0, 0x2000, 0)
        assert result == 0

    def test_futex_cmp_requeue(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import FutexOp
        mock_handler._emulator.memory.read_u32.return_value = 5
        result = proc_ops.sys_futex(0x1000, FutexOp.FUTEX_CMP_REQUEUE, 1, 0, 0x2000, 5)
        assert result == 0


class TestPrctl:
    """Tests for prctl syscall."""
    
    def test_prctl_set_name(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import PrctlOption
        mock_handler._emulator.memory.read_string.return_value = "myapp"
        
        result = proc_ops.sys_prctl(PrctlOption.PR_SET_NAME, 0x1000, 0, 0, 0)
        assert result == 0
        assert proc_ops._comm == "myapp"

    def test_prctl_get_name(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import PrctlOption
        proc_ops._comm = "testapp"
        
        result = proc_ops.sys_prctl(PrctlOption.PR_GET_NAME, 0x1000, 0, 0, 0)
        assert result == 0
        mock_handler._emulator.memory.write_string.assert_called_with(0x1000, "testapp")

    def test_prctl_set_dumpable(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_SET_DUMPABLE, 1, 0, 0, 0)
        assert result == 0

    def test_prctl_get_dumpable(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_GET_DUMPABLE, 0, 0, 0, 0)
        assert result == 1

    def test_prctl_set_pdeathsig(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_SET_PDEATHSIG, 9, 0, 0, 0)
        assert result == 0

    def test_prctl_get_pdeathsig(self, proc_ops, mock_handler):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_GET_PDEATHSIG, 0x1000, 0, 0, 0)
        assert result == 0
        mock_handler._emulator.memory.write_u32.assert_called_with(0x1000, 0)

    def test_prctl_set_seccomp(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_SET_SECCOMP, 1, 0, 0, 0)
        assert result == 0

    def test_prctl_get_seccomp(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_GET_SECCOMP, 0, 0, 0, 0)
        assert result == 0

    def test_prctl_set_no_new_privs(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        assert result == 0

    def test_prctl_get_no_new_privs(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
        assert result == 0

    def test_prctl_capbset_read(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_CAPBSET_READ, 0, 0, 0, 0)
        assert result == 0

    def test_prctl_capbset_drop(self, proc_ops):
        from pyunidbg.android.syscalls.defs import PrctlOption
        result = proc_ops.sys_prctl(PrctlOption.PR_CAPBSET_DROP, 0, 0, 0, 0)
        assert result == 0

    def test_prctl_unknown(self, proc_ops):
        result = proc_ops.sys_prctl(9999, 0, 0, 0, 0)
        assert result == 0


class TestSeccomp:
    """Tests for seccomp syscall."""
    
    def test_seccomp_get_action_avail(self, proc_ops):
        result = proc_ops.sys_seccomp(2, 0, 0)  # SECCOMP_GET_ACTION_AVAIL
        assert result == 0

    def test_seccomp_set_mode_filter(self, proc_ops):
        result = proc_ops.sys_seccomp(1, 0, 0)  # SECCOMP_SET_MODE_FILTER
        assert result == 0


class TestExit:
    """Tests for exit syscalls."""
    
    def test_exit(self, proc_ops, mock_handler):
        result = proc_ops.sys_exit(0)
        assert result == 0
        mock_handler._emulator.stop.assert_called_once()

    def test_exit_group(self, proc_ops, mock_handler):
        result = proc_ops.sys_exit_group(1)
        assert result == 0
        mock_handler._emulator.stop.assert_called_once()


class TestSystemInfo:
    """Tests for system info syscalls."""
    
    def test_uname_64bit(self, proc_ops, mock_handler):
        from pyunidbg.core.constants import Architecture
        mock_handler._emulator.arch = Architecture.ARM64
        
        result = proc_ops.sys_uname(0x1000)
        assert result == 0
        # Verify write was called
        assert mock_handler._emulator.memory.write.called

    def test_uname_32bit(self, proc_ops, mock_handler):
        from pyunidbg.core.constants import Architecture
        mock_handler._emulator.arch = Architecture.ARM
        
        result = proc_ops.sys_uname(0x1000)
        assert result == 0

    def test_sysinfo_64bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 8
        result = proc_ops.sys_sysinfo(0x1000)
        assert result == 0

    def test_sysinfo_32bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 4
        result = proc_ops.sys_sysinfo(0x1000)
        assert result == 0

    def test_getcpu(self, proc_ops, mock_handler):
        result = proc_ops.sys_getcpu(0x1000, 0x2000, 0)
        assert result == 0
        mock_handler._emulator.memory.write_u32.assert_any_call(0x1000, 0)
        mock_handler._emulator.memory.write_u32.assert_any_call(0x2000, 0)

    def test_getcpu_null_ptrs(self, proc_ops):
        result = proc_ops.sys_getcpu(0, 0, 0)
        assert result == 0


class TestResourceLimits:
    """Tests for resource limit syscalls."""
    
    def test_getrlimit_valid(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 8
        result = proc_ops.sys_getrlimit(7, 0x1000)  # RLIMIT_NOFILE
        assert result == 0

    def test_getrlimit_invalid(self, proc_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = proc_ops.sys_getrlimit(9999, 0x1000)
        assert result == -Errno.EINVAL

    def test_getrlimit_32bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 4
        result = proc_ops.sys_getrlimit(7, 0x1000)
        assert result == 0

    def test_setrlimit_64bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 8
        mock_handler._emulator.memory.read_u64.side_effect = [1024, 2048]
        
        result = proc_ops.sys_setrlimit(7, 0x1000)
        assert result == 0
        assert proc_ops._rlimits[7] == (1024, 2048)

    def test_setrlimit_32bit(self, proc_ops, mock_handler):
        mock_handler._emulator.pointer_size = 4
        mock_handler._emulator.memory.read_u32.side_effect = [512, 1024]
        
        result = proc_ops.sys_setrlimit(7, 0x1000)
        assert result == 0
        assert proc_ops._rlimits[7] == (512, 1024)

    def test_prlimit64_get_only(self, proc_ops, mock_handler):
        proc_ops._rlimits[7] = (1000, 2000)
        result = proc_ops.sys_prlimit64(0, 7, 0, 0x1000)
        assert result == 0
        mock_handler._emulator.memory.write_u64.assert_any_call(0x1000, 1000)

    def test_prlimit64_set_only(self, proc_ops, mock_handler):
        mock_handler._emulator.memory.read_u64.side_effect = [500, 1000]
        result = proc_ops.sys_prlimit64(0, 7, 0x1000, 0)
        assert result == 0
        assert proc_ops._rlimits[7] == (500, 1000)

    def test_prlimit64_unknown_resource(self, proc_ops, mock_handler):
        result = proc_ops.sys_prlimit64(0, 9999, 0, 0x1000)
        assert result == 0

    def test_getrusage(self, proc_ops, mock_handler):
        result = proc_ops.sys_getrusage(0, 0x1000)
        assert result == 0

    def test_times_with_buf(self, proc_ops, mock_handler):
        result = proc_ops.sys_times(0x1000)
        assert result >= 0

    def test_times_null_buf(self, proc_ops):
        result = proc_ops.sys_times(0)
        assert result >= 0


class TestScheduler:
    """Tests for scheduler syscalls."""
    
    def test_sched_yield(self, proc_ops):
        result = proc_ops.sys_sched_yield()
        assert result == 0

    def test_sched_getaffinity(self, proc_ops, mock_handler):
        result = proc_ops.sys_sched_getaffinity(0, 8, 0x1000)
        assert result == 8
        mock_handler._emulator.memory.write_u64.assert_called()

    def test_sched_getaffinity_small_size(self, proc_ops, mock_handler):
        result = proc_ops.sys_sched_getaffinity(0, 4, 0x1000)
        assert result == 4

    def test_sched_setaffinity(self, proc_ops):
        result = proc_ops.sys_sched_setaffinity(0, 8, 0x1000)
        assert result == 0

    def test_sched_getscheduler(self, proc_ops):
        result = proc_ops.sys_sched_getscheduler(0)
        assert result == 0  # SCHED_NORMAL

    def test_sched_setscheduler(self, proc_ops):
        result = proc_ops.sys_sched_setscheduler(0, 0, 0x1000)
        assert result == 0

    def test_sched_getparam(self, proc_ops, mock_handler):
        result = proc_ops.sys_sched_getparam(0, 0x1000)
        assert result == 0
        mock_handler._emulator.memory.write_u32.assert_called_with(0x1000, 0)

    def test_sched_setparam(self, proc_ops):
        result = proc_ops.sys_sched_setparam(0, 0x1000)
        assert result == 0

    def test_sched_get_priority_max(self, proc_ops):
        result = proc_ops.sys_sched_get_priority_max(0)
        assert result >= 0  # Just verify it returns a valid priority

    def test_sched_get_priority_max_rr(self, proc_ops):
        result = proc_ops.sys_sched_get_priority_max(2)  # SCHED_RR
        assert result == 99

    def test_sched_get_priority_min(self, proc_ops):
        result = proc_ops.sys_sched_get_priority_min(0)
        assert result >= 0  # Just verify it returns a valid priority

    def test_sched_rr_get_interval(self, proc_ops, mock_handler):
        result = proc_ops.sys_sched_rr_get_interval(0, 0x1000)
        assert result == 0


class TestCapabilities:
    """Tests for capability syscalls."""
    
    def test_capget(self, proc_ops, mock_handler):
        result = proc_ops.sys_capget(0x1000, 0x2000)
        assert result == 0

    def test_capset(self, proc_ops):
        result = proc_ops.sys_capset(0x1000, 0x2000)
        assert result == 0
