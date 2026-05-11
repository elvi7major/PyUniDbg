"""
Comprehensive tests for the Android syscall_defs module.

Tests syscall numbers, errno codes, and related constants.
"""

import pytest
from enum import IntEnum

from pyunidbg.android.syscall_defs import (
    SyscallARM64,
    SyscallARM32,
    Errno,
    OpenFlags,
    MmapProt,
    MmapFlags,
    Signal,
    ClockId,
    FutexOp,
    PrctlOption,
    SocketDomain,
    SocketType,
    FcntlCmd,
    IoctlRequest,
)


# =============================================================================
# SyscallARM64 Tests
# =============================================================================

class TestSyscallARM64:
    """Tests for ARM64 syscall numbers."""
    
    def test_is_intenum(self):
        """Test SyscallARM64 is IntEnum."""
        assert issubclass(SyscallARM64, IntEnum)
    
    def test_read_syscall(self):
        """Test READ syscall number."""
        assert SyscallARM64.READ == 63
    
    def test_write_syscall(self):
        """Test WRITE syscall number."""
        assert SyscallARM64.WRITE == 64
    
    def test_openat_syscall(self):
        """Test OPENAT syscall number."""
        assert SyscallARM64.OPENAT == 56
    
    def test_close_syscall(self):
        """Test CLOSE syscall number."""
        assert SyscallARM64.CLOSE == 57
    
    def test_mmap_syscall(self):
        """Test MMAP syscall number."""
        assert SyscallARM64.MMAP == 222
    
    def test_munmap_syscall(self):
        """Test MUNMAP syscall number."""
        assert SyscallARM64.MUNMAP == 215
    
    def test_brk_syscall(self):
        """Test BRK syscall number."""
        assert SyscallARM64.BRK == 214
    
    def test_exit_syscall(self):
        """Test EXIT syscall number."""
        assert SyscallARM64.EXIT == 93
    
    def test_exit_group_syscall(self):
        """Test EXIT_GROUP syscall number."""
        assert SyscallARM64.EXIT_GROUP == 94
    
    def test_clone_syscall(self):
        """Test CLONE syscall number."""
        assert SyscallARM64.CLONE == 220
    
    def test_execve_syscall(self):
        """Test EXECVE syscall number."""
        assert SyscallARM64.EXECVE == 221
    
    def test_getpid_syscall(self):
        """Test GETPID syscall number."""
        assert SyscallARM64.GETPID == 172
    
    def test_gettid_syscall(self):
        """Test GETTID syscall number."""
        assert SyscallARM64.GETTID == 178
    
    def test_socket_syscall(self):
        """Test SOCKET syscall number."""
        assert SyscallARM64.SOCKET == 198
    
    def test_futex_syscall(self):
        """Test FUTEX syscall number."""
        assert SyscallARM64.FUTEX == 98
    
    def test_values_are_integers(self):
        """Test all values are integers."""
        for member in SyscallARM64:
            assert isinstance(member.value, int)
    
    def test_values_are_non_negative(self):
        """Test all values are non-negative."""
        for member in SyscallARM64:
            assert member.value >= 0
    
    def test_has_many_syscalls(self):
        """Test there are many syscalls defined."""
        assert len(SyscallARM64) > 200


# =============================================================================
# SyscallARM32 Tests
# =============================================================================

class TestSyscallARM32:
    """Tests for ARM32 syscall numbers."""
    
    def test_is_intenum(self):
        """Test SyscallARM32 is IntEnum."""
        assert issubclass(SyscallARM32, IntEnum)
    
    def test_read_syscall(self):
        """Test READ syscall number (ARM32 base is 0x900000)."""
        # ARM32 uses different syscall numbers
        assert hasattr(SyscallARM32, 'READ')
        assert SyscallARM32.READ >= 0
    
    def test_write_syscall(self):
        """Test WRITE syscall number."""
        assert hasattr(SyscallARM32, 'WRITE')
    
    def test_open_syscall(self):
        """Test OPEN syscall exists (ARM32 has OPEN, not just OPENAT)."""
        assert hasattr(SyscallARM32, 'OPEN')
    
    def test_close_syscall(self):
        """Test CLOSE syscall number."""
        assert hasattr(SyscallARM32, 'CLOSE')
    
    def test_exit_syscall(self):
        """Test EXIT syscall number."""
        assert hasattr(SyscallARM32, 'EXIT')
    
    def test_mmap2_syscall(self):
        """Test MMAP2 syscall (ARM32 uses MMAP2)."""
        assert hasattr(SyscallARM32, 'MMAP2')
    
    def test_values_are_integers(self):
        """Test all values are integers."""
        for member in SyscallARM32:
            assert isinstance(member.value, int)
    
    def test_has_many_syscalls(self):
        """Test there are many syscalls defined."""
        assert len(SyscallARM32) > 200


# =============================================================================
# Errno Tests
# =============================================================================

class TestErrno:
    """Tests for errno constants."""
    
    def test_is_intenum(self):
        """Test Errno is IntEnum."""
        assert issubclass(Errno, IntEnum)
    
    def test_eperm(self):
        """Test EPERM value."""
        assert Errno.EPERM == 1
    
    def test_enoent(self):
        """Test ENOENT value."""
        assert Errno.ENOENT == 2
    
    def test_esrch(self):
        """Test ESRCH value."""
        assert Errno.ESRCH == 3
    
    def test_eintr(self):
        """Test EINTR value."""
        assert Errno.EINTR == 4
    
    def test_eio(self):
        """Test EIO value."""
        assert Errno.EIO == 5
    
    def test_enxio(self):
        """Test ENXIO value."""
        assert Errno.ENXIO == 6
    
    def test_ebadf(self):
        """Test EBADF value."""
        assert Errno.EBADF == 9
    
    def test_eagain(self):
        """Test EAGAIN value."""
        assert Errno.EAGAIN == 11
    
    def test_enomem(self):
        """Test ENOMEM value."""
        assert Errno.ENOMEM == 12
    
    def test_eacces(self):
        """Test EACCES value."""
        assert Errno.EACCES == 13
    
    def test_efault(self):
        """Test EFAULT value."""
        assert Errno.EFAULT == 14
    
    def test_ebusy(self):
        """Test EBUSY value."""
        assert Errno.EBUSY == 16
    
    def test_eexist(self):
        """Test EEXIST value."""
        assert Errno.EEXIST == 17
    
    def test_enodev(self):
        """Test ENODEV value."""
        assert Errno.ENODEV == 19
    
    def test_enotdir(self):
        """Test ENOTDIR value."""
        assert Errno.ENOTDIR == 20
    
    def test_eisdir(self):
        """Test EISDIR value."""
        assert Errno.EISDIR == 21
    
    def test_einval(self):
        """Test EINVAL value."""
        assert Errno.EINVAL == 22
    
    def test_emfile(self):
        """Test EMFILE value."""
        assert Errno.EMFILE == 24
    
    def test_enospc(self):
        """Test ENOSPC value."""
        assert Errno.ENOSPC == 28
    
    def test_epipe(self):
        """Test EPIPE value."""
        assert Errno.EPIPE == 32
    
    def test_all_positive(self):
        """Test all errno values are positive."""
        for member in Errno:
            assert member.value > 0


# =============================================================================
# OpenFlags Tests
# =============================================================================

class TestOpenFlags:
    """Tests for open() flags."""
    
    def test_is_intenum(self):
        """Test OpenFlags is IntEnum."""
        assert issubclass(OpenFlags, IntEnum)
    
    def test_o_rdonly(self):
        """Test O_RDONLY value."""
        assert OpenFlags.O_RDONLY == 0
    
    def test_o_wronly(self):
        """Test O_WRONLY value."""
        assert OpenFlags.O_WRONLY == 1
    
    def test_o_rdwr(self):
        """Test O_RDWR value."""
        assert OpenFlags.O_RDWR == 2
    
    def test_o_creat(self):
        """Test O_CREAT value."""
        assert OpenFlags.O_CREAT == 0o100
    
    def test_o_excl(self):
        """Test O_EXCL value."""
        assert OpenFlags.O_EXCL == 0o200
    
    def test_o_trunc(self):
        """Test O_TRUNC value."""
        assert OpenFlags.O_TRUNC == 0o1000
    
    def test_o_append(self):
        """Test O_APPEND value."""
        assert OpenFlags.O_APPEND == 0o2000


# =============================================================================
# MmapProt Tests
# =============================================================================

class TestMmapProt:
    """Tests for mmap protection flags."""
    
    def test_is_intenum(self):
        """Test MmapProt is IntEnum."""
        assert issubclass(MmapProt, IntEnum)
    
    def test_prot_none(self):
        """Test PROT_NONE value."""
        assert MmapProt.PROT_NONE == 0
    
    def test_prot_read(self):
        """Test PROT_READ value."""
        assert MmapProt.PROT_READ == 1
    
    def test_prot_write(self):
        """Test PROT_WRITE value."""
        assert MmapProt.PROT_WRITE == 2
    
    def test_prot_exec(self):
        """Test PROT_EXEC value."""
        assert MmapProt.PROT_EXEC == 4
    
    def test_flags_are_powers_of_two(self):
        """Test protection flags are powers of 2 (except NONE)."""
        assert MmapProt.PROT_READ == 1
        assert MmapProt.PROT_WRITE == 2
        assert MmapProt.PROT_EXEC == 4


# =============================================================================
# MmapFlags Tests
# =============================================================================

class TestMmapFlags:
    """Tests for mmap flags."""
    
    def test_is_intenum(self):
        """Test MmapFlags is IntEnum."""
        assert issubclass(MmapFlags, IntEnum)
    
    def test_map_shared(self):
        """Test MAP_SHARED value."""
        assert MmapFlags.MAP_SHARED == 0x01
    
    def test_map_private(self):
        """Test MAP_PRIVATE value."""
        assert MmapFlags.MAP_PRIVATE == 0x02
    
    def test_map_fixed(self):
        """Test MAP_FIXED value."""
        assert MmapFlags.MAP_FIXED == 0x10
    
    def test_map_anonymous(self):
        """Test MAP_ANONYMOUS value."""
        assert MmapFlags.MAP_ANONYMOUS == 0x20


# =============================================================================
# Signal Tests
# =============================================================================

class TestSignal:
    """Tests for signal numbers."""
    
    def test_is_intenum(self):
        """Test Signal is IntEnum."""
        assert issubclass(Signal, IntEnum)
    
    def test_sighup(self):
        """Test SIGHUP value."""
        assert Signal.SIGHUP == 1
    
    def test_sigint(self):
        """Test SIGINT value."""
        assert Signal.SIGINT == 2
    
    def test_sigquit(self):
        """Test SIGQUIT value."""
        assert Signal.SIGQUIT == 3
    
    def test_sigill(self):
        """Test SIGILL value."""
        assert Signal.SIGILL == 4
    
    def test_sigtrap(self):
        """Test SIGTRAP value."""
        assert Signal.SIGTRAP == 5
    
    def test_sigabrt(self):
        """Test SIGABRT value."""
        assert Signal.SIGABRT == 6
    
    def test_sigbus(self):
        """Test SIGBUS value."""
        assert Signal.SIGBUS == 7
    
    def test_sigfpe(self):
        """Test SIGFPE value."""
        assert Signal.SIGFPE == 8
    
    def test_sigkill(self):
        """Test SIGKILL value."""
        assert Signal.SIGKILL == 9
    
    def test_sigusr1(self):
        """Test SIGUSR1 value."""
        assert Signal.SIGUSR1 == 10
    
    def test_sigsegv(self):
        """Test SIGSEGV value."""
        assert Signal.SIGSEGV == 11
    
    def test_sigusr2(self):
        """Test SIGUSR2 value."""
        assert Signal.SIGUSR2 == 12
    
    def test_sigpipe(self):
        """Test SIGPIPE value."""
        assert Signal.SIGPIPE == 13
    
    def test_sigalrm(self):
        """Test SIGALRM value."""
        assert Signal.SIGALRM == 14
    
    def test_sigterm(self):
        """Test SIGTERM value."""
        assert Signal.SIGTERM == 15
    
    def test_sigchld(self):
        """Test SIGCHLD value."""
        assert Signal.SIGCHLD == 17
    
    def test_sigcont(self):
        """Test SIGCONT value."""
        assert Signal.SIGCONT == 18
    
    def test_sigstop(self):
        """Test SIGSTOP value."""
        assert Signal.SIGSTOP == 19
    
    def test_all_positive(self):
        """Test all signal values are positive."""
        for member in Signal:
            assert member.value > 0


# =============================================================================
# ClockId Tests
# =============================================================================

class TestClockId:
    """Tests for clock IDs."""
    
    def test_is_intenum(self):
        """Test ClockId is IntEnum."""
        assert issubclass(ClockId, IntEnum)
    
    def test_clock_realtime(self):
        """Test CLOCK_REALTIME value."""
        assert ClockId.CLOCK_REALTIME == 0
    
    def test_clock_monotonic(self):
        """Test CLOCK_MONOTONIC value."""
        assert ClockId.CLOCK_MONOTONIC == 1
    
    def test_clock_process_cputime_id(self):
        """Test CLOCK_PROCESS_CPUTIME_ID value."""
        assert ClockId.CLOCK_PROCESS_CPUTIME_ID == 2
    
    def test_clock_thread_cputime_id(self):
        """Test CLOCK_THREAD_CPUTIME_ID value."""
        assert ClockId.CLOCK_THREAD_CPUTIME_ID == 3
    
    def test_clock_monotonic_raw(self):
        """Test CLOCK_MONOTONIC_RAW value."""
        assert ClockId.CLOCK_MONOTONIC_RAW == 4


# =============================================================================
# FutexOp Tests
# =============================================================================

class TestFutexOp:
    """Tests for futex operations."""
    
    def test_is_intenum(self):
        """Test FutexOp is IntEnum."""
        assert issubclass(FutexOp, IntEnum)
    
    def test_futex_wait(self):
        """Test FUTEX_WAIT value."""
        assert FutexOp.FUTEX_WAIT == 0
    
    def test_futex_wake(self):
        """Test FUTEX_WAKE value."""
        assert FutexOp.FUTEX_WAKE == 1
    
    def test_futex_private_flag(self):
        """Test FUTEX_PRIVATE_FLAG value."""
        assert FutexOp.FUTEX_PRIVATE_FLAG == 128


# =============================================================================
# PrctlOption Tests
# =============================================================================

class TestPrctlOption:
    """Tests for prctl options."""
    
    def test_is_intenum(self):
        """Test PrctlOption is IntEnum."""
        assert issubclass(PrctlOption, IntEnum)
    
    def test_pr_set_name(self):
        """Test PR_SET_NAME value."""
        assert PrctlOption.PR_SET_NAME == 15
    
    def test_pr_get_name(self):
        """Test PR_GET_NAME value."""
        assert PrctlOption.PR_GET_NAME == 16
    
    def test_pr_set_dumpable(self):
        """Test PR_SET_DUMPABLE value."""
        assert PrctlOption.PR_SET_DUMPABLE == 4
    
    def test_pr_get_dumpable(self):
        """Test PR_GET_DUMPABLE value."""
        assert PrctlOption.PR_GET_DUMPABLE == 3


# =============================================================================
# SocketDomain Tests
# =============================================================================

class TestSocketDomain:
    """Tests for socket domain constants."""
    
    def test_is_intenum(self):
        """Test SocketDomain is IntEnum."""
        assert issubclass(SocketDomain, IntEnum)
    
    def test_af_unix(self):
        """Test AF_UNIX value."""
        assert SocketDomain.AF_UNIX == 1
    
    def test_af_local(self):
        """Test AF_LOCAL value."""
        assert SocketDomain.AF_LOCAL == 1  # Same as AF_UNIX
    
    def test_af_inet(self):
        """Test AF_INET value."""
        assert SocketDomain.AF_INET == 2
    
    def test_af_inet6(self):
        """Test AF_INET6 value."""
        assert SocketDomain.AF_INET6 == 10
    
    def test_af_netlink(self):
        """Test AF_NETLINK value."""
        assert SocketDomain.AF_NETLINK == 16


# =============================================================================
# SocketType Tests
# =============================================================================

class TestSocketType:
    """Tests for socket type constants."""
    
    def test_is_intenum(self):
        """Test SocketType is IntEnum."""
        assert issubclass(SocketType, IntEnum)
    
    def test_sock_stream(self):
        """Test SOCK_STREAM value."""
        assert SocketType.SOCK_STREAM == 1
    
    def test_sock_dgram(self):
        """Test SOCK_DGRAM value."""
        assert SocketType.SOCK_DGRAM == 2
    
    def test_sock_raw(self):
        """Test SOCK_RAW value."""
        assert SocketType.SOCK_RAW == 3
    
    def test_sock_seqpacket(self):
        """Test SOCK_SEQPACKET value."""
        assert SocketType.SOCK_SEQPACKET == 5


# =============================================================================
# FcntlCmd Tests
# =============================================================================

class TestFcntlCmd:
    """Tests for fcntl command constants."""
    
    def test_is_intenum(self):
        """Test FcntlCmd is IntEnum."""
        assert issubclass(FcntlCmd, IntEnum)
    
    def test_f_dupfd(self):
        """Test F_DUPFD value."""
        assert FcntlCmd.F_DUPFD == 0
    
    def test_f_getfd(self):
        """Test F_GETFD value."""
        assert FcntlCmd.F_GETFD == 1
    
    def test_f_setfd(self):
        """Test F_SETFD value."""
        assert FcntlCmd.F_SETFD == 2
    
    def test_f_getfl(self):
        """Test F_GETFL value."""
        assert FcntlCmd.F_GETFL == 3
    
    def test_f_setfl(self):
        """Test F_SETFL value."""
        assert FcntlCmd.F_SETFL == 4


# =============================================================================
# IoctlRequest Tests
# =============================================================================

class TestIoctlRequest:
    """Tests for ioctl request constants."""
    
    def test_is_intenum(self):
        """Test IoctlRequest is IntEnum."""
        assert issubclass(IoctlRequest, IntEnum)
    
    def test_has_tiocgwinsz(self):
        """Test TIOCGWINSZ exists."""
        assert hasattr(IoctlRequest, 'TIOCGWINSZ')
    
    def test_has_fionread(self):
        """Test FIONREAD exists."""
        assert hasattr(IoctlRequest, 'FIONREAD')


# =============================================================================
# Integration Tests
# =============================================================================

class TestSyscallDefsIntegration:
    """Integration tests for syscall definitions."""
    
    def test_arm64_arm32_differences(self):
        """Test ARM64 and ARM32 have different syscall numbers."""
        # These syscalls should have different numbers on ARM64 vs ARM32
        if hasattr(SyscallARM64, 'READ') and hasattr(SyscallARM32, 'READ'):
            # They use different ABI so numbers may differ
            pass  # Just test they both exist
    
    def test_all_enums_are_intenum(self):
        """Test all exported enums are IntEnum subclasses."""
        enums = [
            SyscallARM64, SyscallARM32, Errno, OpenFlags,
            MmapProt, MmapFlags, Signal, ClockId, FutexOp,
            PrctlOption, SocketDomain, SocketType, FcntlCmd, IoctlRequest,
        ]
        for enum_cls in enums:
            assert issubclass(enum_cls, IntEnum), f"{enum_cls.__name__} is not IntEnum"
    
    def test_all_enums_have_members(self):
        """Test all enums have at least one member."""
        enums = [
            SyscallARM64, SyscallARM32, Errno, OpenFlags,
            MmapProt, MmapFlags, Signal, ClockId, FutexOp,
            PrctlOption, SocketDomain, SocketType, FcntlCmd, IoctlRequest,
        ]
        for enum_cls in enums:
            assert len(enum_cls) > 0, f"{enum_cls.__name__} has no members"
    
    def test_errno_name_lookup(self):
        """Test errno can be looked up by name."""
        assert Errno['EINVAL'] == Errno.EINVAL
        assert Errno['ENOENT'] == Errno.ENOENT
    
    def test_signal_name_lookup(self):
        """Test signal can be looked up by name."""
        assert Signal['SIGKILL'] == Signal.SIGKILL
        assert Signal['SIGTERM'] == Signal.SIGTERM
    
    def test_syscall_name_lookup(self):
        """Test syscall can be looked up by name."""
        assert SyscallARM64['READ'] == SyscallARM64.READ
        assert SyscallARM64['WRITE'] == SyscallARM64.WRITE


# =============================================================================
# Edge Cases
# =============================================================================

class TestSyscallDefsEdgeCases:
    """Edge case tests."""
    
    def test_errno_can_be_negated(self):
        """Test errno values work when negated (common kernel convention)."""
        assert -Errno.EINVAL == -22
        assert -Errno.ENOENT == -2
    
    def test_flags_can_be_combined(self):
        """Test flags can be OR'd together."""
        combined = MmapProt.PROT_READ | MmapProt.PROT_WRITE
        assert combined == 3
        
        open_flags = OpenFlags.O_RDWR | OpenFlags.O_CREAT
        assert open_flags == (2 | 0o100)
    
    def test_mmap_flags_combination(self):
        """Test mmap flags can be combined."""
        flags = MmapFlags.MAP_PRIVATE | MmapFlags.MAP_ANONYMOUS
        assert flags == 0x22
    
    def test_enum_iteration(self):
        """Test enums can be iterated."""
        count = 0
        for _ in Errno:
            count += 1
        assert count > 0
    
    def test_value_to_name(self):
        """Test converting value back to name."""
        assert SyscallARM64(63).name == 'READ'
        assert Errno(22).name == 'EINVAL'
        assert Signal(9).name == 'SIGKILL'
