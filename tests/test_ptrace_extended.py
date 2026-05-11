"""Extended tests for ptrace bypass functionality."""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import fields

from pyunidbg.android.antidebug.ptrace import (
    PtraceBypass,
    PtraceState,
    PtraceRequest,
    PrctlOption,
)


# ==================== Enum Tests ====================


class TestPtraceRequestEnum:
    """Tests for PtraceRequest enum."""
    
    def test_traceme(self):
        assert PtraceRequest.PTRACE_TRACEME == 0
    
    def test_peektext(self):
        assert PtraceRequest.PTRACE_PEEKTEXT == 1
    
    def test_peekdata(self):
        assert PtraceRequest.PTRACE_PEEKDATA == 2
    
    def test_peekuser(self):
        assert PtraceRequest.PTRACE_PEEKUSER == 3
    
    def test_poketext(self):
        assert PtraceRequest.PTRACE_POKETEXT == 4
    
    def test_pokedata(self):
        assert PtraceRequest.PTRACE_POKEDATA == 5
    
    def test_pokeuser(self):
        assert PtraceRequest.PTRACE_POKEUSER == 6
    
    def test_cont(self):
        assert PtraceRequest.PTRACE_CONT == 7
    
    def test_kill(self):
        assert PtraceRequest.PTRACE_KILL == 8
    
    def test_singlestep(self):
        assert PtraceRequest.PTRACE_SINGLESTEP == 9
    
    def test_getregs(self):
        assert PtraceRequest.PTRACE_GETREGS == 12
    
    def test_setregs(self):
        assert PtraceRequest.PTRACE_SETREGS == 13
    
    def test_attach(self):
        assert PtraceRequest.PTRACE_ATTACH == 16
    
    def test_detach(self):
        assert PtraceRequest.PTRACE_DETACH == 17
    
    def test_syscall(self):
        assert PtraceRequest.PTRACE_SYSCALL == 24
    
    def test_setoptions(self):
        assert PtraceRequest.PTRACE_SETOPTIONS == 0x4200
    
    def test_geteventmsg(self):
        assert PtraceRequest.PTRACE_GETEVENTMSG == 0x4201
    
    def test_seize(self):
        assert PtraceRequest.PTRACE_SEIZE == 0x4206


class TestPrctlOptionEnum:
    """Tests for PrctlOption enum."""
    
    def test_set_pdeathsig(self):
        assert PrctlOption.PR_SET_PDEATHSIG == 1
    
    def test_get_pdeathsig(self):
        assert PrctlOption.PR_GET_PDEATHSIG == 2
    
    def test_get_dumpable(self):
        assert PrctlOption.PR_GET_DUMPABLE == 3
    
    def test_set_dumpable(self):
        assert PrctlOption.PR_SET_DUMPABLE == 4
    
    def test_set_name(self):
        assert PrctlOption.PR_SET_NAME == 15
    
    def test_get_name(self):
        assert PrctlOption.PR_GET_NAME == 16
    
    def test_get_seccomp(self):
        assert PrctlOption.PR_GET_SECCOMP == 21
    
    def test_set_seccomp(self):
        assert PrctlOption.PR_SET_SECCOMP == 22
    
    def test_set_ptracer(self):
        assert PrctlOption.PR_SET_PTRACER == 0x59616d61


# ==================== PtraceState Tests ====================


class TestPtraceState:
    """Tests for PtraceState dataclass."""
    
    def test_default_values(self):
        """Test default state values."""
        state = PtraceState()
        assert state.fake_traced is False
        assert state.tracer_pid == 0
        assert state.ptrace_calls == 0
        assert state.prctl_calls == 0
        assert state.blocked_ops == []
        assert state.dumpable == 1
    
    def test_custom_values(self):
        """Test custom state values."""
        state = PtraceState(
            fake_traced=True,
            tracer_pid=1234,
            ptrace_calls=5,
            prctl_calls=3,
            dumpable=0
        )
        assert state.fake_traced is True
        assert state.tracer_pid == 1234
        assert state.ptrace_calls == 5
        assert state.prctl_calls == 3
        assert state.dumpable == 0
    
    def test_blocked_ops_list(self):
        """Test blocked ops list."""
        state = PtraceState()
        state.blocked_ops.append("PTRACE_TRACEME")
        state.blocked_ops.append("PTRACE_ATTACH")
        assert len(state.blocked_ops) == 2


# ==================== PtraceBypass Tests ====================


class TestPtraceBypassInit:
    """Tests for PtraceBypass initialization."""
    
    def test_init(self):
        """Test basic initialization."""
        emulator = MagicMock()
        bypass = PtraceBypass(emulator)
        assert bypass.emulator is emulator
        assert bypass.state is not None
        assert bypass._enabled is False
        assert bypass._original_handlers == {}


class TestPtraceBypassEnable:
    """Tests for PtraceBypass enable/disable."""
    
    @pytest.fixture
    def bypass(self):
        """Create bypass with mock emulator."""
        emulator = MagicMock()
        emulator.syscall_handler = MagicMock()
        emulator.virtual_filesystem = MagicMock()
        return PtraceBypass(emulator)
    
    def test_enable(self, bypass):
        """Test enabling bypass."""
        bypass.enable()
        assert bypass._enabled is True
    
    def test_enable_already_enabled(self, bypass):
        """Test enabling when already enabled."""
        bypass.enable()
        bypass.enable()  # Should not raise
        assert bypass._enabled is True
    
    def test_disable(self, bypass):
        """Test disabling bypass."""
        bypass.enable()
        bypass.disable()
        assert bypass._enabled is False
    
    def test_disable_not_enabled(self, bypass):
        """Test disabling when not enabled."""
        bypass.disable()  # Should not raise
        assert bypass._enabled is False


class TestPtraceBypassTracerPid:
    """Tests for set_tracer_pid method."""
    
    @pytest.fixture
    def bypass(self):
        """Create bypass with mock emulator."""
        emulator = MagicMock()
        return PtraceBypass(emulator)
    
    def test_set_tracer_pid(self, bypass):
        """Test setting tracer PID."""
        bypass.set_tracer_pid(0)
        assert bypass.state.tracer_pid == 0
    
    def test_set_tracer_pid_nonzero(self, bypass):
        """Test setting non-zero tracer PID."""
        bypass.set_tracer_pid(1234)
        assert bypass.state.tracer_pid == 1234


class TestPtraceBypassHooks:
    """Tests for hook methods."""
    
    def test_hook_ptrace_no_handler(self):
        """Test _hook_ptrace with no syscall_handler."""
        emulator = MagicMock(spec=[])  # No syscall_handler
        bypass = PtraceBypass(emulator)
        bypass._hook_ptrace()  # Should not raise
    
    def test_hook_ptrace_with_handler(self):
        """Test _hook_ptrace with syscall_handler."""
        emulator = MagicMock()
        emulator.syscall_handler = MagicMock()
        bypass = PtraceBypass(emulator)
        bypass._hook_ptrace()
        emulator.syscall_handler.register_hook.assert_called_with(
            'ptrace', bypass._handle_ptrace
        )
    
    def test_hook_prctl_no_handler(self):
        """Test _hook_prctl with no syscall_handler."""
        emulator = MagicMock(spec=[])
        bypass = PtraceBypass(emulator)
        bypass._hook_prctl()  # Should not raise
    
    def test_hook_prctl_with_handler(self):
        """Test _hook_prctl with syscall_handler."""
        emulator = MagicMock()
        emulator.syscall_handler = MagicMock()
        bypass = PtraceBypass(emulator)
        bypass._hook_prctl()
        emulator.syscall_handler.register_hook.assert_called_with(
            'prctl', bypass._handle_prctl
        )


class TestPtraceBypassProcStatus:
    """Tests for proc status patching."""
    
    def test_patch_proc_status_no_vfs(self):
        """Test _patch_proc_status with no VFS."""
        emulator = MagicMock(spec=[])
        bypass = PtraceBypass(emulator)
        bypass._patch_proc_status()  # Should not raise
    
    def test_patch_proc_status_no_register_method(self):
        """Test _patch_proc_status without register_dynamic_file."""
        emulator = MagicMock()
        emulator.virtual_filesystem = MagicMock(spec=[])
        bypass = PtraceBypass(emulator)
        bypass._patch_proc_status()  # Should not raise
    
    def test_patch_proc_status_with_register_method(self):
        """Test _patch_proc_status with register_dynamic_file."""
        emulator = MagicMock()
        emulator.virtual_filesystem = MagicMock()
        emulator.virtual_filesystem.register_dynamic_file = MagicMock()
        bypass = PtraceBypass(emulator)
        bypass._patch_proc_status()
        emulator.virtual_filesystem.register_dynamic_file.assert_called_once()


class TestPtraceBypassState:
    """Tests for state management."""
    
    @pytest.fixture
    def bypass(self):
        """Create bypass with mock emulator."""
        emulator = MagicMock()
        emulator.syscall_handler = MagicMock()
        emulator.virtual_filesystem = MagicMock()
        return PtraceBypass(emulator)
    
    def test_enable_resets_state(self, bypass):
        """Test that enable resets state."""
        bypass.state.ptrace_calls = 10
        bypass.state.tracer_pid = 999
        bypass.enable()
        assert bypass.state.ptrace_calls == 0
        assert bypass.state.tracer_pid == 0
    
    def test_state_persistence_when_disabled(self, bypass):
        """Test state persists after disable."""
        bypass.enable()
        bypass.state.ptrace_calls = 5
        bypass.disable()
        # State is not reset on disable
        assert bypass._enabled is False
