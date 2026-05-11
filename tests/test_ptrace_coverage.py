"""
Comprehensive tests for pyunidbg/android/antidebug/ptrace.py
Target: 100% coverage
"""

import pytest
from unittest.mock import Mock, MagicMock, patch


class TestPtraceRequestEnum:
    """Tests for PtraceRequest enum."""
    
    def test_ptrace_request_values(self):
        """Test PtraceRequest enum values."""
        from pyunidbg.android.antidebug.ptrace import PtraceRequest
        
        assert PtraceRequest.PTRACE_TRACEME == 0
        assert PtraceRequest.PTRACE_PEEKTEXT == 1
        assert PtraceRequest.PTRACE_PEEKDATA == 2
        assert PtraceRequest.PTRACE_PEEKUSER == 3
        assert PtraceRequest.PTRACE_POKETEXT == 4
        assert PtraceRequest.PTRACE_POKEDATA == 5
        assert PtraceRequest.PTRACE_POKEUSER == 6
        assert PtraceRequest.PTRACE_CONT == 7
        assert PtraceRequest.PTRACE_KILL == 8
        assert PtraceRequest.PTRACE_SINGLESTEP == 9
        assert PtraceRequest.PTRACE_GETREGS == 12
        assert PtraceRequest.PTRACE_SETREGS == 13
        assert PtraceRequest.PTRACE_GETFPREGS == 14
        assert PtraceRequest.PTRACE_SETFPREGS == 15
        assert PtraceRequest.PTRACE_ATTACH == 16
        assert PtraceRequest.PTRACE_DETACH == 17
        assert PtraceRequest.PTRACE_GETFPXREGS == 18
        assert PtraceRequest.PTRACE_SETFPXREGS == 19
        assert PtraceRequest.PTRACE_SYSCALL == 24
        assert PtraceRequest.PTRACE_SETOPTIONS == 0x4200
        assert PtraceRequest.PTRACE_GETEVENTMSG == 0x4201
        assert PtraceRequest.PTRACE_GETSIGINFO == 0x4202
        assert PtraceRequest.PTRACE_SETSIGINFO == 0x4203
        assert PtraceRequest.PTRACE_GETREGSET == 0x4204
        assert PtraceRequest.PTRACE_SETREGSET == 0x4205
        assert PtraceRequest.PTRACE_SEIZE == 0x4206
        assert PtraceRequest.PTRACE_INTERRUPT == 0x4207
        assert PtraceRequest.PTRACE_LISTEN == 0x4208
        assert PtraceRequest.PTRACE_PEEKSIGINFO == 0x4209


class TestPrctlOptionEnum:
    """Tests for PrctlOption enum."""
    
    def test_prctl_option_values(self):
        """Test PrctlOption enum values."""
        from pyunidbg.android.antidebug.ptrace import PrctlOption
        
        assert PrctlOption.PR_SET_PDEATHSIG == 1
        assert PrctlOption.PR_GET_PDEATHSIG == 2
        assert PrctlOption.PR_GET_DUMPABLE == 3
        assert PrctlOption.PR_SET_DUMPABLE == 4
        assert PrctlOption.PR_GET_UNALIGN == 5
        assert PrctlOption.PR_SET_UNALIGN == 6
        assert PrctlOption.PR_GET_KEEPCAPS == 7
        assert PrctlOption.PR_SET_KEEPCAPS == 8
        assert PrctlOption.PR_GET_FPEMU == 9
        assert PrctlOption.PR_SET_FPEMU == 10
        assert PrctlOption.PR_GET_FPEXC == 11
        assert PrctlOption.PR_SET_FPEXC == 12
        assert PrctlOption.PR_GET_TIMING == 13
        assert PrctlOption.PR_SET_TIMING == 14
        assert PrctlOption.PR_SET_NAME == 15
        assert PrctlOption.PR_GET_NAME == 16
        assert PrctlOption.PR_GET_ENDIAN == 19
        assert PrctlOption.PR_SET_ENDIAN == 20
        assert PrctlOption.PR_GET_SECCOMP == 21
        assert PrctlOption.PR_SET_SECCOMP == 22
        assert PrctlOption.PR_CAPBSET_READ == 23
        assert PrctlOption.PR_CAPBSET_DROP == 24
        assert PrctlOption.PR_GET_TSC == 25
        assert PrctlOption.PR_SET_TSC == 26
        assert PrctlOption.PR_GET_SECUREBITS == 27
        assert PrctlOption.PR_SET_SECUREBITS == 28
        assert PrctlOption.PR_SET_TIMERSLACK == 29
        assert PrctlOption.PR_GET_TIMERSLACK == 30
        assert PrctlOption.PR_SET_NO_NEW_PRIVS == 38
        assert PrctlOption.PR_GET_NO_NEW_PRIVS == 39
        assert PrctlOption.PR_SET_PTRACER == 0x59616d61  # "Yama"


class TestPtraceStateDataclass:
    """Tests for PtraceState dataclass."""
    
    def test_ptrace_state_defaults(self):
        """Test PtraceState default values."""
        from pyunidbg.android.antidebug.ptrace import PtraceState
        
        state = PtraceState()
        assert state.fake_traced is False
        assert state.tracer_pid == 0
        assert state.ptrace_calls == 0
        assert state.prctl_calls == 0
        assert state.blocked_ops == []
        assert state.dumpable == 1
    
    def test_ptrace_state_custom(self):
        """Test PtraceState with custom values."""
        from pyunidbg.android.antidebug.ptrace import PtraceState
        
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
    
    def test_ptrace_state_blocked_ops(self):
        """Test blocked_ops list."""
        from pyunidbg.android.antidebug.ptrace import PtraceState
        
        state = PtraceState()
        state.blocked_ops.append(('ATTACH', 1234))
        state.blocked_ops.append(('POKEDATA', 0x1000, 0x42))
        
        assert len(state.blocked_ops) == 2
        assert state.blocked_ops[0] == ('ATTACH', 1234)
        assert state.blocked_ops[1] == ('POKEDATA', 0x1000, 0x42)


class TestPtraceBypassInit:
    """Tests for PtraceBypass initialization."""
    
    def test_bypass_creation(self):
        """Test creating PtraceBypass."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        assert bypass.emulator is emu
        assert bypass.state is not None
        assert bypass._enabled is False
    
    def test_bypass_state_initialized(self):
        """Test state is properly initialized."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        assert bypass.state.fake_traced is False
        assert bypass.state.tracer_pid == 0


class TestPtraceBypassEnableDisable:
    """Tests for PtraceBypass enable/disable."""
    
    def test_enable_with_syscall_handler(self):
        """Test enabling with syscall_handler available."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.syscall_handler = Mock()
        emu.virtual_filesystem = Mock()
        emu.virtual_filesystem.register_dynamic_file = Mock()
        
        bypass = PtraceBypass(emu)
        bypass.enable()
        
        assert bypass._enabled is True
        # Should register hooks
        emu.syscall_handler.register_hook.assert_any_call('ptrace', bypass._handle_ptrace)
        emu.syscall_handler.register_hook.assert_any_call('prctl', bypass._handle_prctl)
    
    def test_enable_already_enabled(self):
        """Test enabling when already enabled."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass._enabled = True
        
        # Should return early
        bypass.enable()
        assert bypass._enabled is True
    
    def test_enable_without_syscall_handler(self):
        """Test enabling without syscall_handler."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock(spec=[])  # No syscall_handler attribute
        bypass = PtraceBypass(emu)
        bypass.enable()
        
        assert bypass._enabled is True
    
    def test_disable(self):
        """Test disabling bypass."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass._enabled = True
        
        bypass.disable()
        assert bypass._enabled is False
    
    def test_disable_not_enabled(self):
        """Test disabling when not enabled."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # Should return early
        bypass.disable()
        assert bypass._enabled is False


class TestPtraceBypassSetTracerPid:
    """Tests for set_tracer_pid method."""
    
    def test_set_tracer_pid(self):
        """Test setting tracer PID."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        bypass.set_tracer_pid(1234)
        assert bypass.state.tracer_pid == 1234
    
    def test_set_tracer_pid_zero(self):
        """Test setting tracer PID to 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass.state.tracer_pid = 1234
        
        bypass.set_tracer_pid(0)
        assert bypass.state.tracer_pid == 0


class TestPtraceBypassProcStatus:
    """Tests for /proc/self/status generation."""
    
    def test_patch_proc_status(self):
        """Test patching /proc/self/status."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.virtual_filesystem = Mock()
        emu.virtual_filesystem.register_dynamic_file = Mock()
        
        bypass = PtraceBypass(emu)
        bypass._patch_proc_status()
        
        emu.virtual_filesystem.register_dynamic_file.assert_called_once()
        call_args = emu.virtual_filesystem.register_dynamic_file.call_args
        assert call_args[0][0] == '/proc/self/status'
    
    def test_patch_proc_status_no_vfs(self):
        """Test patching without VFS."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock(spec=[])  # No virtual_filesystem
        bypass = PtraceBypass(emu)
        
        # Should not raise
        bypass._patch_proc_status()
    
    def test_patch_proc_status_no_register(self):
        """Test patching without register_dynamic_file."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.virtual_filesystem = Mock(spec=[])  # No register_dynamic_file
        
        bypass = PtraceBypass(emu)
        bypass._patch_proc_status()  # Should not raise
    
    def test_generate_proc_status(self):
        """Test generating /proc/self/status content."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.pid = 5678
        
        bypass = PtraceBypass(emu)
        bypass.state.tracer_pid = 0
        
        status = bypass._generate_proc_status()
        
        assert isinstance(status, bytes)
        assert b'TracerPid:\t0' in status
        assert b'Pid:\t5678' in status
        assert b'Name:\tapp_process64' in status
    
    def test_generate_proc_status_with_tracer(self):
        """Test generating status with tracer PID."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.pid = 5678
        
        bypass = PtraceBypass(emu)
        bypass.state.tracer_pid = 1234
        
        status = bypass._generate_proc_status()
        
        assert b'TracerPid:\t1234' in status
    
    def test_generate_proc_status_no_pid(self):
        """Test generating status without emulator pid."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock(spec=[])  # No pid attribute
        
        bypass = PtraceBypass(emu)
        status = bypass._generate_proc_status()
        
        # Should use default 1234
        assert b'Pid:\t1234' in status


class TestPtraceBypassHandlePtrace:
    """Tests for _handle_ptrace method."""
    
    def test_handle_ptrace_traceme_first(self):
        """Test PTRACE_TRACEME first call returns 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_TRACEME, 0, 0, 0)
        
        assert result == 0
        assert bypass.state.fake_traced is True
        assert bypass.state.ptrace_calls == 1
    
    def test_handle_ptrace_traceme_already_traced(self):
        """Test PTRACE_TRACEME when already traced returns -1."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass.state.fake_traced = True
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_TRACEME, 0, 0, 0)
        
        assert result == -1
    
    def test_handle_ptrace_attach(self):
        """Test PTRACE_ATTACH is blocked."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_ATTACH, 1234, 0, 0)
        
        assert result == -1
        assert ('ATTACH', 1234) in bypass.state.blocked_ops
    
    def test_handle_ptrace_peekdata(self):
        """Test PTRACE_PEEKDATA returns 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_PEEKDATA, 0, 0x1000, 0)
        
        assert result == 0
    
    def test_handle_ptrace_pokedata(self):
        """Test PTRACE_POKEDATA is blocked."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_POKEDATA, 0, 0x2000, 0x42)
        
        assert result == -1
        assert ('POKEDATA', 0x2000, 0x42) in bypass.state.blocked_ops
    
    def test_handle_ptrace_cont(self):
        """Test PTRACE_CONT returns 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_CONT, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_ptrace_detach(self):
        """Test PTRACE_DETACH clears fake_traced."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass.state.fake_traced = True
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_DETACH, 0, 0, 0)
        
        assert result == 0
        assert bypass.state.fake_traced is False
    
    def test_handle_ptrace_seize(self):
        """Test PTRACE_SEIZE is blocked."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_SEIZE, 5678, 0, 0)
        
        assert result == -1
        assert ('SEIZE', 5678) in bypass.state.blocked_ops
    
    def test_handle_ptrace_other(self):
        """Test other ptrace requests return 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # Try PTRACE_GETREGS (not explicitly handled)
        result = bypass._handle_ptrace(emu, PtraceRequest.PTRACE_GETREGS, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_ptrace_unknown_request(self):
        """Test unknown ptrace request."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # Unknown request value
        result = bypass._handle_ptrace(emu, 99999, 0, 0, 0)
        
        assert result == 0
        assert bypass.state.ptrace_calls == 1


class TestPtraceBypassHandlePrctl:
    """Tests for _handle_prctl method."""
    
    def test_handle_prctl_get_dumpable(self):
        """Test PR_GET_DUMPABLE returns dumpable state."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass.state.dumpable = 1
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_GET_DUMPABLE, 0, 0, 0, 0)
        
        assert result == 1
        assert bypass.state.prctl_calls == 1
    
    def test_handle_prctl_set_dumpable(self):
        """Test PR_SET_DUMPABLE sets dumpable state."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_SET_DUMPABLE, 0, 0, 0, 0)
        
        assert result == 0
        assert bypass.state.dumpable == 0
    
    def test_handle_prctl_set_ptracer(self):
        """Test PR_SET_PTRACER returns 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_SET_PTRACER, 0, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_prctl_set_name(self):
        """Test PR_SET_NAME returns 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_SET_NAME, 0x1000, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_prctl_get_name(self):
        """Test PR_GET_NAME writes name to memory."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        emu.memory = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_GET_NAME, 0x2000, 0, 0, 0)
        
        assert result == 0
        emu.memory.write.assert_called_once()
        # Should write "main\x00" + padding
        call_args = emu.memory.write.call_args
        assert call_args[0][0] == 0x2000
        assert call_args[0][1].startswith(b'main\x00')
    
    def test_handle_prctl_get_name_null_addr(self):
        """Test PR_GET_NAME with null address."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_GET_NAME, 0, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_prctl_set_seccomp(self):
        """Test PR_SET_SECCOMP is blocked."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_SET_SECCOMP, 1, 0, 0, 0)
        
        assert result == -1
    
    def test_handle_prctl_get_seccomp(self):
        """Test PR_GET_SECCOMP returns 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        result = bypass._handle_prctl(emu, PrctlOption.PR_GET_SECCOMP, 0, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_prctl_other(self):
        """Test other prctl options return 0."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PrctlOption
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # PR_SET_KEEPCAPS not explicitly handled
        result = bypass._handle_prctl(emu, PrctlOption.PR_SET_KEEPCAPS, 1, 0, 0, 0)
        
        assert result == 0
    
    def test_handle_prctl_unknown_option(self):
        """Test unknown prctl option."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # Unknown option value
        result = bypass._handle_prctl(emu, 99999, 0, 0, 0, 0)
        
        assert result == 0
        assert bypass.state.prctl_calls == 1


class TestPtraceBypassGetStats:
    """Tests for get_stats method."""
    
    def test_get_stats_initial(self):
        """Test get_stats with initial state."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        stats = bypass.get_stats()
        
        assert stats['enabled'] is False
        assert stats['ptrace_calls'] == 0
        assert stats['prctl_calls'] == 0
        assert stats['fake_traced'] is False
        assert stats['tracer_pid'] == 0
        assert stats['blocked_ops'] == []
    
    def test_get_stats_after_operations(self):
        """Test get_stats after operations."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        bypass._enabled = True
        
        # Simulate some operations
        bypass._handle_ptrace(emu, PtraceRequest.PTRACE_TRACEME, 0, 0, 0)
        bypass._handle_ptrace(emu, PtraceRequest.PTRACE_ATTACH, 1234, 0, 0)
        
        stats = bypass.get_stats()
        
        assert stats['enabled'] is True
        assert stats['ptrace_calls'] == 2
        assert stats['fake_traced'] is True
        assert ('ATTACH', 1234) in stats['blocked_ops']
    
    def test_get_stats_limits_blocked_ops(self):
        """Test get_stats limits blocked_ops to last 10."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # Add 15 blocked ops
        for i in range(15):
            bypass.state.blocked_ops.append(('TEST', i))
        
        stats = bypass.get_stats()
        
        # Should only return last 10
        assert len(stats['blocked_ops']) == 10
        assert stats['blocked_ops'][0] == ('TEST', 5)
        assert stats['blocked_ops'][-1] == ('TEST', 14)


class TestPtraceBypassHooks:
    """Tests for hook setup methods."""
    
    def test_hook_ptrace_no_handler(self):
        """Test _hook_ptrace without syscall_handler."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock(spec=[])  # No syscall_handler
        bypass = PtraceBypass(emu)
        
        # Should not raise
        bypass._hook_ptrace()
    
    def test_hook_prctl_no_handler(self):
        """Test _hook_prctl without syscall_handler."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock(spec=[])  # No syscall_handler
        bypass = PtraceBypass(emu)
        
        # Should not raise
        bypass._hook_prctl()
    
    def test_hook_ptrace_with_handler(self):
        """Test _hook_ptrace with syscall_handler."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.syscall_handler = Mock()
        bypass = PtraceBypass(emu)
        
        bypass._hook_ptrace()
        
        emu.syscall_handler.register_hook.assert_called_with('ptrace', bypass._handle_ptrace)
    
    def test_hook_prctl_with_handler(self):
        """Test _hook_prctl with syscall_handler."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.syscall_handler = Mock()
        bypass = PtraceBypass(emu)
        
        bypass._hook_prctl()
        
        emu.syscall_handler.register_hook.assert_called_with('prctl', bypass._handle_prctl)


class TestPtraceBypassFullFlow:
    """Integration tests for full bypass flow."""
    
    def test_full_enable_disable_flow(self):
        """Test full enable/disable flow."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        emu = Mock()
        emu.syscall_handler = Mock()
        emu.virtual_filesystem = Mock()
        emu.virtual_filesystem.register_dynamic_file = Mock()
        
        bypass = PtraceBypass(emu)
        
        # Enable
        bypass.enable()
        assert bypass._enabled is True
        
        # Disable
        bypass.disable()
        assert bypass._enabled is False
    
    def test_bypass_resets_state_on_enable(self):
        """Test state is reset on enable."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass, PtraceRequest
        
        emu = Mock()
        bypass = PtraceBypass(emu)
        
        # Simulate some state
        bypass.state.ptrace_calls = 10
        bypass.state.fake_traced = True
        
        # Enable should reset state
        bypass.enable()
        
        assert bypass.state.ptrace_calls == 0
        assert bypass.state.fake_traced is False
