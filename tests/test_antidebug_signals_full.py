"""
Comprehensive tests for pyunidbg.android.antidebug.signals module.
"""

import pytest
from unittest.mock import MagicMock
import struct


class TestSignalEnum:
    """Tests for Signal enum."""
    
    def test_signal_sighup(self):
        """Test SIGHUP value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGHUP == 1
    
    def test_signal_sigint(self):
        """Test SIGINT value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGINT == 2
    
    def test_signal_sigtrap(self):
        """Test SIGTRAP value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGTRAP == 5
    
    def test_signal_sigkill(self):
        """Test SIGKILL value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGKILL == 9
    
    def test_signal_sigsegv(self):
        """Test SIGSEGV value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGSEGV == 11
    
    def test_signal_sigstop(self):
        """Test SIGSTOP value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGSTOP == 19
    
    def test_signal_sigcont(self):
        """Test SIGCONT value."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGCONT == 18
    
    def test_signal_sigiot_equals_sigabrt(self):
        """Test SIGIOT equals SIGABRT."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGIOT == Signal.SIGABRT
    
    def test_signal_sigio_equals_sigpoll(self):
        """Test SIGIO equals SIGPOLL."""
        from pyunidbg.android.antidebug.signals import Signal
        assert Signal.SIGIO == Signal.SIGPOLL


class TestSigactionFlags:
    """Tests for SigactionFlags enum."""
    
    def test_sa_nocldstop(self):
        """Test SA_NOCLDSTOP value."""
        from pyunidbg.android.antidebug.signals import SigactionFlags
        assert SigactionFlags.SA_NOCLDSTOP == 1
    
    def test_sa_siginfo(self):
        """Test SA_SIGINFO value."""
        from pyunidbg.android.antidebug.signals import SigactionFlags
        assert SigactionFlags.SA_SIGINFO == 4
    
    def test_sa_restart(self):
        """Test SA_RESTART value."""
        from pyunidbg.android.antidebug.signals import SigactionFlags
        assert SigactionFlags.SA_RESTART == 0x10000000


class TestSignalConstants:
    """Tests for signal handler constants."""
    
    def test_sig_dfl(self):
        """Test SIG_DFL constant."""
        from pyunidbg.android.antidebug.signals import SIG_DFL
        assert SIG_DFL == 0
    
    def test_sig_ign(self):
        """Test SIG_IGN constant."""
        from pyunidbg.android.antidebug.signals import SIG_IGN
        assert SIG_IGN == 1
    
    def test_sig_err(self):
        """Test SIG_ERR constant."""
        from pyunidbg.android.antidebug.signals import SIG_ERR
        assert SIG_ERR == -1


class TestSignalState:
    """Tests for SignalState dataclass."""
    
    def test_default_handlers_empty(self):
        """Test default handlers is empty."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        assert state.handlers == {}
    
    def test_default_blocked_empty(self):
        """Test default blocked signals is empty."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        assert state.blocked_signals == set()
    
    def test_default_pending_empty(self):
        """Test default pending is empty."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        assert state.pending == {}
    
    def test_default_counters_zero(self):
        """Test default counters are zero."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        assert state.sigaction_calls == 0
        assert state.signal_calls == 0
        assert state.kill_calls == 0
        assert state.raise_calls == 0
    
    def test_default_suppressed_has_sigtrap(self):
        """Test SIGTRAP is suppressed by default."""
        from pyunidbg.android.antidebug.signals import SignalState, Signal
        state = SignalState()
        assert Signal.SIGTRAP in state.suppressed
    
    def test_default_suppressed_has_sigstop(self):
        """Test SIGSTOP is suppressed by default."""
        from pyunidbg.android.antidebug.signals import SignalState, Signal
        state = SignalState()
        assert Signal.SIGSTOP in state.suppressed
    
    def test_default_intercepted_empty(self):
        """Test default intercepted is empty."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        assert state.intercepted == []
    
    def test_handlers_mutable(self):
        """Test handlers dict is mutable."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        state.handlers[5] = 0x1000
        assert state.handlers[5] == 0x1000
    
    def test_blocked_signals_mutable(self):
        """Test blocked signals set is mutable."""
        from pyunidbg.android.antidebug.signals import SignalState
        state = SignalState()
        state.blocked_signals.add(9)
        assert 9 in state.blocked_signals


class TestSignalBypassInit:
    """Tests for SignalBypass initialization."""
    
    def test_init_sets_emulator(self):
        """Test emulator is set."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        bypass = SignalBypass(emulator)
        assert bypass.emulator is emulator
    
    def test_init_creates_state(self):
        """Test state is created."""
        from pyunidbg.android.antidebug.signals import SignalBypass, SignalState
        emulator = MagicMock()
        bypass = SignalBypass(emulator)
        assert isinstance(bypass.state, SignalState)
    
    def test_init_disabled_by_default(self):
        """Test bypass is disabled by default."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        bypass = SignalBypass(emulator)
        assert bypass._enabled is False


class TestSignalBypassEnableDisable:
    """Tests for enable/disable methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_enable_sets_enabled(self, bypass):
        """Test enable sets _enabled flag."""
        bypass.enable()
        assert bypass._enabled is True
    
    def test_enable_resets_state(self, bypass):
        """Test enable resets state."""
        bypass.state.kill_calls = 100
        bypass.enable()
        assert bypass.state.kill_calls == 0
    
    def test_enable_twice_no_error(self, bypass):
        """Test enable can be called twice."""
        bypass.enable()
        bypass.enable()
        assert bypass._enabled is True
    
    def test_disable_sets_disabled(self, bypass):
        """Test disable clears _enabled flag."""
        bypass.enable()
        bypass.disable()
        assert bypass._enabled is False
    
    def test_disable_when_not_enabled(self, bypass):
        """Test disable when already disabled."""
        bypass.disable()
        assert bypass._enabled is False
    
    def test_enable_with_syscall_handler(self):
        """Test enable hooks syscalls."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        emulator.syscall_handler = MagicMock()
        bypass = SignalBypass(emulator)
        bypass.enable()
        assert emulator.syscall_handler.register_hook.called


class TestSignalBypassConfiguration:
    """Tests for configuration methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass, Signal
        emulator = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_suppress_signal_adds(self, bypass):
        """Test suppress_signal adds to set."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass.suppress_signal(Signal.SIGINT)
        assert Signal.SIGINT in bypass.state.suppressed
    
    def test_allow_signal_removes(self, bypass):
        """Test allow_signal removes from set."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass.suppress_signal(Signal.SIGINT)
        bypass.allow_signal(Signal.SIGINT)
        assert Signal.SIGINT not in bypass.state.suppressed
    
    def test_allow_signal_nonexistent(self, bypass):
        """Test allow_signal with signal not in set."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass.allow_signal(Signal.SIGUSR1)  # Shouldn't raise


class TestHandleRtSigaction:
    """Tests for _handle_rt_sigaction method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_sigaction_increments_counter(self, bypass):
        """Test sigaction increments counter."""
        bypass._handle_rt_sigaction(bypass.emulator, 2, 0, 0, 8)
        assert bypass.state.sigaction_calls == 1
    
    def test_sigaction_returns_zero(self, bypass):
        """Test sigaction returns 0."""
        result = bypass._handle_rt_sigaction(bypass.emulator, 2, 0, 0, 8)
        assert result == 0
    
    def test_sigaction_writes_oldact_64bit(self, bypass):
        """Test sigaction writes old handler (64-bit)."""
        bypass.state.handlers[2] = 0x5000
        bypass._handle_rt_sigaction(bypass.emulator, 2, 0, 0x2000, 8)
        bypass.emulator.memory.write.assert_called()
    
    def test_sigaction_writes_oldact_32bit(self, bypass):
        """Test sigaction writes old handler (32-bit)."""
        bypass.emulator.is_64bit = False
        bypass.state.handlers[2] = 0x5000
        bypass._handle_rt_sigaction(bypass.emulator, 2, 0, 0x2000, 8)
        bypass.emulator.memory.write.assert_called()
    
    def test_sigaction_reads_new_handler_64bit(self, bypass):
        """Test sigaction reads new handler (64-bit)."""
        bypass.emulator.memory.read.return_value = struct.pack('<QQQQ', 0x1000, 0, 0, 0)
        bypass._handle_rt_sigaction(bypass.emulator, 2, 0x3000, 0, 8)
        bypass.emulator.memory.read.assert_called_with(0x3000, 32)
        assert bypass.state.handlers[2] == 0x1000
    
    def test_sigaction_reads_new_handler_32bit(self, bypass):
        """Test sigaction reads new handler (32-bit)."""
        bypass.emulator.is_64bit = False
        bypass.emulator.memory.read.return_value = struct.pack('<IIII', 0x1000, 0, 0, 0)
        bypass._handle_rt_sigaction(bypass.emulator, 2, 0x3000, 0, 8)
        bypass.emulator.memory.read.assert_called_with(0x3000, 16)
        assert bypass.state.handlers[2] == 0x1000
    
    def test_sigaction_sigtrap_intercepted(self, bypass):
        """Test SIGTRAP handler is intercepted."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass.emulator.memory.read.return_value = struct.pack('<QQQQ', 0x1000, 0, 0, 0)
        bypass._handle_rt_sigaction(bypass.emulator, Signal.SIGTRAP, 0x3000, 0, 8)
        assert ('SIGTRAP', 'handler', 0x1000) in bypass.state.intercepted
    
    def test_sigaction_sigstop_intercepted(self, bypass):
        """Test SIGSTOP handler is intercepted."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass.emulator.memory.read.return_value = struct.pack('<QQQQ', 0x1000, 0, 0, 0)
        bypass._handle_rt_sigaction(bypass.emulator, Signal.SIGSTOP, 0x3000, 0, 8)
        assert ('SIGSTOP', 'handler', 0x1000) in bypass.state.intercepted


class TestHandleRtSigprocmask:
    """Tests for _handle_rt_sigprocmask method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_sigprocmask_returns_zero(self, bypass):
        """Test sigprocmask returns 0."""
        result = bypass._handle_rt_sigprocmask(bypass.emulator, 0, 0, 0, 8)
        assert result == 0
    
    def test_sigprocmask_writes_old_mask_64bit(self, bypass):
        """Test sigprocmask writes old mask (64-bit)."""
        bypass.state.blocked_signals = {1, 2, 3}
        bypass._handle_rt_sigprocmask(bypass.emulator, 0, 0, 0x2000, 8)
        bypass.emulator.memory.write.assert_called()
    
    def test_sigprocmask_writes_old_mask_32bit(self, bypass):
        """Test sigprocmask writes old mask (32-bit)."""
        bypass.emulator.is_64bit = False
        bypass.state.blocked_signals = {1, 2, 3}
        bypass._handle_rt_sigprocmask(bypass.emulator, 0, 0, 0x2000, 8)
        bypass.emulator.memory.write.assert_called()
    
    def test_sigprocmask_sig_block(self, bypass):
        """Test sigprocmask SIG_BLOCK."""
        # Signal 2 (bit 1) = mask 0x2
        bypass.emulator.memory.read.return_value = struct.pack('<Q', 0x2)
        bypass._handle_rt_sigprocmask(bypass.emulator, 0, 0x3000, 0, 8)
        assert 2 in bypass.state.blocked_signals
    
    def test_sigprocmask_sig_unblock(self, bypass):
        """Test sigprocmask SIG_UNBLOCK."""
        bypass.state.blocked_signals = {2}
        bypass.emulator.memory.read.return_value = struct.pack('<Q', 0x2)
        bypass._handle_rt_sigprocmask(bypass.emulator, 1, 0x3000, 0, 8)
        assert 2 not in bypass.state.blocked_signals
    
    def test_sigprocmask_sig_setmask(self, bypass):
        """Test sigprocmask SIG_SETMASK."""
        bypass.state.blocked_signals = {1, 2, 3}
        # Set mask to only signal 5 (bit 4 = 0x10)
        bypass.emulator.memory.read.return_value = struct.pack('<Q', 0x10)
        bypass._handle_rt_sigprocmask(bypass.emulator, 2, 0x3000, 0, 8)
        assert 5 in bypass.state.blocked_signals
        assert 1 not in bypass.state.blocked_signals


class TestHandleRtSigpending:
    """Tests for _handle_rt_sigpending method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_sigpending_returns_zero(self, bypass):
        """Test sigpending returns 0."""
        result = bypass._handle_rt_sigpending(bypass.emulator, 0x1000, 8)
        assert result == 0
    
    def test_sigpending_null_ptr_returns_zero(self, bypass):
        """Test sigpending with NULL returns 0."""
        result = bypass._handle_rt_sigpending(bypass.emulator, 0, 8)
        assert result == 0
    
    def test_sigpending_writes_mask(self, bypass):
        """Test sigpending writes pending mask."""
        bypass.state.pending = {2: 1}  # Signal 2 pending
        bypass._handle_rt_sigpending(bypass.emulator, 0x1000, 8)
        bypass.emulator.memory.write.assert_called()
    
    def test_sigpending_excludes_suppressed(self, bypass):
        """Test sigpending excludes suppressed signals."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass.state.pending = {Signal.SIGTRAP: 1}  # SIGTRAP pending but suppressed
        bypass._handle_rt_sigpending(bypass.emulator, 0x1000, 8)
        # The written mask should be 0 (SIGTRAP is suppressed)
        call_args = bypass.emulator.memory.write.call_args
        data = call_args[0][1]
        mask = struct.unpack('<Q', data)[0]
        assert mask == 0


class TestHandleKill:
    """Tests for _handle_kill method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        emulator.pid = 1234
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_kill_increments_counter(self, bypass):
        """Test kill increments counter."""
        bypass._handle_kill(bypass.emulator, 9999, 2)
        assert bypass.state.kill_calls == 1
    
    def test_kill_returns_zero(self, bypass):
        """Test kill returns 0."""
        result = bypass._handle_kill(bypass.emulator, 9999, 2)
        assert result == 0
    
    def test_kill_self_suppressed_signal(self, bypass):
        """Test kill to self with suppressed signal."""
        from pyunidbg.android.antidebug.signals import Signal
        result = bypass._handle_kill(bypass.emulator, 1234, Signal.SIGTRAP)
        assert result == 0
        assert ('kill', 'SIGTRAP', 'suppressed') in bypass.state.intercepted
    
    def test_kill_self_normal_signal(self, bypass):
        """Test kill to self with normal signal."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass._handle_kill(bypass.emulator, 1234, Signal.SIGINT)
        assert Signal.SIGINT in bypass.state.pending
        assert bypass.state.pending[Signal.SIGINT] == 1
    
    def test_kill_pid_zero_is_self(self, bypass):
        """Test kill with pid=0 is self."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass._handle_kill(bypass.emulator, 0, Signal.SIGTRAP)
        assert ('kill', 'SIGTRAP', 'suppressed') in bypass.state.intercepted
    
    def test_kill_pid_minus_one_is_self(self, bypass):
        """Test kill with pid=-1 is self."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass._handle_kill(bypass.emulator, -1, Signal.SIGTRAP)
        assert ('kill', 'SIGTRAP', 'suppressed') in bypass.state.intercepted


class TestHandleTgkill:
    """Tests for _handle_tgkill method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_tgkill_returns_zero(self, bypass):
        """Test tgkill returns 0."""
        result = bypass._handle_tgkill(bypass.emulator, 1000, 1001, 2)
        assert result == 0
    
    def test_tgkill_suppressed_signal(self, bypass):
        """Test tgkill with suppressed signal."""
        from pyunidbg.android.antidebug.signals import Signal
        result = bypass._handle_tgkill(bypass.emulator, 1000, 1001, Signal.SIGTRAP)
        assert result == 0
        # Should not add to pending
        assert Signal.SIGTRAP not in bypass.state.pending
    
    def test_tgkill_normal_signal(self, bypass):
        """Test tgkill with normal signal."""
        from pyunidbg.android.antidebug.signals import Signal
        bypass._handle_tgkill(bypass.emulator, 1000, 1001, Signal.SIGINT)
        assert Signal.SIGINT in bypass.state.pending


class TestHandleRtSigsuspend:
    """Tests for _handle_rt_sigsuspend method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_sigsuspend_returns_eintr(self, bypass):
        """Test sigsuspend returns EINTR."""
        result = bypass._handle_rt_sigsuspend(bypass.emulator, 0x1000, 8)
        assert result == -4  # EINTR


class TestGetStats:
    """Tests for get_stats method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.signals import SignalBypass
        emulator = MagicMock()
        del emulator.syscall_handler
        return SignalBypass(emulator)
    
    def test_get_stats_returns_dict(self, bypass):
        """Test get_stats returns dictionary."""
        result = bypass.get_stats()
        assert isinstance(result, dict)
    
    def test_get_stats_contains_enabled(self, bypass):
        """Test stats contains enabled field."""
        result = bypass.get_stats()
        assert 'enabled' in result
        assert result['enabled'] is False
    
    def test_get_stats_contains_counters(self, bypass):
        """Test stats contains call counters."""
        result = bypass.get_stats()
        assert 'sigaction_calls' in result
        assert 'signal_calls' in result
        assert 'kill_calls' in result
        assert 'raise_calls' in result
    
    def test_get_stats_contains_suppressed(self, bypass):
        """Test stats contains suppressed signals."""
        result = bypass.get_stats()
        assert 'suppressed_signals' in result
        assert 'SIGTRAP' in result['suppressed_signals']
        assert 'SIGSTOP' in result['suppressed_signals']
    
    def test_get_stats_contains_blocked(self, bypass):
        """Test stats contains blocked signals."""
        result = bypass.get_stats()
        assert 'blocked_signals' in result
        assert isinstance(result['blocked_signals'], list)
    
    def test_get_stats_contains_intercepted(self, bypass):
        """Test stats contains intercepted list."""
        result = bypass.get_stats()
        assert 'intercepted' in result
    
    def test_get_stats_reflects_state(self, bypass):
        """Test stats reflects actual state."""
        bypass.enable()
        bypass.state.sigaction_calls = 5
        bypass.state.kill_calls = 3
        result = bypass.get_stats()
        assert result['enabled'] is True
        assert result['sigaction_calls'] == 5
        assert result['kill_calls'] == 3
    
    def test_get_stats_intercepted_limited_to_10(self, bypass):
        """Test intercepted is limited to last 10."""
        bypass.state.intercepted = [(i, i, i) for i in range(20)]
        result = bypass.get_stats()
        assert len(result['intercepted']) == 10
