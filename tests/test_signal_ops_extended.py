"""Extended tests for signal operations functionality."""

import pytest
from unittest.mock import MagicMock, patch

from pyunidbg.android.syscalls.signal_ops import SignalOperations
from pyunidbg.android.syscalls.defs import Errno


# ==================== SignalOperations Tests ====================


class TestSignalOperationsInit:
    """Tests for SignalOperations initialization."""
    
    def test_init(self):
        """Test basic initialization."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        
        ops = SignalOperations(handler)
        assert ops._handler is handler
        assert ops._emulator is handler._emulator
        assert ops._signal_handlers == {}
        assert ops._signal_mask == 0
        assert ops._pending_signals == set()
        assert ops._alt_stack == (0, 0, 0)
        assert ops._signal_queue == []


class TestSigaction:
    """Tests for rt_sigaction syscall."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        return SignalOperations(handler)
    
    def test_rt_sigaction_get_old(self, ops):
        """Test getting old action."""
        ops._signal_handlers[9] = 0x1000  # SIGKILL
        
        result = ops.sys_rt_sigaction(9, 0, 0x2000, 8)
        
        assert result == 0
        ops._emulator.memory.write_u64.assert_any_call(0x2000, 0x1000)
    
    def test_rt_sigaction_set_new(self, ops):
        """Test setting new action."""
        ops._emulator.memory.read_u64.return_value = 0x3000
        
        result = ops.sys_rt_sigaction(11, 0x4000, 0, 8)  # SIGSEGV
        
        assert result == 0
        assert ops._signal_handlers[11] == 0x3000
    
    def test_rt_sigaction_32bit(self, ops):
        """Test with 32-bit pointer size."""
        ops._emulator.pointer_size = 4
        ops._emulator.memory.read_u32.return_value = 0x1000
        
        result = ops.sys_rt_sigaction(15, 0x2000, 0, 8)  # SIGTERM
        
        assert result == 0
        assert ops._signal_handlers[15] == 0x1000
    
    def test_sigaction_wrapper(self, ops):
        """Test sigaction wrapper."""
        ops._emulator.memory.read_u64.return_value = 0x5000
        
        result = ops.sys_sigaction(2, 0x6000, 0)  # SIGINT
        
        assert result == 0
        assert ops._signal_handlers[2] == 0x5000


class TestSigprocmask:
    """Tests for rt_sigprocmask syscall."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        return SignalOperations(handler)
    
    def test_rt_sigprocmask_get_old(self, ops):
        """Test getting old mask."""
        ops._signal_mask = 0xFF
        
        result = ops.sys_rt_sigprocmask(0, 0, 0x1000, 8)
        
        assert result == 0
        ops._emulator.memory.write_u64.assert_called_with(0x1000, 0xFF)
    
    def test_rt_sigprocmask_block(self, ops):
        """Test SIG_BLOCK."""
        ops._signal_mask = 0x0F
        ops._emulator.memory.read_u64.return_value = 0xF0
        
        result = ops.sys_rt_sigprocmask(0, 0x2000, 0, 8)  # SIG_BLOCK
        
        assert result == 0
        assert ops._signal_mask == 0xFF
    
    def test_rt_sigprocmask_unblock(self, ops):
        """Test SIG_UNBLOCK."""
        ops._signal_mask = 0xFF
        ops._emulator.memory.read_u64.return_value = 0x0F
        
        result = ops.sys_rt_sigprocmask(1, 0x2000, 0, 8)  # SIG_UNBLOCK
        
        assert result == 0
        assert ops._signal_mask == 0xF0
    
    def test_rt_sigprocmask_setmask(self, ops):
        """Test SIG_SETMASK."""
        ops._signal_mask = 0xFF
        ops._emulator.memory.read_u64.return_value = 0x11
        
        result = ops.sys_rt_sigprocmask(2, 0x2000, 0, 8)  # SIG_SETMASK
        
        assert result == 0
        assert ops._signal_mask == 0x11
    
    def test_rt_sigprocmask_invalid_how(self, ops):
        """Test invalid how value."""
        ops._emulator.memory.read_u64.return_value = 0x11
        
        result = ops.sys_rt_sigprocmask(99, 0x2000, 0, 8)
        
        assert result == -Errno.EINVAL
    
    def test_rt_sigprocmask_32bit(self, ops):
        """Test with 32-bit pointer size."""
        ops._emulator.pointer_size = 4
        ops._signal_mask = 0xFFFFFFFFFF
        
        result = ops.sys_rt_sigprocmask(0, 0, 0x1000, 8)
        
        assert result == 0
        ops._emulator.memory.write_u32.assert_called()
    
    def test_sigprocmask_wrapper(self, ops):
        """Test sigprocmask wrapper."""
        ops._emulator.memory.read_u64.return_value = 0x22
        
        result = ops.sys_sigprocmask(2, 0x3000, 0)  # SIG_SETMASK
        
        assert result == 0
        assert ops._signal_mask == 0x22


class TestSigpending:
    """Tests for rt_sigpending syscall."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        return SignalOperations(handler)
    
    def test_rt_sigpending_empty(self, ops):
        """Test with no pending signals."""
        result = ops.sys_rt_sigpending(0x1000, 8)
        
        assert result == 0
        ops._emulator.memory.write_u64.assert_called_with(0x1000, 0)
    
    def test_rt_sigpending_with_signals(self, ops):
        """Test with pending signals."""
        ops._pending_signals = {1, 2, 9}  # SIGHUP, SIGINT, SIGKILL
        
        result = ops.sys_rt_sigpending(0x1000, 8)
        
        assert result == 0
        # Signals are bitmask: (1<<1) | (1<<2) | (1<<9) = 2 + 4 + 512 = 518
        ops._emulator.memory.write_u64.assert_called_with(0x1000, 518)
    
    def test_rt_sigpending_32bit(self, ops):
        """Test with 32-bit pointer size."""
        ops._emulator.pointer_size = 4
        ops._pending_signals = {1}
        
        result = ops.sys_rt_sigpending(0x1000, 8)
        
        assert result == 0
        ops._emulator.memory.write_u32.assert_called()
    
    def test_sigpending_wrapper(self, ops):
        """Test sigpending wrapper."""
        result = ops.sys_sigpending(0x2000)
        assert result == 0


class TestSigsuspend:
    """Tests for sigsuspend syscalls."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        return SignalOperations(handler)
    
    def test_rt_sigsuspend(self, ops):
        """Test rt_sigsuspend returns EINTR."""
        result = ops.sys_rt_sigsuspend(0x1000, 8)
        assert result == -Errno.EINTR
    
    def test_sigsuspend_wrapper(self, ops):
        """Test sigsuspend wrapper."""
        result = ops.sys_sigsuspend(0x1000)
        assert result == -Errno.EINTR
    
    def test_pause(self, ops):
        """Test pause returns EINTR."""
        result = ops.sys_pause()
        assert result == -Errno.EINTR


class TestSigtimedwait:
    """Tests for sigtimedwait syscalls."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        return SignalOperations(handler)
    
    def test_rt_sigtimedwait(self, ops):
        """Test rt_sigtimedwait returns EAGAIN."""
        result = ops.sys_rt_sigtimedwait(0x1000, 0x2000, 0x3000, 8)
        assert result == -Errno.EAGAIN
    
    def test_sigwaitinfo(self, ops):
        """Test sigwaitinfo returns EINTR."""
        result = ops.sys_sigwaitinfo(0x1000, 0x2000)
        assert result == -Errno.EINTR


class TestKill:
    """Tests for kill syscalls."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        return SignalOperations(handler)
    
    def test_kill_check_process(self, ops):
        """Test kill with signal 0 (check process)."""
        result = ops.sys_kill(1234, 0)
        assert result == 0
        assert len(ops._pending_signals) == 0
    
    def test_kill_self(self, ops):
        """Test kill to self (pid 0)."""
        result = ops.sys_kill(0, 9)  # SIGKILL
        assert result == 0
        assert 9 in ops._pending_signals
    
    def test_kill_pid_1000(self, ops):
        """Test kill to pid 1000 (emulated pid)."""
        result = ops.sys_kill(1000, 15)  # SIGTERM
        assert result == 0
        assert 15 in ops._pending_signals
    
    def test_kill_pid_minus_1(self, ops):
        """Test kill to pid -1 (all processes)."""
        result = ops.sys_kill(-1, 2)  # SIGINT
        assert result == 0
        assert 2 in ops._pending_signals
    
    def test_kill_other_process(self, ops):
        """Test kill to other process."""
        result = ops.sys_kill(9999, 9)
        assert result == 0
        # Signal not added to our pending (different process)
        assert 9 not in ops._pending_signals
    
    def test_tkill(self, ops):
        """Test tkill wrapper."""
        result = ops.sys_tkill(0, 11)  # SIGSEGV
        assert result == 0
        assert 11 in ops._pending_signals
    
    def test_tgkill(self, ops):
        """Test tgkill wrapper."""
        result = ops.sys_tgkill(1000, 0, 6)  # SIGABRT
        assert result == 0
        assert 6 in ops._pending_signals
    
    def test_rt_sigqueueinfo(self, ops):
        """Test rt_sigqueueinfo wrapper."""
        result = ops.sys_rt_sigqueueinfo(0, 3, 0x1000)  # SIGQUIT
        assert result == 0
        assert 3 in ops._pending_signals
    
    def test_rt_tgsigqueueinfo(self, ops):
        """Test rt_tgsigqueueinfo wrapper."""
        result = ops.sys_rt_tgsigqueueinfo(1000, 0, 4, 0x1000)  # SIGILL
        assert result == 0
        assert 4 in ops._pending_signals


class TestSigreturn:
    """Tests for sigreturn syscalls."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        return SignalOperations(handler)
    
    def test_rt_sigreturn(self, ops):
        """Test rt_sigreturn returns 0."""
        result = ops.sys_rt_sigreturn()
        assert result == 0


class TestSignalOperationsState:
    """Tests for signal operations state management."""
    
    @pytest.fixture
    def ops(self):
        """Create signal operations with mock handler."""
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        return SignalOperations(handler)
    
    def test_multiple_signals_pending(self, ops):
        """Test multiple signals can be pending."""
        ops.sys_kill(0, 1)
        ops.sys_kill(0, 2)
        ops.sys_kill(0, 9)
        
        assert ops._pending_signals == {1, 2, 9}
    
    def test_signal_handlers_persist(self, ops):
        """Test signal handlers persist."""
        ops._emulator.memory.read_u64.side_effect = [0x1000, 0x2000]
        
        ops.sys_rt_sigaction(9, 0x3000, 0, 8)
        ops.sys_rt_sigaction(15, 0x4000, 0, 8)
        
        assert ops._signal_handlers[9] == 0x1000
        assert ops._signal_handlers[15] == 0x2000
    
    def test_signal_mask_operations(self, ops):
        """Test signal mask operations work together."""
        # Set initial mask
        ops._emulator.memory.read_u64.return_value = 0x0F
        ops.sys_rt_sigprocmask(2, 0x1000, 0, 8)  # SETMASK
        assert ops._signal_mask == 0x0F
        
        # Block more signals
        ops._emulator.memory.read_u64.return_value = 0xF0
        ops.sys_rt_sigprocmask(0, 0x1000, 0, 8)  # BLOCK
        assert ops._signal_mask == 0xFF
        
        # Unblock some signals
        ops._emulator.memory.read_u64.return_value = 0x0F
        ops.sys_rt_sigprocmask(1, 0x1000, 0, 8)  # UNBLOCK
        assert ops._signal_mask == 0xF0
