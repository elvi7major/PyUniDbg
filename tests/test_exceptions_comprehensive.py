"""
Comprehensive tests for core/exceptions.py.

Additional tests for:
- Signal enum values
- ExceptionType enum
- SignalAction enum
- ExceptionContext
- SignalInfo serialization
- SignalHandler
- UContext
- ExceptionHandler class methods
"""

import pytest
import struct
from unittest.mock import Mock, MagicMock, patch, call
from dataclasses import dataclass

from pyunidbg.core.exceptions import (
    Signal,
    ExceptionType,
    SignalAction,
    ExceptionContext,
    SignalInfo,
    SignalHandler,
    UContext,
    ExceptionHandler,
)


# =============================================================================
# Signal Enum Tests
# =============================================================================

class TestSignalEnumValues:
    """Tests for Signal enum values."""
    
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
    
    def test_sigstkflt(self):
        """Test SIGSTKFLT value."""
        assert Signal.SIGSTKFLT == 16
    
    def test_sigchld(self):
        """Test SIGCHLD value."""
        assert Signal.SIGCHLD == 17
    
    def test_sigcont(self):
        """Test SIGCONT value."""
        assert Signal.SIGCONT == 18
    
    def test_sigstop(self):
        """Test SIGSTOP value."""
        assert Signal.SIGSTOP == 19
    
    def test_sigtstp(self):
        """Test SIGTSTP value."""
        assert Signal.SIGTSTP == 20
    
    def test_sigsys(self):
        """Test SIGSYS value."""
        assert Signal.SIGSYS == 31


# =============================================================================
# ExceptionType Enum Tests
# =============================================================================

class TestExceptionTypeEnum:
    """Tests for ExceptionType enum."""
    
    def test_reset(self):
        """Test RESET value."""
        assert ExceptionType.RESET == 0
    
    def test_undefined(self):
        """Test UNDEFINED value."""
        assert ExceptionType.UNDEFINED == 1
    
    def test_svc(self):
        """Test SVC value."""
        assert ExceptionType.SVC == 2
    
    def test_prefetch_abort(self):
        """Test PREFETCH_ABORT value."""
        assert ExceptionType.PREFETCH_ABORT == 3
    
    def test_data_abort(self):
        """Test DATA_ABORT value."""
        assert ExceptionType.DATA_ABORT == 4
    
    def test_irq(self):
        """Test IRQ value."""
        assert ExceptionType.IRQ == 5
    
    def test_fiq(self):
        """Test FIQ value."""
        assert ExceptionType.FIQ == 6
    
    def test_breakpoint(self):
        """Test BREAKPOINT value."""
        assert ExceptionType.BREAKPOINT == 100
    
    def test_watchpoint(self):
        """Test WATCHPOINT value."""
        assert ExceptionType.WATCHPOINT == 101
    
    def test_invalid_insn(self):
        """Test INVALID_INSN value."""
        assert ExceptionType.INVALID_INSN == 102
    
    def test_memory_error(self):
        """Test MEMORY_ERROR value."""
        assert ExceptionType.MEMORY_ERROR == 103


# =============================================================================
# SignalAction Enum Tests
# =============================================================================

class TestSignalActionEnum:
    """Tests for SignalAction enum."""
    
    def test_default(self):
        """Test DEFAULT value."""
        assert SignalAction.DEFAULT == 0
    
    def test_ignore(self):
        """Test IGNORE value."""
        assert SignalAction.IGNORE == 1
    
    def test_handler(self):
        """Test HANDLER value."""
        assert SignalAction.HANDLER == 2


# =============================================================================
# ExceptionContext Tests
# =============================================================================

class TestExceptionContextCreation:
    """Tests for ExceptionContext creation."""
    
    def test_create_default(self):
        """Test creating with defaults."""
        ctx = ExceptionContext()
        assert ctx.regs == {}
        assert ctx.pc == 0
        assert ctx.sp == 0
        assert ctx.lr == 0
        assert ctx.cpsr == 0
        assert ctx.exception_type == ExceptionType.UNDEFINED
        assert ctx.fault_address == 0
        assert ctx.error_code == 0
        assert ctx.esr == 0
        assert ctx.far == 0
    
    def test_create_with_values(self):
        """Test creating with values."""
        ctx = ExceptionContext(
            regs={'x0': 100, 'x1': 200},
            pc=0x1000,
            sp=0x7000,
            lr=0x2000,
            cpsr=0x80000000,
            exception_type=ExceptionType.DATA_ABORT,
            fault_address=0x3000,
            error_code=1,
            esr=0x25,
            far=0x3000
        )
        assert ctx.regs['x0'] == 100
        assert ctx.pc == 0x1000
        assert ctx.sp == 0x7000
        assert ctx.exception_type == ExceptionType.DATA_ABORT
        assert ctx.fault_address == 0x3000
        assert ctx.esr == 0x25
    
    def test_create_with_arm32_regs(self):
        """Test creating with ARM32 registers."""
        regs = {f'r{i}': i * 100 for i in range(16)}
        ctx = ExceptionContext(regs=regs)
        assert ctx.regs['r0'] == 0
        assert ctx.regs['r15'] == 1500


# =============================================================================
# SignalInfo Tests
# =============================================================================

class TestSignalInfoCreation:
    """Tests for SignalInfo creation."""
    
    def test_create_minimal(self):
        """Test creating with minimal args."""
        info = SignalInfo(signo=Signal.SIGSEGV)
        assert info.signo == Signal.SIGSEGV
        assert info.errno == 0
        assert info.code == 0
        assert info.pid == 0
        assert info.uid == 0
        assert info.addr == 0
        assert info.status == 0
    
    def test_create_with_addr(self):
        """Test creating with address."""
        info = SignalInfo(signo=Signal.SIGSEGV, addr=0x12345678)
        assert info.addr == 0x12345678
    
    def test_create_with_code(self):
        """Test creating with code."""
        info = SignalInfo(signo=Signal.SIGILL, code=1)  # ILL_ILLOPC
        assert info.code == 1
    
    def test_create_sigchld(self):
        """Test creating SIGCHLD with status."""
        info = SignalInfo(
            signo=Signal.SIGCHLD,
            pid=1234,
            uid=1000,
            status=0
        )
        assert info.pid == 1234
        assert info.uid == 1000


class TestSignalInfoSerialization:
    """Tests for SignalInfo to_bytes."""
    
    def test_to_bytes_64bit(self):
        """Test 64-bit serialization."""
        info = SignalInfo(
            signo=Signal.SIGSEGV,
            errno=0,
            code=1,
            pid=1000,
            uid=500,
            addr=0x12345678
        )
        
        data = info.to_bytes(is_64bit=True)
        
        assert len(data) == 128
        # Parse back
        signo, errno, code = struct.unpack('<iii', data[:12])
        assert signo == Signal.SIGSEGV
        assert errno == 0
        assert code == 1
    
    def test_to_bytes_32bit(self):
        """Test 32-bit serialization."""
        info = SignalInfo(
            signo=Signal.SIGBUS,
            code=2,
            addr=0x87654321
        )
        
        data = info.to_bytes(is_64bit=False)
        
        assert len(data) == 128
        signo, errno, code = struct.unpack('<iii', data[:12])
        assert signo == Signal.SIGBUS
        assert code == 2
    
    def test_to_bytes_padded(self):
        """Test data is padded correctly."""
        info = SignalInfo(signo=Signal.SIGTRAP)
        
        data = info.to_bytes(is_64bit=True)
        
        # Should be exactly 128 bytes
        assert len(data) == 128
        # Trailing should be zeros
        assert data[-10:] == b'\x00' * 10


# =============================================================================
# SignalHandler Tests
# =============================================================================

class TestSignalHandlerCreation:
    """Tests for SignalHandler creation."""
    
    def test_create_default_action(self):
        """Test creating with default action."""
        handler = SignalHandler(
            signum=Signal.SIGTERM,
            action=SignalAction.DEFAULT
        )
        assert handler.signum == Signal.SIGTERM
        assert handler.action == SignalAction.DEFAULT
        assert handler.handler == 0
    
    def test_create_ignore_action(self):
        """Test creating with ignore action."""
        handler = SignalHandler(
            signum=Signal.SIGCHLD,
            action=SignalAction.IGNORE
        )
        assert handler.action == SignalAction.IGNORE
    
    def test_create_with_handler(self):
        """Test creating with handler address."""
        handler = SignalHandler(
            signum=Signal.SIGSEGV,
            action=SignalAction.HANDLER,
            handler=0x70001000
        )
        assert handler.action == SignalAction.HANDLER
        assert handler.handler == 0x70001000
    
    def test_create_with_flags(self):
        """Test creating with flags."""
        handler = SignalHandler(
            signum=Signal.SIGINT,
            action=SignalAction.HANDLER,
            handler=0x1000,
            flags=0x08000000  # SA_ONSTACK
        )
        assert handler.flags == 0x08000000
    
    def test_create_with_mask(self):
        """Test creating with mask."""
        handler = SignalHandler(
            signum=Signal.SIGUSR1,
            action=SignalAction.HANDLER,
            handler=0x2000,
            mask=0x0002  # Block SIGINT
        )
        assert handler.mask == 0x0002
    
    def test_create_with_callback(self):
        """Test creating with Python callback."""
        callback = lambda emu, info, ctx: True
        handler = SignalHandler(
            signum=Signal.SIGBUS,
            action=SignalAction.HANDLER,
            callback=callback
        )
        assert handler.callback is callback


# =============================================================================
# UContext Tests
# =============================================================================

class TestUContextCreation:
    """Tests for UContext creation."""
    
    def test_create_default(self):
        """Test creating with defaults."""
        ctx = ExceptionContext()
        ucontext = UContext(context=ctx)
        assert ucontext.sigmask == 0
        assert ucontext.stack_sp == 0
        assert ucontext.stack_size == 0
        assert ucontext.stack_flags == 0
    
    def test_create_with_values(self):
        """Test creating with values."""
        ctx = ExceptionContext(pc=0x1000, sp=0x7000)
        ucontext = UContext(
            context=ctx,
            sigmask=0xFF,
            stack_sp=0x5000,
            stack_size=0x1000,
            stack_flags=1
        )
        assert ucontext.sigmask == 0xFF
        assert ucontext.stack_sp == 0x5000


class TestUContextSerialization:
    """Tests for UContext to_bytes."""
    
    def test_to_bytes_64bit(self):
        """Test 64-bit serialization."""
        ctx = ExceptionContext(
            regs={f'x{i}': i * 100 for i in range(31)},
            pc=0x1000,
            sp=0x7000,
            cpsr=0x80000000
        )
        ucontext = UContext(context=ctx)
        
        data = ucontext.to_bytes(is_64bit=True)
        
        # Should have 31 regs + sp + pc + cpsr = 34 * 8 = 272 bytes
        assert len(data) >= 31 * 8
    
    def test_to_bytes_32bit(self):
        """Test 32-bit serialization."""
        ctx = ExceptionContext(
            regs={f'r{i}': i * 100 for i in range(16)},
            cpsr=0x10
        )
        ucontext = UContext(context=ctx)
        
        data = ucontext.to_bytes(is_64bit=False)
        
        # Should have 16 regs + cpsr = 17 * 4 = 68 bytes
        assert len(data) == 17 * 4


# =============================================================================
# ExceptionHandler Tests
# =============================================================================

@pytest.fixture
def mock_emulator():
    """Create mock emulator for ExceptionHandler."""
    emu = Mock()
    emu.arch = "arm64"
    emu._uc = Mock()
    emu._uc.hook_add = Mock(return_value=1)
    emu._uc.reg_read = Mock(return_value=0)
    emu._uc.reg_write = Mock()
    emu._uc.mem_write = Mock()
    emu._uc.emu_stop = Mock()
    emu.pc_reg = 31
    emu.regs = {f'x{i}': i for i in range(31)}
    emu.regs['sp'] = 31
    emu.regs['x30'] = 30
    emu.memory = Mock()
    emu.memory.alloc = Mock(return_value=0x80000000)
    return emu


class TestExceptionHandlerCreation:
    """Tests for ExceptionHandler creation."""
    
    def test_create_64bit(self, mock_emulator):
        """Test creating 64-bit handler."""
        mock_emulator.arch = "arm64"
        
        handler = ExceptionHandler(mock_emulator)
        
        assert handler.is_64bit is True
        assert handler._handlers == {}
        assert handler._pending == []
        assert handler._sigmask == 0
    
    def test_create_32bit(self, mock_emulator):
        """Test creating 32-bit handler."""
        mock_emulator.arch = "arm"
        
        handler = ExceptionHandler(mock_emulator)
        
        assert handler.is_64bit is False
    
    def test_installs_hooks(self, mock_emulator):
        """Test hooks are installed."""
        handler = ExceptionHandler(mock_emulator)
        
        # Should have called hook_add for mem errors, invalid insn, and interrupt
        assert mock_emulator._uc.hook_add.call_count >= 3
    
    def test_initial_stats(self, mock_emulator):
        """Test initial stats are zero."""
        handler = ExceptionHandler(mock_emulator)
        
        assert handler._stats['total_exceptions'] == 0
        assert handler._stats['sigsegv'] == 0
        assert handler._stats['handled'] == 0


# =============================================================================
# Signal Registration Tests
# =============================================================================

class TestExceptionHandlerRegisterSignal:
    """Tests for register_signal."""
    
    def test_register_default(self, mock_emulator):
        """Test registering SIG_DFL."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler.register_signal(Signal.SIGTERM, 0)
        
        assert result is None
        assert handler._handlers[Signal.SIGTERM].action == SignalAction.DEFAULT
    
    def test_register_ignore(self, mock_emulator):
        """Test registering SIG_IGN."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.register_signal(Signal.SIGCHLD, 1)
        
        assert handler._handlers[Signal.SIGCHLD].action == SignalAction.IGNORE
    
    def test_register_handler(self, mock_emulator):
        """Test registering custom handler."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.register_signal(Signal.SIGSEGV, 0x70001000)
        
        reg = handler._handlers[Signal.SIGSEGV]
        assert reg.action == SignalAction.HANDLER
        assert reg.handler == 0x70001000
    
    def test_register_with_flags(self, mock_emulator):
        """Test registering with flags."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.register_signal(Signal.SIGUSR1, 0x2000, flags=0x08000000)
        
        assert handler._handlers[Signal.SIGUSR1].flags == 0x08000000
    
    def test_register_returns_previous(self, mock_emulator):
        """Test register returns previous handler."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.register_signal(Signal.SIGINT, 0x1000)
        old = handler.register_signal(Signal.SIGINT, 0x2000)
        
        assert old is not None
        assert old.handler == 0x1000


# =============================================================================
# Python Callback Tests
# =============================================================================

class TestExceptionHandlerCallbacks:
    """Tests for on_signal callbacks."""
    
    def test_on_signal_registers_callback(self, mock_emulator):
        """Test on_signal registers callback."""
        handler = ExceptionHandler(mock_emulator)
        
        callback = lambda emu, info, ctx: True
        handler.on_signal(Signal.SIGSEGV, callback)
        
        assert Signal.SIGSEGV in handler._callbacks
        assert callback in handler._callbacks[Signal.SIGSEGV]
    
    def test_on_signal_multiple_callbacks(self, mock_emulator):
        """Test multiple callbacks for same signal."""
        handler = ExceptionHandler(mock_emulator)
        
        cb1 = lambda e, i, c: False
        cb2 = lambda e, i, c: True
        
        handler.on_signal(Signal.SIGBUS, cb1)
        handler.on_signal(Signal.SIGBUS, cb2)
        
        assert len(handler._callbacks[Signal.SIGBUS]) == 2
    
    def test_remove_callback(self, mock_emulator):
        """Test remove_callback."""
        handler = ExceptionHandler(mock_emulator)
        
        callback = lambda e, i, c: True
        handler.on_signal(Signal.SIGILL, callback)
        
        result = handler.remove_callback(Signal.SIGILL, callback)
        
        assert result is True
        assert callback not in handler._callbacks[Signal.SIGILL]
    
    def test_remove_callback_not_registered(self, mock_emulator):
        """Test remove_callback for non-registered."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler.remove_callback(Signal.SIGKILL, lambda e, i, c: True)
        
        assert result is False
    
    def test_on_exception_hook(self, mock_emulator):
        """Test on_exception registers hook."""
        handler = ExceptionHandler(mock_emulator)
        
        hook = lambda emu, sig, info, ctx: False
        handler.on_exception(hook)
        
        assert hook in handler._exception_hooks


# =============================================================================
# Signal Mask Tests
# =============================================================================

class TestExceptionHandlerSignalMask:
    """Tests for signal masking."""
    
    def test_block_signal(self, mock_emulator):
        """Test block_signal."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.block_signal(Signal.SIGINT)
        
        assert handler.is_blocked(Signal.SIGINT)
    
    def test_unblock_signal(self, mock_emulator):
        """Test unblock_signal."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.block_signal(Signal.SIGTERM)
        handler.unblock_signal(Signal.SIGTERM)
        
        assert not handler.is_blocked(Signal.SIGTERM)
    
    def test_is_blocked_false(self, mock_emulator):
        """Test is_blocked returns False initially."""
        handler = ExceptionHandler(mock_emulator)
        
        assert not handler.is_blocked(Signal.SIGKILL)
    
    def test_set_mask(self, mock_emulator):
        """Test set_mask returns old mask."""
        handler = ExceptionHandler(mock_emulator)
        handler._sigmask = 0x0F
        
        old = handler.set_mask(0xFF)
        
        assert old == 0x0F
        assert handler._sigmask == 0xFF
    
    def test_get_mask(self, mock_emulator):
        """Test get_mask."""
        handler = ExceptionHandler(mock_emulator)
        handler._sigmask = 0xAB
        
        assert handler.get_mask() == 0xAB


# =============================================================================
# Alternate Stack Tests
# =============================================================================

class TestExceptionHandlerAltStack:
    """Tests for alternate signal stack."""
    
    def test_set_alt_stack(self, mock_emulator):
        """Test set_alt_stack."""
        handler = ExceptionHandler(mock_emulator)
        
        handler.set_alt_stack(0x5000, 0x1000)
        
        assert handler._alt_stack == (0x5000, 0x1000)
    
    def test_get_alt_stack(self, mock_emulator):
        """Test get_alt_stack."""
        handler = ExceptionHandler(mock_emulator)
        handler._alt_stack = (0x6000, 0x2000)
        
        result = handler.get_alt_stack()
        
        assert result == (0x6000, 0x2000)
    
    def test_get_alt_stack_none(self, mock_emulator):
        """Test get_alt_stack when not set."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler.get_alt_stack()
        
        assert result is None


# =============================================================================
# Signal Raising Tests
# =============================================================================

class TestExceptionHandlerRaiseSignal:
    """Tests for raise_signal."""
    
    def test_raise_signal_not_handled(self, mock_emulator):
        """Test raise_signal with no handler."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler.raise_signal(Signal.SIGUSR1)
        
        assert result is False
    
    def test_raise_signal_with_callback(self, mock_emulator):
        """Test raise_signal with callback."""
        handler = ExceptionHandler(mock_emulator)
        
        callback = Mock(return_value=True)
        handler.on_signal(Signal.SIGUSR2, callback)
        
        result = handler.raise_signal(Signal.SIGUSR2)
        
        assert result is True
        callback.assert_called_once()
    
    def test_raise_signal_with_addr(self, mock_emulator):
        """Test raise_signal with fault address."""
        handler = ExceptionHandler(mock_emulator)
        
        callback = Mock(return_value=True)
        handler.on_signal(Signal.SIGSEGV, callback)
        
        handler.raise_signal(Signal.SIGSEGV, addr=0x12345678)
        
        # Check siginfo has the address
        call_args = callback.call_args
        siginfo = call_args[0][1]
        assert siginfo.addr == 0x12345678


# =============================================================================
# Signal Queueing Tests
# =============================================================================

class TestExceptionHandlerQueueSignal:
    """Tests for signal queueing."""
    
    def test_queue_signal(self, mock_emulator):
        """Test queue_signal."""
        handler = ExceptionHandler(mock_emulator)
        siginfo = SignalInfo(signo=Signal.SIGUSR1)
        
        handler.queue_signal(Signal.SIGUSR1, siginfo)
        
        assert len(handler._pending) == 1
    
    def test_queue_signal_blocked(self, mock_emulator):
        """Test queue_signal when blocked - should not queue."""
        handler = ExceptionHandler(mock_emulator)
        handler.block_signal(Signal.SIGINT)
        siginfo = SignalInfo(signo=Signal.SIGINT)
        
        handler.queue_signal(Signal.SIGINT, siginfo)
        
        # Blocked signals are not queued by queue_signal
        assert len(handler._pending) == 0
    
    def test_deliver_pending(self, mock_emulator):
        """Test deliver_pending."""
        handler = ExceptionHandler(mock_emulator)
        siginfo = SignalInfo(signo=Signal.SIGUSR1)
        handler._pending.append((Signal.SIGUSR1, siginfo))
        
        callback = Mock(return_value=True)
        handler.on_signal(Signal.SIGUSR1, callback)
        
        count = handler.deliver_pending()
        
        assert count == 1
        callback.assert_called_once()
    
    def test_deliver_pending_skips_blocked(self, mock_emulator):
        """Test deliver_pending skips blocked signals."""
        handler = ExceptionHandler(mock_emulator)
        siginfo = SignalInfo(signo=Signal.SIGTERM)
        handler._pending.append((Signal.SIGTERM, siginfo))
        handler.block_signal(Signal.SIGTERM)
        
        count = handler.deliver_pending()
        
        assert count == 0
        assert len(handler._pending) == 1  # Still pending


# =============================================================================
# Default Action Tests
# =============================================================================

class TestExceptionHandlerDefaultAction:
    """Tests for _default_action."""
    
    def test_default_action_ignore(self, mock_emulator):
        """Test default action for ignored signals."""
        handler = ExceptionHandler(mock_emulator)
        
        # SIGCHLD should be ignored
        result = handler._default_action(Signal.SIGCHLD)
        
        assert result is True
    
    def test_default_action_terminate(self, mock_emulator):
        """Test default action for terminate signals."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler._default_action(Signal.SIGTERM)
        
        assert result is True
        mock_emulator._uc.emu_stop.assert_called()
    
    def test_default_action_coredump(self, mock_emulator):
        """Test default action for coredump signals."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler._default_action(Signal.SIGSEGV)
        
        assert result is True
        mock_emulator._uc.emu_stop.assert_called()


# =============================================================================
# Sigreturn Trampoline Tests
# =============================================================================

class TestExceptionHandlerSigreturn:
    """Tests for sigreturn trampoline."""
    
    def test_setup_sigreturn_64bit(self, mock_emulator):
        """Test setup_sigreturn_trampoline on 64-bit."""
        mock_emulator.arch = "arm64"
        handler = ExceptionHandler(mock_emulator)
        
        addr = handler.setup_sigreturn_trampoline()
        
        assert addr == 0x80000000
        assert handler._sigreturn_addr == addr
        mock_emulator._uc.mem_write.assert_called()
    
    def test_setup_sigreturn_32bit(self, mock_emulator):
        """Test setup_sigreturn_trampoline on 32-bit."""
        mock_emulator.arch = "arm"
        handler = ExceptionHandler(mock_emulator)
        
        addr = handler.setup_sigreturn_trampoline()
        
        assert addr is not None
        mock_emulator._uc.mem_write.assert_called()


# =============================================================================
# Handler Query Tests
# =============================================================================

class TestExceptionHandlerQueries:
    """Tests for handler query methods."""
    
    def test_get_handler(self, mock_emulator):
        """Test get_handler."""
        handler = ExceptionHandler(mock_emulator)
        handler.register_signal(Signal.SIGINT, 0x1000)
        
        result = handler.get_handler(Signal.SIGINT)
        
        assert result is not None
        assert result.handler == 0x1000
    
    def test_get_handler_not_registered(self, mock_emulator):
        """Test get_handler for non-registered."""
        handler = ExceptionHandler(mock_emulator)
        
        result = handler.get_handler(Signal.SIGKILL)
        
        assert result is None
    
    def test_list_handlers(self, mock_emulator):
        """Test list_handlers."""
        handler = ExceptionHandler(mock_emulator)
        handler.register_signal(Signal.SIGINT, 0x1000)
        handler.register_signal(Signal.SIGTERM, 0x2000)
        
        result = handler.list_handlers()
        
        assert len(result) == 2
        assert Signal.SIGINT in result
        assert Signal.SIGTERM in result
    
    def test_list_handlers_returns_copy(self, mock_emulator):
        """Test list_handlers returns copy."""
        handler = ExceptionHandler(mock_emulator)
        handler.register_signal(Signal.SIGUSR1, 0x1000)
        
        result = handler.list_handlers()
        result[Signal.SIGUSR2] = Mock()
        
        assert Signal.SIGUSR2 not in handler._handlers


# =============================================================================
# Stats Tests
# =============================================================================

class TestExceptionHandlerStats:
    """Tests for stats tracking."""
    
    def test_print_stats(self, mock_emulator, capsys):
        """Test print_stats."""
        handler = ExceptionHandler(mock_emulator)
        handler._stats['total_exceptions'] = 10
        handler._stats['sigsegv'] = 5
        
        handler.print_stats()
        
        captured = capsys.readouterr()
        assert "Exception Statistics" in captured.out
        assert "total_exceptions: 10" in captured.out
        assert "sigsegv: 5" in captured.out


# =============================================================================
# Context Management Tests
# =============================================================================

class TestExceptionHandlerContextManagement:
    """Tests for context save/restore."""
    
    def test_save_context_64bit(self, mock_emulator):
        """Test _save_context on 64-bit."""
        mock_emulator.arch = "arm64"
        mock_emulator._uc.reg_read.return_value = 100
        
        handler = ExceptionHandler(mock_emulator)
        ctx = handler._save_context()
        
        assert ctx.pc == 100
        assert ctx.sp == 100
    
    def test_save_context_32bit(self, mock_emulator):
        """Test _save_context on 32-bit."""
        mock_emulator.arch = "arm"
        mock_emulator.regs = {f'r{i}': i for i in range(16)}
        mock_emulator.regs['sp'] = 13
        mock_emulator.regs['lr'] = 14
        mock_emulator._uc.reg_read.return_value = 200
        
        handler = ExceptionHandler(mock_emulator)
        ctx = handler._save_context()
        
        assert ctx.pc == 200
    
    def test_restore_context_64bit(self, mock_emulator):
        """Test _restore_context on 64-bit."""
        mock_emulator.arch = "arm64"
        handler = ExceptionHandler(mock_emulator)
        
        ctx = ExceptionContext(
            regs={f'x{i}': i * 100 for i in range(31)},
            pc=0x1000,
            sp=0x7000
        )
        
        handler._restore_context(ctx)
        
        mock_emulator._uc.reg_write.assert_called()


# =============================================================================
# Edge Cases
# =============================================================================

class TestExceptionHandlerEdgeCases:
    """Edge case tests."""
    
    def test_callback_exception_caught(self, mock_emulator):
        """Test callback exceptions are caught."""
        handler = ExceptionHandler(mock_emulator)
        
        def bad_callback(emu, info, ctx):
            raise ValueError("Test error")
        
        handler.on_signal(Signal.SIGUSR1, bad_callback)
        
        # Should not raise
        handler.raise_signal(Signal.SIGUSR1)
    
    def test_exception_hook_exception_caught(self, mock_emulator):
        """Test exception hook exceptions are caught."""
        handler = ExceptionHandler(mock_emulator)
        
        def bad_hook(emu, sig, info, ctx):
            raise RuntimeError("Hook error")
        
        handler.on_exception(bad_hook)
        
        # Should not raise
        handler.raise_signal(Signal.SIGBUS)
    
    def test_deliver_signal_callback_chain(self, mock_emulator):
        """Test callback chain stops when one returns True."""
        handler = ExceptionHandler(mock_emulator)
        
        cb1 = Mock(return_value=False)
        cb2 = Mock(return_value=True)
        cb3 = Mock(return_value=False)
        
        handler.on_signal(Signal.SIGUSR1, cb1)
        handler.on_signal(Signal.SIGUSR1, cb2)
        handler.on_signal(Signal.SIGUSR1, cb3)
        
        handler.raise_signal(Signal.SIGUSR1)
        
        cb1.assert_called_once()
        cb2.assert_called_once()
        cb3.assert_not_called()  # Short-circuit after cb2
