"""Tests for exception handling and stack unwinding."""

import pytest
from pyunidbg.core.exceptions import (
    Signal, ExceptionType, SignalAction, 
    ExceptionContext, SignalInfo, SignalHandler
)
from pyunidbg.core.unwinder import StackFrame, Backtrace


class TestSignal:
    """Test Signal enumeration."""
    
    def test_signal_values(self):
        """Test signal number values."""
        assert Signal.SIGHUP == 1
        assert Signal.SIGINT == 2
        assert Signal.SIGKILL == 9
        assert Signal.SIGSEGV == 11
        assert Signal.SIGTERM == 15
    
    def test_signal_names(self):
        """Test signal names."""
        assert Signal.SIGSEGV.name == "SIGSEGV"
        assert Signal.SIGBUS.name == "SIGBUS"
        assert Signal.SIGILL.name == "SIGILL"
    
    def test_all_signals(self):
        """Test all signal values exist."""
        assert Signal.SIGQUIT == 3
        assert Signal.SIGTRAP == 5
        assert Signal.SIGABRT == 6
        assert Signal.SIGFPE == 8
        assert Signal.SIGUSR1 == 10
        assert Signal.SIGUSR2 == 12
        assert Signal.SIGPIPE == 13
        assert Signal.SIGALRM == 14


class TestExceptionType:
    """Test ExceptionType enumeration."""
    
    def test_arm_exception_types(self):
        """Test ARM exception type values."""
        assert ExceptionType.RESET == 0
        assert ExceptionType.UNDEFINED == 1
        assert ExceptionType.SVC == 2
        assert ExceptionType.PREFETCH_ABORT == 3
        assert ExceptionType.DATA_ABORT == 4
        assert ExceptionType.IRQ == 5
        assert ExceptionType.FIQ == 6
    
    def test_custom_exception_types(self):
        """Test custom exception types."""
        assert ExceptionType.BREAKPOINT == 100
        assert ExceptionType.WATCHPOINT == 101
        assert ExceptionType.INVALID_INSN == 102
        assert ExceptionType.MEMORY_ERROR == 103


class TestSignalAction:
    """Test SignalAction enumeration."""
    
    def test_signal_actions(self):
        """Test signal action values."""
        assert SignalAction.DEFAULT == 0
        assert SignalAction.IGNORE == 1
        assert SignalAction.HANDLER == 2


class TestExceptionContext:
    """Test ExceptionContext dataclass."""
    
    def test_context_creation(self):
        """Test creating ExceptionContext."""
        ctx = ExceptionContext()
        
        assert ctx.pc == 0
        assert ctx.sp == 0
        assert ctx.lr == 0
    
    def test_context_with_values(self):
        """Test ExceptionContext with values."""
        ctx = ExceptionContext(
            pc=0x40001000,
            sp=0x80000000,
            lr=0x40002000,
            fault_address=0xDEADBEEF
        )
        
        assert ctx.pc == 0x40001000
        assert ctx.fault_address == 0xDEADBEEF


class TestSignalInfo:
    """Test SignalInfo dataclass."""
    
    def test_siginfo_creation(self):
        """Test creating SignalInfo."""
        info = SignalInfo(signo=Signal.SIGSEGV)
        
        assert info.signo == Signal.SIGSEGV
        assert info.errno == 0
        assert info.code == 0
    
    def test_siginfo_with_addr(self):
        """Test SignalInfo with fault address."""
        info = SignalInfo(
            signo=Signal.SIGSEGV,
            addr=0xDEADBEEF,
            code=1
        )
        
        assert info.addr == 0xDEADBEEF
        assert info.code == 1
    
    def test_siginfo_to_bytes_64bit(self):
        """Test serializing SignalInfo to bytes."""
        info = SignalInfo(signo=Signal.SIGSEGV, addr=0x1000)
        
        data = info.to_bytes(is_64bit=True)
        assert len(data) == 128  # siginfo_t size
        assert data[0] == Signal.SIGSEGV  # First byte is signo
    
    def test_siginfo_to_bytes_32bit(self):
        """Test serializing SignalInfo to bytes (32-bit)."""
        info = SignalInfo(signo=Signal.SIGBUS)
        
        data = info.to_bytes(is_64bit=False)
        assert len(data) == 128


class TestSignalHandler:
    """Test SignalHandler dataclass."""
    
    def test_signal_handler_creation(self):
        """Test creating SignalHandler."""
        handler = SignalHandler(
            signum=Signal.SIGSEGV,
            action=SignalAction.HANDLER,
            handler=0x40001000
        )
        
        assert handler.signum == Signal.SIGSEGV
        assert handler.action == SignalAction.HANDLER
        assert handler.handler == 0x40001000
    
    def test_signal_handler_ignore(self):
        """Test ignore signal handler."""
        handler = SignalHandler(
            signum=Signal.SIGPIPE,
            action=SignalAction.IGNORE
        )
        
        assert handler.action == SignalAction.IGNORE


class TestStackFrame:
    """Test StackFrame dataclass."""
    
    def test_stack_frame_creation(self):
        """Test creating StackFrame."""
        frame = StackFrame(
            index=0,
            pc=0x40001000,
            sp=0x80000000,
            fp=0x80000100
        )
        
        assert frame.index == 0
        assert frame.pc == 0x40001000
        assert frame.sp == 0x80000000
    
    def test_stack_frame_with_symbol(self):
        """Test StackFrame with symbol info."""
        frame = StackFrame(
            index=0,
            pc=0x40001000,
            sp=0x80000000,
            fp=0x80000100,
            symbol_name="main",
            library_name="app"
        )
        
        assert frame.symbol_name == "main"
        assert frame.library_name == "app"


class TestBacktrace:
    """Test Backtrace class."""
    
    def test_backtrace_creation(self):
        """Test creating Backtrace."""
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x80000000, fp=0x80000100),
            StackFrame(index=1, pc=0x2000, sp=0x80000100, fp=0x80000200),
        ]
        
        backtrace = Backtrace(frames=frames)
        
        assert len(backtrace.frames) == 2
        assert backtrace.frames[0].pc == 0x1000
    
    def test_backtrace_empty(self):
        """Test empty Backtrace."""
        backtrace = Backtrace(frames=[])
        
        assert len(backtrace.frames) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
