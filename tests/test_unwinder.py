"""
Tests for Stack Unwinder.

P1 Priority - Stack unwinding for debugging and crash analysis.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch


class TestUnwindMethod:
    """Test UnwindMethod enum."""
    
    def test_unwind_methods_defined(self):
        """Should have unwind methods."""
        from pyunidbg.core.unwinder import UnwindMethod
        assert UnwindMethod.FRAME_POINTER
        assert UnwindMethod.SCAN
        assert UnwindMethod.DWARF


class TestStackFrame:
    """Test StackFrame dataclass."""
    
    def test_create_frame(self):
        """Should create stack frame."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100)
        assert frame.index == 0
        assert frame.pc == 0x1000
        assert frame.sp == 0x7fff0000
    
    def test_frame_with_symbol(self):
        """Should store symbol info."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            symbol_name="test_func",
            symbol_offset=0x10
        )
        assert frame.symbol_name == "test_func"
        assert frame.symbol_offset == 0x10
    
    def test_frame_with_library(self):
        """Should store library info."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            library_name="libnative.so"
        )
        assert frame.library_name == "libnative.so"
    
    def test_frame_with_source(self):
        """Should store source info."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            source_file="test.c",
            source_line=42
        )
        assert frame.source_file == "test.c"
        assert frame.source_line == 42
    
    def test_frame_repr_with_symbol(self):
        """Should format frame with symbol."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            symbol_name="test_func",
            symbol_offset=0x10
        )
        s = repr(frame)
        assert "test_func" in s
        assert "0x1000" in s
    
    def test_frame_repr_no_symbol(self):
        """Should format frame without symbol."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100)
        s = repr(frame)
        assert "0x1000" in s
    
    def test_frame_format(self):
        """Should format frame for display."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(
            index=1, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            symbol_name="main"
        )
        s = frame.format()
        assert "#" in s
        assert "main" in s
    
    def test_frame_format_verbose(self):
        """Should format with source info in verbose mode."""
        from pyunidbg.core.unwinder import StackFrame
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            source_file="main.c",
            source_line=10
        )
        s = frame.format(verbose=True)
        assert "main.c" in s


class TestBacktrace:
    """Test Backtrace class."""
    
    def test_create_backtrace(self):
        """Should create backtrace."""
        from pyunidbg.core.unwinder import Backtrace
        bt = Backtrace()
        assert len(bt) == 0
    
    def test_backtrace_with_frames(self):
        """Should store frames."""
        from pyunidbg.core.unwinder import Backtrace, StackFrame
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100),
            StackFrame(index=1, pc=0x2000, sp=0x7fff0200, fp=0x7fff0300),
        ]
        bt = Backtrace(frames=frames)
        assert len(bt) == 2
    
    def test_backtrace_iteration(self):
        """Should iterate over frames."""
        from pyunidbg.core.unwinder import Backtrace, StackFrame
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100),
            StackFrame(index=1, pc=0x2000, sp=0x7fff0200, fp=0x7fff0300),
        ]
        bt = Backtrace(frames=frames)
        
        count = 0
        for frame in bt:
            count += 1
        assert count == 2
    
    def test_backtrace_indexing(self):
        """Should support indexing."""
        from pyunidbg.core.unwinder import Backtrace, StackFrame
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100),
            StackFrame(index=1, pc=0x2000, sp=0x7fff0200, fp=0x7fff0300),
        ]
        bt = Backtrace(frames=frames)
        
        assert bt[0].pc == 0x1000
        assert bt[1].pc == 0x2000
    
    def test_backtrace_truncated(self):
        """Should track truncation."""
        from pyunidbg.core.unwinder import Backtrace
        bt = Backtrace(truncated=True)
        assert bt.truncated
    
    def test_backtrace_error(self):
        """Should store error message."""
        from pyunidbg.core.unwinder import Backtrace
        bt = Backtrace(error="Failed to unwind")
        assert bt.error == "Failed to unwind"
    
    def test_backtrace_to_string(self):
        """Should convert to string."""
        from pyunidbg.core.unwinder import Backtrace, StackFrame
        frames = [StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100)]
        bt = Backtrace(frames=frames)
        
        s = bt.to_string()
        assert "Backtrace" in s
    
    def test_backtrace_to_string_truncated(self):
        """Should indicate truncation in string."""
        from pyunidbg.core.unwinder import Backtrace
        bt = Backtrace(truncated=True)
        s = bt.to_string()
        assert "truncated" in s


class TestStackUnwinder:
    """Test StackUnwinder class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        emu.cpu = Mock()
        return emu
    
    def test_create_unwinder(self, mock_emulator):
        """Should create unwinder."""
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert unwinder is not None
    
    def test_unwinder_64bit(self, mock_emulator):
        """Should detect 64-bit mode."""
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert unwinder.is_64bit
    
    def test_unwinder_32bit(self, mock_emulator):
        """Should detect 32-bit mode."""
        mock_emulator.arch = "arm"
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert not unwinder.is_64bit
    
    def test_unwinder_ptr_size_64(self, mock_emulator):
        """Should use 8-byte pointers for 64-bit."""
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert unwinder.ptr_size == 8
    
    def test_unwinder_ptr_size_32(self, mock_emulator):
        """Should use 4-byte pointers for 32-bit."""
        mock_emulator.arch = "arm"
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert unwinder.ptr_size == 4
    
    def test_unwinder_max_frames(self, mock_emulator):
        """Should have configurable max frames."""
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert unwinder.max_frames == 100
    
    def test_unwinder_register_names_64(self, mock_emulator):
        """Should have ARM64 register names."""
        from pyunidbg.core.unwinder import StackUnwinder
        unwinder = StackUnwinder(mock_emulator)
        assert unwinder.fp_reg == 'x29'
        assert unwinder.lr_reg == 'x30'
    
    def test_unwinder_with_symbols(self, mock_emulator):
        """Should accept symbol table."""
        from pyunidbg.core.unwinder import StackUnwinder
        symbols = Mock()
        unwinder = StackUnwinder(mock_emulator, symbol_table=symbols)
        assert unwinder.symbols == symbols
    
    def test_unwinder_with_library_manager(self, mock_emulator):
        """Should accept library manager."""
        from pyunidbg.core.unwinder import StackUnwinder
        libs = Mock()
        unwinder = StackUnwinder(mock_emulator, library_manager=libs)
        assert unwinder.libraries == libs


class TestStackUnwinderBacktrace:
    """Test stack unwinder backtrace generation."""
    
    @pytest.fixture
    def unwinder(self):
        """Create unwinder with mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        emu.cpu = Mock()
        
        from pyunidbg.core.unwinder import StackUnwinder
        return StackUnwinder(emu)
    
    def test_backtrace_method_exists(self, unwinder):
        """Should have backtrace method."""
        assert hasattr(unwinder, 'backtrace')
    
    def test_backtrace_from_method_exists(self, unwinder):
        """Should have backtrace_from method."""
        assert hasattr(unwinder, 'backtrace_from')


class TestStackUnwinderValidation:
    """Test stack unwinder address validation."""
    
    @pytest.fixture
    def unwinder(self):
        """Create unwinder with mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu.memory = Mock()
        emu.cpu = Mock()
        
        from pyunidbg.core.unwinder import StackUnwinder
        return StackUnwinder(emu)
    
    def test_validate_addresses_default(self, unwinder):
        """Should validate addresses by default."""
        assert unwinder.validate_addresses
    
    def test_disable_validation(self, unwinder):
        """Should allow disabling validation."""
        unwinder.validate_addresses = False
        assert not unwinder.validate_addresses
