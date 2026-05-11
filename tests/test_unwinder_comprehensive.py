"""Comprehensive tests for Stack Unwinder.

This file provides additional coverage for core/unwinder.py.
Tests cover all StackUnwinder methods including unwinding, crash analysis,
and utility functions.
"""

import pytest
import struct
from unittest.mock import Mock, MagicMock, patch, call
from pyunidbg.core.unwinder import (
    StackUnwinder, StackFrame, Backtrace, UnwindMethod
)


def create_mock_emulator(is_64bit=True):
    """Create a properly mocked emulator for StackUnwinder tests."""
    emulator = Mock()
    emulator.arch = 'arm64' if is_64bit else 'arm'
    emulator.memory = Mock()
    emulator.memory.is_mapped = Mock(return_value=True)
    emulator._uc = Mock()
    
    # Default register values
    registers = {
        'pc': 0x40001000,
        'sp': 0x7fff0000,
        'x29': 0x7fff0100,  # FP for 64-bit
        'x30': 0x40002000,  # LR for 64-bit
        'r11': 0x7fff0100,  # FP for 32-bit
        'lr': 0x40002000,   # LR for 32-bit
    }
    emulator.get_register = Mock(side_effect=lambda r: registers.get(r, 0))
    
    return emulator


# =============================================================================
# StackFrame Additional Tests
# =============================================================================

class TestStackFrameFormat:
    """Additional tests for StackFrame.format()."""
    
    def test_format_32bit_address(self):
        """Test format with 32-bit address."""
        frame = StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100)
        s = frame.format()
        assert "0x00001000" in s
    
    def test_format_64bit_address(self):
        """Test format with 64-bit address."""
        frame = StackFrame(index=0, pc=0x100000000, sp=0x7fff0000, fp=0x7fff0100)
        s = frame.format()
        assert "0x0000000100000000" in s
    
    def test_format_with_library_name(self):
        """Test format includes library name."""
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            symbol_name="test_func",
            library_name="libnative.so"
        )
        s = frame.format()
        assert "libnative.so" in s
    
    def test_format_verbose_without_source(self):
        """Test verbose format without source info."""
        frame = StackFrame(
            index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
            symbol_name="test_func"
        )
        s = frame.format(verbose=True)
        assert "test_func" in s
        # No source file, so "at" should not appear
        assert "at" not in s


class TestBacktracePrint:
    """Tests for Backtrace.print()."""
    
    def test_print_empty_backtrace(self, capsys):
        """Test printing empty backtrace."""
        bt = Backtrace()
        bt.print()
        captured = capsys.readouterr()
        assert "Backtrace" in captured.out
    
    def test_print_with_frames(self, capsys):
        """Test printing backtrace with frames."""
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
                      symbol_name="func1"),
            StackFrame(index=1, pc=0x2000, sp=0x7fff0200, fp=0x7fff0300,
                      symbol_name="func2"),
        ]
        bt = Backtrace(frames=frames)
        bt.print()
        captured = capsys.readouterr()
        assert "func1" in captured.out
        assert "func2" in captured.out
    
    def test_print_truncated(self, capsys):
        """Test printing truncated backtrace."""
        bt = Backtrace(truncated=True)
        bt.print()
        captured = capsys.readouterr()
        assert "truncated" in captured.out
    
    def test_print_with_error(self, capsys):
        """Test printing backtrace with error."""
        bt = Backtrace(error="Unwinding failed")
        bt.print()
        captured = capsys.readouterr()
        assert "Unwinding failed" in captured.out
    
    def test_print_verbose(self, capsys):
        """Test printing with verbose flag."""
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x7fff0000, fp=0x7fff0100,
                      symbol_name="main", source_file="main.c", source_line=42),
        ]
        bt = Backtrace(frames=frames)
        bt.print(verbose=True)
        captured = capsys.readouterr()
        assert "main.c" in captured.out


# =============================================================================
# StackUnwinder Backtrace Tests
# =============================================================================

class TestStackUnwinderBacktraceGeneration:
    """Tests for StackUnwinder backtrace generation."""
    
    def test_backtrace_returns_backtrace_object(self):
        """Test backtrace() returns Backtrace object."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)  # Stop unwinding
        
        unwinder = StackUnwinder(emulator)
        bt = unwinder.backtrace()
        
        assert isinstance(bt, Backtrace)
        assert len(bt) >= 1  # At least the current frame
    
    def test_backtrace_first_frame_is_current_pc(self):
        """Test first frame has current PC."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        bt = unwinder.backtrace()
        
        assert bt[0].pc == 0x40001000  # The mocked PC value
    
    def test_backtrace_with_max_frames(self):
        """Test backtrace respects max_frames parameter."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        bt = unwinder.backtrace(max_frames=5)
        
        assert len(bt) <= 5
    
    def test_backtrace_from_specific_context(self):
        """Test backtrace_from with specific context."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        bt = unwinder.backtrace_from(
            pc=0x50001000,
            sp=0x7fff2000,
            fp=0x7fff2100,
            lr=0x50002000
        )
        
        assert bt[0].pc == 0x50001000
    
    def test_backtrace_from_adds_lr_on_error(self):
        """Test LR is added as second frame when _unwind_fp raises (not catches internally)."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=True)
        
        # Make the unwinder's _unwind_fp method raise an exception
        unwinder = StackUnwinder(emulator)
        original_unwind_fp = unwinder._unwind_fp
        def mock_unwind_fp(bt, fp, max_frames):
            raise Exception("Simulated unwinding error")
        unwinder._unwind_fp = mock_unwind_fp
        
        bt = unwinder.backtrace_from(
            pc=0x50001000,
            sp=0x7fff2000,
            fp=0x7fff2100,
            lr=0x50002000
        )
        
        # Should have LR as second frame since FP unwinding raised exception
        assert len(bt) >= 2
        assert bt[1].pc == 0x50002000
        assert bt.error != ""  # Error should be set
    
    def test_backtrace_truncated_when_max_reached(self):
        """Test backtrace is marked truncated when max frames reached."""
        emulator = create_mock_emulator()
        
        # Create a chain of valid FPs
        fp_chain = [0x7fff0100, 0x7fff0200, 0x7fff0300, 0x7fff0400, 0x7fff0500, 0]
        call_count = [0]
        
        def mock_mem_read(addr, size):
            idx = call_count[0] // 2  # Each frame reads FP and LR
            call_count[0] += 1
            if idx < len(fp_chain) - 1:
                if call_count[0] % 2 == 1:  # FP read
                    return struct.pack('<Q', fp_chain[idx + 1])
                else:  # LR read
                    return struct.pack('<Q', 0x40001000 + idx * 0x100)
            return struct.pack('<Q', 0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        bt = unwinder.backtrace(max_frames=3)
        
        assert bt.truncated


# =============================================================================
# FP-based Unwinding Tests
# =============================================================================

class TestStackUnwinderFPUnwinding:
    """Tests for FP-based stack unwinding."""
    
    def test_unwind_fp_64bit(self):
        """Test FP unwinding on 64-bit."""
        emulator = create_mock_emulator(is_64bit=True)
        
        # Simulate FP chain: FP -> saved_FP, FP+8 -> saved_LR
        def mock_mem_read(addr, size):
            if addr == 0x7fff0100:  # First FP
                return struct.pack('<Q', 0x7fff0200)  # saved FP
            elif addr == 0x7fff0108:  # First LR
                return struct.pack('<Q', 0x40002000)  # saved LR
            elif addr == 0x7fff0200:  # Second FP
                return struct.pack('<Q', 0)  # End of chain
            return struct.pack('<Q', 0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100))
        
        unwinder._unwind_fp(bt, 0x7fff0100, 10)
        
        assert len(bt) >= 2
    
    def test_unwind_fp_32bit(self):
        """Test FP unwinding on 32-bit."""
        emulator = create_mock_emulator(is_64bit=False)
        
        # Simulate FP chain: FP -> saved_FP, FP+4 -> saved_LR
        def mock_mem_read(addr, size):
            if addr == 0x7fff0100:  # First FP
                return struct.pack('<I', 0x7fff0200)  # saved FP
            elif addr == 0x7fff0104:  # First LR
                return struct.pack('<I', 0x40002000)  # saved LR
            elif addr == 0x7fff0200:  # Second FP
                return struct.pack('<I', 0)  # End of chain
            return struct.pack('<I', 0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100))
        
        unwinder._unwind_fp(bt, 0x7fff0100, 10)
        
        assert len(bt) >= 2
    
    def test_unwind_fp_stops_on_invalid_address(self):
        """Test FP unwinding stops on invalid address."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100))
        
        unwinder._unwind_fp(bt, 0x7fff0100, 10)
        
        # Should stop immediately since address is invalid
        assert len(bt) == 1
    
    def test_unwind_fp_stops_on_zero_fp(self):
        """Test FP unwinding stops when saved FP is zero."""
        emulator = create_mock_emulator()
        
        def mock_mem_read(addr, size):
            return struct.pack('<Q', 0)  # Always return 0
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100))
        
        unwinder._unwind_fp(bt, 0x7fff0100, 10)
        
        assert len(bt) == 1
    
    def test_unwind_fp_stops_on_decreasing_fp(self):
        """Test FP unwinding stops when FP decreases (invalid chain)."""
        emulator = create_mock_emulator()
        
        def mock_mem_read(addr, size):
            if addr == 0x7fff0100:  # First FP
                return struct.pack('<Q', 0x7fff0050)  # Decreasing FP - invalid
            elif addr == 0x7fff0108:
                return struct.pack('<Q', 0x40002000)
            return struct.pack('<Q', 0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100))
        
        unwinder._unwind_fp(bt, 0x7fff0100, 10)
        
        # Should stop since FP is decreasing
        assert len(bt) == 1
    
    def test_unwind_fp_handles_read_exception(self):
        """Test FP unwinding handles memory read exception."""
        emulator = create_mock_emulator()
        emulator._uc.mem_read = Mock(side_effect=Exception("Memory error"))
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100))
        
        unwinder._unwind_fp(bt, 0x7fff0100, 10)
        
        # Should stop gracefully
        assert len(bt) == 1


# =============================================================================
# Stack Scan Unwinding Tests
# =============================================================================

class TestStackUnwinderScanUnwinding:
    """Tests for stack scan unwinding."""
    
    def test_unwind_scan_finds_code_addresses(self):
        """Test stack scanning finds valid code addresses."""
        emulator = create_mock_emulator()
        
        # Mock library manager to validate code addresses
        lib_manager = Mock()
        lib_manager.linker = Mock()
        lib_manager.linker.get_library_at = Mock(return_value=Mock(name="lib.so"))
        
        def mock_mem_read(addr, size):
            # Return a code address at offset 0x10
            if addr == 0x7fff0010:
                return struct.pack('<Q', 0x40003000)
            return struct.pack('<Q', 0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator, library_manager=lib_manager)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0))
        
        unwinder._unwind_scan(bt, 0x7fff0000, 10)
        
        # Should find the code address
        assert any(f.pc == 0x40003000 for f in bt.frames)
    
    def test_unwind_scan_avoids_duplicates(self):
        """Test stack scanning avoids duplicate addresses."""
        emulator = create_mock_emulator()
        
        lib_manager = Mock()
        lib_manager.linker = Mock()
        lib_manager.linker.get_library_at = Mock(return_value=Mock(name="lib.so"))
        
        def mock_mem_read(addr, size):
            # Return same code address at multiple offsets
            return struct.pack('<Q', 0x40001000)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator, library_manager=lib_manager)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0))
        
        unwinder._unwind_scan(bt, 0x7fff0000, 10)
        
        # Should not have duplicate 0x40001000
        pcs = [f.pc for f in bt.frames]
        assert pcs.count(0x40001000) == 1
    
    def test_unwind_scan_respects_max_frames(self):
        """Test stack scanning respects max frames."""
        emulator = create_mock_emulator()
        
        lib_manager = Mock()
        lib_manager.linker = Mock()
        lib_manager.linker.get_library_at = Mock(return_value=Mock(name="lib.so"))
        
        addr_counter = [0]
        def mock_mem_read(addr, size):
            addr_counter[0] += 1
            return struct.pack('<Q', 0x40000000 + addr_counter[0] * 0x100)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator, library_manager=lib_manager)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0))
        
        unwinder._unwind_scan(bt, 0x7fff0000, 3)
        
        assert len(bt) <= 3
    
    def test_unwind_scan_handles_exception(self):
        """Test stack scanning handles memory exception."""
        emulator = create_mock_emulator()
        emulator._uc.mem_read = Mock(side_effect=Exception("Memory error"))
        
        unwinder = StackUnwinder(emulator)
        bt = Backtrace()
        bt.frames.append(StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0))
        
        # Should not raise
        unwinder._unwind_scan(bt, 0x7fff0000, 10)


# =============================================================================
# Frame Creation Tests
# =============================================================================

class TestStackUnwinderCreateFrame:
    """Tests for frame creation with symbol resolution."""
    
    def test_create_frame_basic(self):
        """Test basic frame creation."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        frame = unwinder._create_frame(0, 0x40001000, 0x7fff0000, 0x7fff0100)
        
        assert frame.index == 0
        assert frame.pc == 0x40001000
        assert frame.sp == 0x7fff0000
        assert frame.fp == 0x7fff0100
    
    def test_create_frame_with_symbol(self):
        """Test frame creation with symbol resolution."""
        emulator = create_mock_emulator()
        
        symbols = Mock()
        sym = Mock()
        sym.display_name = "test_function"
        sym.address = 0x40001000
        sym.library = "libtest.so"
        symbols.find_containing = Mock(return_value=sym)
        
        unwinder = StackUnwinder(emulator, symbol_table=symbols)
        frame = unwinder._create_frame(0, 0x40001010, 0x7fff0000, 0x7fff0100)
        
        assert frame.symbol_name == "test_function"
        assert frame.symbol_offset == 0x10
        assert frame.library_name == "libtest.so"
    
    def test_create_frame_no_symbol(self):
        """Test frame creation when no symbol found."""
        emulator = create_mock_emulator()
        
        symbols = Mock()
        symbols.find_containing = Mock(return_value=None)
        
        unwinder = StackUnwinder(emulator, symbol_table=symbols)
        frame = unwinder._create_frame(0, 0x40001000, 0x7fff0000, 0x7fff0100)
        
        assert frame.symbol_name == ""
    
    def test_create_frame_library_from_manager(self):
        """Test frame gets library name from library manager."""
        emulator = create_mock_emulator()
        
        lib_manager = Mock()
        lib_manager.linker = Mock()
        lib_mock = Mock()
        lib_mock.name = "libnative.so"
        lib_manager.linker.get_library_at = Mock(return_value=lib_mock)
        
        unwinder = StackUnwinder(emulator, library_manager=lib_manager)
        frame = unwinder._create_frame(0, 0x40001000, 0x7fff0000, 0x7fff0100)
        
        assert frame.library_name == "libnative.so"


# =============================================================================
# Address Validation Tests
# =============================================================================

class TestStackUnwinderValidation:
    """Tests for address validation."""
    
    def test_is_valid_address_null(self):
        """Test null address is invalid."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        assert not unwinder._is_valid_address(0)
    
    def test_is_valid_address_mapped(self):
        """Test mapped address is valid."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=True)
        
        unwinder = StackUnwinder(emulator)
        assert unwinder._is_valid_address(0x40001000)
    
    def test_is_valid_address_unmapped(self):
        """Test unmapped address is invalid."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        assert not unwinder._is_valid_address(0x40001000)
    
    def test_is_valid_address_validation_disabled(self):
        """Test address is valid when validation disabled."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        unwinder.validate_addresses = False
        
        assert unwinder._is_valid_address(0x40001000)
    
    def test_is_code_address_null(self):
        """Test null is not a code address."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        assert not unwinder._is_code_address(0)
    
    def test_is_code_address_unaligned_64bit(self):
        """Test unaligned address is not code on 64-bit."""
        emulator = create_mock_emulator(is_64bit=True)
        
        unwinder = StackUnwinder(emulator)
        assert not unwinder._is_code_address(0x40001001)  # Not 4-byte aligned
    
    def test_is_code_address_in_library(self):
        """Test address in library is code."""
        emulator = create_mock_emulator()
        
        lib_manager = Mock()
        lib_manager.linker = Mock()
        lib_manager.linker.get_library_at = Mock(return_value=Mock(name="lib.so"))
        
        unwinder = StackUnwinder(emulator, library_manager=lib_manager)
        assert unwinder._is_code_address(0x40001000)
    
    def test_is_code_address_mapped_no_library(self):
        """Test mapped address without library is code."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=True)
        
        unwinder = StackUnwinder(emulator)
        assert unwinder._is_code_address(0x40001000)
    
    def test_is_code_address_not_mapped(self):
        """Test unmapped address is not code."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        assert not unwinder._is_code_address(0x40001000)


# =============================================================================
# Pointer Reading Tests
# =============================================================================

class TestStackUnwinderReadPtr:
    """Tests for pointer reading."""
    
    def test_read_ptr_64bit(self):
        """Test reading 64-bit pointer."""
        emulator = create_mock_emulator(is_64bit=True)
        emulator._uc.mem_read = Mock(return_value=struct.pack('<Q', 0x123456789ABCDEF0))
        
        unwinder = StackUnwinder(emulator)
        value = unwinder._read_ptr(0x7fff0000)
        
        assert value == 0x123456789ABCDEF0
        emulator._uc.mem_read.assert_called_with(0x7fff0000, 8)
    
    def test_read_ptr_32bit(self):
        """Test reading 32-bit pointer."""
        emulator = create_mock_emulator(is_64bit=False)
        emulator._uc.mem_read = Mock(return_value=struct.pack('<I', 0x12345678))
        
        unwinder = StackUnwinder(emulator)
        value = unwinder._read_ptr(0x7fff0000)
        
        assert value == 0x12345678
        emulator._uc.mem_read.assert_called_with(0x7fff0000, 4)


# =============================================================================
# Crash Analysis Tests
# =============================================================================

class TestStackUnwinderCrashAnalysis:
    """Tests for crash analysis."""
    
    def test_analyze_crash_basic(self):
        """Test basic crash analysis."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(pc=0x40001000)
        
        assert analysis['pc'] == 0x40001000
        assert 'backtrace' in analysis
        assert 'registers' in analysis
    
    def test_analyze_crash_sigsegv_null(self):
        """Test SIGSEGV analysis with NULL pointer."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            fault_addr=0,
            signal=11  # SIGSEGV
        )
        
        assert analysis['crash_type'] == 'segmentation_fault'
        assert 'NULL pointer dereference' in analysis['causes']
    
    def test_analyze_crash_sigsegv_low_address(self):
        """Test SIGSEGV analysis with low address."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            fault_addr=0x100,
            signal=11
        )
        
        assert 'Low address access' in analysis['causes'][0]
    
    def test_analyze_crash_sigsegv_unmapped(self):
        """Test SIGSEGV analysis with unmapped address."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            fault_addr=0x50000000,
            signal=11
        )
        
        assert 'Access to unmapped memory' in analysis['causes']
    
    def test_analyze_crash_sigsegv_protection(self):
        """Test SIGSEGV analysis with protection violation."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=True)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            fault_addr=0x50000000,
            signal=11
        )
        
        assert 'Memory protection violation' in analysis['causes']
    
    def test_analyze_crash_sigbus(self):
        """Test SIGBUS analysis."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            signal=7  # SIGBUS
        )
        
        assert analysis['crash_type'] == 'bus_error'
    
    def test_analyze_crash_sigill_invalid_addr(self):
        """Test SIGILL analysis with invalid PC."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            signal=4  # SIGILL
        )
        
        assert analysis['crash_type'] == 'illegal_instruction'
        assert 'Jump to invalid address' in analysis['causes']
    
    def test_analyze_crash_sigill_bad_encoding(self):
        """Test SIGILL analysis with bad instruction encoding."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=True)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            signal=4
        )
        
        assert 'Invalid instruction encoding' in analysis['causes']
    
    def test_analyze_crash_sigabrt(self):
        """Test SIGABRT analysis."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            signal=6  # SIGABRT
        )
        
        assert analysis['crash_type'] == 'abort'
        assert 'Explicit abort() call' in analysis['causes']
    
    def test_analyze_crash_sigfpe(self):
        """Test SIGFPE analysis."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(
            pc=0x40001000,
            signal=8  # SIGFPE
        )
        
        assert analysis['crash_type'] == 'floating_point_exception'
    
    def test_analyze_crash_registers_64bit(self):
        """Test crash analysis includes 64-bit registers."""
        emulator = create_mock_emulator(is_64bit=True)
        emulator.memory.is_mapped = Mock(return_value=False)
        
        # Mock register values
        regs = {'pc': 0x40001000, 'sp': 0x7fff0000}
        for i in range(31):
            regs[f'x{i}'] = i * 0x100
        emulator.get_register = Mock(side_effect=lambda r: regs.get(r, 0))
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(pc=0x40001000)
        
        assert 'x0' in analysis['registers']
        assert 'x30' in analysis['registers']
    
    def test_analyze_crash_registers_32bit(self):
        """Test crash analysis includes 32-bit registers."""
        emulator = create_mock_emulator(is_64bit=False)
        emulator.memory.is_mapped = Mock(return_value=False)
        
        regs = {'pc': 0x40001000, 'sp': 0x7fff0000}
        for i in range(16):
            regs[f'r{i}'] = i * 0x100
        emulator.get_register = Mock(side_effect=lambda r: regs.get(r, 0))
        
        unwinder = StackUnwinder(emulator)
        analysis = unwinder.analyze_crash(pc=0x40001000)
        
        assert 'r0' in analysis['registers']
        assert 'r15' in analysis['registers']


# =============================================================================
# Pattern Checking Tests
# =============================================================================

class TestStackUnwinderPatternChecking:
    """Tests for crash pattern checking."""
    
    def test_check_patterns_stack_overflow(self):
        """Test detection of stack overflow."""
        emulator = create_mock_emulator()
        emulator.memory.is_mapped = Mock(return_value=False)
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': Backtrace(frames=[
                StackFrame(index=0, pc=0x40001000, sp=0x1000, fp=0)
            ]),
            'registers': {'sp': 0x1000},  # Very low SP
            'causes': []
        }
        
        unwinder._check_patterns(analysis)
        
        assert 'Possible stack overflow' in analysis['causes']
    
    def test_check_patterns_deadbeef(self):
        """Test detection of DEADBEEF freed memory marker."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': Backtrace(frames=[
                StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0)
            ]),
            'registers': {'sp': 0x7fff0000},
            'fault_address': 0xDEADBEEF,
            'causes': []
        }
        
        unwinder._check_patterns(analysis)
        
        assert any('DEADBEEF' in cause for cause in analysis['causes'])
    
    def test_check_patterns_feedface(self):
        """Test detection of FEEDFACE freed memory marker."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': Backtrace(frames=[
                StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0)
            ]),
            'registers': {'sp': 0x7fff0000},
            'fault_address': 0xFEEDFACE,
            'causes': []
        }
        
        unwinder._check_patterns(analysis)
        
        assert any('FEEDFACE' in cause for cause in analysis['causes'])
    
    def test_check_patterns_abababab(self):
        """Test detection of uninitialized memory marker."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': Backtrace(frames=[
                StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0)
            ]),
            'registers': {'sp': 0x7fff0000},
            'fault_address': 0xABABABAB,
            'causes': []
        }
        
        unwinder._check_patterns(analysis)
        
        assert any('ABABABAB' in cause for cause in analysis['causes'])
    
    def test_check_patterns_dangerous_function(self):
        """Test detection of crash in dangerous function."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': Backtrace(frames=[
                StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0,
                          symbol_name="free")
            ]),
            'registers': {'sp': 0x7fff0000},
            'causes': []
        }
        
        unwinder._check_patterns(analysis)
        
        assert any('memory function' in cause for cause in analysis['causes'])
    
    def test_check_patterns_no_backtrace(self):
        """Test pattern checking with no backtrace."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': None,
            'causes': []
        }
        
        # Should not raise
        unwinder._check_patterns(analysis)
    
    def test_check_patterns_empty_frames(self):
        """Test pattern checking with empty frames."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'backtrace': Backtrace(frames=[]),
            'causes': []
        }
        
        # Should not raise
        unwinder._check_patterns(analysis)


# =============================================================================
# Print Crash Analysis Tests
# =============================================================================

class TestStackUnwinderPrintCrashAnalysis:
    """Tests for print_crash_analysis."""
    
    def test_print_crash_analysis_basic(self, capsys):
        """Test printing basic crash analysis."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'crash_type': 'segmentation_fault',
            'pc': 0x40001000,
            'fault_address': 0,
            'causes': ['NULL pointer dereference'],
            'registers': {'x0': 0, 'sp': 0x7fff0000},
            'backtrace': Backtrace()
        }
        
        unwinder.print_crash_analysis(analysis)
        
        captured = capsys.readouterr()
        assert "Crash Analysis" in captured.out
        assert "segmentation_fault" in captured.out
        assert "0x40001000" in captured.out
    
    def test_print_crash_analysis_with_fault_addr(self, capsys):
        """Test printing crash analysis with fault address."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'crash_type': 'segmentation_fault',
            'pc': 0x40001000,
            'fault_address': 0xDEADBEEF,
            'causes': [],
            'registers': {},
            'backtrace': Backtrace()
        }
        
        unwinder.print_crash_analysis(analysis)
        
        captured = capsys.readouterr()
        assert "Fault Address" in captured.out
        assert "deadbeef" in captured.out.lower()
    
    def test_print_crash_analysis_with_causes(self, capsys):
        """Test printing crash analysis with causes."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        analysis = {
            'crash_type': 'test',
            'pc': 0x40001000,
            'fault_address': 0,
            'causes': ['Cause 1', 'Cause 2'],
            'registers': {},
            'backtrace': Backtrace()
        }
        
        unwinder.print_crash_analysis(analysis)
        
        captured = capsys.readouterr()
        assert "Cause 1" in captured.out
        assert "Cause 2" in captured.out


# =============================================================================
# Utility Function Tests
# =============================================================================

class TestStackUnwinderUtilities:
    """Tests for utility functions."""
    
    def test_get_frame_locals_with_fp(self):
        """Test getting frame locals with valid FP."""
        emulator = create_mock_emulator()
        
        def mock_mem_read(addr, size):
            return struct.pack('<Q', addr)  # Return address as value
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        frame = StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100)
        
        locals_dict = unwinder.get_frame_locals(frame)
        
        assert len(locals_dict) > 0
        assert 'slot_0' in locals_dict
    
    def test_get_frame_locals_no_fp(self):
        """Test getting frame locals without FP."""
        emulator = create_mock_emulator()
        
        unwinder = StackUnwinder(emulator)
        frame = StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0)
        
        locals_dict = unwinder.get_frame_locals(frame)
        
        assert locals_dict == {}
    
    def test_get_frame_locals_handles_exception(self):
        """Test getting frame locals handles read exception."""
        emulator = create_mock_emulator()
        emulator._uc.mem_read = Mock(side_effect=Exception("Memory error"))
        
        unwinder = StackUnwinder(emulator)
        frame = StackFrame(index=0, pc=0x40001000, sp=0x7fff0000, fp=0x7fff0100)
        
        # Should not raise
        locals_dict = unwinder.get_frame_locals(frame)
        assert isinstance(locals_dict, dict)
    
    def test_dump_stack_basic(self, capsys):
        """Test basic stack dump."""
        emulator = create_mock_emulator()
        
        def mock_mem_read(addr, size):
            return struct.pack('<Q', 0x123456789ABCDEF0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        unwinder.dump_stack(sp=0x7fff0000, size=0x20)
        
        captured = capsys.readouterr()
        assert "Stack dump" in captured.out
        assert "0x7fff0000" in captured.out
    
    def test_dump_stack_uses_current_sp(self, capsys):
        """Test stack dump uses current SP when not specified."""
        emulator = create_mock_emulator()
        
        def mock_mem_read(addr, size):
            return struct.pack('<Q', 0)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        unwinder.dump_stack(size=0x20)
        
        captured = capsys.readouterr()
        # Should use SP from emulator (0x7fff0000)
        assert "0x7fff0000" in captured.out
    
    def test_dump_stack_handles_exception(self, capsys):
        """Test stack dump handles read exception."""
        emulator = create_mock_emulator()
        emulator._uc.mem_read = Mock(side_effect=Exception("Memory error"))
        
        unwinder = StackUnwinder(emulator)
        unwinder.dump_stack(sp=0x7fff0000, size=0x20)
        
        captured = capsys.readouterr()
        assert "????????" in captured.out
    
    def test_dump_stack_32bit(self, capsys):
        """Test stack dump for 32-bit."""
        emulator = create_mock_emulator(is_64bit=False)
        
        def mock_mem_read(addr, size):
            return struct.pack('<I', 0x12345678)
        
        emulator._uc.mem_read = Mock(side_effect=mock_mem_read)
        
        unwinder = StackUnwinder(emulator)
        unwinder.dump_stack(sp=0x7fff0000, size=0x10)
        
        captured = capsys.readouterr()
        assert "0x12345678" in captured.out


# =============================================================================
# Register Name Tests
# =============================================================================

class TestStackUnwinderRegisterNames:
    """Tests for register name handling."""
    
    def test_register_names_32bit(self):
        """Test 32-bit register names."""
        emulator = create_mock_emulator(is_64bit=False)
        
        unwinder = StackUnwinder(emulator)
        
        assert unwinder.fp_reg == 'r11'
        assert unwinder.lr_reg == 'lr'
        assert unwinder.sp_reg == 'sp'


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
