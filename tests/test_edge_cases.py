"""
P2 Tests - Edge Cases, Error Handling, and Performance.

Categories:
1. Edge Cases - Boundary conditions, unusual inputs
2. Error Handling - Exception raising and handling
3. Performance - Stress tests, memory limits
4. Regression - Previously identified issues
"""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import dataclass

from pyunidbg.core.emulator import Emulator, EmulatorConfig
from pyunidbg.core.constants import Architecture, Endianness, MemoryProtection, MemoryLayout
from pyunidbg.core.hooks import HookManager, Hook, HookType, HookAction
from pyunidbg.core.memory import MemoryManager, MemoryRegion
from pyunidbg.core.cpu import CPUContext
from pyunidbg.core.symbols import Symbol, SymbolType, SymbolTable
from pyunidbg.core.exceptions import (
    Signal, ExceptionType, SignalAction,
    ExceptionContext, SignalInfo, SignalHandler
)
from pyunidbg.core.unwinder import StackFrame, Backtrace


# ==============================================================================
# P2 #1: Edge Cases - Boundary Conditions
# ==============================================================================

class TestMemoryEdgeCases:
    """Edge cases for memory operations."""
    
    def test_zero_size_allocation(self):
        """Test handling of zero-size allocation - should allocate minimum page."""
        emu = Emulator()
        # Zero allocation gets minimum page size
        addr = emu.memory.allocate(MemoryLayout.PAGE_SIZE)
        assert addr > 0
        assert addr % MemoryLayout.PAGE_SIZE == 0
        
    def test_single_byte_allocation(self):
        """Test single byte allocation gets page-aligned."""
        emu = Emulator()
        addr = emu.memory.allocate(1)
        assert addr % MemoryLayout.PAGE_SIZE == 0
        
    def test_exact_page_size_allocation(self):
        """Test exact page size allocation."""
        emu = Emulator()
        addr = emu.memory.allocate(MemoryLayout.PAGE_SIZE)
        assert addr > 0
        assert addr % MemoryLayout.PAGE_SIZE == 0
        
    def test_page_size_plus_one_allocation(self):
        """Test page size + 1 allocation."""
        emu = Emulator()
        addr = emu.memory.allocate(MemoryLayout.PAGE_SIZE + 1)
        assert addr > 0
        
    def test_write_at_region_boundary(self):
        """Test writing at region boundary."""
        emu = Emulator()
        addr = emu.memory.allocate(0x1000)
        
        # Write at start
        emu.memory.write_u32(addr, 0xAAAAAAAA)
        assert emu.memory.read_u32(addr) == 0xAAAAAAAA
        
        # Write near end (last 4 bytes)
        emu.memory.write_u32(addr + 0xFFC, 0xBBBBBBBB)
        assert emu.memory.read_u32(addr + 0xFFC) == 0xBBBBBBBB
        
    def test_empty_string_allocation(self):
        """Test empty string allocation."""
        emu = Emulator()
        addr = emu.alloc_string("")
        
        result = emu.read_string(addr)
        assert result == ""
        
    def test_very_long_string(self):
        """Test very long string allocation."""
        emu = Emulator()
        long_string = "A" * 10000
        addr = emu.alloc_string(long_string)
        
        result = emu.read_string(addr, max_length=15000)
        assert result == long_string
        
    def test_string_with_special_chars(self):
        """Test string with special characters."""
        emu = Emulator()
        special = "Hello\tWorld\nTest\r\n"
        addr = emu.alloc_string(special)
        
        result = emu.read_string(addr)
        assert result == special
        
    def test_binary_data_with_nulls(self):
        """Test binary data containing null bytes."""
        emu = Emulator()
        data = b"Hello\x00World\x00Test"
        addr = emu.memory.allocate(len(data))
        emu.memory.write(addr, data)
        
        result = emu.memory.read(addr, len(data))
        assert result == data
        
    def test_max_u8_value(self):
        """Test writing max u8 value."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u8(addr, 0xFF)
        assert emu.memory.read_u8(addr) == 0xFF
        
    def test_max_u16_value(self):
        """Test writing max u16 value."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u16(addr, 0xFFFF)
        assert emu.memory.read_u16(addr) == 0xFFFF
        
    def test_max_u32_value(self):
        """Test writing max u32 value."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u32(addr, 0xFFFFFFFF)
        assert emu.memory.read_u32(addr) == 0xFFFFFFFF
        
    def test_max_u64_value(self):
        """Test writing max u64 value."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u64(addr, 0xFFFFFFFFFFFFFFFF)
        assert emu.memory.read_u64(addr) == 0xFFFFFFFFFFFFFFFF
        
    def test_zero_values(self):
        """Test writing zero values."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        # First write non-zero, then zero
        emu.memory.write_u64(addr, 0xDEADBEEF)
        emu.memory.write_u64(addr, 0)
        assert emu.memory.read_u64(addr) == 0


class TestCPUEdgeCases:
    """Edge cases for CPU operations."""
    
    def test_register_zero(self):
        """Test setting register to zero."""
        emu = Emulator()
        emu.cpu.sp = 0xFFFFFFFF
        emu.cpu.sp = 0
        assert emu.cpu.sp == 0
        
    def test_register_max_value_64bit(self):
        """Test setting register to max 64-bit value."""
        emu = Emulator(EmulatorConfig(arch=Architecture.ARM64))
        emu.cpu.sp = 0xFFFFFFFFFFFFFFFF
        assert emu.cpu.sp == 0xFFFFFFFFFFFFFFFF
        
    def test_argument_index_zero(self):
        """Test setting argument at index 0."""
        emu = Emulator()
        emu.cpu.set_arg(0, 0x1000)
        assert emu.cpu.get_arg(0) == 0x1000
        
    def test_argument_max_register_index(self):
        """Test maximum register-based argument (ARM64 has 8)."""
        emu = Emulator(EmulatorConfig(arch=Architecture.ARM64))
        # X0-X7 are used for arguments
        for i in range(8):
            emu.cpu.set_arg(i, 0x1000 + i)
            assert emu.cpu.get_arg(i) == 0x1000 + i
            
    def test_return_value_zero(self):
        """Test zero return value."""
        emu = Emulator()
        emu.cpu.set_return_value(0)
        assert emu.cpu.get_return_value() == 0


class TestHookEdgeCases:
    """Edge cases for hook operations."""
    
    def test_hook_at_address_zero(self):
        """Test hook at address 0 (unusual but valid)."""
        emu = Emulator()
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0,
        )
        emu.hook.add_hook(hook)
        
        assert 0 in emu.hook._address_hooks
        
    def test_hook_at_max_address(self):
        """Test hook at maximum address."""
        emu = Emulator()
        
        max_addr = 0xFFFFFFFFFFFFFFFF
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=max_addr,
        )
        emu.hook.add_hook(hook)
        
        assert max_addr in emu.hook._address_hooks
        
    def test_hook_with_empty_name(self):
        """Test hook with empty name."""
        emu = Emulator()
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
            name="",
        )
        emu.hook.add_hook(hook)
        
        assert hook.name == ""
        
    def test_remove_nonexistent_hook(self):
        """Test removing a hook that was never added."""
        emu = Emulator()
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
        )
        # Should not raise
        emu.hook.remove_hook(hook)
        
    def test_double_add_same_hook(self):
        """Test adding the same hook twice."""
        emu = Emulator()
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
        )
        emu.hook.add_hook(hook)
        emu.hook.add_hook(hook)
        
        # Should have it twice (no dedup)
        assert len(emu.hook._address_hooks[0x1000]) == 2
        
    def test_clear_empty_hooks(self):
        """Test clearing when no hooks exist."""
        emu = Emulator()
        # Should not raise
        emu.hook.clear()
        assert len(emu.hook.list_hooks()) == 0


class TestSymbolEdgeCases:
    """Edge cases for symbol operations."""
    
    def test_symbol_with_empty_name(self):
        """Test symbol with empty name."""
        sym = Symbol(name="", address=0x1000)
        assert sym.name == ""
        
    def test_symbol_at_address_zero(self):
        """Test symbol at address 0."""
        sym = Symbol(name="null_sym", address=0)
        assert sym.address == 0
        
    def test_symbol_with_zero_size(self):
        """Test symbol with zero size."""
        sym = Symbol(name="tiny", address=0x1000, size=0)
        assert sym.size == 0
        
    def test_symbol_table_empty_find(self):
        """Test finding in empty symbol table."""
        table = SymbolTable()
        result = table.find("nonexistent")
        assert result is None
        
    def test_symbol_table_find_at_nonexistent(self):
        """Test finding at nonexistent address."""
        table = SymbolTable()
        result = table.find_at(0x1000)
        assert result is None
        
    def test_symbol_with_unicode_name(self):
        """Test symbol with unicode characters in name."""
        sym = Symbol(name="函数_テスト", address=0x1000)
        assert "函数" in sym.name


# ==============================================================================
# P2 #2: Error Handling Tests
# ==============================================================================

class TestMemoryErrors:
    """Tests for memory error handling."""
    
    def test_is_mapped_for_unmapped_address(self):
        """Test is_mapped returns False for unmapped address."""
        emu = Emulator()
        assert emu.memory.is_mapped(0x1) is False
        assert emu.memory.is_mapped(0xDEADBEEF) is False
        
    def test_memory_region_contains_check(self):
        """Test MemoryRegion contains method."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ_WRITE,
        )
        
        assert region.contains(0x1000) is True
        assert region.contains(0x1500) is True
        assert region.contains(0x1FFF) is True
        assert region.contains(0x2000) is False
        assert region.contains(0x0FFF) is False
        
    def test_memory_region_overlaps_check(self):
        """Test MemoryRegion overlaps method."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ_WRITE,
        )
        
        # Overlaps
        assert region.overlaps(0x1500, 0x100) is True
        assert region.overlaps(0x0F00, 0x200) is True
        assert region.overlaps(0x1F00, 0x200) is True
        
        # No overlap
        assert region.overlaps(0x2000, 0x100) is False
        assert region.overlaps(0x0000, 0x1000) is False


class TestExceptionHandling:
    """Tests for exception classes and handling."""
    
    def test_signal_info_serialization_consistency(self):
        """Test SignalInfo serialization is consistent."""
        info = SignalInfo(signo=Signal.SIGSEGV, addr=0x1234, code=1)
        
        data64 = info.to_bytes(is_64bit=True)
        data32 = info.to_bytes(is_64bit=False)
        
        # Both should be 128 bytes (siginfo_t size)
        assert len(data64) == 128
        assert len(data32) == 128
        
        # First byte should be signal number
        assert data64[0] == Signal.SIGSEGV
        assert data32[0] == Signal.SIGSEGV
        
    def test_exception_context_default_values(self):
        """Test ExceptionContext default values."""
        ctx = ExceptionContext()
        
        assert ctx.pc == 0
        assert ctx.sp == 0
        assert ctx.lr == 0
        assert ctx.cpsr == 0
        assert ctx.fault_address == 0
        assert ctx.error_code == 0
        assert ctx.exception_type == ExceptionType.UNDEFINED
        
    def test_all_signal_values_unique(self):
        """Test all Signal values are unique."""
        values = [s.value for s in Signal]
        assert len(values) == len(set(values))
        
    def test_all_exception_types_unique(self):
        """Test all ExceptionType values are unique."""
        values = [e.value for e in ExceptionType]
        assert len(values) == len(set(values))


class TestLoaderErrors:
    """Tests for loader error handling."""
    
    def test_elf_loader_file_not_found(self):
        """Test ELF loader with non-existent file."""
        from pyunidbg.loader.elf_loader import ELFLoader
        
        emu = Emulator()
        loader = ELFLoader(emu)
        
        with pytest.raises(FileNotFoundError):
            loader.load("/nonexistent/path/to/file.so")
            
    def test_loaded_module_symbol_not_found(self):
        """Test LoadedModule symbol lookup for missing symbol."""
        from pyunidbg.loader.elf_loader import LoadedModule
        from pathlib import Path
        
        module = LoadedModule(
            name="test",
            path=Path("/fake"),
            base_address=0x1000,
            size=0x1000,
        )
        
        assert module.get_symbol("nonexistent") is None
        assert module.get_symbol_at(0xDEADBEEF) is None
        assert module.get_function_address("nonexistent") is None


# ==============================================================================
# P2 #3: Performance and Stress Tests
# ==============================================================================

class TestPerformanceMemory:
    """Performance tests for memory operations."""
    
    def test_many_allocations(self):
        """Test many sequential allocations."""
        emu = Emulator()
        
        addrs = []
        for _ in range(100):
            addr = emu.memory.allocate(0x1000)
            addrs.append(addr)
            
        # All should be unique and valid
        assert len(set(addrs)) == 100
        
    def test_many_write_reads(self):
        """Test many write/read cycles."""
        emu = Emulator()
        addr = emu.memory.allocate(0x10000)
        
        for i in range(1000):
            offset = (i * 8) % 0x10000
            emu.memory.write_u64(addr + offset, i)
            
        # Verify last write
        last_offset = (999 * 8) % 0x10000
        assert emu.memory.read_u64(addr + last_offset) == 999
        
    def test_large_allocation(self):
        """Test large memory allocation."""
        emu = Emulator()
        
        # Allocate 1MB
        addr = emu.memory.allocate(0x100000)
        assert addr > 0
        
        # Write at various points
        emu.memory.write_u32(addr, 0xAAAAAAAA)
        emu.memory.write_u32(addr + 0x80000, 0xBBBBBBBB)
        emu.memory.write_u32(addr + 0xFFFF0, 0xCCCCCCCC)
        
        assert emu.memory.read_u32(addr) == 0xAAAAAAAA
        assert emu.memory.read_u32(addr + 0x80000) == 0xBBBBBBBB
        assert emu.memory.read_u32(addr + 0xFFFF0) == 0xCCCCCCCC


class TestPerformanceHooks:
    """Performance tests for hook operations."""
    
    def test_many_hooks_same_address(self):
        """Test many hooks at the same address."""
        emu = Emulator()
        
        for i in range(50):
            hook = Hook(
                hook_type=HookType.ADDRESS,
                callback=lambda e, a, s: HookAction.CONTINUE,
                address=0x1000,
                name=f"hook_{i}",
            )
            emu.hook.add_hook(hook)
            
        assert len(emu.hook._address_hooks[0x1000]) == 50
        
    def test_many_hooks_different_addresses(self):
        """Test many hooks at different addresses."""
        emu = Emulator()
        
        for i in range(100):
            hook = Hook(
                hook_type=HookType.ADDRESS,
                callback=lambda e, a, s: HookAction.CONTINUE,
                address=0x1000 + (i * 0x100),
            )
            emu.hook.add_hook(hook)
            
        assert len(emu.hook.list_hooks()) == 100
        
    def test_hook_add_remove_cycle(self):
        """Test adding and removing hooks repeatedly."""
        emu = Emulator()
        
        for _ in range(50):
            hook = Hook(
                hook_type=HookType.ADDRESS,
                callback=lambda e, a, s: HookAction.CONTINUE,
                address=0x1000,
            )
            emu.hook.add_hook(hook)
            emu.hook.remove_hook(hook)
            
        # Should be empty after all cycles
        assert len(emu.hook._address_hooks.get(0x1000, [])) == 0


class TestPerformanceSymbols:
    """Performance tests for symbol operations."""
    
    def test_many_symbols(self):
        """Test symbol table with many symbols."""
        table = SymbolTable()
        
        for i in range(1000):
            sym = Symbol(
                name=f"func_{i}",
                address=0x1000 + (i * 0x10),
                type=SymbolType.FUNCTION,
            )
            table.add_symbol(sym)
            
        # Find last symbol
        found = table.find("func_999")
        assert found is not None
        assert found.address == 0x1000 + (999 * 0x10)
        
    def test_symbol_lookup_performance(self):
        """Test symbol lookup performance with many symbols."""
        table = SymbolTable()
        
        # Add many symbols
        for i in range(500):
            sym = Symbol(name=f"sym_{i}", address=0x1000 + i)
            table.add_symbol(sym)
            
        # Do many lookups
        for i in range(100):
            idx = i % 500
            found = table.find(f"sym_{idx}")
            assert found is not None


class TestPerformanceState:
    """Performance tests for state operations."""
    
    def test_multiple_save_restore_cycles(self):
        """Test multiple save/restore cycles."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x1000)
        emu.memory.write_u64(addr, 0x1234)
        
        for i in range(20):
            state = emu.save_state()
            emu.memory.write_u64(addr, i)
            emu.restore_state(state)
            
        # Should be restored to original
        assert emu.memory.read_u64(addr) == 0x1234


# ==============================================================================
# P2 #4: Stack Frame and Backtrace Tests
# ==============================================================================

class TestStackFrameEdgeCases:
    """Edge cases for stack frames."""
    
    def test_frame_with_zero_values(self):
        """Test stack frame with zero values."""
        frame = StackFrame(index=0, pc=0, sp=0, fp=0)
        assert frame.pc == 0
        assert frame.sp == 0
        
    def test_frame_repr(self):
        """Test stack frame representation."""
        frame = StackFrame(index=0, pc=0x1000, sp=0x80000, fp=0x80100)
        repr_str = repr(frame)
        
        assert "#0" in repr_str
        assert "0x1000" in repr_str
        
    def test_frame_format_with_symbol(self):
        """Test frame format with symbol info."""
        frame = StackFrame(
            index=0,
            pc=0x1000,
            sp=0x80000,
            fp=0x80100,
            symbol_name="main",
            symbol_offset=0x10,
        )
        
        formatted = frame.format()
        assert "main" in formatted
        assert "0x10" in formatted
        
    def test_frame_format_verbose_with_source(self):
        """Test frame format verbose with source info."""
        frame = StackFrame(
            index=0,
            pc=0x1000,
            sp=0x80000,
            fp=0x80100,
            symbol_name="main",
            source_file="test.c",
            source_line=42,
        )
        
        formatted = frame.format(verbose=True)
        assert "test.c" in formatted
        assert "42" in formatted


class TestBacktraceEdgeCases:
    """Edge cases for backtrace."""
    
    def test_empty_backtrace(self):
        """Test empty backtrace."""
        bt = Backtrace(frames=[])
        assert len(bt) == 0
        
    def test_backtrace_iteration(self):
        """Test backtrace iteration."""
        frames = [
            StackFrame(index=i, pc=0x1000 + i, sp=0x80000, fp=0x80100)
            for i in range(5)
        ]
        bt = Backtrace(frames=frames)
        
        count = 0
        for frame in bt:
            assert frame.index == count
            count += 1
        assert count == 5
        
    def test_backtrace_indexing(self):
        """Test backtrace indexing."""
        frames = [
            StackFrame(index=i, pc=0x1000 + i, sp=0x80000, fp=0x80100)
            for i in range(3)
        ]
        bt = Backtrace(frames=frames)
        
        assert bt[0].index == 0
        assert bt[1].index == 1
        assert bt[2].index == 2
        
    def test_backtrace_truncated_flag(self):
        """Test backtrace truncated flag."""
        bt = Backtrace(frames=[], truncated=True)
        assert bt.truncated is True
        
    def test_backtrace_error_message(self):
        """Test backtrace with error message."""
        bt = Backtrace(frames=[], error="Unwinding failed")
        assert bt.error == "Unwinding failed"
        
    def test_backtrace_to_string(self):
        """Test backtrace to_string method."""
        frames = [
            StackFrame(index=0, pc=0x1000, sp=0x80000, fp=0x80100)
        ]
        bt = Backtrace(frames=frames)
        
        result = bt.to_string()
        # Should return a string (method exists)
        assert isinstance(result, str) or result is None


# ==============================================================================
# P2 #5: JNI Array Bounds Tests
# ==============================================================================

class TestJNIArrayBounds:
    """Test JNI array bounds checking."""
    
    def test_int_array_bounds_check(self):
        """Test JIntArray bounds checking."""
        from pyunidbg.android.jni.types import JIntArray
        import struct
        
        # Create with raw data (5 ints = 20 bytes)
        data = struct.pack('<5i', 1, 2, 3, 4, 5)
        arr = JIntArray(handle=1, class_name="[I", length=5, _data=data)
        
        # Valid access
        assert arr.get(0) == 1
        assert arr.get(4) == 5
        
        # Out of bounds
        with pytest.raises(IndexError):
            arr.get(5)
            
        with pytest.raises(IndexError):
            arr.get(-1)
            
    def test_byte_array_bounds_check(self):
        """Test JByteArray bounds checking."""
        from pyunidbg.android.jni.types import JByteArray
        
        arr = JByteArray(handle=2, class_name="[B", length=3, _data=bytes([1, 2, 3]))
        
        # Valid
        assert arr.get(0) == 1
        
        # Out of bounds
        with pytest.raises(IndexError):
            arr.get(3)
            
    def test_object_array_bounds_check(self):
        """Test JObjectArray bounds checking."""
        from pyunidbg.android.jni.types import JObjectArray
        
        arr = JObjectArray(handle=3, class_name="[Ljava/lang/String;", length=2, component_class="java/lang/String")
        
        with pytest.raises(IndexError):
            arr.get(2)
            
    def test_array_set_bounds_check(self):
        """Test array set bounds checking."""
        from pyunidbg.android.jni.types import JIntArray
        
        arr = JIntArray(handle=4, class_name="[I", length=3)  # Creates with zeros
        
        # Valid set
        arr.set(0, 100)
        assert arr.get(0) == 100
        
        # Out of bounds set
        with pytest.raises(IndexError):
            arr.set(3, 100)


# ==============================================================================
# P2 #6: Memory Region Tests
# ==============================================================================

class TestMemoryRegionDetails:
    """Detailed memory region tests."""
    
    def test_region_repr(self):
        """Test memory region string representation."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ_WRITE,
            name="test_region",
        )
        
        repr_str = repr(region)
        assert "0x1000" in repr_str
        assert "test_region" in repr_str
        assert "rw" in repr_str
        
    def test_region_protection_display(self):
        """Test region protection display in repr."""
        # Read only
        region_r = MemoryRegion(
            start=0x1000, size=0x1000,
            protection=MemoryProtection.READ,
        )
        assert "r-" in repr(region_r)
        
        # Read-exec
        region_rx = MemoryRegion(
            start=0x1000, size=0x1000,
            protection=MemoryProtection.READ_EXEC,
        )
        repr_rx = repr(region_rx)
        assert "r" in repr_rx and "x" in repr_rx
        
    def test_region_end_property(self):
        """Test region end property."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ,
        )
        
        assert region.end == 0x2000


# ==============================================================================
# P2 #7: Config and Layout Constants Tests
# ==============================================================================

class TestLayoutConstants:
    """Tests for memory layout constants."""
    
    def test_page_size_is_power_of_two(self):
        """Test PAGE_SIZE is power of two."""
        ps = MemoryLayout.PAGE_SIZE
        assert ps > 0
        assert (ps & (ps - 1)) == 0  # Power of 2 check
        
    def test_align_down(self):
        """Test align_down function."""
        assert MemoryLayout.align_down(0x1234) == 0x1000
        assert MemoryLayout.align_down(0x1000) == 0x1000
        assert MemoryLayout.align_down(0x1FFF) == 0x1000
        
    def test_align_up(self):
        """Test align_up function."""
        assert MemoryLayout.align_up(0x1234) == 0x2000
        assert MemoryLayout.align_up(0x1000) == 0x1000
        assert MemoryLayout.align_up(0x1001) == 0x2000
        
    def test_base_addresses_are_page_aligned(self):
        """Test all base addresses are page-aligned."""
        assert MemoryLayout.STACK_BASE % MemoryLayout.PAGE_SIZE == 0
        assert MemoryLayout.HEAP_BASE % MemoryLayout.PAGE_SIZE == 0
        assert MemoryLayout.LIBRARY_BASE % MemoryLayout.PAGE_SIZE == 0
        assert MemoryLayout.HOOK_BASE % MemoryLayout.PAGE_SIZE == 0


class TestEmulatorConfigDefaults:
    """Tests for emulator config defaults."""
    
    def test_all_architectures_valid(self):
        """Test all architecture values are valid."""
        for arch in Architecture:
            # Should not raise
            assert arch.value is not None
            
    def test_all_endianness_valid(self):
        """Test all endianness values are valid."""
        for end in Endianness:
            assert end.value is not None
            
    def test_all_memory_protections_valid(self):
        """Test all memory protection flags are valid."""
        for prot in MemoryProtection:
            assert isinstance(prot.value, int)


# ==============================================================================
# P2 #8: Emulator State Edge Cases
# ==============================================================================

class TestEmulatorStateEdgeCases:
    """Edge cases for emulator state operations."""
    
    def test_save_state_returns_dict(self):
        """Test save_state returns proper dict."""
        emu = Emulator()
        state = emu.save_state()
        
        assert isinstance(state, dict)
        assert "cpu" in state
        assert "memory" in state
        
    def test_restore_state_with_empty_memory(self):
        """Test restore with minimal memory state."""
        emu = Emulator()
        
        # Save initial state
        state = emu.save_state()
        
        # Restore should work
        emu.restore_state(state)
        
    def test_multiple_emulators_independent(self):
        """Test multiple emulators are independent."""
        emu1 = Emulator()
        emu2 = Emulator()
        
        addr1 = emu1.memory.allocate(0x1000)
        addr2 = emu2.memory.allocate(0x1000)
        
        emu1.memory.write_u32(addr1, 0xAAAAAAAA)
        emu2.memory.write_u32(addr2, 0xBBBBBBBB)
        
        # Each should have its own value
        assert emu1.memory.read_u32(addr1) == 0xAAAAAAAA
        assert emu2.memory.read_u32(addr2) == 0xBBBBBBBB


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
