"""
Comprehensive tests for core/emulator.py.

Additional tests for:
- ARCH_MAP constant
- EmulatorConfig dataclass
- Emulator creation and initialization
- Properties (arch, is_64bit, pointer_size)
- String operations
- Function call
- Execution (run, step, stop)
- Disassembly
- State save/restore
- Symbol operations
"""

import pytest
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from dataclasses import dataclass

from pyunidbg.core.emulator import (
    ARCH_MAP,
    EmulatorConfig,
    Emulator,
)
from pyunidbg.core.constants import Architecture, Endianness, MemoryLayout


# =============================================================================
# ARCH_MAP Tests
# =============================================================================

class TestArchMap:
    """Tests for ARCH_MAP constant."""
    
    def test_arm_in_map(self):
        """Test ARM is in ARCH_MAP."""
        assert Architecture.ARM in ARCH_MAP
    
    def test_arm64_in_map(self):
        """Test ARM64 is in ARCH_MAP."""
        assert Architecture.ARM64 in ARCH_MAP
    
    def test_arm_has_required_keys(self):
        """Test ARM entry has required keys."""
        arm = ARCH_MAP[Architecture.ARM]
        
        assert "uc_arch" in arm
        assert "uc_mode" in arm
        assert "cs_arch" in arm
        assert "cs_mode" in arm
    
    def test_arm64_has_required_keys(self):
        """Test ARM64 entry has required keys."""
        arm64 = ARCH_MAP[Architecture.ARM64]
        
        assert "uc_arch" in arm64
        assert "uc_mode" in arm64
        assert "cs_arch" in arm64
        assert "cs_mode" in arm64


# =============================================================================
# EmulatorConfig Tests
# =============================================================================

class TestEmulatorConfig:
    """Tests for EmulatorConfig dataclass."""
    
    def test_default_config(self):
        """Test default config values."""
        config = EmulatorConfig()
        
        assert config.arch == Architecture.ARM64
        assert config.endianness == Endianness.LITTLE
        assert config.stack_size == MemoryLayout.STACK_SIZE
        assert config.heap_size == MemoryLayout.HEAP_SIZE
        assert config.trace_instructions is False
        assert config.trace_memory is False
        assert config.verbose is False
    
    def test_custom_config(self):
        """Test custom config values."""
        config = EmulatorConfig(
            arch=Architecture.ARM,
            endianness=Endianness.BIG,
            stack_size=0x100000,
            heap_size=0x200000,
            trace_instructions=True,
            trace_memory=True,
            verbose=True
        )
        
        assert config.arch == Architecture.ARM
        assert config.endianness == Endianness.BIG
        assert config.stack_size == 0x100000
        assert config.heap_size == 0x200000
        assert config.trace_instructions is True
        assert config.trace_memory is True
        assert config.verbose is True


# =============================================================================
# Emulator Creation Tests
# =============================================================================

class TestEmulatorCreation:
    """Tests for Emulator creation."""
    
    def test_create_default(self):
        """Test creating emulator with defaults."""
        emu = Emulator()
        
        assert emu is not None
        assert emu.config.arch == Architecture.ARM64
    
    def test_create_arm64(self):
        """Test creating ARM64 emulator."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM64
    
    def test_create_arm(self):
        """Test creating ARM emulator."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM
    
    def test_subsystems_initialized(self):
        """Test subsystems are initialized."""
        emu = Emulator()
        
        assert emu.memory is not None
        assert emu.cpu is not None
        assert emu.hook is not None
    
    def test_initial_state_set(self):
        """Test initial state is set."""
        emu = Emulator()
        
        # SP should be set
        assert emu.cpu.sp > 0
        
        # LR should point to exit trap
        assert emu.cpu.lr == emu._exit_address


# =============================================================================
# Emulator Properties Tests
# =============================================================================

class TestEmulatorProperties:
    """Tests for Emulator properties."""
    
    def test_arch_property(self):
        """Test arch property."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM
    
    def test_is_64bit_arm64(self):
        """Test is_64bit for ARM64."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        assert emu.is_64bit is True
    
    def test_is_64bit_arm(self):
        """Test is_64bit for ARM."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.is_64bit is False
    
    def test_pointer_size_64bit(self):
        """Test pointer_size for 64-bit."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        assert emu.pointer_size == 8
    
    def test_pointer_size_32bit(self):
        """Test pointer_size for 32-bit."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.pointer_size == 4


# =============================================================================
# Emulator String Operations Tests
# =============================================================================

class TestEmulatorStringOperations:
    """Tests for string operations."""
    
    def test_read_string(self):
        """Test read_string."""
        emu = Emulator()
        
        # Write a string
        addr = emu.memory.allocate(100)
        emu.memory.write(addr, b"Hello\x00")
        
        result = emu.read_string(addr)
        
        assert result == "Hello"
    
    def test_write_string(self):
        """Test write_string."""
        emu = Emulator()
        
        addr = emu.memory.allocate(100)
        emu.write_string(addr, "World")
        
        result = emu.read_string(addr)
        
        assert result == "World"
    
    def test_alloc_string(self):
        """Test alloc_string."""
        emu = Emulator()
        
        addr = emu.alloc_string("Test string")
        
        assert addr > 0
        
        result = emu.read_string(addr)
        assert result == "Test string"


# =============================================================================
# Emulator Call Tests
# =============================================================================

class TestEmulatorCall:
    """Tests for function call."""
    
    def test_call_sets_arguments(self):
        """Test call sets function arguments."""
        emu = Emulator()
        
        # Create a simple function that just returns
        # For this test, we just check args are set before running
        
        # Patch emu_start to not actually run
        emu._uc.emu_start = Mock()
        
        # Call with args
        emu.call(0x1000, args=[1, 2, 3, 4])
        
        # Check args were set
        assert emu.cpu.get_arg(0) == 1
        assert emu.cpu.get_arg(1) == 2
        assert emu.cpu.get_arg(2) == 3
        assert emu.cpu.get_arg(3) == 4
    
    def test_call_sets_return_address(self):
        """Test call sets return address."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.call(0x1000, return_address=0x2000)
        
        assert emu.cpu.lr == 0x2000
    
    def test_call_uses_default_return_address(self):
        """Test call uses exit trap as default return."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.call(0x1000)
        
        assert emu.cpu.lr == emu._exit_address


# =============================================================================
# Emulator Execution Tests
# =============================================================================

class TestEmulatorExecution:
    """Tests for execution methods."""
    
    def test_run_sets_running(self):
        """Test run sets running flag."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.run(0x1000, 0x2000)
        
        # After run completes, running should be False
        assert emu._running is False
    
    def test_run_clears_stopped(self):
        """Test run clears stopped flag."""
        emu = Emulator()
        emu._stopped = True
        emu._uc.emu_start = Mock()
        
        emu.run(0x1000)
        
        assert emu._stopped is False
    
    def test_step_runs_instructions(self):
        """Test step runs limited instructions."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        emu.cpu.pc = 0x1000
        
        emu.step(5)
        
        emu._uc.emu_start.assert_called()
    
    def test_stop_sets_stopped(self):
        """Test stop sets stopped flag."""
        emu = Emulator()
        
        emu.stop()
        
        assert emu._stopped is True


# =============================================================================
# Emulator Disassembly Tests
# =============================================================================

class TestEmulatorDisassembly:
    """Tests for disassembly methods."""
    
    def test_disassemble(self):
        """Test disassemble."""
        emu = Emulator()
        
        # Write some ARM64 code (NOP instructions)
        addr = emu.memory.allocate(64)
        # ARM64 NOP: 0xD503201F
        emu.memory.write(addr, b"\x1f\x20\x03\xd5" * 4)
        
        result = emu.disassemble(addr, size=16)
        
        assert len(result) > 0
        # Each tuple should be (address, mnemonic, op_str)
        assert len(result[0]) == 3
    
    def test_disassemble_with_count(self):
        """Test disassemble with count limit."""
        emu = Emulator()
        
        addr = emu.memory.allocate(64)
        emu.memory.write(addr, b"\x1f\x20\x03\xd5" * 16)
        
        result = emu.disassemble(addr, size=64, count=3)
        
        assert len(result) <= 3
    
    def test_disassemble_at(self):
        """Test disassemble_at returns formatted string."""
        emu = Emulator()
        
        addr = emu.memory.allocate(64)
        emu.memory.write(addr, b"\x1f\x20\x03\xd5" * 8)
        
        result = emu.disassemble_at(addr, count=3)
        
        assert isinstance(result, str)
        assert "0x" in result  # Should have address


# =============================================================================
# Emulator State Tests
# =============================================================================

class TestEmulatorState:
    """Tests for state save/restore."""
    
    def test_save_state(self):
        """Test save_state."""
        emu = Emulator()
        
        # Set some state
        emu.cpu.set_arg(0, 0x1234)
        
        state = emu.save_state()
        
        assert "cpu" in state
        assert "memory" in state
    
    def test_restore_state(self):
        """Test restore_state."""
        emu = Emulator()
        
        # Set initial state
        emu.cpu.set_arg(0, 0x1111)
        initial_state = emu.save_state()
        
        # Modify state
        emu.cpu.set_arg(0, 0x2222)
        
        # Restore
        emu.restore_state(initial_state)
        
        # Should be back to initial
        assert emu.cpu.get_arg(0) == 0x1111
    
    def test_save_state_includes_memory(self):
        """Test save_state includes memory regions."""
        emu = Emulator()
        
        state = emu.save_state()
        
        # Should have at least some memory regions
        assert len(state["memory"]) > 0


# =============================================================================
# Emulator Symbol Operations Tests
# =============================================================================

class TestEmulatorSymbols:
    """Tests for symbol operations."""
    
    def test_add_symbol(self):
        """Test add_symbol (placeholder)."""
        emu = Emulator()
        
        # Should not raise
        emu.add_symbol("test_func", 0x1000)
    
    def test_get_symbol(self):
        """Test get_symbol returns None."""
        emu = Emulator()
        
        result = emu.get_symbol("nonexistent")
        
        assert result is None


# =============================================================================
# Emulator Hexdump Tests
# =============================================================================

class TestEmulatorHexdump:
    """Tests for hexdump."""
    
    def test_hexdump(self):
        """Test hexdump."""
        emu = Emulator()
        
        addr = emu.memory.allocate(64)
        emu.memory.write(addr, b"ABCD" * 16)
        
        result = emu.hexdump(addr, 32)
        
        assert isinstance(result, str)
        # Should contain hex values
        assert "41" in result or "A" in result


# =============================================================================
# Emulator Repr Tests
# =============================================================================

class TestEmulatorRepr:
    """Tests for __repr__."""
    
    def test_repr_arm64(self):
        """Test repr for ARM64."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        result = repr(emu)
        
        assert "Emulator" in result
        assert "arm64" in result
        assert "pc=" in result
        assert "sp=" in result
    
    def test_repr_arm(self):
        """Test repr for ARM."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        result = repr(emu)
        
        assert "Emulator" in result
        assert "arm" in result


# =============================================================================
# Edge Cases Tests
# =============================================================================

class TestEmulatorEdgeCases:
    """Edge case tests."""
    
    def test_call_empty_args(self):
        """Test call with empty args list."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.call(0x1000, args=[])
        
        emu._uc.emu_start.assert_called()
    
    def test_call_no_args(self):
        """Test call with None args."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.call(0x1000, args=None)
        
        emu._uc.emu_start.assert_called()
    
    def test_run_with_timeout(self):
        """Test run with timeout."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.run(0x1000, timeout=1000000)
        
        emu._uc.emu_start.assert_called()
    
    def test_run_with_count(self):
        """Test run with instruction count."""
        emu = Emulator()
        emu._uc.emu_start = Mock()
        
        emu.run(0x1000, count=100)
        
        emu._uc.emu_start.assert_called()
    
    def test_restore_bytearray_memory(self):
        """Test restore handles bytearray data."""
        emu = Emulator()
        
        # Create state with bytearray
        state = {
            "cpu": {},
            "memory": {
                0x1000: {
                    "size": 4,
                    "protection": 7,
                    "name": "test",
                    "data": bytearray([0x41, 0x42, 0x43, 0x44])
                }
            }
        }
        
        # Map the memory first
        emu.memory.map(0x1000, 0x1000)
        
        # Should not raise
        emu.restore_state(state)
        
        # Check data was written
        data = emu.memory.read(0x1000, 4)
        assert data == b"ABCD"
