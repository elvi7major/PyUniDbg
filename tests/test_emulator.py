"""Tests for core emulator functionality."""

import pytest
from pyunidbg.core.emulator import Emulator, EmulatorConfig
from pyunidbg.core.constants import Architecture, MemoryProtection


class TestEmulator:
    """Test the core Emulator class."""
    
    def test_create_arm64_emulator(self):
        """Test creating an ARM64 emulator."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM64
        assert emu.is_64bit
        assert emu.pointer_size == 8
    
    def test_create_arm_emulator(self):
        """Test creating an ARM32 emulator."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM
        assert not emu.is_64bit
        assert emu.pointer_size == 4
    
    def test_memory_allocation(self):
        """Test memory allocation."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x1000)
        assert addr > 0
        
        # Should be able to read/write
        emu.memory.write_u32(addr, 0xDEADBEEF)
        value = emu.memory.read_u32(addr)
        assert value == 0xDEADBEEF
    
    def test_string_operations(self):
        """Test string read/write operations."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x100)
        test_string = "Hello, World!"
        
        emu.memory.write_string(addr, test_string)
        result = emu.memory.read_string(addr)
        
        assert result == test_string
    
    def test_alloc_string(self):
        """Test alloc_string convenience function."""
        emu = Emulator()
        
        test_string = "Test String"
        addr = emu.alloc_string(test_string)
        
        result = emu.read_string(addr)
        assert result == test_string
    
    def test_cpu_context(self):
        """Test CPU context operations."""
        emu = Emulator()
        
        # Set and get registers
        emu.cpu.sp = 0x80000000
        assert emu.cpu.sp == 0x80000000
        
        emu.cpu.pc = 0x40000000
        assert emu.cpu.pc == 0x40000000
    
    def test_memory_regions(self):
        """Test memory region tracking."""
        emu = Emulator()
        
        regions = emu.memory.get_regions()
        assert len(regions) >= 1  # At least stack
        
        # Check stack exists
        stack_regions = [r for r in regions if "[stack]" in r.name]
        assert len(stack_regions) == 1
    
    def test_memory_mapping(self):
        """Test explicit memory mapping."""
        emu = Emulator()
        
        region = emu.memory.map(
            0x70000000,
            0x1000,
            MemoryProtection.READ_WRITE,
            "test_region"
        )
        
        assert region.start == 0x70000000
        assert region.size == 0x1000
        assert region.name == "test_region"
    
    def test_hexdump(self):
        """Test hexdump functionality."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x20)
        emu.memory.write(addr, b"Hello, World!\x00ABCD")
        
        dump = emu.hexdump(addr, 20)
        assert "Hello" in dump
        assert "AB" in dump  # ABCD spans lines, check for partial
    
    def test_save_restore_state(self):
        """Test state save/restore."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x100)
        emu.memory.write_u64(addr, 0x1234567890ABCDEF)
        
        # Save state
        state = emu.save_state()
        
        # Verify save captured values
        assert "SP" in state["cpu"]
        
        # Modify memory
        emu.memory.write_u64(addr, 0)
        
        # Restore
        emu.restore_state(state)
        
        assert emu.memory.read_u64(addr) == 0x1234567890ABCDEF


class TestMemoryManager:
    """Test MemoryManager functionality."""
    
    def test_read_write_types(self):
        """Test various read/write type methods."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        # u8
        emu.memory.write_u8(addr, 0xFF)
        assert emu.memory.read_u8(addr) == 0xFF
        
        # u16
        emu.memory.write_u16(addr, 0xABCD)
        assert emu.memory.read_u16(addr) == 0xABCD
        
        # u32
        emu.memory.write_u32(addr, 0xDEADBEEF)
        assert emu.memory.read_u32(addr) == 0xDEADBEEF
        
        # u64
        emu.memory.write_u64(addr, 0x123456789ABCDEF0)
        assert emu.memory.read_u64(addr) == 0x123456789ABCDEF0
    
    def test_is_mapped(self):
        """Test is_mapped check."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x1000)
        assert emu.memory.is_mapped(addr)
        assert emu.memory.is_mapped(addr + 0x500)
        
        # Unmapped region
        assert not emu.memory.is_mapped(0x1)
    
    def test_push_pop(self):
        """Test stack operations."""
        emu = Emulator()
        
        initial_sp = emu.memory.stack_top
        
        emu.memory.push(0x12345678)
        assert emu.memory.stack_top == initial_sp - emu.pointer_size
        
        value = emu.memory.pop()
        assert value == 0x12345678
        assert emu.memory.stack_top == initial_sp


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
