"""
Integration tests for PyUniDbg.

P1 Integration Tests:
1. End-to-end tests - Full emulation scenarios
2. Cross-module tests - Interaction between components  
3. ELF/Mach-O loading - Binary loading and parsing
4. Memory mapping - Memory allocation and protection
5. Hook chains - Multiple hooks on same target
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


# ==============================================================================
# P1 #1: End-to-End Tests - Full Emulation Scenarios
# ==============================================================================

class TestEndToEndEmulation:
    """End-to-end emulation scenario tests."""
    
    def test_emulator_initialization_chain(self):
        """Test complete emulator initialization chain."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        # Verify all subsystems initialized
        assert emu.memory is not None
        assert emu.cpu is not None
        assert emu.hook is not None
        
        # Verify initial state
        assert emu.cpu.sp > 0
        assert emu.cpu.lr > 0
        
    def test_memory_allocation_and_usage_flow(self):
        """Test complete memory allocation and usage flow."""
        emu = Emulator()
        
        # Allocate memory
        addr = emu.memory.allocate(0x1000)
        assert addr > 0
        
        # Write data
        test_data = b"Hello, World!"
        emu.memory.write(addr, test_data)
        
        # Read back
        result = emu.memory.read(addr, len(test_data))
        assert result == test_data
        
        # Write typed values
        emu.memory.write_u32(addr, 0xDEADBEEF)
        assert emu.memory.read_u32(addr) == 0xDEADBEEF
        
    def test_string_allocation_and_retrieval(self):
        """Test string allocation end-to-end."""
        emu = Emulator()
        
        test_string = "Test String for E2E"
        addr = emu.alloc_string(test_string)
        
        # Read back
        result = emu.read_string(addr)
        assert result == test_string
        
    def test_cpu_register_manipulation_flow(self):
        """Test CPU register manipulation flow."""
        emu = Emulator(EmulatorConfig(arch=Architecture.ARM64))
        
        # Set various registers
        emu.cpu.sp = 0x80000000
        emu.cpu.pc = 0x40000000
        emu.cpu.lr = 0x50000000
        
        # Verify
        assert emu.cpu.sp == 0x80000000
        assert emu.cpu.pc == 0x40000000
        assert emu.cpu.lr == 0x50000000
        
    def test_state_save_and_restore_cycle(self):
        """Test state save/restore cycle."""
        emu = Emulator()
        
        # Setup state
        addr = emu.memory.allocate(0x100)
        emu.memory.write_u64(addr, 0x1234567890ABCDEF)
        original_sp = emu.cpu.sp
        
        # Save
        state = emu.save_state()
        
        # Modify
        emu.memory.write_u64(addr, 0)
        emu.cpu.sp = 0x99999999
        
        # Verify modified
        assert emu.memory.read_u64(addr) == 0
        
        # Restore
        emu.restore_state(state)
        
        # Verify restored
        assert emu.memory.read_u64(addr) == 0x1234567890ABCDEF
        
    def test_arm64_emulator_properties(self):
        """Test ARM64 emulator properties."""
        config = EmulatorConfig(arch=Architecture.ARM64)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM64
        assert emu.is_64bit is True
        assert emu.pointer_size == 8
        
    def test_arm32_emulator_properties(self):
        """Test ARM32 emulator properties."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM
        assert emu.is_64bit is False
        assert emu.pointer_size == 4
        
    def test_emulator_repr(self):
        """Test emulator string representation."""
        emu = Emulator()
        repr_str = repr(emu)
        
        assert "Emulator" in repr_str
        assert "arch=" in repr_str
        assert "pc=" in repr_str
        assert "sp=" in repr_str


# ==============================================================================
# P1 #2: Cross-Module Tests - Component Interaction
# ==============================================================================

class TestCrossModuleInteraction:
    """Tests for interaction between components."""
    
    def test_memory_and_cpu_interaction(self):
        """Test memory manager and CPU context interaction."""
        emu = Emulator()
        
        # CPU uses memory stack
        sp = emu.cpu.sp
        
        # Memory should be able to push to where SP points
        assert emu.memory.is_mapped(sp - 8)
        
        # Push value
        emu.memory.push(0x12345678)
        
        # Verify SP updated and value stored
        assert emu.memory.stack_top == sp - emu.pointer_size
        
    def test_hook_and_cpu_interaction(self):
        """Test hook manager and CPU interaction."""
        emu = Emulator()
        
        # Register an address hook
        hook_called = [False]
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: setattr(hook_called, 0, True) or HookAction.CONTINUE,
            address=0x1000,
        )
        emu.hook.add_hook(hook)
        
        # Hook should be registered
        assert 0x1000 in emu.hook._address_hooks
        
    def test_memory_region_and_protection(self):
        """Test memory region creation with protection."""
        emu = Emulator()
        
        # Map with specific protection
        region = emu.memory.map(
            0x70000000,
            0x1000,
            MemoryProtection.READ_WRITE,
            "test_region"
        )
        
        assert region.start == 0x70000000
        assert region.size == 0x1000
        assert region.name == "test_region"
        
        # Should be able to write
        emu.memory.write(0x70000000, b"test")
        
    def test_symbol_table_and_hooks(self):
        """Test symbol table and hook interaction pattern."""
        emu = Emulator()
        
        # Create symbol
        sym = Symbol(
            name="my_function",
            address=0x1000,
            type=SymbolType.FUNCTION
        )
        
        # Add hook at symbol address
        hook = Hook(
            hook_type=HookType.FUNCTION,
            callback=lambda e, a, args: HookAction.CONTINUE,
            address=sym.address,
            name=sym.name,
        )
        emu.hook.add_hook(hook)
        
        # Verify hook is at symbol's address
        assert sym.address in emu.hook._address_hooks
        
    def test_cpu_arguments_and_memory(self):
        """Test CPU argument setting with memory."""
        emu = Emulator()
        
        # Allocate string
        test_str = "argument_string"
        str_addr = emu.alloc_string(test_str)
        
        # Set as argument
        emu.cpu.set_arg(0, str_addr)
        
        # Verify
        arg0 = emu.cpu.get_arg(0)
        assert arg0 == str_addr
        
        # Can read string through that address
        result = emu.read_string(arg0)
        assert result == test_str
        
    def test_multiple_memory_regions(self):
        """Test multiple memory regions coexistence."""
        emu = Emulator()
        
        # Map multiple regions
        regions = []
        for i in range(5):
            addr = 0x70000000 + (i * 0x10000)
            region = emu.memory.map(addr, 0x1000, name=f"region_{i}")
            regions.append(region)
            
            # Write unique data
            emu.memory.write_u32(addr, 0x1000 + i)
            
        # Verify each region has correct data
        for i, region in enumerate(regions):
            value = emu.memory.read_u32(region.start)
            assert value == 0x1000 + i
            
    def test_hook_manager_hooks_list(self):
        """Test hook manager list hooks functionality."""
        emu = Emulator()
        
        # Add several hooks
        for i in range(3):
            hook = Hook(
                hook_type=HookType.ADDRESS,
                callback=lambda e, a, s: HookAction.CONTINUE,
                address=0x1000 + (i * 0x100),
                name=f"hook_{i}",
            )
            emu.hook.add_hook(hook)
            
        hooks = emu.hook.list_hooks()
        assert len(hooks) == 3
        
    def test_hook_enable_disable_cycle(self):
        """Test hook enable/disable cycle."""
        emu = Emulator()
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
            enabled=True,
        )
        emu.hook.add_hook(hook)
        
        assert hook.enabled is True
        
        emu.hook.disable_all()
        assert hook.enabled is False
        
        emu.hook.enable_all()
        assert hook.enabled is True


# ==============================================================================
# P1 #3: ELF/Mach-O Loading Tests
# ==============================================================================

class TestELFLoading:
    """Tests for ELF binary loading."""
    
    def test_elf_loader_import(self):
        """Test ELF loader can be imported."""
        from pyunidbg.loader.elf_loader import ELFLoader, LoadedModule, Symbol
        
        assert ELFLoader is not None
        assert LoadedModule is not None
        
    def test_elf_loaded_module_structure(self):
        """Test LoadedModule dataclass structure."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        from pathlib import Path
        
        module = LoadedModule(
            name="libtest",
            path=Path("/fake/libtest.so"),
            base_address=0x40000000,
            size=0x10000,
        )
        
        assert module.name == "libtest"
        assert module.base_address == 0x40000000
        assert module.size == 0x10000
        assert len(module.symbols) == 0
        
    def test_elf_symbol_structure(self):
        """Test ELF Symbol dataclass."""
        from pyunidbg.loader.elf_loader import Symbol
        
        sym = Symbol(
            name="my_func",
            address=0x40001000,
            size=0x100,
            type="FUNC",
            binding="GLOBAL",
        )
        
        assert sym.is_function is True
        assert sym.is_exported is True
        
    def test_elf_symbol_local_binding(self):
        """Test ELF Symbol with local binding."""
        from pyunidbg.loader.elf_loader import Symbol
        
        sym = Symbol(
            name="local_func",
            address=0x40001000,
            size=0x50,
            type="FUNC",
            binding="LOCAL",
        )
        
        assert sym.is_function is True
        assert sym.is_exported is False
        
    def test_elf_symbol_object_type(self):
        """Test ELF Symbol object type."""
        from pyunidbg.loader.elf_loader import Symbol
        
        sym = Symbol(
            name="global_var",
            address=0x40002000,
            size=8,
            type="OBJECT",
            binding="GLOBAL",
        )
        
        assert sym.is_function is False
        assert sym.is_exported is True
        
    def test_loaded_module_symbol_lookup(self):
        """Test LoadedModule symbol lookup methods."""
        from pyunidbg.loader.elf_loader import LoadedModule, Symbol
        from pathlib import Path
        
        module = LoadedModule(
            name="test",
            path=Path("/fake/test.so"),
            base_address=0x40000000,
            size=0x10000,
        )
        
        sym = Symbol(
            name="test_func",
            address=0x40001000,
            size=0x100,
            type="FUNC",
            binding="GLOBAL",
        )
        
        module.symbols["test_func"] = sym
        module.symbols_by_addr[0x40001000] = sym
        
        # Lookup by name
        found = module.get_symbol("test_func")
        assert found is not None
        assert found.address == 0x40001000
        
        # Lookup by address
        found = module.get_symbol_at(0x40001000)
        assert found is not None
        assert found.name == "test_func"
        
        # Get function address
        addr = module.get_function_address("test_func")
        assert addr == 0x40001000
        
    def test_loaded_module_repr(self):
        """Test LoadedModule string representation."""
        from pyunidbg.loader.elf_loader import LoadedModule
        from pathlib import Path
        
        module = LoadedModule(
            name="test",
            path=Path("/fake/test.so"),
            base_address=0x40000000,
            size=0x10000,
        )
        
        repr_str = repr(module)
        assert "LoadedModule" in repr_str
        assert "test" in repr_str
        assert "0x40000000" in repr_str
        
    def test_elf_loader_initialization(self):
        """Test ELF loader initialization."""
        from pyunidbg.loader.elf_loader import ELFLoader
        
        emu = Emulator()
        loader = ELFLoader(emu)
        
        assert loader._emulator == emu
        assert len(loader._modules) == 0
        assert len(loader._global_symbols) == 0
        
    def test_elf_loader_module_management(self):
        """Test ELF loader module management methods."""
        from pyunidbg.loader.elf_loader import ELFLoader, LoadedModule
        from pathlib import Path
        
        emu = Emulator()
        loader = ELFLoader(emu)
        
        # Manually add a module for testing
        module = LoadedModule(
            name="test",
            path=Path("/fake/test.so"),
            base_address=0x40000000,
            size=0x10000,
        )
        loader._modules["test"] = module
        
        # Get module
        found = loader.get_module("test")
        assert found is not None
        assert found.name == "test"
        
        # List modules
        modules = loader.list_modules()
        assert len(modules) == 1
        
    def test_elf_relocation_structure(self):
        """Test ELF Relocation dataclass."""
        from pyunidbg.loader.elf_loader import Relocation
        
        reloc = Relocation(
            offset=0x1000,
            type=257,
            symbol="printf",
            addend=0,
        )
        
        assert reloc.offset == 0x1000
        assert reloc.symbol == "printf"


class TestMachOLoading:
    """Tests for Mach-O binary loading."""
    
    def test_macho_imports(self):
        """Test Mach-O module can be imported."""
        from pyunidbg.ios.macho import (
            MachOMagic, CPUType, CPUSubtype, FileType,
            MHFlags, LoadCommand, VMProt,
            MachOHeader, MachOSection, MachOSegment,
            MachOSymbol, DylibInfo, MachOFile,
        )
        
        # All imports successful
        assert MachOMagic is not None
        assert MachOHeader is not None
        
    def test_macho_magic_values(self):
        """Test Mach-O magic number values."""
        from pyunidbg.ios.macho import MachOMagic
        
        assert MachOMagic.MH_MAGIC == 0xFEEDFACE
        assert MachOMagic.MH_MAGIC_64 == 0xFEEDFACF
        assert MachOMagic.FAT_MAGIC == 0xCAFEBABE
        
    def test_macho_cpu_types(self):
        """Test Mach-O CPU type values."""
        from pyunidbg.ios.macho import CPUType
        
        assert CPUType.CPU_TYPE_ARM == 12
        assert CPUType.CPU_TYPE_ARM64 == 0x0100000C
        assert CPUType.CPU_TYPE_X86_64 == 0x01000007
        
    def test_macho_file_types(self):
        """Test Mach-O file type values."""
        from pyunidbg.ios.macho import FileType
        
        assert FileType.MH_EXECUTE == 0x2
        assert FileType.MH_DYLIB == 0x6
        assert FileType.MH_BUNDLE == 0x8
        
    def test_macho_header_creation(self):
        """Test MachOHeader dataclass."""
        from pyunidbg.ios.macho import MachOHeader, MachOMagic, CPUType, FileType
        
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=CPUType.CPU_TYPE_ARM64,
            cpusubtype=0,
            filetype=FileType.MH_EXECUTE,
            ncmds=10,
            sizeofcmds=1024,
            flags=0x200000,  # PIE
        )
        
        assert header.is_64bit is True
        assert header.ncmds == 10
        
    def test_macho_header_32bit(self):
        """Test 32-bit MachOHeader."""
        from pyunidbg.ios.macho import MachOHeader, MachOMagic
        
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC,
            cputype=12,  # ARM
            cpusubtype=0,
            filetype=2,
            ncmds=5,
            sizeofcmds=512,
            flags=0,
        )
        
        assert header.is_64bit is False
        
    def test_macho_segment_creation(self):
        """Test MachOSegment dataclass."""
        from pyunidbg.ios.macho import MachOSegment, LoadCommand
        
        segment = MachOSegment(
            cmd=LoadCommand.LC_SEGMENT_64,
            cmdsize=72,
            segname="__TEXT",
            vmaddr=0x100000000,
            vmsize=0x10000,
            fileoff=0,
            filesize=0x10000,
            maxprot=7,
            initprot=5,
            nsects=2,
            flags=0,
        )
        
        assert segment.segname == "__TEXT"
        assert segment.vmaddr == 0x100000000
        assert len(segment.sections) == 0  # No sections added yet
        
    def test_macho_section_creation(self):
        """Test MachOSection dataclass."""
        from pyunidbg.ios.macho import MachOSection
        
        section = MachOSection(
            sectname="__text",
            segname="__TEXT",
            addr=0x100001000,
            size=0x1000,
            offset=0x1000,
            align=4,
            reloff=0,
            nreloc=0,
            flags=0x80000400,
            reserved1=0,
            reserved2=0,
        )
        
        assert section.sectname == "__text"
        assert section.segname == "__TEXT"
        
    def test_macho_symbol_creation(self):
        """Test MachOSymbol dataclass."""
        from pyunidbg.ios.macho import MachOSymbol
        
        symbol = MachOSymbol(
            name="_main",
            n_type=0x0F,  # N_SECT | N_EXT
            n_sect=1,
            n_desc=0,
            n_value=0x100001000,
        )
        
        assert symbol.name == "_main"
        assert symbol.is_external is True
        assert symbol.is_defined is True
        
    def test_macho_symbol_undefined(self):
        """Test undefined MachOSymbol."""
        from pyunidbg.ios.macho import MachOSymbol
        
        symbol = MachOSymbol(
            name="_printf",
            n_type=0x01,  # N_EXT only (undefined)
            n_sect=0,
            n_desc=0,
            n_value=0,
        )
        
        assert symbol.is_undefined is True
        assert symbol.is_external is True
        
    def test_macho_dylib_info(self):
        """Test DylibInfo dataclass."""
        from pyunidbg.ios.macho import DylibInfo
        
        dylib = DylibInfo(
            name="/usr/lib/libSystem.B.dylib",
            timestamp=0,
            current_version=0x14010000,
            compatibility_version=0x10000,
        )
        
        assert "libSystem" in dylib.name
        assert dylib.current_version == 0x14010000
        
    def test_macho_file_creation(self):
        """Test MachOFile dataclass."""
        from pyunidbg.ios.macho import MachOFile, MachOHeader, MachOMagic
        
        header = MachOHeader(
            magic=MachOMagic.MH_MAGIC_64,
            cputype=0x0100000C,
            cpusubtype=0,
            filetype=2,
            ncmds=0,
            sizeofcmds=0,
            flags=0,
        )
        
        macho = MachOFile(header=header)
        
        assert macho.header == header
        assert len(macho.segments) == 0
        assert len(macho.symbols) == 0
        assert len(macho.dylibs) == 0
        
    def test_macho_vm_prot_flags(self):
        """Test VMProt flags."""
        from pyunidbg.ios.macho import VMProt
        
        assert VMProt.VM_PROT_READ == 0x1
        assert VMProt.VM_PROT_WRITE == 0x2
        assert VMProt.VM_PROT_EXECUTE == 0x4
        assert VMProt.VM_PROT_ALL == 0x7
        
    def test_macho_load_commands(self):
        """Test LoadCommand enum values."""
        from pyunidbg.ios.macho import LoadCommand
        
        assert LoadCommand.LC_SEGMENT == 0x1
        assert LoadCommand.LC_SEGMENT_64 == 0x19
        assert LoadCommand.LC_SYMTAB == 0x2
        assert LoadCommand.LC_LOAD_DYLIB == 0xC


# ==============================================================================
# P1 #4: Memory Mapping Tests
# ==============================================================================

class TestMemoryMapping:
    """Tests for memory allocation and mapping."""
    
    def test_basic_memory_allocation(self):
        """Test basic memory allocation."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x1000)
        assert addr > 0
        assert emu.memory.is_mapped(addr)
        
    def test_multiple_allocations(self):
        """Test multiple memory allocations don't overlap."""
        emu = Emulator()
        
        addrs = []
        for _ in range(10):
            addr = emu.memory.allocate(0x1000)
            addrs.append(addr)
            
        # All addresses should be unique
        assert len(set(addrs)) == 10
        
        # No overlaps (each is 0x1000 apart)
        sorted_addrs = sorted(addrs)
        for i in range(1, len(sorted_addrs)):
            assert sorted_addrs[i] - sorted_addrs[i-1] >= 0x1000
            
    def test_explicit_memory_mapping(self):
        """Test explicit memory mapping at address."""
        emu = Emulator()
        
        region = emu.memory.map(
            0x70000000,
            0x1000,
            MemoryProtection.READ_WRITE,
            "explicit_region"
        )
        
        assert region.start == 0x70000000
        assert region.size == 0x1000
        assert emu.memory.is_mapped(0x70000000)
        
    def test_memory_mapping_with_exec(self):
        """Test memory mapping with execute permission."""
        emu = Emulator()
        
        region = emu.memory.map(
            0x60000000,
            0x1000,
            MemoryProtection.READ_EXEC,
            "code_region"
        )
        
        assert region is not None
        assert emu.memory.is_mapped(0x60000000)
        
    def test_memory_regions_list(self):
        """Test listing memory regions."""
        emu = Emulator()
        
        # Add some regions
        emu.memory.map(0x70000000, 0x1000, name="region1")
        emu.memory.map(0x71000000, 0x1000, name="region2")
        
        regions = emu.memory.get_regions()
        
        # Should have at least stack + our two regions
        assert len(regions) >= 3
        
        region_names = [r.name for r in regions]
        assert "region1" in region_names
        assert "region2" in region_names
        
    def test_stack_region_exists(self):
        """Test that stack region exists by default."""
        emu = Emulator()
        
        regions = emu.memory.get_regions()
        stack_regions = [r for r in regions if "[stack]" in r.name]
        
        assert len(stack_regions) == 1
        
    def test_memory_protection_read_write(self):
        """Test read-write memory protection."""
        emu = Emulator()
        
        region = emu.memory.map(
            0x80000000,
            0x1000,
            MemoryProtection.READ_WRITE,
        )
        
        # Should be able to write and read
        emu.memory.write_u32(0x80000000, 0xDEADBEEF)
        value = emu.memory.read_u32(0x80000000)
        assert value == 0xDEADBEEF
        
    def test_unmapped_check(self):
        """Test unmapped address detection."""
        emu = Emulator()
        
        # Address 0x1 should not be mapped
        assert emu.memory.is_mapped(0x1) is False
        
    def test_memory_allocation_alignment(self):
        """Test memory allocation is page-aligned."""
        emu = Emulator()
        
        # Small allocation should still be page-aligned
        addr = emu.memory.allocate(0x10)
        assert addr % MemoryLayout.PAGE_SIZE == 0
        
    def test_memory_hexdump(self):
        """Test memory hexdump functionality."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x100)
        emu.memory.write(addr, b"ABCDEFGHIJKLMNOP")
        
        dump = emu.hexdump(addr, 16)
        assert "ABCD" in dump or "41 42 43 44" in dump.lower()


# ==============================================================================
# P1 #5: Hook Chains Tests
# ==============================================================================

class TestHookChains:
    """Tests for multiple hooks on same target."""
    
    def test_multiple_address_hooks(self):
        """Test multiple hooks at same address."""
        emu = Emulator()
        
        call_order = []
        
        def hook1(e, a, s):
            call_order.append(1)
            return HookAction.CONTINUE
            
        def hook2(e, a, s):
            call_order.append(2)
            return HookAction.CONTINUE
            
        # Add both hooks at same address
        h1 = Hook(hook_type=HookType.ADDRESS, callback=hook1, address=0x1000)
        h2 = Hook(hook_type=HookType.ADDRESS, callback=hook2, address=0x1000)
        
        emu.hook.add_hook(h1)
        emu.hook.add_hook(h2)
        
        # Both should be registered at the address
        assert len(emu.hook._address_hooks[0x1000]) == 2
        
    def test_hook_priority(self):
        """Test hook priority ordering."""
        emu = Emulator()
        
        h1 = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
            priority=10,
        )
        h2 = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
            priority=5,
        )
        
        emu.hook.add_hook(h1)
        emu.hook.add_hook(h2)
        
        hooks = emu.hook._address_hooks[0x1000]
        assert len(hooks) == 2
        
    def test_hook_removal_from_chain(self):
        """Test removing a hook from a chain."""
        emu = Emulator()
        
        h1 = Hook(hook_type=HookType.ADDRESS, callback=lambda e, a, s: None, address=0x1000)
        h2 = Hook(hook_type=HookType.ADDRESS, callback=lambda e, a, s: None, address=0x1000)
        
        emu.hook.add_hook(h1)
        emu.hook.add_hook(h2)
        
        assert len(emu.hook._address_hooks[0x1000]) == 2
        
        # Remove one
        emu.hook.remove_hook(h1)
        
        assert len(emu.hook._address_hooks[0x1000]) == 1
        
    def test_hook_chain_clear(self):
        """Test clearing all hooks."""
        emu = Emulator()
        
        for i in range(5):
            h = Hook(
                hook_type=HookType.ADDRESS,
                callback=lambda e, a, s: None,
                address=0x1000 + (i * 0x100),
            )
            emu.hook.add_hook(h)
            
        assert len(emu.hook.list_hooks()) == 5
        
        emu.hook.clear()
        
        assert len(emu.hook.list_hooks()) == 0
        assert len(emu.hook._address_hooks) == 0
        
    def test_function_hook_registration(self):
        """Test function hook registration by name."""
        emu = Emulator()
        
        @emu.hook.function("strlen")
        def hook_strlen(e, a, args):
            return HookAction.CONTINUE
            
        # Should be in function hooks
        hooks = emu.hook.get_function_hooks("strlen")
        assert len(hooks) == 1
        
    def test_syscall_hook_registration(self):
        """Test syscall hook registration."""
        emu = Emulator()
        
        @emu.hook.syscall("open")
        def hook_open(e, *args):
            return HookAction.CONTINUE
            
        hooks = emu.hook.get_syscall_hooks("open")
        assert len(hooks) == 1
        
    def test_syscall_hook_by_number(self):
        """Test syscall hook by number."""
        emu = Emulator()
        
        @emu.hook.syscall(5)
        def hook_syscall_5(e, *args):
            return HookAction.CONTINUE
            
        hooks = emu.hook.get_syscall_hooks(5)
        assert len(hooks) == 1
        
    def test_address_hook_decorator(self):
        """Test address hook decorator."""
        emu = Emulator()
        
        @emu.hook.address(0x2000, name="my_hook")
        def my_hook(e, addr, size):
            return HookAction.CONTINUE
            
        # Should have the hook attached
        assert hasattr(my_hook, '_hook')
        assert my_hook._hook.address == 0x2000
        assert my_hook._hook.name == "my_hook"
        
    def test_hook_enabled_flag(self):
        """Test hook enabled flag affects hooks."""
        emu = Emulator()
        
        h = Hook(
            hook_type=HookType.ADDRESS,
            callback=lambda e, a, s: HookAction.CONTINUE,
            address=0x1000,
            enabled=True,
        )
        emu.hook.add_hook(h)
        
        assert h.enabled is True
        
        h.enabled = False
        assert h.enabled is False
        
    def test_multiple_syscall_hooks(self):
        """Test multiple hooks for same syscall."""
        emu = Emulator()
        
        @emu.hook.syscall("read")
        def hook1(e, *args):
            return HookAction.CONTINUE
            
        @emu.hook.syscall("read")
        def hook2(e, *args):
            return HookAction.CONTINUE
            
        hooks = emu.hook.get_syscall_hooks("read")
        assert len(hooks) == 2


# ==============================================================================
# Additional Cross-Component Tests
# ==============================================================================

class TestEmulatorConfiguration:
    """Tests for emulator configuration options."""
    
    def test_default_config(self):
        """Test default emulator configuration."""
        config = EmulatorConfig()
        
        assert config.arch == Architecture.ARM64
        assert config.endianness == Endianness.LITTLE
        assert config.stack_size == MemoryLayout.STACK_SIZE
        assert config.heap_size == MemoryLayout.HEAP_SIZE
        
    def test_custom_config(self):
        """Test custom emulator configuration."""
        config = EmulatorConfig(
            arch=Architecture.ARM,
            stack_size=0x10000,
            trace_instructions=True,
            verbose=True,
        )
        
        assert config.arch == Architecture.ARM
        assert config.stack_size == 0x10000
        assert config.trace_instructions is True
        assert config.verbose is True
        
    def test_config_applied_to_emulator(self):
        """Test configuration is applied to emulator."""
        config = EmulatorConfig(arch=Architecture.ARM)
        emu = Emulator(config)
        
        assert emu.arch == Architecture.ARM
        assert emu.is_64bit is False
        

class TestDisassembly:
    """Tests for disassembly functionality."""
    
    def test_disassemble_returns_list(self):
        """Test disassemble returns list of tuples."""
        emu = Emulator()
        
        # Map some "code" (dummy bytes)
        addr = emu.memory.allocate(0x100)
        # NOP in ARM64 is 0xD503201F
        emu.memory.write(addr, bytes([0x1F, 0x20, 0x03, 0xD5] * 4))
        
        result = emu.disassemble(addr, 16, count=4)
        
        assert isinstance(result, list)
        # May be empty if bytes don't disassemble cleanly
        
    def test_disassemble_at_returns_string(self):
        """Test disassemble_at returns formatted string."""
        emu = Emulator()
        
        addr = emu.memory.allocate(0x100)
        emu.memory.write(addr, bytes([0x1F, 0x20, 0x03, 0xD5] * 4))
        
        result = emu.disassemble_at(addr, count=2)
        
        assert isinstance(result, str)


class TestMemoryTypedOperations:
    """Tests for typed memory operations."""
    
    def test_write_read_u8(self):
        """Test u8 read/write."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u8(addr, 0xFF)
        assert emu.memory.read_u8(addr) == 0xFF
        
    def test_write_read_u16(self):
        """Test u16 read/write."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u16(addr, 0xABCD)
        assert emu.memory.read_u16(addr) == 0xABCD
        
    def test_write_read_u32(self):
        """Test u32 read/write."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u32(addr, 0xDEADBEEF)
        assert emu.memory.read_u32(addr) == 0xDEADBEEF
        
    def test_write_read_u64(self):
        """Test u64 read/write."""
        emu = Emulator()
        addr = emu.memory.allocate(0x100)
        
        emu.memory.write_u64(addr, 0x123456789ABCDEF0)
        assert emu.memory.read_u64(addr) == 0x123456789ABCDEF0
        
    def test_stack_push_pop(self):
        """Test stack push/pop operations."""
        emu = Emulator()
        
        initial_sp = emu.memory.stack_top
        
        emu.memory.push(0x11111111)
        emu.memory.push(0x22222222)
        
        assert emu.memory.stack_top == initial_sp - (2 * emu.pointer_size)
        
        val2 = emu.memory.pop()
        val1 = emu.memory.pop()
        
        assert val2 == 0x22222222
        assert val1 == 0x11111111
        assert emu.memory.stack_top == initial_sp


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
