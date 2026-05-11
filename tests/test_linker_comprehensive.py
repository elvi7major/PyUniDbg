"""
Comprehensive tests for core/linker.py.

Additional tests for:
- DT enum values
- R_AARCH64 and R_ARM relocation types
- ElfRelocation properties
- DynamicLinker methods (load, parse, relocate)
- Library path management
- Symbol resolution and hooking
- Init/fini functions
- Callbacks
"""

import pytest
import struct
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from pathlib import Path
from io import BytesIO

from pyunidbg.core.linker import (
    DT,
    R_AARCH64,
    R_ARM,
    ElfSymbol,
    ElfRelocation,
    LoadedLibrary,
    DynamicLinker,
)


# =============================================================================
# DT Enum Tests
# =============================================================================

class TestDTEnum:
    """Tests for DT (Dynamic Tag) enum."""
    
    def test_dt_null(self):
        """Test DT_NULL value."""
        assert DT.NULL == 0
    
    def test_dt_needed(self):
        """Test DT_NEEDED value."""
        assert DT.NEEDED == 1
    
    def test_dt_pltrelsz(self):
        """Test DT_PLTRELSZ value."""
        assert DT.PLTRELSZ == 2
    
    def test_dt_pltgot(self):
        """Test DT_PLTGOT value."""
        assert DT.PLTGOT == 3
    
    def test_dt_strtab(self):
        """Test DT_STRTAB value."""
        assert DT.STRTAB == 5
    
    def test_dt_symtab(self):
        """Test DT_SYMTAB value."""
        assert DT.SYMTAB == 6
    
    def test_dt_init(self):
        """Test DT_INIT value."""
        assert DT.INIT == 12
    
    def test_dt_fini(self):
        """Test DT_FINI value."""
        assert DT.FINI == 13
    
    def test_dt_init_array(self):
        """Test DT_INIT_ARRAY value."""
        assert DT.INIT_ARRAY == 25
    
    def test_dt_fini_array(self):
        """Test DT_FINI_ARRAY value."""
        assert DT.FINI_ARRAY == 26
    
    def test_dt_gnu_hash(self):
        """Test DT_GNU_HASH value."""
        assert DT.GNU_HASH == 0x6ffffef5


# =============================================================================
# R_AARCH64 Enum Tests
# =============================================================================

class TestRAARCH64Enum:
    """Tests for R_AARCH64 relocation types."""
    
    def test_r_aarch64_none(self):
        """Test R_AARCH64_NONE."""
        assert R_AARCH64.NONE == 0
    
    def test_r_aarch64_abs64(self):
        """Test R_AARCH64_ABS64."""
        assert R_AARCH64.ABS64 == 257
    
    def test_r_aarch64_glob_dat(self):
        """Test R_AARCH64_GLOB_DAT."""
        assert R_AARCH64.GLOB_DAT == 1025
    
    def test_r_aarch64_jump_slot(self):
        """Test R_AARCH64_JUMP_SLOT."""
        assert R_AARCH64.JUMP_SLOT == 1026
    
    def test_r_aarch64_relative(self):
        """Test R_AARCH64_RELATIVE."""
        assert R_AARCH64.RELATIVE == 1027
    
    def test_r_aarch64_irelative(self):
        """Test R_AARCH64_IRELATIVE."""
        assert R_AARCH64.IRELATIVE == 1032


# =============================================================================
# R_ARM Enum Tests
# =============================================================================

class TestRARMEnum:
    """Tests for R_ARM relocation types."""
    
    def test_r_arm_none(self):
        """Test R_ARM_NONE."""
        assert R_ARM.NONE == 0
    
    def test_r_arm_abs32(self):
        """Test R_ARM_ABS32."""
        assert R_ARM.ABS32 == 2
    
    def test_r_arm_glob_dat(self):
        """Test R_ARM_GLOB_DAT."""
        assert R_ARM.GLOB_DAT == 21
    
    def test_r_arm_jump_slot(self):
        """Test R_ARM_JUMP_SLOT."""
        assert R_ARM.JUMP_SLOT == 22
    
    def test_r_arm_relative(self):
        """Test R_ARM_RELATIVE."""
        assert R_ARM.RELATIVE == 23
    
    def test_r_arm_irelative(self):
        """Test R_ARM_IRELATIVE."""
        assert R_ARM.IRELATIVE == 160


# =============================================================================
# ElfRelocation Tests
# =============================================================================

class TestElfRelocationProperties:
    """Tests for ElfRelocation properties."""
    
    def test_sym_idx_64bit(self):
        """Test sym_idx for 64-bit."""
        reloc = ElfRelocation(
            offset=0x1000,
            info=0x0000000500000402,  # sym_idx=5, type=0x402
            addend=0,
            _is_64=True
        )
        assert reloc.sym_idx == 5
    
    def test_sym_idx_32bit(self):
        """Test sym_idx for 32-bit."""
        reloc = ElfRelocation(
            offset=0x1000,
            info=0x00000316,  # sym_idx=3, type=0x16
            addend=0,
            _is_64=False
        )
        assert reloc.sym_idx == 3
    
    def test_type_64bit(self):
        """Test type for 64-bit."""
        reloc = ElfRelocation(
            offset=0x1000,
            info=0x0000000100000402,  # type=0x402 (R_AARCH64_JUMP_SLOT)
            addend=0,
            _is_64=True
        )
        assert reloc.type == 0x402
    
    def test_type_32bit(self):
        """Test type for 32-bit."""
        reloc = ElfRelocation(
            offset=0x1000,
            info=0x00000216,  # type=0x16 (R_ARM_JUMP_SLOT)
            addend=0,
            _is_64=False
        )
        assert reloc.type == 0x16
    
    def test_relocation_with_addend(self):
        """Test relocation with addend."""
        reloc = ElfRelocation(
            offset=0x2000,
            info=0x0000000100000403,
            addend=0x100
        )
        assert reloc.addend == 0x100
    
    def test_relocation_negative_addend(self):
        """Test relocation with negative addend."""
        reloc = ElfRelocation(
            offset=0x3000,
            info=0x0000000100000403,
            addend=-0x50
        )
        assert reloc.addend == -0x50


# =============================================================================
# ElfSymbol Additional Tests
# =============================================================================

class TestElfSymbolAdditional:
    """Additional tests for ElfSymbol."""
    
    def test_symbol_not_weak(self):
        """Test symbol that is not weak."""
        sym = ElfSymbol(
            name="global_func",
            value=0x1000,
            size=0x10,
            info=0x12,  # STB_GLOBAL (1) << 4
            other=0,
            shndx=1
        )
        assert not sym.is_weak
    
    def test_symbol_defined(self):
        """Test symbol that is defined."""
        sym = ElfSymbol(
            name="defined_func",
            value=0x1000,
            size=0x10,
            info=0x12,
            other=0,
            shndx=1
        )
        assert not sym.is_undefined
    
    def test_symbol_local_binding(self):
        """Test symbol with local binding."""
        sym = ElfSymbol(
            name="local_var",
            value=0x1000,
            size=0x10,
            info=0x00,  # STB_LOCAL (0)
            other=0,
            shndx=1
        )
        assert sym.bind == 0


# =============================================================================
# LoadedLibrary Additional Tests
# =============================================================================

class TestLoadedLibraryAdditional:
    """Additional tests for LoadedLibrary."""
    
    def test_loaded_library_defaults(self):
        """Test LoadedLibrary default values."""
        lib = LoadedLibrary(
            name="test.so",
            path="/test.so",
            base_address=0x70000000,
            size=0x10000
        )
        assert lib.symbols == {}
        assert lib.exported_symbols == {}
        assert lib.imported_symbols == set()
        assert lib.init_func == 0
        assert lib.init_array == []
        assert lib.fini_func == 0
        assert lib.fini_array == []
        assert lib.needed == []
        assert lib.initialized is False
    
    def test_loaded_library_with_symbols(self):
        """Test LoadedLibrary with symbols."""
        sym = ElfSymbol("func", 0x1000, 0x10, 0x12, 0, 1, address=0x70001000)
        
        lib = LoadedLibrary(
            name="test.so",
            path="/test.so",
            base_address=0x70000000,
            size=0x10000,
            symbols={"func": sym}
        )
        
        assert lib.get_symbol("func") is sym
    
    def test_loaded_library_with_init_array(self):
        """Test LoadedLibrary with init_array."""
        lib = LoadedLibrary(
            name="test.so",
            path="/test.so",
            base_address=0x70000000,
            size=0x10000,
            init_array=[0x70001000, 0x70001100, 0x70001200]
        )
        
        assert len(lib.init_array) == 3
    
    def test_loaded_library_with_dependencies(self):
        """Test LoadedLibrary with dependencies."""
        lib = LoadedLibrary(
            name="test.so",
            path="/test.so",
            base_address=0x70000000,
            size=0x10000,
            needed=["libc.so", "libm.so", "libdl.so"]
        )
        
        assert "libc.so" in lib.needed


# =============================================================================
# DynamicLinker Creation Tests
# =============================================================================

@pytest.fixture
def mock_emulator():
    """Create mock emulator for DynamicLinker."""
    emu = Mock()
    emu.arch = "arm64"
    emu.uc = Mock()
    emu.uc.mem_map = Mock()
    emu.uc.mem_write = Mock()
    emu.uc.mem_read = Mock(return_value=b'\x00' * 8)
    emu.uc.reg_write = Mock()
    emu.uc.reg_read = Mock(return_value=0)
    emu.uc.emu_start = Mock()
    emu.memory = Mock()
    emu.memory.alloc = Mock(return_value=0x70000000)
    emu.lr_reg = 30  # X30 for ARM64
    emu.regs = {'x0': 0, 'r0': 0}
    return emu


class TestDynamicLinkerCreation:
    """Tests for DynamicLinker creation."""
    
    def test_create_linker_64bit(self, mock_emulator):
        """Test creating 64-bit linker."""
        mock_emulator.arch = "arm64"
        
        linker = DynamicLinker(mock_emulator)
        
        assert linker.is_64bit is True
        assert linker.R_GLOB_DAT == R_AARCH64.GLOB_DAT
        assert linker.R_JUMP_SLOT == R_AARCH64.JUMP_SLOT
        assert linker.R_RELATIVE == R_AARCH64.RELATIVE
    
    def test_create_linker_32bit(self, mock_emulator):
        """Test creating 32-bit linker."""
        mock_emulator.arch = "arm"
        
        linker = DynamicLinker(mock_emulator)
        
        assert linker.is_64bit is False
        assert linker.R_GLOB_DAT == R_ARM.GLOB_DAT
        assert linker.R_JUMP_SLOT == R_ARM.JUMP_SLOT
    
    def test_create_linker_aarch64(self, mock_emulator):
        """Test creating linker with aarch64 arch."""
        mock_emulator.arch = "aarch64"
        
        linker = DynamicLinker(mock_emulator)
        
        assert linker.is_64bit is True
    
    def test_linker_initial_state(self, mock_emulator):
        """Test linker initial state."""
        linker = DynamicLinker(mock_emulator)
        
        assert linker._libraries == {}
        assert linker._libraries_by_base == {}
        assert linker._global_symbols == {}
        assert linker._library_paths == []
        assert linker._symbol_hooks == {}


# =============================================================================
# Library Path Tests
# =============================================================================

class TestDynamicLinkerPaths:
    """Tests for DynamicLinker path management."""
    
    def test_add_library_path(self, mock_emulator):
        """Test adding library path."""
        linker = DynamicLinker(mock_emulator)
        
        linker.add_library_path("/system/lib64")
        
        assert "/system/lib64" in linker._library_paths
    
    def test_add_library_path_no_duplicates(self, mock_emulator):
        """Test path is not added twice."""
        linker = DynamicLinker(mock_emulator)
        
        linker.add_library_path("/system/lib64")
        linker.add_library_path("/system/lib64")
        
        assert linker._library_paths.count("/system/lib64") == 1
    
    def test_add_multiple_paths(self, mock_emulator):
        """Test adding multiple paths."""
        linker = DynamicLinker(mock_emulator)
        
        linker.add_library_path("/system/lib64")
        linker.add_library_path("/vendor/lib64")
        linker.add_library_path("/data/app/lib64")
        
        assert len(linker._library_paths) == 3
    
    def test_find_library_not_found(self, mock_emulator):
        """Test find_library returns None for non-existent."""
        linker = DynamicLinker(mock_emulator)
        
        result = linker.find_library("nonexistent.so")
        
        assert result is None
    
    def test_find_library_absolute_path(self, mock_emulator, tmp_path):
        """Test find_library with absolute path."""
        # Create temp library file
        lib_file = tmp_path / "libtest.so"
        lib_file.write_bytes(b'\x7fELF')
        
        linker = DynamicLinker(mock_emulator)
        
        result = linker.find_library(str(lib_file))
        
        assert result == str(lib_file)
    
    def test_find_library_in_search_path(self, mock_emulator, tmp_path):
        """Test find_library searches in paths."""
        # Create temp library
        lib_file = tmp_path / "libtest.so"
        lib_file.write_bytes(b'\x7fELF')
        
        linker = DynamicLinker(mock_emulator)
        linker.add_library_path(str(tmp_path))
        
        result = linker.find_library("libtest.so")
        
        assert result == str(lib_file)


# =============================================================================
# Symbol Resolution Tests
# =============================================================================

class TestDynamicLinkerSymbolResolution:
    """Tests for DynamicLinker symbol resolution."""
    
    def test_resolve_symbol_not_found(self, mock_emulator):
        """Test resolve_symbol returns 0 for not found."""
        linker = DynamicLinker(mock_emulator)
        
        addr = linker.resolve_symbol("nonexistent")
        
        assert addr == 0
    
    def test_resolve_symbol_from_hook(self, mock_emulator):
        """Test resolve_symbol returns hooked address."""
        linker = DynamicLinker(mock_emulator)
        linker._symbol_hooks["malloc"] = 0xCAFE0000
        
        addr = linker.resolve_symbol("malloc")
        
        assert addr == 0xCAFE0000
    
    def test_resolve_symbol_from_global(self, mock_emulator):
        """Test resolve_symbol from global table."""
        linker = DynamicLinker(mock_emulator)
        
        lib = LoadedLibrary("libc.so", "/libc.so", 0x70000000, 0x10000)
        linker._global_symbols["malloc"] = (lib, 0x70001000)
        
        addr = linker.resolve_symbol("malloc")
        
        assert addr == 0x70001000
    
    def test_resolve_symbol_from_library_export(self, mock_emulator):
        """Test resolve_symbol from library exports."""
        linker = DynamicLinker(mock_emulator)
        
        lib = LoadedLibrary("libc.so", "/libc.so", 0x70000000, 0x10000)
        lib.exported_symbols["free"] = 0x70002000
        linker._libraries["libc.so"] = lib
        
        addr = linker.resolve_symbol("free")
        
        assert addr == 0x70002000
    
    def test_resolve_symbol_hook_priority(self, mock_emulator):
        """Test hook takes priority over global symbols."""
        linker = DynamicLinker(mock_emulator)
        
        lib = LoadedLibrary("libc.so", "/libc.so", 0x70000000, 0x10000)
        linker._global_symbols["malloc"] = (lib, 0x70001000)
        linker._symbol_hooks["malloc"] = 0xDEAD0000
        
        addr = linker.resolve_symbol("malloc")
        
        assert addr == 0xDEAD0000  # Hook takes priority


# =============================================================================
# Symbol Hook Tests
# =============================================================================

class TestDynamicLinkerSymbolHooks:
    """Tests for DynamicLinker symbol hooks."""
    
    def test_add_symbol_hook(self, mock_emulator):
        """Test adding symbol hook."""
        linker = DynamicLinker(mock_emulator)
        
        linker.add_symbol_hook("malloc", 0xCAFE0000)
        
        assert linker._symbol_hooks["malloc"] == 0xCAFE0000
    
    def test_remove_symbol_hook(self, mock_emulator):
        """Test removing symbol hook."""
        linker = DynamicLinker(mock_emulator)
        linker._symbol_hooks["malloc"] = 0xCAFE0000
        
        result = linker.remove_symbol_hook("malloc")
        
        assert result is True
        assert "malloc" not in linker._symbol_hooks
    
    def test_remove_symbol_hook_not_exists(self, mock_emulator):
        """Test removing non-existent hook."""
        linker = DynamicLinker(mock_emulator)
        
        result = linker.remove_symbol_hook("nonexistent")
        
        assert result is False


# =============================================================================
# Stub Creation Tests
# =============================================================================

class TestDynamicLinkerStubs:
    """Tests for DynamicLinker stub creation."""
    
    def test_create_stub_64bit(self, mock_emulator):
        """Test creating stub on 64-bit."""
        mock_emulator.arch = "arm64"
        linker = DynamicLinker(mock_emulator)
        
        stub_addr = linker._create_stub("undefined_func")
        
        assert stub_addr == linker._stub_base
        mock_emulator.uc.mem_write.assert_called()
    
    def test_create_stub_32bit(self, mock_emulator):
        """Test creating stub on 32-bit."""
        mock_emulator.arch = "arm"
        linker = DynamicLinker(mock_emulator)
        
        stub_addr = linker._create_stub("undefined_func")
        
        assert stub_addr == linker._stub_base
    
    def test_create_stub_cached(self, mock_emulator):
        """Test stub is cached for same symbol."""
        linker = DynamicLinker(mock_emulator)
        
        stub1 = linker._create_stub("func")
        stub2 = linker._create_stub("func")
        
        assert stub1 == stub2
    
    def test_create_multiple_stubs(self, mock_emulator):
        """Test creating multiple different stubs."""
        linker = DynamicLinker(mock_emulator)
        
        stub1 = linker._create_stub("func1")
        stub2 = linker._create_stub("func2")
        stub3 = linker._create_stub("func3")
        
        assert stub1 != stub2
        assert stub2 != stub3
        assert stub1 < stub2 < stub3


# =============================================================================
# Write Pointer Tests
# =============================================================================

class TestDynamicLinkerWritePtr:
    """Tests for DynamicLinker _write_ptr."""
    
    def test_write_ptr_64bit(self, mock_emulator):
        """Test writing pointer on 64-bit."""
        mock_emulator.arch = "arm64"
        linker = DynamicLinker(mock_emulator)
        
        linker._write_ptr(0x1000, 0x7FFFFFFFF000)
        
        expected = struct.pack('<Q', 0x7FFFFFFFF000)
        mock_emulator.uc.mem_write.assert_called_with(0x1000, expected)
    
    def test_write_ptr_32bit(self, mock_emulator):
        """Test writing pointer on 32-bit."""
        mock_emulator.arch = "arm"
        linker = DynamicLinker(mock_emulator)
        
        linker._write_ptr(0x1000, 0x70001000)
        
        expected = struct.pack('<I', 0x70001000)
        mock_emulator.uc.mem_write.assert_called_with(0x1000, expected)
    
    def test_write_ptr_32bit_truncates(self, mock_emulator):
        """Test 32-bit truncates large values."""
        mock_emulator.arch = "arm"
        linker = DynamicLinker(mock_emulator)
        
        linker._write_ptr(0x1000, 0xFFFFFFFF12345678)
        
        expected = struct.pack('<I', 0x12345678)  # Truncated
        mock_emulator.uc.mem_write.assert_called_with(0x1000, expected)


# =============================================================================
# Read String Tests
# =============================================================================

class TestDynamicLinkerReadString:
    """Tests for DynamicLinker _read_string."""
    
    def test_read_string(self, mock_emulator):
        """Test reading null-terminated string."""
        linker = DynamicLinker(mock_emulator)
        data = b"hello\x00world\x00"
        
        result = linker._read_string(data, 0)
        
        assert result == "hello"
    
    def test_read_string_offset(self, mock_emulator):
        """Test reading string at offset."""
        linker = DynamicLinker(mock_emulator)
        data = b"hello\x00world\x00"
        
        result = linker._read_string(data, 6)
        
        assert result == "world"
    
    def test_read_string_no_null(self, mock_emulator):
        """Test reading string with no null terminator."""
        linker = DynamicLinker(mock_emulator)
        data = b"no terminator"
        
        result = linker._read_string(data, 0)
        
        assert result == ""
    
    def test_read_string_empty(self, mock_emulator):
        """Test reading empty string."""
        linker = DynamicLinker(mock_emulator)
        data = b"\x00rest"
        
        result = linker._read_string(data, 0)
        
        assert result == ""


# =============================================================================
# Library Query Tests
# =============================================================================

class TestDynamicLinkerQueries:
    """Tests for DynamicLinker query methods."""
    
    def test_get_library(self, mock_emulator):
        """Test get_library by name."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        linker._libraries["test.so"] = lib
        
        result = linker.get_library("test.so")
        
        assert result is lib
    
    def test_get_library_not_found(self, mock_emulator):
        """Test get_library returns None for not found."""
        linker = DynamicLinker(mock_emulator)
        
        result = linker.get_library("nonexistent.so")
        
        assert result is None
    
    def test_get_library_at(self, mock_emulator):
        """Test get_library_at by address."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        linker._libraries["test.so"] = lib
        
        result = linker.get_library_at(0x70005000)
        
        assert result is lib
    
    def test_get_library_at_boundary(self, mock_emulator):
        """Test get_library_at at exact boundary."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        linker._libraries["test.so"] = lib
        
        # At base
        result = linker.get_library_at(0x70000000)
        assert result is lib
        
        # Just before end
        result = linker.get_library_at(0x7000FFFF)
        assert result is lib
    
    def test_get_library_at_not_found(self, mock_emulator):
        """Test get_library_at returns None."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        linker._libraries["test.so"] = lib
        
        # Outside range
        result = linker.get_library_at(0x60000000)
        assert result is None
    
    def test_list_libraries(self, mock_emulator):
        """Test list_libraries."""
        linker = DynamicLinker(mock_emulator)
        lib1 = LoadedLibrary("a.so", "/a.so", 0x70000000, 0x1000)
        lib2 = LoadedLibrary("b.so", "/b.so", 0x80000000, 0x1000)
        linker._libraries["a.so"] = lib1
        linker._libraries["b.so"] = lib2
        
        result = linker.list_libraries()
        
        assert len(result) == 2
        assert lib1 in result
        assert lib2 in result
    
    def test_list_symbols_all(self, mock_emulator):
        """Test list_symbols for all libraries."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        linker._global_symbols["func1"] = (lib, 0x70001000)
        linker._global_symbols["func2"] = (lib, 0x70002000)
        
        result = linker.list_symbols()
        
        assert result["func1"] == 0x70001000
        assert result["func2"] == 0x70002000
    
    def test_list_symbols_for_library(self, mock_emulator):
        """Test list_symbols for specific library."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        lib.exported_symbols["func1"] = 0x70001000
        linker._libraries["test.so"] = lib
        
        result = linker.list_symbols("test.so")
        
        assert result["func1"] == 0x70001000
    
    def test_list_symbols_for_nonexistent_library(self, mock_emulator):
        """Test list_symbols for non-existent library."""
        linker = DynamicLinker(mock_emulator)
        
        result = linker.list_symbols("nonexistent.so")
        
        assert result == {}


# =============================================================================
# Callback Tests
# =============================================================================

class TestDynamicLinkerCallbacks:
    """Tests for DynamicLinker callbacks."""
    
    def test_on_library_load_callback(self, mock_emulator):
        """Test on_library_load callback registration."""
        linker = DynamicLinker(mock_emulator)
        
        callback = Mock()
        linker.on_library_load(callback)
        
        assert callback in linker._on_library_load
    
    def test_on_symbol_resolve_callback(self, mock_emulator):
        """Test on_symbol_resolve callback registration."""
        linker = DynamicLinker(mock_emulator)
        
        callback = Mock()
        linker.on_symbol_resolve(callback)
        
        assert callback in linker._on_symbol_resolve
    
    def test_symbol_resolve_triggers_callback(self, mock_emulator):
        """Test resolving symbol triggers callback."""
        linker = DynamicLinker(mock_emulator)
        
        lib = LoadedLibrary("libc.so", "/libc.so", 0x70000000, 0x10000)
        linker._global_symbols["malloc"] = (lib, 0x70001000)
        
        callback = Mock()
        linker.on_symbol_resolve(callback)
        
        linker.resolve_symbol("malloc")
        
        callback.assert_called_once_with("malloc", 0x70001000)


# =============================================================================
# Init/Fini Tests
# =============================================================================

class TestDynamicLinkerInitFini:
    """Tests for DynamicLinker init/fini calling."""
    
    def test_call_init_already_initialized(self, mock_emulator):
        """Test call_init skips already initialized."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary(
            "test.so", "/test.so", 0x70000000, 0x10000,
            initialized=True
        )
        
        linker.call_init(lib)
        
        # Should not attempt to call init func
        mock_emulator.uc.emu_start.assert_not_called()
    
    def test_call_init_sets_initialized(self, mock_emulator):
        """Test call_init sets initialized flag."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        
        linker.call_init(lib)
        
        assert lib.initialized is True
    
    def test_call_init_with_init_func(self, mock_emulator):
        """Test call_init calls .init function."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary(
            "test.so", "/test.so", 0x70000000, 0x10000,
            init_func=0x70001000
        )
        
        linker.call_init(lib)
        
        mock_emulator.uc.emu_start.assert_called()
    
    def test_call_init_with_init_array(self, mock_emulator):
        """Test call_init calls init_array functions."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary(
            "test.so", "/test.so", 0x70000000, 0x10000,
            init_array=[0x70001000, 0x70002000, 0x70003000]
        )
        
        linker.call_init(lib)
        
        # Should call each init_array entry
        assert mock_emulator.uc.emu_start.call_count == 3
    
    def test_call_init_calls_dependencies_first(self, mock_emulator):
        """Test call_init calls dependencies first."""
        linker = DynamicLinker(mock_emulator)
        
        dep = LoadedLibrary("dep.so", "/dep.so", 0x60000000, 0x1000)
        lib = LoadedLibrary(
            "test.so", "/test.so", 0x70000000, 0x10000,
            needed=["dep.so"]
        )
        
        linker._libraries["dep.so"] = dep
        
        linker.call_init(lib)
        
        assert dep.initialized is True
        assert lib.initialized is True
    
    def test_call_fini_with_fini_func(self, mock_emulator):
        """Test call_fini calls .fini function."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary(
            "test.so", "/test.so", 0x70000000, 0x10000,
            fini_func=0x70005000
        )
        
        linker.call_fini(lib)
        
        mock_emulator.uc.emu_start.assert_called()
    
    def test_call_fini_with_fini_array(self, mock_emulator):
        """Test call_fini calls fini_array in reverse."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary(
            "test.so", "/test.so", 0x70000000, 0x10000,
            fini_array=[0x70001000, 0x70002000]
        )
        
        linker.call_fini(lib)
        
        assert mock_emulator.uc.emu_start.call_count == 2


# =============================================================================
# _call_function Tests
# =============================================================================

class TestDynamicLinkerCallFunction:
    """Tests for DynamicLinker _call_function."""
    
    def test_call_function_sets_lr(self, mock_emulator):
        """Test _call_function sets LR register."""
        linker = DynamicLinker(mock_emulator)
        
        linker._call_function(0x1000)
        
        mock_emulator.uc.reg_write.assert_called()
    
    def test_call_function_returns_result(self, mock_emulator):
        """Test _call_function returns result."""
        mock_emulator.uc.reg_read.return_value = 42
        linker = DynamicLinker(mock_emulator)
        
        result = linker._call_function(0x1000)
        
        assert result == 42
    
    def test_call_function_handles_exception(self, mock_emulator):
        """Test _call_function handles exception."""
        mock_emulator.uc.emu_start.side_effect = Exception("Error")
        mock_emulator.uc.reg_read.return_value = 0
        linker = DynamicLinker(mock_emulator)
        
        # Should not raise
        result = linker._call_function(0x1000)
        
        assert result == 0


# =============================================================================
# Load Size Calculation Tests
# =============================================================================

class TestDynamicLinkerLoadSize:
    """Tests for DynamicLinker _calculate_load_size."""
    
    def test_calculate_load_size_no_segments(self, mock_emulator):
        """Test load size with no PT_LOAD segments."""
        linker = DynamicLinker(mock_emulator)
        
        elf = Mock()
        elf.program_headers = []
        
        size = linker._calculate_load_size(elf)
        
        assert size == 0
    
    def test_calculate_load_size_single_segment(self, mock_emulator):
        """Test load size with single segment."""
        linker = DynamicLinker(mock_emulator)
        
        phdr = Mock()
        phdr.p_type = 1  # PT_LOAD
        phdr.p_vaddr = 0
        phdr.p_memsz = 0x5000
        
        elf = Mock()
        elf.program_headers = [phdr]
        
        size = linker._calculate_load_size(elf)
        
        assert size == 0x5000
    
    def test_calculate_load_size_multiple_segments(self, mock_emulator):
        """Test load size with multiple segments."""
        linker = DynamicLinker(mock_emulator)
        
        phdr1 = Mock()
        phdr1.p_type = 1  # PT_LOAD
        phdr1.p_vaddr = 0
        phdr1.p_memsz = 0x1000
        
        phdr2 = Mock()
        phdr2.p_type = 1  # PT_LOAD
        phdr2.p_vaddr = 0x2000
        phdr2.p_memsz = 0x3000
        
        elf = Mock()
        elf.program_headers = [phdr1, phdr2]
        
        size = linker._calculate_load_size(elf)
        
        # From 0 to 0x5000, aligned to page
        assert size == 0x5000
    
    def test_calculate_load_size_page_aligned(self, mock_emulator):
        """Test load size is page aligned."""
        linker = DynamicLinker(mock_emulator)
        
        phdr = Mock()
        phdr.p_type = 1  # PT_LOAD
        phdr.p_vaddr = 0
        phdr.p_memsz = 0x5001  # Not aligned
        
        elf = Mock()
        elf.program_headers = [phdr]
        
        size = linker._calculate_load_size(elf)
        
        assert size == 0x6000  # Rounded up


# =============================================================================
# Apply Relocation Tests
# =============================================================================

class TestDynamicLinkerRelocations:
    """Tests for DynamicLinker relocation processing."""
    
    def test_apply_relocation_relative(self, mock_emulator):
        """Test applying R_*_RELATIVE relocation."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        
        linker._apply_relocation(lib, 0x1000, R_AARCH64.RELATIVE, 0, 0x2000)
        
        expected = struct.pack('<Q', 0x70000000 + 0x2000)
        mock_emulator.uc.mem_write.assert_called_with(0x70001000, expected)
    
    def test_apply_relocation_glob_dat(self, mock_emulator):
        """Test applying R_*_GLOB_DAT relocation."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        
        sym = ElfSymbol("func", 0x1000, 0x10, 0x12, 0, 1)
        lib.symbols["func"] = sym
        linker._global_symbols["func"] = (lib, 0x70001000)
        
        linker._apply_relocation(lib, 0x2000, R_AARCH64.GLOB_DAT, 0, 0)
        
        mock_emulator.uc.mem_write.assert_called()
    
    def test_apply_relocation_creates_stub_for_undefined(self, mock_emulator):
        """Test creating stub for undefined symbol."""
        linker = DynamicLinker(mock_emulator)
        lib = LoadedLibrary("test.so", "/test.so", 0x70000000, 0x10000)
        
        sym = ElfSymbol("undefined_func", 0, 0, 0x12, 0, 0)  # Undefined
        lib.symbols["undefined_func"] = sym
        
        linker._apply_relocation(lib, 0x2000, R_AARCH64.JUMP_SLOT, 0, 0)
        
        # Should create stub and write it
        mock_emulator.uc.mem_write.assert_called()


# =============================================================================
# Edge Cases
# =============================================================================

class TestDynamicLinkerEdgeCases:
    """Edge case tests for DynamicLinker."""
    
    def test_load_library_already_loaded(self, mock_emulator, tmp_path):
        """Test loading already loaded library returns cached."""
        # Create minimal ELF file
        lib_file = tmp_path / "libtest.so"
        # Write minimal valid ELF header
        lib_file.write_bytes(b'\x7fELF' + b'\x00' * 60)
        
        linker = DynamicLinker(mock_emulator)
        
        lib = LoadedLibrary("libtest.so", str(lib_file), 0x70000000, 0x10000)
        linker._libraries["libtest.so"] = lib
        
        result = linker.load_library(str(lib_file))
        
        assert result is lib
    
    def test_load_library_not_found(self, mock_emulator):
        """Test loading non-existent library."""
        linker = DynamicLinker(mock_emulator)
        
        result = linker.load_library("nonexistent.so")
        
        assert result is None
    
    def test_create_stub_maps_memory(self, mock_emulator):
        """Test stub creation maps memory."""
        mock_emulator.uc.mem_map.side_effect = [None]  # First call succeeds
        linker = DynamicLinker(mock_emulator)
        
        linker._create_stub("func")
        
        mock_emulator.uc.mem_map.assert_called()
    
    def test_create_stub_handles_already_mapped(self, mock_emulator):
        """Test stub creation handles already mapped memory."""
        mock_emulator.uc.mem_map.side_effect = Exception("Already mapped")
        linker = DynamicLinker(mock_emulator)
        
        # Should not raise
        stub = linker._create_stub("func")
        
        assert stub is not None
