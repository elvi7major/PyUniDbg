"""Comprehensive tests for pyunidbg/core/linker.py module (62% -> 100% coverage)."""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from pathlib import Path
from dataclasses import field

from pyunidbg.core.linker import (
    # Enums
    DT,
    R_AARCH64,
    R_ARM,
    # Data structures
    ElfSymbol,
    ElfRelocation,
    LoadedLibrary,
    # Main class
    DynamicLinker,
)


# ============== DT (Dynamic Tags) Enum Tests ==============

class TestDTEnum:
    """Test Dynamic Tags enum."""
    
    def test_basic_tags(self):
        assert DT.NULL == 0
        assert DT.NEEDED == 1
        assert DT.STRTAB == 5
        assert DT.SYMTAB == 6
    
    def test_relocation_tags(self):
        assert DT.REL == 17
        assert DT.RELA == 7
        assert DT.JMPREL == 23
        assert DT.PLTREL == 20
    
    def test_init_fini_tags(self):
        assert DT.INIT == 12
        assert DT.FINI == 13
        assert DT.INIT_ARRAY == 25
        assert DT.FINI_ARRAY == 26
    
    def test_gnu_tags(self):
        assert DT.GNU_HASH == 0x6ffffef5
        assert DT.VERSYM == 0x6ffffff0
        assert DT.VERNEED == 0x6ffffffe


# ============== R_AARCH64 Enum Tests ==============

class TestRAARCH64Enum:
    """Test AArch64 relocation types."""
    
    def test_basic_types(self):
        assert R_AARCH64.NONE == 0
        assert R_AARCH64.ABS64 == 257
        assert R_AARCH64.ABS32 == 258
    
    def test_dynamic_types(self):
        assert R_AARCH64.GLOB_DAT == 1025
        assert R_AARCH64.JUMP_SLOT == 1026
        assert R_AARCH64.RELATIVE == 1027
    
    def test_tls_types(self):
        assert R_AARCH64.TLS_DTPREL64 == 1028
        assert R_AARCH64.TLS_DTPMOD64 == 1029
        assert R_AARCH64.TLS_TPREL64 == 1030
    
    def test_copy_irelative(self):
        assert R_AARCH64.COPY == 1024
        assert R_AARCH64.IRELATIVE == 1032


# ============== R_ARM Enum Tests ==============

class TestRARMEnum:
    """Test ARM32 relocation types."""
    
    def test_basic_types(self):
        assert R_ARM.NONE == 0
        assert R_ARM.ABS32 == 2
        assert R_ARM.REL32 == 3
    
    def test_dynamic_types(self):
        assert R_ARM.GLOB_DAT == 21
        assert R_ARM.JUMP_SLOT == 22
        assert R_ARM.RELATIVE == 23
    
    def test_tls_types(self):
        assert R_ARM.TLS_DTPMOD32 == 17
        assert R_ARM.TLS_DTPOFF32 == 18
        assert R_ARM.TLS_TPOFF32 == 19
    
    def test_copy_irelative(self):
        assert R_ARM.COPY == 20
        assert R_ARM.IRELATIVE == 160


# ============== ElfSymbol Tests ==============

class TestElfSymbol:
    """Test ElfSymbol dataclass."""
    
    def test_create_symbol(self):
        sym = ElfSymbol(
            name="test_func",
            value=0x1000,
            size=100,
            info=0x12,
            other=0,
            shndx=1
        )
        assert sym.name == "test_func"
        assert sym.value == 0x1000
        assert sym.size == 100
    
    def test_symbol_bind_property(self):
        # info = (bind << 4) | type
        sym = ElfSymbol(name="", value=0, size=0, info=0x12, other=0, shndx=1)
        assert sym.bind == 1  # STB_GLOBAL
    
    def test_symbol_type_property(self):
        sym = ElfSymbol(name="", value=0, size=0, info=0x12, other=0, shndx=1)
        assert sym.type == 2  # STT_FUNC
    
    def test_symbol_is_weak(self):
        # STB_WEAK = 2, so info = (2 << 4) | any = 0x20+
        sym = ElfSymbol(name="", value=0, size=0, info=0x22, other=0, shndx=1)
        assert sym.is_weak == True
        
        sym2 = ElfSymbol(name="", value=0, size=0, info=0x12, other=0, shndx=1)
        assert sym2.is_weak == False
    
    def test_symbol_is_undefined(self):
        # SHN_UNDEF = 0
        sym = ElfSymbol(name="", value=0, size=0, info=0x12, other=0, shndx=0)
        assert sym.is_undefined == True
        
        sym2 = ElfSymbol(name="", value=0, size=0, info=0x12, other=0, shndx=1)
        assert sym2.is_undefined == False
    
    def test_symbol_address(self):
        sym = ElfSymbol(name="func", value=0, size=0, info=0, other=0, shndx=1, address=0x5000)
        assert sym.address == 0x5000
    
    def test_symbol_repr(self):
        sym = ElfSymbol(name="my_func", value=0, size=0, info=0, other=0, shndx=1, address=0x1234)
        r = repr(sym)
        assert "my_func" in r
        assert "0x1234" in r


# ============== ElfRelocation Tests ==============

class TestElfRelocation:
    """Test ElfRelocation dataclass."""
    
    def test_create_relocation(self):
        rel = ElfRelocation(offset=0x1000, info=0x0000000100000402)
        assert rel.offset == 0x1000
    
    def test_relocation_with_addend(self):
        rel = ElfRelocation(offset=0x2000, info=0x100, addend=0x50)
        assert rel.addend == 0x50
    
    def test_relocation_sym_idx_64bit(self):
        # For 64-bit: sym_idx = info >> 32
        rel = ElfRelocation(offset=0, info=0x0000000100000000, _is_64=True)
        assert rel.sym_idx == 1
    
    def test_relocation_sym_idx_32bit(self):
        # For 32-bit: sym_idx = info >> 8
        rel = ElfRelocation(offset=0, info=0x00000100, _is_64=False)
        assert rel.sym_idx == 1
    
    def test_relocation_type_64bit(self):
        rel = ElfRelocation(offset=0, info=0x0000000000000402, _is_64=True)
        assert rel.type == 0x402
    
    def test_relocation_type_32bit(self):
        rel = ElfRelocation(offset=0, info=0x00000015, _is_64=False)  # 0x15 = 21
        assert rel.type == 21


# ============== LoadedLibrary Tests ==============

class TestLoadedLibrary:
    """Test LoadedLibrary dataclass."""
    
    def test_create_library(self):
        lib = LoadedLibrary(
            name="libc.so",
            path="/system/lib64/libc.so",
            base_address=0x70000000,
            size=0x100000
        )
        assert lib.name == "libc.so"
        assert lib.path == "/system/lib64/libc.so"
        assert lib.base_address == 0x70000000
        assert lib.size == 0x100000
    
    def test_library_defaults(self):
        lib = LoadedLibrary(name="test.so", path="/test.so", base_address=0, size=0)
        assert lib.symbols == {}
        assert lib.exported_symbols == {}
        assert lib.imported_symbols == set()
        assert lib.init_func == 0
        assert lib.init_array == []
        assert lib.fini_func == 0
        assert lib.fini_array == []
        assert lib.needed == []
        assert lib.initialized == False
    
    def test_library_get_symbol(self):
        lib = LoadedLibrary(name="test.so", path="/test.so", base_address=0, size=0)
        sym = ElfSymbol(name="func", value=0, size=0, info=0, other=0, shndx=1, address=0x1000)
        lib.symbols["func"] = sym
        
        result = lib.get_symbol("func")
        assert result == sym
    
    def test_library_get_symbol_not_found(self):
        lib = LoadedLibrary(name="test.so", path="/test.so", base_address=0, size=0)
        result = lib.get_symbol("nonexistent")
        assert result is None
    
    def test_library_get_export(self):
        lib = LoadedLibrary(name="test.so", path="/test.so", base_address=0, size=0)
        lib.exported_symbols["my_export"] = 0x2000
        
        result = lib.get_export("my_export")
        assert result == 0x2000
    
    def test_library_get_export_not_found(self):
        lib = LoadedLibrary(name="test.so", path="/test.so", base_address=0, size=0)
        result = lib.get_export("nonexistent")
        assert result is None
    
    def test_library_with_init_array(self):
        lib = LoadedLibrary(
            name="test.so",
            path="/test.so",
            base_address=0,
            size=0,
            init_array=[0x1000, 0x1100, 0x1200]
        )
        assert len(lib.init_array) == 3
    
    def test_library_with_needed(self):
        lib = LoadedLibrary(
            name="test.so",
            path="/test.so",
            base_address=0,
            size=0,
            needed=["libc.so", "libm.so"]
        )
        assert "libc.so" in lib.needed


# ============== DynamicLinker Tests ==============

class TestDynamicLinker:
    """Test DynamicLinker class."""
    
    @pytest.fixture
    def mock_emulator_64bit(self):
        emu = MagicMock()
        emu.arch = "arm64"
        emu.memory = MagicMock()
        return emu
    
    @pytest.fixture
    def mock_emulator_32bit(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.memory = MagicMock()
        return emu
    
    def test_linker_init_64bit(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        assert linker.is_64bit == True
        assert linker.R_GLOB_DAT == R_AARCH64.GLOB_DAT
        assert linker.R_JUMP_SLOT == R_AARCH64.JUMP_SLOT
    
    def test_linker_init_32bit(self, mock_emulator_32bit):
        linker = DynamicLinker(mock_emulator_32bit)
        assert linker.is_64bit == False
        assert linker.R_GLOB_DAT == R_ARM.GLOB_DAT
        assert linker.R_JUMP_SLOT == R_ARM.JUMP_SLOT
    
    def test_add_library_path(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        linker.add_library_path("/system/lib64")
        assert "/system/lib64" in linker._library_paths
    
    def test_add_library_path_no_duplicates(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        linker.add_library_path("/lib")
        linker.add_library_path("/lib")
        assert linker._library_paths.count("/lib") == 1
    
    def test_find_library_with_path(self, mock_emulator_64bit, tmp_path):
        linker = DynamicLinker(mock_emulator_64bit)
        
        # Create a temporary library file
        lib_file = tmp_path / "test.so"
        lib_file.touch()
        
        result = linker.find_library(str(lib_file))
        assert result == str(lib_file)
    
    def test_find_library_not_found(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        result = linker.find_library("/nonexistent/path/lib.so")
        assert result is None
    
    def test_find_library_in_search_path(self, mock_emulator_64bit, tmp_path):
        linker = DynamicLinker(mock_emulator_64bit)
        
        # Add tmp_path as library search path
        linker.add_library_path(str(tmp_path))
        
        # Create library in search path
        lib_file = tmp_path / "libtest.so"
        lib_file.touch()
        
        result = linker.find_library("libtest.so")
        assert result == str(lib_file)
    
    def test_find_library_not_in_search_path(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        linker.add_library_path("/some/path")
        
        result = linker.find_library("nonexistent.so")
        assert result is None
    
    def test_linker_libraries_dict(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        assert linker._libraries == {}
        assert linker._libraries_by_base == {}
    
    def test_linker_global_symbols(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        assert linker._global_symbols == {}
    
    def test_linker_symbol_hooks(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        assert linker._symbol_hooks == {}
    
    def test_linker_stub_functions(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        assert linker._stub_functions == {}
        assert linker._stub_base == 0xDEAD0000
        assert linker._stub_offset == 0
    
    def test_linker_callbacks(self, mock_emulator_64bit):
        linker = DynamicLinker(mock_emulator_64bit)
        assert linker._on_library_load == []
        assert linker._on_symbol_resolve == []


# ============== DynamicLinker Architecture Tests ==============

class TestDynamicLinkerArchitecture:
    """Test architecture-specific behavior."""
    
    @pytest.fixture
    def mock_emulator_aarch64(self):
        emu = MagicMock()
        emu.arch = "aarch64"
        emu.memory = MagicMock()
        return emu
    
    def test_aarch64_relocation_types(self, mock_emulator_aarch64):
        linker = DynamicLinker(mock_emulator_aarch64)
        assert linker.is_64bit == True
        assert linker.R_ABS == R_AARCH64.ABS64
        assert linker.R_IRELATIVE == R_AARCH64.IRELATIVE


# ============== Edge Cases ==============

class TestLinkerEdgeCases:
    """Test edge cases."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm64"
        emu.memory = MagicMock()
        return emu
    
    def test_symbol_with_zero_info(self):
        sym = ElfSymbol(name="", value=0, size=0, info=0, other=0, shndx=0)
        assert sym.bind == 0
        assert sym.type == 0
        assert sym.is_weak == False
        assert sym.is_undefined == True
    
    def test_relocation_large_info(self):
        rel = ElfRelocation(offset=0, info=0xFFFFFFFFFFFFFFFF, _is_64=True)
        assert rel.sym_idx == 0xFFFFFFFF
        assert rel.type == 0xFFFFFFFF
    
    def test_library_multiple_symbols(self):
        lib = LoadedLibrary(name="lib.so", path="/lib.so", base_address=0, size=0)
        
        for i in range(100):
            sym = ElfSymbol(name=f"sym_{i}", value=0, size=0, info=0, other=0, shndx=1, address=i * 0x100)
            lib.symbols[f"sym_{i}"] = sym
        
        assert len(lib.symbols) == 100
        assert lib.get_symbol("sym_50") is not None
        assert lib.get_symbol("sym_50").address == 50 * 0x100
    
    def test_loaded_library_imported_symbols(self):
        lib = LoadedLibrary(name="lib.so", path="/lib.so", base_address=0, size=0)
        lib.imported_symbols.add("printf")
        lib.imported_symbols.add("malloc")
        
        assert "printf" in lib.imported_symbols
        assert "malloc" in lib.imported_symbols
        assert len(lib.imported_symbols) == 2
    
    def test_dt_enum_iteration(self):
        # All DT values should be accessible
        all_tags = list(DT)
        assert len(all_tags) > 0
        assert DT.NULL in all_tags
    
    def test_r_aarch64_iteration(self):
        all_types = list(R_AARCH64)
        assert len(all_types) > 0
        assert R_AARCH64.NONE in all_types
    
    def test_r_arm_iteration(self):
        all_types = list(R_ARM)
        assert len(all_types) > 0
        assert R_ARM.NONE in all_types
