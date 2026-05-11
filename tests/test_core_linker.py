"""Tests for core linker, symbols, and library loading."""

import pytest
from pyunidbg.core import Emulator
from pyunidbg.core.linker import DynamicLinker, LoadedLibrary, ElfSymbol, ElfRelocation
from pyunidbg.core.symbols import SymbolTable, Symbol, SymbolType, SymbolVisibility, JNIMethod


class TestDynamicLinker:
    """Test DynamicLinker class."""
    
    def test_linker_creation(self):
        """Test creating DynamicLinker."""
        emu = Emulator()
        linker = DynamicLinker(emu)
        
        assert linker is not None
        assert linker.emulator is emu
    
    def test_find_nonexistent_library(self):
        """Test finding non-existent library returns None."""
        emu = Emulator()
        linker = DynamicLinker(emu)
        
        found = linker.find_library("nonexistent.so")
        assert found is None


class TestElfSymbol:
    """Test ElfSymbol dataclass."""
    
    def test_elf_symbol_creation(self):
        """Test creating ElfSymbol."""
        sym = ElfSymbol(
            name="malloc",
            value=0x1000,
            size=0x100,
            info=0x12,  # STB_GLOBAL | STT_FUNC
            other=0,
            shndx=1
        )
        
        assert sym.name == "malloc"
        assert sym.value == 0x1000
        assert sym.size == 0x100
    
    def test_elf_symbol_bind(self):
        """Test ElfSymbol bind property."""
        sym = ElfSymbol(
            name="test",
            value=0x1000,
            size=0x10,
            info=0x12,  # STB_GLOBAL (1) << 4 | STT_FUNC (2)
            other=0,
            shndx=1
        )
        
        assert sym.bind == 1  # STB_GLOBAL
    
    def test_elf_symbol_type(self):
        """Test ElfSymbol type property."""
        sym = ElfSymbol(
            name="test",
            value=0x1000,
            size=0x10,
            info=0x12,  # STB_GLOBAL (1) << 4 | STT_FUNC (2)
            other=0,
            shndx=1
        )
        
        assert sym.type == 2  # STT_FUNC
    
    def test_elf_symbol_is_weak(self):
        """Test ElfSymbol is_weak property."""
        weak_sym = ElfSymbol(
            name="weak_func",
            value=0x1000,
            size=0x10,
            info=0x22,  # STB_WEAK (2) << 4 | STT_FUNC (2)
            other=0,
            shndx=1
        )
        
        assert weak_sym.is_weak
    
    def test_elf_symbol_is_undefined(self):
        """Test ElfSymbol is_undefined property."""
        undef_sym = ElfSymbol(
            name="external_func",
            value=0,
            size=0,
            info=0x12,
            other=0,
            shndx=0  # SHN_UNDEF
        )
        
        assert undef_sym.is_undefined
    
    def test_elf_symbol_repr(self):
        """Test ElfSymbol repr."""
        sym = ElfSymbol(
            name="test",
            value=0x1000,
            size=0x10,
            info=0x12,
            other=0,
            shndx=1,
            address=0x70001000
        )
        
        repr_str = repr(sym)
        assert "test" in repr_str
        assert "0x70001000" in repr_str


class TestElfRelocation:
    """Test ElfRelocation dataclass."""
    
    def test_elf_relocation_creation(self):
        """Test creating ElfRelocation."""
        reloc = ElfRelocation(
            offset=0x1000,
            info=0x0000000100000402,  # sym_idx=1, type=R_AARCH64_JUMP_SLOT
            addend=0
        )
        
        assert reloc.offset == 0x1000
        assert reloc.addend == 0


class TestLoadedLibrary:
    """Test LoadedLibrary dataclass."""
    
    def test_loaded_library_creation(self):
        """Test creating LoadedLibrary."""
        lib = LoadedLibrary(
            name="libtest.so",
            path="/system/lib64/libtest.so",
            base_address=0x70000000,
            size=0x50000
        )
        
        assert lib.name == "libtest.so"
        assert lib.base_address == 0x70000000
        assert lib.size == 0x50000
    
    def test_loaded_library_get_symbol(self):
        """Test LoadedLibrary get_symbol."""
        lib = LoadedLibrary(
            name="lib.so",
            path="/lib.so",
            base_address=0x70000000,
            size=0x10000
        )
        
        sym = ElfSymbol("test", 0x1000, 0x10, 0x12, 0, 1)
        lib.symbols["test"] = sym
        
        found = lib.get_symbol("test")
        assert found == sym
        
        not_found = lib.get_symbol("nonexistent")
        assert not_found is None
    
    def test_loaded_library_get_export(self):
        """Test LoadedLibrary get_export."""
        lib = LoadedLibrary(
            name="lib.so",
            path="/lib.so",
            base_address=0x70000000,
            size=0x10000
        )
        
        lib.exported_symbols["malloc"] = 0x70001000
        
        addr = lib.get_export("malloc")
        assert addr == 0x70001000


class TestSymbolTable:
    """Test SymbolTable class."""
    
    def test_symbol_table_creation(self):
        """Test creating SymbolTable."""
        table = SymbolTable()
        
        assert table is not None
    
    def test_add_symbol(self):
        """Test adding symbol to table."""
        table = SymbolTable()
        
        sym = Symbol(
            name="test_func",
            address=0x40001000,
            type=SymbolType.FUNCTION
        )
        
        table.add_symbol(sym)
        
        found = table.find("test_func")
        assert found is not None
        assert found.address == 0x40001000
    
    def test_find_by_address(self):
        """Test finding symbol by address."""
        table = SymbolTable()
        
        sym = Symbol(
            name="my_func",
            address=0x50000000,
            type=SymbolType.FUNCTION,
            size=0x100
        )
        table.add_symbol(sym)
        
        found = table.find_at(0x50000000)
        assert found is not None
        assert found.name == "my_func"
    
    def test_find_containing(self):
        """Test finding symbol containing address."""
        table = SymbolTable()
        
        sym = Symbol(
            name="big_func",
            address=0x50000000,
            type=SymbolType.FUNCTION,
            size=0x1000
        )
        table.add_symbol(sym)
        
        found = table.find_containing(0x50000500)
        assert found is not None
        assert found.name == "big_func"
    
    def test_find_pattern(self):
        """Test finding symbols by pattern."""
        table = SymbolTable()
        
        table.add_symbol(Symbol("Java_com_App_init", 0x1000, type=SymbolType.FUNCTION))
        table.add_symbol(Symbol("Java_com_App_process", 0x2000, type=SymbolType.FUNCTION))
        table.add_symbol(Symbol("malloc", 0x3000, type=SymbolType.FUNCTION))
        
        matches = list(table.find_pattern("Java_*"))
        assert len(matches) == 2
    
    def test_count(self):
        """Test symbol count."""
        table = SymbolTable()
        
        table.add_symbol(Symbol("sym1", 0x1000))
        table.add_symbol(Symbol("sym2", 0x2000))
        
        assert table.count >= 2


class TestSymbol:
    """Test Symbol dataclass."""
    
    def test_symbol_creation(self):
        """Test creating Symbol."""
        sym = Symbol(
            name="printf",
            address=0x7000F000,
            type=SymbolType.FUNCTION,
            size=0x50
        )
        
        assert sym.name == "printf"
        assert sym.address == 0x7000F000
        assert sym.type == SymbolType.FUNCTION
    
    def test_symbol_display_name(self):
        """Test Symbol display_name."""
        sym = Symbol(
            name="_Z4funcv",
            address=0x1000,
            demangled="func()"
        )
        
        assert sym.display_name == "func()"
    
    def test_symbol_is_jni(self):
        """Test Symbol is_jni property."""
        jni_sym = Symbol(
            name="Java_com_App_init",
            address=0x1000,
            type=SymbolType.JNI_NATIVE
        )
        
        assert jni_sym.is_jni


class TestSymbolType:
    """Test SymbolType enumeration."""
    
    def test_symbol_types(self):
        """Test symbol type values."""
        assert SymbolType.UNKNOWN is not None
        assert SymbolType.FUNCTION is not None
        assert SymbolType.OBJECT is not None
        assert SymbolType.SECTION is not None
        assert SymbolType.FILE is not None
        assert SymbolType.TLS is not None
        assert SymbolType.JNI_NATIVE is not None


class TestSymbolVisibility:
    """Test SymbolVisibility enumeration."""
    
    def test_visibility_values(self):
        """Test visibility values."""
        assert SymbolVisibility.DEFAULT is not None
        assert SymbolVisibility.HIDDEN is not None
        assert SymbolVisibility.PROTECTED is not None
        assert SymbolVisibility.INTERNAL is not None


class TestJNIMethod:
    """Test JNIMethod class."""
    
    def test_jni_method_creation(self):
        """Test creating JNIMethod."""
        method = JNIMethod(
            symbol_name="Java_com_example_App_init",
            address=0x40001000,
            class_name="com.example.App",
            method_name="init"
        )
        
        assert method.class_name == "com.example.App"
        assert method.method_name == "init"
    
    def test_jni_method_full_name(self):
        """Test JNIMethod full_name."""
        method = JNIMethod(
            symbol_name="Java_Test_foo",
            address=0x1000,
            class_name="Test",
            method_name="foo"
        )
        
        assert method.full_name == "Test.foo"
    
    def test_jni_method_jni_name(self):
        """Test JNIMethod jni_name."""
        method = JNIMethod(
            symbol_name="Java_com_example_Test_bar",
            address=0x1000,
            class_name="com.example.Test",
            method_name="bar"
        )
        
        assert method.jni_name == "Java_com_example_Test_bar"
    
    def test_jni_method_repr(self):
        """Test JNIMethod repr."""
        method = JNIMethod(
            symbol_name="Java_A_b",
            address=0x2000,
            class_name="A",
            method_name="b"
        )
        
        repr_str = repr(method)
        assert "A.b" in repr_str


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
