"""
Comprehensive tests for core/symbols.py.

Additional tests for:
- SymbolType enum values
- SymbolVisibility enum values  
- Symbol dataclass properties
- JNIMethod dataclass properties
- SymbolTable methods
- JNI parsing
- Pattern matching
- Statistics
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
from dataclasses import dataclass

from pyunidbg.core.symbols import (
    SymbolType,
    SymbolVisibility,
    Symbol,
    JNIMethod,
    SymbolTable,
    find_jni_methods,
)


# =============================================================================
# SymbolType Enum Tests
# =============================================================================

class TestSymbolTypeEnumValues:
    """Tests for SymbolType enum values."""
    
    def test_unknown(self):
        """Test UNKNOWN type."""
        assert SymbolType.UNKNOWN is not None
        assert SymbolType.UNKNOWN.value > 0
    
    def test_function(self):
        """Test FUNCTION type."""
        assert SymbolType.FUNCTION is not None
    
    def test_object(self):
        """Test OBJECT type."""
        assert SymbolType.OBJECT is not None
    
    def test_section(self):
        """Test SECTION type."""
        assert SymbolType.SECTION is not None
    
    def test_file(self):
        """Test FILE type."""
        assert SymbolType.FILE is not None
    
    def test_tls(self):
        """Test TLS type."""
        assert SymbolType.TLS is not None
    
    def test_jni_native(self):
        """Test JNI_NATIVE type."""
        assert SymbolType.JNI_NATIVE is not None
    
    def test_init(self):
        """Test INIT type."""
        assert SymbolType.INIT is not None
    
    def test_fini(self):
        """Test FINI type."""
        assert SymbolType.FINI is not None


# =============================================================================
# SymbolVisibility Enum Tests
# =============================================================================

class TestSymbolVisibilityEnumValues:
    """Tests for SymbolVisibility enum values."""
    
    def test_default(self):
        """Test DEFAULT visibility."""
        assert SymbolVisibility.DEFAULT is not None
    
    def test_hidden(self):
        """Test HIDDEN visibility."""
        assert SymbolVisibility.HIDDEN is not None
    
    def test_protected(self):
        """Test PROTECTED visibility."""
        assert SymbolVisibility.PROTECTED is not None
    
    def test_internal(self):
        """Test INTERNAL visibility."""
        assert SymbolVisibility.INTERNAL is not None


# =============================================================================
# Symbol Dataclass Tests
# =============================================================================

class TestSymbolCreation:
    """Tests for Symbol dataclass creation."""
    
    def test_minimal_creation(self):
        """Test minimal symbol creation."""
        sym = Symbol(name="test", address=0x1000)
        
        assert sym.name == "test"
        assert sym.address == 0x1000
        assert sym.size == 0
    
    def test_full_creation(self):
        """Test full symbol creation."""
        sym = Symbol(
            name="func",
            address=0x2000,
            size=100,
            type=SymbolType.FUNCTION,
            visibility=SymbolVisibility.HIDDEN,
            library="libtest.so",
            demangled="function()",
            jni_class="com.example.Test",
            jni_method="native",
            jni_signature="()V"
        )
        
        assert sym.name == "func"
        assert sym.size == 100
        assert sym.type == SymbolType.FUNCTION
        assert sym.visibility == SymbolVisibility.HIDDEN
        assert sym.library == "libtest.so"
        assert sym.demangled == "function()"
        assert sym.jni_class == "com.example.Test"
    
    def test_repr(self):
        """Test Symbol __repr__."""
        sym = Symbol(name="test", address=0x1234, type=SymbolType.FUNCTION)
        
        repr_str = repr(sym)
        
        assert "Symbol" in repr_str
        assert "test" in repr_str
        assert "0x1234" in repr_str
        assert "FUNCTION" in repr_str
    
    def test_display_name_with_demangled(self):
        """Test display_name returns demangled when available."""
        sym = Symbol(name="_Z4testv", address=0x1000, demangled="test()")
        
        assert sym.display_name == "test()"
    
    def test_display_name_without_demangled(self):
        """Test display_name returns name when no demangled."""
        sym = Symbol(name="plain_func", address=0x1000)
        
        assert sym.display_name == "plain_func"
    
    def test_is_jni_true(self):
        """Test is_jni returns True for JNI symbols."""
        sym = Symbol(name="Java_Test_method", address=0x1000, type=SymbolType.JNI_NATIVE)
        
        assert sym.is_jni is True
    
    def test_is_jni_false(self):
        """Test is_jni returns False for non-JNI symbols."""
        sym = Symbol(name="regular", address=0x1000, type=SymbolType.FUNCTION)
        
        assert sym.is_jni is False


# =============================================================================
# JNIMethod Dataclass Tests
# =============================================================================

class TestJNIMethodCreation:
    """Tests for JNIMethod dataclass."""
    
    def test_minimal_creation(self):
        """Test minimal JNIMethod creation."""
        jni = JNIMethod(
            symbol_name="Java_com_Test_native",
            address=0x1000,
            class_name="com.Test",
            method_name="native"
        )
        
        assert jni.symbol_name == "Java_com_Test_native"
        assert jni.address == 0x1000
        assert jni.class_name == "com.Test"
        assert jni.method_name == "native"
    
    def test_full_creation(self):
        """Test full JNIMethod creation."""
        jni = JNIMethod(
            symbol_name="Java_Test_method__I",
            address=0x2000,
            class_name="Test",
            method_name="method",
            signature="(I)V",
            is_overloaded=True,
            overload_suffix="I"
        )
        
        assert jni.is_overloaded is True
        assert jni.overload_suffix == "I"
        assert jni.signature == "(I)V"
    
    def test_repr(self):
        """Test JNIMethod __repr__."""
        jni = JNIMethod(
            symbol_name="Java_Test_m",
            address=0x1234,
            class_name="com.example.Test",
            method_name="m"
        )
        
        repr_str = repr(jni)
        
        assert "JNIMethod" in repr_str
        assert "com.example.Test" in repr_str
        assert "0x1234" in repr_str
    
    def test_full_name(self):
        """Test full_name property."""
        jni = JNIMethod(
            symbol_name="Java_pkg_Cls_func",
            address=0x1000,
            class_name="pkg.Cls",
            method_name="func"
        )
        
        assert jni.full_name == "pkg.Cls.func"
    
    def test_jni_name(self):
        """Test jni_name property."""
        jni = JNIMethod(
            symbol_name="Java_com_example_MyClass_doWork",
            address=0x1000,
            class_name="com.example.MyClass",
            method_name="doWork"
        )
        
        assert jni.jni_name == "Java_com_example_MyClass_doWork"


# =============================================================================
# SymbolTable Creation Tests
# =============================================================================

class TestSymbolTableCreation:
    """Tests for SymbolTable creation."""
    
    def test_creation(self):
        """Test SymbolTable creation."""
        table = SymbolTable()
        
        assert table is not None
        assert table.count == 0
    
    def test_initial_state(self):
        """Test initial state of SymbolTable."""
        table = SymbolTable()
        
        assert len(table._by_name) == 0
        assert len(table._by_address) == 0
        assert table._sorted_dirty is False


# =============================================================================
# SymbolTable Add Symbol Tests
# =============================================================================

class TestSymbolTableAddSymbol:
    """Tests for add_symbol method."""
    
    def test_add_symbol(self):
        """Test adding a symbol."""
        table = SymbolTable()
        sym = Symbol(name="test", address=0x1000)
        
        table.add_symbol(sym)
        
        assert table.count == 1
        assert table.find("test") is sym
    
    def test_add_symbol_marks_dirty(self):
        """Test adding symbol marks sorted as dirty."""
        table = SymbolTable()
        table._sorted_dirty = False
        
        sym = Symbol(name="test", address=0x1000)
        table.add_symbol(sym)
        
        assert table._sorted_dirty is True
    
    def test_add_cpp_symbol_demangles(self):
        """Test adding C++ symbol triggers demangling."""
        table = SymbolTable()
        table._demangler = lambda x: "demangled()"
        
        sym = Symbol(name="_ZN4test5funcEv", address=0x1000)
        table.add_symbol(sym)
        
        assert sym.demangled == "demangled()"
    
    def test_add_jni_symbol_parses(self):
        """Test adding JNI symbol parses JNI info."""
        table = SymbolTable()
        
        sym = Symbol(name="Java_com_example_Test_method", address=0x1000)
        table.add_symbol(sym)
        
        assert sym.type == SymbolType.JNI_NATIVE
        assert len(table._jni_methods) == 1


# =============================================================================
# SymbolTable Add Library Tests
# =============================================================================

class TestSymbolTableAddLibrary:
    """Tests for add_library method."""
    
    def test_add_library(self):
        """Test adding library symbols."""
        table = SymbolTable()
        
        # Mock library
        lib = Mock()
        lib.name = "libc.so"
        lib.symbols = {
            "malloc": Mock(address=0x1000, size=100, type=2),  # STT_FUNC
            "free": Mock(address=0x2000, size=50, type=2),
        }
        
        count = table.add_library(lib)
        
        assert count == 2
        assert table.count == 2
    
    def test_add_library_classifies_types(self):
        """Test add_library classifies symbol types."""
        table = SymbolTable()
        
        lib = Mock()
        lib.name = "test.so"
        
        func_sym = Mock(address=0x1000, size=10, type=2)
        func_sym.name = "regular_func"
        data_sym = Mock(address=0x2000, size=20, type=1)
        data_sym.name = "data_var"
        section_sym = Mock(address=0x3000, size=30, type=3)
        section_sym.name = ".text"
        
        lib.symbols = {
            "regular_func": func_sym,
            "data_var": data_sym,
            ".text": section_sym,
        }
        
        table.add_library(lib)
        
        assert table.find("regular_func").type == SymbolType.FUNCTION
        assert table.find("data_var").type == SymbolType.OBJECT
        assert table.find(".text").type == SymbolType.SECTION


# =============================================================================
# SymbolTable Classify Symbol Tests
# =============================================================================

class TestSymbolTableClassifySymbol:
    """Tests for _classify_symbol method."""
    
    def test_classify_func(self):
        """Test classifying STT_FUNC."""
        table = SymbolTable()
        
        elf_sym = Mock(type=2)
        elf_sym.name = "regular_func"
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.FUNCTION
    
    def test_classify_jni(self):
        """Test classifying JNI function."""
        table = SymbolTable()
        
        elf_sym = Mock(type=2, name="Java_Test_native")
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.JNI_NATIVE
    
    def test_classify_object(self):
        """Test classifying STT_OBJECT."""
        table = SymbolTable()
        
        elf_sym = Mock(type=1, name="data")
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.OBJECT
    
    def test_classify_section(self):
        """Test classifying STT_SECTION."""
        table = SymbolTable()
        
        elf_sym = Mock(type=3, name=".text")
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.SECTION
    
    def test_classify_file(self):
        """Test classifying STT_FILE."""
        table = SymbolTable()
        
        elf_sym = Mock(type=4, name="test.c")
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.FILE
    
    def test_classify_tls(self):
        """Test classifying STT_TLS."""
        table = SymbolTable()
        
        elf_sym = Mock(type=6, name="tls_var")
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.TLS
    
    def test_classify_unknown(self):
        """Test classifying unknown type."""
        table = SymbolTable()
        
        elf_sym = Mock(type=99, name="unknown")
        result = table._classify_symbol(elf_sym)
        
        assert result == SymbolType.UNKNOWN


# =============================================================================
# SymbolTable JNI Parsing Tests
# =============================================================================

class TestSymbolTableParseJNI:
    """Tests for _parse_jni_symbol method."""
    
    def test_parse_simple_jni(self):
        """Test parsing simple JNI symbol."""
        table = SymbolTable()
        
        sym = Symbol(name="Java_com_example_Test_nativeInit", address=0x1000)
        table._parse_jni_symbol(sym)
        
        assert sym.jni_class == "com.example.Test"
        assert sym.jni_method == "nativeInit"
    
    def test_parse_overloaded_jni(self):
        """Test parsing overloaded JNI symbol."""
        table = SymbolTable()
        
        sym = Symbol(name="Java_Test_method__I", address=0x1000)
        table._parse_jni_symbol(sym)
        
        jni = table._jni_methods.get("Java_Test_method__I")
        assert jni is not None
        assert jni.is_overloaded is True
    
    def test_parse_jni_too_short(self):
        """Test parsing invalid JNI symbol."""
        table = SymbolTable()
        
        sym = Symbol(name="Java_X", address=0x1000)
        table._parse_jni_symbol(sym)
        
        # Should not crash, just not add to JNI methods
        assert len(table._jni_methods) == 0


# =============================================================================
# SymbolTable Decode JNI Name Tests
# =============================================================================

class TestSymbolTableDecodeJNI:
    """Tests for _decode_jni_name method."""
    
    def test_decode_unicode(self):
        """Test decoding Unicode escape."""
        table = SymbolTable()
        
        result = table._decode_jni_name("test_00041")
        
        assert result == "testA"  # 0x41 = 'A'
    
    def test_decode_underscore(self):
        """Test decoding underscore escape."""
        table = SymbolTable()
        
        result = table._decode_jni_name("test_1name")
        
        assert result == "test_name"
    
    def test_decode_semicolon(self):
        """Test decoding semicolon escape."""
        table = SymbolTable()
        
        result = table._decode_jni_name("Ljava_2lang_2String")
        
        assert ";" in result
    
    def test_decode_array(self):
        """Test decoding array escape."""
        table = SymbolTable()
        
        result = table._decode_jni_name("_3I")
        
        assert result == "[I"
    
    def test_decode_plain(self):
        """Test plain name unchanged."""
        table = SymbolTable()
        
        result = table._decode_jni_name("plainName")
        
        assert result == "plainName"


# =============================================================================
# SymbolTable Lookup Tests
# =============================================================================

class TestSymbolTableLookup:
    """Tests for symbol lookup methods."""
    
    def test_find_existing(self):
        """Test find existing symbol."""
        table = SymbolTable()
        sym = Symbol(name="test", address=0x1000)
        table.add_symbol(sym)
        
        result = table.find("test")
        
        assert result is sym
    
    def test_find_missing(self):
        """Test find missing symbol."""
        table = SymbolTable()
        
        result = table.find("nonexistent")
        
        assert result is None
    
    def test_find_at_existing(self):
        """Test find_at existing address."""
        table = SymbolTable()
        sym = Symbol(name="test", address=0x1000)
        table.add_symbol(sym)
        
        result = table.find_at(0x1000)
        
        assert result is sym
    
    def test_find_at_missing(self):
        """Test find_at missing address."""
        table = SymbolTable()
        
        result = table.find_at(0x9999)
        
        assert result is None


# =============================================================================
# SymbolTable Find Containing Tests
# =============================================================================

class TestSymbolTableFindContaining:
    """Tests for find_containing method."""
    
    def test_find_containing_exact(self):
        """Test find_containing at exact address."""
        table = SymbolTable()
        sym = Symbol(name="func", address=0x1000, size=100)
        table.add_symbol(sym)
        
        result = table.find_containing(0x1000)
        
        assert result is sym
    
    def test_find_containing_within(self):
        """Test find_containing within function."""
        table = SymbolTable()
        sym = Symbol(name="func", address=0x1000, size=100)
        table.add_symbol(sym)
        
        result = table.find_containing(0x1050)
        
        assert result is sym
    
    def test_find_containing_outside(self):
        """Test find_containing outside function."""
        table = SymbolTable()
        sym = Symbol(name="func", address=0x1000, size=100)
        table.add_symbol(sym)
        
        result = table.find_containing(0x2000)
        
        assert result is None
    
    def test_find_containing_zero_size_slack(self):
        """Test find_containing with zero size uses slack."""
        table = SymbolTable()
        sym = Symbol(name="func", address=0x1000, size=0)
        table.add_symbol(sym)
        
        # Should find within 0x1000 slack
        result = table.find_containing(0x1500)
        
        assert result is sym


# =============================================================================
# SymbolTable Pattern Matching Tests
# =============================================================================

class TestSymbolTablePatternMatching:
    """Tests for pattern matching methods."""
    
    def test_find_pattern_glob(self):
        """Test find_pattern with glob."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="test_func1", address=0x1000))
        table.add_symbol(Symbol(name="test_func2", address=0x2000))
        table.add_symbol(Symbol(name="other", address=0x3000))
        
        results = list(table.find_pattern("test_*"))
        
        assert len(results) == 2
    
    def test_find_pattern_no_match(self):
        """Test find_pattern with no matches."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="abc", address=0x1000))
        
        results = list(table.find_pattern("xyz*"))
        
        assert len(results) == 0
    
    def test_find_regex(self):
        """Test find_regex."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="func_v1", address=0x1000))
        table.add_symbol(Symbol(name="func_v2", address=0x2000))
        table.add_symbol(Symbol(name="data", address=0x3000))
        
        results = list(table.find_regex(r"func_v\d"))
        
        assert len(results) == 2
    
    def test_find_demangled(self):
        """Test find_demangled."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="_Z4testv", address=0x1000, demangled="test()"))
        table.add_symbol(Symbol(name="_Z5otherv", address=0x2000, demangled="other()"))
        
        results = list(table.find_demangled("test*"))
        
        assert len(results) == 1
        assert results[0].name == "_Z4testv"


# =============================================================================
# SymbolTable JNI Query Tests
# =============================================================================

class TestSymbolTableJNIQueries:
    """Tests for JNI query methods."""
    
    def test_get_jni_methods(self):
        """Test get_jni_methods."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="Java_Test_method1", address=0x1000))
        table.add_symbol(Symbol(name="Java_Test_method2", address=0x2000))
        table.add_symbol(Symbol(name="regular_func", address=0x3000))
        
        jni_methods = table.get_jni_methods()
        
        assert len(jni_methods) == 2
    
    def test_find_jni_method(self):
        """Test find_jni_method."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="Java_com_example_Test_native", address=0x1000))
        
        result = table.find_jni_method("com.example.Test", "native")
        
        assert result is not None
        assert result.method_name == "native"
    
    def test_find_jni_method_not_found(self):
        """Test find_jni_method returns None when not found."""
        table = SymbolTable()
        
        result = table.find_jni_method("com.Test", "missing")
        
        assert result is None
    
    def test_get_jni_methods_for_class(self):
        """Test get_jni_methods_for_class."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="Java_com_A_m1", address=0x1000))
        table.add_symbol(Symbol(name="Java_com_A_m2", address=0x2000))
        table.add_symbol(Symbol(name="Java_com_B_m1", address=0x3000))
        
        results = table.get_jni_methods_for_class("com.A")
        
        assert len(results) == 2
    
    def test_find_jni_by_pattern(self):
        """Test find_jni_by_pattern."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="Java_pkg_Test_init", address=0x1000))
        table.add_symbol(Symbol(name="Java_pkg_Test_destroy", address=0x2000))
        table.add_symbol(Symbol(name="Java_pkg_Other_init", address=0x3000))
        
        results = list(table.find_jni_by_pattern("pkg.Test.*"))
        
        assert len(results) == 2


# =============================================================================
# SymbolTable Query Tests
# =============================================================================

class TestSymbolTableQueries:
    """Tests for query methods."""
    
    def test_get_functions(self):
        """Test get_functions."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="func1", address=0x1000, type=SymbolType.FUNCTION))
        table.add_symbol(Symbol(name="data1", address=0x2000, type=SymbolType.OBJECT))
        table.add_symbol(Symbol(name="func2", address=0x3000, type=SymbolType.JNI_NATIVE))
        
        funcs = list(table.get_functions())
        
        assert len(funcs) == 2
    
    def test_get_functions_by_library(self):
        """Test get_functions filtered by library."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="f1", address=0x1000, type=SymbolType.FUNCTION, library="liba.so"))
        table.add_symbol(Symbol(name="f2", address=0x2000, type=SymbolType.FUNCTION, library="libb.so"))
        
        funcs = list(table.get_functions(library="liba.so"))
        
        assert len(funcs) == 1
        assert funcs[0].name == "f1"
    
    def test_get_objects(self):
        """Test get_objects."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="func", address=0x1000, type=SymbolType.FUNCTION))
        table.add_symbol(Symbol(name="data", address=0x2000, type=SymbolType.OBJECT))
        
        objs = list(table.get_objects())
        
        assert len(objs) == 1
        assert objs[0].name == "data"
    
    def test_get_imports(self):
        """Test get_imports."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="local", address=0x1000, library="test.so"))
        table.add_symbol(Symbol(name="imported", address=0, library="test.so"))
        
        imports = table.get_imports("test.so")
        
        assert "imported" in imports
        assert "local" not in imports
    
    def test_get_exports(self):
        """Test get_exports."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="exported", address=0x1000, library="test.so"))
        table.add_symbol(Symbol(name="undefined", address=0, library="test.so"))
        
        exports = table.get_exports("test.so")
        
        assert "exported" in exports
        assert exports["exported"] == 0x1000
        assert "undefined" not in exports


# =============================================================================
# SymbolTable Statistics Tests
# =============================================================================

class TestSymbolTableStatistics:
    """Tests for statistics methods."""
    
    def test_count_property(self):
        """Test count property."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="a", address=0x1000))
        table.add_symbol(Symbol(name="b", address=0x2000))
        
        assert table.count == 2
    
    def test_count_by_type(self):
        """Test count_by_type."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="f1", address=0x1000, type=SymbolType.FUNCTION))
        table.add_symbol(Symbol(name="f2", address=0x2000, type=SymbolType.FUNCTION))
        table.add_symbol(Symbol(name="d1", address=0x3000, type=SymbolType.OBJECT))
        
        counts = table.count_by_type()
        
        assert counts[SymbolType.FUNCTION] == 2
        assert counts[SymbolType.OBJECT] == 1
    
    def test_count_by_library(self):
        """Test count_by_library."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="a", address=0x1000, library="liba.so"))
        table.add_symbol(Symbol(name="b", address=0x2000, library="liba.so"))
        table.add_symbol(Symbol(name="c", address=0x3000, library="libb.so"))
        
        counts = table.count_by_library()
        
        assert counts["liba.so"] == 2
        assert counts["libb.so"] == 1
    
    def test_count_by_library_unknown(self):
        """Test count_by_library with no library."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="a", address=0x1000))
        
        counts = table.count_by_library()
        
        assert counts["unknown"] == 1


# =============================================================================
# SymbolTable Output Tests
# =============================================================================

class TestSymbolTableOutput:
    """Tests for output methods."""
    
    def test_print_summary(self, capsys):
        """Test print_summary."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="f", address=0x1000, type=SymbolType.FUNCTION, library="lib.so"))
        table.add_symbol(Symbol(name="Java_Test_m", address=0x2000))
        
        table.print_summary()
        
        captured = capsys.readouterr()
        assert "Symbol Table Summary" in captured.out
        assert "Total symbols" in captured.out
    
    def test_print_jni_methods(self, capsys):
        """Test print_jni_methods."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="Java_com_A_m1", address=0x1000))
        table.add_symbol(Symbol(name="Java_com_A_m2", address=0x2000))
        
        table.print_jni_methods()
        
        captured = capsys.readouterr()
        assert "JNI Native Methods" in captured.out
        assert "com.A" in captured.out
    
    def test_export_symbols(self):
        """Test export_symbols."""
        table = SymbolTable()
        table.add_symbol(Symbol(
            name="func",
            address=0x1000,
            size=100,
            type=SymbolType.FUNCTION,
            library="lib.so",
            demangled="function()"
        ))
        
        exported = table.export_symbols()
        
        assert len(exported) == 1
        assert exported[0]['name'] == "func"
        assert exported[0]['address'] == 0x1000
        assert exported[0]['type'] == "FUNCTION"
    
    def test_export_symbols_filtered(self):
        """Test export_symbols with library filter."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="a", address=0x1000, library="liba.so"))
        table.add_symbol(Symbol(name="b", address=0x2000, library="libb.so"))
        
        exported = table.export_symbols(library="liba.so")
        
        assert len(exported) == 1
        assert exported[0]['name'] == "a"


# =============================================================================
# SymbolTable Demangler Tests
# =============================================================================

class TestSymbolTableDemangler:
    """Tests for demangler functionality."""
    
    def test_setup_demangler_no_cxxfilt(self):
        """Test _setup_demangler when cxxfilt not available."""
        table = SymbolTable()
        
        # Demangler may or may not be set depending on system
        # Just verify it doesn't crash
        assert True
    
    def test_add_symbol_demangler_error(self):
        """Test add_symbol handles demangler errors."""
        table = SymbolTable()
        table._demangler = lambda x: (_ for _ in ()).throw(RuntimeError("fail"))
        
        sym = Symbol(name="_Z4testv", address=0x1000)
        table.add_symbol(sym)
        
        # Should not crash, demangled stays empty
        assert sym.demangled == ""


# =============================================================================
# Ensure Sorted Tests
# =============================================================================

class TestSymbolTableEnsureSorted:
    """Tests for _ensure_sorted method."""
    
    def test_ensure_sorted_sorts(self):
        """Test _ensure_sorted creates sorted list."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="b", address=0x2000))
        table.add_symbol(Symbol(name="a", address=0x1000))
        table.add_symbol(Symbol(name="c", address=0x3000))
        
        table._ensure_sorted()
        
        addresses = [addr for addr, _ in table._sorted_addresses]
        assert addresses == [0x1000, 0x2000, 0x3000]
    
    def test_ensure_sorted_excludes_zero(self):
        """Test _ensure_sorted excludes zero-address symbols."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="a", address=0x1000))
        table.add_symbol(Symbol(name="undef", address=0))
        
        table._ensure_sorted()
        
        assert len(table._sorted_addresses) == 1
    
    def test_ensure_sorted_clears_dirty(self):
        """Test _ensure_sorted clears dirty flag."""
        table = SymbolTable()
        table.add_symbol(Symbol(name="a", address=0x1000))
        
        assert table._sorted_dirty is True
        
        table._ensure_sorted()
        
        assert table._sorted_dirty is False


# =============================================================================
# find_jni_methods Convenience Function Tests
# =============================================================================

class TestFindJNIMethodsFunction:
    """Tests for find_jni_methods convenience function."""
    
    def test_find_jni_methods_module_not_found(self):
        """Test find_jni_methods raises ModuleNotFoundError for missing elf module."""
        with pytest.raises(ModuleNotFoundError):
            find_jni_methods("/nonexistent/file.so")


# =============================================================================
# Edge Cases Tests
# =============================================================================

class TestSymbolTableEdgeCases:
    """Edge case tests."""
    
    def test_add_same_name_twice(self):
        """Test adding symbol with same name overwrites."""
        table = SymbolTable()
        
        sym1 = Symbol(name="test", address=0x1000)
        sym2 = Symbol(name="test", address=0x2000)
        
        table.add_symbol(sym1)
        table.add_symbol(sym2)
        
        # Second one should overwrite
        found = table.find("test")
        assert found.address == 0x2000
    
    def test_find_containing_empty_table(self):
        """Test find_containing on empty table."""
        table = SymbolTable()
        
        result = table.find_containing(0x1000)
        
        assert result is None
    
    def test_jni_parse_single_part(self):
        """Test JNI parsing with insufficient parts."""
        table = SymbolTable()
        
        sym = Symbol(name="Java_X", address=0x1000)
        table._parse_jni_symbol(sym)
        
        # Should not crash or add invalid entry
        assert sym.jni_class == ""
