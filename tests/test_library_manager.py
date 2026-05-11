"""
Comprehensive tests for core/library.py.

Tests for:
- FunctionCall dataclass
- HookedFunction dataclass  
- NativeFunction class
- Library class
- LibraryManager class
"""

import pytest
import struct
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from dataclasses import FrozenInstanceError

from pyunidbg.core.library import (
    FunctionCall,
    HookedFunction,
    NativeFunction,
    Library,
    LibraryManager,
)
from pyunidbg.core.linker import LoadedLibrary
from pyunidbg.core.symbols import Symbol, SymbolType, JNIMethod


# =============================================================================
# FunctionCall Dataclass Tests
# =============================================================================

class TestFunctionCallDataclass:
    """Tests for FunctionCall dataclass."""
    
    def test_create_with_defaults(self):
        """Test creating FunctionCall with minimal args."""
        fc = FunctionCall(address=0x1000)
        assert fc.address == 0x1000
        assert fc.name == ""
        assert fc.args == ()
        assert fc.return_value is None
        assert fc.success is False
        assert fc.error == ""
    
    def test_create_with_all_fields(self):
        """Test creating FunctionCall with all fields."""
        fc = FunctionCall(
            address=0x2000,
            name="test_func",
            args=(1, 2, 3),
            return_value=42,
            success=True,
            error=""
        )
        assert fc.address == 0x2000
        assert fc.name == "test_func"
        assert fc.args == (1, 2, 3)
        assert fc.return_value == 42
        assert fc.success is True
    
    def test_create_with_error(self):
        """Test creating FunctionCall with error."""
        fc = FunctionCall(
            address=0x3000,
            name="failing_func",
            success=False,
            error="Segmentation fault"
        )
        assert fc.success is False
        assert fc.error == "Segmentation fault"
    
    def test_address_is_required(self):
        """Test that address is required."""
        with pytest.raises(TypeError):
            FunctionCall()  # type: ignore
    
    def test_args_as_different_types(self):
        """Test args can be various types."""
        fc = FunctionCall(
            address=0x4000,
            args=("string", 123, b"bytes", [1, 2, 3])
        )
        assert fc.args[0] == "string"
        assert fc.args[1] == 123
        assert fc.args[2] == b"bytes"
        assert fc.args[3] == [1, 2, 3]
    
    def test_return_value_any_type(self):
        """Test return_value can be any type."""
        fc = FunctionCall(address=0x5000, return_value={"key": "value"})
        assert fc.return_value == {"key": "value"}


# =============================================================================
# HookedFunction Dataclass Tests
# =============================================================================

class TestHookedFunctionDataclass:
    """Tests for HookedFunction dataclass."""
    
    def test_create_with_required_fields(self):
        """Test creating HookedFunction with required fields."""
        callback = lambda emu, args: None
        hf = HookedFunction(
            name="hook1",
            address=0x1000,
            original_bytes=b'\x00\x00\x00\x00',
            hook_address=0x2000,
            callback=callback
        )
        assert hf.name == "hook1"
        assert hf.address == 0x1000
        assert hf.original_bytes == b'\x00\x00\x00\x00'
        assert hf.hook_address == 0x2000
        assert hf.callback is callback
        assert hf.enabled is True  # Default
    
    def test_create_disabled(self):
        """Test creating disabled HookedFunction."""
        hf = HookedFunction(
            name="disabled_hook",
            address=0x3000,
            original_bytes=b'\x01\x02\x03\x04',
            hook_address=0x4000,
            callback=lambda e, a: None,
            enabled=False
        )
        assert hf.enabled is False
    
    def test_original_bytes_preserved(self):
        """Test original bytes are stored correctly."""
        original = b'\xE0\x03\x1F\xAA\xC0\x03\x5F\xD6'  # ARM64 instructions
        hf = HookedFunction(
            name="test",
            address=0x5000,
            original_bytes=original,
            hook_address=0x6000,
            callback=lambda e, a: 0
        )
        assert hf.original_bytes == original
        assert len(hf.original_bytes) == 8


# =============================================================================
# NativeFunction Tests
# =============================================================================

class TestNativeFunctionCreation:
    """Tests for NativeFunction creation."""
    
    def test_create_native_function(self):
        """Test creating NativeFunction."""
        manager = Mock()
        func = NativeFunction(manager, 0x1000, "test_func")
        assert func._address == 0x1000
        assert func._name == "test_func"
        assert func._manager is manager
    
    def test_create_with_empty_name(self):
        """Test creating NativeFunction with empty name."""
        manager = Mock()
        func = NativeFunction(manager, 0x2000, "")
        assert func._name == ""
    
    def test_create_with_large_address(self):
        """Test creating NativeFunction with 64-bit address."""
        manager = Mock()
        addr = 0x7FFFFFFF00001000
        func = NativeFunction(manager, addr, "high_addr")
        assert func._address == addr


class TestNativeFunctionCall:
    """Tests for NativeFunction __call__ method."""
    
    def test_call_with_no_args(self):
        """Test calling function with no args."""
        manager = Mock()
        manager.call_function.return_value = 0
        
        func = NativeFunction(manager, 0x1000, "void_func")
        result = func()
        
        manager.call_function.assert_called_once_with(0x1000)
        assert result == 0
    
    def test_call_with_int_args(self):
        """Test calling function with integer args."""
        manager = Mock()
        manager.call_function.return_value = 42
        
        func = NativeFunction(manager, 0x2000, "add")
        result = func(10, 20, 30)
        
        manager.call_function.assert_called_once_with(0x2000, 10, 20, 30)
        assert result == 42
    
    def test_call_with_mixed_args(self):
        """Test calling function with mixed arg types."""
        manager = Mock()
        manager.call_function.return_value = 1
        
        func = NativeFunction(manager, 0x3000, "mixed")
        result = func(0x1000, 5, 0xFF)
        
        manager.call_function.assert_called_once_with(0x3000, 0x1000, 5, 0xFF)


class TestNativeFunctionCallTyped:
    """Tests for NativeFunction.call() method with typed args."""
    
    def test_call_typed_default(self):
        """Test typed call with default return type."""
        manager = Mock()
        manager.call_function_typed.return_value = 100
        
        func = NativeFunction(manager, 0x1000, "typed_func")
        result = func.call(("hello", "string"), (42, "int"))
        
        manager.call_function_typed.assert_called_once_with(
            0x1000, [("hello", "string"), (42, "int")], 'int'
        )
        assert result == 100
    
    def test_call_typed_void_return(self):
        """Test typed call with void return."""
        manager = Mock()
        manager.call_function_typed.return_value = None
        
        func = NativeFunction(manager, 0x2000, "void_func")
        result = func.call((0x1000, "pointer"), return_type='void')
        
        manager.call_function_typed.assert_called_once_with(
            0x2000, [(0x1000, "pointer")], 'void'
        )
        assert result is None
    
    def test_call_typed_bool_return(self):
        """Test typed call with bool return."""
        manager = Mock()
        manager.call_function_typed.return_value = True
        
        func = NativeFunction(manager, 0x3000, "check")
        result = func.call((1, "int"), return_type='bool')
        
        assert result is True


# =============================================================================
# Library Class Tests
# =============================================================================

@pytest.fixture
def mock_loaded_library():
    """Create mock LoadedLibrary."""
    loaded = Mock(spec=LoadedLibrary)
    loaded.name = "libtest.so"
    loaded.path = "/system/lib64/libtest.so"
    loaded.base_address = 0x70000000
    loaded.size = 0x10000
    loaded.exported_symbols = {"func1": 0x70001000, "func2": 0x70002000}
    loaded.imported_symbols = {"printf", "malloc", "free"}
    return loaded


@pytest.fixture
def mock_manager():
    """Create mock LibraryManager."""
    manager = Mock()
    manager.symbols = Mock()
    manager.symbols.get_jni_methods.return_value = []
    manager.linker = Mock()
    return manager


class TestLibraryProperties:
    """Tests for Library properties."""
    
    def test_name_property(self, mock_manager, mock_loaded_library):
        """Test name property."""
        lib = Library(mock_manager, mock_loaded_library)
        assert lib.name == "libtest.so"
    
    def test_path_property(self, mock_manager, mock_loaded_library):
        """Test path property."""
        lib = Library(mock_manager, mock_loaded_library)
        assert lib.path == "/system/lib64/libtest.so"
    
    def test_base_property(self, mock_manager, mock_loaded_library):
        """Test base property."""
        lib = Library(mock_manager, mock_loaded_library)
        assert lib.base == 0x70000000
    
    def test_size_property(self, mock_manager, mock_loaded_library):
        """Test size property."""
        lib = Library(mock_manager, mock_loaded_library)
        assert lib.size == 0x10000
    
    def test_exports_property(self, mock_manager, mock_loaded_library):
        """Test exports property returns copy."""
        lib = Library(mock_manager, mock_loaded_library)
        exports = lib.exports
        assert exports == {"func1": 0x70001000, "func2": 0x70002000}
        # Verify it's a copy
        exports["new_func"] = 0x70003000
        assert "new_func" not in lib.exports
    
    def test_imports_property(self, mock_manager, mock_loaded_library):
        """Test imports property returns copy."""
        lib = Library(mock_manager, mock_loaded_library)
        imports = lib.imports
        assert imports == {"printf", "malloc", "free"}
        # Verify it's a copy
        imports.add("new_import")
        assert "new_import" not in lib.imports


class TestLibraryJNIMethods:
    """Tests for Library JNI methods property."""
    
    def test_jni_methods_empty(self, mock_manager, mock_loaded_library):
        """Test jni_methods when no methods exist."""
        lib = Library(mock_manager, mock_loaded_library)
        assert lib.jni_methods == []
    
    def test_jni_methods_with_methods(self, mock_manager, mock_loaded_library):
        """Test jni_methods returns matching methods."""
        jni_method = Mock()
        jni_method.symbol_name = "Java_com_test_Native_init"
        
        mock_manager.symbols.get_jni_methods.return_value = [jni_method]
        
        sym = Mock()
        sym.library = "libtest.so"
        mock_manager.symbols.find.return_value = sym
        
        lib = Library(mock_manager, mock_loaded_library)
        methods = lib.jni_methods
        
        assert len(methods) == 1
        assert methods[0] is jni_method


class TestLibraryGetFunction:
    """Tests for Library.get_function()."""
    
    def test_get_function_from_exports(self, mock_manager, mock_loaded_library):
        """Test getting function from exports."""
        lib = Library(mock_manager, mock_loaded_library)
        
        func = lib.get_function("func1")
        
        assert func is not None
        assert func._address == 0x70001000
        assert func._name == "func1"
    
    def test_get_function_cached(self, mock_manager, mock_loaded_library):
        """Test function is cached after first access."""
        lib = Library(mock_manager, mock_loaded_library)
        
        func1 = lib.get_function("func1")
        func2 = lib.get_function("func1")
        
        assert func1 is func2  # Same instance
    
    def test_get_function_not_found(self, mock_manager, mock_loaded_library):
        """Test getting non-existent function."""
        mock_manager.symbols.find.return_value = None
        lib = Library(mock_manager, mock_loaded_library)
        
        func = lib.get_function("nonexistent")
        
        assert func is None
    
    def test_get_function_from_symbol_table(self, mock_manager, mock_loaded_library):
        """Test getting function from symbol table when not in exports."""
        sym = Mock()
        sym.library = "libtest.so"
        sym.address = 0x70003000
        mock_manager.symbols.find.return_value = sym
        
        lib = Library(mock_manager, mock_loaded_library)
        func = lib.get_function("internal_func")
        
        assert func is not None
        assert func._address == 0x70003000
    
    def test_getitem_calls_get_function(self, mock_manager, mock_loaded_library):
        """Test __getitem__ calls get_function."""
        lib = Library(mock_manager, mock_loaded_library)
        
        func = lib["func1"]
        
        assert func is not None
        assert func._address == 0x70001000


class TestLibraryGetSymbol:
    """Tests for Library.get_symbol()."""
    
    def test_get_symbol_found(self, mock_manager, mock_loaded_library):
        """Test getting symbol that exists."""
        sym = Mock()
        sym.library = "libtest.so"
        mock_manager.symbols.find.return_value = sym
        
        lib = Library(mock_manager, mock_loaded_library)
        result = lib.get_symbol("test_sym")
        
        assert result is sym
    
    def test_get_symbol_wrong_library(self, mock_manager, mock_loaded_library):
        """Test getting symbol from different library returns None."""
        sym = Mock()
        sym.library = "other.so"
        mock_manager.symbols.find.return_value = sym
        
        lib = Library(mock_manager, mock_loaded_library)
        result = lib.get_symbol("test_sym")
        
        assert result is None
    
    def test_get_symbol_not_found(self, mock_manager, mock_loaded_library):
        """Test getting non-existent symbol."""
        mock_manager.symbols.find.return_value = None
        
        lib = Library(mock_manager, mock_loaded_library)
        result = lib.get_symbol("nonexistent")
        
        assert result is None


class TestLibraryFindSymbols:
    """Tests for Library.find_symbols()."""
    
    def test_find_symbols_pattern(self, mock_manager, mock_loaded_library):
        """Test finding symbols by pattern."""
        sym1 = Mock()
        sym1.library = "libtest.so"
        sym2 = Mock()
        sym2.library = "libtest.so"
        sym3 = Mock()
        sym3.library = "other.so"
        
        mock_manager.symbols.find_pattern.return_value = [sym1, sym2, sym3]
        
        lib = Library(mock_manager, mock_loaded_library)
        results = lib.find_symbols("test_*")
        
        assert len(results) == 2
        assert sym1 in results
        assert sym2 in results
        assert sym3 not in results


class TestLibraryHook:
    """Tests for Library hook/unhook methods."""
    
    def test_hook_function(self, mock_manager, mock_loaded_library):
        """Test hooking function by name."""
        mock_manager.hook_function.return_value = True
        lib = Library(mock_manager, mock_loaded_library)
        
        callback = lambda emu, args: 0
        result = lib.hook("func1", callback)
        
        assert result is True
        mock_manager.hook_function.assert_called_once_with(0x70001000, callback)
    
    def test_hook_nonexistent(self, mock_manager, mock_loaded_library):
        """Test hooking non-existent function."""
        lib = Library(mock_manager, mock_loaded_library)
        
        result = lib.hook("nonexistent", lambda e, a: 0)
        
        assert result is False
    
    def test_unhook_function(self, mock_manager, mock_loaded_library):
        """Test unhooking function."""
        mock_manager.unhook_function.return_value = True
        lib = Library(mock_manager, mock_loaded_library)
        
        result = lib.unhook("func1")
        
        assert result is True
        mock_manager.unhook_function.assert_called_once_with(0x70001000)
    
    def test_unhook_nonexistent(self, mock_manager, mock_loaded_library):
        """Test unhooking non-existent function."""
        lib = Library(mock_manager, mock_loaded_library)
        
        result = lib.unhook("nonexistent")
        
        assert result is False


class TestLibraryCallInit:
    """Tests for Library.call_init()."""
    
    def test_call_init(self, mock_manager, mock_loaded_library):
        """Test calling library initialization."""
        lib = Library(mock_manager, mock_loaded_library)
        
        lib.call_init()
        
        mock_manager.linker.call_init.assert_called_once_with(mock_loaded_library)


class TestLibraryRepr:
    """Tests for Library __repr__."""
    
    def test_repr(self, mock_manager, mock_loaded_library):
        """Test Library repr string."""
        lib = Library(mock_manager, mock_loaded_library)
        
        result = repr(lib)
        
        assert "Library" in result
        assert "libtest.so" in result
        assert "0x70000000" in result
        assert "2 exports" in result


# =============================================================================
# LibraryManager Tests
# =============================================================================

@pytest.fixture
def mock_emulator():
    """Create mock emulator for LibraryManager."""
    emu = Mock()
    emu.arch = "arm64"
    emu.uc = Mock()
    emu.uc.mem_map = Mock()
    emu.uc.mem_write = Mock()
    emu.uc.mem_read = Mock(return_value=b'\x00' * 16)
    emu.uc.hook_add = Mock(return_value=1)
    emu.uc.hook_del = Mock()
    emu.uc.emu_start = Mock()
    return emu


class TestLibraryManagerCreation:
    """Tests for LibraryManager creation."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_create_manager_64bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test creating 64-bit LibraryManager."""
        mock_emulator.arch = "arm64"
        
        manager = LibraryManager(mock_emulator)
        
        assert manager.emulator is mock_emulator
        assert manager.is_64bit is True
        assert manager._return_address == 0xDEADBEEF
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_create_manager_32bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test creating 32-bit LibraryManager."""
        mock_emulator.arch = "arm"
        
        manager = LibraryManager(mock_emulator)
        
        assert manager.is_64bit is False
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_setup_return_hook(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test return hook setup maps memory."""
        manager = LibraryManager(mock_emulator)
        
        mock_emulator.uc.mem_map.assert_called_with(0xDEAD0000, 0x1000)
        mock_emulator.uc.mem_write.assert_called()


class TestLibraryManagerPaths:
    """Tests for LibraryManager path management."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_add_library_path(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test adding library search path."""
        manager = LibraryManager(mock_emulator)
        
        manager.add_library_path("/custom/lib")
        
        manager.linker.add_library_path.assert_called_with("/custom/lib")
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_add_android_paths_64bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test adding Android paths for 64-bit."""
        mock_emulator.arch = "arm64"
        manager = LibraryManager(mock_emulator)
        
        manager.add_android_paths(api_level=30)
        
        calls = manager.linker.add_library_path.call_args_list
        paths = [c[0][0] for c in calls]
        assert "/system/lib64" in paths
        assert "/system/vendor/lib64" in paths
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_add_android_paths_32bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test adding Android paths for 32-bit."""
        mock_emulator.arch = "arm"
        manager = LibraryManager(mock_emulator)
        
        manager.add_android_paths()
        
        calls = manager.linker.add_library_path.call_args_list
        paths = [c[0][0] for c in calls]
        assert "/system/lib" in paths


class TestLibraryManagerLoad:
    """Tests for LibraryManager load operations."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_load_library(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test loading a library."""
        loaded = Mock()
        loaded.name = "libtest.so"
        loaded.path = "/system/lib64/libtest.so"
        loaded.base_address = 0x70000000
        loaded.size = 0x10000
        loaded.exported_symbols = {}
        loaded.imported_symbols = set()
        
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = loaded
        
        lib = manager.load("libtest.so")
        
        assert lib is not None
        assert lib.name == "libtest.so"
        manager.symbols.add_library.assert_called_with(loaded)
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_load_library_already_loaded(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test loading already loaded library returns cached."""
        loaded = Mock()
        loaded.name = "libtest.so"
        loaded.path = "/system/lib64/libtest.so"
        loaded.base_address = 0x70000000
        loaded.size = 0x10000
        loaded.exported_symbols = {}
        loaded.imported_symbols = set()
        
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = loaded
        
        lib1 = manager.load("libtest.so")
        lib2 = manager.load("libtest.so")
        
        assert lib1 is lib2
        # load_library should only be called once
        assert manager.linker.load_library.call_count == 1
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_load_library_failed(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test loading library that fails."""
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = None
        
        lib = manager.load("nonexistent.so")
        
        assert lib is None
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_load_library_no_init(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test loading library without calling init."""
        loaded = Mock()
        loaded.name = "libtest.so"
        loaded.path = "/path"
        loaded.base_address = 0x70000000
        loaded.size = 0x1000
        loaded.exported_symbols = {}
        loaded.imported_symbols = set()
        
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = loaded
        
        lib = manager.load("libtest.so", init=False)
        
        assert lib is not None
        # call_init should not be called
        manager.linker.call_init.assert_not_called()
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_get_library(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test getting loaded library."""
        loaded = Mock()
        loaded.name = "libtest.so"
        loaded.path = "/path"
        loaded.base_address = 0x70000000
        loaded.size = 0x1000
        loaded.exported_symbols = {}
        loaded.imported_symbols = set()
        
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = loaded
        
        manager.load("libtest.so", init=False)
        lib = manager.get("libtest.so")
        
        assert lib is not None
        assert lib.name == "libtest.so"
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_get_library_not_loaded(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test getting not loaded library."""
        manager = LibraryManager(mock_emulator)
        
        lib = manager.get("nonexistent.so")
        
        assert lib is None
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_list_libraries(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test listing loaded libraries."""
        loaded = Mock()
        loaded.name = "libtest.so"
        loaded.path = "/path"
        loaded.base_address = 0x70000000
        loaded.size = 0x1000
        loaded.exported_symbols = {}
        loaded.imported_symbols = set()
        
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = loaded
        
        manager.load("libtest.so", init=False)
        libs = manager.list_libraries()
        
        assert len(libs) == 1
        assert libs[0].name == "libtest.so"


class TestLibraryManagerSymbols:
    """Tests for LibraryManager symbol operations."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_resolve_symbol(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test resolving symbol to address."""
        manager = LibraryManager(mock_emulator)
        manager.linker.resolve_symbol.return_value = 0x70001000
        
        addr = manager.resolve("test_func")
        
        assert addr == 0x70001000
        manager.linker.resolve_symbol.assert_called_with("test_func")
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_find_symbol(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test finding symbol."""
        sym = Mock()
        manager = LibraryManager(mock_emulator)
        manager.symbols.find.return_value = sym
        
        result = manager.find_symbol("test")
        
        assert result is sym
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_find_symbols(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test finding symbols by pattern."""
        sym1 = Mock()
        sym2 = Mock()
        manager = LibraryManager(mock_emulator)
        manager.symbols.find_pattern.return_value = [sym1, sym2]
        
        results = manager.find_symbols("test_*")
        
        assert len(results) == 2
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_find_function(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test finding function."""
        sym = Mock()
        sym.address = 0x70001000
        manager = LibraryManager(mock_emulator)
        manager.symbols.find.return_value = sym
        
        func = manager.find_function("test_func")
        
        assert func is not None
        assert func._address == 0x70001000
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_find_function_not_found(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test finding function that doesn't exist."""
        manager = LibraryManager(mock_emulator)
        manager.symbols.find.return_value = None
        
        func = manager.find_function("nonexistent")
        
        assert func is None


class TestLibraryManagerJNI:
    """Tests for LibraryManager JNI operations."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_find_jni_method(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test finding JNI method."""
        jni_method = Mock()
        manager = LibraryManager(mock_emulator)
        manager.symbols.find_jni_method.return_value = jni_method
        
        result = manager.find_jni_method("com.test.App", "nativeInit")
        
        assert result is jni_method
        manager.symbols.find_jni_method.assert_called_with("com.test.App", "nativeInit")
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_get_jni_methods(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test getting all JNI methods."""
        methods = [Mock(), Mock()]
        manager = LibraryManager(mock_emulator)
        manager.symbols.get_jni_methods.return_value = methods
        
        result = manager.get_jni_methods()
        
        assert result == methods
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_get_jni_methods_for_class(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test getting JNI methods for specific class."""
        methods = [Mock()]
        manager = LibraryManager(mock_emulator)
        manager.symbols.get_jni_methods_for_class.return_value = methods
        
        result = manager.get_jni_methods_for_class("com.test.App")
        
        assert result == methods


class TestLibraryManagerFunctionCalling:
    """Tests for LibraryManager function calling."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_function_64bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test calling function on 64-bit."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.return_value = 42
        
        manager = LibraryManager(mock_emulator)
        result = manager.call(0x70001000, 1, 2, 3)
        
        assert result == 42
        mock_emulator.uc.emu_start.assert_called()
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_function_32bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test calling function on 32-bit."""
        mock_emulator.arch = "arm"
        mock_emulator.get_register.return_value = 100
        
        manager = LibraryManager(mock_emulator)
        result = manager.call(0x1000, 1, 2)
        
        assert result == 100
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_function_with_string_arg(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test calling function with string argument."""
        mock_emulator.arch = "arm64"
        mock_emulator.alloc_string.return_value = 0x80000000
        mock_emulator.get_register.return_value = 0
        
        manager = LibraryManager(mock_emulator)
        manager.call_function(0x1000, b"hello")
        
        mock_emulator.alloc_string.assert_called()
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_function_exception(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test calling function that raises exception."""
        mock_emulator.arch = "arm64"
        mock_emulator.uc.emu_start.side_effect = Exception("Emulation error")
        mock_emulator.get_register.return_value = 0
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function(0x1000)
        
        assert result == 0
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_function_stack_args_64bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test calling function with more than 8 args on 64-bit."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.side_effect = lambda r: 0x7000 if r == 'sp' else 42
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function(
            0x1000, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
        )
        
        # Stack should be written for args 9 and 10
        mock_emulator.uc.mem_write.assert_called()
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_function_stack_args_32bit(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test calling function with more than 4 args on 32-bit."""
        mock_emulator.arch = "arm"
        mock_emulator.get_register.side_effect = lambda r: 0x7000 if r == 'sp' else 42
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function(
            0x1000, 1, 2, 3, 4, 5, 6
        )
        
        # Stack should be written for args 5 and 6
        mock_emulator.uc.mem_write.assert_called()


class TestLibraryManagerFunctionCallingTyped:
    """Tests for LibraryManager typed function calling."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_typed_string(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test typed call with string argument."""
        mock_emulator.arch = "arm64"
        mock_emulator.alloc_string.return_value = 0x80000000
        mock_emulator.get_register.return_value = 1
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function_typed(
            0x1000, [("hello", "string")], return_type='int'
        )
        
        mock_emulator.alloc_string.assert_called_with("hello")
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_typed_pointer(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test typed call with pointer argument."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.return_value = 1
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function_typed(
            0x1000, [(0x90000000, "pointer")], return_type='int'
        )
        
        assert result == 1
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_typed_float(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test typed call with float argument."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.return_value = struct.unpack('<I', struct.pack('<f', 3.14))[0]
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function_typed(
            0x1000, [(3.14, "float")], return_type='float'
        )
        
        assert abs(result - 3.14) < 0.01
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_typed_double(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test typed call with double argument."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.return_value = struct.unpack('<Q', struct.pack('<d', 2.71828))[0]
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function_typed(
            0x1000, [(2.71828, "double")], return_type='double'
        )
        
        assert abs(result - 2.71828) < 0.0001
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_typed_void_return(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test typed call with void return."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.return_value = 0
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function_typed(
            0x1000, [(1, "int")], return_type='void'
        )
        
        assert result is None
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_call_typed_bool_return(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test typed call with bool return."""
        mock_emulator.arch = "arm64"
        mock_emulator.get_register.return_value = 1
        
        manager = LibraryManager(mock_emulator)
        result = manager.call_function_typed(
            0x1000, [], return_type='bool'
        )
        
        assert result is True


class TestLibraryManagerHooking:
    """Tests for LibraryManager hooking."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_hook_function(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test hooking function by address."""
        manager = LibraryManager(mock_emulator)
        
        callback = lambda emu, args: 42
        result = manager.hook_function(0x1000, callback, "test_hook")
        
        assert result is True
        assert 0x1000 in manager._hooks
        assert manager._hooks[0x1000].name == "test_hook"
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_hook_function_already_hooked(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test hooking already hooked function."""
        manager = LibraryManager(mock_emulator)
        
        manager.hook_function(0x1000, lambda e, a: 0)
        result = manager.hook_function(0x1000, lambda e, a: 1)
        
        assert result is False
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_hook_by_name(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test hooking function by name."""
        manager = LibraryManager(mock_emulator)
        manager.linker.resolve_symbol.return_value = 0x70001000
        
        result = manager.hook_by_name("test_func", lambda e, a: 0)
        
        assert result is True
        assert 0x70001000 in manager._hooks
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_hook_by_name_not_found(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test hooking non-existent symbol."""
        manager = LibraryManager(mock_emulator)
        manager.linker.resolve_symbol.return_value = 0
        
        result = manager.hook_by_name("nonexistent", lambda e, a: 0)
        
        assert result is False
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_unhook_function(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test unhooking function."""
        manager = LibraryManager(mock_emulator)
        
        manager.hook_function(0x1000, lambda e, a: 0)
        result = manager.unhook_function(0x1000)
        
        assert result is True
        assert 0x1000 not in manager._hooks
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_unhook_function_not_hooked(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test unhooking non-hooked function."""
        manager = LibraryManager(mock_emulator)
        
        result = manager.unhook_function(0x1000)
        
        assert result is False
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_unhook_by_name(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test unhooking function by name."""
        manager = LibraryManager(mock_emulator)
        manager.linker.resolve_symbol.return_value = 0x70001000
        
        manager.hook_by_name("test_func", lambda e, a: 0)
        result = manager.unhook_by_name("test_func")
        
        assert result is True
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_unhook_by_name_not_found(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test unhooking non-existent symbol."""
        manager = LibraryManager(mock_emulator)
        manager.linker.resolve_symbol.return_value = 0
        
        result = manager.unhook_by_name("nonexistent")
        
        assert result is False


class TestLibraryManagerUtilities:
    """Tests for LibraryManager utility methods."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_print_summary(self, mock_symbol_table, mock_linker, mock_emulator, capsys):
        """Test printing manager summary."""
        loaded = Mock()
        loaded.name = "libtest.so"
        loaded.path = "/path"
        loaded.base_address = 0x70000000
        loaded.size = 0x1000
        loaded.exported_symbols = {"func1": 0x70001000}
        loaded.imported_symbols = set()
        
        manager = LibraryManager(mock_emulator)
        manager.linker.load_library.return_value = loaded
        manager.load("libtest.so", init=False)
        
        manager.print_summary()
        
        captured = capsys.readouterr()
        assert "Library Manager Summary" in captured.out
        assert "libtest.so" in captured.out
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_print_jni_methods(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test printing JNI methods."""
        manager = LibraryManager(mock_emulator)
        
        manager.print_jni_methods()
        
        manager.symbols.print_jni_methods.assert_called_once()


# =============================================================================
# Edge Cases and Integration Tests
# =============================================================================

class TestEdgeCases:
    """Edge case tests."""
    
    def test_function_call_with_none_return(self):
        """Test FunctionCall with None return value."""
        fc = FunctionCall(address=0x1000, return_value=None, success=True)
        assert fc.return_value is None
        assert fc.success is True
    
    def test_hooked_function_empty_original_bytes(self):
        """Test HookedFunction with empty original bytes."""
        hf = HookedFunction(
            name="test",
            address=0x1000,
            original_bytes=b'',
            hook_address=1,
            callback=lambda e, a: None
        )
        assert hf.original_bytes == b''
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_manager_mem_map_exception(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test manager handles mem_map exception gracefully."""
        mock_emulator.uc.mem_map.side_effect = Exception("Already mapped")
        
        # Should not raise
        manager = LibraryManager(mock_emulator)
        assert manager is not None
    
    def test_library_find_symbols_empty_result(self, mock_manager, mock_loaded_library):
        """Test find_symbols with no matches."""
        mock_manager.symbols.find_pattern.return_value = []
        
        lib = Library(mock_manager, mock_loaded_library)
        results = lib.find_symbols("nonexistent_*")
        
        assert results == []
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_unhook_with_hook_del_exception(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test unhook handles hook_del exception."""
        mock_emulator.uc.hook_del.side_effect = Exception("Invalid handle")
        
        manager = LibraryManager(mock_emulator)
        manager.hook_function(0x1000, lambda e, a: 0)
        
        # Should not raise, still removes from dict
        result = manager.unhook_function(0x1000)
        
        assert result is True
        assert 0x1000 not in manager._hooks


class TestLibraryManagerArch:
    """Tests for architecture-specific behavior."""
    
    @patch('pyunidbg.core.library.DynamicLinker')
    @patch('pyunidbg.core.library.SymbolTable')
    def test_aarch64_arch(self, mock_symbol_table, mock_linker, mock_emulator):
        """Test aarch64 is treated as 64-bit."""
        mock_emulator.arch = "aarch64"
        
        manager = LibraryManager(mock_emulator)
        
        assert manager.is_64bit is True
