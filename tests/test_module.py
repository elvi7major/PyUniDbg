"""Tests for Module (Frida-style module/library operations)."""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import asdict

from pyunidbg.scripting.module import (
    Module,
    ModuleInfo,
    ModuleExport,
    ModuleImport,
    ModuleSymbol,
    ModuleRange,
)
from pyunidbg.scripting.native_pointer import NativePointer


# ==================== ModuleExport Tests ====================

class TestModuleExport:
    """Test ModuleExport dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        exp = ModuleExport(
            type="function",
            name="open",
            address=NativePointer(0x1000)
        )
        assert exp.type == "function"
        assert exp.name == "open"
        assert exp.address.address == 0x1000
    
    def test_variable_type(self):
        """Test variable type export."""
        exp = ModuleExport(
            type="variable",
            name="errno",
            address=NativePointer(0x2000)
        )
        assert exp.type == "variable"


# ==================== ModuleImport Tests ====================

class TestModuleImport:
    """Test ModuleImport dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        imp = ModuleImport(
            type="function",
            name="printf",
            module="libc.so"
        )
        assert imp.type == "function"
        assert imp.name == "printf"
        assert imp.module == "libc.so"
        assert imp.address is None
        assert imp.slot is None
    
    def test_with_address(self):
        """Test with resolved address."""
        imp = ModuleImport(
            type="function",
            name="printf",
            module="libc.so",
            address=NativePointer(0x3000)
        )
        assert imp.address.address == 0x3000
    
    def test_with_slot(self):
        """Test with GOT/PLT slot."""
        imp = ModuleImport(
            type="function",
            name="printf",
            module="libc.so",
            slot=NativePointer(0x4000)
        )
        assert imp.slot.address == 0x4000


# ==================== ModuleSymbol Tests ====================

class TestModuleSymbol:
    """Test ModuleSymbol dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        sym = ModuleSymbol(
            isGlobal=True,
            type="function",
            section=".text",
            name="main",
            address=NativePointer(0x1000)
        )
        assert sym.isGlobal is True
        assert sym.type == "function"
        assert sym.section == ".text"
        assert sym.name == "main"
        assert sym.address.address == 0x1000
        assert sym.size == 0  # Default
    
    def test_with_size(self):
        """Test with explicit size."""
        sym = ModuleSymbol(
            isGlobal=True,
            type="function",
            section=".text",
            name="main",
            address=NativePointer(0x1000),
            size=256
        )
        assert sym.size == 256
    
    def test_local_symbol(self):
        """Test local (non-global) symbol."""
        sym = ModuleSymbol(
            isGlobal=False,
            type="variable",
            section=".data",
            name="_hidden_var",
            address=NativePointer(0x5000)
        )
        assert sym.isGlobal is False
    
    def test_no_section(self):
        """Test symbol without section."""
        sym = ModuleSymbol(
            isGlobal=True,
            type="unknown",
            section=None,
            name="mystery",
            address=NativePointer(0)
        )
        assert sym.section is None


# ==================== ModuleRange Tests ====================

class TestModuleRange:
    """Test ModuleRange dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        rng = ModuleRange(
            base=NativePointer(0x10000),
            size=0x1000,
            protection="r-x"
        )
        assert rng.base.address == 0x10000
        assert rng.size == 0x1000
        assert rng.protection == "r-x"
        assert rng.file is None
    
    def test_with_file(self):
        """Test with file mapping info."""
        rng = ModuleRange(
            base=NativePointer(0x10000),
            size=0x1000,
            protection="r-x",
            file={"path": "/lib/libc.so", "offset": 0}
        )
        assert rng.file["path"] == "/lib/libc.so"


# ==================== ModuleInfo Tests ====================

class TestModuleInfo:
    """Test ModuleInfo dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        info = ModuleInfo(
            name="libc.so",
            base=NativePointer(0x40000000),
            size=0x100000,
            path="/system/lib/libc.so"
        )
        assert info.name == "libc.so"
        assert info.base.address == 0x40000000
        assert info.size == 0x100000
        assert info.path == "/system/lib/libc.so"
    
    def test_enumerate_exports_empty(self):
        """Test enumerateExports when empty."""
        info = ModuleInfo(
            name="test",
            base=NativePointer(0),
            size=0,
            path="/test"
        )
        assert info.enumerateExports() == []
    
    def test_enumerate_exports(self):
        """Test enumerateExports with data."""
        exports = [
            ModuleExport(type="function", name="open", address=NativePointer(0x1000)),
            ModuleExport(type="function", name="close", address=NativePointer(0x2000)),
        ]
        info = ModuleInfo(
            name="libc.so",
            base=NativePointer(0x40000000),
            size=0x100000,
            path="/lib/libc.so",
            _exports=exports
        )
        result = info.enumerateExports()
        assert len(result) == 2
        assert result[0].name == "open"
    
    def test_enumerate_imports_empty(self):
        """Test enumerateImports when empty."""
        info = ModuleInfo(
            name="test",
            base=NativePointer(0),
            size=0,
            path="/test"
        )
        assert info.enumerateImports() == []
    
    def test_enumerate_imports(self):
        """Test enumerateImports with data."""
        imports = [
            ModuleImport(type="function", name="printf", module="libc.so"),
        ]
        info = ModuleInfo(
            name="app.so",
            base=NativePointer(0x50000000),
            size=0x10000,
            path="/app.so",
            _imports=imports
        )
        result = info.enumerateImports()
        assert len(result) == 1
        assert result[0].name == "printf"
    
    def test_enumerate_symbols_empty(self):
        """Test enumerateSymbols when empty."""
        info = ModuleInfo(
            name="test",
            base=NativePointer(0),
            size=0,
            path="/test"
        )
        assert info.enumerateSymbols() == []
    
    def test_enumerate_symbols(self):
        """Test enumerateSymbols with data."""
        symbols = [
            ModuleSymbol(isGlobal=True, type="function", section=".text",
                        name="main", address=NativePointer(0x1000)),
        ]
        info = ModuleInfo(
            name="app.so",
            base=NativePointer(0x50000000),
            size=0x10000,
            path="/app.so",
            _symbols=symbols
        )
        result = info.enumerateSymbols()
        assert len(result) == 1
        assert result[0].name == "main"
    
    def test_enumerate_ranges_empty(self):
        """Test enumerateRanges when empty."""
        info = ModuleInfo(
            name="test",
            base=NativePointer(0),
            size=0,
            path="/test"
        )
        assert info.enumerateRanges("r-x") == []
    
    def test_enumerate_ranges(self):
        """Test enumerateRanges with filter."""
        sections = [
            ModuleRange(base=NativePointer(0x1000), size=0x1000, protection="r-x"),
            ModuleRange(base=NativePointer(0x2000), size=0x1000, protection="rw-"),
            ModuleRange(base=NativePointer(0x3000), size=0x1000, protection="r--"),
        ]
        info = ModuleInfo(
            name="test",
            base=NativePointer(0x1000),
            size=0x3000,
            path="/test",
            _sections=sections
        )
        
        # Find executable sections
        result = info.enumerateRanges("r-x")
        assert len(result) == 1
        assert result[0].protection == "r-x"
    
    def test_enumerate_ranges_partial_match(self):
        """Test enumerateRanges with partial protection match."""
        sections = [
            ModuleRange(base=NativePointer(0x1000), size=0x1000, protection="r-x"),
            ModuleRange(base=NativePointer(0x2000), size=0x1000, protection="rw-"),
        ]
        info = ModuleInfo(
            name="test",
            base=NativePointer(0x1000),
            size=0x2000,
            path="/test",
            _sections=sections
        )
        
        # Find readable sections
        result = info.enumerateRanges("r")
        assert len(result) == 2
    
    def test_find_export_by_name_found(self):
        """Test findExportByName when found."""
        exports = [
            ModuleExport(type="function", name="open", address=NativePointer(0x1000)),
            ModuleExport(type="function", name="close", address=NativePointer(0x2000)),
        ]
        info = ModuleInfo(
            name="libc.so",
            base=NativePointer(0x40000000),
            size=0x100000,
            path="/lib/libc.so",
            _exports=exports
        )
        
        addr = info.findExportByName("open")
        assert addr is not None
        assert addr.address == 0x1000
    
    def test_find_export_by_name_not_found(self):
        """Test findExportByName when not found."""
        exports = [
            ModuleExport(type="function", name="open", address=NativePointer(0x1000)),
        ]
        info = ModuleInfo(
            name="libc.so",
            base=NativePointer(0x40000000),
            size=0x100000,
            path="/lib/libc.so",
            _exports=exports
        )
        
        addr = info.findExportByName("nonexistent")
        assert addr is None
    
    def test_find_symbol_by_name_found(self):
        """Test findSymbolByName when found."""
        symbols = [
            ModuleSymbol(isGlobal=True, type="function", section=".text",
                        name="main", address=NativePointer(0x1000)),
        ]
        info = ModuleInfo(
            name="app.so",
            base=NativePointer(0x50000000),
            size=0x10000,
            path="/app.so",
            _symbols=symbols
        )
        
        addr = info.findSymbolByName("main")
        assert addr is not None
        assert addr.address == 0x1000
    
    def test_find_symbol_by_name_not_found(self):
        """Test findSymbolByName when not found."""
        info = ModuleInfo(
            name="app.so",
            base=NativePointer(0x50000000),
            size=0x10000,
            path="/app.so",
            _symbols=[]
        )
        
        addr = info.findSymbolByName("nonexistent")
        assert addr is None


# ==================== Module Class Tests ====================

class TestModule:
    """Test Module class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator with library info."""
        emu = MagicMock()
        emu.libraries = {
            "libc.so": {
                "base": 0x40000000,
                "size": 0x100000,
                "path": "/system/lib/libc.so",
                "exports": {
                    "open": 0x40001000,
                    "close": 0x40002000,
                    "read": 0x40003000,
                },
                "imports": {},
                "symbols": {
                    "open": {"address": 0x40001000, "type": "function", "global": True},
                    "__hidden": {"address": 0x40010000, "type": "function", "global": False},
                }
            },
            "libssl.so": {
                "base": 0x50000000,
                "size": 0x50000,
                "path": "/system/lib/libssl.so",
                "exports": {
                    "SSL_read": 0x50001000,
                },
                "imports": {
                    "printf": {"module": "libc.so", "address": 0x40005000}
                },
                "symbols": {}
            }
        }
        return emu
    
    @pytest.fixture(autouse=True)
    def reset_module(self):
        """Reset Module class state after each test."""
        yield
        Module._emulator = None
        Module._modules = {}
    
    def test_set_emulator(self, mock_emulator):
        """Test set_emulator."""
        Module.set_emulator(mock_emulator)
        assert Module._emulator is mock_emulator
    
    def test_get_emu_without_set(self):
        """Test _get_emu raises without set_emulator."""
        with pytest.raises(RuntimeError, match="set_emulator"):
            Module._get_emu()
    
    def test_enumerate_modules(self, mock_emulator):
        """Test enumerateModules."""
        Module.set_emulator(mock_emulator)
        modules = Module.enumerateModules()
        
        assert len(modules) == 2
        names = [m.name for m in modules]
        assert "libc.so" in names
        assert "libssl.so" in names
    
    def test_find_base_address_exact(self, mock_emulator):
        """Test findBaseAddress with exact name."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findBaseAddress("libc.so")
        assert addr is not None
        assert addr.address == 0x40000000
    
    def test_find_base_address_partial(self, mock_emulator):
        """Test findBaseAddress with partial name."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findBaseAddress("libc")
        assert addr is not None
        assert addr.address == 0x40000000
    
    def test_find_base_address_not_found(self, mock_emulator):
        """Test findBaseAddress when not found."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findBaseAddress("nonexistent.so")
        assert addr is None
    
    def test_find_module_by_name_exact(self, mock_emulator):
        """Test findModuleByName with exact name."""
        Module.set_emulator(mock_emulator)
        
        mod = Module.findModuleByName("libc.so")
        assert mod is not None
        assert mod.name == "libc.so"
    
    def test_find_module_by_name_partial(self, mock_emulator):
        """Test findModuleByName with partial name."""
        Module.set_emulator(mock_emulator)
        
        mod = Module.findModuleByName("ssl")
        assert mod is not None
        assert mod.name == "libssl.so"
    
    def test_find_module_by_name_not_found(self, mock_emulator):
        """Test findModuleByName when not found."""
        Module.set_emulator(mock_emulator)
        
        mod = Module.findModuleByName("nonexistent.so")
        assert mod is None
    
    def test_find_module_by_address(self, mock_emulator):
        """Test findModuleByAddress."""
        Module.set_emulator(mock_emulator)
        
        # Address inside libc
        mod = Module.findModuleByAddress(0x40050000)
        assert mod is not None
        assert mod.name == "libc.so"
    
    def test_find_module_by_address_pointer(self, mock_emulator):
        """Test findModuleByAddress with NativePointer."""
        Module.set_emulator(mock_emulator)
        
        addr = NativePointer(0x50001000)
        mod = Module.findModuleByAddress(addr)
        assert mod is not None
        assert mod.name == "libssl.so"
    
    def test_find_module_by_address_not_found(self, mock_emulator):
        """Test findModuleByAddress when not found."""
        Module.set_emulator(mock_emulator)
        
        mod = Module.findModuleByAddress(0xDEADBEEF)
        assert mod is None
    
    def test_find_export_by_name_with_module(self, mock_emulator):
        """Test findExportByName with module name."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findExportByName("libc.so", "open")
        assert addr is not None
        assert addr.address == 0x40001000
    
    def test_find_export_by_name_all_modules(self, mock_emulator):
        """Test findExportByName searching all modules."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findExportByName(None, "SSL_read")
        assert addr is not None
        assert addr.address == 0x50001000
    
    def test_find_export_by_name_not_found(self, mock_emulator):
        """Test findExportByName when not found."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findExportByName("libc.so", "nonexistent")
        assert addr is None
    
    def test_find_symbol_by_name_with_module(self, mock_emulator):
        """Test findSymbolByName with module name."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findSymbolByName("libc.so", "open")
        assert addr is not None
        assert addr.address == 0x40001000
    
    def test_find_symbol_by_name_all_modules(self, mock_emulator):
        """Test findSymbolByName searching all modules."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findSymbolByName(None, "__hidden")
        assert addr is not None
        assert addr.address == 0x40010000
    
    def test_find_symbol_by_name_not_found(self, mock_emulator):
        """Test findSymbolByName when not found."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.findSymbolByName("libc.so", "nonexistent")
        assert addr is None
    
    def test_enumerate_exports(self, mock_emulator):
        """Test enumerateExports."""
        Module.set_emulator(mock_emulator)
        
        exports = Module.enumerateExports("libc.so")
        assert len(exports) == 3
        names = [e.name for e in exports]
        assert "open" in names
        assert "close" in names
        assert "read" in names
    
    def test_enumerate_exports_not_found(self, mock_emulator):
        """Test enumerateExports for nonexistent module."""
        Module.set_emulator(mock_emulator)
        
        exports = Module.enumerateExports("nonexistent.so")
        assert exports == []
    
    def test_enumerate_imports(self, mock_emulator):
        """Test enumerateImports."""
        Module.set_emulator(mock_emulator)
        
        imports = Module.enumerateImports("libssl.so")
        assert len(imports) == 1
        assert imports[0].name == "printf"
        assert imports[0].module == "libc.so"
    
    def test_enumerate_imports_not_found(self, mock_emulator):
        """Test enumerateImports for nonexistent module."""
        Module.set_emulator(mock_emulator)
        
        imports = Module.enumerateImports("nonexistent.so")
        assert imports == []
    
    def test_enumerate_symbols(self, mock_emulator):
        """Test enumerateSymbols."""
        Module.set_emulator(mock_emulator)
        
        symbols = Module.enumerateSymbols("libc.so")
        assert len(symbols) == 2
        names = [s.name for s in symbols]
        assert "open" in names
        assert "__hidden" in names
    
    def test_enumerate_symbols_not_found(self, mock_emulator):
        """Test enumerateSymbols for nonexistent module."""
        Module.set_emulator(mock_emulator)
        
        symbols = Module.enumerateSymbols("nonexistent.so")
        assert symbols == []
    
    def test_enumerate_ranges_not_found(self, mock_emulator):
        """Test enumerateRanges for nonexistent module."""
        Module.set_emulator(mock_emulator)
        
        ranges = Module.enumerateRanges("nonexistent.so", "r-x")
        assert ranges == []
    
    def test_get_export_by_name_alias(self, mock_emulator):
        """Test getExportByName is alias for findExportByName."""
        Module.set_emulator(mock_emulator)
        
        addr = Module.getExportByName("libc.so", "open")
        assert addr is not None
        assert addr.address == 0x40001000
    
    def test_ensure_initialized(self, mock_emulator):
        """Test ensureInitialized (no-op in emulator context)."""
        Module.set_emulator(mock_emulator)
        # Should not raise
        Module.ensureInitialized("libc.so")


# ==================== Module Load Tests ====================

class TestModuleLoad:
    """Test Module.load functionality."""
    
    @pytest.fixture(autouse=True)
    def reset_module(self):
        """Reset Module class state after each test."""
        yield
        Module._emulator = None
        Module._modules = {}
    
    def test_load_with_load_library(self):
        """Test load() when emulator has load_library."""
        emu = MagicMock()
        emu.libraries = {}
        emu.load_library = MagicMock(return_value={"base": 0x60000000})
        
        # After load, refresh should find the module
        def refresh_after_load(path):
            emu.libraries["test.so"] = {
                "base": 0x60000000,
                "size": 0x10000,
                "path": path,
                "exports": {},
                "imports": {},
                "symbols": {}
            }
            return {"base": 0x60000000}
        emu.load_library.side_effect = refresh_after_load
        
        Module.set_emulator(emu)
        
        mod = Module.load("/path/to/test.so")
        assert mod is not None
        assert mod.name == "test.so"
    
    def test_load_failure(self):
        """Test load() when it fails."""
        emu = MagicMock()
        emu.libraries = {}
        emu.load_library = MagicMock(return_value=None)
        
        Module.set_emulator(emu)
        
        with pytest.raises(RuntimeError, match="Failed to load"):
            Module.load("/nonexistent.so")


# ==================== Edge Cases ====================

class TestModuleEdgeCases:
    """Test edge cases."""
    
    @pytest.fixture(autouse=True)
    def reset_module(self):
        yield
        Module._emulator = None
        Module._modules = {}
    
    def test_emulator_without_libraries(self):
        """Test with emulator that has no libraries attribute."""
        emu = MagicMock()
        del emu.libraries  # Remove libraries attribute
        emu.libraries = {}  # Add empty
        
        Module.set_emulator(emu)
        modules = Module.enumerateModules()
        assert modules == []
    
    def test_module_info_defaults(self):
        """Test ModuleInfo with None lists."""
        info = ModuleInfo(
            name="test",
            base=NativePointer(0),
            size=0,
            path="/test"
        )
        # All should return empty lists, not None
        assert info.enumerateExports() == []
        assert info.enumerateImports() == []
        assert info.enumerateSymbols() == []
        assert info.enumerateRanges("r") == []
