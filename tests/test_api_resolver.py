"""
Tests for pyunidbg.scripting.api_resolver module.

Tests ApiResolver, ModuleMap, and DebugSymbol functionality.
"""

import pytest
from unittest.mock import MagicMock, patch
from pyunidbg.scripting.api_resolver import (
    ApiMatch,
    ApiResolver,
    ModuleMap,
    DebugSymbol,
    DebugSymbol_fromAddress,
    DebugSymbol_fromName,
    DebugSymbol_getFunctionByName
)
from pyunidbg.scripting.native_pointer import NativePointer


# =============================================================================
# ApiMatch Tests
# =============================================================================

class TestApiMatch:
    """Tests for ApiMatch dataclass."""
    
    def test_create_api_match(self):
        """Test creating ApiMatch."""
        match = ApiMatch(
            name="libc.so!malloc",
            address=NativePointer(0x7000001000)
        )
        
        assert match.name == "libc.so!malloc"
        assert match.address.address == 0x7000001000
    
    def test_api_match_equality(self):
        """Test ApiMatch equality."""
        match1 = ApiMatch(name="test", address=NativePointer(0x1000))
        match2 = ApiMatch(name="test", address=NativePointer(0x1000))
        
        assert match1 == match2


# =============================================================================
# ApiResolver Tests
# =============================================================================

class TestApiResolverInit:
    """Tests for ApiResolver initialization."""
    
    def test_default_type_is_module(self):
        """Test default resolver type is 'module'."""
        resolver = ApiResolver()
        assert resolver.type == 'module'
    
    def test_set_type_module(self):
        """Test setting type to 'module'."""
        resolver = ApiResolver('module')
        assert resolver.type == 'module'
    
    def test_set_type_objc(self):
        """Test setting type to 'objc'."""
        resolver = ApiResolver('objc')
        assert resolver.type == 'objc'
    
    def test_set_type_java(self):
        """Test setting type to 'java'."""
        resolver = ApiResolver('java')
        assert resolver.type == 'java'


class TestApiResolverSetEmulator:
    """Tests for ApiResolver.set_emulator."""
    
    def test_set_emulator_stores_reference(self):
        """Test set_emulator stores the emulator."""
        mock_emu = MagicMock()
        
        ApiResolver.set_emulator(mock_emu)
        
        assert ApiResolver._emulator is mock_emu


class TestApiResolverGlobToRegex:
    """Tests for _glob_to_regex helper."""
    
    def test_asterisk_matches_any(self):
        """Test * matches any characters."""
        resolver = ApiResolver()
        pattern = resolver._glob_to_regex('test*')
        
        assert pattern.match('test')
        assert pattern.match('testing')
        assert pattern.match('test123')
        assert not pattern.match('xtest')
    
    def test_asterisk_in_middle(self):
        """Test * in the middle of pattern."""
        resolver = ApiResolver()
        pattern = resolver._glob_to_regex('lib*so')
        
        assert pattern.match('libc.so')
        assert pattern.match('libm.so')
        assert pattern.match('libso')
    
    def test_question_mark_matches_single(self):
        """Test ? matches single character."""
        resolver = ApiResolver()
        pattern = resolver._glob_to_regex('test?')
        
        assert pattern.match('test1')
        assert pattern.match('testA')
        assert not pattern.match('test')
        assert not pattern.match('test12')
    
    def test_exact_match(self):
        """Test exact pattern without wildcards."""
        resolver = ApiResolver()
        pattern = resolver._glob_to_regex('malloc')
        
        assert pattern.match('malloc')
        assert pattern.match('MALLOC')  # Case insensitive
        assert not pattern.match('mallocx')
    
    def test_case_insensitive(self):
        """Test pattern matching is case insensitive."""
        resolver = ApiResolver()
        pattern = resolver._glob_to_regex('MALLOC')
        
        assert pattern.match('malloc')
        assert pattern.match('MALLOC')
        assert pattern.match('Malloc')
    
    def test_special_regex_chars_escaped(self):
        """Test special regex characters are escaped."""
        resolver = ApiResolver()
        pattern = resolver._glob_to_regex('func()')
        
        assert pattern.match('func()')
        assert not pattern.match('funcXY')


class TestApiResolverEnumerateMatches:
    """Tests for ApiResolver.enumerateMatches."""
    
    @pytest.fixture
    def mock_modules(self):
        """Create mock modules."""
        mock_export = MagicMock()
        mock_export.name = 'malloc'
        mock_export.address = NativePointer(0x7000001000)
        
        mock_export2 = MagicMock()
        mock_export2.name = 'free'
        mock_export2.address = NativePointer(0x7000002000)
        
        mock_import = MagicMock()
        mock_import.name = 'printf'
        mock_import.address = NativePointer(0x8000001000)
        
        mock_module = MagicMock()
        mock_module.name = 'libc.so'
        mock_module.enumerateExports.return_value = [mock_export, mock_export2]
        mock_module.enumerateImports.return_value = [mock_import]
        
        return [mock_module]
    
    def test_enumerate_exports_all(self, mock_modules):
        """Test enumerating all exports from a module."""
        resolver = ApiResolver('module')
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = mock_modules
            
            matches = resolver.enumerateMatches('exports:libc.so!*')
            
            assert len(matches) == 2
            names = [m.name for m in matches]
            assert 'libc.so!malloc' in names
            assert 'libc.so!free' in names
    
    def test_enumerate_exports_pattern(self, mock_modules):
        """Test enumerating exports with pattern."""
        resolver = ApiResolver('module')
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = mock_modules
            
            matches = resolver.enumerateMatches('exports:*!mal*')
            
            assert len(matches) == 1
            assert matches[0].name == 'libc.so!malloc'
    
    def test_enumerate_imports(self, mock_modules):
        """Test enumerating imports."""
        resolver = ApiResolver('module')
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = mock_modules
            
            matches = resolver.enumerateMatches('imports:libc.so!printf')
            
            assert len(matches) == 1
            assert 'printf' in matches[0].name
    
    def test_enumerate_objc_returns_empty(self):
        """Test objc resolver returns empty (not implemented)."""
        resolver = ApiResolver('objc')
        
        matches = resolver.enumerateMatches('+[NSString *]')
        
        assert matches == []
    
    def test_enumerate_java_returns_empty(self):
        """Test java resolver returns empty (not implemented)."""
        resolver = ApiResolver('java')
        
        matches = resolver.enumerateMatches('com.example.*')
        
        assert matches == []
    
    def test_query_without_colon(self, mock_modules):
        """Test query without type prefix defaults to exports."""
        resolver = ApiResolver('module')
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = mock_modules
            
            matches = resolver.enumerateMatches('libc.so!malloc')
            
            assert len(matches) == 1
    
    def test_query_without_exclamation(self, mock_modules):
        """Test query without ! searches all modules."""
        resolver = ApiResolver('module')
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = mock_modules
            
            matches = resolver.enumerateMatches('exports:malloc')
            
            # Should search all modules for malloc
            assert len(matches) == 1


# =============================================================================
# ModuleMap Tests
# =============================================================================

class TestModuleMapInit:
    """Tests for ModuleMap initialization."""
    
    def test_update_called_on_init(self):
        """Test update is called during initialization."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = []
            
            mm = ModuleMap()
            
            MockModule.enumerateModules.assert_called_once()


class TestModuleMapSetEmulator:
    """Tests for ModuleMap.set_emulator."""
    
    def test_set_emulator_stores_reference(self):
        """Test set_emulator stores the emulator."""
        mock_emu = MagicMock()
        
        ModuleMap.set_emulator(mock_emu)
        
        assert ModuleMap._emulator is mock_emu


class TestModuleMapFind:
    """Tests for ModuleMap.find method."""
    
    @pytest.fixture
    def module_map(self):
        """Create a ModuleMap with mock modules."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            mock_mod = MagicMock()
            mock_mod.name = 'libc.so'
            mock_mod.base = NativePointer(0x7000000000)
            mock_mod.size = 0x100000
            mock_mod.path = '/system/lib64/libc.so'
            
            MockModule.enumerateModules.return_value = [mock_mod]
            
            return ModuleMap()
    
    def test_find_address_in_module(self, module_map):
        """Test finding address within module."""
        result = module_map.find(0x7000050000)
        
        assert result is not None
        assert result['name'] == 'libc.so'
        assert result['base'].address == 0x7000000000
    
    def test_find_address_with_native_pointer(self, module_map):
        """Test finding address with NativePointer."""
        result = module_map.find(NativePointer(0x7000050000))
        
        assert result is not None
        assert result['name'] == 'libc.so'
    
    def test_find_address_not_in_any_module(self, module_map):
        """Test finding address not in any module."""
        result = module_map.find(0x1000)
        
        assert result is None
    
    def test_find_at_module_base(self, module_map):
        """Test finding address at module base."""
        result = module_map.find(0x7000000000)
        
        assert result is not None
    
    def test_find_at_module_end_excluded(self, module_map):
        """Test address at module end is excluded."""
        result = module_map.find(0x7000100000)  # base + size
        
        assert result is None


class TestModuleMapHas:
    """Tests for ModuleMap.has method."""
    
    @pytest.fixture
    def module_map(self):
        """Create a ModuleMap with mock modules."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            mock_mod = MagicMock()
            mock_mod.name = 'libc.so'
            mock_mod.base = NativePointer(0x7000000000)
            mock_mod.size = 0x100000
            mock_mod.path = '/system/lib64/libc.so'
            
            MockModule.enumerateModules.return_value = [mock_mod]
            
            return ModuleMap()
    
    def test_has_address_in_module(self, module_map):
        """Test has returns True for address in module."""
        assert module_map.has(0x7000050000) is True
    
    def test_has_address_not_in_module(self, module_map):
        """Test has returns False for address not in module."""
        assert module_map.has(0x1000) is False


class TestModuleMapFindName:
    """Tests for ModuleMap.findName method."""
    
    @pytest.fixture
    def module_map(self):
        """Create a ModuleMap with mock modules."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            mock_mod = MagicMock()
            mock_mod.name = 'libc.so'
            mock_mod.base = NativePointer(0x7000000000)
            mock_mod.size = 0x100000
            mock_mod.path = '/system/lib64/libc.so'
            
            MockModule.enumerateModules.return_value = [mock_mod]
            
            return ModuleMap()
    
    def test_find_name_returns_name(self, module_map):
        """Test findName returns module name."""
        result = module_map.findName(0x7000050000)
        
        assert result == 'libc.so'
    
    def test_find_name_not_found(self, module_map):
        """Test findName returns None when not found."""
        result = module_map.findName(0x1000)
        
        assert result is None


class TestModuleMapFindPath:
    """Tests for ModuleMap.findPath method."""
    
    @pytest.fixture
    def module_map(self):
        """Create a ModuleMap with mock modules."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            mock_mod = MagicMock()
            mock_mod.name = 'libc.so'
            mock_mod.base = NativePointer(0x7000000000)
            mock_mod.size = 0x100000
            mock_mod.path = '/system/lib64/libc.so'
            
            MockModule.enumerateModules.return_value = [mock_mod]
            
            return ModuleMap()
    
    def test_find_path_returns_path(self, module_map):
        """Test findPath returns module path."""
        result = module_map.findPath(0x7000050000)
        
        assert result == '/system/lib64/libc.so'
    
    def test_find_path_not_found(self, module_map):
        """Test findPath returns None when not found."""
        result = module_map.findPath(0x1000)
        
        assert result is None


class TestModuleMapGet:
    """Tests for ModuleMap.get method."""
    
    @pytest.fixture
    def module_map(self):
        """Create a ModuleMap with mock modules."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            mock_mod = MagicMock()
            mock_mod.name = 'libc.so'
            mock_mod.base = NativePointer(0x7000000000)
            mock_mod.size = 0x100000
            mock_mod.path = '/system/lib64/libc.so'
            
            MockModule.enumerateModules.return_value = [mock_mod]
            
            return ModuleMap()
    
    def test_get_by_exact_name(self, module_map):
        """Test getting module by exact name."""
        result = module_map.get('libc.so')
        
        assert result is not None
        assert result['name'] == 'libc.so'
    
    def test_get_by_partial_name(self, module_map):
        """Test getting module by partial name."""
        result = module_map.get('libc')
        
        assert result is not None
        assert result['name'] == 'libc.so'
    
    def test_get_not_found(self, module_map):
        """Test get returns None when not found."""
        result = module_map.get('nonexistent')
        
        assert result is None


class TestModuleMapValues:
    """Tests for ModuleMap.values method."""
    
    def test_values_returns_all_modules(self):
        """Test values returns all modules as dicts."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            mock_mod1 = MagicMock()
            mock_mod1.name = 'libc.so'
            mock_mod1.base = NativePointer(0x7000000000)
            mock_mod1.size = 0x100000
            mock_mod1.path = '/system/lib64/libc.so'
            
            mock_mod2 = MagicMock()
            mock_mod2.name = 'libm.so'
            mock_mod2.base = NativePointer(0x7100000000)
            mock_mod2.size = 0x50000
            mock_mod2.path = '/system/lib64/libm.so'
            
            MockModule.enumerateModules.return_value = [mock_mod1, mock_mod2]
            
            mm = ModuleMap()
            values = mm.values()
            
            assert len(values) == 2
            names = [v['name'] for v in values]
            assert 'libc.so' in names
            assert 'libm.so' in names


class TestModuleMapUpdate:
    """Tests for ModuleMap.update method."""
    
    def test_update_refreshes_modules(self):
        """Test update refreshes the module list."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.enumerateModules.return_value = []
            
            mm = ModuleMap()
            
            # Initially empty
            assert len(mm._modules) == 0
            
            # Add modules
            mock_mod = MagicMock()
            mock_mod.name = 'new.so'
            mock_mod.base = NativePointer(0x1000)
            mock_mod.size = 0x1000
            mock_mod.path = '/new.so'
            MockModule.enumerateModules.return_value = [mock_mod]
            
            mm.update()
            
            assert len(mm._modules) == 1


# =============================================================================
# DebugSymbol Tests
# =============================================================================

class TestDebugSymbolFromAddress:
    """Tests for DebugSymbol.fromAddress."""
    
    def test_from_address_with_module_found(self):
        """Test fromAddress when address is in a module."""
        mock_mod = MagicMock()
        mock_mod.name = 'libc.so'
        mock_mod.base = NativePointer(0x7000000000)
        
        mock_sym = MagicMock()
        mock_sym.name = 'malloc'
        mock_sym.address = NativePointer(0x7000001000)
        mock_mod.enumerateSymbols.return_value = [mock_sym]
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findModuleByAddress.return_value = mock_mod
            
            result = DebugSymbol_fromAddress(0x7000001000)
            
            assert result['moduleName'] == 'libc.so'
            assert result['name'] == 'malloc'
    
    def test_from_address_with_native_pointer(self):
        """Test fromAddress with NativePointer input."""
        mock_mod = MagicMock()
        mock_mod.name = 'libc.so'
        mock_mod.base = NativePointer(0x7000000000)
        mock_mod.enumerateSymbols.return_value = []
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findModuleByAddress.return_value = mock_mod
            
            result = DebugSymbol_fromAddress(NativePointer(0x7000001000))
            
            assert result['moduleName'] == 'libc.so'
    
    def test_from_address_no_module(self):
        """Test fromAddress when address not in any module."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findModuleByAddress.return_value = None
            
            result = DebugSymbol_fromAddress(0x1000)
            
            assert result['moduleName'] is None
            assert result['name'] is None
    
    def test_from_address_no_symbol_at_address(self):
        """Test fromAddress when no symbol at exact address."""
        mock_mod = MagicMock()
        mock_mod.name = 'libc.so'
        mock_mod.base = NativePointer(0x7000000000)
        
        mock_sym = MagicMock()
        mock_sym.name = 'other_func'
        mock_sym.address = NativePointer(0x7000002000)  # Different address
        mock_mod.enumerateSymbols.return_value = [mock_sym]
        
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findModuleByAddress.return_value = mock_mod
            
            result = DebugSymbol_fromAddress(0x7000001000)
            
            assert result['moduleName'] == 'libc.so'
            assert result['name'] is None


class TestDebugSymbolFromName:
    """Tests for DebugSymbol.fromName."""
    
    def test_from_name_found(self):
        """Test fromName when symbol is found."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findSymbolByName.return_value = NativePointer(0x7000001000)
            
            result = DebugSymbol_fromName('malloc')
            
            assert result.address == 0x7000001000
    
    def test_from_name_not_found(self):
        """Test fromName when symbol is not found."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findSymbolByName.return_value = None
            
            result = DebugSymbol_fromName('nonexistent')
            
            assert result is None


class TestDebugSymbolGetFunctionByName:
    """Tests for DebugSymbol.getFunctionByName."""
    
    def test_get_function_found(self):
        """Test getFunctionByName when function is found."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findExportByName.return_value = NativePointer(0x7000001000)
            
            result = DebugSymbol_getFunctionByName('malloc')
            
            assert result.address == 0x7000001000
    
    def test_get_function_not_found(self):
        """Test getFunctionByName when function is not found."""
        with patch('pyunidbg.scripting.api_resolver.Module') as MockModule:
            MockModule.findExportByName.return_value = None
            
            result = DebugSymbol_getFunctionByName('nonexistent')
            
            assert result is None


class TestDebugSymbolClass:
    """Tests for DebugSymbol static class."""
    
    def test_debug_symbol_has_from_address(self):
        """Test DebugSymbol has fromAddress method."""
        assert hasattr(DebugSymbol, 'fromAddress')
        assert callable(DebugSymbol.fromAddress)
    
    def test_debug_symbol_has_from_name(self):
        """Test DebugSymbol has fromName method."""
        assert hasattr(DebugSymbol, 'fromName')
        assert callable(DebugSymbol.fromName)
    
    def test_debug_symbol_has_get_function_by_name(self):
        """Test DebugSymbol has getFunctionByName method."""
        assert hasattr(DebugSymbol, 'getFunctionByName')
        assert callable(DebugSymbol.getFunctionByName)
