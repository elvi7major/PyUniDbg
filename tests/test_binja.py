"""
Comprehensive tests for Binary Ninja integration (binja.py).

Tests for:
- Exception classes (BNConnectionError, BNProtocolError)
- Enum classes (SymbolType, ILType, MessageType)
- Data classes (BNSymbol, BNBasicBlock, BNFunction, BNType, BinaryInfo)
- BinaryNinjaBridge class
- Factory function (create_binja_bridge)
"""

import pytest
import json
import struct
import tempfile
from pathlib import Path
from unittest.mock import Mock, MagicMock, patch

from pyunidbg.integrations.binja import (
    # Exceptions
    BNConnectionError,
    BNProtocolError,
    # Enums
    SymbolType,
    ILType,
    MessageType,
    # Data Classes
    BNSymbol,
    BNBasicBlock,
    BNFunction,
    BNType,
    BinaryInfo,
    # Main Bridge
    BinaryNinjaBridge,
    # Factory
    create_binja_bridge,
)


# =============================================================================
# Exception Tests
# =============================================================================

class TestExceptions:
    """Tests for Binary Ninja exceptions."""
    
    def test_connection_error(self):
        """Test BNConnectionError."""
        with pytest.raises(BNConnectionError):
            raise BNConnectionError("Connection failed")
    
    def test_connection_error_message(self):
        """Test BNConnectionError message."""
        error = BNConnectionError("Cannot connect")
        assert "Cannot connect" in str(error)
    
    def test_protocol_error(self):
        """Test BNProtocolError."""
        with pytest.raises(BNProtocolError):
            raise BNProtocolError("Invalid protocol")
    
    def test_protocol_error_message(self):
        """Test BNProtocolError message."""
        error = BNProtocolError("Bad response")
        assert "Bad response" in str(error)


# =============================================================================
# SymbolType Enum Tests
# =============================================================================

class TestSymbolType:
    """Tests for SymbolType enum."""
    
    def test_function(self):
        """Test FUNCTION symbol type."""
        assert SymbolType.FUNCTION.value == "FunctionSymbol"
    
    def test_import(self):
        """Test IMPORT symbol type."""
        assert SymbolType.IMPORT.value == "ImportedFunctionSymbol"
    
    def test_import_addr(self):
        """Test IMPORT_ADDR symbol type."""
        assert SymbolType.IMPORT_ADDR.value == "ImportAddressSymbol"
    
    def test_data(self):
        """Test DATA symbol type."""
        assert SymbolType.DATA.value == "DataSymbol"
    
    def test_import_data(self):
        """Test IMPORT_DATA symbol type."""
        assert SymbolType.IMPORT_DATA.value == "ImportedDataSymbol"
    
    def test_external(self):
        """Test EXTERNAL symbol type."""
        assert SymbolType.EXTERNAL.value == "ExternalSymbol"
    
    def test_library(self):
        """Test LIBRARY symbol type."""
        assert SymbolType.LIBRARY.value == "LibraryFunctionSymbol"


# =============================================================================
# ILType Enum Tests
# =============================================================================

class TestILType:
    """Tests for ILType enum."""
    
    def test_disasm(self):
        """Test DISASM IL type."""
        assert ILType.DISASM.value == "disasm"
    
    def test_llil(self):
        """Test LLIL IL type."""
        assert ILType.LLIL.value == "llil"
    
    def test_llil_ssa(self):
        """Test LLIL_SSA IL type."""
        assert ILType.LLIL_SSA.value == "llil_ssa"
    
    def test_mlil(self):
        """Test MLIL IL type."""
        assert ILType.MLIL.value == "mlil"
    
    def test_mlil_ssa(self):
        """Test MLIL_SSA IL type."""
        assert ILType.MLIL_SSA.value == "mlil_ssa"
    
    def test_hlil(self):
        """Test HLIL IL type."""
        assert ILType.HLIL.value == "hlil"
    
    def test_hlil_ssa(self):
        """Test HLIL_SSA IL type."""
        assert ILType.HLIL_SSA.value == "hlil_ssa"


# =============================================================================
# MessageType Enum Tests
# =============================================================================

class TestMessageType:
    """Tests for MessageType enum."""
    
    def test_ping(self):
        """Test PING message type."""
        assert MessageType.PING.value == "ping"
    
    def test_get_binary_info(self):
        """Test GET_BINARY_INFO message type."""
        assert MessageType.GET_BINARY_INFO.value == "get_binary_info"
    
    def test_get_symbols(self):
        """Test GET_SYMBOLS message type."""
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
    
    def test_get_functions(self):
        """Test GET_FUNCTIONS message type."""
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
    
    def test_get_types(self):
        """Test GET_TYPES message type."""
        assert MessageType.GET_TYPES.value == "get_types"
    
    def test_get_il(self):
        """Test GET_IL message type."""
        assert MessageType.GET_IL.value == "get_il"
    
    def test_set_symbol(self):
        """Test SET_SYMBOL message type."""
        assert MessageType.SET_SYMBOL.value == "set_symbol"
    
    def test_highlight(self):
        """Test HIGHLIGHT message type."""
        assert MessageType.HIGHLIGHT.value == "highlight"
    
    def test_goto(self):
        """Test GOTO message type."""
        assert MessageType.GOTO.value == "goto"


# =============================================================================
# BNSymbol Tests
# =============================================================================

class TestBNSymbol:
    """Tests for BNSymbol dataclass."""
    
    def test_creation(self):
        """Test creating BNSymbol."""
        sym = BNSymbol(
            address=0x1000,
            name="test_func",
            full_name="_Z9test_funcv",
            symbol_type=SymbolType.FUNCTION,
        )
        
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.full_name == "_Z9test_funcv"
        assert sym.symbol_type == SymbolType.FUNCTION
    
    def test_default_values(self):
        """Test default values."""
        sym = BNSymbol(address=0x2000, name="sym")
        
        assert sym.full_name == ""
        assert sym.symbol_type == SymbolType.DATA
        assert sym.ordinal == 0
        assert sym.namespace == ""
    
    def test_with_ordinal_and_namespace(self):
        """Test symbol with ordinal and namespace."""
        sym = BNSymbol(
            address=0x3000,
            name="func",
            ordinal=42,
            namespace="MyClass",
        )
        
        assert sym.ordinal == 42
        assert sym.namespace == "MyClass"
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        sym = BNSymbol(
            address=0x4000,
            name="main",
            symbol_type=SymbolType.FUNCTION,
        )
        
        data = sym.to_dict()
        
        assert data["address"] == "0x4000"
        assert data["name"] == "main"
        assert data["type"] == "FunctionSymbol"
    
    def test_from_dict_hex_address(self):
        """Test from_dict with hex address."""
        data = {
            "address": "0x5000",
            "name": "test",
            "type": "ImportedFunctionSymbol",
        }
        
        sym = BNSymbol.from_dict(data)
        
        assert sym.address == 0x5000
        assert sym.name == "test"
        assert sym.symbol_type == SymbolType.IMPORT
    
    def test_from_dict_int_address(self):
        """Test from_dict with int address."""
        data = {
            "address": 0x6000,
            "name": "test",
        }
        
        sym = BNSymbol.from_dict(data)
        assert sym.address == 0x6000
    
    def test_from_dict_unknown_type(self):
        """Test from_dict with unknown symbol type."""
        data = {
            "address": "0x7000",
            "name": "test",
            "type": "UnknownType",
        }
        
        sym = BNSymbol.from_dict(data)
        assert sym.symbol_type == SymbolType.DATA
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = BNSymbol(
            address=0x8000,
            name="roundtrip",
            full_name="_roundtrip",
            symbol_type=SymbolType.EXTERNAL,
            ordinal=10,
            namespace="NS",
        )
        
        data = original.to_dict()
        restored = BNSymbol.from_dict(data)
        
        assert restored.address == original.address
        assert restored.name == original.name
        assert restored.full_name == original.full_name


# =============================================================================
# BNBasicBlock Tests
# =============================================================================

class TestBNBasicBlock:
    """Tests for BNBasicBlock dataclass."""
    
    def test_creation(self):
        """Test creating BNBasicBlock."""
        bb = BNBasicBlock(
            start=0x1000,
            end=0x1020,
            index=0,
        )
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.index == 0
    
    def test_default_values(self):
        """Test default values."""
        bb = BNBasicBlock(start=0x2000, end=0x2010)
        
        assert bb.index == 0
        assert bb.incoming_edges == []
        assert bb.outgoing_edges == []
        assert bb.is_exit == False
    
    def test_with_edges(self):
        """Test basic block with edges."""
        bb = BNBasicBlock(
            start=0x3000,
            end=0x3020,
            incoming_edges=[0x2FE0, 0x2FF0],
            outgoing_edges=[0x3020, 0x3100],
            is_exit=False,
        )
        
        assert len(bb.incoming_edges) == 2
        assert len(bb.outgoing_edges) == 2
    
    def test_exit_block(self):
        """Test exit basic block."""
        bb = BNBasicBlock(
            start=0x4000,
            end=0x4010,
            is_exit=True,
        )
        
        assert bb.is_exit
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        bb = BNBasicBlock(
            start=0x5000,
            end=0x5020,
            index=2,
            outgoing_edges=[0x5020],
        )
        
        data = bb.to_dict()
        
        assert data["start"] == "0x5000"
        assert data["end"] == "0x5020"
        assert data["index"] == 2
        assert data["outgoing"] == ["0x5020"]
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "start": "0x6000",
            "end": "0x6030",
            "index": 1,
            "incoming": ["0x5FE0"],
            "outgoing": ["0x6030"],
            "is_exit": True,
        }
        
        bb = BNBasicBlock.from_dict(data)
        
        assert bb.start == 0x6000
        assert bb.end == 0x6030
        assert bb.index == 1
        assert bb.incoming_edges == [0x5FE0]
        assert bb.outgoing_edges == [0x6030]
        assert bb.is_exit
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = BNBasicBlock(
            start=0x7000,
            end=0x7050,
            index=5,
            incoming_edges=[0x6FF0],
            outgoing_edges=[0x7050, 0x7100],
        )
        
        data = original.to_dict()
        restored = BNBasicBlock.from_dict(data)
        
        assert restored.start == original.start
        assert restored.end == original.end
        assert restored.index == original.index


# =============================================================================
# BNFunction Tests
# =============================================================================

class TestBNFunction:
    """Tests for BNFunction dataclass."""
    
    def test_creation(self):
        """Test creating BNFunction."""
        func = BNFunction(
            address=0x1000,
            name="main",
            return_type="int",
        )
        
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.return_type == "int"
    
    def test_default_values(self):
        """Test default values."""
        func = BNFunction(address=0x2000, name="test")
        
        assert func.symbol is None
        assert func.return_type == "void"
        assert func.calling_convention == ""
        assert func.parameters == []
        assert func.stack_adjustment == 0
        assert func.is_thunk == False
        assert func.is_pure == False
        assert func.auto_discovered == True
        assert func.basic_blocks == []
        assert func.llil == []
        assert func.mlil == []
        assert func.hlil == ""
    
    def test_with_parameters(self):
        """Test function with parameters."""
        func = BNFunction(
            address=0x3000,
            name="add",
            return_type="int",
            parameters=[("int", "a"), ("int", "b")],
        )
        
        assert len(func.parameters) == 2
        assert func.parameters[0] == ("int", "a")
    
    def test_with_basic_blocks(self):
        """Test function with basic blocks."""
        bb1 = BNBasicBlock(0x4000, 0x4020)
        bb2 = BNBasicBlock(0x4020, 0x4040)
        
        func = BNFunction(
            address=0x4000,
            name="func",
            basic_blocks=[bb1, bb2],
        )
        
        assert len(func.basic_blocks) == 2
    
    def test_with_symbol(self):
        """Test function with symbol."""
        sym = BNSymbol(0x5000, "my_func", symbol_type=SymbolType.FUNCTION)
        
        func = BNFunction(
            address=0x5000,
            name="my_func",
            symbol=sym,
        )
        
        assert func.symbol == sym
    
    def test_thunk_function(self):
        """Test thunk function."""
        func = BNFunction(
            address=0x6000,
            name="__imp_printf",
            is_thunk=True,
        )
        
        assert func.is_thunk
    
    def test_pure_function(self):
        """Test pure function."""
        func = BNFunction(
            address=0x7000,
            name="strlen",
            is_pure=True,
        )
        
        assert func.is_pure
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        func = BNFunction(
            address=0x8000,
            name="func",
            return_type="int",
            calling_convention="cdecl",
        )
        
        data = func.to_dict()
        
        assert data["address"] == "0x8000"
        assert data["name"] == "func"
        assert data["return_type"] == "int"
        assert data["calling_convention"] == "cdecl"
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "address": "0x9000",
            "name": "imported",
            "return_type": "void*",
            "is_thunk": True,
            "basic_blocks": [
                {"start": "0x9000", "end": "0x9020", "index": 0}
            ],
        }
        
        func = BNFunction.from_dict(data)
        
        assert func.address == 0x9000
        assert func.name == "imported"
        assert func.return_type == "void*"
        assert func.is_thunk
        assert len(func.basic_blocks) == 1
    
    def test_from_dict_with_symbol(self):
        """Test from_dict with symbol."""
        data = {
            "address": "0xA000",
            "name": "func",
            "symbol": {
                "address": "0xA000",
                "name": "func",
                "type": "FunctionSymbol",
            },
        }
        
        func = BNFunction.from_dict(data)
        
        assert func.symbol is not None
        assert func.symbol.name == "func"
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = BNFunction(
            address=0xB000,
            name="roundtrip",
            return_type="int",
            calling_convention="fastcall",
            parameters=[("int", "x")],
            is_thunk=False,
        )
        
        data = original.to_dict()
        restored = BNFunction.from_dict(data)
        
        assert restored.address == original.address
        assert restored.name == original.name
        assert restored.return_type == original.return_type


# =============================================================================
# BNType Tests
# =============================================================================

class TestBNType:
    """Tests for BNType dataclass."""
    
    def test_creation(self):
        """Test creating BNType."""
        t = BNType(
            name="int",
            type_class="IntegerType",
            width=4,
            signed=True,
        )
        
        assert t.name == "int"
        assert t.type_class == "IntegerType"
        assert t.width == 4
        assert t.signed
    
    def test_default_values(self):
        """Test default values."""
        t = BNType(name="test")
        
        assert t.type_class == ""
        assert t.width == 0
        assert t.alignment == 1
        assert t.signed == False
        assert t.const == False
        assert t.volatile == False
        assert t.pointer_suffix == ""
        assert t.members == []
    
    def test_pointer_type(self):
        """Test pointer type."""
        t = BNType(
            name="char*",
            type_class="PointerType",
            width=8,
            pointer_suffix="*",
        )
        
        assert t.pointer_suffix == "*"
    
    def test_const_volatile(self):
        """Test const and volatile modifiers."""
        t = BNType(
            name="const int",
            const=True,
            volatile=True,
        )
        
        assert t.const
        assert t.volatile
    
    def test_struct_with_members(self):
        """Test struct type with members."""
        t = BNType(
            name="my_struct",
            type_class="StructureType",
            width=12,
            members=[
                ("x", "int", 0),
                ("y", "int", 4),
                ("z", "int", 8),
            ],
        )
        
        assert len(t.members) == 3
        assert t.members[0] == ("x", "int", 0)
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        t = BNType(
            name="uint32_t",
            type_class="IntegerType",
            width=4,
            signed=False,
        )
        
        data = t.to_dict()
        
        assert data["name"] == "uint32_t"
        assert data["type_class"] == "IntegerType"
        assert data["width"] == 4
        assert data["signed"] == False
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "name": "double",
            "type_class": "FloatType",
            "width": 8,
            "alignment": 8,
        }
        
        t = BNType.from_dict(data)
        
        assert t.name == "double"
        assert t.type_class == "FloatType"
        assert t.width == 8
        assert t.alignment == 8
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = BNType(
            name="my_type",
            type_class="StructureType",
            width=16,
            alignment=8,
            members=[("field", "int", 0)],
        )
        
        data = original.to_dict()
        restored = BNType.from_dict(data)
        
        assert restored.name == original.name
        assert restored.type_class == original.type_class
        assert restored.width == original.width


# =============================================================================
# BinaryInfo Tests
# =============================================================================

class TestBinaryInfo:
    """Tests for BinaryInfo dataclass."""
    
    def test_creation(self):
        """Test creating BinaryInfo."""
        info = BinaryInfo(
            filename="test.bin",
            arch="arm64",
            platform="linux-arm64",
            start=0x100000,
            end=0x200000,
            entry_point=0x101000,
        )
        
        assert info.filename == "test.bin"
        assert info.arch == "arm64"
        assert info.platform == "linux-arm64"
        assert info.start == 0x100000
        assert info.end == 0x200000
        assert info.entry_point == 0x101000
    
    def test_default_values(self):
        """Test default values."""
        info = BinaryInfo(filename="test")
        
        assert info.arch == ""
        assert info.platform == ""
        assert info.start == 0
        assert info.end == 0
        assert info.entry_point == 0
        assert info.executable == False
    
    def test_executable_flag(self):
        """Test executable flag."""
        info = BinaryInfo(filename="app", executable=True)
        assert info.executable
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        info = BinaryInfo(
            filename="binary",
            arch="x86_64",
            start=0x400000,
            entry_point=0x401000,
        )
        
        data = info.to_dict()
        
        assert data["filename"] == "binary"
        assert data["arch"] == "x86_64"
        assert data["start"] == "0x400000"
        assert data["entry_point"] == "0x401000"
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "filename": "lib.so",
            "arch": "aarch64",
            "platform": "android",
            "start": "0x70000000",
            "end": "0x70100000",
            "entry_point": "0x70001000",
            "executable": True,
        }
        
        info = BinaryInfo.from_dict(data)
        
        assert info.filename == "lib.so"
        assert info.arch == "aarch64"
        assert info.start == 0x70000000
        assert info.end == 0x70100000
        assert info.entry_point == 0x70001000
        assert info.executable
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = BinaryInfo(
            filename="test.elf",
            arch="arm",
            platform="linux-arm",
            start=0x8000,
            end=0x10000,
            entry_point=0x8100,
            executable=True,
        )
        
        data = original.to_dict()
        restored = BinaryInfo.from_dict(data)
        
        assert restored.filename == original.filename
        assert restored.arch == original.arch
        assert restored.start == original.start


# =============================================================================
# BinaryNinjaBridge Tests
# =============================================================================

class TestBinaryNinjaBridgeCreation:
    """Tests for BinaryNinjaBridge creation."""
    
    def test_creation(self):
        """Test creating BinaryNinjaBridge."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert bridge is not None
        assert bridge._emulator == emulator
        assert bridge._host == "localhost"
        assert bridge._port == BinaryNinjaBridge.DEFAULT_PORT
    
    def test_creation_with_host_port(self):
        """Test creating with custom host/port."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator, host="192.168.1.100", port=9999)
        
        assert bridge._host == "192.168.1.100"
        assert bridge._port == 9999
    
    def test_default_port(self):
        """Test default port constant."""
        assert BinaryNinjaBridge.DEFAULT_PORT == 31337
    
    def test_creation_with_binary_view(self):
        """Test creating with BinaryView."""
        emulator = Mock()
        bv = Mock()
        
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        
        assert bridge._bv == bv
        assert bridge._use_direct_api == True
    
    def test_not_connected_initially(self):
        """Test not connected on creation (without BV)."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert not bridge._connected
    
    def test_connected_with_bv(self):
        """Test connected property with direct API."""
        emulator = Mock()
        bv = Mock()
        
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        
        assert bridge.connected == True
    
    def test_empty_caches(self):
        """Test caches are empty on creation."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert len(bridge._symbols) == 0
        assert len(bridge._functions) == 0
        assert len(bridge._types) == 0


class TestBinaryNinjaBridgeProperties:
    """Tests for BinaryNinjaBridge properties."""
    
    def test_connected_property_rpc(self):
        """Test connected property for RPC mode."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert bridge.connected == False
        bridge._connected = True
        assert bridge.connected == True
    
    def test_binary_info_property(self):
        """Test binary_info property."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert bridge.binary_info is None
        
        info = BinaryInfo("test.bin")
        bridge._binary_info = info
        
        assert bridge.binary_info == info
    
    def test_symbols_property(self):
        """Test symbols property returns copy."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        bridge._symbols[0x1000] = BNSymbol(0x1000, "test")
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        
        # Modifying returned dict shouldn't affect internal
        symbols[0x2000] = BNSymbol(0x2000, "test2")
        assert 0x2000 not in bridge._symbols
    
    def test_functions_property(self):
        """Test functions property returns copy."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        bridge._functions[0x1000] = BNFunction(0x1000, "func")
        
        funcs = bridge.functions
        assert 0x1000 in funcs


class TestBinaryNinjaBridgeSymbolManagement:
    """Tests for symbol management methods."""
    
    def test_get_symbol(self):
        """Test getting symbol by address."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        sym = BNSymbol(0x1000, "test")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol(0x1000)
        assert result == sym
    
    def test_get_symbol_not_found(self):
        """Test getting nonexistent symbol."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        result = bridge.get_symbol(0x9999)
        assert result is None
    
    def test_get_symbol_by_name(self):
        """Test getting symbol by name."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        sym = BNSymbol(0x1000, "my_func", full_name="_my_func")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol_by_name("my_func")
        assert result == sym
    
    def test_get_symbol_by_full_name(self):
        """Test getting symbol by full name."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        sym = BNSymbol(0x1000, "func", full_name="_Z4funcv")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol_by_name("_Z4funcv")
        assert result == sym
    
    def test_get_symbol_by_name_not_found(self):
        """Test getting symbol by name that doesn't exist."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        result = bridge.get_symbol_by_name("nonexistent")
        assert result is None


class TestBinaryNinjaBridgeFunctionManagement:
    """Tests for function management methods."""
    
    def test_get_function_at(self):
        """Test getting function at exact address."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        func = BNFunction(0x1000, "test")
        bridge._functions[0x1000] = func
        
        result = bridge.get_function_at(0x1000)
        assert result == func
    
    def test_get_function_at_not_found(self):
        """Test getting function at address that doesn't exist."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        result = bridge.get_function_at(0x9999)
        assert result is None
    
    def test_get_function_containing(self):
        """Test getting function containing address."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        bb = BNBasicBlock(0x1000, 0x1050)
        func = BNFunction(0x1000, "test", basic_blocks=[bb])
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x1020)
        assert result == func
    
    def test_get_function_containing_not_found(self):
        """Test getting function containing address outside any function."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        bb = BNBasicBlock(0x1000, 0x1050)
        func = BNFunction(0x1000, "test", basic_blocks=[bb])
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x2000)
        assert result is None


class TestBinaryNinjaBridgeIL:
    """Tests for IL access methods."""
    
    def test_get_llil_method_exists(self):
        """Test get_llil method exists."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert hasattr(bridge, 'get_llil')
        assert callable(bridge.get_llil)
    
    def test_get_llil_raises_when_not_connected(self):
        """Test get_llil raises when not connected."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        bridge._use_direct_api = False
        bridge._connected = False
        
        with pytest.raises(BNConnectionError):
            bridge.get_llil(0x1000)
    
    def test_get_mlil_method_exists(self):
        """Test get_mlil method exists."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert hasattr(bridge, 'get_mlil')
        assert callable(bridge.get_mlil)
    
    def test_get_hlil_method_exists(self):
        """Test get_hlil method exists."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        assert hasattr(bridge, 'get_hlil')
        assert callable(bridge.get_hlil)


class TestBinaryNinjaBridgeCleanup:
    """Tests for cleanup methods."""
    
    def test_disconnect(self):
        """Test disconnect method."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        bridge._connected = True
        
        bridge.disconnect()
        
        assert bridge._connected == False
    
    def test_cleanup_closes_socket(self):
        """Test cleanup closes socket."""
        emulator = Mock()
        bridge = BinaryNinjaBridge(emulator)
        
        mock_socket = Mock()
        bridge._socket = mock_socket
        
        bridge._cleanup()
        
        mock_socket.close.assert_called_once()
        assert bridge._socket is None


# =============================================================================
# Factory Function Tests
# =============================================================================

class TestCreateBinjaBridge:
    """Tests for create_binja_bridge factory function."""
    
    def test_creates_bridge(self):
        """Test factory creates bridge."""
        emulator = Mock()
        bridge = create_binja_bridge(emulator)
        
        assert isinstance(bridge, BinaryNinjaBridge)
    
    def test_with_host_port(self):
        """Test factory with host and port."""
        emulator = Mock()
        bridge = create_binja_bridge(emulator, host="10.0.0.1", port=5555)
        
        assert bridge._host == "10.0.0.1"
        assert bridge._port == 5555
    
    def test_with_binary_view(self):
        """Test factory with BinaryView."""
        emulator = Mock()
        bv = Mock()
        
        bridge = create_binja_bridge(emulator, bv=bv)
        
        assert bridge._bv == bv
        assert bridge._use_direct_api == True
