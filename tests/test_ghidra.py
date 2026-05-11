"""
Tests for ghidra.py - Ghidra Bridge integration.
"""
import pytest
from unittest.mock import MagicMock, patch, PropertyMock
import json
import struct

from pyunidbg.integrations.ghidra import (
    GhidraConnectionError,
    GhidraProtocolError,
    MessageType,
    SymbolType,
    RefType,
    GhidraSymbol,
    GhidraFunction,
    GhidraDataType,
    GhidraReference,
    ProgramInfo,
    GhidraBridge,
    create_ghidra_bridge,
)


class TestMessageType:
    """Tests for MessageType enum."""
    
    def test_ping(self):
        """Test PING message type."""
        assert MessageType.PING.value == "ping"
    
    def test_get_program_info(self):
        """Test GET_PROGRAM_INFO message type."""
        assert MessageType.GET_PROGRAM_INFO.value == "get_program_info"
    
    def test_get_symbols(self):
        """Test GET_SYMBOLS message type."""
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
    
    def test_get_functions(self):
        """Test GET_FUNCTIONS message type."""
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
    
    def test_get_data_types(self):
        """Test GET_DATA_TYPES message type."""
        assert MessageType.GET_DATA_TYPES.value == "get_data_types"
    
    def test_get_memory(self):
        """Test GET_MEMORY message type."""
        assert MessageType.GET_MEMORY.value == "get_memory"
    
    def test_get_decompile(self):
        """Test GET_DECOMPILE message type."""
        assert MessageType.GET_DECOMPILE.value == "get_decompile"
    
    def test_set_symbol(self):
        """Test SET_SYMBOL message type."""
        assert MessageType.SET_SYMBOL.value == "set_symbol"
    
    def test_set_comment(self):
        """Test SET_COMMENT message type."""
        assert MessageType.SET_COMMENT.value == "set_comment"
    
    def test_goto(self):
        """Test GOTO message type."""
        assert MessageType.GOTO.value == "goto"


class TestSymbolType:
    """Tests for SymbolType enum."""
    
    def test_function(self):
        """Test FUNCTION symbol type."""
        assert SymbolType.FUNCTION.value == "function"
    
    def test_label(self):
        """Test LABEL symbol type."""
        assert SymbolType.LABEL.value == "label"
    
    def test_class(self):
        """Test CLASS symbol type."""
        assert SymbolType.CLASS.value == "class"
    
    def test_parameter(self):
        """Test PARAMETER symbol type."""
        assert SymbolType.PARAMETER.value == "parameter"
    
    def test_local_var(self):
        """Test LOCAL_VAR symbol type."""
        assert SymbolType.LOCAL_VAR.value == "local_var"
    
    def test_global_var(self):
        """Test GLOBAL_VAR symbol type."""
        assert SymbolType.GLOBAL_VAR.value == "global_var"


class TestRefType:
    """Tests for RefType enum."""
    
    def test_call(self):
        """Test CALL ref type."""
        assert RefType.CALL.value == "call"
    
    def test_jump(self):
        """Test JUMP ref type."""
        assert RefType.JUMP.value == "jump"
    
    def test_data(self):
        """Test DATA ref type."""
        assert RefType.DATA.value == "data"
    
    def test_read(self):
        """Test READ ref type."""
        assert RefType.READ.value == "read"
    
    def test_write(self):
        """Test WRITE ref type."""
        assert RefType.WRITE.value == "write"


class TestGhidraSymbol:
    """Tests for GhidraSymbol dataclass."""
    
    def test_creation(self):
        """Test GhidraSymbol creation."""
        sym = GhidraSymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.namespace == ""
        assert sym.symbol_type == SymbolType.LABEL
        assert sym.is_primary is True
    
    def test_creation_full(self):
        """Test GhidraSymbol with all fields."""
        sym = GhidraSymbol(
            address=0x2000,
            name="main",
            namespace="myapp",
            symbol_type=SymbolType.FUNCTION,
            is_primary=True,
            source="ANALYSIS"
        )
        assert sym.namespace == "myapp"
        assert sym.symbol_type == SymbolType.FUNCTION
    
    def test_to_dict(self):
        """Test to_dict method."""
        sym = GhidraSymbol(address=0x1000, name="test")
        d = sym.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["type"] == "label"
        assert d["is_primary"] is True
    
    def test_from_dict(self):
        """Test from_dict method."""
        data = {
            "address": "0x3000",
            "name": "my_func",
            "namespace": "ns",
            "type": "function",
            "is_primary": False,
            "source": "USER_DEFINED"
        }
        sym = GhidraSymbol.from_dict(data)
        
        assert sym.address == 0x3000
        assert sym.name == "my_func"
        assert sym.namespace == "ns"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.is_primary is False
    
    def test_from_dict_int_address(self):
        """Test from_dict with int address."""
        data = {"address": 4096, "name": "test"}
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 4096


class TestGhidraFunction:
    """Tests for GhidraFunction dataclass."""
    
    def test_creation(self):
        """Test GhidraFunction creation."""
        func = GhidraFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.signature == ""
        assert func.return_type == "undefined"
        assert func.parameters == []
        assert func.is_thunk is False
    
    def test_creation_full(self):
        """Test GhidraFunction with all fields."""
        func = GhidraFunction(
            address=0x1000,
            name="process_data",
            signature="int process_data(char *data, int len)",
            return_type="int",
            calling_convention="__cdecl",
            parameters=[("char *", "data"), ("int", "len")],
            stack_frame_size=64,
            body_start=0x1000,
            body_end=0x1100,
            decompiled_code="int process_data(...) { ... }"
        )
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        assert func.stack_frame_size == 64
    
    def test_to_dict(self):
        """Test to_dict method."""
        func = GhidraFunction(address=0x1000, name="test")
        d = func.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["return_type"] == "undefined"
        assert d["is_thunk"] is False
    
    def test_from_dict(self):
        """Test from_dict method."""
        data = {
            "address": "0x2000",
            "name": "my_func",
            "signature": "void my_func()",
            "return_type": "void",
            "calling_convention": "__fastcall",
            "parameters": [("int", "x")],
            "stack_frame_size": 32,
            "is_thunk": True,
            "thunk_address": "0x3000",
            "body_start": "0x2000",
            "body_end": "0x2100"
        }
        func = GhidraFunction.from_dict(data)
        
        assert func.address == 0x2000
        assert func.name == "my_func"
        assert func.is_thunk is True
        assert func.thunk_address == 0x3000


class TestGhidraDataType:
    """Tests for GhidraDataType dataclass."""
    
    def test_creation(self):
        """Test GhidraDataType creation."""
        dt = GhidraDataType(name="int")
        assert dt.name == "int"
        assert dt.size == 0
        assert dt.is_pointer is False
        assert dt.is_structure is False
    
    def test_creation_struct(self):
        """Test GhidraDataType for structure."""
        dt = GhidraDataType(
            name="MyStruct",
            category="/user",
            size=16,
            is_structure=True,
            members=[("field1", "int", 0), ("field2", "int", 4)]
        )
        assert dt.is_structure is True
        assert len(dt.members) == 2
    
    def test_to_dict(self):
        """Test to_dict method."""
        dt = GhidraDataType(name="char", size=1)
        d = dt.to_dict()
        
        assert d["name"] == "char"
        assert d["size"] == 1
        assert d["is_pointer"] is False
    
    def test_from_dict(self):
        """Test from_dict method."""
        data = {
            "name": "MyUnion",
            "category": "/user",
            "size": 8,
            "is_union": True,
            "members": [("a", "int", 0), ("b", "double", 0)]
        }
        dt = GhidraDataType.from_dict(data)
        
        assert dt.name == "MyUnion"
        assert dt.is_union is True
        assert len(dt.members) == 2


class TestGhidraReference:
    """Tests for GhidraReference dataclass."""
    
    def test_creation(self):
        """Test GhidraReference creation."""
        ref = GhidraReference(
            from_address=0x1000,
            to_address=0x2000,
            ref_type=RefType.CALL
        )
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.CALL
        assert ref.is_primary is True
    
    def test_to_dict(self):
        """Test to_dict method."""
        ref = GhidraReference(
            from_address=0x1000,
            to_address=0x2000,
            ref_type=RefType.JUMP
        )
        d = ref.to_dict()
        
        assert d["from"] == "0x1000"
        assert d["to"] == "0x2000"
        assert d["type"] == "jump"
    
    def test_from_dict(self):
        """Test from_dict method."""
        data = {
            "from": "0x3000",
            "to": "0x4000",
            "type": "data",
            "is_primary": False
        }
        ref = GhidraReference.from_dict(data)
        
        assert ref.from_address == 0x3000
        assert ref.to_address == 0x4000
        assert ref.ref_type == RefType.DATA
        assert ref.is_primary is False


class TestProgramInfo:
    """Tests for ProgramInfo dataclass."""
    
    def test_creation(self):
        """Test ProgramInfo creation."""
        info = ProgramInfo(name="test.exe")
        assert info.name == "test.exe"
        assert info.path == ""
        assert info.language == ""
        assert info.image_base == 0
    
    def test_creation_full(self):
        """Test ProgramInfo with all fields."""
        info = ProgramInfo(
            name="libtest.so",
            path="/path/to/libtest.so",
            language="ARM:LE:64:v8A",
            compiler="GCC",
            image_base=0x7FFF0000,
            min_address=0x7FFF0000,
            max_address=0x7FFFFFFF,
            executable_format="ELF"
        )
        assert info.language == "ARM:LE:64:v8A"
        assert info.image_base == 0x7FFF0000
    
    def test_to_dict(self):
        """Test to_dict method."""
        info = ProgramInfo(
            name="test",
            image_base=0x10000
        )
        d = info.to_dict()
        
        assert d["name"] == "test"
        assert d["image_base"] == "0x10000"
    
    def test_from_dict(self):
        """Test from_dict method."""
        data = {
            "name": "myapp",
            "path": "/home/myapp",
            "language": "x86:LE:32",
            "image_base": "0x400000",
            "min_address": "0x400000",
            "max_address": "0x500000"
        }
        info = ProgramInfo.from_dict(data)
        
        assert info.name == "myapp"
        assert info.image_base == 0x400000


class TestGhidraBridge:
    """Tests for GhidraBridge class."""
    
    def test_creation(self):
        """Test GhidraBridge creation."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        assert bridge._emulator == mock_emu
        assert bridge._host == "localhost"
        assert bridge._port == 18001
        assert bridge._connected is False
    
    def test_creation_custom_host_port(self):
        """Test GhidraBridge with custom host/port."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu, host="192.168.1.1", port=9999)
        
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999
    
    def test_connected_property(self):
        """Test connected property."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        assert bridge.connected is False
        bridge._connected = True
        assert bridge.connected is True
    
    def test_program_info_property(self):
        """Test program_info property."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        assert bridge.program_info is None
        
        info = ProgramInfo(name="test")
        bridge._program_info = info
        assert bridge.program_info == info
    
    def test_symbols_property(self):
        """Test symbols property returns copy."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        sym = GhidraSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        # Should be a copy
        symbols[0x2000] = GhidraSymbol(address=0x2000, name="test2")
        assert 0x2000 not in bridge._symbols
    
    def test_functions_property(self):
        """Test functions property returns copy."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        func = GhidraFunction(address=0x1000, name="main")
        bridge._functions[0x1000] = func
        
        functions = bridge.functions
        assert 0x1000 in functions


class TestGhidraBridgeConnect:
    """Tests for GhidraBridge connect/disconnect."""
    
    def test_disconnect(self):
        """Test disconnect method."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        bridge._connected = True
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge.disconnect()
        
        assert bridge._connected is False
        mock_socket.close.assert_called_once()
    
    def test_cleanup(self):
        """Test _cleanup method."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge._cleanup()
        
        mock_socket.close.assert_called_once()
        assert bridge._socket is None
    
    def test_cleanup_no_socket(self):
        """Test _cleanup with no socket."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        bridge._socket = None
        
        bridge._cleanup()  # Should not raise


class TestGhidraBridgeSymbols:
    """Tests for GhidraBridge symbol operations."""
    
    def test_get_symbol(self):
        """Test get_symbol method."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        sym = GhidraSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        assert bridge.get_symbol(0x1000) == sym
        assert bridge.get_symbol(0x2000) is None
    
    def test_get_symbol_by_name(self):
        """Test get_symbol_by_name method."""
        mock_emu = MagicMock()
        bridge = GhidraBridge(mock_emu)
        
        sym = GhidraSymbol(address=0x1000, name="my_func")
        bridge._symbols[0x1000] = sym
        
        assert bridge.get_symbol_by_name("my_func") == sym
        assert bridge.get_symbol_by_name("other") is None


class TestGhidraExceptions:
    """Tests for Ghidra exceptions."""
    
    def test_connection_error(self):
        """Test GhidraConnectionError."""
        with pytest.raises(GhidraConnectionError):
            raise GhidraConnectionError("Failed to connect")
    
    def test_protocol_error(self):
        """Test GhidraProtocolError."""
        with pytest.raises(GhidraProtocolError):
            raise GhidraProtocolError("Invalid response")


class TestCreateGhidraBridge:
    """Tests for create_ghidra_bridge factory."""
    
    def test_create_bridge(self):
        """Test create_ghidra_bridge function exists."""
        # The function should exist
        assert callable(create_ghidra_bridge)
