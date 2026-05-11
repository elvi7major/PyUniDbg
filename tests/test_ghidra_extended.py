"""Extended tests for Ghidra bridge functionality."""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from dataclasses import fields
import json
import struct

from pyunidbg.integrations.ghidra import (
    GhidraBridge,
    GhidraSymbol,
    GhidraFunction,
    GhidraDataType,
    GhidraReference,
    ProgramInfo,
    GhidraConnectionError,
    GhidraProtocolError,
    MessageType,
    SymbolType,
    RefType,
)


# ==================== Exception Tests ====================


class TestExceptions:
    """Tests for Ghidra exceptions."""
    
    def test_connection_error(self):
        """Test GhidraConnectionError."""
        with pytest.raises(GhidraConnectionError):
            raise GhidraConnectionError("Connection failed")
    
    def test_protocol_error(self):
        """Test GhidraProtocolError."""
        with pytest.raises(GhidraProtocolError):
            raise GhidraProtocolError("Protocol error")


# ==================== Enum Tests ====================


class TestMessageTypeEnum:
    """Tests for MessageType enum."""
    
    def test_ping(self):
        assert MessageType.PING.value == "ping"
    
    def test_get_program_info(self):
        assert MessageType.GET_PROGRAM_INFO.value == "get_program_info"
    
    def test_get_symbols(self):
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
    
    def test_get_functions(self):
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
    
    def test_get_data_types(self):
        assert MessageType.GET_DATA_TYPES.value == "get_data_types"
    
    def test_get_memory(self):
        assert MessageType.GET_MEMORY.value == "get_memory"
    
    def test_get_references(self):
        assert MessageType.GET_REFERENCES.value == "get_references"
    
    def test_get_decompile(self):
        assert MessageType.GET_DECOMPILE.value == "get_decompile"
    
    def test_get_disassembly(self):
        assert MessageType.GET_DISASSEMBLY.value == "get_disassembly"
    
    def test_set_symbol(self):
        assert MessageType.SET_SYMBOL.value == "set_symbol"
    
    def test_set_comment(self):
        assert MessageType.SET_COMMENT.value == "set_comment"
    
    def test_create_function(self):
        assert MessageType.CREATE_FUNCTION.value == "create_function"
    
    def test_set_data_type(self):
        assert MessageType.SET_DATA_TYPE.value == "set_data_type"
    
    def test_highlight(self):
        assert MessageType.HIGHLIGHT.value == "highlight"
    
    def test_goto(self):
        assert MessageType.GOTO.value == "goto"


class TestSymbolTypeEnum:
    """Tests for SymbolType enum."""
    
    def test_function(self):
        assert SymbolType.FUNCTION.value == "function"
    
    def test_label(self):
        assert SymbolType.LABEL.value == "label"
    
    def test_class(self):
        assert SymbolType.CLASS.value == "class"
    
    def test_parameter(self):
        assert SymbolType.PARAMETER.value == "parameter"
    
    def test_local_var(self):
        assert SymbolType.LOCAL_VAR.value == "local_var"
    
    def test_global_var(self):
        assert SymbolType.GLOBAL_VAR.value == "global_var"
    
    def test_namespace(self):
        assert SymbolType.NAMESPACE.value == "namespace"


class TestRefTypeEnum:
    """Tests for RefType enum."""
    
    def test_call(self):
        assert RefType.CALL.value == "call"
    
    def test_jump(self):
        assert RefType.JUMP.value == "jump"
    
    def test_data(self):
        assert RefType.DATA.value == "data"
    
    def test_read(self):
        assert RefType.READ.value == "read"
    
    def test_write(self):
        assert RefType.WRITE.value == "write"
    
    def test_param(self):
        assert RefType.PARAM.value == "param"


# ==================== GhidraSymbol Tests ====================


class TestGhidraSymbol:
    """Tests for GhidraSymbol dataclass."""
    
    def test_basic_creation(self):
        """Test basic symbol creation."""
        sym = GhidraSymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.namespace == ""
        assert sym.symbol_type == SymbolType.LABEL
        assert sym.is_primary is True
        assert sym.source == "USER_DEFINED"
    
    def test_full_creation(self):
        """Test symbol with all fields."""
        sym = GhidraSymbol(
            address=0x2000,
            name="my_function",
            namespace="MyClass",
            symbol_type=SymbolType.FUNCTION,
            is_primary=False,
            source="ANALYSIS"
        )
        assert sym.namespace == "MyClass"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.is_primary is False
        assert sym.source == "ANALYSIS"
    
    def test_to_dict(self):
        """Test symbol to_dict conversion."""
        sym = GhidraSymbol(
            address=0x3000,
            name="test",
            namespace="ns",
            symbol_type=SymbolType.FUNCTION
        )
        d = sym.to_dict()
        assert d["address"] == "0x3000"
        assert d["name"] == "test"
        assert d["namespace"] == "ns"
        assert d["type"] == "function"
        assert d["is_primary"] is True
    
    def test_from_dict_hex_address(self):
        """Test symbol from_dict with hex address."""
        data = {
            "address": "0x4000",
            "name": "parsed_sym",
            "namespace": "",
            "type": "label",
            "is_primary": True,
            "source": "IMPORTED"
        }
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 0x4000
        assert sym.name == "parsed_sym"
    
    def test_from_dict_int_address(self):
        """Test symbol from_dict with int address."""
        data = {
            "address": 0x5000,
            "name": "int_addr_sym"
        }
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 0x5000
    
    def test_from_dict_decimal_string(self):
        """Test symbol from_dict with decimal string address."""
        data = {
            "address": "16384",
            "name": "decimal_sym"
        }
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 16384


# ==================== GhidraFunction Tests ====================


class TestGhidraFunction:
    """Tests for GhidraFunction dataclass."""
    
    def test_basic_creation(self):
        """Test basic function creation."""
        func = GhidraFunction(address=0x1000, name="func")
        assert func.address == 0x1000
        assert func.name == "func"
        assert func.signature == ""
        assert func.return_type == "undefined"
        assert func.calling_convention == "unknown"
        assert func.parameters == []
        assert func.local_vars == []
        assert func.stack_frame_size == 0
        assert func.is_thunk is False
        assert func.thunk_address is None
    
    def test_full_creation(self):
        """Test function with all fields."""
        func = GhidraFunction(
            address=0x2000,
            name="full_func",
            signature="int full_func(int a, char *b)",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "a"), ("char *", "b")],
            local_vars=[("int", "local1", -4)],
            stack_frame_size=32,
            is_thunk=True,
            thunk_address=0x3000,
            body_start=0x2000,
            body_end=0x2100,
            decompiled_code="int full_func() { return 0; }",
            high_pcode=["STORE", "LOAD"]
        )
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        assert func.is_thunk is True
        assert func.thunk_address == 0x3000
        assert func.body_start == 0x2000
        assert func.body_end == 0x2100
    
    def test_to_dict(self):
        """Test function to_dict conversion."""
        func = GhidraFunction(
            address=0x5000,
            name="to_dict_func",
            thunk_address=0x6000,
            body_start=0x5000,
            body_end=0x5100
        )
        d = func.to_dict()
        assert d["address"] == "0x5000"
        assert d["name"] == "to_dict_func"
        assert d["thunk_address"] == "0x6000"
        assert d["body_start"] == "0x5000"
        assert d["body_end"] == "0x5100"
    
    def test_to_dict_no_thunk(self):
        """Test function to_dict with no thunk."""
        func = GhidraFunction(address=0x7000, name="no_thunk")
        d = func.to_dict()
        assert d["thunk_address"] is None
    
    def test_from_dict(self):
        """Test function from_dict."""
        data = {
            "address": "0x8000",
            "name": "parsed_func",
            "signature": "void parsed_func()",
            "return_type": "void",
            "calling_convention": "fastcall",
            "parameters": [["int", "x"]],
            "local_vars": [["int", "y", -8]],
            "stack_frame_size": 64,
            "is_thunk": False,
            "thunk_address": None,
            "body_start": "0x8000",
            "body_end": "0x8200",
            "decompiled_code": "void parsed_func() {}",
            "high_pcode": ["RET"]
        }
        func = GhidraFunction.from_dict(data)
        assert func.address == 0x8000
        assert func.name == "parsed_func"
        assert func.return_type == "void"
        assert func.body_end == 0x8200


# ==================== GhidraDataType Tests ====================


class TestGhidraDataType:
    """Tests for GhidraDataType dataclass."""
    
    def test_basic_creation(self):
        """Test basic data type creation."""
        dt = GhidraDataType(name="int")
        assert dt.name == "int"
        assert dt.category == ""
        assert dt.size == 0
        assert dt.alignment == 1
        assert dt.is_pointer is False
        assert dt.is_array is False
        assert dt.is_structure is False
        assert dt.is_union is False
        assert dt.is_enum is False
    
    def test_structure_type(self):
        """Test structure data type."""
        dt = GhidraDataType(
            name="MyStruct",
            category="/user_defined",
            size=16,
            alignment=4,
            is_structure=True,
            members=[("field1", "int", 0), ("field2", "int", 4)]
        )
        assert dt.is_structure is True
        assert len(dt.members) == 2
        assert dt.size == 16
    
    def test_pointer_type(self):
        """Test pointer data type."""
        dt = GhidraDataType(
            name="int*",
            size=8,
            is_pointer=True
        )
        assert dt.is_pointer is True
    
    def test_enum_type(self):
        """Test enum data type."""
        dt = GhidraDataType(
            name="MyEnum",
            size=4,
            is_enum=True,
            members=[("VALUE1", "0", 0), ("VALUE2", "1", 0)]
        )
        assert dt.is_enum is True
    
    def test_to_dict(self):
        """Test data type to_dict."""
        dt = GhidraDataType(
            name="TestType",
            category="/types",
            size=8,
            is_pointer=True
        )
        d = dt.to_dict()
        assert d["name"] == "TestType"
        assert d["category"] == "/types"
        assert d["size"] == 8
        assert d["is_pointer"] is True
    
    def test_from_dict(self):
        """Test data type from_dict."""
        data = {
            "name": "ParsedType",
            "category": "/parsed",
            "size": 12,
            "alignment": 4,
            "description": "A parsed type",
            "is_pointer": False,
            "is_array": True,
            "is_structure": False,
            "is_union": False,
            "is_enum": False,
            "members": []
        }
        dt = GhidraDataType.from_dict(data)
        assert dt.name == "ParsedType"
        assert dt.size == 12
        assert dt.is_array is True


# ==================== GhidraReference Tests ====================


class TestGhidraReference:
    """Tests for GhidraReference dataclass."""
    
    def test_basic_creation(self):
        """Test basic reference creation."""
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
        """Test reference to_dict."""
        ref = GhidraReference(
            from_address=0x3000,
            to_address=0x4000,
            ref_type=RefType.JUMP,
            is_primary=False
        )
        d = ref.to_dict()
        assert d["from"] == "0x3000"
        assert d["to"] == "0x4000"
        assert d["type"] == "jump"
        assert d["is_primary"] is False
    
    def test_from_dict_hex(self):
        """Test reference from_dict with hex addresses."""
        data = {
            "from": "0x5000",
            "to": "0x6000",
            "type": "data",
            "is_primary": True
        }
        ref = GhidraReference.from_dict(data)
        assert ref.from_address == 0x5000
        assert ref.to_address == 0x6000
        assert ref.ref_type == RefType.DATA
    
    def test_from_dict_int(self):
        """Test reference from_dict with int addresses."""
        data = {
            "from": 0x7000,
            "to": 0x8000,
            "type": "read"
        }
        ref = GhidraReference.from_dict(data)
        assert ref.from_address == 0x7000
        assert ref.to_address == 0x8000


# ==================== ProgramInfo Tests ====================


class TestProgramInfo:
    """Tests for ProgramInfo dataclass."""
    
    def test_basic_creation(self):
        """Test basic program info creation."""
        info = ProgramInfo(name="test.exe")
        assert info.name == "test.exe"
        assert info.path == ""
        assert info.language == ""
        assert info.image_base == 0
    
    def test_full_creation(self):
        """Test program info with all fields."""
        info = ProgramInfo(
            name="binary.elf",
            path="/path/to/binary.elf",
            language="ARM:LE:32:v8",
            compiler="gcc",
            image_base=0x10000,
            min_address=0x10000,
            max_address=0x20000,
            executable_format="ELF"
        )
        assert info.language == "ARM:LE:32:v8"
        assert info.image_base == 0x10000
        assert info.executable_format == "ELF"
    
    def test_to_dict(self):
        """Test program info to_dict."""
        info = ProgramInfo(
            name="test",
            image_base=0x400000,
            min_address=0x400000,
            max_address=0x500000
        )
        d = info.to_dict()
        assert d["name"] == "test"
        assert d["image_base"] == "0x400000"
        assert d["min_address"] == "0x400000"
        assert d["max_address"] == "0x500000"
    
    def test_from_dict(self):
        """Test program info from_dict."""
        data = {
            "name": "parsed.exe",
            "path": "/parsed.exe",
            "language": "x86:LE:64:default",
            "compiler": "msvc",
            "image_base": "0x140000000",
            "min_address": "0x140000000",
            "max_address": "0x140100000",
            "executable_format": "PE"
        }
        info = ProgramInfo.from_dict(data)
        assert info.name == "parsed.exe"
        assert info.image_base == 0x140000000
        assert info.executable_format == "PE"
    
    def test_from_dict_none_values(self):
        """Test program info from_dict with None values."""
        data = {
            "name": "minimal",
            "image_base": None,
            "min_address": None,
            "max_address": None
        }
        info = ProgramInfo.from_dict(data)
        assert info.image_base == 0
        assert info.min_address == 0


# ==================== GhidraBridge Tests ====================


class TestGhidraBridgeInit:
    """Tests for GhidraBridge initialization."""
    
    def test_init_defaults(self):
        """Test default initialization."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        assert bridge._emulator is emulator
        assert bridge._host == "localhost"
        assert bridge._port == 18001
        assert bridge._connected is False
        assert bridge._socket is None
    
    def test_init_custom(self):
        """Test custom initialization."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999
    
    def test_default_port(self):
        """Test DEFAULT_PORT constant."""
        assert GhidraBridge.DEFAULT_PORT == 18001


class TestGhidraBridgeProperties:
    """Tests for GhidraBridge properties."""
    
    def test_connected_property(self):
        """Test connected property."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        assert bridge.connected is False
        
        bridge._connected = True
        assert bridge.connected is True
    
    def test_program_info_property(self):
        """Test program_info property."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        assert bridge.program_info is None
        
        info = ProgramInfo(name="test")
        bridge._program_info = info
        assert bridge.program_info == info
    
    def test_symbols_property(self):
        """Test symbols property returns copy."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        sym = GhidraSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        assert symbols[0x1000] == sym
        
        # Verify it's a copy
        del symbols[0x1000]
        assert 0x1000 in bridge._symbols
    
    def test_functions_property(self):
        """Test functions property returns copy."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        func = GhidraFunction(address=0x2000, name="func")
        bridge._functions[0x2000] = func
        
        functions = bridge.functions
        assert 0x2000 in functions
        
        # Verify it's a copy
        del functions[0x2000]
        assert 0x2000 in bridge._functions


class TestGhidraBridgeSymbols:
    """Tests for GhidraBridge symbol management."""
    
    @pytest.fixture
    def bridge(self):
        """Create bridge with mock emulator."""
        emulator = MagicMock()
        return GhidraBridge(emulator)
    
    def test_get_symbol_found(self, bridge):
        """Test getting symbol by address."""
        sym = GhidraSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol(0x1000)
        assert result == sym
    
    def test_get_symbol_not_found(self, bridge):
        """Test getting non-existent symbol."""
        result = bridge.get_symbol(0x9999)
        assert result is None
    
    def test_get_symbol_by_name_found(self, bridge):
        """Test getting symbol by name."""
        sym = GhidraSymbol(address=0x2000, name="my_func")
        bridge._symbols[0x2000] = sym
        
        result = bridge.get_symbol_by_name("my_func")
        assert result == sym
    
    def test_get_symbol_by_name_not_found(self, bridge):
        """Test getting non-existent symbol by name."""
        result = bridge.get_symbol_by_name("nonexistent")
        assert result is None


class TestGhidraBridgeFunctions:
    """Tests for GhidraBridge function management."""
    
    @pytest.fixture
    def bridge(self):
        """Create bridge with mock emulator."""
        emulator = MagicMock()
        return GhidraBridge(emulator)
    
    def test_get_function_at(self, bridge):
        """Test getting function at exact address."""
        func = GhidraFunction(address=0x3000, name="exact_func")
        bridge._functions[0x3000] = func
        
        result = bridge.get_function_at(0x3000)
        assert result == func
    
    def test_get_function_at_not_found(self, bridge):
        """Test getting function at non-existent address."""
        result = bridge.get_function_at(0x9999)
        assert result is None
    
    def test_get_function_within_body(self, bridge):
        """Test getting function containing address."""
        func = GhidraFunction(
            address=0x4000,
            name="containing_func",
            body_start=0x4000,
            body_end=0x4100
        )
        bridge._functions[0x4000] = func
        
        result = bridge.get_function(0x4050)
        assert result == func
    
    def test_get_function_outside_body(self, bridge):
        """Test getting function with address outside body."""
        func = GhidraFunction(
            address=0x5000,
            name="limited_func",
            body_start=0x5000,
            body_end=0x5100
        )
        bridge._functions[0x5000] = func
        
        result = bridge.get_function(0x5200)
        assert result is None


class TestGhidraBridgeDataTypes:
    """Tests for GhidraBridge data type management."""
    
    @pytest.fixture
    def bridge(self):
        """Create bridge with mock emulator."""
        emulator = MagicMock()
        return GhidraBridge(emulator)
    
    def test_get_data_type_found(self, bridge):
        """Test getting data type by name."""
        dt = GhidraDataType(name="MyType", size=8)
        bridge._data_types["MyType"] = dt
        
        result = bridge.get_data_type("MyType")
        assert result == dt
    
    def test_get_data_type_not_found(self, bridge):
        """Test getting non-existent data type."""
        result = bridge.get_data_type("NonexistentType")
        assert result is None


class TestGhidraBridgeCleanup:
    """Tests for GhidraBridge cleanup."""
    
    def test_cleanup_with_socket(self):
        """Test cleanup closes socket."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge._cleanup()
        
        mock_socket.close.assert_called_once()
        assert bridge._socket is None
    
    def test_cleanup_without_socket(self):
        """Test cleanup with no socket."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        bridge._cleanup()  # Should not raise
        assert bridge._socket is None
    
    def test_cleanup_socket_error(self):
        """Test cleanup handles socket close error."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.close.side_effect = Exception("Close failed")
        bridge._socket = mock_socket
        
        bridge._cleanup()  # Should not raise
        assert bridge._socket is None
    
    def test_disconnect(self):
        """Test disconnect method."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        bridge._connected = True
        
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge.disconnect()
        
        assert bridge._connected is False
        assert bridge._socket is None


class TestGhidraBridgeRecvExact:
    """Tests for _recv_exact method."""
    
    def test_recv_exact_full(self):
        """Test receiving exact bytes in one chunk."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.recv.return_value = b"12345678"
        bridge._socket = mock_socket
        
        result = bridge._recv_exact(8)
        assert result == b"12345678"
    
    def test_recv_exact_multiple_chunks(self):
        """Test receiving exact bytes in multiple chunks."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.recv.side_effect = [b"1234", b"5678"]
        bridge._socket = mock_socket
        
        result = bridge._recv_exact(8)
        assert result == b"12345678"
    
    def test_recv_exact_connection_closed(self):
        """Test receiving when connection closed."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.recv.return_value = b""
        bridge._socket = mock_socket
        
        result = bridge._recv_exact(8)
        assert result is None


class TestGhidraBridgeConnect:
    """Tests for GhidraBridge connect method."""
    
    def test_connect_already_connected(self):
        """Test connect when already connected."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        bridge._connected = True
        
        result = bridge.connect()
        assert result is True


class TestGhidraBridgeSendRequest:
    """Tests for _send_request method."""
    
    def test_send_request_not_connected(self):
        """Test send request when not connected."""
        emulator = MagicMock()
        bridge = GhidraBridge(emulator)
        bridge._socket = None
        
        with pytest.raises(GhidraConnectionError, match="Not connected"):
            bridge._send_request(MessageType.PING, {})


class TestGhidraBridgeImport:
    """Tests for import methods with cached data."""
    
    @pytest.fixture
    def bridge(self):
        """Create bridge with mock emulator."""
        emulator = MagicMock()
        return GhidraBridge(emulator)
    
    def test_import_symbols_cached(self, bridge):
        """Test import_symbols returns cached when not refreshing."""
        sym = GhidraSymbol(address=0x1000, name="cached")
        bridge._symbols[0x1000] = sym
        
        result = bridge.import_symbols(refresh=False)
        assert 0x1000 in result
    
    def test_import_functions_cached(self, bridge):
        """Test import_functions returns cached when not refreshing."""
        func = GhidraFunction(address=0x2000, name="cached_func")
        bridge._functions[0x2000] = func
        
        result = bridge.import_functions(refresh=False)
        assert 0x2000 in result
    
    def test_import_data_types_cached(self, bridge):
        """Test import_data_types returns cached when not refreshing."""
        dt = GhidraDataType(name="CachedType")
        bridge._data_types["CachedType"] = dt
        
        result = bridge.import_data_types(refresh=False)
        assert "CachedType" in result
