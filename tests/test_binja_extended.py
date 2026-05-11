"""Extended tests for Binary Ninja bridge functionality."""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import fields

from pyunidbg.integrations.binja import (
    BinaryNinjaBridge,
    BNSymbol,
    BNFunction,
    BNType,
    BNBasicBlock,
    BinaryInfo,
    BNConnectionError,
    BNProtocolError,
    SymbolType,
    ILType,
    MessageType,
)


# ==================== Exception Tests ====================


class TestExceptions:
    """Tests for Binary Ninja exceptions."""
    
    def test_connection_error(self):
        """Test BNConnectionError."""
        with pytest.raises(BNConnectionError):
            raise BNConnectionError("Connection failed")
    
    def test_protocol_error(self):
        """Test BNProtocolError."""
        with pytest.raises(BNProtocolError):
            raise BNProtocolError("Protocol error")


# ==================== Enum Tests ====================


class TestSymbolTypeEnum:
    """Tests for SymbolType enum."""
    
    def test_function(self):
        assert SymbolType.FUNCTION.value == "FunctionSymbol"
    
    def test_import(self):
        assert SymbolType.IMPORT.value == "ImportedFunctionSymbol"
    
    def test_import_addr(self):
        assert SymbolType.IMPORT_ADDR.value == "ImportAddressSymbol"
    
    def test_data(self):
        assert SymbolType.DATA.value == "DataSymbol"
    
    def test_import_data(self):
        assert SymbolType.IMPORT_DATA.value == "ImportedDataSymbol"
    
    def test_external(self):
        assert SymbolType.EXTERNAL.value == "ExternalSymbol"
    
    def test_library(self):
        assert SymbolType.LIBRARY.value == "LibraryFunctionSymbol"


class TestILTypeEnum:
    """Tests for ILType enum."""
    
    def test_disasm(self):
        assert ILType.DISASM.value == "disasm"
    
    def test_llil(self):
        assert ILType.LLIL.value == "llil"
    
    def test_llil_ssa(self):
        assert ILType.LLIL_SSA.value == "llil_ssa"
    
    def test_mlil(self):
        assert ILType.MLIL.value == "mlil"
    
    def test_mlil_ssa(self):
        assert ILType.MLIL_SSA.value == "mlil_ssa"
    
    def test_hlil(self):
        assert ILType.HLIL.value == "hlil"
    
    def test_hlil_ssa(self):
        assert ILType.HLIL_SSA.value == "hlil_ssa"


class TestMessageTypeEnum:
    """Tests for MessageType enum."""
    
    def test_ping(self):
        assert MessageType.PING.value == "ping"
    
    def test_get_binary_info(self):
        assert MessageType.GET_BINARY_INFO.value == "get_binary_info"
    
    def test_get_symbols(self):
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
    
    def test_get_functions(self):
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
    
    def test_get_types(self):
        assert MessageType.GET_TYPES.value == "get_types"
    
    def test_get_il(self):
        assert MessageType.GET_IL.value == "get_il"
    
    def test_get_memory(self):
        assert MessageType.GET_MEMORY.value == "get_memory"
    
    def test_get_basic_blocks(self):
        assert MessageType.GET_BASIC_BLOCKS.value == "get_basic_blocks"
    
    def test_get_xrefs(self):
        assert MessageType.GET_XREFS.value == "get_xrefs"
    
    def test_set_symbol(self):
        assert MessageType.SET_SYMBOL.value == "set_symbol"
    
    def test_set_comment(self):
        assert MessageType.SET_COMMENT.value == "set_comment"
    
    def test_create_function(self):
        assert MessageType.CREATE_FUNCTION.value == "create_function"
    
    def test_set_type(self):
        assert MessageType.SET_TYPE.value == "set_type"
    
    def test_highlight(self):
        assert MessageType.HIGHLIGHT.value == "highlight"
    
    def test_goto(self):
        assert MessageType.GOTO.value == "goto"


# ==================== BNSymbol Tests ====================


class TestBNSymbol:
    """Tests for BNSymbol dataclass."""
    
    def test_basic_creation(self):
        """Test basic symbol creation."""
        sym = BNSymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.full_name == ""
        assert sym.symbol_type == SymbolType.DATA
        assert sym.ordinal == 0
        assert sym.namespace == ""
    
    def test_full_creation(self):
        """Test symbol with all fields."""
        sym = BNSymbol(
            address=0x2000,
            name="my_function",
            full_name="MyClass::my_function",
            symbol_type=SymbolType.FUNCTION,
            ordinal=42,
            namespace="MyClass"
        )
        assert sym.full_name == "MyClass::my_function"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.ordinal == 42
    
    def test_to_dict(self):
        """Test symbol to_dict conversion."""
        sym = BNSymbol(
            address=0x3000,
            name="test",
            symbol_type=SymbolType.IMPORT
        )
        d = sym.to_dict()
        assert d["address"] == "0x3000"
        assert d["name"] == "test"
        assert d["type"] == "ImportedFunctionSymbol"
    
    def test_from_dict_hex_address(self):
        """Test symbol from_dict with hex address."""
        data = {
            "address": "0x4000",
            "name": "parsed_sym",
            "type": "FunctionSymbol"
        }
        sym = BNSymbol.from_dict(data)
        assert sym.address == 0x4000
        assert sym.symbol_type == SymbolType.FUNCTION
    
    def test_from_dict_int_address(self):
        """Test symbol from_dict with int address."""
        data = {
            "address": 0x5000,
            "name": "int_addr_sym"
        }
        sym = BNSymbol.from_dict(data)
        assert sym.address == 0x5000
    
    def test_from_dict_invalid_type(self):
        """Test symbol from_dict with invalid type."""
        data = {
            "address": 0x6000,
            "name": "invalid_type",
            "type": "InvalidType"
        }
        sym = BNSymbol.from_dict(data)
        assert sym.symbol_type == SymbolType.DATA  # Falls back to DATA


# ==================== BNBasicBlock Tests ====================


class TestBNBasicBlock:
    """Tests for BNBasicBlock dataclass."""
    
    def test_basic_creation(self):
        """Test basic block creation."""
        bb = BNBasicBlock(start=0x1000, end=0x1020)
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.index == 0
        assert bb.incoming_edges == []
        assert bb.outgoing_edges == []
        assert bb.is_exit is False
    
    def test_full_creation(self):
        """Test block with all fields."""
        bb = BNBasicBlock(
            start=0x2000,
            end=0x2050,
            index=5,
            incoming_edges=[0x1F00, 0x1F80],
            outgoing_edges=[0x2060, 0x2100],
            is_exit=True
        )
        assert bb.index == 5
        assert len(bb.incoming_edges) == 2
        assert len(bb.outgoing_edges) == 2
        assert bb.is_exit is True
    
    def test_to_dict(self):
        """Test block to_dict."""
        bb = BNBasicBlock(
            start=0x3000,
            end=0x3020,
            incoming_edges=[0x2F00],
            outgoing_edges=[0x3030]
        )
        d = bb.to_dict()
        assert d["start"] == "0x3000"
        assert d["end"] == "0x3020"
        assert "0x2f00" in d["incoming"]
        assert "0x3030" in d["outgoing"]
    
    def test_from_dict(self):
        """Test block from_dict."""
        data = {
            "start": "0x4000",
            "end": "0x4040",
            "index": 3,
            "incoming": ["0x3F00"],
            "outgoing": ["0x4050", "0x4080"],
            "is_exit": False
        }
        bb = BNBasicBlock.from_dict(data)
        assert bb.start == 0x4000
        assert bb.end == 0x4040
        assert bb.index == 3
        assert 0x3F00 in bb.incoming_edges
        assert len(bb.outgoing_edges) == 2


# ==================== BNFunction Tests ====================


class TestBNFunction:
    """Tests for BNFunction dataclass."""
    
    def test_basic_creation(self):
        """Test basic function creation."""
        func = BNFunction(address=0x1000, name="func")
        assert func.address == 0x1000
        assert func.name == "func"
        assert func.symbol is None
        assert func.return_type == "void"
        assert func.calling_convention == ""
        assert func.is_thunk is False
        assert func.is_pure is False
    
    def test_full_creation(self):
        """Test function with all fields."""
        func = BNFunction(
            address=0x2000,
            name="full_func",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "a"), ("char *", "b")],
            stack_adjustment=16,
            is_thunk=True,
            is_pure=True,
            auto_discovered=False,
            llil=["LLIL_SET_REG"],
            mlil=["MLIL_VAR"],
            hlil="return 0;"
        )
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        assert func.is_thunk is True
        assert func.is_pure is True
        assert func.auto_discovered is False
    
    def test_to_dict(self):
        """Test function to_dict."""
        sym = BNSymbol(address=0x3000, name="sym")
        func = BNFunction(
            address=0x3000,
            name="to_dict_func",
            symbol=sym,
            basic_blocks=[BNBasicBlock(start=0x3000, end=0x3020)]
        )
        d = func.to_dict()
        assert d["address"] == "0x3000"
        assert d["name"] == "to_dict_func"
        assert d["symbol"] is not None
        assert len(d["basic_blocks"]) == 1
    
    def test_to_dict_no_symbol(self):
        """Test function to_dict without symbol."""
        func = BNFunction(address=0x4000, name="no_sym")
        d = func.to_dict()
        assert d["symbol"] is None
    
    def test_from_dict(self):
        """Test function from_dict."""
        data = {
            "address": "0x5000",
            "name": "parsed_func",
            "return_type": "int",
            "calling_convention": "fastcall",
            "parameters": [["int", "x"]],
            "stack_adjustment": 32,
            "is_thunk": False,
            "is_pure": False,
            "auto_discovered": True,
            "basic_blocks": [{"start": "0x5000", "end": "0x5020"}],
            "llil": ["LLIL_RET"],
            "mlil": [],
            "hlil": "return x;"
        }
        func = BNFunction.from_dict(data)
        assert func.address == 0x5000
        assert func.return_type == "int"
        assert len(func.basic_blocks) == 1
        assert func.hlil == "return x;"
    
    def test_from_dict_with_symbol(self):
        """Test function from_dict with embedded symbol."""
        data = {
            "address": "0x6000",
            "name": "with_sym",
            "symbol": {
                "address": "0x6000",
                "name": "with_sym",
                "type": "FunctionSymbol"
            }
        }
        func = BNFunction.from_dict(data)
        assert func.symbol is not None
        assert func.symbol.name == "with_sym"


# ==================== BNType Tests ====================


class TestBNType:
    """Tests for BNType dataclass."""
    
    def test_basic_creation(self):
        """Test basic type creation."""
        t = BNType(name="int")
        assert t.name == "int"
        assert t.type_class == ""
        assert t.width == 0
        assert t.alignment == 1
        assert t.signed is False
        assert t.const is False
        assert t.volatile is False
    
    def test_full_creation(self):
        """Test type with all fields."""
        t = BNType(
            name="int32_t",
            type_class="IntegerTypeClass",
            width=4,
            alignment=4,
            signed=True,
            const=True,
            volatile=False,
            pointer_suffix="*",
            members=[("x", "int", 0)]
        )
        assert t.width == 4
        assert t.signed is True
        assert t.const is True
        assert t.pointer_suffix == "*"
    
    def test_to_dict(self):
        """Test type to_dict."""
        t = BNType(
            name="test_type",
            type_class="StructureTypeClass",
            width=16,
            members=[("field1", "int", 0)]
        )
        d = t.to_dict()
        assert d["name"] == "test_type"
        assert d["type_class"] == "StructureTypeClass"
        assert d["width"] == 16
        assert len(d["members"]) == 1
    
    def test_from_dict(self):
        """Test type from_dict."""
        data = {
            "name": "parsed_type",
            "type_class": "PointerTypeClass",
            "width": 8,
            "alignment": 8,
            "signed": False,
            "const": False,
            "volatile": True,
            "pointer_suffix": "**",
            "members": []
        }
        t = BNType.from_dict(data)
        assert t.name == "parsed_type"
        assert t.width == 8
        assert t.volatile is True


# ==================== BinaryInfo Tests ====================


class TestBinaryInfo:
    """Tests for BinaryInfo dataclass."""
    
    def test_basic_creation(self):
        """Test basic binary info creation."""
        info = BinaryInfo(filename="test.exe")
        assert info.filename == "test.exe"
        assert info.arch == ""
        assert info.start == 0
        assert info.executable is False
    
    def test_full_creation(self):
        """Test binary info with all fields."""
        info = BinaryInfo(
            filename="binary.elf",
            arch="aarch64",
            platform="linux-aarch64",
            start=0x10000,
            end=0x20000,
            entry_point=0x10100,
            executable=True
        )
        assert info.arch == "aarch64"
        assert info.start == 0x10000
        assert info.entry_point == 0x10100
        assert info.executable is True
    
    def test_to_dict(self):
        """Test binary info to_dict."""
        info = BinaryInfo(
            filename="test",
            start=0x400000,
            end=0x500000,
            entry_point=0x401000
        )
        d = info.to_dict()
        assert d["filename"] == "test"
        assert d["start"] == "0x400000"
        assert d["entry_point"] == "0x401000"
    
    def test_from_dict(self):
        """Test binary info from_dict."""
        data = {
            "filename": "parsed.exe",
            "arch": "x86_64",
            "platform": "windows-x86_64",
            "start": "0x140000000",
            "end": "0x140100000",
            "entry_point": "0x140001000",
            "executable": True
        }
        info = BinaryInfo.from_dict(data)
        assert info.filename == "parsed.exe"
        assert info.arch == "x86_64"
        assert info.start == 0x140000000
    
    def test_from_dict_none_values(self):
        """Test binary info from_dict with None values."""
        data = {
            "filename": "minimal",
            "start": None,
            "end": None,
            "entry_point": None
        }
        info = BinaryInfo.from_dict(data)
        assert info.start == 0
        assert info.end == 0


# ==================== BinaryNinjaBridge Tests ====================


class TestBinaryNinjaBridgeInit:
    """Tests for BinaryNinjaBridge initialization."""
    
    def test_init_defaults(self):
        """Test default initialization."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        assert bridge._emulator is emulator
        assert bridge._bv is None
        assert bridge._host == "localhost"
        assert bridge._port == 31337
        assert bridge._connected is False
        assert bridge._use_direct_api is False
    
    def test_init_custom(self):
        """Test custom initialization."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999
    
    def test_init_with_bv(self):
        """Test initialization with BinaryView."""
        emulator = MagicMock()
        bv = MagicMock()
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        assert bridge._bv is bv
        assert bridge._use_direct_api is True
    
    def test_default_port(self):
        """Test DEFAULT_PORT constant."""
        assert BinaryNinjaBridge.DEFAULT_PORT == 31337


class TestBinaryNinjaBridgeProperties:
    """Tests for BinaryNinjaBridge properties."""
    
    def test_connected_property_rpc(self):
        """Test connected property for RPC mode."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        assert bridge.connected is False
        
        bridge._connected = True
        assert bridge.connected is True
    
    def test_connected_property_direct(self):
        """Test connected property for direct API."""
        emulator = MagicMock()
        bv = MagicMock()
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        assert bridge.connected is True  # Direct API always connected
    
    def test_binary_info_property(self):
        """Test binary_info property."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        assert bridge.binary_info is None
        
        info = BinaryInfo(filename="test")
        bridge._binary_info = info
        assert bridge.binary_info == info
    
    def test_symbols_property(self):
        """Test symbols property returns copy."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        sym = BNSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        
        # Verify it's a copy
        del symbols[0x1000]
        assert 0x1000 in bridge._symbols
    
    def test_functions_property(self):
        """Test functions property returns copy."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        func = BNFunction(address=0x2000, name="func")
        bridge._functions[0x2000] = func
        
        functions = bridge.functions
        assert 0x2000 in functions
        
        # Verify it's a copy
        del functions[0x2000]
        assert 0x2000 in bridge._functions


class TestBinaryNinjaBridgeCleanup:
    """Tests for BinaryNinjaBridge cleanup."""
    
    def test_cleanup_with_socket(self):
        """Test cleanup closes socket."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge._cleanup()
        
        mock_socket.close.assert_called_once()
        assert bridge._socket is None
    
    def test_cleanup_without_socket(self):
        """Test cleanup with no socket."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        bridge._cleanup()  # Should not raise
        assert bridge._socket is None
    
    def test_cleanup_socket_error(self):
        """Test cleanup handles socket close error."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.close.side_effect = Exception("Close failed")
        bridge._socket = mock_socket
        
        bridge._cleanup()  # Should not raise
        assert bridge._socket is None
    
    def test_disconnect(self):
        """Test disconnect method."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        bridge._connected = True
        
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge.disconnect()
        
        assert bridge._connected is False
        assert bridge._socket is None


class TestBinaryNinjaBridgeRecvExact:
    """Tests for _recv_exact method."""
    
    def test_recv_exact_full(self):
        """Test receiving exact bytes in one chunk."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.recv.return_value = b"12345678"
        bridge._socket = mock_socket
        
        result = bridge._recv_exact(8)
        assert result == b"12345678"
    
    def test_recv_exact_multiple_chunks(self):
        """Test receiving exact bytes in multiple chunks."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.recv.side_effect = [b"1234", b"5678"]
        bridge._socket = mock_socket
        
        result = bridge._recv_exact(8)
        assert result == b"12345678"
    
    def test_recv_exact_connection_closed(self):
        """Test receiving when connection closed."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        mock_socket = MagicMock()
        mock_socket.recv.return_value = b""
        bridge._socket = mock_socket
        
        result = bridge._recv_exact(8)
        assert result is None


class TestBinaryNinjaBridgeConnect:
    """Tests for BinaryNinjaBridge connect method."""
    
    def test_connect_already_connected(self):
        """Test connect when already connected."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        bridge._connected = True
        
        result = bridge.connect()
        assert result is True
    
    def test_connect_with_direct_api(self):
        """Test connect with direct API."""
        emulator = MagicMock()
        bv = MagicMock()
        bv.file.filename = "test.exe"
        bv.arch.name = "x86_64"
        bv.platform.name = "windows"
        bv.start = 0x10000
        bv.end = 0x20000
        bv.entry_point = 0x10100
        
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        result = bridge.connect()
        
        assert result is True
        assert bridge._binary_info is not None
        assert bridge._binary_info.filename == "test.exe"


class TestBinaryNinjaBridgeSendRequest:
    """Tests for _send_request method."""
    
    def test_send_request_not_connected(self):
        """Test send request when not connected."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        bridge._socket = None
        
        with pytest.raises(BNConnectionError, match="Not connected"):
            bridge._send_request(MessageType.PING, {})


class TestBinaryNinjaBridgeImport:
    """Tests for import methods with cached data."""
    
    @pytest.fixture
    def bridge(self):
        """Create bridge with mock emulator."""
        emulator = MagicMock()
        return BinaryNinjaBridge(emulator)
    
    def test_import_symbols_cached(self, bridge):
        """Test import_symbols returns cached when not refreshing."""
        sym = BNSymbol(address=0x1000, name="cached")
        bridge._symbols[0x1000] = sym
        
        result = bridge.import_symbols(refresh=False)
        assert 0x1000 in result


class TestBinaryNinjaBridgeDirectAPI:
    """Tests for direct API functionality."""
    
    def test_fetch_binary_info_direct_no_bv(self):
        """Test fetch binary info direct with no BV."""
        emulator = MagicMock()
        bridge = BinaryNinjaBridge(emulator)
        
        bridge._fetch_binary_info_direct()
        assert bridge._binary_info is None
    
    def test_fetch_binary_info_direct_with_bv(self):
        """Test fetch binary info direct with BV."""
        emulator = MagicMock()
        bv = MagicMock()
        bv.file.filename = "direct.exe"
        bv.arch.name = "arm64"
        bv.platform.name = "linux"
        bv.start = 0x1000
        bv.end = 0x2000
        bv.entry_point = 0x1100
        
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        bridge._fetch_binary_info_direct()
        
        assert bridge._binary_info is not None
        assert bridge._binary_info.filename == "direct.exe"
        assert bridge._binary_info.arch == "arm64"
    
    def test_fetch_binary_info_direct_no_arch(self):
        """Test fetch binary info direct with no arch."""
        emulator = MagicMock()
        bv = MagicMock()
        bv.file.filename = "noarch.exe"
        bv.arch = None
        bv.platform = None
        bv.start = 0x1000
        bv.end = 0x2000
        bv.entry_point = 0x1100
        
        bridge = BinaryNinjaBridge(emulator, bv=bv)
        bridge._fetch_binary_info_direct()
        
        assert bridge._binary_info is not None
        assert bridge._binary_info.arch == ""
        assert bridge._binary_info.platform == ""
