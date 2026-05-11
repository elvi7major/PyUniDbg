"""
Comprehensive tests for pyunidbg.integrations.binja module to increase coverage.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import json


class TestBNExceptions:
    """Tests for Binary Ninja exceptions."""
    
    def test_bn_connection_error(self):
        """Test BNConnectionError exception."""
        from pyunidbg.integrations.binja import BNConnectionError
        
        with pytest.raises(BNConnectionError):
            raise BNConnectionError("Connection failed")
    
    def test_bn_protocol_error(self):
        """Test BNProtocolError exception."""
        from pyunidbg.integrations.binja import BNProtocolError
        
        with pytest.raises(BNProtocolError):
            raise BNProtocolError("Protocol error")


class TestSymbolTypeEnum:
    """Tests for SymbolType enum."""
    
    def test_symbol_type_values(self):
        """Test SymbolType enum values."""
        from pyunidbg.integrations.binja import SymbolType
        
        assert SymbolType.FUNCTION.value == "FunctionSymbol"
        assert SymbolType.IMPORT.value == "ImportedFunctionSymbol"
        assert SymbolType.IMPORT_ADDR.value == "ImportAddressSymbol"
        assert SymbolType.DATA.value == "DataSymbol"
        assert SymbolType.IMPORT_DATA.value == "ImportedDataSymbol"
        assert SymbolType.EXTERNAL.value == "ExternalSymbol"
        assert SymbolType.LIBRARY.value == "LibraryFunctionSymbol"


class TestILTypeEnum:
    """Tests for ILType enum."""
    
    def test_il_type_values(self):
        """Test ILType enum values."""
        from pyunidbg.integrations.binja import ILType
        
        assert ILType.DISASM.value == "disasm"
        assert ILType.LLIL.value == "llil"
        assert ILType.LLIL_SSA.value == "llil_ssa"
        assert ILType.MLIL.value == "mlil"
        assert ILType.MLIL_SSA.value == "mlil_ssa"
        assert ILType.HLIL.value == "hlil"
        assert ILType.HLIL_SSA.value == "hlil_ssa"


class TestMessageTypeEnum:
    """Tests for MessageType enum."""
    
    def test_message_type_values(self):
        """Test MessageType enum values."""
        from pyunidbg.integrations.binja import MessageType
        
        assert MessageType.PING.value == "ping"
        assert MessageType.GET_BINARY_INFO.value == "get_binary_info"
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
        assert MessageType.GET_TYPES.value == "get_types"
        assert MessageType.GET_IL.value == "get_il"
        assert MessageType.SET_SYMBOL.value == "set_symbol"
        assert MessageType.SET_COMMENT.value == "set_comment"
        assert MessageType.HIGHLIGHT.value == "highlight"
        assert MessageType.GOTO.value == "goto"


class TestBNSymbolDataclass:
    """Tests for BNSymbol dataclass."""
    
    def test_bn_symbol_creation(self):
        """Test creating BNSymbol."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        sym = BNSymbol(address=0x1000, name="test_func")
        
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.full_name == ""
        assert sym.symbol_type == SymbolType.DATA
        assert sym.ordinal == 0
        assert sym.namespace == ""
    
    def test_bn_symbol_with_all_fields(self):
        """Test BNSymbol with all fields."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        sym = BNSymbol(
            address=0x2000,
            name="func",
            full_name="namespace::func",
            symbol_type=SymbolType.FUNCTION,
            ordinal=5,
            namespace="namespace"
        )
        
        assert sym.full_name == "namespace::func"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.ordinal == 5
        assert sym.namespace == "namespace"
    
    def test_bn_symbol_to_dict(self):
        """Test BNSymbol to_dict method."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        sym = BNSymbol(
            address=0x1000,
            name="func",
            symbol_type=SymbolType.FUNCTION
        )
        
        d = sym.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "func"
        assert d["type"] == "FunctionSymbol"
    
    def test_bn_symbol_from_dict(self):
        """Test BNSymbol from_dict method."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        data = {
            "address": "0x1000",
            "name": "func",
            "full_name": "ns::func",
            "type": "FunctionSymbol",
            "ordinal": 3,
            "namespace": "ns"
        }
        
        sym = BNSymbol.from_dict(data)
        
        assert sym.address == 0x1000
        assert sym.name == "func"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.ordinal == 3
    
    def test_bn_symbol_from_dict_integer_address(self):
        """Test BNSymbol from_dict with integer address."""
        from pyunidbg.integrations.binja import BNSymbol
        
        data = {"address": 4096, "name": "func"}
        
        sym = BNSymbol.from_dict(data)
        
        assert sym.address == 4096
    
    def test_bn_symbol_from_dict_invalid_type(self):
        """Test BNSymbol from_dict with invalid symbol type."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        data = {"address": 0x1000, "name": "func", "type": "InvalidType"}
        
        sym = BNSymbol.from_dict(data)
        
        assert sym.symbol_type == SymbolType.DATA  # Default


class TestBNBasicBlockDataclass:
    """Tests for BNBasicBlock dataclass."""
    
    def test_bn_basic_block_creation(self):
        """Test creating BNBasicBlock."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        bb = BNBasicBlock(start=0x1000, end=0x1020)
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.index == 0
        assert bb.incoming_edges == []
        assert bb.outgoing_edges == []
        assert bb.is_exit is False
    
    def test_bn_basic_block_with_edges(self):
        """Test BNBasicBlock with edges."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        bb = BNBasicBlock(
            start=0x1000,
            end=0x1020,
            index=5,
            incoming_edges=[0x0F00],
            outgoing_edges=[0x1020, 0x1100],
            is_exit=True
        )
        
        assert bb.index == 5
        assert len(bb.incoming_edges) == 1
        assert len(bb.outgoing_edges) == 2
        assert bb.is_exit is True
    
    def test_bn_basic_block_to_dict(self):
        """Test BNBasicBlock to_dict method."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        bb = BNBasicBlock(
            start=0x1000,
            end=0x1020,
            incoming_edges=[0x0F00],
            outgoing_edges=[0x1020]
        )
        
        d = bb.to_dict()
        
        assert d["start"] == "0x1000"
        assert d["end"] == "0x1020"
        assert d["incoming"] == ["0xf00"]
        assert d["outgoing"] == ["0x1020"]
    
    def test_bn_basic_block_from_dict(self):
        """Test BNBasicBlock from_dict method."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        data = {
            "start": "0x1000",
            "end": "0x1020",
            "index": 3,
            "incoming": ["0xf00"],
            "outgoing": ["0x1020", "0x1100"],
            "is_exit": True
        }
        
        bb = BNBasicBlock.from_dict(data)
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.index == 3
        assert 0xf00 in bb.incoming_edges
        assert bb.is_exit is True


class TestBNFunctionDataclass:
    """Tests for BNFunction dataclass."""
    
    def test_bn_function_creation(self):
        """Test creating BNFunction."""
        from pyunidbg.integrations.binja import BNFunction
        
        func = BNFunction(address=0x1000, name="main")
        
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.symbol is None
        assert func.return_type == "void"
        assert func.calling_convention == ""
        assert func.parameters == []
        assert func.is_thunk is False
        assert func.is_pure is False
        assert func.basic_blocks == []
        assert func.llil == []
        assert func.mlil == []
        assert func.hlil == ""
    
    def test_bn_function_to_dict(self):
        """Test BNFunction to_dict method."""
        from pyunidbg.integrations.binja import BNFunction, BNSymbol
        
        sym = BNSymbol(address=0x1000, name="main")
        func = BNFunction(
            address=0x1000,
            name="main",
            symbol=sym,
            return_type="int"
        )
        
        d = func.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "main"
        assert d["return_type"] == "int"
        assert d["symbol"] is not None
    
    def test_bn_function_from_dict(self):
        """Test BNFunction from_dict method."""
        from pyunidbg.integrations.binja import BNFunction
        
        data = {
            "address": "0x1000",
            "name": "main",
            "return_type": "int",
            "parameters": [("int", "argc"), ("char**", "argv")],
            "is_thunk": True,
            "llil": ["llil1", "llil2"],
            "hlil": "return 0;",
            "basic_blocks": [{"start": "0x1000", "end": "0x1010"}]
        }
        
        func = BNFunction.from_dict(data)
        
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.return_type == "int"
        assert func.is_thunk is True
        assert len(func.basic_blocks) == 1


class TestBNTypeDataclass:
    """Tests for BNType dataclass."""
    
    def test_bn_type_creation(self):
        """Test creating BNType."""
        from pyunidbg.integrations.binja import BNType
        
        t = BNType(name="int")
        
        assert t.name == "int"
        assert t.type_class == ""
        assert t.width == 0
        assert t.alignment == 1
        assert t.signed is False
        assert t.const is False
        assert t.volatile is False
    
    def test_bn_type_to_dict(self):
        """Test BNType to_dict method."""
        from pyunidbg.integrations.binja import BNType
        
        t = BNType(
            name="int32_t",
            type_class="integer",
            width=4,
            signed=True
        )
        
        d = t.to_dict()
        
        assert d["name"] == "int32_t"
        assert d["type_class"] == "integer"
        assert d["width"] == 4
        assert d["signed"] is True
    
    def test_bn_type_from_dict(self):
        """Test BNType from_dict method."""
        from pyunidbg.integrations.binja import BNType
        
        data = {
            "name": "int32_t",
            "type_class": "integer",
            "width": 4,
            "signed": True,
            "const": True,
            "members": [("a", "int", 0), ("b", "int", 4)]
        }
        
        t = BNType.from_dict(data)
        
        assert t.name == "int32_t"
        assert t.width == 4
        assert t.signed is True
        assert t.const is True
        assert len(t.members) == 2


class TestBinaryInfoDataclass:
    """Tests for BinaryInfo dataclass."""
    
    def test_binary_info_creation(self):
        """Test creating BinaryInfo."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        info = BinaryInfo(filename="test.so")
        
        assert info.filename == "test.so"
        assert info.arch == ""
        assert info.platform == ""
        assert info.start == 0
        assert info.end == 0
        assert info.entry_point == 0
        assert info.executable is False
    
    def test_binary_info_to_dict(self):
        """Test BinaryInfo to_dict method."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        info = BinaryInfo(
            filename="test.so",
            arch="aarch64",
            start=0x1000,
            end=0x5000,
            entry_point=0x1100,
            executable=True
        )
        
        d = info.to_dict()
        
        assert d["filename"] == "test.so"
        assert d["arch"] == "aarch64"
        assert d["start"] == "0x1000"
        assert d["executable"] is True
    
    def test_binary_info_from_dict(self):
        """Test BinaryInfo from_dict method."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        data = {
            "filename": "test.so",
            "arch": "aarch64",
            "platform": "linux",
            "start": "0x1000",
            "end": "0x5000",
            "entry_point": "0x1100",
            "executable": True
        }
        
        info = BinaryInfo.from_dict(data)
        
        assert info.filename == "test.so"
        assert info.arch == "aarch64"
        assert info.start == 0x1000
        assert info.executable is True


class TestBinaryNinjaBridgeInit:
    """Tests for BinaryNinjaBridge initialization."""
    
    def test_bridge_creation_without_bv(self):
        """Test creating bridge without BinaryView."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        emu = Mock()
        bridge = BinaryNinjaBridge(emu)
        
        assert bridge._emulator is emu
        assert bridge._bv is None
        assert bridge._host == "localhost"
        assert bridge._port == 31337
        assert bridge._connected is False
        assert bridge._use_direct_api is False
    
    def test_bridge_creation_with_bv(self):
        """Test creating bridge with BinaryView."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        emu = Mock()
        bv = Mock()
        
        bridge = BinaryNinjaBridge(emu, bv=bv)
        
        assert bridge._bv is bv
        assert bridge._use_direct_api is True
    
    def test_bridge_creation_custom_port(self):
        """Test creating bridge with custom port."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        emu = Mock()
        bridge = BinaryNinjaBridge(emu, port=12345)
        
        assert bridge._port == 12345
    
    def test_bridge_creation_custom_host(self):
        """Test creating bridge with custom host."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        emu = Mock()
        bridge = BinaryNinjaBridge(emu, host="192.168.1.100")
        
        assert bridge._host == "192.168.1.100"


class TestBinaryNinjaBridgeProperties:
    """Tests for BinaryNinjaBridge properties."""
    
    @pytest.fixture
    def bridge(self):
        """Create a BinaryNinjaBridge."""
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        emu = Mock()
        return BinaryNinjaBridge(emu)
    
    def test_connected_property(self, bridge):
        """Test connected property."""
        assert bridge.connected is False
        
        bridge._connected = True
        assert bridge.connected is True


class TestCreateBinjaBridgeFunction:
    """Tests for create_binja_bridge convenience function."""
    
    def test_create_binja_bridge(self):
        """Test create_binja_bridge function."""
        from pyunidbg.integrations.binja import create_binja_bridge, BinaryNinjaBridge
        
        emu = Mock()
        bridge = create_binja_bridge(emu)
        
        assert isinstance(bridge, BinaryNinjaBridge)
    
    def test_create_binja_bridge_with_port(self):
        """Test create_binja_bridge with custom port."""
        from pyunidbg.integrations.binja import create_binja_bridge
        
        emu = Mock()
        bridge = create_binja_bridge(emu, port=9999)
        
        assert bridge._port == 9999
