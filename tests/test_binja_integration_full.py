"""Comprehensive tests for Binary Ninja integration."""

import pytest
import json
from unittest.mock import MagicMock, patch, PropertyMock
from pathlib import Path
import tempfile


class TestBNExceptions:
    """Tests for Binary Ninja exceptions."""
    
    def test_bn_connection_error(self):
        from pyunidbg.integrations.binja import BNConnectionError
        err = BNConnectionError("test error")
        assert str(err) == "test error"
    
    def test_bn_protocol_error(self):
        from pyunidbg.integrations.binja import BNProtocolError
        err = BNProtocolError("protocol error")
        assert str(err) == "protocol error"


class TestSymbolType:
    """Tests for SymbolType enum."""
    
    def test_function_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.FUNCTION.value == "FunctionSymbol"
    
    def test_import_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.IMPORT.value == "ImportedFunctionSymbol"
    
    def test_import_addr_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.IMPORT_ADDR.value == "ImportAddressSymbol"
    
    def test_data_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.DATA.value == "DataSymbol"
    
    def test_import_data_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.IMPORT_DATA.value == "ImportedDataSymbol"
    
    def test_external_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.EXTERNAL.value == "ExternalSymbol"
    
    def test_library_symbol(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.LIBRARY.value == "LibraryFunctionSymbol"


class TestILType:
    """Tests for ILType enum."""
    
    def test_disasm(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.DISASM.value == "disasm"
    
    def test_llil(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.LLIL.value == "llil"
    
    def test_llil_ssa(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.LLIL_SSA.value == "llil_ssa"
    
    def test_mlil(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.MLIL.value == "mlil"
    
    def test_mlil_ssa(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.MLIL_SSA.value == "mlil_ssa"
    
    def test_hlil(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.HLIL.value == "hlil"
    
    def test_hlil_ssa(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.HLIL_SSA.value == "hlil_ssa"


class TestMessageType:
    """Tests for MessageType enum."""
    
    def test_ping(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.PING.value == "ping"
    
    def test_get_binary_info(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_BINARY_INFO.value == "get_binary_info"
    
    def test_get_symbols(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
    
    def test_get_functions(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
    
    def test_get_types(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_TYPES.value == "get_types"
    
    def test_get_il(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_IL.value == "get_il"
    
    def test_get_memory(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_MEMORY.value == "get_memory"
    
    def test_get_basic_blocks(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_BASIC_BLOCKS.value == "get_basic_blocks"
    
    def test_get_xrefs(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GET_XREFS.value == "get_xrefs"
    
    def test_set_symbol(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.SET_SYMBOL.value == "set_symbol"
    
    def test_set_comment(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.SET_COMMENT.value == "set_comment"
    
    def test_create_function(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.CREATE_FUNCTION.value == "create_function"
    
    def test_set_type(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.SET_TYPE.value == "set_type"
    
    def test_highlight(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.HIGHLIGHT.value == "highlight"
    
    def test_goto(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.GOTO.value == "goto"


class TestBNSymbol:
    """Tests for BNSymbol dataclass."""
    
    def test_symbol_creation(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        sym = BNSymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.full_name == ""
        assert sym.symbol_type == SymbolType.DATA
    
    def test_symbol_with_all_fields(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        sym = BNSymbol(
            address=0x2000,
            name="func",
            full_name="lib::func",
            symbol_type=SymbolType.FUNCTION,
            ordinal=42,
            namespace="lib"
        )
        assert sym.full_name == "lib::func"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.ordinal == 42
        assert sym.namespace == "lib"
    
    def test_symbol_to_dict(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        sym = BNSymbol(address=0x1000, name="test")
        d = sym.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert "type" in d
    
    def test_symbol_from_dict(self):
        from pyunidbg.integrations.binja import BNSymbol
        data = {
            "address": "0x1000",
            "name": "func",
            "full_name": "full::func",
            "type": "FunctionSymbol",
            "ordinal": 1,
            "namespace": "ns"
        }
        sym = BNSymbol.from_dict(data)
        assert sym.address == 0x1000
        assert sym.name == "func"
    
    def test_symbol_from_dict_int_address(self):
        from pyunidbg.integrations.binja import BNSymbol
        data = {"address": 4096, "name": "func"}
        sym = BNSymbol.from_dict(data)
        assert sym.address == 4096
    
    def test_symbol_from_dict_decimal_string(self):
        from pyunidbg.integrations.binja import BNSymbol
        data = {"address": "4096", "name": "func"}
        sym = BNSymbol.from_dict(data)
        assert sym.address == 4096
    
    def test_symbol_from_dict_invalid_type(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        data = {"address": 0x1000, "name": "func", "type": "InvalidType"}
        sym = BNSymbol.from_dict(data)
        assert sym.symbol_type == SymbolType.DATA


class TestBNBasicBlock:
    """Tests for BNBasicBlock dataclass."""
    
    def test_basic_block_creation(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        bb = BNBasicBlock(start=0x1000, end=0x1020)
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.index == 0
        assert bb.incoming_edges == []
        assert bb.outgoing_edges == []
        assert bb.is_exit is False
    
    def test_basic_block_with_edges(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        bb = BNBasicBlock(
            start=0x1000,
            end=0x1020,
            index=1,
            incoming_edges=[0x0f00],
            outgoing_edges=[0x1020, 0x2000],
            is_exit=True
        )
        assert bb.index == 1
        assert len(bb.incoming_edges) == 1
        assert len(bb.outgoing_edges) == 2
        assert bb.is_exit is True
    
    def test_basic_block_to_dict(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        bb = BNBasicBlock(start=0x1000, end=0x1020, outgoing_edges=[0x1020])
        d = bb.to_dict()
        assert d["start"] == "0x1000"
        assert d["end"] == "0x1020"
        assert "0x1020" in d["outgoing"]
    
    def test_basic_block_from_dict(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        data = {
            "start": "0x1000",
            "end": "0x1020",
            "index": 2,
            "incoming": ["0x0f00"],
            "outgoing": ["0x1020"],
            "is_exit": True
        }
        bb = BNBasicBlock.from_dict(data)
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.index == 2
        assert bb.is_exit is True


class TestBNFunction:
    """Tests for BNFunction dataclass."""
    
    def test_function_creation(self):
        from pyunidbg.integrations.binja import BNFunction
        func = BNFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.return_type == "void"
        assert func.is_thunk is False
        assert func.is_pure is False
    
    def test_function_with_all_fields(self):
        from pyunidbg.integrations.binja import BNFunction, BNSymbol, BNBasicBlock
        sym = BNSymbol(address=0x1000, name="main")
        bb = BNBasicBlock(start=0x1000, end=0x1050)
        func = BNFunction(
            address=0x1000,
            name="main",
            symbol=sym,
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "argc"), ("char**", "argv")],
            stack_adjustment=16,
            is_thunk=True,
            is_pure=True,
            basic_blocks=[bb],
            llil=["mov x0, #0"],
            mlil=["return 0"],
            hlil="return 0;"
        )
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        assert func.stack_adjustment == 16
        assert func.is_thunk is True
        assert func.is_pure is True
    
    def test_function_to_dict(self):
        from pyunidbg.integrations.binja import BNFunction
        func = BNFunction(address=0x1000, name="test")
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
    
    def test_function_from_dict(self):
        from pyunidbg.integrations.binja import BNFunction
        data = {
            "address": "0x1000",
            "name": "func",
            "return_type": "int",
            "calling_convention": "cdecl",
            "parameters": [["int", "a"]],
            "is_thunk": True,
            "is_pure": False,
            "auto_discovered": False,
            "basic_blocks": [{"start": "0x1000", "end": "0x1010"}]
        }
        func = BNFunction.from_dict(data)
        assert func.address == 0x1000
        assert func.name == "func"
        assert func.is_thunk is True
        assert len(func.basic_blocks) == 1
    
    def test_function_from_dict_with_symbol(self):
        from pyunidbg.integrations.binja import BNFunction
        data = {
            "address": 0x1000,
            "name": "func",
            "symbol": {"address": "0x1000", "name": "func"}
        }
        func = BNFunction.from_dict(data)
        assert func.symbol is not None
        assert func.symbol.name == "func"


class TestBNType:
    """Tests for BNType dataclass."""
    
    def test_type_creation(self):
        from pyunidbg.integrations.binja import BNType
        t = BNType(name="int")
        assert t.name == "int"
        assert t.type_class == ""
        assert t.width == 0
    
    def test_type_with_all_fields(self):
        from pyunidbg.integrations.binja import BNType
        t = BNType(
            name="my_struct",
            type_class="StructureType",
            width=16,
            alignment=4,
            signed=False,
            const=True,
            volatile=False,
            pointer_suffix="*",
            members=[("x", "int", 0), ("y", "int", 4)]
        )
        assert t.type_class == "StructureType"
        assert t.width == 16
        assert t.alignment == 4
        assert t.const is True
        assert len(t.members) == 2
    
    def test_type_to_dict(self):
        from pyunidbg.integrations.binja import BNType
        t = BNType(name="int", width=4, signed=True)
        d = t.to_dict()
        assert d["name"] == "int"
        assert d["width"] == 4
        assert d["signed"] is True
    
    def test_type_from_dict(self):
        from pyunidbg.integrations.binja import BNType
        data = {
            "name": "float",
            "type_class": "FloatType",
            "width": 4,
            "alignment": 4,
            "signed": True,
            "const": False,
            "volatile": False,
            "members": []
        }
        t = BNType.from_dict(data)
        assert t.name == "float"
        assert t.width == 4


class TestBinaryInfo:
    """Tests for BinaryInfo dataclass."""
    
    def test_binary_info_creation(self):
        from pyunidbg.integrations.binja import BinaryInfo
        info = BinaryInfo(filename="test.so")
        assert info.filename == "test.so"
        assert info.arch == ""
        assert info.start == 0
    
    def test_binary_info_full(self):
        from pyunidbg.integrations.binja import BinaryInfo
        info = BinaryInfo(
            filename="libnative.so",
            arch="aarch64",
            platform="linux-aarch64",
            start=0x10000,
            end=0x50000,
            entry_point=0x10100,
            executable=True
        )
        assert info.arch == "aarch64"
        assert info.entry_point == 0x10100
        assert info.executable is True
    
    def test_binary_info_to_dict(self):
        from pyunidbg.integrations.binja import BinaryInfo
        info = BinaryInfo(filename="test.so", start=0x1000)
        d = info.to_dict()
        assert d["filename"] == "test.so"
        assert d["start"] == "0x1000"
    
    def test_binary_info_from_dict(self):
        from pyunidbg.integrations.binja import BinaryInfo
        data = {
            "filename": "lib.so",
            "arch": "arm",
            "platform": "linux",
            "start": "0x10000",
            "end": "0x20000",
            "entry_point": "0x10100",
            "executable": True
        }
        info = BinaryInfo.from_dict(data)
        assert info.filename == "lib.so"
        assert info.start == 0x10000
    
    def test_binary_info_from_dict_none_values(self):
        from pyunidbg.integrations.binja import BinaryInfo
        data = {"filename": "test.so"}
        info = BinaryInfo.from_dict(data)
        assert info.start == 0


class TestBinaryNinjaBridge:
    """Tests for BinaryNinjaBridge class."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.add_symbol = MagicMock()
        return emu
    
    def test_bridge_creation(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator)
        assert bridge._emulator == mock_emulator
        assert bridge._bv is None
        assert bridge._host == "localhost"
        assert bridge._port == 31337
        assert not bridge._connected
    
    def test_bridge_with_host_port(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999
    
    def test_bridge_with_bv(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        assert bridge._bv == mock_bv
        assert bridge._use_direct_api is True
    
    def test_connected_property_direct_api(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        assert bridge.connected is True
    
    def test_connected_property_rpc(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator)
        assert bridge.connected is False
    
    def test_symbols_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._symbols[0x1000] = BNSymbol(0x1000, "test")
        syms = bridge.symbols
        assert 0x1000 in syms
        # Should be a copy
        syms[0x2000] = BNSymbol(0x2000, "other")
        assert 0x2000 not in bridge.symbols
    
    def test_functions_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNFunction
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._functions[0x1000] = BNFunction(0x1000, "main")
        funcs = bridge.functions
        assert 0x1000 in funcs
    
    def test_binary_info_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BinaryInfo
        bridge = BinaryNinjaBridge(mock_emulator)
        assert bridge.binary_info is None
        bridge._binary_info = BinaryInfo("test.so")
        assert bridge.binary_info.filename == "test.so"
    
    def test_cleanup(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        bridge._cleanup()
        mock_socket.close.assert_called_once()
        assert bridge._socket is None
    
    def test_disconnect(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge.disconnect()
        assert not bridge._connected
    
    def test_get_symbol(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol
        bridge = BinaryNinjaBridge(mock_emulator)
        sym = BNSymbol(0x1000, "test")
        bridge._symbols[0x1000] = sym
        assert bridge.get_symbol(0x1000) == sym
        assert bridge.get_symbol(0x2000) is None
    
    def test_get_symbol_by_name(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol
        bridge = BinaryNinjaBridge(mock_emulator)
        sym = BNSymbol(0x1000, "test", full_name="full::test")
        bridge._symbols[0x1000] = sym
        assert bridge.get_symbol_by_name("test") == sym
        assert bridge.get_symbol_by_name("full::test") == sym
        assert bridge.get_symbol_by_name("other") is None
    
    def test_get_function(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNFunction, BNBasicBlock
        bridge = BinaryNinjaBridge(mock_emulator)
        bb = BNBasicBlock(0x1000, 0x1050)
        func = BNFunction(0x1000, "main", basic_blocks=[bb])
        bridge._functions[0x1000] = func
        assert bridge.get_function(0x1020) == func
        assert bridge.get_function(0x2000) is None
    
    def test_get_function_at(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNFunction
        bridge = BinaryNinjaBridge(mock_emulator)
        func = BNFunction(0x1000, "main")
        bridge._functions[0x1000] = func
        assert bridge.get_function_at(0x1000) == func
        assert bridge.get_function_at(0x2000) is None
    
    def test_get_type(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNType
        bridge = BinaryNinjaBridge(mock_emulator)
        t = BNType("int", width=4)
        bridge._types["int"] = t
        assert bridge.get_type("int") == t
        assert bridge.get_type("float") is None
    
    def test_get_llil_no_direct_api(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = False
        # Without connection, should raise BNConnectionError
        with pytest.raises(BNConnectionError):
            bridge.get_llil(0x1000)
    
    def test_get_mlil_no_direct_api(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.get_mlil(0x1000)
    
    def test_get_hlil_no_direct_api(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.get_hlil(0x1000)
    
    def test_get_basic_blocks_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.get_basic_blocks(0x1000)
    
    def test_get_xrefs_to_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.get_xrefs_to(0x1000)
    
    def test_get_xrefs_from_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.get_xrefs_from(0x1000)
    
    def test_read_memory_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.read_memory(0x1000, 16)
    
    def test_set_comment_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.set_comment(0x1000, "comment")
    
    def test_highlight_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.highlight(0x1000)
    
    def test_goto_no_connection(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNConnectionError
        bridge = BinaryNinjaBridge(mock_emulator)
        with pytest.raises(BNConnectionError):
            bridge.goto(0x1000)
    
    def test_full_sync_failure(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator)
        # Without connection, sync should handle gracefully
        # May fail or return False
    
    def test_export_to_json(self, mock_emulator, tmp_path):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol, BNFunction, BNType, BinaryInfo
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._binary_info = BinaryInfo("test.so")
        bridge._symbols[0x1000] = BNSymbol(0x1000, "sym")
        bridge._functions[0x1000] = BNFunction(0x1000, "func")
        bridge._types["int"] = BNType("int")
        
        output = tmp_path / "export.json"
        bridge.export_to_json(output)
        
        assert output.exists()
        with open(output) as f:
            data = json.load(f)
        assert "symbols" in data
        assert "functions" in data
    
    def test_import_from_json(self, mock_emulator, tmp_path):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        data = {
            "binary_info": {"filename": "test.so"},
            "symbols": [{"address": "0x1000", "name": "sym"}],
            "functions": [{"address": "0x1000", "name": "func"}],
            "types": [{"name": "int"}]
        }
        
        input_file = tmp_path / "import.json"
        with open(input_file, 'w') as f:
            json.dump(data, f)
        
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge.import_from_json(input_file)
        
        assert bridge._binary_info.filename == "test.so"
        assert 0x1000 in bridge._symbols
        assert 0x1000 in bridge._functions
        assert "int" in bridge._types


class TestBinaryNinjaBridgeDirectAPI:
    """Tests for BinaryNinjaBridge with direct BinaryView API."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.add_symbol = MagicMock()
        return emu
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file.filename = "test.so"
        bv.arch.name = "aarch64"
        bv.platform.name = "linux-aarch64"
        bv.start = 0x10000
        bv.end = 0x50000
        bv.entry_point = 0x10100
        bv.get_symbols.return_value = []
        bv.functions = []
        bv.types = {}
        return bv
    
    def test_connect_with_direct_api(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        result = bridge.connect()
        assert result is True
        assert bridge._binary_info.filename == "test.so"
    
    def test_import_symbols_direct(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        mock_sym = MagicMock()
        mock_sym.address = 0x1000
        mock_sym.short_name = "test"
        mock_sym.full_name = "lib::test"
        mock_sym.type.name = "FunctionSymbol"
        mock_sym.ordinal = 0
        mock_sym.namespace = None
        mock_bv.get_symbols.return_value = [mock_sym]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        syms = bridge.import_symbols()
        
        assert 0x1000 in syms
        mock_emulator.add_symbol.assert_called()
    
    def test_import_functions_direct(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        mock_func = MagicMock()
        mock_func.start = 0x1000
        mock_func.name = "main"
        mock_func.return_type = MagicMock()
        mock_func.calling_convention = None
        mock_func.parameter_vars = []
        mock_func.is_thunk = False
        mock_func.is_pure = False
        mock_func.basic_blocks = []
        mock_bv.functions = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        funcs = bridge.import_functions()
        
        assert 0x1000 in funcs
    
    def test_import_types_direct(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        mock_type = MagicMock()
        mock_type.type_class.name = "IntegerType"
        mock_type.width = 4
        mock_type.alignment = 4
        mock_bv.types = {"int": mock_type}
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        types = bridge.import_types()
        
        assert "int" in types
    
    def test_read_memory_direct(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        mock_bv.read.return_value = b"\x00\x01\x02\x03"
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        data = bridge.read_memory(0x1000, 4)
        
        assert data == b"\x00\x01\x02\x03"
        mock_bv.read.assert_called_with(0x1000, 4)
    
    def test_set_comment_direct(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        result = bridge.set_comment(0x1000, "test comment")
        
        assert result is True
        mock_bv.set_comment_at.assert_called_with(0x1000, "test comment")
    
    def test_create_function_direct(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        result = bridge.create_function(0x1000)
        
        assert result is True
        mock_bv.create_user_function.assert_called_with(0x1000)
    
    def test_highlight_direct_returns_false(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        result = bridge.highlight(0x1000)
        assert result is False  # UI context required
    
    def test_goto_direct_returns_false(self, mock_emulator, mock_bv):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        result = bridge.goto(0x1000)
        assert result is False  # UI context required


class TestCreateBinjaBridge:
    """Tests for create_binja_bridge factory function."""
    
    def test_factory_exists(self):
        from pyunidbg.integrations.binja import create_binja_bridge
        assert callable(create_binja_bridge)


class TestModuleExports:
    """Tests for module exports."""
    
    def test_all_exports(self):
        from pyunidbg.integrations import binja
        assert hasattr(binja, 'BinaryNinjaBridge')
        assert hasattr(binja, 'BNSymbol')
        assert hasattr(binja, 'BNFunction')
        assert hasattr(binja, 'BNType')
        assert hasattr(binja, 'BNBasicBlock')
        assert hasattr(binja, 'create_binja_bridge')
