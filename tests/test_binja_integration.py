"""Comprehensive tests for pyunidbg/integrations/binja.py."""

import pytest
from unittest.mock import MagicMock, patch


# Test Enums
class TestEnums:
    def test_symbol_type_values(self):
        from pyunidbg.integrations.binja import SymbolType
        assert SymbolType.FUNCTION.value == "FunctionSymbol"
        assert SymbolType.IMPORT.value == "ImportedFunctionSymbol"
        assert SymbolType.DATA.value == "DataSymbol"

    def test_il_type_values(self):
        from pyunidbg.integrations.binja import ILType
        assert ILType.DISASM.value == "disasm"
        assert ILType.LLIL.value == "llil"
        assert ILType.MLIL.value == "mlil"
        assert ILType.HLIL.value == "hlil"

    def test_message_type_values(self):
        from pyunidbg.integrations.binja import MessageType
        assert MessageType.PING.value == "ping"
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
        assert MessageType.GET_FUNCTIONS.value == "get_functions"


# Test Exceptions
class TestExceptions:
    def test_bn_connection_error(self):
        from pyunidbg.integrations.binja import BNConnectionError
        error = BNConnectionError("Connection failed")
        assert "Connection failed" in str(error)

    def test_bn_protocol_error(self):
        from pyunidbg.integrations.binja import BNProtocolError
        error = BNProtocolError("Invalid response")
        assert "Invalid response" in str(error)


# Test BNSymbol
class TestBNSymbol:
    def test_creation(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        sym = BNSymbol(address=0x1000, name="main")
        assert sym.address == 0x1000
        assert sym.name == "main"
        assert sym.symbol_type == SymbolType.DATA

    def test_creation_with_type(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        sym = BNSymbol(address=0x2000, name="foo", symbol_type=SymbolType.FUNCTION)
        assert sym.symbol_type == SymbolType.FUNCTION

    def test_to_dict(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        sym = BNSymbol(address=0x1000, name="test", full_name="test_full", 
                       symbol_type=SymbolType.FUNCTION, ordinal=5, namespace="ns")
        d = sym.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["full_name"] == "test_full"
        assert d["type"] == "FunctionSymbol"
        assert d["ordinal"] == 5
        assert d["namespace"] == "ns"

    def test_from_dict_hex_address(self):
        from pyunidbg.integrations.binja import BNSymbol
        data = {"address": "0x2000", "name": "sym", "type": "FunctionSymbol"}
        sym = BNSymbol.from_dict(data)
        assert sym.address == 0x2000
        assert sym.name == "sym"

    def test_from_dict_int_address(self):
        from pyunidbg.integrations.binja import BNSymbol
        data = {"address": 4096, "name": "sym"}
        sym = BNSymbol.from_dict(data)
        assert sym.address == 4096

    def test_from_dict_unknown_type(self):
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        data = {"address": 0x1000, "name": "sym", "type": "UnknownType"}
        sym = BNSymbol.from_dict(data)
        assert sym.symbol_type == SymbolType.DATA


# Test BNBasicBlock
class TestBNBasicBlock:
    def test_creation(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        bb = BNBasicBlock(start=0x1000, end=0x1010)
        assert bb.start == 0x1000
        assert bb.end == 0x1010

    def test_creation_with_edges(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        bb = BNBasicBlock(start=0x1000, end=0x1010, 
                         incoming_edges=[0x900], outgoing_edges=[0x1100, 0x1200])
        assert bb.incoming_edges == [0x900]
        assert bb.outgoing_edges == [0x1100, 0x1200]

    def test_to_dict(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        bb = BNBasicBlock(start=0x1000, end=0x1010, index=5, 
                         incoming_edges=[0x900], outgoing_edges=[0x1100], is_exit=True)
        d = bb.to_dict()
        assert d["start"] == "0x1000"
        assert d["end"] == "0x1010"
        assert d["index"] == 5
        assert d["is_exit"] == True

    def test_from_dict(self):
        from pyunidbg.integrations.binja import BNBasicBlock
        data = {
            "start": "0x2000",
            "end": "0x2020",
            "index": 3,
            "incoming": ["0x1000"],
            "outgoing": ["0x3000", "0x4000"],
            "is_exit": True
        }
        bb = BNBasicBlock.from_dict(data)
        assert bb.start == 0x2000
        assert bb.end == 0x2020
        assert bb.index == 3
        assert bb.incoming_edges == [0x1000]
        assert bb.outgoing_edges == [0x3000, 0x4000]
        assert bb.is_exit == True


# Test BNFunction
class TestBNFunction:
    def test_creation(self):
        from pyunidbg.integrations.binja import BNFunction
        func = BNFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.return_type == "void"

    def test_defaults(self):
        from pyunidbg.integrations.binja import BNFunction
        func = BNFunction(address=0, name="")
        assert func.symbol is None
        assert func.calling_convention == ""
        assert func.parameters == []
        assert func.is_thunk == False
        assert func.basic_blocks == []

    def test_to_dict(self):
        from pyunidbg.integrations.binja import BNFunction
        func = BNFunction(address=0x1000, name="foo", return_type="int",
                         is_thunk=True, stack_adjustment=16)
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "foo"
        assert d["return_type"] == "int"
        assert d["is_thunk"] == True
        assert d["stack_adjustment"] == 16

    def test_from_dict(self):
        from pyunidbg.integrations.binja import BNFunction
        data = {
            "address": "0x2000",
            "name": "bar",
            "return_type": "long",
            "is_thunk": False,
            "is_pure": True,
            "parameters": [("int", "x"), ("int", "y")],
            "llil": ["mov r0, #0", "ret"],
            "mlil": ["return 0"],
            "hlil": "return 0;"
        }
        func = BNFunction.from_dict(data)
        assert func.address == 0x2000
        assert func.name == "bar"
        assert func.return_type == "long"
        assert func.is_pure == True
        assert func.parameters == [("int", "x"), ("int", "y")]

    def test_from_dict_with_symbol(self):
        from pyunidbg.integrations.binja import BNFunction, BNSymbol
        data = {
            "address": "0x3000",
            "name": "func",
            "symbol": {"address": "0x3000", "name": "func", "type": "FunctionSymbol"}
        }
        func = BNFunction.from_dict(data)
        assert func.symbol is not None
        assert func.symbol.name == "func"

    def test_from_dict_with_basic_blocks(self):
        from pyunidbg.integrations.binja import BNFunction
        data = {
            "address": "0x4000",
            "name": "test",
            "basic_blocks": [
                {"start": "0x4000", "end": "0x4010", "index": 0},
                {"start": "0x4010", "end": "0x4020", "index": 1}
            ]
        }
        func = BNFunction.from_dict(data)
        assert len(func.basic_blocks) == 2
        assert func.basic_blocks[0].start == 0x4000


# Test BNType
class TestBNType:
    def test_creation(self):
        from pyunidbg.integrations.binja import BNType
        t = BNType(name="int")
        assert t.name == "int"
        assert t.width == 0
        assert t.signed == False

    def test_creation_with_all_fields(self):
        from pyunidbg.integrations.binja import BNType
        t = BNType(name="int32_t", type_class="Integer", width=4, 
                   alignment=4, signed=True, const=True)
        assert t.name == "int32_t"
        assert t.type_class == "Integer"
        assert t.width == 4
        assert t.signed == True
        assert t.const == True

    def test_to_dict(self):
        from pyunidbg.integrations.binja import BNType
        t = BNType(name="mytype", width=8, signed=True)
        d = t.to_dict()
        assert d["name"] == "mytype"
        assert d["width"] == 8
        assert d["signed"] == True

    def test_from_dict(self):
        from pyunidbg.integrations.binja import BNType
        data = {
            "name": "uint64_t",
            "type_class": "Integer",
            "width": 8,
            "alignment": 8,
            "signed": False,
            "const": False,
            "volatile": True,
            "members": []
        }
        t = BNType.from_dict(data)
        assert t.name == "uint64_t"
        assert t.width == 8
        assert t.volatile == True


# Test BinaryInfo
class TestBinaryInfo:
    def test_creation(self):
        from pyunidbg.integrations.binja import BinaryInfo
        info = BinaryInfo(filename="test.bin")
        assert info.filename == "test.bin"
        assert info.arch == ""
        assert info.start == 0

    def test_to_dict(self):
        from pyunidbg.integrations.binja import BinaryInfo
        info = BinaryInfo(filename="test.bin", arch="arm64", platform="linux",
                         start=0x10000, end=0x20000, entry_point=0x10100, executable=True)
        d = info.to_dict()
        assert d["filename"] == "test.bin"
        assert d["arch"] == "arm64"
        assert d["start"] == "0x10000"
        assert d["entry_point"] == "0x10100"
        assert d["executable"] == True

    def test_from_dict(self):
        from pyunidbg.integrations.binja import BinaryInfo
        data = {
            "filename": "app.so",
            "arch": "arm",
            "platform": "android",
            "start": "0x40000000",
            "end": "0x40010000",
            "entry_point": "0x40000100",
            "executable": True
        }
        info = BinaryInfo.from_dict(data)
        assert info.filename == "app.so"
        assert info.arch == "arm"
        assert info.start == 0x40000000
        assert info.entry_point == 0x40000100

    def test_from_dict_int_addresses(self):
        from pyunidbg.integrations.binja import BinaryInfo
        data = {
            "filename": "test",
            "start": 4096,
            "end": 8192,
            "entry_point": 4100
        }
        info = BinaryInfo.from_dict(data)
        assert info.start == 4096
        assert info.end == 8192

    def test_from_dict_none_values(self):
        from pyunidbg.integrations.binja import BinaryInfo
        data = {
            "filename": "test",
            "start": None,
            "end": None,
            "entry_point": None
        }
        info = BinaryInfo.from_dict(data)
        assert info.start == 0
        assert info.end == 0


# Test BinaryNinjaBridge
@pytest.fixture
def mock_emulator():
    emu = MagicMock()
    emu.memory.read.return_value = b"data"
    emu.memory.write.return_value = None
    return emu


class TestBinaryNinjaBridgeCreation:
    def test_creation_with_bv(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        assert bridge._emulator == mock_emulator
        assert bridge._bv == mock_bv

    def test_creation_with_host_port(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator, host="localhost", port=12345)
        assert bridge._host == "localhost"
        assert bridge._port == 12345


class TestBinaryNinjaBridgeSymbols:
    def test_symbols_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        # Add a symbol
        sym = BNSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        assert 0x1000 in bridge._symbols
        assert bridge._symbols[0x1000].name == "test"

    def test_get_symbol_by_address(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNSymbol
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        sym = BNSymbol(address=0x2000, name="foo")
        bridge._symbols[0x2000] = sym
        
        result = bridge.get_symbol(0x2000)
        assert result is not None
        assert result.name == "foo"

    def test_get_symbol_not_found(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.get_symbol(0x9999)
        assert result is None


class TestBinaryNinjaBridgeFunctions:
    def test_functions_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNFunction
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        func = BNFunction(address=0x1000, name="main")
        bridge._functions[0x1000] = func
        
        assert 0x1000 in bridge._functions

    def test_get_function_by_address(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNFunction, BNBasicBlock
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        # get_function searches basic_blocks, so need a block
        bb = BNBasicBlock(start=0x3000, end=0x3020, index=0)
        func = BNFunction(address=0x3000, name="test_func", basic_blocks=[bb])
        bridge._functions[0x3000] = func
        
        result = bridge.get_function(0x3010)  # Address within bb
        assert result is not None
        assert result.name == "test_func"


class TestBinaryNinjaBridgeTypes:
    def test_types_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNType
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        t = BNType(name="my_struct", type_class="Structure")
        bridge._types["my_struct"] = t
        
        assert "my_struct" in bridge._types

    def test_get_type(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BNType
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        t = BNType(name="uint32", type_class="Integer", width=4)
        bridge._types["uint32"] = t
        
        result = bridge.get_type("uint32")
        assert result is not None
        assert result.width == 4


class TestBinaryNinjaBridgeRPC:
    def test_connected_attribute_false(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge
        bridge = BinaryNinjaBridge(mock_emulator, host="localhost", port=12345)
        assert bridge._connected == False

    def test_binary_info_property(self, mock_emulator):
        from pyunidbg.integrations.binja import BinaryNinjaBridge, BinaryInfo
        mock_bv = MagicMock()
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        bridge._binary_info = BinaryInfo(filename="test.bin", arch="arm64")
        assert bridge._binary_info.filename == "test.bin"


# Test create_binja_bridge function
class TestCreateBinjaBridge:
    def test_function_exists(self):
        from pyunidbg.integrations.binja import create_binja_bridge
        assert callable(create_binja_bridge)
