"""
Comprehensive tests for pyunidbg.integrations.ghidra module.
Tests Ghidra bridge integration with dataclasses and protocol.
"""

import pytest
from unittest.mock import MagicMock, patch
import json


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock emulator."""
    emulator = MagicMock()
    emulator.add_symbol = MagicMock()
    return emulator


# ==================== Exception Tests ====================

class TestExceptions:
    def test_ghidra_connection_error(self):
        from pyunidbg.integrations.ghidra import GhidraConnectionError
        err = GhidraConnectionError("test error")
        assert str(err) == "test error"
        assert isinstance(err, Exception)

    def test_ghidra_protocol_error(self):
        from pyunidbg.integrations.ghidra import GhidraProtocolError
        err = GhidraProtocolError("protocol error")
        assert str(err) == "protocol error"
        assert isinstance(err, Exception)


# ==================== Enum Tests ====================

class TestMessageType:
    def test_request_types(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.PING.value == "ping"
        assert MessageType.GET_PROGRAM_INFO.value == "get_program_info"
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
        assert MessageType.GET_DATA_TYPES.value == "get_data_types"
        assert MessageType.GET_MEMORY.value == "get_memory"
        assert MessageType.GET_REFERENCES.value == "get_references"
        assert MessageType.GET_DECOMPILE.value == "get_decompile"
        assert MessageType.GET_DISASSEMBLY.value == "get_disassembly"

    def test_command_types(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.SET_SYMBOL.value == "set_symbol"
        assert MessageType.SET_COMMENT.value == "set_comment"
        assert MessageType.CREATE_FUNCTION.value == "create_function"
        assert MessageType.SET_DATA_TYPE.value == "set_data_type"
        assert MessageType.HIGHLIGHT.value == "highlight"
        assert MessageType.GOTO.value == "goto"


class TestSymbolType:
    def test_all_symbol_types(self):
        from pyunidbg.integrations.ghidra import SymbolType
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.LABEL.value == "label"
        assert SymbolType.CLASS.value == "class"
        assert SymbolType.PARAMETER.value == "parameter"
        assert SymbolType.LOCAL_VAR.value == "local_var"
        assert SymbolType.GLOBAL_VAR.value == "global_var"
        assert SymbolType.NAMESPACE.value == "namespace"


class TestRefType:
    def test_all_ref_types(self):
        from pyunidbg.integrations.ghidra import RefType
        assert RefType.CALL.value == "call"
        assert RefType.JUMP.value == "jump"
        assert RefType.DATA.value == "data"
        assert RefType.READ.value == "read"
        assert RefType.WRITE.value == "write"
        assert RefType.PARAM.value == "param"


# ==================== GhidraSymbol Tests ====================

class TestGhidraSymbol:
    def test_creation_basic(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        sym = GhidraSymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.namespace == ""
        assert sym.symbol_type == SymbolType.LABEL
        assert sym.is_primary == True
        assert sym.source == "USER_DEFINED"

    def test_creation_with_all_fields(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        sym = GhidraSymbol(
            address=0x2000,
            name="my_func",
            namespace="MyClass",
            symbol_type=SymbolType.FUNCTION,
            is_primary=False,
            source="ANALYSIS"
        )
        assert sym.address == 0x2000
        assert sym.namespace == "MyClass"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.is_primary == False
        assert sym.source == "ANALYSIS"

    def test_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        sym = GhidraSymbol(
            address=0x3000,
            name="var",
            namespace="ns",
            symbol_type=SymbolType.GLOBAL_VAR
        )
        d = sym.to_dict()
        assert d["address"] == "0x3000"
        assert d["name"] == "var"
        assert d["namespace"] == "ns"
        assert d["type"] == "global_var"
        assert d["is_primary"] == True

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        data = {
            "address": "0x4000",
            "name": "test",
            "namespace": "TestNS",
            "type": "function",
            "is_primary": False,
            "source": "IMPORTED"
        }
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 0x4000
        assert sym.name == "test"
        assert sym.namespace == "TestNS"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.is_primary == False

    def test_from_dict_int_address(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol
        data = {"address": 0x5000, "name": "func"}
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 0x5000

    def test_from_dict_decimal_string(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol
        data = {"address": "1000", "name": "func"}
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 1000


# ==================== GhidraFunction Tests ====================

class TestGhidraFunction:
    def test_creation_basic(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.signature == ""
        assert func.return_type == "undefined"
        assert func.calling_convention == "unknown"
        assert func.parameters == []
        assert func.local_vars == []
        assert func.stack_frame_size == 0
        assert func.is_thunk == False
        assert func.thunk_address is None
        assert func.decompiled_code == ""

    def test_creation_with_all_fields(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(
            address=0x1000,
            name="process",
            signature="int process(int x, char* y)",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "x"), ("char*", "y")],
            local_vars=[("int", "i", -4)],
            stack_frame_size=64,
            is_thunk=True,
            thunk_address=0x2000,
            body_start=0x1000,
            body_end=0x1100,
            decompiled_code="int process() { return 0; }",
            high_pcode=["CALL 0x2000"]
        )
        assert func.signature == "int process(int x, char* y)"
        assert len(func.parameters) == 2
        assert func.is_thunk == True
        assert func.thunk_address == 0x2000
        assert len(func.high_pcode) == 1

    def test_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(
            address=0x1000,
            name="test",
            body_start=0x1000,
            body_end=0x1100,
            thunk_address=0x2000
        )
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["body_start"] == "0x1000"
        assert d["body_end"] == "0x1100"
        assert d["thunk_address"] == "0x2000"

    def test_to_dict_no_thunk(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(address=0x1000, name="test")
        d = func.to_dict()
        assert d["thunk_address"] is None

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        data = {
            "address": "0x2000",
            "name": "func",
            "signature": "void func()",
            "return_type": "void",
            "calling_convention": "stdcall",
            "stack_frame_size": 32,
            "is_thunk": True
        }
        func = GhidraFunction.from_dict(data)
        assert func.address == 0x2000
        assert func.name == "func"
        assert func.signature == "void func()"
        assert func.return_type == "void"
        assert func.calling_convention == "stdcall"
        assert func.stack_frame_size == 32
        assert func.is_thunk == True

    def test_from_dict_with_addresses(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        data = {
            "address": "0x3000",
            "name": "f",
            "body_start": "0x3000",
            "body_end": "0x3100",
            "thunk_address": "0x4000"
        }
        func = GhidraFunction.from_dict(data)
        assert func.address == 0x3000
        assert func.body_start == 0x3000
        assert func.body_end == 0x3100
        assert func.thunk_address == 0x4000


# ==================== GhidraDataType Tests ====================

class TestGhidraDataType:
    def test_creation_basic(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType(name="int")
        assert dt.name == "int"
        assert dt.category == ""
        assert dt.size == 0
        assert dt.alignment == 1
        assert dt.is_pointer == False
        assert dt.is_array == False
        assert dt.is_structure == False

    def test_creation_with_all_fields(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType(
            name="MyStruct",
            category="/Structs",
            size=16,
            alignment=4,
            description="A custom struct",
            is_structure=True,
            members=[("field1", "int", 0), ("field2", "int", 4)]
        )
        assert dt.name == "MyStruct"
        assert dt.category == "/Structs"
        assert dt.is_structure == True
        assert len(dt.members) == 2

    def test_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType(
            name="ptr",
            size=8,
            is_pointer=True
        )
        d = dt.to_dict()
        assert d["name"] == "ptr"
        assert d["size"] == 8
        assert d["is_pointer"] == True
        assert d["is_array"] == False

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        data = {
            "name": "MyEnum",
            "category": "/Enums",
            "size": 4,
            "is_enum": True,
            "description": "An enum"
        }
        dt = GhidraDataType.from_dict(data)
        assert dt.name == "MyEnum"
        assert dt.category == "/Enums"
        assert dt.size == 4
        assert dt.is_enum == True

    def test_from_dict_with_members(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        data = {
            "name": "Union1",
            "is_union": True,
            "members": [("a", "int", 0), ("b", "float", 0)]
        }
        dt = GhidraDataType.from_dict(data)
        assert dt.is_union == True
        assert len(dt.members) == 2


# ==================== GhidraReference Tests ====================

class TestGhidraReference:
    def test_creation_basic(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        ref = GhidraReference(
            from_address=0x1000,
            to_address=0x2000,
            ref_type=RefType.CALL
        )
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.CALL
        assert ref.is_primary == True

    def test_creation_with_fields(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        ref = GhidraReference(
            from_address=0x3000,
            to_address=0x4000,
            ref_type=RefType.JUMP,
            is_primary=False
        )
        assert ref.ref_type == RefType.JUMP
        assert ref.is_primary == False

    def test_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        ref = GhidraReference(
            from_address=0x5000,
            to_address=0x6000,
            ref_type=RefType.DATA
        )
        d = ref.to_dict()
        assert d["from"] == "0x5000"
        assert d["to"] == "0x6000"
        assert d["type"] == "data"
        assert d["is_primary"] == True

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        data = {
            "from": "0x7000",
            "to": "0x8000",
            "type": "read",
            "is_primary": False
        }
        ref = GhidraReference.from_dict(data)
        assert ref.from_address == 0x7000
        assert ref.to_address == 0x8000
        assert ref.ref_type == RefType.READ
        assert ref.is_primary == False

    def test_from_dict_int_addresses(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        data = {"from": 0x1000, "to": 0x2000, "type": "write"}
        ref = GhidraReference.from_dict(data)
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000


# ==================== ProgramInfo Tests ====================

class TestProgramInfo:
    def test_creation_basic(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo(name="test.bin")
        assert info.name == "test.bin"
        assert info.path == ""
        assert info.language == ""
        assert info.compiler == ""
        assert info.image_base == 0

    def test_creation_with_fields(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo(
            name="app.so",
            path="/path/to/app.so",
            language="ARM:LE:64:v8A",
            compiler="gcc",
            image_base=0x100000,
            min_address=0x100000,
            max_address=0x200000,
            executable_format="ELF"
        )
        assert info.name == "app.so"
        assert info.language == "ARM:LE:64:v8A"
        assert info.image_base == 0x100000
        assert info.executable_format == "ELF"

    def test_to_dict(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo(
            name="test",
            image_base=0x1000,
            min_address=0x1000,
            max_address=0x2000
        )
        d = info.to_dict()
        assert d["name"] == "test"
        assert d["image_base"] == "0x1000"
        assert d["min_address"] == "0x1000"
        assert d["max_address"] == "0x2000"

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        data = {
            "name": "app.bin",
            "path": "/app.bin",
            "language": "x86:LE:64",
            "compiler": "msvc",
            "image_base": "0x400000",
            "min_address": "0x400000",
            "max_address": "0x500000",
            "executable_format": "PE"
        }
        info = ProgramInfo.from_dict(data)
        assert info.name == "app.bin"
        assert info.language == "x86:LE:64"
        assert info.image_base == 0x400000
        assert info.executable_format == "PE"

    def test_from_dict_int_addresses(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        data = {
            "name": "x",
            "image_base": 0x1000,
            "min_address": 0x1000,
            "max_address": 0x2000
        }
        info = ProgramInfo.from_dict(data)
        assert info.image_base == 0x1000

    def test_from_dict_none_values(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        data = {
            "name": "x",
            "image_base": None,
            "min_address": None
        }
        info = ProgramInfo.from_dict(data)
        assert info.image_base == 0


# ==================== GhidraBridge Tests ====================

class TestGhidraBridgeCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        assert bridge._host == "localhost"
        assert bridge._port == 18001
        assert bridge._connected == False

    def test_creation_custom_host_port(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999


class TestGhidraBridgeProperties:
    def test_connected_property(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        assert bridge._connected == False

    def test_symbols_cache(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge, GhidraSymbol
        bridge = GhidraBridge(mock_emulator)
        
        sym = GhidraSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        assert 0x1000 in bridge._symbols

    def test_functions_cache(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge, GhidraFunction
        bridge = GhidraBridge(mock_emulator)
        
        func = GhidraFunction(address=0x2000, name="main")
        bridge._functions[0x2000] = func
        
        assert 0x2000 in bridge._functions


class TestGhidraBridgeCleanup:
    def test_disconnect(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        bridge._connected = True
        
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge.disconnect()
        assert bridge._connected == False


# ==================== create_ghidra_bridge Tests ====================

class TestCreateGhidraBridge:
    def test_function_exists(self):
        from pyunidbg.integrations.ghidra import create_ghidra_bridge
        assert callable(create_ghidra_bridge)


# ==================== Module Exports ====================

class TestModuleExports:
    def test_all_exports(self):
        from pyunidbg.integrations import ghidra
        exports = [
            "GhidraBridge",
            "GhidraSymbol",
            "GhidraFunction",
            "GhidraDataType",
            "GhidraReference",
            "GhidraConnectionError",
            "create_ghidra_bridge",
        ]
        for export in exports:
            assert hasattr(ghidra, export), f"Missing export: {export}"


# ==================== Edge Cases ====================

class TestGhidraSymbolEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol
        sym = GhidraSymbol.from_dict({})
        assert sym.address == 0
        assert sym.name == ""

    def test_from_dict_missing_type(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        sym = GhidraSymbol.from_dict({"address": 0x1000, "name": "x"})
        assert sym.symbol_type == SymbolType.LABEL


class TestGhidraFunctionEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction.from_dict({})
        assert func.address == 0
        assert func.name == ""

    def test_from_dict_none_thunk_address(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        data = {"address": 0x1000, "name": "f", "thunk_address": None}
        func = GhidraFunction.from_dict(data)
        assert func.thunk_address == 0


class TestGhidraDataTypeEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType.from_dict({})
        assert dt.name == ""
        assert dt.size == 0


class TestGhidraReferenceEdgeCases:
    def test_from_dict_decimal_strings(self):
        from pyunidbg.integrations.ghidra import GhidraReference
        data = {"from": "4096", "to": "8192", "type": "data"}
        ref = GhidraReference.from_dict(data)
        assert ref.from_address == 4096
        assert ref.to_address == 8192


class TestProgramInfoEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo.from_dict({})
        assert info.name == ""
        assert info.image_base == 0

    def test_from_dict_decimal_strings(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        data = {"name": "x", "image_base": "4096", "min_address": "4096"}
        info = ProgramInfo.from_dict(data)
        assert info.image_base == 4096
