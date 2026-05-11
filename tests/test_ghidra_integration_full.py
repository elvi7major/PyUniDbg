"""Comprehensive tests for Ghidra integration."""

import pytest
import json
from unittest.mock import MagicMock, patch
from pathlib import Path


class TestGhidraExceptions:
    """Tests for Ghidra exceptions."""
    
    def test_ghidra_connection_error(self):
        from pyunidbg.integrations.ghidra import GhidraConnectionError
        err = GhidraConnectionError("connection failed")
        assert str(err) == "connection failed"
    
    def test_ghidra_protocol_error(self):
        from pyunidbg.integrations.ghidra import GhidraProtocolError
        err = GhidraProtocolError("protocol failed")
        assert str(err) == "protocol failed"


class TestGhidraMessageType:
    """Tests for Ghidra MessageType enum."""
    
    def test_ping(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.PING.value == "ping"
    
    def test_get_program_info(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.GET_PROGRAM_INFO.value == "get_program_info"
    
    def test_get_symbols(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
    
    def test_get_functions(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
    
    def test_get_decompile(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.GET_DECOMPILE.value == "get_decompile"
    
    def test_set_symbol(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.SET_SYMBOL.value == "set_symbol"
    
    def test_goto(self):
        from pyunidbg.integrations.ghidra import MessageType
        assert MessageType.GOTO.value == "goto"


class TestGhidraSymbolType:
    """Tests for Ghidra SymbolType enum."""
    
    def test_function(self):
        from pyunidbg.integrations.ghidra import SymbolType
        assert SymbolType.FUNCTION.value == "function"
    
    def test_label(self):
        from pyunidbg.integrations.ghidra import SymbolType
        assert SymbolType.LABEL.value == "label"
    
    def test_class(self):
        from pyunidbg.integrations.ghidra import SymbolType
        assert SymbolType.CLASS.value == "class"
    
    def test_parameter(self):
        from pyunidbg.integrations.ghidra import SymbolType
        assert SymbolType.PARAMETER.value == "parameter"
    
    def test_local_var(self):
        from pyunidbg.integrations.ghidra import SymbolType
        assert SymbolType.LOCAL_VAR.value == "local_var"


class TestGhidraRefType:
    """Tests for Ghidra RefType enum."""
    
    def test_call(self):
        from pyunidbg.integrations.ghidra import RefType
        assert RefType.CALL.value == "call"
    
    def test_jump(self):
        from pyunidbg.integrations.ghidra import RefType
        assert RefType.JUMP.value == "jump"
    
    def test_data(self):
        from pyunidbg.integrations.ghidra import RefType
        assert RefType.DATA.value == "data"
    
    def test_read(self):
        from pyunidbg.integrations.ghidra import RefType
        assert RefType.READ.value == "read"
    
    def test_write(self):
        from pyunidbg.integrations.ghidra import RefType
        assert RefType.WRITE.value == "write"


class TestGhidraSymbol:
    """Tests for GhidraSymbol dataclass."""
    
    def test_symbol_creation(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        sym = GhidraSymbol(address=0x1000, name="test")
        assert sym.address == 0x1000
        assert sym.name == "test"
        assert sym.namespace == ""
        assert sym.symbol_type == SymbolType.LABEL
        assert sym.is_primary is True
    
    def test_symbol_with_all_fields(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        sym = GhidraSymbol(
            address=0x2000,
            name="func",
            namespace="ns",
            symbol_type=SymbolType.FUNCTION,
            is_primary=False,
            source="IMPORTED"
        )
        assert sym.namespace == "ns"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.is_primary is False
        assert sym.source == "IMPORTED"
    
    def test_symbol_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol
        sym = GhidraSymbol(address=0x1000, name="test")
        d = sym.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["is_primary"] is True
    
    def test_symbol_from_dict(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol
        data = {
            "address": "0x1000",
            "name": "test",
            "namespace": "ns",
            "type": "function",
            "is_primary": False
        }
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 0x1000
        assert sym.namespace == "ns"
        assert sym.is_primary is False
    
    def test_symbol_from_dict_int_address(self):
        from pyunidbg.integrations.ghidra import GhidraSymbol
        data = {"address": 4096, "name": "test"}
        sym = GhidraSymbol.from_dict(data)
        assert sym.address == 4096


class TestGhidraFunction:
    """Tests for GhidraFunction dataclass."""
    
    def test_function_creation(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.signature == ""
        assert func.return_type == "undefined"
        assert func.is_thunk is False
    
    def test_function_with_all_fields(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(
            address=0x1000,
            name="main",
            signature="int main(int argc, char** argv)",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "argc"), ("char**", "argv")],
            local_vars=[("int", "i", -4)],
            stack_frame_size=32,
            is_thunk=True,
            thunk_address=0x2000,
            body_start=0x1000,
            body_end=0x1100,
            decompiled_code="int main() { return 0; }",
            high_pcode=["PUSH", "MOV"]
        )
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        assert func.stack_frame_size == 32
        assert func.decompiled_code != ""
    
    def test_function_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        func = GhidraFunction(address=0x1000, name="test", body_start=0x1000, body_end=0x1010)
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["body_start"] == "0x1000"
        assert d["body_end"] == "0x1010"
    
    def test_function_from_dict(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        data = {
            "address": "0x1000",
            "name": "func",
            "return_type": "int",
            "is_thunk": True,
            "thunk_address": "0x2000"
        }
        func = GhidraFunction.from_dict(data)
        assert func.address == 0x1000
        assert func.return_type == "int"
        assert func.is_thunk is True
        assert func.thunk_address == 0x2000
    
    def test_function_from_dict_none_thunk(self):
        from pyunidbg.integrations.ghidra import GhidraFunction
        data = {"address": 0x1000, "name": "func"}
        func = GhidraFunction.from_dict(data)
        assert func.thunk_address == 0


class TestGhidraDataType:
    """Tests for GhidraDataType dataclass."""
    
    def test_datatype_creation(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType(name="int")
        assert dt.name == "int"
        assert dt.size == 0
        assert dt.is_pointer is False
    
    def test_datatype_with_all_fields(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType(
            name="my_struct",
            category="/user",
            size=16,
            alignment=4,
            description="A struct",
            is_pointer=False,
            is_array=False,
            is_structure=True,
            is_union=False,
            is_enum=False,
            members=[("x", "int", 0), ("y", "int", 4)]
        )
        assert dt.is_structure is True
        assert len(dt.members) == 2
    
    def test_datatype_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        dt = GhidraDataType(name="int", size=4, is_pointer=True)
        d = dt.to_dict()
        assert d["name"] == "int"
        assert d["size"] == 4
        assert d["is_pointer"] is True
    
    def test_datatype_from_dict(self):
        from pyunidbg.integrations.ghidra import GhidraDataType
        data = {
            "name": "float",
            "size": 4,
            "is_structure": True,
            "members": [["a", "int", 0]]
        }
        dt = GhidraDataType.from_dict(data)
        assert dt.name == "float"
        assert dt.size == 4
        assert dt.is_structure is True


class TestGhidraReference:
    """Tests for GhidraReference dataclass."""
    
    def test_reference_creation(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        ref = GhidraReference(from_address=0x1000, to_address=0x2000, ref_type=RefType.CALL)
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.CALL
        assert ref.is_primary is True
    
    def test_reference_to_dict(self):
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        ref = GhidraReference(from_address=0x1000, to_address=0x2000, ref_type=RefType.JUMP)
        d = ref.to_dict()
        assert d["from"] == "0x1000"
        assert d["to"] == "0x2000"
        assert d["type"] == "jump"
    
    def test_reference_from_dict(self):
        from pyunidbg.integrations.ghidra import GhidraReference
        data = {"from": "0x1000", "to": "0x2000", "type": "data", "is_primary": False}
        ref = GhidraReference.from_dict(data)
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.is_primary is False


class TestProgramInfo:
    """Tests for ProgramInfo dataclass."""
    
    def test_program_info_creation(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo(name="test.so")
        assert info.name == "test.so"
        assert info.path == ""
        assert info.image_base == 0
    
    def test_program_info_full(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo(
            name="libnative.so",
            path="/path/to/lib",
            language="AARCH64:LE:64:v8A",
            compiler="gcc",
            image_base=0x10000,
            min_address=0x10000,
            max_address=0x50000,
            executable_format="ELF"
        )
        assert info.language == "AARCH64:LE:64:v8A"
        assert info.image_base == 0x10000
    
    def test_program_info_to_dict(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        info = ProgramInfo(name="test.so", image_base=0x1000)
        d = info.to_dict()
        assert d["name"] == "test.so"
        assert d["image_base"] == "0x1000"
    
    def test_program_info_from_dict(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        data = {
            "name": "lib.so",
            "language": "ARM",
            "image_base": "0x10000",
            "min_address": "0x10000",
            "max_address": "0x20000"
        }
        info = ProgramInfo.from_dict(data)
        assert info.name == "lib.so"
        assert info.image_base == 0x10000
    
    def test_program_info_from_dict_none_values(self):
        from pyunidbg.integrations.ghidra import ProgramInfo
        data = {"name": "test.so"}
        info = ProgramInfo.from_dict(data)
        assert info.image_base == 0


class TestGhidraBridge:
    """Tests for GhidraBridge class."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        return emu
    
    def test_bridge_creation(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        assert bridge._emulator == mock_emulator
        assert bridge._host == "localhost"
        assert bridge._port == 18001
        assert not bridge._connected
    
    def test_bridge_with_custom_host_port(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999
    
    def test_connected_property(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        assert bridge.connected is False
        bridge._connected = True
        assert bridge.connected is True
    
    def test_program_info_property(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge, ProgramInfo
        bridge = GhidraBridge(mock_emulator)
        assert bridge.program_info is None
        bridge._program_info = ProgramInfo("test.so")
        assert bridge.program_info.name == "test.so"
    
    def test_symbols_property(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge, GhidraSymbol
        bridge = GhidraBridge(mock_emulator)
        bridge._symbols[0x1000] = GhidraSymbol(0x1000, "test")
        syms = bridge.symbols
        assert 0x1000 in syms
        # Should be a copy
        syms[0x2000] = GhidraSymbol(0x2000, "other")
        assert 0x2000 not in bridge.symbols
    
    def test_functions_property(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge, GhidraFunction
        bridge = GhidraBridge(mock_emulator)
        bridge._functions[0x1000] = GhidraFunction(0x1000, "main")
        funcs = bridge.functions
        assert 0x1000 in funcs
    
    def test_cleanup(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        bridge._cleanup()
        mock_socket.close.assert_called_once()
        assert bridge._socket is None
    
    def test_disconnect(self, mock_emulator):
        from pyunidbg.integrations.ghidra import GhidraBridge
        bridge = GhidraBridge(mock_emulator)
        bridge._connected = True
        bridge.disconnect()
        assert not bridge._connected


class TestCreateGhidraBridge:
    """Tests for create_ghidra_bridge factory function."""
    
    def test_factory_exists(self):
        from pyunidbg.integrations.ghidra import create_ghidra_bridge
        assert callable(create_ghidra_bridge)


class TestModuleExports:
    """Tests for module exports."""
    
    def test_all_exports(self):
        from pyunidbg.integrations import ghidra
        assert hasattr(ghidra, 'GhidraBridge')
        assert hasattr(ghidra, 'GhidraSymbol')
        assert hasattr(ghidra, 'GhidraFunction')
        assert hasattr(ghidra, 'GhidraDataType')
        assert hasattr(ghidra, 'GhidraReference')
        assert hasattr(ghidra, 'GhidraConnectionError')
        assert hasattr(ghidra, 'create_ghidra_bridge')
