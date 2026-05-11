"""
Comprehensive tests for pyunidbg.integrations.ghidra module to increase coverage.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import json


class TestGhidraExceptions:
    """Tests for Ghidra exceptions."""
    
    def test_ghidra_connection_error(self):
        """Test GhidraConnectionError exception."""
        from pyunidbg.integrations.ghidra import GhidraConnectionError
        
        with pytest.raises(GhidraConnectionError):
            raise GhidraConnectionError("Connection failed")
    
    def test_ghidra_protocol_error(self):
        """Test GhidraProtocolError exception."""
        from pyunidbg.integrations.ghidra import GhidraProtocolError
        
        with pytest.raises(GhidraProtocolError):
            raise GhidraProtocolError("Protocol error")


class TestGhidraMessageTypeEnum:
    """Tests for MessageType enum."""
    
    def test_message_type_values(self):
        """Test MessageType enum values."""
        from pyunidbg.integrations.ghidra import MessageType
        
        assert MessageType.PING.value == "ping"
        assert MessageType.GET_PROGRAM_INFO.value == "get_program_info"
        assert MessageType.GET_SYMBOLS.value == "get_symbols"
        assert MessageType.GET_FUNCTIONS.value == "get_functions"
        assert MessageType.GET_DATA_TYPES.value == "get_data_types"
        assert MessageType.GET_MEMORY.value == "get_memory"
        assert MessageType.GET_REFERENCES.value == "get_references"
        assert MessageType.GET_DECOMPILE.value == "get_decompile"
        assert MessageType.SET_SYMBOL.value == "set_symbol"
        assert MessageType.SET_COMMENT.value == "set_comment"
        assert MessageType.HIGHLIGHT.value == "highlight"
        assert MessageType.GOTO.value == "goto"


class TestGhidraSymbolTypeEnum:
    """Tests for SymbolType enum."""
    
    def test_symbol_type_values(self):
        """Test SymbolType enum values."""
        from pyunidbg.integrations.ghidra import SymbolType
        
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.LABEL.value == "label"
        assert SymbolType.CLASS.value == "class"
        assert SymbolType.PARAMETER.value == "parameter"
        assert SymbolType.LOCAL_VAR.value == "local_var"
        assert SymbolType.GLOBAL_VAR.value == "global_var"
        assert SymbolType.NAMESPACE.value == "namespace"


class TestRefTypeEnum:
    """Tests for RefType enum."""
    
    def test_ref_type_values(self):
        """Test RefType enum values."""
        from pyunidbg.integrations.ghidra import RefType
        
        assert RefType.CALL.value == "call"
        assert RefType.JUMP.value == "jump"
        assert RefType.DATA.value == "data"
        assert RefType.READ.value == "read"
        assert RefType.WRITE.value == "write"
        assert RefType.PARAM.value == "param"


class TestGhidraSymbolDataclass:
    """Tests for GhidraSymbol dataclass."""
    
    def test_ghidra_symbol_creation(self):
        """Test creating GhidraSymbol."""
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        
        sym = GhidraSymbol(address=0x1000, name="main")
        
        assert sym.address == 0x1000
        assert sym.name == "main"
        assert sym.namespace == ""
        assert sym.symbol_type == SymbolType.LABEL
        assert sym.is_primary is True
        assert sym.source == "USER_DEFINED"
    
    def test_ghidra_symbol_with_all_fields(self):
        """Test GhidraSymbol with all fields."""
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        
        sym = GhidraSymbol(
            address=0x2000,
            name="func",
            namespace="MyClass",
            symbol_type=SymbolType.FUNCTION,
            is_primary=False,
            source="ANALYSIS"
        )
        
        assert sym.namespace == "MyClass"
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.is_primary is False
        assert sym.source == "ANALYSIS"
    
    def test_ghidra_symbol_to_dict(self):
        """Test GhidraSymbol to_dict method."""
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        
        sym = GhidraSymbol(
            address=0x1000,
            name="func",
            symbol_type=SymbolType.FUNCTION
        )
        
        d = sym.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "func"
        assert d["type"] == "function"
        assert d["is_primary"] is True
    
    def test_ghidra_symbol_from_dict(self):
        """Test GhidraSymbol from_dict method."""
        from pyunidbg.integrations.ghidra import GhidraSymbol, SymbolType
        
        data = {
            "address": "0x1000",
            "name": "func",
            "namespace": "ns",
            "type": "function",
            "is_primary": True,
            "source": "USER_DEFINED"
        }
        
        sym = GhidraSymbol.from_dict(data)
        
        assert sym.address == 0x1000
        assert sym.name == "func"
        assert sym.symbol_type == SymbolType.FUNCTION
    
    def test_ghidra_symbol_from_dict_integer_address(self):
        """Test GhidraSymbol from_dict with integer address."""
        from pyunidbg.integrations.ghidra import GhidraSymbol
        
        data = {"address": 4096, "name": "func"}
        
        sym = GhidraSymbol.from_dict(data)
        
        assert sym.address == 4096


class TestGhidraFunctionDataclass:
    """Tests for GhidraFunction dataclass."""
    
    def test_ghidra_function_creation(self):
        """Test creating GhidraFunction."""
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
        assert func.is_thunk is False
        assert func.thunk_address is None
        assert func.decompiled_code == ""
        assert func.high_pcode == []
    
    def test_ghidra_function_with_all_fields(self):
        """Test GhidraFunction with all fields."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        func = GhidraFunction(
            address=0x1000,
            name="main",
            signature="int main(int argc, char** argv)",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "argc"), ("char**", "argv")],
            stack_frame_size=0x40,
            is_thunk=True,
            thunk_address=0x2000,
            decompiled_code="return 0;",
            high_pcode=["CALL", "RETURN"]
        )
        
        assert func.signature == "int main(int argc, char** argv)"
        assert func.return_type == "int"
        assert len(func.parameters) == 2
        assert func.is_thunk is True
        assert func.thunk_address == 0x2000
    
    def test_ghidra_function_to_dict(self):
        """Test GhidraFunction to_dict method."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        func = GhidraFunction(
            address=0x1000,
            name="main",
            return_type="int",
            thunk_address=0x2000,
            body_start=0x1000,
            body_end=0x1100
        )
        
        d = func.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "main"
        assert d["return_type"] == "int"
        assert d["thunk_address"] == "0x2000"
        assert d["body_start"] == "0x1000"
        assert d["body_end"] == "0x1100"
    
    def test_ghidra_function_to_dict_no_thunk(self):
        """Test GhidraFunction to_dict without thunk."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        func = GhidraFunction(address=0x1000, name="main")
        
        d = func.to_dict()
        
        assert d["thunk_address"] is None
    
    def test_ghidra_function_from_dict(self):
        """Test GhidraFunction from_dict method."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        data = {
            "address": "0x1000",
            "name": "main",
            "signature": "int main()",
            "return_type": "int",
            "calling_convention": "cdecl",
            "parameters": [("int", "argc")],
            "stack_frame_size": 64,
            "is_thunk": True,
            "thunk_address": "0x2000",
            "body_start": "0x1000",
            "body_end": "0x1100",
            "decompiled_code": "return 0;",
            "high_pcode": ["CALL"]
        }
        
        func = GhidraFunction.from_dict(data)
        
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.return_type == "int"
        assert func.is_thunk is True
        assert func.thunk_address == 0x2000
        assert len(func.high_pcode) == 1
    
    def test_ghidra_function_from_dict_null_address(self):
        """Test GhidraFunction from_dict with null address."""
        from pyunidbg.integrations.ghidra import GhidraFunction
        
        data = {"address": None, "name": "main"}
        
        func = GhidraFunction.from_dict(data)
        
        assert func.address == 0


class TestGhidraDataTypeDataclass:
    """Tests for GhidraDataType dataclass."""
    
    def test_ghidra_data_type_creation(self):
        """Test creating GhidraDataType."""
        from pyunidbg.integrations.ghidra import GhidraDataType
        
        dt = GhidraDataType(name="int")
        
        assert dt.name == "int"
        assert dt.category == ""
        assert dt.size == 0
        assert dt.alignment == 1
        assert dt.description == ""
        assert dt.is_pointer is False
        assert dt.is_array is False
        assert dt.is_structure is False
        assert dt.is_union is False
        assert dt.is_enum is False
        assert dt.members == []
    
    def test_ghidra_data_type_struct(self):
        """Test GhidraDataType as structure."""
        from pyunidbg.integrations.ghidra import GhidraDataType
        
        dt = GhidraDataType(
            name="MyStruct",
            category="/structures",
            size=8,
            is_structure=True,
            members=[("a", "int", 0), ("b", "int", 4)]
        )
        
        assert dt.is_structure is True
        assert len(dt.members) == 2
    
    def test_ghidra_data_type_to_dict(self):
        """Test GhidraDataType to_dict method."""
        from pyunidbg.integrations.ghidra import GhidraDataType
        
        dt = GhidraDataType(
            name="int32_t",
            category="/types",
            size=4,
            alignment=4,
            is_pointer=True
        )
        
        d = dt.to_dict()
        
        assert d["name"] == "int32_t"
        assert d["category"] == "/types"
        assert d["size"] == 4
        assert d["is_pointer"] is True
    
    def test_ghidra_data_type_from_dict(self):
        """Test GhidraDataType from_dict method."""
        from pyunidbg.integrations.ghidra import GhidraDataType
        
        data = {
            "name": "MyStruct",
            "category": "/structures",
            "size": 8,
            "alignment": 4,
            "is_structure": True,
            "members": [("a", "int", 0)]
        }
        
        dt = GhidraDataType.from_dict(data)
        
        assert dt.name == "MyStruct"
        assert dt.size == 8
        assert dt.is_structure is True


class TestGhidraReferenceDataclass:
    """Tests for GhidraReference dataclass."""
    
    def test_ghidra_reference_creation(self):
        """Test creating GhidraReference."""
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        
        ref = GhidraReference(
            from_address=0x1000,
            to_address=0x2000,
            ref_type=RefType.CALL
        )
        
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.CALL
        assert ref.is_primary is True
    
    def test_ghidra_reference_to_dict(self):
        """Test GhidraReference to_dict method."""
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        
        ref = GhidraReference(
            from_address=0x1000,
            to_address=0x2000,
            ref_type=RefType.CALL,
            is_primary=False
        )
        
        d = ref.to_dict()
        
        assert d["from"] == "0x1000"
        assert d["to"] == "0x2000"
        assert d["type"] == "call"
        assert d["is_primary"] is False
    
    def test_ghidra_reference_from_dict(self):
        """Test GhidraReference from_dict method."""
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        
        data = {
            "from": "0x1000",
            "to": "0x2000",
            "type": "jump",
            "is_primary": True
        }
        
        ref = GhidraReference.from_dict(data)
        
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.JUMP
    
    def test_ghidra_reference_from_dict_integer_addresses(self):
        """Test GhidraReference from_dict with integer addresses."""
        from pyunidbg.integrations.ghidra import GhidraReference, RefType
        
        data = {
            "from": 4096,
            "to": 8192,
            "type": "data"
        }
        
        ref = GhidraReference.from_dict(data)
        
        assert ref.from_address == 4096
        assert ref.to_address == 8192


class TestProgramInfoDataclass:
    """Tests for ProgramInfo dataclass."""
    
    def test_program_info_creation(self):
        """Test creating ProgramInfo."""
        from pyunidbg.integrations.ghidra import ProgramInfo
        
        info = ProgramInfo(name="test.so")
        
        assert info.name == "test.so"
        assert info.path == ""
        assert info.language == ""
        assert info.compiler == ""
        assert info.image_base == 0
        assert info.min_address == 0
        assert info.max_address == 0
        assert info.executable_format == ""
    
    def test_program_info_with_all_fields(self):
        """Test ProgramInfo with all fields."""
        from pyunidbg.integrations.ghidra import ProgramInfo
        
        info = ProgramInfo(
            name="test.so",
            path="/path/to/test.so",
            language="ARM:LE:64:v8A",
            compiler="gcc",
            image_base=0x1000,
            min_address=0x1000,
            max_address=0x5000,
            executable_format="ELF"
        )
        
        assert info.path == "/path/to/test.so"
        assert info.language == "ARM:LE:64:v8A"
        assert info.image_base == 0x1000
    
    def test_program_info_to_dict(self):
        """Test ProgramInfo to_dict method."""
        from pyunidbg.integrations.ghidra import ProgramInfo
        
        info = ProgramInfo(
            name="test.so",
            image_base=0x1000,
            min_address=0x1000,
            max_address=0x5000
        )
        
        d = info.to_dict()
        
        assert d["name"] == "test.so"
        assert d["image_base"] == "0x1000"
        assert d["min_address"] == "0x1000"
        assert d["max_address"] == "0x5000"
    
    def test_program_info_from_dict(self):
        """Test ProgramInfo from_dict method."""
        from pyunidbg.integrations.ghidra import ProgramInfo
        
        data = {
            "name": "test.so",
            "path": "/path",
            "language": "ARM",
            "compiler": "gcc",
            "image_base": "0x1000",
            "min_address": "0x1000",
            "max_address": "0x5000",
            "executable_format": "ELF"
        }
        
        info = ProgramInfo.from_dict(data)
        
        assert info.name == "test.so"
        assert info.image_base == 0x1000


class TestGhidraBridgeInit:
    """Tests for GhidraBridge initialization."""
    
    def test_bridge_creation(self):
        """Test creating GhidraBridge."""
        from pyunidbg.integrations.ghidra import GhidraBridge
        
        emu = Mock()
        bridge = GhidraBridge(emu)
        
        assert bridge._emulator is emu
        assert bridge._host == "localhost"
        assert bridge._port == 18001
        assert bridge._connected is False
        assert bridge._program_info is None
        assert len(bridge._symbols) == 0
        assert len(bridge._functions) == 0
    
    def test_bridge_creation_custom_port(self):
        """Test creating bridge with custom port."""
        from pyunidbg.integrations.ghidra import GhidraBridge
        
        emu = Mock()
        bridge = GhidraBridge(emu, port=12345)
        
        assert bridge._port == 12345
    
    def test_bridge_creation_custom_host(self):
        """Test creating bridge with custom host."""
        from pyunidbg.integrations.ghidra import GhidraBridge
        
        emu = Mock()
        bridge = GhidraBridge(emu, host="192.168.1.100")
        
        assert bridge._host == "192.168.1.100"


class TestGhidraBridgeProperties:
    """Tests for GhidraBridge properties."""
    
    @pytest.fixture
    def bridge(self):
        """Create a GhidraBridge."""
        from pyunidbg.integrations.ghidra import GhidraBridge
        emu = Mock()
        return GhidraBridge(emu)
    
    def test_connected_property(self, bridge):
        """Test connected property."""
        assert bridge.connected is False
        
        bridge._connected = True
        assert bridge.connected is True
    
    def test_program_info_property(self, bridge):
        """Test program_info property."""
        from pyunidbg.integrations.ghidra import ProgramInfo
        
        assert bridge.program_info is None
        
        info = ProgramInfo(name="test.so")
        bridge._program_info = info
        
        assert bridge.program_info is info
    
    def test_symbols_property(self, bridge):
        """Test symbols property returns copy."""
        from pyunidbg.integrations.ghidra import GhidraSymbol
        
        sym = GhidraSymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        symbols = bridge.symbols
        
        assert 0x1000 in symbols
        # Should be a copy
        symbols[0x2000] = sym
        assert 0x2000 not in bridge._symbols


class TestCreateGhidraBridgeFunction:
    """Tests for create_ghidra_bridge convenience function."""
    
    def test_create_ghidra_bridge(self):
        """Test create_ghidra_bridge function."""
        from pyunidbg.integrations.ghidra import create_ghidra_bridge, GhidraBridge
        
        emu = Mock()
        bridge = create_ghidra_bridge(emu)
        
        assert isinstance(bridge, GhidraBridge)
    
    def test_create_ghidra_bridge_with_port(self):
        """Test create_ghidra_bridge with custom port."""
        from pyunidbg.integrations.ghidra import create_ghidra_bridge
        
        emu = Mock()
        bridge = create_ghidra_bridge(emu, port=9999)
        
        assert bridge._port == 9999
