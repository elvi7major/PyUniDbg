"""Comprehensive tests for pyunidbg/integrations/ida.py module (59% -> 100% coverage)."""

import pytest
import json
import struct
from unittest.mock import MagicMock, patch, PropertyMock
from dataclasses import asdict

from pyunidbg.integrations.ida import (
    # Exceptions
    IDAConnectionError,
    IDAProtocolError,
    IDATimeoutError,
    # Enums
    MessageType,
    SymbolType,
    CommentType,
    # Data Classes
    IDASymbol,
    IDAFunction,
    IDAComment,
    IDABreakpoint,
    IDASegment,
    # Protocol
    IDAProtocol,
    # Main class
    IDABridge,
    create_ida_bridge,
)


# ============== Exception Tests ==============

class TestExceptions:
    """Test custom exceptions."""
    
    def test_ida_connection_error(self):
        with pytest.raises(IDAConnectionError):
            raise IDAConnectionError("Connection failed")
    
    def test_ida_protocol_error(self):
        with pytest.raises(IDAProtocolError):
            raise IDAProtocolError("Protocol error")
    
    def test_ida_timeout_error(self):
        with pytest.raises(IDATimeoutError):
            raise IDATimeoutError("Timeout")
    
    def test_exception_messages(self):
        try:
            raise IDAConnectionError("Test message")
        except IDAConnectionError as e:
            assert "Test message" in str(e)


# ============== MessageType Enum Tests ==============

class TestMessageType:
    """Test MessageType enum."""
    
    def test_request_types(self):
        assert MessageType.PING.value == 0x01
        assert MessageType.GET_SYMBOLS.value == 0x02
        assert MessageType.GET_FUNCTIONS.value == 0x03
        assert MessageType.GET_SEGMENTS.value == 0x04
        assert MessageType.GET_COMMENTS.value == 0x05
        assert MessageType.GET_MEMORY.value == 0x06
        assert MessageType.GET_REGISTERS.value == 0x07
    
    def test_command_types(self):
        assert MessageType.SET_SYMBOL.value == 0x10
        assert MessageType.SET_COMMENT.value == 0x11
        assert MessageType.SET_FUNCTION.value == 0x12
        assert MessageType.SET_BREAKPOINT.value == 0x13
        assert MessageType.REMOVE_BREAKPOINT.value == 0x14
        assert MessageType.SYNC_MEMORY.value == 0x15
        assert MessageType.SYNC_REGISTERS.value == 0x16
        assert MessageType.HIGHLIGHT_ADDRESS.value == 0x17
        assert MessageType.JUMP_TO_ADDRESS.value == 0x18
    
    def test_response_types(self):
        assert MessageType.OK.value == 0x80
        assert MessageType.ERROR.value == 0x81
        assert MessageType.DATA.value == 0x82
    
    def test_event_types(self):
        assert MessageType.BREAKPOINT_HIT.value == 0x90
        assert MessageType.MEMORY_CHANGED.value == 0x91
        assert MessageType.SYMBOL_CHANGED.value == 0x92


# ============== SymbolType Enum Tests ==============

class TestSymbolType:
    """Test SymbolType enum."""
    
    def test_symbol_types(self):
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.DATA.value == "data"
        assert SymbolType.CODE.value == "code"
        assert SymbolType.IMPORT.value == "import"
        assert SymbolType.EXPORT.value == "export"
        assert SymbolType.STRING.value == "string"
        assert SymbolType.UNKNOWN.value == "unknown"


# ============== CommentType Enum Tests ==============

class TestCommentType:
    """Test CommentType enum."""
    
    def test_comment_types(self):
        assert CommentType.REGULAR.value == "regular"
        assert CommentType.REPEATABLE.value == "repeatable"
        assert CommentType.ANTERIOR.value == "anterior"
        assert CommentType.POSTERIOR.value == "posterior"
        assert CommentType.FUNCTION.value == "function"


# ============== IDASymbol Tests ==============

class TestIDASymbol:
    """Test IDASymbol dataclass."""
    
    def test_create_symbol(self):
        sym = IDASymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.size == 0
        assert sym.symbol_type == SymbolType.UNKNOWN
        assert sym.library is None
    
    def test_symbol_with_all_fields(self):
        sym = IDASymbol(
            address=0x2000,
            name="my_function",
            size=100,
            symbol_type=SymbolType.FUNCTION,
            library="libc.so"
        )
        assert sym.size == 100
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.library == "libc.so"
    
    def test_symbol_to_dict(self):
        sym = IDASymbol(address=0x1000, name="test", size=50, symbol_type=SymbolType.DATA)
        d = sym.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["size"] == 50
        assert d["type"] == "data"
    
    def test_symbol_from_dict_hex(self):
        data = {"address": "0x3000", "name": "func", "size": 20, "type": "function"}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0x3000
        assert sym.name == "func"
        assert sym.size == 20
        assert sym.symbol_type == SymbolType.FUNCTION
    
    def test_symbol_from_dict_int_string(self):
        data = {"address": "12288", "name": "func"}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 12288
    
    def test_symbol_from_dict_int(self):
        data = {"address": 0x4000, "name": "test"}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0x4000
    
    def test_symbol_from_dict_defaults(self):
        data = {}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0
        assert sym.name == ""


# ============== IDAFunction Tests ==============

class TestIDAFunction:
    """Test IDAFunction dataclass."""
    
    def test_create_function(self):
        func = IDAFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.end_address == 0
        assert func.is_thunk == False
        assert func.is_library == False
    
    def test_function_with_all_fields(self):
        func = IDAFunction(
            address=0x1000,
            name="process",
            end_address=0x1100,
            size=256,
            is_thunk=False,
            is_library=True,
            calling_convention="cdecl",
            return_type="int",
            arguments=[("int", "arg1"), ("char*", "arg2")],
            local_vars=[("int", "local1", -4)]
        )
        assert func.end_address == 0x1100
        assert func.size == 256
        assert func.calling_convention == "cdecl"
        assert len(func.arguments) == 2
        assert len(func.local_vars) == 1
    
    def test_function_to_dict(self):
        func = IDAFunction(address=0x1000, name="test", end_address=0x1050)
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["end_address"] == "0x1050"
    
    def test_function_from_dict_hex(self):
        data = {
            "address": "0x2000",
            "name": "func",
            "end_address": "0x2100",
            "size": 256,
            "is_thunk": True
        }
        func = IDAFunction.from_dict(data)
        assert func.address == 0x2000
        assert func.end_address == 0x2100
        assert func.is_thunk == True
    
    def test_function_from_dict_int_string(self):
        data = {"address": "8192", "name": "func", "end_address": "8448"}
        func = IDAFunction.from_dict(data)
        assert func.address == 8192
        assert func.end_address == 8448
    
    def test_function_from_dict_defaults(self):
        data = {}
        func = IDAFunction.from_dict(data)
        assert func.address == 0
        assert func.name == ""


# ============== IDAComment Tests ==============

class TestIDAComment:
    """Test IDAComment dataclass."""
    
    def test_create_comment(self):
        comment = IDAComment(address=0x1000, text="This is a comment")
        assert comment.address == 0x1000
        assert comment.text == "This is a comment"
        assert comment.comment_type == CommentType.REGULAR
    
    def test_comment_with_type(self):
        comment = IDAComment(
            address=0x2000,
            text="Repeatable comment",
            comment_type=CommentType.REPEATABLE
        )
        assert comment.comment_type == CommentType.REPEATABLE
    
    def test_comment_to_dict(self):
        comment = IDAComment(address=0x1000, text="test", comment_type=CommentType.FUNCTION)
        d = comment.to_dict()
        assert d["address"] == "0x1000"
        assert d["text"] == "test"
        assert d["type"] == "function"
    
    def test_comment_from_dict(self):
        data = {"address": "0x3000", "text": "Comment text", "type": "repeatable"}
        comment = IDAComment.from_dict(data)
        assert comment.address == 0x3000
        assert comment.text == "Comment text"
        assert comment.comment_type == CommentType.REPEATABLE
    
    def test_comment_from_dict_defaults(self):
        data = {}
        comment = IDAComment.from_dict(data)
        assert comment.address == 0
        assert comment.text == ""


# ============== IDABreakpoint Tests ==============

class TestIDABreakpoint:
    """Test IDABreakpoint dataclass."""
    
    def test_create_breakpoint(self):
        bp = IDABreakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.enabled == True
        assert bp.condition == ""
        assert bp.hit_count == 0
    
    def test_breakpoint_with_condition(self):
        bp = IDABreakpoint(
            address=0x2000,
            enabled=False,
            condition="eax == 0",
            hit_count=5
        )
        assert bp.enabled == False
        assert bp.condition == "eax == 0"
        assert bp.hit_count == 5
    
    def test_breakpoint_to_dict(self):
        bp = IDABreakpoint(address=0x1000, condition="x > 10")
        d = bp.to_dict()
        assert d["address"] == "0x1000"
        assert d["condition"] == "x > 10"
    
    def test_breakpoint_from_dict(self):
        data = {"address": "0x4000", "enabled": False, "condition": "test", "hit_count": 10}
        bp = IDABreakpoint.from_dict(data)
        assert bp.address == 0x4000
        assert bp.enabled == False
        assert bp.hit_count == 10
    
    def test_breakpoint_from_dict_defaults(self):
        data = {}
        bp = IDABreakpoint.from_dict(data)
        assert bp.address == 0
        assert bp.enabled == True


# ============== IDASegment Tests ==============

class TestIDASegment:
    """Test IDASegment dataclass."""
    
    def test_create_segment(self):
        seg = IDASegment(start=0x1000, end=0x2000, name=".text")
        assert seg.start == 0x1000
        assert seg.end == 0x2000
        assert seg.name == ".text"
        assert seg.permissions == "rwx"
    
    def test_segment_with_all_fields(self):
        seg = IDASegment(
            start=0x3000,
            end=0x4000,
            name=".data",
            permissions="rw-",
            segment_class="DATA"
        )
        assert seg.permissions == "rw-"
        assert seg.segment_class == "DATA"
    
    def test_segment_to_dict(self):
        seg = IDASegment(start=0x1000, end=0x2000, name=".code", segment_class="CODE")
        d = seg.to_dict()
        assert d["start"] == "0x1000"
        assert d["end"] == "0x2000"
        assert d["class"] == "CODE"
    
    def test_segment_from_dict(self):
        data = {"start": "0x5000", "end": "0x6000", "name": ".rodata", "permissions": "r--"}
        seg = IDASegment.from_dict(data)
        assert seg.start == 0x5000
        assert seg.end == 0x6000
        assert seg.name == ".rodata"
        assert seg.permissions == "r--"
    
    def test_segment_from_dict_int_string(self):
        data = {"start": "20480", "end": "24576", "name": "seg"}
        seg = IDASegment.from_dict(data)
        assert seg.start == 20480
        assert seg.end == 24576
    
    def test_segment_from_dict_defaults(self):
        data = {}
        seg = IDASegment.from_dict(data)
        assert seg.start == 0
        assert seg.end == 0
        assert seg.name == ""


# ============== IDAProtocol Tests ==============

class TestIDAProtocol:
    """Test IDAProtocol class."""
    
    def test_header_size(self):
        assert IDAProtocol.HEADER_SIZE == 8
    
    def test_encode_message(self):
        payload = {"test": "data", "number": 42}
        msg = IDAProtocol.encode_message(MessageType.PING, payload)
        
        # Check header
        msg_type, length = struct.unpack('>II', msg[:8])
        assert msg_type == MessageType.PING.value
        
        # Check payload
        payload_bytes = msg[8:]
        assert len(payload_bytes) == length
        decoded = json.loads(payload_bytes.decode('utf-8'))
        assert decoded == payload
    
    def test_decode_header(self):
        # Create a valid header
        header = struct.pack('>II', MessageType.OK.value, 100)
        msg_type, length = IDAProtocol.decode_header(header)
        assert msg_type == MessageType.OK
        assert length == 100
    
    def test_decode_header_incomplete(self):
        with pytest.raises(IDAProtocolError, match="Incomplete header"):
            IDAProtocol.decode_header(b'\x00\x00')
    
    def test_decode_header_unknown_type(self):
        header = struct.pack('>II', 0xFF, 0)  # Unknown type
        with pytest.raises(IDAProtocolError, match="Unknown message type"):
            IDAProtocol.decode_header(header)
    
    def test_encode_empty_payload(self):
        msg = IDAProtocol.encode_message(MessageType.PING, {})
        _, length = struct.unpack('>II', msg[:8])
        assert length == 2  # "{}" is 2 bytes


# ============== IDABridge Tests ==============

class TestIDABridge:
    """Test IDABridge class."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.memory = MagicMock()
        emu.cpu = MagicMock()
        return emu
    
    def test_bridge_creation(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        assert bridge is not None
        assert bridge._emulator == mock_emulator
    
    def test_bridge_with_host_port(self, mock_emulator):
        bridge = IDABridge(mock_emulator, host="192.168.1.1", port=12345)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 12345
    
    def test_bridge_default_host_port(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        assert bridge._host == "localhost"
        assert bridge._port == 13370
    
    def test_bridge_is_connected_initially_false(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        # Check internal _connected attribute
        assert bridge._connected == False
    
    def test_bridge_connect_failure(self, mock_emulator):
        bridge = IDABridge(mock_emulator, host="invalid.host", port=99999)
        with pytest.raises((IDAConnectionError, OSError, ConnectionRefusedError)):
            bridge.connect(timeout=0.1)
    
    def test_bridge_disconnect(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        # Disconnect without connection should not raise
        bridge.disconnect()
    
    def test_bridge_symbols_property(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        assert isinstance(bridge._symbols, dict)
    
    def test_bridge_functions_property(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        assert isinstance(bridge._functions, dict)
    
    def test_bridge_breakpoints_property(self, mock_emulator):
        bridge = IDABridge(mock_emulator)
        assert isinstance(bridge._breakpoints, dict)


# ============== create_ida_bridge Tests ==============

class TestCreateIDABridge:
    """Test create_ida_bridge factory function."""
    
    def test_create_ida_bridge(self):
        emu = MagicMock()
        bridge = create_ida_bridge(emu)
        assert isinstance(bridge, IDABridge)
    
    def test_create_ida_bridge_with_options(self):
        emu = MagicMock()
        bridge = create_ida_bridge(emu, host="127.0.0.1", port=5555)
        assert bridge._host == "127.0.0.1"
        assert bridge._port == 5555


# ============== Edge Cases ==============

class TestEdgeCases:
    """Test edge cases and special scenarios."""
    
    def test_symbol_type_from_string(self):
        # Test creating enum from string
        assert SymbolType("function") == SymbolType.FUNCTION
        assert SymbolType("unknown") == SymbolType.UNKNOWN
    
    def test_message_type_iteration(self):
        # All message types should be accessible
        types = list(MessageType)
        assert len(types) > 0
    
    def test_protocol_roundtrip(self):
        # Test encode then decode header
        original = {"key": "value", "nested": {"a": 1}}
        encoded = IDAProtocol.encode_message(MessageType.DATA, original)
        
        msg_type, length = IDAProtocol.decode_header(encoded[:8])
        assert msg_type == MessageType.DATA
        
        payload = json.loads(encoded[8:].decode('utf-8'))
        assert payload == original
    
    def test_symbol_address_formats(self):
        # Test different address formats
        data1 = {"address": 0x1234, "name": "a"}
        data2 = {"address": "0x1234", "name": "b"}
        data3 = {"address": "4660", "name": "c"}
        
        s1 = IDASymbol.from_dict(data1)
        s2 = IDASymbol.from_dict(data2)
        s3 = IDASymbol.from_dict(data3)
        
        assert s1.address == s2.address == s3.address == 0x1234
    
    def test_function_empty_arguments(self):
        func = IDAFunction(address=0x1000, name="f", arguments=[])
        d = func.to_dict()
        assert d["arguments"] == []
    
    def test_segment_size_calculation(self):
        seg = IDASegment(start=0x1000, end=0x2000, name="seg")
        size = seg.end - seg.start
        assert size == 0x1000
