"""
Extended tests for integrations/ida.py to improve coverage.
"""

import pytest
from unittest.mock import MagicMock, patch
import json


class TestExceptions:
    """Tests for IDA exceptions."""
    
    def test_ida_connection_error(self):
        """Test IDAConnectionError."""
        from pyunidbg.integrations.ida import IDAConnectionError
        
        error = IDAConnectionError("Connection failed")
        assert str(error) == "Connection failed"
    
    def test_ida_protocol_error(self):
        """Test IDAProtocolError."""
        from pyunidbg.integrations.ida import IDAProtocolError
        
        error = IDAProtocolError("Invalid protocol")
        assert str(error) == "Invalid protocol"
    
    def test_ida_timeout_error(self):
        """Test IDATimeoutError."""
        from pyunidbg.integrations.ida import IDATimeoutError
        
        error = IDATimeoutError("Timeout")
        assert str(error) == "Timeout"


class TestMessageTypeEnum:
    """Tests for MessageType enum."""
    
    def test_message_types(self):
        """Test MessageType enum values."""
        from pyunidbg.integrations.ida import MessageType
        
        assert MessageType.PING.value == 0x01
        assert MessageType.GET_SYMBOLS.value == 0x02
        assert MessageType.OK.value == 0x80
        assert MessageType.ERROR.value == 0x81


class TestSymbolTypeEnum:
    """Tests for SymbolType enum."""
    
    def test_symbol_types(self):
        """Test SymbolType enum values."""
        from pyunidbg.integrations.ida import SymbolType
        
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.DATA.value == "data"
        assert SymbolType.IMPORT.value == "import"


class TestCommentTypeEnum:
    """Tests for CommentType enum."""
    
    def test_comment_types(self):
        """Test CommentType enum values."""
        from pyunidbg.integrations.ida import CommentType
        
        assert CommentType.REGULAR.value == "regular"
        assert CommentType.REPEATABLE.value == "repeatable"
        assert CommentType.FUNCTION.value == "function"


class TestIDASymbol:
    """Tests for IDASymbol dataclass."""
    
    def test_create_symbol(self):
        """Test creating an IDASymbol."""
        from pyunidbg.integrations.ida import IDASymbol
        
        symbol = IDASymbol(address=0x1000, name="test_func")
        assert symbol.address == 0x1000
        assert symbol.name == "test_func"
        assert symbol.size == 0
    
    def test_symbol_to_dict(self):
        """Test IDASymbol.to_dict()."""
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        
        symbol = IDASymbol(
            address=0x1000,
            name="test_func",
            size=100,
            symbol_type=SymbolType.FUNCTION,
            library="libc.so"
        )
        d = symbol.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test_func"
        assert d["size"] == 100
        assert d["type"] == "function"
        assert d["library"] == "libc.so"
    
    def test_symbol_from_dict(self):
        """Test IDASymbol.from_dict()."""
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        
        data = {
            "address": "0x1000",
            "name": "test_func",
            "size": 100,
            "type": "function"
        }
        symbol = IDASymbol.from_dict(data)
        assert symbol.address == 0x1000
        assert symbol.name == "test_func"
        assert symbol.symbol_type == SymbolType.FUNCTION
    
    def test_symbol_from_dict_int_address(self):
        """Test IDASymbol.from_dict() with int address."""
        from pyunidbg.integrations.ida import IDASymbol
        
        data = {
            "address": 0x1000,
            "name": "test_func"
        }
        symbol = IDASymbol.from_dict(data)
        assert symbol.address == 0x1000


class TestIDAFunction:
    """Tests for IDAFunction dataclass."""
    
    def test_create_function(self):
        """Test creating an IDAFunction."""
        from pyunidbg.integrations.ida import IDAFunction
        
        func = IDAFunction(address=0x1000, name="test_func")
        assert func.address == 0x1000
        assert func.name == "test_func"
    
    def test_function_to_dict(self):
        """Test IDAFunction.to_dict()."""
        from pyunidbg.integrations.ida import IDAFunction
        
        func = IDAFunction(
            address=0x1000,
            name="test_func",
            end_address=0x1100,
            size=256,
            is_thunk=True
        )
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["end_address"] == "0x1100"
        assert d["is_thunk"] == True
    
    def test_function_from_dict(self):
        """Test IDAFunction.from_dict()."""
        from pyunidbg.integrations.ida import IDAFunction
        
        data = {
            "address": "0x1000",
            "name": "test_func",
            "end_address": "0x1100",
            "is_library": True
        }
        func = IDAFunction.from_dict(data)
        assert func.address == 0x1000
        assert func.end_address == 0x1100
        assert func.is_library == True


class TestIDAComment:
    """Tests for IDAComment dataclass."""
    
    def test_create_comment(self):
        """Test creating an IDAComment."""
        from pyunidbg.integrations.ida import IDAComment
        
        comment = IDAComment(address=0x1000, text="Test comment")
        assert comment.address == 0x1000
        assert comment.text == "Test comment"
    
    def test_comment_to_dict(self):
        """Test IDAComment.to_dict()."""
        from pyunidbg.integrations.ida import IDAComment, CommentType
        
        comment = IDAComment(
            address=0x1000,
            text="Test comment",
            comment_type=CommentType.REPEATABLE
        )
        d = comment.to_dict()
        assert d["address"] == "0x1000"
        assert d["text"] == "Test comment"
        assert d["type"] == "repeatable"
    
    def test_comment_from_dict(self):
        """Test IDAComment.from_dict()."""
        from pyunidbg.integrations.ida import IDAComment, CommentType
        
        data = {
            "address": "0x1000",
            "text": "Test comment",
            "type": "function"
        }
        comment = IDAComment.from_dict(data)
        assert comment.address == 0x1000
        assert comment.comment_type == CommentType.FUNCTION


class TestIDABreakpoint:
    """Tests for IDABreakpoint dataclass."""
    
    def test_create_breakpoint(self):
        """Test creating an IDABreakpoint."""
        from pyunidbg.integrations.ida import IDABreakpoint
        
        bp = IDABreakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.enabled == True
    
    def test_breakpoint_to_dict(self):
        """Test IDABreakpoint.to_dict()."""
        from pyunidbg.integrations.ida import IDABreakpoint
        
        bp = IDABreakpoint(
            address=0x1000,
            enabled=False,
            condition="x0 == 0",
            hit_count=5
        )
        d = bp.to_dict()
        assert d["address"] == "0x1000"
        assert d["enabled"] == False
        assert d["condition"] == "x0 == 0"
        assert d["hit_count"] == 5
    
    def test_breakpoint_from_dict(self):
        """Test IDABreakpoint.from_dict()."""
        from pyunidbg.integrations.ida import IDABreakpoint
        
        data = {
            "address": "0x1000",
            "enabled": False,
            "condition": "x0 == 0"
        }
        bp = IDABreakpoint.from_dict(data)
        assert bp.address == 0x1000
        assert bp.enabled == False


class TestIDASegment:
    """Tests for IDASegment dataclass."""
    
    def test_create_segment(self):
        """Test creating an IDASegment."""
        from pyunidbg.integrations.ida import IDASegment
        
        seg = IDASegment(start=0x1000, end=0x2000, name=".text")
        assert seg.start == 0x1000
        assert seg.end == 0x2000
        assert seg.name == ".text"
    
    def test_segment_to_dict(self):
        """Test IDASegment.to_dict()."""
        from pyunidbg.integrations.ida import IDASegment
        
        seg = IDASegment(
            start=0x1000,
            end=0x2000,
            name=".text",
            permissions="r-x",
            segment_class="CODE"
        )
        d = seg.to_dict()
        assert d["start"] == "0x1000"
        assert d["end"] == "0x2000"
        assert d["permissions"] == "r-x"
    
    def test_segment_from_dict(self):
        """Test IDASegment.from_dict()."""
        from pyunidbg.integrations.ida import IDASegment
        
        data = {
            "start": "0x1000",
            "end": "0x2000",
            "name": ".text",
            "class": "CODE"
        }
        seg = IDASegment.from_dict(data)
        assert seg.start == 0x1000
        assert seg.end == 0x2000
        assert seg.segment_class == "CODE"


class TestIDAProtocol:
    """Tests for IDAProtocol class."""
    
    def test_encode_message(self):
        """Test encoding a message."""
        from pyunidbg.integrations.ida import IDAProtocol, MessageType
        
        data = IDAProtocol.encode_message(MessageType.PING, {"test": "data"})
        assert len(data) > 8  # Header + payload
    
    def test_decode_header(self):
        """Test decoding message header."""
        from pyunidbg.integrations.ida import IDAProtocol, MessageType
        import struct
        
        header = struct.pack('>II', MessageType.PING.value, 10)
        msg_type, length = IDAProtocol.decode_header(header)
        assert msg_type == MessageType.PING
        assert length == 10
    
    def test_decode_header_incomplete(self):
        """Test decoding incomplete header."""
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        
        with pytest.raises(IDAProtocolError):
            IDAProtocol.decode_header(b'\x00\x01')
    
    def test_decode_header_unknown_type(self):
        """Test decoding header with unknown message type."""
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        import struct
        
        header = struct.pack('>II', 0xFF, 10)
        with pytest.raises(IDAProtocolError):
            IDAProtocol.decode_header(header)
    
    def test_decode_payload(self):
        """Test decoding message payload."""
        from pyunidbg.integrations.ida import IDAProtocol
        
        payload = b'{"test": "data"}'
        result = IDAProtocol.decode_payload(payload)
        assert result["test"] == "data"
    
    def test_decode_payload_invalid_json(self):
        """Test decoding invalid JSON payload."""
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        
        with pytest.raises(IDAProtocolError):
            IDAProtocol.decode_payload(b'invalid json')


class TestIDAEventHandler:
    """Tests for IDAEventHandler class."""
    
    def test_register_handler(self):
        """Test registering event handler."""
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        
        handler = IDAEventHandler()
        callback = MagicMock()
        
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        handler.emit(MessageType.BREAKPOINT_HIT, {"address": 0x1000})
        
        callback.assert_called_once()
    
    def test_unregister_handler(self):
        """Test unregistering event handler."""
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        
        handler = IDAEventHandler()
        callback = MagicMock()
        
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        handler.off(MessageType.BREAKPOINT_HIT, callback)
        handler.emit(MessageType.BREAKPOINT_HIT, {"address": 0x1000})
        
        callback.assert_not_called()
    
    def test_emit_handler_exception(self):
        """Test emit with handler that raises exception."""
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        
        handler = IDAEventHandler()
        
        def bad_callback(data):
            raise ValueError("Error")
        
        handler.on(MessageType.BREAKPOINT_HIT, bad_callback)
        # Should not raise, just log error
        handler.emit(MessageType.BREAKPOINT_HIT, {"address": 0x1000})


class TestIDABridgeInit:
    """Tests for IDABridge initialization."""
    
    def test_init(self):
        """Test IDABridge initialization."""
        from pyunidbg.integrations.ida import IDABridge
        
        emulator = MagicMock()
        bridge = IDABridge(emulator)
        
        assert bridge._emulator is emulator
        assert bridge._host == "localhost"
        assert bridge._port == 13370
    
    def test_init_custom_port(self):
        """Test IDABridge with custom port."""
        from pyunidbg.integrations.ida import IDABridge
        
        emulator = MagicMock()
        bridge = IDABridge(emulator, port=12345)
        
        assert bridge._port == 12345
