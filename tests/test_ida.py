"""
Comprehensive tests for IDA Pro integration (ida.py).

Tests for:
- Exception classes (IDAConnectionError, IDAProtocolError, IDATimeoutError)
- Enum classes (MessageType, SymbolType, CommentType)
- Data classes (IDASymbol, IDAFunction, IDAComment, IDABreakpoint, IDASegment)
- Protocol handling (IDAProtocol)
- Event handling (IDAEventHandler)
- IDA Bridge (IDABridge)
- Factory function (create_ida_bridge)
"""

import pytest
import json
import struct
import tempfile
import socket
import threading
from pathlib import Path
from unittest.mock import Mock, MagicMock, patch, PropertyMock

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
    # Event Handler
    IDAEventHandler,
    # Main Bridge
    IDABridge,
    # Factory
    create_ida_bridge,
)


# =============================================================================
# Exception Tests
# =============================================================================

class TestExceptions:
    """Tests for IDA-related exceptions."""
    
    def test_connection_error(self):
        """Test IDAConnectionError."""
        with pytest.raises(IDAConnectionError):
            raise IDAConnectionError("Connection failed")
    
    def test_connection_error_message(self):
        """Test IDAConnectionError message."""
        error = IDAConnectionError("Cannot connect to IDA")
        assert "Cannot connect to IDA" in str(error)
    
    def test_protocol_error(self):
        """Test IDAProtocolError."""
        with pytest.raises(IDAProtocolError):
            raise IDAProtocolError("Invalid message format")
    
    def test_protocol_error_message(self):
        """Test IDAProtocolError message."""
        error = IDAProtocolError("Invalid header")
        assert "Invalid header" in str(error)
    
    def test_timeout_error(self):
        """Test IDATimeoutError."""
        with pytest.raises(IDATimeoutError):
            raise IDATimeoutError("Request timed out")
    
    def test_timeout_error_message(self):
        """Test IDATimeoutError message."""
        error = IDATimeoutError("No response after 10s")
        assert "10s" in str(error)


# =============================================================================
# MessageType Enum Tests
# =============================================================================

class TestMessageType:
    """Tests for MessageType enum."""
    
    def test_ping(self):
        """Test PING message type."""
        assert MessageType.PING.value == 0x01
    
    def test_get_symbols(self):
        """Test GET_SYMBOLS message type."""
        assert MessageType.GET_SYMBOLS.value == 0x02
    
    def test_get_functions(self):
        """Test GET_FUNCTIONS message type."""
        assert MessageType.GET_FUNCTIONS.value == 0x03
    
    def test_get_segments(self):
        """Test GET_SEGMENTS message type."""
        assert MessageType.GET_SEGMENTS.value == 0x04
    
    def test_get_comments(self):
        """Test GET_COMMENTS message type."""
        assert MessageType.GET_COMMENTS.value == 0x05
    
    def test_get_memory(self):
        """Test GET_MEMORY message type."""
        assert MessageType.GET_MEMORY.value == 0x06
    
    def test_get_registers(self):
        """Test GET_REGISTERS message type."""
        assert MessageType.GET_REGISTERS.value == 0x07
    
    def test_set_symbol(self):
        """Test SET_SYMBOL message type."""
        assert MessageType.SET_SYMBOL.value == 0x10
    
    def test_set_comment(self):
        """Test SET_COMMENT message type."""
        assert MessageType.SET_COMMENT.value == 0x11
    
    def test_set_breakpoint(self):
        """Test SET_BREAKPOINT message type."""
        assert MessageType.SET_BREAKPOINT.value == 0x13
    
    def test_ok_response(self):
        """Test OK response type."""
        assert MessageType.OK.value == 0x80
    
    def test_error_response(self):
        """Test ERROR response type."""
        assert MessageType.ERROR.value == 0x81
    
    def test_breakpoint_hit_event(self):
        """Test BREAKPOINT_HIT event type."""
        assert MessageType.BREAKPOINT_HIT.value == 0x90


# =============================================================================
# SymbolType Enum Tests
# =============================================================================

class TestSymbolType:
    """Tests for SymbolType enum."""
    
    def test_function(self):
        """Test FUNCTION symbol type."""
        assert SymbolType.FUNCTION.value == "function"
    
    def test_data(self):
        """Test DATA symbol type."""
        assert SymbolType.DATA.value == "data"
    
    def test_code(self):
        """Test CODE symbol type."""
        assert SymbolType.CODE.value == "code"
    
    def test_import(self):
        """Test IMPORT symbol type."""
        assert SymbolType.IMPORT.value == "import"
    
    def test_export(self):
        """Test EXPORT symbol type."""
        assert SymbolType.EXPORT.value == "export"
    
    def test_string(self):
        """Test STRING symbol type."""
        assert SymbolType.STRING.value == "string"
    
    def test_unknown(self):
        """Test UNKNOWN symbol type."""
        assert SymbolType.UNKNOWN.value == "unknown"


# =============================================================================
# CommentType Enum Tests
# =============================================================================

class TestCommentType:
    """Tests for CommentType enum."""
    
    def test_regular(self):
        """Test REGULAR comment type."""
        assert CommentType.REGULAR.value == "regular"
    
    def test_repeatable(self):
        """Test REPEATABLE comment type."""
        assert CommentType.REPEATABLE.value == "repeatable"
    
    def test_anterior(self):
        """Test ANTERIOR comment type."""
        assert CommentType.ANTERIOR.value == "anterior"
    
    def test_posterior(self):
        """Test POSTERIOR comment type."""
        assert CommentType.POSTERIOR.value == "posterior"
    
    def test_function_comment(self):
        """Test FUNCTION comment type."""
        assert CommentType.FUNCTION.value == "function"


# =============================================================================
# IDASymbol Tests
# =============================================================================

class TestIDASymbol:
    """Tests for IDASymbol dataclass."""
    
    def test_creation(self):
        """Test creating IDASymbol."""
        sym = IDASymbol(
            address=0x1000,
            name="test_func",
            size=64,
            symbol_type=SymbolType.FUNCTION,
        )
        
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.size == 64
        assert sym.symbol_type == SymbolType.FUNCTION
    
    def test_default_values(self):
        """Test default values."""
        sym = IDASymbol(address=0x2000, name="sym")
        
        assert sym.size == 0
        assert sym.symbol_type == SymbolType.UNKNOWN
        assert sym.library is None
    
    def test_with_library(self):
        """Test symbol with library."""
        sym = IDASymbol(
            address=0x3000,
            name="printf",
            symbol_type=SymbolType.IMPORT,
            library="libc.so"
        )
        
        assert sym.library == "libc.so"
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        sym = IDASymbol(
            address=0x4000,
            name="main",
            size=100,
            symbol_type=SymbolType.FUNCTION,
        )
        
        data = sym.to_dict()
        
        assert data["address"] == "0x4000"
        assert data["name"] == "main"
        assert data["size"] == 100
        assert data["type"] == "function"
    
    def test_from_dict_hex_address(self):
        """Test from_dict with hex address."""
        data = {
            "address": "0x5000",
            "name": "test",
            "size": 50,
            "type": "data",
        }
        
        sym = IDASymbol.from_dict(data)
        
        assert sym.address == 0x5000
        assert sym.name == "test"
        assert sym.size == 50
        assert sym.symbol_type == SymbolType.DATA
    
    def test_from_dict_int_address(self):
        """Test from_dict with int address."""
        data = {
            "address": 0x6000,
            "name": "test",
        }
        
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0x6000
    
    def test_from_dict_string_address(self):
        """Test from_dict with string address."""
        data = {
            "address": "28672",  # Decimal string
            "name": "test",
        }
        
        sym = IDASymbol.from_dict(data)
        assert sym.address == 28672
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = IDASymbol(
            address=0x7000,
            name="roundtrip",
            size=128,
            symbol_type=SymbolType.EXPORT,
            library="test.so"
        )
        
        data = original.to_dict()
        restored = IDASymbol.from_dict(data)
        
        assert restored.address == original.address
        assert restored.name == original.name
        assert restored.size == original.size
        assert restored.symbol_type == original.symbol_type


# =============================================================================
# IDAFunction Tests
# =============================================================================

class TestIDAFunction:
    """Tests for IDAFunction dataclass."""
    
    def test_creation(self):
        """Test creating IDAFunction."""
        func = IDAFunction(
            address=0x1000,
            name="main",
            end_address=0x1100,
            size=256,
        )
        
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.end_address == 0x1100
        assert func.size == 256
    
    def test_default_values(self):
        """Test default values."""
        func = IDAFunction(address=0x2000, name="test")
        
        assert func.end_address == 0
        assert func.size == 0
        assert func.is_thunk == False
        assert func.is_library == False
        assert func.calling_convention == ""
        assert func.return_type == ""
        assert func.arguments == []
        assert func.local_vars == []
    
    def test_with_metadata(self):
        """Test function with full metadata."""
        func = IDAFunction(
            address=0x3000,
            name="test_func",
            is_thunk=True,
            is_library=True,
            calling_convention="cdecl",
            return_type="int",
            arguments=[("int", "arg1"), ("char*", "arg2")],
            local_vars=[("int", "local1", -4), ("char*", "local2", -8)],
        )
        
        assert func.is_thunk
        assert func.is_library
        assert func.calling_convention == "cdecl"
        assert func.return_type == "int"
        assert len(func.arguments) == 2
        assert len(func.local_vars) == 2
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        func = IDAFunction(
            address=0x4000,
            name="func",
            end_address=0x4100,
        )
        
        data = func.to_dict()
        
        assert data["address"] == "0x4000"
        assert data["name"] == "func"
        assert data["end_address"] == "0x4100"
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "address": "0x5000",
            "name": "imported",
            "end_address": "0x5050",
            "size": 80,
            "is_thunk": True,
        }
        
        func = IDAFunction.from_dict(data)
        
        assert func.address == 0x5000
        assert func.name == "imported"
        assert func.end_address == 0x5050
        assert func.size == 80
        assert func.is_thunk
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = IDAFunction(
            address=0x6000,
            name="roundtrip",
            end_address=0x6100,
            size=256,
            is_thunk=False,
            calling_convention="stdcall",
            return_type="void",
        )
        
        data = original.to_dict()
        restored = IDAFunction.from_dict(data)
        
        assert restored.address == original.address
        assert restored.name == original.name
        assert restored.calling_convention == original.calling_convention


# =============================================================================
# IDAComment Tests
# =============================================================================

class TestIDAComment:
    """Tests for IDAComment dataclass."""
    
    def test_creation(self):
        """Test creating IDAComment."""
        comment = IDAComment(
            address=0x1000,
            text="This is a comment",
            comment_type=CommentType.REGULAR,
        )
        
        assert comment.address == 0x1000
        assert comment.text == "This is a comment"
        assert comment.comment_type == CommentType.REGULAR
    
    def test_default_type(self):
        """Test default comment type."""
        comment = IDAComment(address=0x2000, text="test")
        assert comment.comment_type == CommentType.REGULAR
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        comment = IDAComment(
            address=0x3000,
            text="Important",
            comment_type=CommentType.REPEATABLE,
        )
        
        data = comment.to_dict()
        
        assert data["address"] == "0x3000"
        assert data["text"] == "Important"
        assert data["type"] == "repeatable"
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "address": "0x4000",
            "text": "Function header",
            "type": "function",
        }
        
        comment = IDAComment.from_dict(data)
        
        assert comment.address == 0x4000
        assert comment.text == "Function header"
        assert comment.comment_type == CommentType.FUNCTION
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = IDAComment(
            address=0x5000,
            text="Test comment",
            comment_type=CommentType.ANTERIOR,
        )
        
        data = original.to_dict()
        restored = IDAComment.from_dict(data)
        
        assert restored.address == original.address
        assert restored.text == original.text
        assert restored.comment_type == original.comment_type


# =============================================================================
# IDABreakpoint Tests
# =============================================================================

class TestIDABreakpoint:
    """Tests for IDABreakpoint dataclass."""
    
    def test_creation(self):
        """Test creating IDABreakpoint."""
        bp = IDABreakpoint(
            address=0x1000,
            enabled=True,
            condition="eax == 0",
        )
        
        assert bp.address == 0x1000
        assert bp.enabled
        assert bp.condition == "eax == 0"
    
    def test_default_values(self):
        """Test default values."""
        bp = IDABreakpoint(address=0x2000)
        
        assert bp.enabled == True
        assert bp.condition == ""
        assert bp.hit_count == 0
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        bp = IDABreakpoint(
            address=0x3000,
            enabled=False,
            hit_count=5,
        )
        
        data = bp.to_dict()
        
        assert data["address"] == "0x3000"
        assert data["enabled"] == False
        assert data["hit_count"] == 5
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "address": "0x4000",
            "enabled": True,
            "condition": "ecx > 10",
            "hit_count": 3,
        }
        
        bp = IDABreakpoint.from_dict(data)
        
        assert bp.address == 0x4000
        assert bp.enabled
        assert bp.condition == "ecx > 10"
        assert bp.hit_count == 3
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = IDABreakpoint(
            address=0x5000,
            enabled=True,
            condition="test",
            hit_count=10,
        )
        
        data = original.to_dict()
        restored = IDABreakpoint.from_dict(data)
        
        assert restored.address == original.address
        assert restored.enabled == original.enabled
        assert restored.condition == original.condition
        assert restored.hit_count == original.hit_count


# =============================================================================
# IDASegment Tests
# =============================================================================

class TestIDASegment:
    """Tests for IDASegment dataclass."""
    
    def test_creation(self):
        """Test creating IDASegment."""
        seg = IDASegment(
            start=0x1000,
            end=0x5000,
            name=".text",
            permissions="r-x",
        )
        
        assert seg.start == 0x1000
        assert seg.end == 0x5000
        assert seg.name == ".text"
        assert seg.permissions == "r-x"
    
    def test_default_values(self):
        """Test default values."""
        seg = IDASegment(start=0x2000, end=0x3000, name="test")
        
        assert seg.permissions == "rwx"
        assert seg.segment_class == ""
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        seg = IDASegment(
            start=0x4000,
            end=0x8000,
            name=".data",
            permissions="rw-",
            segment_class="DATA",
        )
        
        data = seg.to_dict()
        
        assert data["start"] == "0x4000"
        assert data["end"] == "0x8000"
        assert data["name"] == ".data"
        assert data["permissions"] == "rw-"
        assert data["class"] == "DATA"
    
    def test_from_dict(self):
        """Test from_dict conversion."""
        data = {
            "start": "0x5000",
            "end": "0x6000",
            "name": ".bss",
            "permissions": "rw-",
            "class": "BSS",
        }
        
        seg = IDASegment.from_dict(data)
        
        assert seg.start == 0x5000
        assert seg.end == 0x6000
        assert seg.name == ".bss"
        assert seg.permissions == "rw-"
        assert seg.segment_class == "BSS"
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = IDASegment(
            start=0x7000,
            end=0x8000,
            name=".rodata",
            permissions="r--",
            segment_class="CONST",
        )
        
        data = original.to_dict()
        restored = IDASegment.from_dict(data)
        
        assert restored.start == original.start
        assert restored.end == original.end
        assert restored.name == original.name


# =============================================================================
# IDAProtocol Tests
# =============================================================================

class TestIDAProtocol:
    """Tests for IDAProtocol class."""
    
    def test_header_size(self):
        """Test header size constant."""
        assert IDAProtocol.HEADER_SIZE == 8
    
    def test_encode_message(self):
        """Test encoding a message."""
        payload = {"test": "data"}
        encoded = IDAProtocol.encode_message(MessageType.PING, payload)
        
        assert len(encoded) > IDAProtocol.HEADER_SIZE
        
        # Check header
        msg_type, length = struct.unpack('>II', encoded[:8])
        assert msg_type == MessageType.PING.value
        
        # Check payload
        payload_bytes = encoded[8:]
        assert len(payload_bytes) == length
        assert json.loads(payload_bytes) == payload
    
    def test_decode_header(self):
        """Test decoding message header."""
        # Create header: PING type, 10 bytes payload
        header = struct.pack('>II', MessageType.PING.value, 10)
        
        msg_type, length = IDAProtocol.decode_header(header)
        
        assert msg_type == MessageType.PING
        assert length == 10
    
    def test_decode_header_incomplete(self):
        """Test decoding incomplete header."""
        with pytest.raises(IDAProtocolError, match="Incomplete"):
            IDAProtocol.decode_header(b'\x00\x01')
    
    def test_decode_header_unknown_type(self):
        """Test decoding header with unknown message type."""
        header = struct.pack('>II', 0xFF, 10)
        
        with pytest.raises(IDAProtocolError, match="Unknown message type"):
            IDAProtocol.decode_header(header)
    
    def test_decode_payload(self):
        """Test decoding message payload."""
        payload = {"key": "value", "num": 42}
        payload_bytes = json.dumps(payload).encode('utf-8')
        
        decoded = IDAProtocol.decode_payload(payload_bytes)
        
        assert decoded == payload
    
    def test_decode_payload_invalid_json(self):
        """Test decoding invalid JSON payload."""
        with pytest.raises(IDAProtocolError, match="Invalid JSON"):
            IDAProtocol.decode_payload(b'not valid json')
    
    def test_encode_decode_roundtrip(self):
        """Test encode/decode roundtrip."""
        original = {"symbols": [{"name": "test", "addr": 0x1000}]}
        
        encoded = IDAProtocol.encode_message(MessageType.DATA, original)
        msg_type, length = IDAProtocol.decode_header(encoded[:8])
        decoded = IDAProtocol.decode_payload(encoded[8:])
        
        assert msg_type == MessageType.DATA
        assert decoded == original


# =============================================================================
# IDAEventHandler Tests
# =============================================================================

class TestIDAEventHandler:
    """Tests for IDAEventHandler class."""
    
    def test_creation(self):
        """Test creating event handler."""
        handler = IDAEventHandler()
        assert handler is not None
    
    def test_on_registers_callback(self):
        """Test registering a callback."""
        handler = IDAEventHandler()
        callback = Mock()
        
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        
        # Verify callback is registered
        assert callback in handler._handlers[MessageType.BREAKPOINT_HIT]
    
    def test_emit_calls_callback(self):
        """Test emit calls registered callback."""
        handler = IDAEventHandler()
        callback = Mock()
        
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        handler.emit(MessageType.BREAKPOINT_HIT, {"address": 0x1000})
        
        callback.assert_called_once_with({"address": 0x1000})
    
    def test_emit_calls_multiple_callbacks(self):
        """Test emit calls all registered callbacks."""
        handler = IDAEventHandler()
        callback1 = Mock()
        callback2 = Mock()
        
        handler.on(MessageType.MEMORY_CHANGED, callback1)
        handler.on(MessageType.MEMORY_CHANGED, callback2)
        
        handler.emit(MessageType.MEMORY_CHANGED, {"data": "test"})
        
        callback1.assert_called_once()
        callback2.assert_called_once()
    
    def test_off_removes_callback(self):
        """Test removing a callback."""
        handler = IDAEventHandler()
        callback = Mock()
        
        handler.on(MessageType.SYMBOL_CHANGED, callback)
        handler.off(MessageType.SYMBOL_CHANGED, callback)
        
        handler.emit(MessageType.SYMBOL_CHANGED, {})
        
        callback.assert_not_called()
    
    def test_off_nonexistent_callback(self):
        """Test removing callback that wasn't registered."""
        handler = IDAEventHandler()
        callback = Mock()
        
        # Should not raise
        handler.off(MessageType.SYMBOL_CHANGED, callback)
    
    def test_emit_handles_callback_exception(self):
        """Test emit handles callback exceptions gracefully."""
        handler = IDAEventHandler()
        
        def bad_callback(data):
            raise ValueError("Callback error")
        
        handler.on(MessageType.BREAKPOINT_HIT, bad_callback)
        
        # Should not raise, just log
        handler.emit(MessageType.BREAKPOINT_HIT, {})


# =============================================================================
# IDABridge Tests
# =============================================================================

class TestIDABridgeCreation:
    """Tests for IDABridge creation."""
    
    def test_creation(self):
        """Test creating IDABridge."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        assert bridge is not None
        assert bridge._emulator == emulator
        assert bridge._host == "localhost"
        assert bridge._port == IDABridge.DEFAULT_PORT
    
    def test_creation_with_host_port(self):
        """Test creating with custom host/port."""
        emulator = Mock()
        bridge = IDABridge(emulator, host="192.168.1.100", port=9999)
        
        assert bridge._host == "192.168.1.100"
        assert bridge._port == 9999
    
    def test_default_port(self):
        """Test default port constant."""
        assert IDABridge.DEFAULT_PORT == 13370
    
    def test_not_connected_initially(self):
        """Test not connected on creation."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        assert not bridge.connected
    
    def test_empty_caches(self):
        """Test caches are empty on creation."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        assert len(bridge._symbols) == 0
        assert len(bridge._functions) == 0
        assert len(bridge._comments) == 0
        assert len(bridge._breakpoints) == 0
        assert len(bridge._segments) == 0


class TestIDABridgeProperties:
    """Tests for IDABridge properties."""
    
    def test_connected_property(self):
        """Test connected property."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        assert bridge.connected == False
        bridge._connected = True
        assert bridge.connected == True
    
    def test_symbols_property(self):
        """Test symbols property returns copy."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        bridge._symbols[0x1000] = IDASymbol(0x1000, "test")
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        
        # Modifying returned dict shouldn't affect internal
        symbols[0x2000] = IDASymbol(0x2000, "test2")
        assert 0x2000 not in bridge._symbols
    
    def test_functions_property(self):
        """Test functions property returns copy."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        bridge._functions[0x1000] = IDAFunction(0x1000, "func")
        
        funcs = bridge.functions
        assert 0x1000 in funcs
    
    def test_comments_property(self):
        """Test comments property returns copy."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        bridge._comments[0x1000] = IDAComment(0x1000, "comment")
        
        comments = bridge.comments
        assert 0x1000 in comments
    
    def test_events_property(self):
        """Test events property."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        events = bridge.events
        assert isinstance(events, IDAEventHandler)


class TestIDABridgeSymbolManagement:
    """Tests for symbol management methods."""
    
    def test_get_symbol(self):
        """Test getting symbol by address."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        sym = IDASymbol(0x1000, "test")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol(0x1000)
        assert result == sym
    
    def test_get_symbol_not_found(self):
        """Test getting nonexistent symbol."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        result = bridge.get_symbol(0x9999)
        assert result is None
    
    def test_get_symbol_by_name(self):
        """Test getting symbol by name."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        sym = IDASymbol(0x1000, "my_func")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol_by_name("my_func")
        assert result == sym
    
    def test_get_symbol_by_name_not_found(self):
        """Test getting symbol by name that doesn't exist."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        result = bridge.get_symbol_by_name("nonexistent")
        assert result is None


class TestIDABridgeFunctionManagement:
    """Tests for function management methods."""
    
    def test_get_function_at(self):
        """Test getting function at exact address."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        func = IDAFunction(0x1000, "test")
        bridge._functions[0x1000] = func
        
        result = bridge.get_function_at(0x1000)
        assert result == func
    
    def test_get_function_at_not_found(self):
        """Test getting function at address that doesn't exist."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        result = bridge.get_function_at(0x9999)
        assert result is None
    
    def test_get_function_containing(self):
        """Test getting function containing address."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        func = IDAFunction(0x1000, "test", end_address=0x1100)
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x1050)
        assert result == func
    
    def test_get_function_containing_not_found(self):
        """Test getting function containing address outside any function."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        func = IDAFunction(0x1000, "test", end_address=0x1100)
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x2000)
        assert result is None


class TestIDABridgeCommentManagement:
    """Tests for comment management methods."""
    
    def test_get_comment(self):
        """Test getting comment at address."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        cmt = IDAComment(0x1000, "test comment")
        bridge._comments[0x1000] = cmt
        
        result = bridge.get_comment(0x1000)
        assert result == cmt
    
    def test_get_comment_not_found(self):
        """Test getting comment at address without comment."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        result = bridge.get_comment(0x9999)
        assert result is None


class TestIDABridgeBreakpointManagement:
    """Tests for breakpoint management methods."""
    
    def test_set_breakpoint(self):
        """Test setting breakpoint."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        bridge._connected = False
        
        result = bridge.set_breakpoint(0x1000)
        
        assert result == True
        assert 0x1000 in bridge._breakpoints
        emulator.set_breakpoint.assert_called_with(0x1000)
    
    def test_set_breakpoint_with_condition(self):
        """Test setting breakpoint with condition."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        bridge._connected = False
        
        bridge.set_breakpoint(0x2000, condition="eax == 0")
        
        bp = bridge._breakpoints[0x2000]
        assert bp.condition == "eax == 0"
    
    def test_remove_breakpoint(self):
        """Test removing breakpoint."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        bridge._connected = False
        
        bridge._breakpoints[0x1000] = IDABreakpoint(0x1000)
        
        result = bridge.remove_breakpoint(0x1000)
        
        assert result == True
        assert 0x1000 not in bridge._breakpoints
        emulator.remove_breakpoint.assert_called_with(0x1000)
    
    def test_get_breakpoints(self):
        """Test getting all breakpoints."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        bridge._breakpoints[0x1000] = IDABreakpoint(0x1000)
        bridge._breakpoints[0x2000] = IDABreakpoint(0x2000)
        
        bps = bridge.get_breakpoints()
        
        assert len(bps) == 2
        assert 0x1000 in bps
        assert 0x2000 in bps


class TestIDABridgeExportImport:
    """Tests for JSON export/import."""
    
    def test_export_to_json(self):
        """Test exporting to JSON file."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        # Add some data
        bridge._symbols[0x1000] = IDASymbol(0x1000, "sym1")
        bridge._functions[0x2000] = IDAFunction(0x2000, "func1")
        bridge._comments[0x3000] = IDAComment(0x3000, "comment")
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            path = Path(f.name)
        
        try:
            bridge.export_to_json(path)
            
            with open(path) as f:
                data = json.load(f)
            
            assert "symbols" in data
            assert "functions" in data
            assert "comments" in data
            assert len(data["symbols"]) == 1
            assert len(data["functions"]) == 1
        finally:
            path.unlink()
    
    def test_import_from_json(self):
        """Test importing from JSON file."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        data = {
            "symbols": [{"address": "0x1000", "name": "imported_sym", "size": 0, "type": "unknown"}],
            "functions": [{"address": "0x2000", "name": "imported_func", "end_address": "0x2100", "size": 0}],
            "comments": [],
            "segments": [],
            "breakpoints": [],
        }
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode='w') as f:
            json.dump(data, f)
            path = Path(f.name)
        
        try:
            bridge.import_from_json(path)
            
            assert 0x1000 in bridge._symbols
            assert bridge._symbols[0x1000].name == "imported_sym"
            assert 0x2000 in bridge._functions
            assert bridge._functions[0x2000].name == "imported_func"
        finally:
            path.unlink()
    
    def test_import_clears_existing(self):
        """Test import clears existing data."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        
        # Add existing data
        bridge._symbols[0x9999] = IDASymbol(0x9999, "old")
        
        data = {
            "symbols": [{"address": "0x1000", "name": "new", "size": 0, "type": "unknown"}],
            "functions": [],
            "comments": [],
            "segments": [],
        }
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode='w') as f:
            json.dump(data, f)
            path = Path(f.name)
        
        try:
            bridge.import_from_json(path)
            
            assert 0x9999 not in bridge._symbols
            assert 0x1000 in bridge._symbols
        finally:
            path.unlink()


class TestIDABridgeRepr:
    """Tests for string representation."""
    
    def test_repr_disconnected(self):
        """Test repr when disconnected."""
        emulator = Mock()
        bridge = IDABridge(emulator, host="localhost", port=13370)
        
        repr_str = repr(bridge)
        
        assert "IDABridge" in repr_str
        assert "localhost:13370" in repr_str
        assert "disconnected" in repr_str
    
    def test_repr_connected(self):
        """Test repr when connected."""
        emulator = Mock()
        bridge = IDABridge(emulator)
        bridge._connected = True
        
        repr_str = repr(bridge)
        
        assert "connected" in repr_str


# =============================================================================
# Factory Function Tests
# =============================================================================

class TestCreateIDABridge:
    """Tests for create_ida_bridge factory function."""
    
    def test_creates_bridge(self):
        """Test factory creates bridge."""
        emulator = Mock()
        bridge = create_ida_bridge(emulator)
        
        assert isinstance(bridge, IDABridge)
    
    def test_with_host_port(self):
        """Test factory with host and port."""
        emulator = Mock()
        bridge = create_ida_bridge(emulator, host="10.0.0.1", port=5555)
        
        assert bridge._host == "10.0.0.1"
        assert bridge._port == 5555
    
    def test_auto_connect_false(self):
        """Test factory with auto_connect=False."""
        emulator = Mock()
        bridge = create_ida_bridge(emulator, auto_connect=False)
        
        assert not bridge.connected
