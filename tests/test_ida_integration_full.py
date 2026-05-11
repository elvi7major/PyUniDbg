"""Comprehensive tests for IDA Pro integration."""

import pytest
import json
import struct
from unittest.mock import MagicMock, patch
from pathlib import Path


class TestIDAExceptions:
    """Tests for IDA exceptions."""
    
    def test_ida_connection_error(self):
        from pyunidbg.integrations.ida import IDAConnectionError
        err = IDAConnectionError("connection failed")
        assert str(err) == "connection failed"
    
    def test_ida_protocol_error(self):
        from pyunidbg.integrations.ida import IDAProtocolError
        err = IDAProtocolError("protocol failed")
        assert str(err) == "protocol failed"
    
    def test_ida_timeout_error(self):
        from pyunidbg.integrations.ida import IDATimeoutError
        err = IDATimeoutError("timeout")
        assert str(err) == "timeout"


class TestIDAMessageType:
    """Tests for IDA MessageType enum."""
    
    def test_ping(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.PING.value == 0x01
    
    def test_get_symbols(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.GET_SYMBOLS.value == 0x02
    
    def test_get_functions(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.GET_FUNCTIONS.value == 0x03
    
    def test_ok_response(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.OK.value == 0x80
    
    def test_error_response(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.ERROR.value == 0x81
    
    def test_breakpoint_hit(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.BREAKPOINT_HIT.value == 0x90


class TestIDASymbolType:
    """Tests for IDA SymbolType enum."""
    
    def test_function(self):
        from pyunidbg.integrations.ida import SymbolType
        assert SymbolType.FUNCTION.value == "function"
    
    def test_data(self):
        from pyunidbg.integrations.ida import SymbolType
        assert SymbolType.DATA.value == "data"
    
    def test_import(self):
        from pyunidbg.integrations.ida import SymbolType
        assert SymbolType.IMPORT.value == "import"
    
    def test_export(self):
        from pyunidbg.integrations.ida import SymbolType
        assert SymbolType.EXPORT.value == "export"


class TestIDACommentType:
    """Tests for IDA CommentType enum."""
    
    def test_regular(self):
        from pyunidbg.integrations.ida import CommentType
        assert CommentType.REGULAR.value == "regular"
    
    def test_repeatable(self):
        from pyunidbg.integrations.ida import CommentType
        assert CommentType.REPEATABLE.value == "repeatable"
    
    def test_function(self):
        from pyunidbg.integrations.ida import CommentType
        assert CommentType.FUNCTION.value == "function"


class TestIDASymbol:
    """Tests for IDASymbol dataclass."""
    
    def test_symbol_creation(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        sym = IDASymbol(address=0x1000, name="test")
        assert sym.address == 0x1000
        assert sym.name == "test"
        assert sym.size == 0
        assert sym.symbol_type == SymbolType.UNKNOWN
        assert sym.library is None
    
    def test_symbol_with_all_fields(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        sym = IDASymbol(
            address=0x2000,
            name="func",
            size=64,
            symbol_type=SymbolType.FUNCTION,
            library="libc.so"
        )
        assert sym.size == 64
        assert sym.symbol_type == SymbolType.FUNCTION
        assert sym.library == "libc.so"
    
    def test_symbol_to_dict(self):
        from pyunidbg.integrations.ida import IDASymbol
        sym = IDASymbol(address=0x1000, name="test")
        d = sym.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
    
    def test_symbol_from_dict(self):
        from pyunidbg.integrations.ida import IDASymbol
        data = {
            "address": "0x1000",
            "name": "test",
            "size": 32,
            "type": "function",
            "library": "lib.so"
        }
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0x1000
        assert sym.size == 32
    
    def test_symbol_from_dict_int_address(self):
        from pyunidbg.integrations.ida import IDASymbol
        data = {"address": 4096, "name": "test"}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 4096


class TestIDAFunction:
    """Tests for IDAFunction dataclass."""
    
    def test_function_creation(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.end_address == 0
        assert func.is_thunk is False
    
    def test_function_with_all_fields(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction(
            address=0x1000,
            name="main",
            end_address=0x1100,
            size=256,
            is_thunk=True,
            is_library=True,
            calling_convention="cdecl",
            return_type="int",
            arguments=[("int", "argc"), ("char**", "argv")],
            local_vars=[("int", "i", -4)]
        )
        assert func.end_address == 0x1100
        assert func.is_thunk is True
        assert len(func.arguments) == 2
    
    def test_function_to_dict(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction(address=0x1000, name="test", end_address=0x1010)
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["end_address"] == "0x1010"
    
    def test_function_from_dict(self):
        from pyunidbg.integrations.ida import IDAFunction
        data = {
            "address": "0x1000",
            "name": "func",
            "end_address": "0x1100",
            "is_thunk": True
        }
        func = IDAFunction.from_dict(data)
        assert func.address == 0x1000
        assert func.end_address == 0x1100
        assert func.is_thunk is True


class TestIDAComment:
    """Tests for IDAComment dataclass."""
    
    def test_comment_creation(self):
        from pyunidbg.integrations.ida import IDAComment, CommentType
        comment = IDAComment(address=0x1000, text="test comment")
        assert comment.address == 0x1000
        assert comment.text == "test comment"
        assert comment.comment_type == CommentType.REGULAR
    
    def test_comment_to_dict(self):
        from pyunidbg.integrations.ida import IDAComment
        comment = IDAComment(address=0x1000, text="test")
        d = comment.to_dict()
        assert d["address"] == "0x1000"
        assert d["text"] == "test"
    
    def test_comment_from_dict(self):
        from pyunidbg.integrations.ida import IDAComment
        data = {"address": "0x1000", "text": "comment", "type": "repeatable"}
        comment = IDAComment.from_dict(data)
        assert comment.address == 0x1000


class TestIDABreakpoint:
    """Tests for IDABreakpoint dataclass."""
    
    def test_breakpoint_creation(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.enabled is True
        assert bp.condition == ""
    
    def test_breakpoint_with_condition(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint(address=0x1000, enabled=False, condition="x == 0")
        assert bp.enabled is False
        assert bp.condition == "x == 0"
    
    def test_breakpoint_to_dict(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint(address=0x1000, hit_count=5)
        d = bp.to_dict()
        assert d["address"] == "0x1000"
        assert d["hit_count"] == 5
    
    def test_breakpoint_from_dict(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        data = {"address": "0x1000", "enabled": False, "hit_count": 10}
        bp = IDABreakpoint.from_dict(data)
        assert bp.address == 0x1000
        assert bp.enabled is False
        assert bp.hit_count == 10


class TestIDASegment:
    """Tests for IDASegment dataclass."""
    
    def test_segment_creation(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment(start=0x1000, end=0x2000, name=".text")
        assert seg.start == 0x1000
        assert seg.end == 0x2000
        assert seg.name == ".text"
        assert seg.permissions == "rwx"
    
    def test_segment_to_dict(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment(start=0x1000, end=0x2000, name=".text", segment_class="CODE")
        d = seg.to_dict()
        assert d["start"] == "0x1000"
        assert d["end"] == "0x2000"
        assert d["class"] == "CODE"
    
    def test_segment_from_dict(self):
        from pyunidbg.integrations.ida import IDASegment
        data = {"start": "0x1000", "end": "0x2000", "name": ".data", "permissions": "rw-"}
        seg = IDASegment.from_dict(data)
        assert seg.start == 0x1000
        assert seg.end == 0x2000
        assert seg.permissions == "rw-"


class TestIDAProtocol:
    """Tests for IDAProtocol class."""
    
    def test_encode_message(self):
        from pyunidbg.integrations.ida import IDAProtocol, MessageType
        data = IDAProtocol.encode_message(MessageType.PING, {})
        assert len(data) >= 8
        # Check header
        msg_type, length = struct.unpack('>II', data[:8])
        assert msg_type == MessageType.PING.value
    
    def test_decode_header(self):
        from pyunidbg.integrations.ida import IDAProtocol, MessageType
        header = struct.pack('>II', MessageType.OK.value, 100)
        msg_type, length = IDAProtocol.decode_header(header)
        assert msg_type == MessageType.OK
        assert length == 100
    
    def test_decode_header_incomplete(self):
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        with pytest.raises(IDAProtocolError):
            IDAProtocol.decode_header(b'\x00\x01')
    
    def test_decode_header_unknown_type(self):
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        header = struct.pack('>II', 0xFF, 100)
        with pytest.raises(IDAProtocolError):
            IDAProtocol.decode_header(header)
    
    def test_decode_payload(self):
        from pyunidbg.integrations.ida import IDAProtocol
        payload = b'{"key": "value"}'
        result = IDAProtocol.decode_payload(payload)
        assert result == {"key": "value"}
    
    def test_decode_payload_invalid(self):
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        with pytest.raises(IDAProtocolError):
            IDAProtocol.decode_payload(b'invalid json')


class TestIDAEventHandler:
    """Tests for IDAEventHandler class."""
    
    def test_event_handler_creation(self):
        from pyunidbg.integrations.ida import IDAEventHandler
        handler = IDAEventHandler()
        assert handler._handlers is not None
    
    def test_register_handler(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        callback = MagicMock()
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        assert callback in handler._handlers[MessageType.BREAKPOINT_HIT]
    
    def test_unregister_handler(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        callback = MagicMock()
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        handler.off(MessageType.BREAKPOINT_HIT, callback)
        assert callback not in handler._handlers[MessageType.BREAKPOINT_HIT]
    
    def test_emit_event(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        callback = MagicMock()
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        handler.emit(MessageType.BREAKPOINT_HIT, {"address": 0x1000})
        callback.assert_called_once_with({"address": 0x1000})
    
    def test_emit_event_with_exception(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        callback = MagicMock(side_effect=Exception("test"))
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        # Should not raise
        handler.emit(MessageType.BREAKPOINT_HIT, {})


class TestIDABridge:
    """Tests for IDABridge class."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        return emu
    
    def test_bridge_creation(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        assert bridge._emulator == mock_emulator
        assert bridge._host == "localhost"
        assert bridge._port == 13370
        assert not bridge._connected
    
    def test_bridge_with_custom_host_port(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999
    
    def test_connected_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        assert bridge.connected is False
        bridge._connected = True
        assert bridge.connected is True
    
    def test_symbols_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDASymbol
        bridge = IDABridge(mock_emulator)
        bridge._symbols[0x1000] = IDASymbol(0x1000, "test")
        syms = bridge.symbols
        assert 0x1000 in syms
    
    def test_functions_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAFunction
        bridge = IDABridge(mock_emulator)
        bridge._functions[0x1000] = IDAFunction(0x1000, "main")
        funcs = bridge.functions
        assert 0x1000 in funcs
    
    def test_comments_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAComment
        bridge = IDABridge(mock_emulator)
        bridge._comments[0x1000] = IDAComment(0x1000, "test")
        comments = bridge.comments
        assert 0x1000 in comments
    
    def test_events_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAEventHandler
        bridge = IDABridge(mock_emulator)
        assert isinstance(bridge.events, IDAEventHandler)


class TestCreateIDABridge:
    """Tests for create_ida_bridge factory function."""
    
    def test_factory_exists(self):
        from pyunidbg.integrations.ida import create_ida_bridge
        assert callable(create_ida_bridge)


class TestModuleExports:
    """Tests for module exports."""
    
    def test_all_exports(self):
        from pyunidbg.integrations import ida
        assert hasattr(ida, 'IDABridge')
        assert hasattr(ida, 'IDASymbol')
        assert hasattr(ida, 'IDAFunction')
        assert hasattr(ida, 'IDAComment')
        assert hasattr(ida, 'IDABreakpoint')
        assert hasattr(ida, 'IDASegment')
        assert hasattr(ida, 'IDAConnectionError')
        assert hasattr(ida, 'IDAProtocolError')
        assert hasattr(ida, 'create_ida_bridge')
