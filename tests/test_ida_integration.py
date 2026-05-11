"""
Comprehensive tests for pyunidbg.integrations.ida module.
Tests IDA Pro bridge integration with dataclasses and protocol.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
import struct
import json


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock emulator."""
    emulator = MagicMock()
    emulator.add_symbol = MagicMock()
    emulator.add_breakpoint = MagicMock()
    return emulator


# ==================== Exception Tests ====================

class TestExceptions:
    def test_ida_connection_error(self):
        from pyunidbg.integrations.ida import IDAConnectionError
        err = IDAConnectionError("test error")
        assert str(err) == "test error"
        assert isinstance(err, Exception)

    def test_ida_protocol_error(self):
        from pyunidbg.integrations.ida import IDAProtocolError
        err = IDAProtocolError("protocol error")
        assert str(err) == "protocol error"
        assert isinstance(err, Exception)

    def test_ida_timeout_error(self):
        from pyunidbg.integrations.ida import IDATimeoutError
        err = IDATimeoutError("timeout")
        assert str(err) == "timeout"
        assert isinstance(err, Exception)


# ==================== Enum Tests ====================

class TestMessageType:
    def test_request_types(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.PING.value == 0x01
        assert MessageType.GET_SYMBOLS.value == 0x02
        assert MessageType.GET_FUNCTIONS.value == 0x03
        assert MessageType.GET_SEGMENTS.value == 0x04
        assert MessageType.GET_COMMENTS.value == 0x05
        assert MessageType.GET_MEMORY.value == 0x06
        assert MessageType.GET_REGISTERS.value == 0x07

    def test_command_types(self):
        from pyunidbg.integrations.ida import MessageType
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
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.OK.value == 0x80
        assert MessageType.ERROR.value == 0x81
        assert MessageType.DATA.value == 0x82

    def test_event_types(self):
        from pyunidbg.integrations.ida import MessageType
        assert MessageType.BREAKPOINT_HIT.value == 0x90
        assert MessageType.MEMORY_CHANGED.value == 0x91
        assert MessageType.SYMBOL_CHANGED.value == 0x92


class TestSymbolType:
    def test_all_symbol_types(self):
        from pyunidbg.integrations.ida import SymbolType
        assert SymbolType.FUNCTION.value == "function"
        assert SymbolType.DATA.value == "data"
        assert SymbolType.CODE.value == "code"
        assert SymbolType.IMPORT.value == "import"
        assert SymbolType.EXPORT.value == "export"
        assert SymbolType.STRING.value == "string"
        assert SymbolType.UNKNOWN.value == "unknown"


class TestCommentType:
    def test_all_comment_types(self):
        from pyunidbg.integrations.ida import CommentType
        assert CommentType.REGULAR.value == "regular"
        assert CommentType.REPEATABLE.value == "repeatable"
        assert CommentType.ANTERIOR.value == "anterior"
        assert CommentType.POSTERIOR.value == "posterior"
        assert CommentType.FUNCTION.value == "function"


# ==================== IDASymbol Tests ====================

class TestIDASymbol:
    def test_creation_basic(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        sym = IDASymbol(address=0x1000, name="test_func")
        assert sym.address == 0x1000
        assert sym.name == "test_func"
        assert sym.size == 0
        assert sym.symbol_type == SymbolType.UNKNOWN
        assert sym.library is None

    def test_creation_with_all_fields(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        sym = IDASymbol(
            address=0x2000,
            name="imported_func",
            size=64,
            symbol_type=SymbolType.IMPORT,
            library="libc.so"
        )
        assert sym.address == 0x2000
        assert sym.name == "imported_func"
        assert sym.size == 64
        assert sym.symbol_type == SymbolType.IMPORT
        assert sym.library == "libc.so"

    def test_to_dict(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        sym = IDASymbol(
            address=0x3000,
            name="my_func",
            size=32,
            symbol_type=SymbolType.FUNCTION,
            library="app.so"
        )
        d = sym.to_dict()
        assert d["address"] == "0x3000"
        assert d["name"] == "my_func"
        assert d["size"] == 32
        assert d["type"] == "function"
        assert d["library"] == "app.so"

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        data = {
            "address": "0x4000",
            "name": "test",
            "size": 10,
            "type": "data",
            "library": None
        }
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0x4000
        assert sym.name == "test"
        assert sym.size == 10
        assert sym.symbol_type == SymbolType.DATA
        assert sym.library is None

    def test_from_dict_int_address(self):
        from pyunidbg.integrations.ida import IDASymbol
        data = {"address": 0x5000, "name": "func"}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 0x5000

    def test_from_dict_decimal_string(self):
        from pyunidbg.integrations.ida import IDASymbol
        data = {"address": "1000", "name": "func"}
        sym = IDASymbol.from_dict(data)
        assert sym.address == 1000


# ==================== IDAFunction Tests ====================

class TestIDAFunction:
    def test_creation_basic(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction(address=0x1000, name="main")
        assert func.address == 0x1000
        assert func.name == "main"
        assert func.end_address == 0
        assert func.size == 0
        assert func.is_thunk == False
        assert func.is_library == False
        assert func.calling_convention == ""
        assert func.return_type == ""
        assert func.arguments == []
        assert func.local_vars == []

    def test_creation_with_all_fields(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction(
            address=0x1000,
            name="process_data",
            end_address=0x1100,
            size=256,
            is_thunk=True,
            is_library=True,
            calling_convention="cdecl",
            return_type="int",
            arguments=[("int", "arg1"), ("char*", "arg2")],
            local_vars=[("int", "local1", -4), ("char", "local2", -8)]
        )
        assert func.address == 0x1000
        assert func.name == "process_data"
        assert func.end_address == 0x1100
        assert func.size == 256
        assert func.is_thunk == True
        assert func.is_library == True
        assert func.calling_convention == "cdecl"
        assert func.return_type == "int"
        assert len(func.arguments) == 2
        assert len(func.local_vars) == 2

    def test_to_dict(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction(address=0x1000, name="test", end_address=0x1100)
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test"
        assert d["end_address"] == "0x1100"
        assert d["is_thunk"] == False
        assert d["is_library"] == False

    def test_from_dict_basic(self):
        from pyunidbg.integrations.ida import IDAFunction
        data = {
            "address": "0x2000",
            "name": "func",
            "end_address": "0x2100",
            "size": 256,
            "is_thunk": True,
            "is_library": False
        }
        func = IDAFunction.from_dict(data)
        assert func.address == 0x2000
        assert func.name == "func"
        assert func.end_address == 0x2100
        assert func.size == 256
        assert func.is_thunk == True

    def test_from_dict_int_addresses(self):
        from pyunidbg.integrations.ida import IDAFunction
        data = {"address": 0x3000, "name": "f", "end_address": 0x3100}
        func = IDAFunction.from_dict(data)
        assert func.address == 0x3000
        assert func.end_address == 0x3100


# ==================== IDAComment Tests ====================

class TestIDAComment:
    def test_creation_basic(self):
        from pyunidbg.integrations.ida import IDAComment, CommentType
        comment = IDAComment(address=0x1000, text="This is a comment")
        assert comment.address == 0x1000
        assert comment.text == "This is a comment"
        assert comment.comment_type == CommentType.REGULAR

    def test_creation_with_type(self):
        from pyunidbg.integrations.ida import IDAComment, CommentType
        comment = IDAComment(
            address=0x2000,
            text="Function comment",
            comment_type=CommentType.FUNCTION
        )
        assert comment.comment_type == CommentType.FUNCTION

    def test_to_dict(self):
        from pyunidbg.integrations.ida import IDAComment, CommentType
        comment = IDAComment(
            address=0x3000,
            text="Repeat",
            comment_type=CommentType.REPEATABLE
        )
        d = comment.to_dict()
        assert d["address"] == "0x3000"
        assert d["text"] == "Repeat"
        assert d["type"] == "repeatable"

    def test_from_dict(self):
        from pyunidbg.integrations.ida import IDAComment, CommentType
        data = {
            "address": "0x4000",
            "text": "Anterior comment",
            "type": "anterior"
        }
        comment = IDAComment.from_dict(data)
        assert comment.address == 0x4000
        assert comment.text == "Anterior comment"
        assert comment.comment_type == CommentType.ANTERIOR


# ==================== IDABreakpoint Tests ====================

class TestIDABreakpoint:
    def test_creation_basic(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.enabled == True
        assert bp.condition == ""
        assert bp.hit_count == 0

    def test_creation_with_fields(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint(
            address=0x2000,
            enabled=False,
            condition="x == 5",
            hit_count=10
        )
        assert bp.address == 0x2000
        assert bp.enabled == False
        assert bp.condition == "x == 5"
        assert bp.hit_count == 10

    def test_to_dict(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint(address=0x3000, condition="flag")
        d = bp.to_dict()
        assert d["address"] == "0x3000"
        assert d["enabled"] == True
        assert d["condition"] == "flag"
        assert d["hit_count"] == 0

    def test_from_dict(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        data = {
            "address": "0x5000",
            "enabled": False,
            "condition": "i > 10",
            "hit_count": 5
        }
        bp = IDABreakpoint.from_dict(data)
        assert bp.address == 0x5000
        assert bp.enabled == False
        assert bp.condition == "i > 10"
        assert bp.hit_count == 5


# ==================== IDASegment Tests ====================

class TestIDASegment:
    def test_creation_basic(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment(start=0x1000, end=0x2000, name=".text")
        assert seg.start == 0x1000
        assert seg.end == 0x2000
        assert seg.name == ".text"
        assert seg.permissions == "rwx"
        assert seg.segment_class == ""

    def test_creation_with_fields(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment(
            start=0x3000,
            end=0x4000,
            name=".data",
            permissions="rw-",
            segment_class="DATA"
        )
        assert seg.permissions == "rw-"
        assert seg.segment_class == "DATA"

    def test_to_dict(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment(
            start=0x5000,
            end=0x6000,
            name=".rodata",
            permissions="r--"
        )
        d = seg.to_dict()
        assert d["start"] == "0x5000"
        assert d["end"] == "0x6000"
        assert d["name"] == ".rodata"
        assert d["permissions"] == "r--"

    def test_from_dict(self):
        from pyunidbg.integrations.ida import IDASegment
        data = {
            "start": "0x7000",
            "end": "0x8000",
            "name": ".bss",
            "permissions": "rw-",
            "class": "BSS"
        }
        seg = IDASegment.from_dict(data)
        assert seg.start == 0x7000
        assert seg.end == 0x8000
        assert seg.name == ".bss"
        assert seg.segment_class == "BSS"

    def test_from_dict_int_addresses(self):
        from pyunidbg.integrations.ida import IDASegment
        data = {"start": 0x1000, "end": 0x2000, "name": "seg"}
        seg = IDASegment.from_dict(data)
        assert seg.start == 0x1000
        assert seg.end == 0x2000


# ==================== IDAProtocol Tests ====================

class TestIDAProtocol:
    def test_header_size(self):
        from pyunidbg.integrations.ida import IDAProtocol
        assert IDAProtocol.HEADER_SIZE == 8

    def test_magic(self):
        from pyunidbg.integrations.ida import IDAProtocol
        assert IDAProtocol.MAGIC == b'IDBR'

    def test_version(self):
        from pyunidbg.integrations.ida import IDAProtocol
        assert IDAProtocol.VERSION == 1

    def test_encode_message(self):
        from pyunidbg.integrations.ida import IDAProtocol, MessageType
        payload = {"key": "value"}
        message = IDAProtocol.encode_message(MessageType.PING, payload)
        
        # First 4 bytes: message type
        msg_type, length = struct.unpack('>II', message[:8])
        assert msg_type == MessageType.PING.value
        
        # Payload should be JSON
        payload_bytes = message[8:]
        assert len(payload_bytes) == length
        assert json.loads(payload_bytes) == payload

    def test_decode_header(self):
        from pyunidbg.integrations.ida import IDAProtocol, MessageType
        header = struct.pack('>II', MessageType.OK.value, 100)
        msg_type, length = IDAProtocol.decode_header(header)
        assert msg_type == MessageType.OK
        assert length == 100

    def test_decode_header_incomplete(self):
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        with pytest.raises(IDAProtocolError, match="Incomplete header"):
            IDAProtocol.decode_header(b'\x00\x01\x02')

    def test_decode_header_unknown_type(self):
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        header = struct.pack('>II', 0xFF, 0)
        with pytest.raises(IDAProtocolError, match="Unknown message type"):
            IDAProtocol.decode_header(header)

    def test_decode_payload(self):
        from pyunidbg.integrations.ida import IDAProtocol
        payload_bytes = b'{"status": "ok", "data": [1, 2, 3]}'
        payload = IDAProtocol.decode_payload(payload_bytes)
        assert payload["status"] == "ok"
        assert payload["data"] == [1, 2, 3]

    def test_decode_payload_invalid_json(self):
        from pyunidbg.integrations.ida import IDAProtocol, IDAProtocolError
        with pytest.raises(IDAProtocolError, match="Invalid JSON"):
            IDAProtocol.decode_payload(b'{invalid json}')


# ==================== IDAEventHandler Tests ====================

class TestIDAEventHandler:
    def test_on_and_emit(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        
        received = []
        def callback(data):
            received.append(data)
        
        handler.on(MessageType.BREAKPOINT_HIT, callback)
        handler.emit(MessageType.BREAKPOINT_HIT, {"address": 0x1000})
        
        assert len(received) == 1
        assert received[0]["address"] == 0x1000

    def test_off(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        
        received = []
        def callback(data):
            received.append(data)
        
        handler.on(MessageType.MEMORY_CHANGED, callback)
        handler.emit(MessageType.MEMORY_CHANGED, {"data": "test"})
        assert len(received) == 1
        
        handler.off(MessageType.MEMORY_CHANGED, callback)
        handler.emit(MessageType.MEMORY_CHANGED, {"data": "test2"})
        assert len(received) == 1  # No new event

    def test_multiple_handlers(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        
        results = []
        handler.on(MessageType.SYMBOL_CHANGED, lambda d: results.append("a"))
        handler.on(MessageType.SYMBOL_CHANGED, lambda d: results.append("b"))
        
        handler.emit(MessageType.SYMBOL_CHANGED, {})
        assert results == ["a", "b"]

    def test_handler_exception(self):
        from pyunidbg.integrations.ida import IDAEventHandler, MessageType
        handler = IDAEventHandler()
        
        def bad_handler(data):
            raise ValueError("error")
        
        handler.on(MessageType.BREAKPOINT_HIT, bad_handler)
        # Should not raise
        handler.emit(MessageType.BREAKPOINT_HIT, {})


# ==================== IDABridge Tests ====================

class TestIDABridgeCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        assert bridge._host == "localhost"
        assert bridge._port == 13370
        assert bridge._auto_sync == False
        assert bridge._connected == False

    def test_creation_custom_host_port(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator, host="192.168.1.1", port=9999)
        assert bridge._host == "192.168.1.1"
        assert bridge._port == 9999

    def test_default_port(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        assert IDABridge.DEFAULT_PORT == 13370


class TestIDABridgeProperties:
    def test_connected_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        assert bridge.connected == False
        
        bridge._connected = True
        assert bridge.connected == True

    def test_symbols_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDASymbol
        bridge = IDABridge(mock_emulator)
        
        sym = IDASymbol(address=0x1000, name="test")
        bridge._symbols[0x1000] = sym
        
        symbols = bridge.symbols
        assert 0x1000 in symbols
        assert symbols[0x1000].name == "test"

    def test_functions_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAFunction
        bridge = IDABridge(mock_emulator)
        
        func = IDAFunction(address=0x2000, name="main")
        bridge._functions[0x2000] = func
        
        functions = bridge.functions
        assert 0x2000 in functions

    def test_comments_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAComment
        bridge = IDABridge(mock_emulator)
        
        comment = IDAComment(address=0x3000, text="test comment")
        bridge._comments[0x3000] = comment
        
        comments = bridge.comments
        assert 0x3000 in comments

    def test_events_property(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAEventHandler
        bridge = IDABridge(mock_emulator)
        assert isinstance(bridge.events, IDAEventHandler)


class TestIDABridgeSymbols:
    def test_get_symbol(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDASymbol
        bridge = IDABridge(mock_emulator)
        
        sym = IDASymbol(address=0x1000, name="test_sym")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol(0x1000)
        assert result is not None
        assert result.name == "test_sym"

    def test_get_symbol_not_found(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        
        result = bridge.get_symbol(0x9999)
        assert result is None

    def test_get_symbol_by_name(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDASymbol
        bridge = IDABridge(mock_emulator)
        
        sym = IDASymbol(address=0x1000, name="unique_name")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol_by_name("unique_name")
        assert result is not None
        assert result.address == 0x1000

    def test_get_symbol_by_name_not_found(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDASymbol
        bridge = IDABridge(mock_emulator)
        
        sym = IDASymbol(address=0x1000, name="other")
        bridge._symbols[0x1000] = sym
        
        result = bridge.get_symbol_by_name("nonexistent")
        assert result is None


class TestIDABridgeFunctions:
    def test_get_function_at(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAFunction
        bridge = IDABridge(mock_emulator)
        
        func = IDAFunction(address=0x1000, name="main")
        bridge._functions[0x1000] = func
        
        result = bridge.get_function_at(0x1000)
        assert result is not None
        assert result.name == "main"

    def test_get_function_containing(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAFunction
        bridge = IDABridge(mock_emulator)
        
        func = IDAFunction(address=0x1000, name="main", end_address=0x1100)
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x1050)  # Inside the function
        assert result is not None
        assert result.name == "main"

    def test_get_function_not_found(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge, IDAFunction
        bridge = IDABridge(mock_emulator)
        
        func = IDAFunction(address=0x1000, name="main", end_address=0x1100)
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x2000)  # Outside
        assert result is None


class TestIDABridgeCleanup:
    def test_cleanup(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge._cleanup()
        mock_socket.close.assert_called_once()
        assert bridge._socket is None

    def test_disconnect(self, mock_emulator):
        from pyunidbg.integrations.ida import IDABridge
        bridge = IDABridge(mock_emulator)
        bridge._connected = True
        
        bridge.disconnect()
        assert bridge._connected == False
        assert bridge._running == False


# ==================== create_ida_bridge Tests ====================

class TestCreateIDABridge:
    def test_function_exists(self):
        from pyunidbg.integrations.ida import create_ida_bridge
        assert callable(create_ida_bridge)


# ==================== Module Exports ====================

class TestModuleExports:
    def test_all_exports(self):
        from pyunidbg.integrations import ida
        exports = [
            "IDABridge",
            "IDASymbol",
            "IDAFunction",
            "IDAComment",
            "IDABreakpoint",
            "IDASegment",
            "IDAConnectionError",
            "IDAProtocolError",
            "create_ida_bridge",
        ]
        for export in exports:
            assert hasattr(ida, export), f"Missing export: {export}"


# ==================== Additional Edge Cases ====================

class TestIDASymbolEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ida import IDASymbol
        sym = IDASymbol.from_dict({})
        assert sym.address == 0
        assert sym.name == ""

    def test_from_dict_missing_type(self):
        from pyunidbg.integrations.ida import IDASymbol, SymbolType
        sym = IDASymbol.from_dict({"address": 0x1000, "name": "x"})
        assert sym.symbol_type == SymbolType.UNKNOWN


class TestIDAFunctionEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ida import IDAFunction
        func = IDAFunction.from_dict({})
        assert func.address == 0
        assert func.name == ""

    def test_from_dict_with_arguments(self):
        from pyunidbg.integrations.ida import IDAFunction
        data = {
            "address": 0x1000,
            "name": "func",
            "arguments": [("int", "x"), ("char*", "y")],
            "local_vars": [("int", "i", -4)]
        }
        func = IDAFunction.from_dict(data)
        assert len(func.arguments) == 2
        assert len(func.local_vars) == 1


class TestIDACommentEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ida import IDAComment, CommentType
        comment = IDAComment.from_dict({})
        assert comment.address == 0
        assert comment.text == ""
        assert comment.comment_type == CommentType.REGULAR


class TestIDABreakpointEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint.from_dict({})
        assert bp.address == 0
        assert bp.enabled == True

    def test_from_dict_decimal_string_address(self):
        from pyunidbg.integrations.ida import IDABreakpoint
        bp = IDABreakpoint.from_dict({"address": "4096"})
        assert bp.address == 4096


class TestIDASegmentEdgeCases:
    def test_from_dict_empty(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment.from_dict({})
        assert seg.start == 0
        assert seg.end == 0
        assert seg.name == ""

    def test_from_dict_decimal_string_addresses(self):
        from pyunidbg.integrations.ida import IDASegment
        seg = IDASegment.from_dict({"start": "4096", "end": "8192", "name": "x"})
        assert seg.start == 4096
        assert seg.end == 8192
