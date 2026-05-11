"""
Tests to achieve 100% coverage for binja.py.

This module tests the network/socket code paths that are harder to test.
"""

import pytest
import json
import struct
import socket
from unittest.mock import MagicMock, patch
from pathlib import Path

from pyunidbg.integrations.binja import (
    BinaryNinjaBridge,
    BNSymbol,
    BNFunction,
    BNType,
    BNBasicBlock,
    BNConnectionError,
    BNProtocolError,
    MessageType,
    SymbolType,
    create_binja_bridge,
)


class TestBinaryNinjaBridgeConnect:
    """Test connect method with mocked sockets."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.add_symbol = MagicMock()
        return emu
    
    def test_connect_already_connected(self, mock_emulator):
        """Test connect when already connected returns True."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        
        result = bridge.connect()
        assert result is True
    
    def test_connect_success(self, mock_emulator):
        """Test successful connection."""
        bridge = BinaryNinjaBridge(mock_emulator)
        
        mock_sock = MagicMock()
        
        # Mock ping response
        ping_response = json.dumps({"status": "ok"}).encode()
        ping_length = struct.pack('>I', len(ping_response))
        
        # Mock binary info response
        info_response = json.dumps({
            "status": "ok",
            "data": {
                "name": "test.bin",
                "architecture": "arm",
                "platform": "linux-armv7",
                "start_address": "0x10000",
                "entry_point": "0x10000",
                "size": 0x10000,
            }
        }).encode()
        info_length = struct.pack('>I', len(info_response))
        
        mock_sock.recv.side_effect = [
            ping_length, ping_response,
            info_length, info_response,
        ]
        
        with patch('socket.socket', return_value=mock_sock):
            result = bridge.connect()
        
        assert result is True
        assert bridge._connected is True
    
    def test_connect_ping_failed(self, mock_emulator):
        """Test connect when ping fails."""
        bridge = BinaryNinjaBridge(mock_emulator)
        
        mock_sock = MagicMock()
        response = json.dumps({"status": "error"}).encode()
        length = struct.pack('>I', len(response))
        mock_sock.recv.side_effect = [length, response]
        
        with patch('socket.socket', return_value=mock_sock):
            with pytest.raises(BNConnectionError, match="Failed to ping"):
                bridge.connect()
    
    def test_connect_socket_error(self, mock_emulator):
        """Test connect when socket error occurs."""
        bridge = BinaryNinjaBridge(mock_emulator)
        
        mock_sock = MagicMock()
        mock_sock.connect.side_effect = socket.error("Connection refused")
        
        with patch('socket.socket', return_value=mock_sock):
            with pytest.raises(BNConnectionError, match="Connection refused"):
                bridge.connect()
    
    def test_disconnect(self, mock_emulator):
        """Test disconnect method."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        bridge.disconnect()
        
        assert bridge._connected is False
        mock_sock.close.assert_called_once()


class TestBinaryNinjaBridgeSendRequest:
    """Test _send_request with full socket mocking."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_send_request_success(self, mock_emulator):
        """Test successful request/response."""
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        response = json.dumps({"status": "ok", "data": {"test": 123}}).encode()
        length = struct.pack('>I', len(response))
        mock_sock.recv.side_effect = [length, response]
        
        result = bridge._send_request(MessageType.PING, {})
        
        assert result["status"] == "ok"
        mock_sock.sendall.assert_called_once()
    
    def test_send_request_not_connected(self, mock_emulator):
        """Test send request when not connected."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._socket = None
        
        with pytest.raises(BNConnectionError, match="Not connected"):
            bridge._send_request(MessageType.PING, {})
    
    def test_send_request_connection_closed(self, mock_emulator):
        """Test when connection closed during receive."""
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        mock_sock.recv.return_value = b''
        
        with pytest.raises(BNProtocolError, match="Connection closed"):
            bridge._send_request(MessageType.PING, {})
    
    def test_send_request_incomplete_response(self, mock_emulator):
        """Test incomplete response."""
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        length = struct.pack('>I', 100)
        mock_sock.recv.side_effect = [length, b'', b'']
        
        with pytest.raises(BNProtocolError, match="Incomplete response"):
            bridge._send_request(MessageType.PING, {})


class TestBinaryNinjaBridgeRecvExact:
    """Test _recv_exact method."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_recv_exact_single_chunk(self, mock_emulator):
        """Test receiving all data in one chunk."""
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        mock_sock.recv.return_value = b'hello'
        
        result = bridge._recv_exact(5)
        assert result == b'hello'
    
    def test_recv_exact_multiple_chunks(self, mock_emulator):
        """Test receiving data in multiple chunks."""
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        mock_sock.recv.side_effect = [b'hel', b'lo']
        
        result = bridge._recv_exact(5)
        assert result == b'hello'
    
    def test_recv_exact_connection_closed(self, mock_emulator):
        """Test when connection closed mid-receive."""
        bridge = BinaryNinjaBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        mock_sock.recv.side_effect = [b'hel', b'']
        
        result = bridge._recv_exact(5)
        assert result is None


class TestBinaryNinjaBridgeImport:
    """Test import methods that make network calls."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_import_symbols_with_refresh(self, bridge_with_socket):
        """Test import_symbols with refresh=True."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "symbols": [
                    {"address": "0x1000", "name": "main", "type": "function"},
                    {"address": "0x2000", "name": "helper", "type": "function"},
                ]
            }
        })
        
        result = bridge_with_socket.import_symbols(refresh=True)
        
        assert 0x1000 in result
        assert result[0x1000].name == "main"
    
    def test_import_functions_with_refresh(self, bridge_with_socket):
        """Test import_functions with refresh=True."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "functions": [
                    {
                        "address": "0x3000",
                        "name": "calc",
                        "return_type": "int",
                        "parameters": [],
                        "size": 100,
                    },
                ]
            }
        })
        
        result = bridge_with_socket.import_functions(refresh=True)
        
        assert 0x3000 in result
        assert result[0x3000].name == "calc"
    
    def test_import_types_with_refresh(self, bridge_with_socket):
        """Test import_types with refresh=True."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "types": [
                    {"name": "MyStruct", "size": 16, "type_class": "struct"},
                ]
            }
        })
        
        result = bridge_with_socket.import_types(refresh=True)
        
        assert "MyStruct" in result


class TestBinaryNinjaBridgeCommands:
    """Test command methods."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_set_symbol_success(self, bridge_with_socket):
        """Test set_symbol success."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.set_symbol(0x1000, "my_symbol")
        
        assert result is True
        assert 0x1000 in bridge_with_socket._symbols
    
    def test_set_symbol_failure(self, bridge_with_socket):
        """Test set_symbol failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.set_symbol(0x1000, "my_symbol")
        
        assert result is False
    
    def test_set_comment_success(self, bridge_with_socket):
        """Test set_comment success."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.set_comment(0x1000, "This is a comment")
        
        assert result is True
    
    def test_set_comment_failure(self, bridge_with_socket):
        """Test set_comment failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.set_comment(0x1000, "Comment")
        
        assert result is False
    
    def test_create_function_success(self, bridge_with_socket):
        """Test create_function success."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.create_function(0x2000)
        
        assert result is True
    
    def test_create_function_failure(self, bridge_with_socket):
        """Test create_function failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.create_function(0x2000)
        
        assert result is False
    
    def test_highlight_address(self, bridge_with_socket):
        """Test highlight address."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.highlight(0x3000, color="red")
        
        assert result is True


class TestBinaryNinjaBridgeIL:
    """Test IL query methods."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_get_llil_success(self, bridge_with_socket):
        """Test get_llil success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "il": ["LLIL_SET_REG r0 = 0x1000", "LLIL_CALL 0x2000"]
            }
        })
        
        result = bridge_with_socket.get_llil(0x1000)
        
        assert len(result) == 2
    
    def test_get_llil_failure(self, bridge_with_socket):
        """Test get_llil failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_llil(0x1000)
        
        assert result == []
    
    def test_get_mlil_success(self, bridge_with_socket):
        """Test get_mlil success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "il": ["r0 = 0x1000", "call(0x2000)"]
            }
        })
        
        result = bridge_with_socket.get_mlil(0x1000)
        
        assert len(result) == 2
    
    def test_get_mlil_failure(self, bridge_with_socket):
        """Test get_mlil failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_mlil(0x1000)
        
        assert result == []
    
    def test_get_hlil_success(self, bridge_with_socket):
        """Test get_hlil success - returns string."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "il": ["int32_t var_0 = 0x1000", "func_2000()"]
            }
        })
        
        result = bridge_with_socket.get_hlil(0x1000)
        
        # get_hlil returns joined string
        assert isinstance(result, str)
        assert "var_0" in result
    
    def test_get_hlil_failure(self, bridge_with_socket):
        """Test get_hlil failure - returns empty string."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_hlil(0x1000)
        
        assert result == ""


class TestBinaryNinjaBridgeBasicBlocks:
    """Test basic block query methods."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_get_basic_blocks_success(self, bridge_with_socket):
        """Test get_basic_blocks success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "basic_blocks": [
                    {"start": "0x1000", "end": "0x1010", "successors": ["0x1010", "0x1020"]},
                ]
            }
        })
        
        result = bridge_with_socket.get_basic_blocks(0x1000)
        
        assert len(result) >= 1
    
    def test_get_basic_blocks_failure(self, bridge_with_socket):
        """Test get_basic_blocks failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_basic_blocks(0x1000)
        
        assert result == []


class TestBinaryNinjaBridgeMemory:
    """Test memory read methods."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_read_memory_success(self, bridge_with_socket):
        """Test read_memory success."""
        data = b'\x00\x01\x02\x03'
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {"bytes": data.hex()}
        })
        
        result = bridge_with_socket.read_memory(0x1000, 4)
        
        assert result == data
    
    def test_read_memory_failure(self, bridge_with_socket):
        """Test read_memory failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.read_memory(0x1000, 4)
        
        assert result is None


class TestBinaryNinjaBridgeXRefs:
    """Test cross-reference methods."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_get_xrefs_to_success(self, bridge_with_socket):
        """Test get_xrefs_to success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "xrefs": [
                    {"address": "0x1000", "type": "code"},
                    {"address": "0x2000", "type": "data"},
                ]
            }
        })
        
        result = bridge_with_socket.get_xrefs_to(0x3000)
        
        assert len(result) == 2
        assert result[0][0] == 0x1000
    
    def test_get_xrefs_to_failure(self, bridge_with_socket):
        """Test get_xrefs_to failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_xrefs_to(0x3000)
        
        assert result == []
    
    def test_get_xrefs_from_success(self, bridge_with_socket):
        """Test get_xrefs_from success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "xrefs": [
                    {"address": "0x4000", "type": "code"},
                ]
            }
        })
        
        result = bridge_with_socket.get_xrefs_from(0x3000)
        
        assert len(result) == 1
    
    def test_get_xrefs_from_failure(self, bridge_with_socket):
        """Test get_xrefs_from failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_xrefs_from(0x3000)
        
        assert result == []


class TestBinaryNinjaBridgeJsonExportImport:
    """Test export_to_json and import_from_json."""
    
    @pytest.fixture
    def bridge(self):
        emu = MagicMock()
        return BinaryNinjaBridge(emu)
    
    def test_export_to_json(self, bridge, tmp_path):
        """Test exporting data to JSON."""
        bridge._symbols[0x1000] = BNSymbol(address=0x1000, name="test_sym")
        bridge._functions[0x2000] = BNFunction(address=0x2000, name="test_func")
        bridge._types["int"] = BNType(name="int", width=4)
        
        output_path = tmp_path / "binja_data.json"
        bridge.export_to_json(output_path)
        
        assert output_path.exists()
        with open(output_path) as f:
            data = json.load(f)
        
        assert "symbols" in data
        assert "functions" in data
        assert "types" in data
    
    def test_import_from_json(self, bridge, tmp_path):
        """Test importing data from JSON."""
        test_data = {
            "binary_info": {"name": "test.bin", "architecture": "arm"},
            "symbols": [{"address": "0x1000", "name": "imported_sym", "type": "function"}],
            "functions": [{"address": "0x2000", "name": "imported_func"}],
            "types": [{"name": "MyType", "size": 8}],
        }
        
        input_path = tmp_path / "binja_import.json"
        with open(input_path, 'w') as f:
            json.dump(test_data, f)
        
        bridge.import_from_json(input_path)
        
        assert 0x1000 in bridge._symbols
        assert 0x2000 in bridge._functions
        assert "MyType" in bridge._types


class TestBinaryNinjaBridgeContextManager:
    """Test context manager methods."""
    
    def test_enter_exit(self):
        """Test __enter__ and __exit__."""
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        
        bridge.connect = MagicMock(return_value=True)
        bridge.disconnect = MagicMock()
        
        with bridge as b:
            assert b is bridge
            bridge.connect.assert_called_once()
        
        bridge.disconnect.assert_called_once()
    
    def test_repr_disconnected(self):
        """Test __repr__ when disconnected."""
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        
        rep = repr(bridge)
        
        assert "disconnected" in rep
    
    def test_repr_connected(self):
        """Test __repr__ when connected."""
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._connected = True
        
        rep = repr(bridge)
        
        assert "connected" in rep


class TestBinaryNinjaBridgeCleanup:
    """Test cleanup and edge cases."""
    
    def test_cleanup_with_socket(self):
        """Test _cleanup with existing socket."""
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        bridge._cleanup()
        
        mock_sock.close.assert_called_once()
        assert bridge._socket is None
    
    def test_cleanup_socket_close_error(self):
        """Test _cleanup when socket.close raises."""
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        mock_sock = MagicMock()
        mock_sock.close.side_effect = Exception("Close error")
        bridge._socket = mock_sock
        
        bridge._cleanup()
        assert bridge._socket is None
    
    def test_cleanup_no_socket(self):
        """Test _cleanup with no socket."""
        emu = MagicMock()
        bridge = BinaryNinjaBridge(emu)
        bridge._socket = None
        
        bridge._cleanup()


class TestCreateBinjaBridgeFactory:
    """Test create_binja_bridge factory function."""
    
    def test_create_binja_bridge_default(self):
        """Test factory with defaults."""
        emu = MagicMock()
        
        bridge = create_binja_bridge(emu)
        
        assert isinstance(bridge, BinaryNinjaBridge)
    
    def test_create_binja_bridge_custom_port(self):
        """Test factory with custom port."""
        emu = MagicMock()
        
        bridge = create_binja_bridge(emu, port=9999)
        
        assert bridge._port == 9999
    
    def test_create_binja_bridge_with_auto_connect(self):
        """Test create_binja_bridge with auto_connect=True."""
        emu = MagicMock()
        
        with patch.object(BinaryNinjaBridge, 'connect') as mock_connect:
            mock_connect.return_value = True
            bridge = create_binja_bridge(emu, auto_connect=True)
        
        mock_connect.assert_called_once()


class TestBNDataClasses:
    """Test BN dataclass methods."""
    
    def test_bn_symbol_from_dict(self):
        """Test BNSymbol.from_dict."""
        data = {"address": "0x1000", "name": "sym", "type": "function"}
        sym = BNSymbol.from_dict(data)
        
        assert sym.address == 0x1000
        assert sym.name == "sym"
    
    def test_bn_function_from_dict(self):
        """Test BNFunction.from_dict."""
        data = {
            "address": "0x2000",
            "name": "func",
            "return_type": "int",
            "parameters": [{"name": "x", "type": "int"}],
            "size": 100,
        }
        func = BNFunction.from_dict(data)
        
        assert func.address == 0x2000
        assert func.name == "func"
    
    def test_bn_type_from_dict(self):
        """Test BNType.from_dict."""
        data = {"name": "MyStruct", "width": 16, "type_class": "struct"}
        t = BNType.from_dict(data)
        
        assert t.name == "MyStruct"
        assert t.width == 16
    
    def test_bn_basic_block_from_dict(self):
        """Test BNBasicBlock.from_dict."""
        data = {
            "start": "0x1000",
            "end": "0x1020",
            "successors": ["0x1020", "0x2000"],
        }
        bb = BNBasicBlock.from_dict(data)
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020


class TestBinaryNinjaBridgeDirectAPI:
    """Test direct API paths."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        """Create a mock BinaryView."""
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_direct_api_connect(self, mock_emulator, mock_bv):
        """Test connect with direct API (bv provided)."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.connect()
        
        assert result is True
        assert bridge._use_direct_api is True
    
    def test_set_symbol_direct_api(self, mock_emulator, mock_bv):
        """Test set_symbol with direct API."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        mock_bv.symbol_at.return_value = MagicMock(__class__=MagicMock())
        
        result = bridge.set_symbol(0x1000, "test_sym")
        
        assert result is True
        assert 0x1000 in bridge._symbols
    
    def test_set_symbol_direct_api_no_bv(self, mock_emulator):
        """Test set_symbol with direct API but no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge.set_symbol(0x1000, "test_sym")
        
        assert result is False
    
    def test_set_comment_direct_api(self, mock_emulator, mock_bv):
        """Test set_comment with direct API."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.set_comment(0x1000, "My comment")
        
        assert result is True
        mock_bv.set_comment_at.assert_called_once()
    
    def test_set_comment_direct_api_no_bv(self, mock_emulator):
        """Test set_comment with direct API but no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge.set_comment(0x1000, "My comment")
        
        assert result is False
    
    def test_create_function_direct_api(self, mock_emulator, mock_bv):
        """Test create_function with direct API."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.create_function(0x2000)
        
        assert result is True
        mock_bv.create_user_function.assert_called_once()
    
    def test_create_function_direct_api_no_bv(self, mock_emulator):
        """Test create_function with direct API but no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge.create_function(0x2000)
        
        assert result is False
    
    def test_highlight_direct_api(self, mock_emulator, mock_bv):
        """Test highlight with direct API - returns False (requires UI)."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.highlight(0x3000, color="red")
        
        # Direct API highlight requires UI context, always returns False
        assert result is False
    
    def test_highlight_direct_api_no_bv(self, mock_emulator):
        """Test highlight with direct API but no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge.highlight(0x3000)
        
        assert result is False
    
    def test_get_il_direct_no_bv(self, mock_emulator):
        """Test _get_il_direct with no bv."""
        from pyunidbg.integrations.binja import ILType
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._get_il_direct(0x1000, ILType.LLIL)
        
        assert result == []
    
    def test_get_basic_blocks_direct_no_bv(self, mock_emulator):
        """Test _get_basic_blocks_direct with no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._get_basic_blocks_direct(0x1000)
        
        assert result == []
    
    def test_get_xrefs_to_direct_no_bv(self, mock_emulator):
        """Test _get_xrefs_to_direct with no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._get_xrefs_to_direct(0x1000)
        
        assert result == []
    
    def test_get_xrefs_from_direct_no_bv(self, mock_emulator):
        """Test _get_xrefs_from_direct with no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._get_xrefs_from_direct(0x1000)
        
        assert result == []
    
    def test_read_memory_direct(self, mock_emulator, mock_bv):
        """Test read_memory with direct API."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        mock_bv.read.return_value = b'\x00\x01\x02\x03'
        
        result = bridge.read_memory(0x1000, 4)
        
        assert result == b'\x00\x01\x02\x03'
    
    def test_read_memory_direct_no_bv(self, mock_emulator):
        """Test read_memory with direct API but no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge.read_memory(0x1000, 4)
        
        assert result is None


class TestBinaryNinjaBridgeImportDirect:
    """Test import methods with direct API."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        bv.symbols = {}
        bv.functions = []
        bv.types = {}
        return bv
    
    def test_import_symbols_direct_no_bv(self, mock_emulator):
        """Test _import_symbols_direct with no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._import_symbols_direct()
        
        assert result == {}
    
    def test_import_functions_direct_no_bv(self, mock_emulator):
        """Test _import_functions_direct with no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._import_functions_direct()
        
        assert result == {}
    
    def test_import_types_direct_no_bv(self, mock_emulator):
        """Test _import_types_direct with no bv."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._use_direct_api = True
        bridge._bv = None
        
        result = bridge._import_types_direct()
        
        assert result == {}


class TestBinaryNinjaBridgeDirectIL:
    """Test IL access with direct API."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_get_il_direct_llil(self, mock_emulator, mock_bv):
        """Test _get_il_direct with LLIL."""
        from pyunidbg.integrations.binja import ILType
        
        # Create mock function with LLIL
        mock_func = MagicMock()
        mock_instr = MagicMock()
        mock_instr.__str__ = MagicMock(return_value="mov eax, 0")
        mock_func.low_level_il = MagicMock()
        mock_func.low_level_il.instructions = [mock_instr]
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.LLIL)
        
        assert len(result) == 1
    
    def test_get_il_direct_mlil(self, mock_emulator, mock_bv):
        """Test _get_il_direct with MLIL."""
        from pyunidbg.integrations.binja import ILType
        
        # Create mock function with MLIL
        mock_func = MagicMock()
        mock_instr = MagicMock()
        mock_instr.__str__ = MagicMock(return_value="eax = 0")
        mock_func.medium_level_il = MagicMock()
        mock_func.medium_level_il.instructions = [mock_instr]
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.MLIL)
        
        assert len(result) == 1
    
    def test_get_il_direct_hlil(self, mock_emulator, mock_bv):
        """Test _get_il_direct with HLIL."""
        from pyunidbg.integrations.binja import ILType
        
        # Create mock function with HLIL
        mock_func = MagicMock()
        mock_line = MagicMock()
        mock_line.__str__ = MagicMock(return_value="return 0;")
        mock_func.high_level_il = MagicMock()
        mock_func.high_level_il.root = MagicMock()
        mock_func.high_level_il.root.lines = [mock_line]
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.HLIL)
        
        assert len(result) == 1
    
    def test_get_il_direct_no_functions(self, mock_emulator, mock_bv):
        """Test _get_il_direct with no functions at address."""
        from pyunidbg.integrations.binja import ILType
        
        mock_bv.get_functions_containing.return_value = []
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.LLIL)
        
        assert result == []
    
    def test_get_il_direct_llil_none(self, mock_emulator, mock_bv):
        """Test _get_il_direct with LLIL but no LLIL available."""
        from pyunidbg.integrations.binja import ILType
        
        mock_func = MagicMock()
        mock_func.low_level_il = None
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.LLIL)
        
        assert result == []
    
    def test_get_il_direct_mlil_none(self, mock_emulator, mock_bv):
        """Test _get_il_direct with MLIL but no MLIL available."""
        from pyunidbg.integrations.binja import ILType
        
        mock_func = MagicMock()
        mock_func.medium_level_il = None
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.MLIL)
        
        assert result == []
    
    def test_get_il_direct_hlil_none(self, mock_emulator, mock_bv):
        """Test _get_il_direct with HLIL but no HLIL available."""
        from pyunidbg.integrations.binja import ILType
        
        mock_func = MagicMock()
        mock_func.high_level_il = None
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_il_direct(0x1000, ILType.HLIL)
        
        assert result == []


class TestBinaryNinjaBridgeDirectXRefs:
    """Test xrefs with direct API."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_get_xrefs_to_direct_with_refs(self, mock_emulator, mock_bv):
        """Test _get_xrefs_to_direct with xrefs."""
        mock_code_ref = MagicMock()
        mock_code_ref.address = 0x1000
        mock_bv.get_code_refs.return_value = [mock_code_ref]
        mock_bv.get_data_refs.return_value = [0x2000]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_xrefs_to_direct(0x3000)
        
        assert len(result) == 2
        assert (0x1000, "code") in result
        assert (0x2000, "data") in result
    
    def test_get_xrefs_from_direct_with_refs(self, mock_emulator, mock_bv):
        """Test _get_xrefs_from_direct with xrefs."""
        mock_bv.get_code_refs_from.return_value = [0x4000]
        mock_bv.get_data_refs_from.return_value = [0x5000]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_xrefs_from_direct(0x3000)
        
        assert len(result) == 2
        assert (0x4000, "code") in result
        assert (0x5000, "data") in result


class TestBinaryNinjaBridgeDirectBasicBlocks:
    """Test basic blocks with direct API."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_get_basic_blocks_direct_with_blocks(self, mock_emulator, mock_bv):
        """Test _get_basic_blocks_direct with blocks."""
        mock_bb = MagicMock()
        mock_bb.start = 0x1000
        mock_bb.end = 0x1010
        mock_bb.index = 0
        mock_edge = MagicMock()
        mock_edge.source = MagicMock()
        mock_edge.source.start = 0x900
        mock_edge.target = MagicMock()
        mock_edge.target.start = 0x1010
        mock_bb.incoming_edges = [mock_edge]
        mock_bb.outgoing_edges = [mock_edge]
        
        mock_func = MagicMock()
        mock_func.basic_blocks = [mock_bb]
        mock_bv.get_functions_containing.return_value = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_basic_blocks_direct(0x1000)
        
        assert len(result) == 1
        assert result[0].start == 0x1000
        assert result[0].end == 0x1010
    
    def test_get_basic_blocks_direct_no_functions(self, mock_emulator, mock_bv):
        """Test _get_basic_blocks_direct with no functions."""
        mock_bv.get_functions_containing.return_value = []
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._get_basic_blocks_direct(0x1000)
        
        assert result == []


class TestBinaryNinjaBridgeDirectTypes:
    """Test type import with direct API."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_import_types_direct_with_types(self, mock_emulator, mock_bv):
        """Test _import_types_direct with types."""
        mock_type = MagicMock()
        mock_type.type_class = MagicMock()
        mock_type.type_class.name = "struct"
        mock_type.width = 8
        mock_type.alignment = 4
        mock_type.signed = False
        mock_type.const = False
        mock_bv.types = {"my_struct": mock_type}
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._import_types_direct()
        
        assert "my_struct" in result
        assert result["my_struct"].width == 8


class TestBinaryNinjaBridgeFullSync:
    """Test full_sync method."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        bv.symbols = {}
        bv.functions = []
        bv.types = {}
        return bv
    
    def test_full_sync_success(self, mock_emulator, mock_bv):
        """Test full_sync success."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.full_sync()
        
        assert result is True
    
    def test_full_sync_failure(self, mock_emulator, mock_bv):
        """Test full_sync failure."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        # Make import_symbols raise an exception
        bridge.import_symbols = MagicMock(side_effect=Exception("sync error"))
        
        result = bridge.full_sync()
        
        assert result is False


class TestBinaryNinjaBridgeGoto:
    """Test goto method."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_goto_direct_api(self, mock_emulator, mock_bv):
        """Test goto with direct API - returns False (requires UI)."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge.goto(0x1000)
        
        # Direct API goto requires UI context, always returns False
        assert result is False


class TestBinaryNinjaBridgeRepr:
    """Test __repr__ method."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_repr_direct_api(self, mock_emulator, mock_bv):
        """Test __repr__ with direct API."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        bridge.connect()  # This sets _binary_info
        
        repr_str = repr(bridge)
        
        assert "direct" in repr_str
        assert "test.bin" in repr_str
    
    def test_repr_direct_api_no_binary_info(self, mock_emulator, mock_bv):
        """Test __repr__ with direct API but no binary info."""
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        bridge._use_direct_api = True
        bridge._binary_info = None
        
        repr_str = repr(bridge)
        
        assert "direct" in repr_str
        assert "unknown" in repr_str
    
    def test_repr_rpc_connected(self, mock_emulator):
        """Test __repr__ with RPC connected."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        
        repr_str = repr(bridge)
        
        assert "connected" in repr_str
    
    def test_repr_rpc_disconnected(self, mock_emulator):
        """Test __repr__ with RPC disconnected."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = False
        
        repr_str = repr(bridge)
        
        assert "disconnected" in repr_str


class TestBNBasicBlockParsing:
    """Test BNBasicBlock.from_dict parsing."""
    
    def test_from_dict_hex_addresses(self):
        """Test from_dict with hex string addresses."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        data = {
            "start": "0x1000",
            "end": "0x1020",
            "index": 0,
            "incoming": ["0x900"],
            "outgoing": ["0x1020"],
            "is_exit": False,
        }
        
        bb = BNBasicBlock.from_dict(data)
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.incoming_edges == [0x900]
        assert bb.outgoing_edges == [0x1020]
    
    def test_from_dict_decimal_string_addresses(self):
        """Test from_dict with decimal string addresses (line 190 branch)."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        # Without 0x prefix - exercises line 190: int(val)
        data = {
            "start": "4096",  # Decimal string without 0x
            "end": "4128",
            "index": 0,
            "incoming": ["2304"],
            "outgoing": ["4128"],
            "is_exit": False,
        }
        
        bb = BNBasicBlock.from_dict(data)
        
        assert bb.start == 4096
        assert bb.end == 4128
        assert bb.incoming_edges == [2304]
        assert bb.outgoing_edges == [4128]
    
    def test_from_dict_int_addresses(self):
        """Test from_dict with integer addresses."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        data = {
            "start": 0x1000,
            "end": 0x1020,
            "index": 0,
            "incoming": [0x900],
            "outgoing": [0x1020],
            "is_exit": True,
        }
        
        bb = BNBasicBlock.from_dict(data)
        
        assert bb.start == 0x1000
        assert bb.end == 0x1020
        assert bb.is_exit is True


class TestBNFunctionParsing:
    """Test BNFunction.from_dict parsing."""
    
    def test_from_dict_with_symbol(self):
        """Test from_dict with symbol data."""
        from pyunidbg.integrations.binja import BNFunction
        
        data = {
            "address": "0x1000",
            "name": "my_func",
            "symbol": {
                "address": "0x1000",
                "name": "my_func",
                "full_name": "my_func",
                "type": "FUNCTION",
            },
            "return_type": "int",
            "calling_convention": "cdecl",
            "parameters": [],
            "basic_blocks": [],
        }
        
        func = BNFunction.from_dict(data)
        
        assert func.address == 0x1000
        assert func.name == "my_func"
        assert func.symbol is not None
        assert func.symbol.name == "my_func"
    
    def test_from_dict_decimal_string_address(self):
        """Test from_dict with decimal string address (line 248)."""
        from pyunidbg.integrations.binja import BNFunction
        
        data = {
            "address": "4096",  # Decimal string without 0x
            "name": "my_func",
            "return_type": "void",
        }
        
        func = BNFunction.from_dict(data)
        
        assert func.address == 4096
    
    def test_from_dict_with_basic_blocks(self):
        """Test from_dict with basic blocks."""
        from pyunidbg.integrations.binja import BNFunction
        
        data = {
            "address": 0x2000,
            "name": "complex_func",
            "basic_blocks": [
                {"start": 0x2000, "end": 0x2010, "index": 0},
                {"start": 0x2010, "end": 0x2020, "index": 1},
            ],
        }
        
        func = BNFunction.from_dict(data)
        
        assert len(func.basic_blocks) == 2


class TestBinaryInfoParsing:
    """Test BinaryInfo.from_dict parsing."""
    
    def test_from_dict_hex_addresses(self):
        """Test from_dict with hex addresses."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        data = {
            "filename": "test.bin",
            "arch": "arm",
            "platform": "linux-armv7",
            "start": "0x10000",
            "end": "0x20000",
            "entry_point": "0x10000",
            "executable": True,
        }
        
        info = BinaryInfo.from_dict(data)
        
        assert info.filename == "test.bin"
        assert info.start == 0x10000
        assert info.end == 0x20000
    
    def test_from_dict_decimal_string_addresses(self):
        """Test from_dict with decimal string addresses."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        data = {
            "filename": "test.bin",
            "start": "65536",  # Decimal without 0x
            "end": "131072",
            "entry_point": "65536",
        }
        
        info = BinaryInfo.from_dict(data)
        
        assert info.start == 65536
        assert info.end == 131072
    
    def test_from_dict_none_values(self):
        """Test from_dict with None values."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        data = {
            "filename": "test.bin",
            "start": None,
            "end": None,
            "entry_point": None,
        }
        
        info = BinaryInfo.from_dict(data)
        
        assert info.start == 0
        assert info.end == 0
        assert info.entry_point == 0


class TestImportSymbolsDirect:
    """Test _import_symbols_direct with actual symbols."""
    
    @pytest.fixture
    def mock_emulator(self):
        emulator = MagicMock()
        return emulator
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_import_symbols_direct_with_symbols(self, mock_emulator, mock_bv):
        """Test _import_symbols_direct with symbols."""
        from pyunidbg.integrations.binja import SymbolType
        
        # Create mock symbol
        mock_sym = MagicMock()
        mock_sym.address = 0x1000
        mock_sym.short_name = "my_sym"
        mock_sym.full_name = "my_sym"
        mock_sym.type = MagicMock()
        mock_sym.type.name = "FunctionSymbol"  # Matches SymbolType.FUNCTION value
        mock_sym.ordinal = 1
        mock_sym.namespace = None
        mock_bv.get_symbols.return_value = [mock_sym]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._import_symbols_direct()
        
        assert 0x1000 in result
        assert result[0x1000].name == "my_sym"
        mock_emulator.add_symbol.assert_called()
    
    def test_import_symbols_direct_with_namespace(self, mock_emulator, mock_bv):
        """Test _import_symbols_direct with namespaced symbol."""
        # Create mock symbol with namespace
        mock_sym = MagicMock()
        mock_sym.address = 0x2000
        mock_sym.short_name = "ns_sym"
        mock_sym.full_name = "my_namespace::ns_sym"
        mock_sym.type = MagicMock()
        mock_sym.type.name = "DataSymbol"  # Matches SymbolType.DATA value
        mock_sym.ordinal = 0
        mock_sym.namespace = "my_namespace"
        mock_bv.get_symbols.return_value = [mock_sym]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._import_symbols_direct()
        
        assert 0x2000 in result
        assert result[0x2000].namespace == "my_namespace"
    
    def test_import_symbols_direct_no_type_name(self, mock_emulator, mock_bv):
        """Test _import_symbols_direct with symbol type without name attribute."""
        # Create mock symbol with type that doesn't have name
        mock_sym = MagicMock(spec=['address', 'short_name', 'full_name', 'type', 'ordinal', 'namespace'])
        mock_sym.address = 0x3000
        mock_sym.short_name = "no_type_sym"
        mock_sym.full_name = "no_type_sym"
        mock_sym.type = MagicMock(spec=[])  # No 'name' attribute
        mock_sym.ordinal = 0
        mock_sym.namespace = None
        mock_bv.get_symbols.return_value = [mock_sym]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._import_symbols_direct()
        
        assert 0x3000 in result
        # Should default to DATA type
        from pyunidbg.integrations.binja import SymbolType
        assert result[0x3000].symbol_type == SymbolType.DATA


class TestImportFunctionsDirect:
    """Test _import_functions_direct with actual functions."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        return bv
    
    def test_import_functions_direct_with_functions(self, mock_emulator, mock_bv):
        """Test _import_functions_direct with full function data."""
        # Create mock parameter var
        mock_param = MagicMock()
        mock_param.type = MagicMock()
        mock_param.type.__str__ = MagicMock(return_value="int")
        mock_param.name = "arg1"
        
        # Create mock basic block
        mock_bb = MagicMock()
        mock_bb.start = 0x3000
        mock_bb.end = 0x3010
        mock_bb.index = 0
        mock_edge = MagicMock()
        mock_edge.source = MagicMock()
        mock_edge.source.start = 0x2000
        mock_edge.target = MagicMock()
        mock_edge.target.start = 0x3010
        mock_bb.incoming_edges = [mock_edge]
        mock_bb.outgoing_edges = [mock_edge]
        
        # Create mock function
        mock_func = MagicMock()
        mock_func.start = 0x3000
        mock_func.name = "test_func"
        mock_func.return_type = MagicMock()
        mock_func.return_type.__str__ = MagicMock(return_value="int")
        mock_func.calling_convention = MagicMock()
        mock_func.calling_convention.name = "cdecl"
        mock_func.parameter_vars = [mock_param]
        mock_func.is_thunk = False
        mock_func.is_pure = True
        mock_func.basic_blocks = [mock_bb]
        mock_bv.functions = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._import_functions_direct()
        
        assert 0x3000 in result
        assert result[0x3000].name == "test_func"
        assert result[0x3000].is_pure is True
        assert len(result[0x3000].parameters) == 1
        assert len(result[0x3000].basic_blocks) == 1
    
    def test_import_functions_direct_no_calling_convention(self, mock_emulator, mock_bv):
        """Test _import_functions_direct with no calling convention."""
        mock_func = MagicMock()
        mock_func.start = 0x4000
        mock_func.name = "simple_func"
        mock_func.return_type = MagicMock()
        mock_func.return_type.__str__ = MagicMock(return_value="void")
        mock_func.calling_convention = None  # No calling convention
        mock_func.parameter_vars = []
        mock_func.is_thunk = True
        mock_func.is_pure = False
        mock_func.basic_blocks = []
        mock_bv.functions = [mock_func]
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        result = bridge._import_functions_direct()
        
        assert 0x4000 in result
        assert result[0x4000].calling_convention == ""
        assert result[0x4000].is_thunk is True


class TestBinaryNinjaBridgeRPC:
    """Test RPC-based methods for coverage."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_highlight_via_rpc(self, mock_emulator):
        """Test highlight via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._socket = MagicMock()
        
        # Mock _send_request
        bridge._send_request = MagicMock(return_value={"status": "ok"})
        
        result = bridge.highlight(0x1000, color="red")
        
        assert result is True
        bridge._send_request.assert_called()
    
    def test_goto_via_rpc(self, mock_emulator):
        """Test goto via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._socket = MagicMock()
        
        # Mock _send_request
        bridge._send_request = MagicMock(return_value={"status": "ok"})
        
        result = bridge.goto(0x1000)
        
        assert result is True
        bridge._send_request.assert_called()


class TestBNDataclassesToDict:
    """Test to_dict methods on dataclasses."""
    
    def test_basic_block_to_dict(self):
        """Test BNBasicBlock.to_dict."""
        from pyunidbg.integrations.binja import BNBasicBlock
        
        bb = BNBasicBlock(
            start=0x1000,
            end=0x1020,
            index=0,
            incoming_edges=[0x900],
            outgoing_edges=[0x1020],
            is_exit=True,
        )
        
        d = bb.to_dict()
        
        assert d["start"] == "0x1000"
        assert d["end"] == "0x1020"
        assert d["index"] == 0
        assert d["incoming"] == ["0x900"]
        assert d["outgoing"] == ["0x1020"]
        assert d["is_exit"] is True
    
    def test_binary_info_to_dict(self):
        """Test BinaryInfo.to_dict."""
        from pyunidbg.integrations.binja import BinaryInfo
        
        info = BinaryInfo(
            filename="test.bin",
            arch="arm",
            platform="linux-armv7",
            start=0x10000,
            end=0x20000,
            entry_point=0x10000,
            executable=True,
        )
        
        d = info.to_dict()
        
        assert d["filename"] == "test.bin"
        assert d["arch"] == "arm"
        assert d["start"] == "0x10000"
        assert d["executable"] is True
    
    def test_function_to_dict(self):
        """Test BNFunction.to_dict."""
        from pyunidbg.integrations.binja import BNFunction, BNBasicBlock
        
        bb = BNBasicBlock(start=0x1000, end=0x1020, index=0)
        
        func = BNFunction(
            address=0x1000,
            name="test_func",
            return_type="int",
            calling_convention="cdecl",
            parameters=[("int", "arg1")],
            is_thunk=False,
            is_pure=True,
            basic_blocks=[bb],
        )
        
        d = func.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "test_func"
        assert d["return_type"] == "int"
        assert len(d["basic_blocks"]) == 1
    
    def test_symbol_to_dict(self):
        """Test BNSymbol.to_dict."""
        from pyunidbg.integrations.binja import BNSymbol, SymbolType
        
        sym = BNSymbol(
            address=0x1000,
            name="my_sym",
            full_name="my_sym",
            symbol_type=SymbolType.FUNCTION,
            ordinal=1,
            namespace="",
        )
        
        d = sym.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "my_sym"
        assert d["type"] == "FunctionSymbol"
    
    def test_type_to_dict(self):
        """Test BNType.to_dict."""
        from pyunidbg.integrations.binja import BNType
        
        bn_type = BNType(
            name="my_struct",
            type_class="struct",
            width=16,
            alignment=4,
            signed=False,
            const=True,
        )
        
        d = bn_type.to_dict()
        
        assert d["name"] == "my_struct"
        assert d["type_class"] == "struct"
        assert d["width"] == 16


class TestGetFunction:
    """Test get_function method."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def mock_bv(self):
        bv = MagicMock()
        bv.file = MagicMock()
        bv.file.filename = "test.bin"
        bv.arch = MagicMock()
        bv.arch.name = "arm"
        bv.platform = MagicMock()
        bv.platform.name = "linux-armv7"
        bv.start = 0x10000
        bv.entry_point = 0x10000
        bv.end = 0x20000
        bv.functions = []
        return bv
    
    def test_get_function_containing_address(self, mock_emulator, mock_bv):
        """Test get_function returns function containing address."""
        from pyunidbg.integrations.binja import BNFunction, BNBasicBlock
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        # Add a function with basic blocks manually
        bb = BNBasicBlock(start=0x1000, end=0x1020, index=0)
        func = BNFunction(address=0x1000, name="test_func", basic_blocks=[bb])
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x1010)  # Address within the block
        
        assert result is not None
        assert result.name == "test_func"
    
    def test_get_function_not_found(self, mock_emulator, mock_bv):
        """Test get_function returns None when address not in any function."""
        from pyunidbg.integrations.binja import BNFunction, BNBasicBlock
        
        bridge = BinaryNinjaBridge(mock_emulator, bv=mock_bv)
        
        bb = BNBasicBlock(start=0x1000, end=0x1020, index=0)
        func = BNFunction(address=0x1000, name="test_func", basic_blocks=[bb])
        bridge._functions[0x1000] = func
        
        result = bridge.get_function(0x5000)  # Address outside the function
        
        assert result is None


class TestRPCConnection:
    """Test RPC connection code paths."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_connect_already_connected(self, mock_emulator):
        """Test connect when already connected."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        
        result = bridge.connect()
        
        assert result is True
    
    def test_connect_rpc_failure(self, mock_emulator):
        """Test connect with RPC connection failure."""
        from pyunidbg.integrations.binja import BNConnectionError
        
        bridge = BinaryNinjaBridge(mock_emulator, host="localhost", port=65000)
        
        # This should raise BNConnectionError when connecting to non-existent server
        with pytest.raises(BNConnectionError):
            bridge.connect(timeout=0.1)
    
    def test_disconnect_when_connected(self, mock_emulator):
        """Test disconnect when connected."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        mock_socket = MagicMock()
        bridge._socket = mock_socket
        
        bridge.disconnect()
        
        assert bridge._connected is False
        mock_socket.close.assert_called_once()
    
    def test_disconnect_when_not_connected(self, mock_emulator):
        """Test disconnect when not connected."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = False
        
        # Should not raise
        bridge.disconnect()
        
        assert bridge._connected is False
    
    @patch('socket.socket')
    def test_connect_rpc_success(self, mock_socket_class, mock_emulator):
        """Test successful RPC connection."""
        import json
        import struct
        from pyunidbg.integrations.binja import MessageType
        
        mock_socket = MagicMock()
        mock_socket_class.return_value = mock_socket
        
        # Prepare mock responses for ping and get_binary_info
        ping_response = json.dumps({"status": "ok"}).encode('utf-8')
        binary_info_response = json.dumps({
            "status": "ok",
            "data": {"filename": "test.bin", "arch": "arm"}
        }).encode('utf-8')
        
        # Each call returns length prefix + data
        mock_socket.recv.side_effect = [
            struct.pack('>I', len(ping_response)),
            ping_response,
            struct.pack('>I', len(binary_info_response)),
            binary_info_response,
        ]
        
        bridge = BinaryNinjaBridge(mock_emulator, host="localhost", port=31337)
        
        result = bridge.connect()
        
        assert result is True
        assert bridge._connected is True
    
    @patch('socket.socket')
    def test_connect_rpc_ping_failed(self, mock_socket_class, mock_emulator):
        """Test RPC connection with failed ping."""
        import json
        import struct
        from pyunidbg.integrations.binja import BNConnectionError
        
        mock_socket = MagicMock()
        mock_socket_class.return_value = mock_socket
        
        # Prepare mock response for failed ping
        ping_response = json.dumps({"status": "error"}).encode('utf-8')
        
        mock_socket.recv.side_effect = [
            struct.pack('>I', len(ping_response)),
            ping_response,
        ]
        
        bridge = BinaryNinjaBridge(mock_emulator, host="localhost", port=31337)
        
        with pytest.raises(BNConnectionError, match="Failed to ping"):
            bridge.connect()


class TestRPCMethods:
    """Test RPC-based import methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_import_symbols_via_rpc(self, mock_emulator):
        """Test import_symbols via RPC."""
        import json
        import struct
        
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        # Mock response
        response = {
            "status": "ok",
            "data": {
                "symbols": [
                    {"address": "0x1000", "name": "sym1", "full_name": "sym1", "type": "FunctionSymbol"},
                    {"address": "0x2000", "name": "sym2", "full_name": "sym2", "type": "DataSymbol"},
                ]
            }
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.import_symbols(refresh=True)
        
        assert 0x1000 in result
        assert 0x2000 in result
    
    def test_import_functions_via_rpc(self, mock_emulator):
        """Test import_functions via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {
                "functions": [
                    {
                        "address": "0x3000",
                        "name": "func1",
                        "return_type": "void",
                        "basic_blocks": [],
                    }
                ]
            }
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.import_functions(refresh=True)
        
        assert 0x3000 in result
    
    def test_import_types_via_rpc(self, mock_emulator):
        """Test import_types via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {
                "types": [
                    {"name": "my_type", "type_class": "struct", "width": 8},
                ]
            }
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.import_types(refresh=True)
        
        assert "my_type" in result
    
    def test_get_il_via_rpc(self, mock_emulator):
        """Test get_llil via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {"il": ["mov eax, 0", "ret"]}
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.get_llil(0x1000)
        
        assert len(result) == 2
    
    def test_get_basic_blocks_via_rpc(self, mock_emulator):
        """Test get_basic_blocks via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {
                "basic_blocks": [
                    {"start": 0x1000, "end": 0x1020, "index": 0}
                ]
            }
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.get_basic_blocks(0x1000)
        
        assert len(result) == 1
    
    def test_get_xrefs_to_via_rpc(self, mock_emulator):
        """Test get_xrefs_to via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {
                "xrefs": [
                    {"address": "0x2000", "type": "code"}
                ]
            }
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.get_xrefs_to(0x1000)
        
        assert len(result) == 1
        assert result[0][0] == 0x2000
    
    def test_get_xrefs_from_via_rpc(self, mock_emulator):
        """Test get_xrefs_from via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {
                "xrefs": [
                    {"address": 0x3000, "type": "data"}
                ]
            }
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.get_xrefs_from(0x1000)
        
        assert len(result) == 1
    
    def test_read_memory_via_rpc(self, mock_emulator):
        """Test read_memory via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {
            "status": "ok",
            "data": {"bytes": "00010203"}
        }
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.read_memory(0x1000, 4)
        
        assert result == bytes([0, 1, 2, 3])
    
    def test_set_comment_via_rpc(self, mock_emulator):
        """Test set_comment via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {"status": "ok"}
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.set_comment(0x1000, "My comment")
        
        assert result is True
    
    def test_set_symbol_via_rpc(self, mock_emulator):
        """Test set_symbol via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {"status": "ok"}
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.set_symbol(0x1000, "my_symbol")
        
        assert result is True
        assert 0x1000 in bridge._symbols
    
    def test_create_function_via_rpc(self, mock_emulator):
        """Test create_function via RPC."""
        bridge = BinaryNinjaBridge(mock_emulator)
        bridge._connected = True
        bridge._use_direct_api = False
        
        response = {"status": "ok"}
        bridge._send_request = MagicMock(return_value=response)
        
        result = bridge.create_function(0x1000)
        
        assert result is True

