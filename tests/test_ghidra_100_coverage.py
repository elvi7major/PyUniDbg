"""
Tests to achieve 100% coverage for ghidra.py.

This module tests the network/socket code paths that are harder to test.
"""

import pytest
import json
import struct
import socket
from unittest.mock import MagicMock, patch, PropertyMock
from io import BytesIO

from pyunidbg.integrations.ghidra import (
    GhidraBridge,
    GhidraSymbol,
    GhidraFunction,
    GhidraDataType,
    GhidraReference,
    ProgramInfo,
    GhidraConnectionError,
    GhidraProtocolError,
    MessageType,
    SymbolType,
    RefType,
    create_ghidra_bridge,
)


class TestGhidraBridgeConnect:
    """Test connect method with mocked sockets."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.add_symbol = MagicMock()
        return emu
    
    def test_connect_already_connected(self, mock_emulator):
        """Test connect when already connected returns True."""
        bridge = GhidraBridge(mock_emulator)
        bridge._connected = True
        
        result = bridge.connect()
        assert result is True
    
    def test_connect_success(self, mock_emulator):
        """Test successful connection."""
        bridge = GhidraBridge(mock_emulator)
        
        # Create mock socket
        mock_sock = MagicMock()
        
        # Mock ping response
        ping_response = json.dumps({"status": "ok"}).encode()
        ping_length = struct.pack('>I', len(ping_response))
        
        # Mock program info response
        prog_response = json.dumps({
            "status": "ok",
            "data": {
                "name": "test.bin",
                "path": "/path/to/test.bin",
                "language": "ARM:LE:32:v7",
                "compiler": "gcc",
                "base_address": "0x10000",
                "image_base": "0x10000",
                "min_address": "0x10000",
                "max_address": "0x20000",
            }
        }).encode()
        prog_length = struct.pack('>I', len(prog_response))
        
        # Set up recv to return responses in order
        mock_sock.recv.side_effect = [
            ping_length, ping_response,
            prog_length, prog_response,
        ]
        
        with patch('socket.socket', return_value=mock_sock):
            result = bridge.connect()
        
        assert result is True
        assert bridge._connected is True
        mock_sock.connect.assert_called_once()
    
    def test_connect_ping_failed(self, mock_emulator):
        """Test connect when ping fails."""
        bridge = GhidraBridge(mock_emulator)
        
        mock_sock = MagicMock()
        
        # Mock failed ping response
        response = json.dumps({"status": "error"}).encode()
        length = struct.pack('>I', len(response))
        mock_sock.recv.side_effect = [length, response]
        
        with patch('socket.socket', return_value=mock_sock):
            with pytest.raises(GhidraConnectionError, match="Failed to ping"):
                bridge.connect()
    
    def test_connect_socket_error(self, mock_emulator):
        """Test connect when socket error occurs."""
        bridge = GhidraBridge(mock_emulator)
        
        mock_sock = MagicMock()
        mock_sock.connect.side_effect = socket.error("Connection refused")
        
        with patch('socket.socket', return_value=mock_sock):
            with pytest.raises(GhidraConnectionError, match="Connection refused"):
                bridge.connect()
    
    def test_disconnect(self, mock_emulator):
        """Test disconnect method."""
        bridge = GhidraBridge(mock_emulator)
        bridge._connected = True
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        bridge.disconnect()
        
        assert bridge._connected is False
        mock_sock.close.assert_called_once()


class TestGhidraBridgeSendRequestFull:
    """Test _send_request with full socket mocking."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_send_request_success(self, mock_emulator):
        """Test successful request/response."""
        bridge = GhidraBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        # Mock response
        response = json.dumps({"status": "ok", "data": {"test": 123}}).encode()
        length = struct.pack('>I', len(response))
        mock_sock.recv.side_effect = [length, response]
        
        result = bridge._send_request(MessageType.PING, {})
        
        assert result["status"] == "ok"
        assert result["data"]["test"] == 123
        mock_sock.sendall.assert_called_once()
    
    def test_send_request_connection_closed(self, mock_emulator):
        """Test when connection closed during receive."""
        bridge = GhidraBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        # Empty recv means connection closed
        mock_sock.recv.return_value = b''
        
        with pytest.raises(GhidraProtocolError, match="Connection closed"):
            bridge._send_request(MessageType.PING, {})
    
    def test_send_request_incomplete_response(self, mock_emulator):
        """Test incomplete response."""
        bridge = GhidraBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        # Return length but then empty for data
        length = struct.pack('>I', 100)  # Expect 100 bytes
        mock_sock.recv.side_effect = [length, b'', b'']  # But get empty
        
        with pytest.raises(GhidraProtocolError, match="Incomplete response"):
            bridge._send_request(MessageType.PING, {})


class TestGhidraBridgeRecvExact:
    """Test _recv_exact method."""
    
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    def test_recv_exact_single_chunk(self, mock_emulator):
        """Test receiving all data in one chunk."""
        bridge = GhidraBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        mock_sock.recv.return_value = b'hello'
        
        result = bridge._recv_exact(5)
        assert result == b'hello'
    
    def test_recv_exact_multiple_chunks(self, mock_emulator):
        """Test receiving data in multiple chunks."""
        bridge = GhidraBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        # Simulate data coming in chunks
        mock_sock.recv.side_effect = [b'hel', b'lo']
        
        result = bridge._recv_exact(5)
        assert result == b'hello'
    
    def test_recv_exact_connection_closed(self, mock_emulator):
        """Test when connection closed mid-receive."""
        bridge = GhidraBridge(mock_emulator)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        mock_sock.recv.side_effect = [b'hel', b'']  # Connection closed
        
        result = bridge._recv_exact(5)
        assert result is None


class TestGhidraBridgeImportWithNetwork:
    """Test import methods that make network calls."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        """Create bridge with mock socket."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        """Helper to mock a response."""
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_import_symbols_with_refresh(self, bridge_with_socket):
        """Test import_symbols with refresh=True."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "symbols": [
                    {"address": "0x1000", "name": "main", "namespace": ""},
                    {"address": "0x2000", "name": "helper", "namespace": "utils"},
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
                        "parameters": [{"name": "x", "type": "int"}],
                        "size": 100,
                    },
                ]
            }
        })
        
        result = bridge_with_socket.import_functions(refresh=True)
        
        assert 0x3000 in result
        assert result[0x3000].name == "calc"
    
    def test_import_data_types_with_refresh(self, bridge_with_socket):
        """Test import_data_types with refresh=True."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "data_types": [
                    {"name": "MyStruct", "size": 16, "category": "structs"},
                ]
            }
        })
        
        result = bridge_with_socket.import_data_types(refresh=True)
        
        assert "MyStruct" in result


class TestGhidraBridgeCommands:
    """Test command methods (set_symbol, set_comment, etc.)."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        """Create bridge with mock socket."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        """Helper to mock a response."""
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_set_symbol_success(self, bridge_with_socket):
        """Test set_symbol success."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.set_symbol(0x1000, "my_symbol", "namespace")
        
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
        
        result = bridge_with_socket.create_function(0x2000, "new_func")
        
        assert result is True
        # create_function doesn't add to cache, just returns success
    
    def test_create_function_failure(self, bridge_with_socket):
        """Test create_function failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.create_function(0x2000, "new_func")
        
        assert result is False
    
    def test_highlight_address(self, bridge_with_socket):
        """Test highlight address."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.highlight(0x3000)
        
        assert result is True


class TestGhidraBridgeQuery:
    """Test query methods (get_memory, get_references, decompile, disassemble)."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        """Create bridge with mock socket."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        """Helper to mock a response."""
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
    
    def test_get_references_from_success(self, bridge_with_socket):
        """Test get_references_from success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "references": [
                    {"from": "0x1000", "to": "0x2000", "type": "call"},
                ]
            }
        })
        
        result = bridge_with_socket.get_references_from(0x1000)
        
        assert len(result) == 1
        assert result[0].from_address == 0x1000
    
    def test_get_references_from_failure(self, bridge_with_socket):
        """Test get_references_from failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_references_from(0x1000)
        
        assert result == []
    
    def test_decompile_success(self, bridge_with_socket):
        """Test decompile success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {"code": "int main() { return 0; }"}
        })
        
        result = bridge_with_socket.decompile(0x1000)
        
        assert "int main" in result
    
    def test_decompile_failure(self, bridge_with_socket):
        """Test decompile failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.decompile(0x1000)
        
        assert result is None
    
    def test_disassemble_success(self, bridge_with_socket):
        """Test disassemble success."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "instructions": [
                    {"address": "0x1000", "bytes": "55", "mnemonic": "push ebp"},
                    {"address": "0x1001", "bytes": "89e5", "mnemonic": "mov ebp, esp"},
                ]
            }
        })
        
        result = bridge_with_socket.disassemble(0x1000, 10)
        
        assert len(result) == 2
        assert result[0][2] == "push ebp"  # mnemonic
    
    def test_disassemble_failure(self, bridge_with_socket):
        """Test disassemble failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.disassemble(0x1000, 10)
        
        assert result == []


class TestGhidraBridgeAdditionalMethods:
    """Test additional methods."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        """Create bridge with mock socket."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        """Helper to mock a response."""
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_set_data_type_success(self, bridge_with_socket):
        """Test set_data_type success."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.set_data_type(0x1000, "int")
        
        assert result is True
    
    def test_set_data_type_failure(self, bridge_with_socket):
        """Test set_data_type failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.set_data_type(0x1000, "int")
        
        assert result is False
    
    def test_get_references_to(self, bridge_with_socket):
        """Test get_references_to."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "references": [
                    {"from": "0x2000", "to": "0x1000", "type": "call"},
                ]
            }
        })
        
        result = bridge_with_socket.get_references_to(0x1000)
        
        assert len(result) == 1
        assert result[0].to_address == 0x1000
    
    def test_get_references_to_failure(self, bridge_with_socket):
        """Test get_references_to failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_references_to(0x1000)
        
        assert result == []
    
    def test_get_high_pcode(self, bridge_with_socket):
        """Test get_high_pcode."""
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "high_pcode": ["CALL 0x1000", "RETURN"]
            }
        })
        
        result = bridge_with_socket.get_high_pcode(0x1000)
        
        assert len(result) == 2
    
    def test_get_high_pcode_failure(self, bridge_with_socket):
        """Test get_high_pcode failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.get_high_pcode(0x1000)
        
        assert result == []


class TestGhidraCleanup:
    """Test cleanup and edge cases."""
    
    def test_cleanup_with_socket(self):
        """Test _cleanup with existing socket."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        mock_sock = MagicMock()
        bridge._socket = mock_sock
        
        bridge._cleanup()
        
        mock_sock.close.assert_called_once()
        assert bridge._socket is None
    
    def test_cleanup_socket_close_error(self):
        """Test _cleanup when socket.close raises."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        mock_sock = MagicMock()
        mock_sock.close.side_effect = Exception("Close error")
        bridge._socket = mock_sock
        
        # Should not raise
        bridge._cleanup()
        assert bridge._socket is None
    
    def test_cleanup_no_socket(self):
        """Test _cleanup with no socket."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = None
        
        # Should not raise
        bridge._cleanup()


class TestCreateGhidraBridgeFactory:
    """Test create_ghidra_bridge factory function."""
    
    def test_create_ghidra_bridge_default(self):
        """Test factory with defaults."""
        emu = MagicMock()
        
        bridge = create_ghidra_bridge(emu)
        
        assert isinstance(bridge, GhidraBridge)
        assert bridge._host == "localhost"
        assert bridge._port == 18001
    
    def test_create_ghidra_bridge_custom_port(self):
        """Test factory with custom port."""
        emu = MagicMock()
        
        bridge = create_ghidra_bridge(emu, port=9999)
        
        assert bridge._port == 9999
    
    def test_create_ghidra_bridge_custom_host(self):
        """Test factory with custom host."""
        emu = MagicMock()
        
        bridge = create_ghidra_bridge(emu, host="192.168.1.1")
        
        assert bridge._host == "192.168.1.1"


class TestGhidraDataClasses:
    """Test dataclass methods and edge cases."""
    
    def test_ghidra_symbol_from_dict_minimal(self):
        """Test GhidraSymbol.from_dict with minimal data."""
        data = {"address": "0x1000", "name": "sym"}
        sym = GhidraSymbol.from_dict(data)
        
        assert sym.address == 0x1000
        assert sym.name == "sym"
    
    def test_ghidra_function_from_dict_with_params(self):
        """Test GhidraFunction.from_dict with parameters."""
        data = {
            "address": "0x2000",
            "name": "func",
            "return_type": "void",
            "parameters": [
                {"name": "arg1", "type": "int"},
                {"name": "arg2", "type": "char*"},
            ],
            "size": 50,
            "calling_convention": "cdecl",
        }
        func = GhidraFunction.from_dict(data)
        
        assert func.address == 0x2000
        assert len(func.parameters) == 2
        assert func.parameters[0]["name"] == "arg1"
    
    def test_ghidra_reference_from_dict(self):
        """Test GhidraReference.from_dict."""
        data = {
            "from": "0x1000",
            "to": "0x2000",
            "type": "jump",
        }
        ref = GhidraReference.from_dict(data)
        
        assert ref.from_address == 0x1000
        assert ref.to_address == 0x2000
        assert ref.ref_type == RefType.JUMP
    
    def test_program_info_from_dict(self):
        """Test ProgramInfo.from_dict."""
        data = {
            "name": "test.bin",
            "path": "/path/to/test.bin",
            "language": "ARM:LE:32",
            "compiler": "gcc",
            "image_base": "0x10000",
            "min_address": "0x10000",
            "max_address": "0x50000",
        }
        info = ProgramInfo.from_dict(data)
        
        assert info.name == "test.bin"
        assert info.image_base == 0x10000


class TestGhidraBridgeGoto:
    """Test goto method."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_goto_success(self, bridge_with_socket):
        """Test goto success."""
        self._mock_response(bridge_with_socket._socket, {"status": "ok"})
        
        result = bridge_with_socket.goto(0x1000)
        
        assert result is True
    
    def test_goto_failure(self, bridge_with_socket):
        """Test goto failure."""
        self._mock_response(bridge_with_socket._socket, {"status": "error"})
        
        result = bridge_with_socket.goto(0x1000)
        
        assert result is False


class TestGhidraBridgeFullSync:
    """Test full_sync method."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def test_full_sync_success(self, bridge_with_socket):
        """Test full_sync success."""
        # Mock 3 successful responses for symbols, functions, data_types
        responses = []
        for data in [
            {"status": "ok", "data": {"symbols": []}},
            {"status": "ok", "data": {"functions": []}},
            {"status": "ok", "data": {"data_types": []}},
        ]:
            resp = json.dumps(data).encode()
            length = struct.pack('>I', len(resp))
            responses.extend([length, resp])
        
        bridge_with_socket._socket.recv.side_effect = responses
        
        result = bridge_with_socket.full_sync()
        
        assert result is True
    
    def test_full_sync_failure(self, bridge_with_socket):
        """Test full_sync when exception occurs."""
        bridge_with_socket._socket.recv.side_effect = Exception("Network error")
        
        result = bridge_with_socket.full_sync()
        
        assert result is False


class TestGhidraBridgeJsonExportImport:
    """Test export_to_json and import_from_json."""
    
    @pytest.fixture
    def bridge(self):
        emu = MagicMock()
        return GhidraBridge(emu)
    
    def test_export_to_json(self, bridge, tmp_path):
        """Test exporting data to JSON."""
        # Add some data
        bridge._symbols[0x1000] = GhidraSymbol(address=0x1000, name="test_sym")
        bridge._functions[0x2000] = GhidraFunction(address=0x2000, name="test_func")
        bridge._data_types["int"] = GhidraDataType(name="int", size=4)
        
        output_path = tmp_path / "ghidra_data.json"
        bridge.export_to_json(output_path)
        
        assert output_path.exists()
        with open(output_path) as f:
            data = json.load(f)
        
        assert "symbols" in data
        assert "functions" in data
        assert "data_types" in data
    
    def test_import_from_json(self, bridge, tmp_path):
        """Test importing data from JSON."""
        # Create test JSON
        test_data = {
            "program_info": {"name": "test.bin", "path": "/test"},
            "symbols": [{"address": "0x1000", "name": "imported_sym"}],
            "functions": [{"address": "0x2000", "name": "imported_func"}],
            "data_types": [{"name": "MyType", "size": 8}],
        }
        
        input_path = tmp_path / "ghidra_import.json"
        with open(input_path, 'w') as f:
            json.dump(test_data, f)
        
        bridge.import_from_json(input_path)
        
        assert 0x1000 in bridge._symbols
        assert 0x2000 in bridge._functions
        assert "MyType" in bridge._data_types
    
    def test_import_from_json_without_program_info(self, bridge, tmp_path):
        """Test importing data without program_info."""
        test_data = {
            "symbols": [],
            "functions": [],
            "data_types": [],
        }
        
        input_path = tmp_path / "ghidra_import2.json"
        with open(input_path, 'w') as f:
            json.dump(test_data, f)
        
        bridge.import_from_json(input_path)
        
        # Should not crash


class TestGhidraBridgeContextManager:
    """Test context manager methods."""
    
    def test_enter_exit(self):
        """Test __enter__ and __exit__."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        
        # Mock connect to avoid actual socket connection
        bridge.connect = MagicMock(return_value=True)
        bridge.disconnect = MagicMock()
        
        with bridge as b:
            assert b is bridge
            bridge.connect.assert_called_once()
        
        bridge.disconnect.assert_called_once()
    
    def test_repr_disconnected(self):
        """Test __repr__ when disconnected."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        
        rep = repr(bridge)
        
        assert "disconnected" in rep
        assert "unknown" in rep
    
    def test_repr_connected(self):
        """Test __repr__ when connected."""
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._connected = True
        bridge._program_info = ProgramInfo(name="test.bin")
        
        rep = repr(bridge)
        
        assert "connected" in rep
        assert "test.bin" in rep


class TestGhidraBridgeDecompileWithCache:
    """Test decompile with function caching."""
    
    @pytest.fixture
    def bridge_with_socket(self):
        emu = MagicMock()
        bridge = GhidraBridge(emu)
        bridge._socket = MagicMock()
        return bridge
    
    def _mock_response(self, socket, data):
        response = json.dumps(data).encode()
        length = struct.pack('>I', len(response))
        socket.recv.side_effect = [length, response]
    
    def test_decompile_updates_cached_function(self, bridge_with_socket):
        """Test decompile updates cached function's decompiled_code."""
        # Pre-populate function cache
        bridge_with_socket._functions[0x1000] = GhidraFunction(
            address=0x1000, name="test_func"
        )
        
        self._mock_response(bridge_with_socket._socket, {
            "status": "ok",
            "data": {
                "code": "int test_func() { return 42; }",
                "function_address": 0x1000,
            }
        })
        
        result = bridge_with_socket.decompile(0x1000)
        
        assert result == "int test_func() { return 42; }"
        assert bridge_with_socket._functions[0x1000].decompiled_code == result


class TestCreateGhidraBridgeAutoConnect:
    """Test auto_connect in factory."""
    
    def test_create_with_auto_connect(self):
        """Test create_ghidra_bridge with auto_connect=True."""
        emu = MagicMock()
        
        with patch.object(GhidraBridge, 'connect') as mock_connect:
            mock_connect.return_value = True
            bridge = create_ghidra_bridge(emu, auto_connect=True)
        
        mock_connect.assert_called_once()
