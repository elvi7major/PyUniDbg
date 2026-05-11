"""
Tests to achieve 100% coverage for gdb_server.py.

This module tests the server loop and packet handling code paths.
"""

import pytest
import socket
import select
import struct
from unittest.mock import MagicMock, patch, PropertyMock
from threading import Thread
import time

from pyunidbg.debug.gdb_server import (
    GDBServer,
    ServerState,
    Breakpoint,
    Watchpoint,
)
from pyunidbg.debug.gdb_protocol import GDBPacket, PacketType, GDBSignal
from pyunidbg.debug.gdb_commands import StopEvent, StopReason


class TestGDBServerInit:
    """Test GDBServer initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_init_default(self, mock_emulator):
        """Test default initialization."""
        server = GDBServer(mock_emulator)
        
        assert server.host == 'localhost'
        assert server.port == 1234
        assert server.state == ServerState.STOPPED
        assert not server.is_running
    
    def test_init_custom_port(self, mock_emulator):
        """Test initialization with custom port."""
        server = GDBServer(mock_emulator, port=9999)
        
        assert server.port == 9999


class TestGDBServerStart:
    """Test GDBServer start method."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_start_already_running(self, mock_emulator):
        """Test start when already running returns False."""
        server = GDBServer(mock_emulator)
        # Use property to check
        with patch.object(GDBServer, 'is_running', new_callable=PropertyMock) as mock_running:
            mock_running.return_value = True
            
            result = server.start()
            
            assert result is False
    
    @patch('socket.socket')
    def test_start_non_blocking(self, mock_socket_class, mock_emulator):
        """Test start in non-blocking mode."""
        mock_socket = MagicMock()
        mock_socket_class.return_value = mock_socket
        
        server = GDBServer(mock_emulator, port=33333)
        
        # Simulate accept timeout to allow loop to exit quickly
        mock_socket.accept.side_effect = socket.timeout()
        
        result = server.start(blocking=False)
        
        assert result is True
        assert server._running is True
        
        # Clean up immediately
        server._running = False
        time.sleep(0.05)  # Let thread exit
    
    @patch('socket.socket')
    def test_start_exception(self, mock_socket_class, mock_emulator):
        """Test start with exception."""
        mock_socket = MagicMock()
        mock_socket.bind.side_effect = OSError("Address in use")
        mock_socket_class.return_value = mock_socket
        
        server = GDBServer(mock_emulator)
        
        result = server.start()
        
        assert result is False
        assert server.state == ServerState.STOPPED


class TestGDBServerStop:
    """Test GDBServer stop method."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_stop_not_running(self, mock_emulator):
        """Test stop when not running."""
        server = GDBServer(mock_emulator)
        server._running = False
        
        # Should not raise
        server.stop()
        
        assert server._running is False
    
    def test_stop_with_client(self, mock_emulator):
        """Test stop with connected client."""
        server = GDBServer(mock_emulator)
        server._running = True
        mock_client = MagicMock()
        mock_socket = MagicMock()
        server._client = mock_client
        server._socket = mock_socket
        
        server.stop()
        
        assert server._running is False
        mock_client.close.assert_called()
        mock_socket.close.assert_called()
    
    def test_stop_client_close_exception(self, mock_emulator):
        """Test stop when client close raises exception."""
        server = GDBServer(mock_emulator)
        server._running = True
        server._client = MagicMock()
        server._client.close.side_effect = Exception("Close error")
        server._socket = MagicMock()
        
        # Should not raise
        server.stop()
        
        assert server._running is False


class TestGDBServerLoop:
    """Test GDBServer server loop - unit tests only to avoid hangs."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_server_loop_not_running(self, mock_emulator):
        """Test _server_loop exits when not running."""
        server = GDBServer(mock_emulator)
        server._socket = MagicMock()
        server._running = False  # Not running, should exit immediately
        
        # Should exit without blocking
        server._server_loop()
    
    def test_server_loop_accept_oserror(self, mock_emulator):
        """Test server loop with OSError on accept."""
        server = GDBServer(mock_emulator)
        server._socket = MagicMock()
        server._socket.accept.side_effect = OSError("Socket closed")
        server._running = True
        server._client = None
        
        # Should break out of loop
        server._server_loop()
        
        assert True  # Got here without hanging


class TestGDBServerHandleClient:
    """Test GDBServer client handling."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_handle_client_no_client(self, mock_emulator):
        """Test _handle_client with no client."""
        server = GDBServer(mock_emulator)
        server._client = None
        
        # Should return early
        server._handle_client()
    
    @patch('select.select')
    def test_handle_client_no_data_ready(self, mock_select, mock_emulator):
        """Test _handle_client when no data ready."""
        mock_select.return_value = ([], [], [])
        
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        
        server._handle_client()
        
        # Should not try to recv
        server._client.recv.assert_not_called()
    
    @patch('select.select')
    def test_handle_client_disconnect(self, mock_select, mock_emulator):
        """Test _handle_client when client disconnects."""
        mock_select.return_value = ([MagicMock()], [], [])
        
        server = GDBServer(mock_emulator)
        mock_client = MagicMock()
        mock_client.recv.return_value = b''  # Empty = disconnect
        server._client = mock_client
        
        server._handle_client()
        
        # Client should be closed and set to None
        assert server._client is None
    
    @patch('select.select')
    def test_handle_client_receive_data(self, mock_select, mock_emulator):
        """Test _handle_client receiving data."""
        mock_select.return_value = ([MagicMock()], [], [])
        
        server = GDBServer(mock_emulator)
        mock_client = MagicMock()
        # Send a valid GDB packet: $g#67 (read registers)
        mock_client.recv.return_value = b'+$g#67'
        server._client = mock_client
        server._recv_buffer = bytearray()
        
        # Mock protocol and handler
        server.protocol = MagicMock()
        server.protocol.parse_all_packets.return_value = ([], b'')
        
        server._handle_client()
    
    @patch('select.select')
    def test_handle_client_blocking_io_error(self, mock_select, mock_emulator):
        """Test _handle_client with BlockingIOError."""
        mock_select.return_value = ([MagicMock()], [], [])
        
        server = GDBServer(mock_emulator)
        mock_client = MagicMock()
        mock_client.recv.side_effect = BlockingIOError()
        server._client = mock_client
        
        # Should not raise
        server._handle_client()


class TestGDBServerHandlePacket:
    """Test GDBServer packet handling."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_handle_packet_ack(self, mock_emulator):
        """Test handling ACK packet."""
        server = GDBServer(mock_emulator)
        
        packet = GDBPacket(type=PacketType.ACK)
        
        # Should return early
        server._handle_packet(packet)
    
    def test_handle_packet_nack(self, mock_emulator):
        """Test handling NACK packet."""
        server = GDBServer(mock_emulator)
        
        packet = GDBPacket(type=PacketType.NACK)
        
        # Should return early
        server._handle_packet(packet)
    
    def test_handle_packet_interrupt(self, mock_emulator):
        """Test handling interrupt packet."""
        server = GDBServer(mock_emulator)
        
        packet = GDBPacket(type=PacketType.INTERRUPT)
        
        server._handle_packet(packet)
        
        assert server._stop_requested is True
    
    def test_handle_packet_invalid_data(self, mock_emulator):
        """Test handling invalid data packet."""
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        
        packet = GDBPacket(type=PacketType.DATA, data="test", valid=False)
        
        # Should send NACK
        with patch.object(server, '_send_nack') as mock_nack:
            server._handle_packet(packet)
            mock_nack.assert_called_once()
    
    def test_handle_packet_valid_data(self, mock_emulator):
        """Test handling valid data packet."""
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        server.protocol = MagicMock()
        server.protocol.ack_mode = True
        server.handler = MagicMock()
        server.handler.handle_command.return_value = "OK"
        
        packet = GDBPacket(type=PacketType.DATA, data="g", valid=True)
        
        with patch.object(server, '_send_ack') as mock_ack:
            with patch.object(server, '_send_packet') as mock_send:
                server._handle_packet(packet)
                mock_ack.assert_called_once()
                mock_send.assert_called_once_with("OK")


class TestGDBServerSendPacket:
    """Test GDBServer send methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_send_packet_no_client(self, mock_emulator):
        """Test _send_packet with no client."""
        server = GDBServer(mock_emulator)
        server._client = None
        
        # Should return early
        server._send_packet("OK")
    
    def test_send_packet_success(self, mock_emulator):
        """Test _send_packet success."""
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        server.protocol = MagicMock()
        server.protocol.create_packet.return_value = b'+$OK#9a'
        
        server._send_packet("OK")
        
        server._client.sendall.assert_called_once()
    
    def test_send_packet_exception(self, mock_emulator):
        """Test _send_packet with exception."""
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        server._client.sendall.side_effect = BrokenPipeError()
        server.protocol = MagicMock()
        server.protocol.create_packet.return_value = b'+$OK#9a'
        
        # Should not raise
        server._send_packet("OK")
    
    def test_send_ack(self, mock_emulator):
        """Test _send_ack."""
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        
        server._send_ack()
        
        server._client.sendall.assert_called_with(b'+')
    
    def test_send_nack(self, mock_emulator):
        """Test _send_nack."""
        server = GDBServer(mock_emulator)
        server._client = MagicMock()
        
        server._send_nack()
        
        server._client.sendall.assert_called_with(b'-')


class TestBreakpointWatchpoint:
    """Test Breakpoint and Watchpoint dataclasses."""
    
    def test_breakpoint_hash(self):
        """Test Breakpoint hash."""
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x1000)
        bp3 = Breakpoint(address=0x2000)
        
        assert hash(bp1) == hash(bp2)
        assert hash(bp1) != hash(bp3)
    
    def test_watchpoint_hash(self):
        """Test Watchpoint hash."""
        wp1 = Watchpoint(address=0x1000, size=4)
        wp2 = Watchpoint(address=0x1000, size=4)
        wp3 = Watchpoint(address=0x1000, size=8)
        
        assert hash(wp1) == hash(wp2)
        assert hash(wp1) != hash(wp3)
    
    def test_breakpoint_fields(self):
        """Test Breakpoint fields."""
        bp = Breakpoint(
            address=0x1000,
            hardware=True,
            enabled=False,
            hit_count=5,
            original_byte=0x90,
        )
        
        assert bp.address == 0x1000
        assert bp.hardware is True
        assert bp.enabled is False
        assert bp.hit_count == 5
        assert bp.original_byte == 0x90
    
    def test_watchpoint_fields(self):
        """Test Watchpoint fields."""
        wp = Watchpoint(
            address=0x2000,
            size=8,
            read=True,
            write=True,
            enabled=True,
            hit_count=3,
        )
        
        assert wp.address == 0x2000
        assert wp.size == 8
        assert wp.read is True
        assert wp.write is True


class TestGDBServerBreakpoints:
    """Test GDBServer breakpoint methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        emu.mem_read = MagicMock(return_value=b'\x00')
        return emu
    
    def test_add_breakpoint(self, mock_emulator):
        """Test add_breakpoint."""
        server = GDBServer(mock_emulator)
        
        result = server.add_breakpoint(0x1000)
        
        assert result is True
        assert 0x1000 in server._breakpoints
    
    def test_add_breakpoint_duplicate(self, mock_emulator):
        """Test add_breakpoint when already exists."""
        server = GDBServer(mock_emulator)
        server.add_breakpoint(0x1000)
        
        result = server.add_breakpoint(0x1000)
        
        assert result is True
    
    def test_remove_breakpoint(self, mock_emulator):
        """Test remove_breakpoint."""
        server = GDBServer(mock_emulator)
        server.add_breakpoint(0x1000)
        
        result = server.remove_breakpoint(0x1000)
        
        assert result is True
        assert 0x1000 not in server._breakpoints
    
    def test_remove_breakpoint_not_found(self, mock_emulator):
        """Test remove_breakpoint when not found."""
        server = GDBServer(mock_emulator)
        
        result = server.remove_breakpoint(0x9999)
        
        assert result is False


class TestGDBServerWatchpoints:
    """Test GDBServer watchpoint methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_add_watchpoint(self, mock_emulator):
        """Test add_watchpoint."""
        server = GDBServer(mock_emulator)
        
        result = server.add_watchpoint(0x2000, 4, read=True, write=True)
        
        assert result is True
        assert 0x2000 in server._watchpoints
    
    def test_remove_watchpoint(self, mock_emulator):
        """Test remove_watchpoint."""
        server = GDBServer(mock_emulator)
        server.add_watchpoint(0x2000, 4)
        
        result = server.remove_watchpoint(0x2000)
        
        assert result is True
    
    def test_remove_watchpoint_not_found(self, mock_emulator):
        """Test remove_watchpoint when not found."""
        server = GDBServer(mock_emulator)
        
        result = server.remove_watchpoint(0x9999)
        
        assert result is False


class TestGDBServerProperties:
    """Test GDBServer properties."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = "arm"
        emu.uc = MagicMock()
        return emu
    
    def test_is_running_true_when_running(self, mock_emulator):
        """Test is_running when state is RUNNING."""
        server = GDBServer(mock_emulator)
        server.state = ServerState.RUNNING
        
        assert server.is_running is True
    
    def test_is_running_true_when_connected(self, mock_emulator):
        """Test is_running when state is CONNECTED."""
        server = GDBServer(mock_emulator)
        server.state = ServerState.CONNECTED
        
        assert server.is_running is True
    
    def test_is_running_true_when_debugging(self, mock_emulator):
        """Test is_running when state is DEBUGGING."""
        server = GDBServer(mock_emulator)
        server.state = ServerState.DEBUGGING
        
        assert server.is_running is True
    
    def test_is_running_false(self, mock_emulator):
        """Test is_running when not running."""
        server = GDBServer(mock_emulator)
        server.state = ServerState.STOPPED
        
        assert server.is_running is False
    
    def test_is_connected_true(self, mock_emulator):
        """Test is_connected when connected."""
        server = GDBServer(mock_emulator)
        server.state = ServerState.CONNECTED
        
        assert server.is_connected is True
    
    def test_is_connected_false(self, mock_emulator):
        """Test is_connected when not connected."""
        server = GDBServer(mock_emulator)
        server.state = ServerState.STOPPED
        
        assert server.is_connected is False
