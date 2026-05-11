"""
Extended tests for debug/gdb_server.py to improve coverage.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
import socket


class TestServerStateEnum:
    """Tests for ServerState enum."""
    
    def test_server_state_values(self):
        """Test ServerState enum values."""
        from pyunidbg.debug.gdb_server import ServerState
        
        assert ServerState.STOPPED.value == "stopped"
        assert ServerState.STARTING.value == "starting"
        assert ServerState.RUNNING.value == "running"
        assert ServerState.CONNECTED.value == "connected"
        assert ServerState.DEBUGGING.value == "debugging"
        assert ServerState.SHUTTING_DOWN.value == "shutting_down"


class TestBreakpoint:
    """Tests for Breakpoint dataclass."""
    
    def test_create_breakpoint(self):
        """Test creating a Breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.hardware == False
        assert bp.enabled == True
        assert bp.hit_count == 0
    
    def test_breakpoint_hardware(self):
        """Test hardware breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x1000, hardware=True)
        assert bp.hardware == True
    
    def test_breakpoint_hash(self):
        """Test Breakpoint hash."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x1000, hardware=True)
        
        assert hash(bp1) == hash(bp2)


class TestWatchpoint:
    """Tests for Watchpoint dataclass."""
    
    def test_create_watchpoint(self):
        """Test creating a Watchpoint."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp = Watchpoint(address=0x1000, size=4)
        assert wp.address == 0x1000
        assert wp.size == 4
        assert wp.read == False
        assert wp.write == False
    
    def test_watchpoint_read_write(self):
        """Test watchpoint with read/write flags."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp = Watchpoint(address=0x1000, size=4, read=True, write=True)
        assert wp.read == True
        assert wp.write == True
    
    def test_watchpoint_hash(self):
        """Test Watchpoint hash."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp1 = Watchpoint(address=0x1000, size=4)
        wp2 = Watchpoint(address=0x1000, size=4, read=True)
        
        assert hash(wp1) == hash(wp2)


class TestGDBServerInit:
    """Tests for GDBServer initialization."""
    
    def test_init_with_defaults(self):
        """Test initialization with default parameters."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator)
        assert server.emulator is emulator
        assert server.host == 'localhost'
        assert server.port == 1234
        assert server.state == ServerState.STOPPED
    
    def test_init_with_custom_port(self):
        """Test initialization with custom port."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator, port=5678)
        assert server.port == 5678
    
    def test_init_with_arch_override(self):
        """Test initialization with architecture override."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator, arch='arm')
        assert server._arch == TargetArch.ARM


class TestGDBServerDetectArch:
    """Tests for architecture detection."""
    
    def test_detect_arm32(self):
        """Test detecting ARM32 architecture."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emulator = MagicMock()
        emulator.arch = 'arm'
        
        server = GDBServer(emulator)
        assert server._arch == TargetArch.ARM
    
    def test_detect_arm64(self):
        """Test detecting ARM64 architecture."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator)
        assert server._arch == TargetArch.ARM64
    
    def test_detect_unknown_defaults_arm64(self):
        """Test unknown architecture defaults to ARM64."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emulator = MagicMock()
        emulator.arch = 'x86'  # Unknown
        
        server = GDBServer(emulator)
        assert server._arch == TargetArch.ARM64


class TestGDBServerProperties:
    """Tests for GDBServer properties."""
    
    def test_is_running(self):
        """Test is_running property."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator)
        assert server.is_running == False
        
        server.state = ServerState.RUNNING
        assert server.is_running == True
        
        server.state = ServerState.CONNECTED
        assert server.is_running == True
    
    def test_is_connected(self):
        """Test is_connected property."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator)
        assert server.is_connected == False
        
        server.state = ServerState.CONNECTED
        assert server.is_connected == True
        
        server.state = ServerState.DEBUGGING
        assert server.is_connected == True


class TestGDBServerBreakpoints:
    """Tests for breakpoint management."""
    
    @pytest.fixture
    def server(self):
        from pyunidbg.debug.gdb_server import GDBServer
        emulator = MagicMock()
        emulator.arch = 'arm64'
        emulator.mem_read.return_value = b'\x00'
        return GDBServer(emulator)
    
    def test_add_breakpoint(self, server):
        """Test adding a breakpoint."""
        result = server.add_breakpoint(0x1000)
        assert result == True
        assert 0x1000 in server._breakpoints
    
    def test_add_breakpoint_duplicate(self, server):
        """Test adding duplicate breakpoint."""
        server.add_breakpoint(0x1000)
        result = server.add_breakpoint(0x1000)
        assert result == True  # Returns True for existing
    
    def test_add_hardware_breakpoint(self, server):
        """Test adding hardware breakpoint."""
        result = server.add_breakpoint(0x1000, hardware=True)
        assert result == True
        assert server._breakpoints[0x1000].hardware == True
    
    def test_remove_breakpoint(self, server):
        """Test removing a breakpoint."""
        server.add_breakpoint(0x1000)
        result = server.remove_breakpoint(0x1000)
        assert result == True
        assert 0x1000 not in server._breakpoints
    
    def test_remove_breakpoint_not_exists(self, server):
        """Test removing non-existent breakpoint."""
        result = server.remove_breakpoint(0x1000)
        assert result == False


class TestGDBServerWatchpoints:
    """Tests for watchpoint management."""
    
    @pytest.fixture
    def server(self):
        from pyunidbg.debug.gdb_server import GDBServer
        emulator = MagicMock()
        emulator.arch = 'arm64'
        return GDBServer(emulator)
    
    def test_add_watchpoint(self, server):
        """Test adding a watchpoint."""
        result = server.add_watchpoint(0x1000, 4, read=True)
        assert result == True
        assert 0x1000 in server._watchpoints
    
    def test_remove_watchpoint(self, server):
        """Test removing a watchpoint."""
        server.add_watchpoint(0x1000, 4)
        result = server.remove_watchpoint(0x1000)
        assert result == True
        assert 0x1000 not in server._watchpoints
    
    def test_remove_watchpoint_not_exists(self, server):
        """Test removing non-existent watchpoint."""
        result = server.remove_watchpoint(0x1000)
        assert result == False


class TestGDBServerMonitorCommands:
    """Tests for monitor commands."""
    
    @pytest.fixture
    def server(self):
        from pyunidbg.debug.gdb_server import GDBServer
        emulator = MagicMock()
        emulator.arch = 'arm64'
        return GDBServer(emulator)
    
    def test_monitor_help(self, server):
        """Test monitor help command."""
        result = server._monitor_help("")
        assert "help" in result.lower()
    
    def test_monitor_info(self, server):
        """Test monitor info command."""
        result = server._monitor_info("")
        assert isinstance(result, str)
    
    def test_monitor_regs(self, server):
        """Test monitor regs command."""
        result = server._monitor_regs("")
        assert isinstance(result, str)
    
    def test_monitor_reset(self, server):
        """Test monitor reset command."""
        result = server._monitor_reset("")
        assert isinstance(result, str)


class TestGDBServerPackets:
    """Tests for packet handling."""
    
    @pytest.fixture
    def server(self):
        from pyunidbg.debug.gdb_server import GDBServer
        emulator = MagicMock()
        emulator.arch = 'arm64'
        return GDBServer(emulator)
    
    def test_send_ack(self, server):
        """Test sending ACK."""
        server._client = MagicMock()
        server._send_ack()
        server._client.sendall.assert_called_with(b'+')
    
    def test_send_ack_no_client(self, server):
        """Test sending ACK without client."""
        server._client = None
        # Should not raise
        server._send_ack()
    
    def test_send_nack(self, server):
        """Test sending NACK."""
        server._client = MagicMock()
        server._send_nack()
        server._client.sendall.assert_called_with(b'-')
    
    def test_send_packet(self, server):
        """Test sending a packet."""
        server._client = MagicMock()
        server._send_packet("OK")
        server._client.sendall.assert_called()
    
    def test_send_packet_no_client(self, server):
        """Test sending packet without client."""
        server._client = None
        # Should not raise
        server._send_packet("OK")


class TestGDBServerStartStop:
    """Tests for server start/stop."""
    
    def test_start_already_running(self):
        """Test starting already running server."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator)
        server.state = ServerState.RUNNING
        
        result = server.start()
        assert result == False
    
    def test_stop_not_running(self):
        """Test stopping non-running server."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        emulator = MagicMock()
        emulator.arch = 'arm64'
        
        server = GDBServer(emulator)
        # Should not raise
        server.stop()


class TestGDBServerBreakpointInstructions:
    """Tests for breakpoint instruction constants."""
    
    def test_arm_bkpt(self):
        """Test ARM breakpoint instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        assert GDBServer.ARM_BKPT == bytes([0x70, 0x00, 0x20, 0xE1])
    
    def test_arm_thumb_bkpt(self):
        """Test ARM Thumb breakpoint instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        assert GDBServer.ARM_THUMB_BKPT == bytes([0x00, 0xBE])
    
    def test_arm64_brk(self):
        """Test ARM64 breakpoint instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        assert GDBServer.ARM64_BRK == bytes([0x00, 0x00, 0x20, 0xD4])
