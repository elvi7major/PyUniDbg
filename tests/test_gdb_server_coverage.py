"""
Comprehensive tests for pyunidbg.debug.gdb_server module to increase coverage.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import socket
import threading
import select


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
    
    def test_server_state_count(self):
        """Test all ServerState values are accounted for."""
        from pyunidbg.debug.gdb_server import ServerState
        
        assert len(ServerState) == 6


class TestBreakpointDataclass:
    """Tests for Breakpoint dataclass."""
    
    def test_breakpoint_creation(self):
        """Test creating a Breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.hardware is False
        assert bp.enabled is True
        assert bp.hit_count == 0
        assert bp.original_byte is None
    
    def test_breakpoint_hardware(self):
        """Test hardware breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x2000, hardware=True)
        assert bp.address == 0x2000
        assert bp.hardware is True
    
    def test_breakpoint_with_original_byte(self):
        """Test breakpoint with original byte saved."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x3000, original_byte=0x90)
        assert bp.original_byte == 0x90
    
    def test_breakpoint_disabled(self):
        """Test disabled breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x4000, enabled=False)
        assert bp.enabled is False
    
    def test_breakpoint_hash(self):
        """Test Breakpoint is hashable by address."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x1000)
        bp3 = Breakpoint(address=0x2000)
        
        assert hash(bp1) == hash(0x1000)
        assert hash(bp2) == hash(0x1000)
        assert hash(bp3) == hash(0x2000)
    
    def test_breakpoint_hit_count_update(self):
        """Test updating hit count."""
        from pyunidbg.debug.gdb_server import Breakpoint
        
        bp = Breakpoint(address=0x1000)
        bp.hit_count += 1
        bp.hit_count += 1
        assert bp.hit_count == 2


class TestWatchpointDataclass:
    """Tests for Watchpoint dataclass."""
    
    def test_watchpoint_creation(self):
        """Test creating a Watchpoint."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp = Watchpoint(address=0x5000, size=4)
        assert wp.address == 0x5000
        assert wp.size == 4
        assert wp.read is False
        assert wp.write is False
        assert wp.enabled is True
        assert wp.hit_count == 0
    
    def test_watchpoint_read(self):
        """Test read watchpoint."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp = Watchpoint(address=0x6000, size=8, read=True)
        assert wp.read is True
        assert wp.write is False
    
    def test_watchpoint_write(self):
        """Test write watchpoint."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp = Watchpoint(address=0x7000, size=4, write=True)
        assert wp.read is False
        assert wp.write is True
    
    def test_watchpoint_read_write(self):
        """Test read-write watchpoint."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp = Watchpoint(address=0x8000, size=2, read=True, write=True)
        assert wp.read is True
        assert wp.write is True
    
    def test_watchpoint_hash(self):
        """Test Watchpoint is hashable by address and size."""
        from pyunidbg.debug.gdb_server import Watchpoint
        
        wp1 = Watchpoint(address=0x5000, size=4)
        wp2 = Watchpoint(address=0x5000, size=4)
        wp3 = Watchpoint(address=0x5000, size=8)
        
        assert hash(wp1) == hash((0x5000, 4))
        assert hash(wp1) == hash(wp2)
        assert hash(wp1) != hash(wp3)


class TestGDBServerInit:
    """Tests for GDBServer initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = Mock()
        emu.arch = 'arm64'
        emu.mem_read = Mock(return_value=b'\x00')
        emu.reg_read = Mock(return_value=0)
        emu.reg_write = Mock()
        return emu
    
    def test_server_initialization_defaults(self, mock_emulator):
        """Test GDBServer initialization with defaults."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        
        server = GDBServer(mock_emulator)
        
        assert server.emulator is mock_emulator
        assert server.host == 'localhost'
        assert server.port == 1234
        assert server.state == ServerState.STOPPED
    
    def test_server_initialization_custom_port(self, mock_emulator):
        """Test GDBServer with custom port."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        server = GDBServer(mock_emulator, port=5555)
        assert server.port == 5555
    
    def test_server_initialization_custom_host(self, mock_emulator):
        """Test GDBServer with custom host."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        server = GDBServer(mock_emulator, host='0.0.0.0')
        assert server.host == '0.0.0.0'
    
    def test_server_initialization_arch_override(self, mock_emulator):
        """Test GDBServer with architecture override."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        server = GDBServer(mock_emulator, arch='arm')
        assert server._arch == TargetArch.ARM
    
    def test_server_detect_arch_arm(self):
        """Test architecture detection for ARM."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock()
        emu.arch = 'arm'
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM
    
    def test_server_detect_arch_arm32(self):
        """Test architecture detection for arm32."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock()
        emu.arch = 'arm32'
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM
    
    def test_server_detect_arch_arm64(self):
        """Test architecture detection for ARM64."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock()
        emu.arch = 'arm64'
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64
    
    def test_server_detect_arch_aarch64(self):
        """Test architecture detection for aarch64."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock()
        emu.arch = 'aarch64'
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64
    
    def test_server_detect_arch_unknown(self):
        """Test architecture detection for unknown arch defaults to ARM64."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock()
        emu.arch = 'x86'
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64  # Default
    
    def test_server_detect_arch_no_attr(self):
        """Test architecture detection when emulator has no arch attr."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock(spec=[])  # No arch attribute
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64  # Default
    
    def test_server_initial_state(self, mock_emulator):
        """Test initial server state."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        server = GDBServer(mock_emulator)
        
        assert server._socket is None
        assert server._client is None
        assert server._thread is None
        assert server._running is False
        assert len(server._breakpoints) == 0
        assert len(server._watchpoints) == 0
        assert server._stop_requested is False


class TestGDBServerProperties:
    """Tests for GDBServer properties."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        return GDBServer(emu)
    
    def test_is_running_when_stopped(self, server):
        """Test is_running when stopped."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.STOPPED
        assert server.is_running is False
    
    def test_is_running_when_starting(self, server):
        """Test is_running when starting."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.STARTING
        assert server.is_running is False
    
    def test_is_running_when_running(self, server):
        """Test is_running when running."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.RUNNING
        assert server.is_running is True
    
    def test_is_running_when_connected(self, server):
        """Test is_running when connected."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.CONNECTED
        assert server.is_running is True
    
    def test_is_running_when_debugging(self, server):
        """Test is_running when debugging."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.DEBUGGING
        assert server.is_running is True
    
    def test_is_connected_when_stopped(self, server):
        """Test is_connected when stopped."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.STOPPED
        assert server.is_connected is False
    
    def test_is_connected_when_running(self, server):
        """Test is_connected when running but no client."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.RUNNING
        assert server.is_connected is False
    
    def test_is_connected_when_connected(self, server):
        """Test is_connected when connected."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.CONNECTED
        assert server.is_connected is True
    
    def test_is_connected_when_debugging(self, server):
        """Test is_connected when debugging."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.DEBUGGING
        assert server.is_connected is True


class TestGDBServerBreakpoints:
    """Tests for GDBServer breakpoint management."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        emu.mem_read = Mock(return_value=b'\x55')
        return GDBServer(emu)
    
    def test_add_breakpoint(self, server):
        """Test adding a software breakpoint."""
        result = server.add_breakpoint(0x1000)
        
        assert result is True
        assert 0x1000 in server._breakpoints
        bp = server._breakpoints[0x1000]
        assert bp.address == 0x1000
        assert bp.hardware is False
        assert bp.original_byte == 0x55  # From mem_read
    
    def test_add_hardware_breakpoint(self, server):
        """Test adding a hardware breakpoint."""
        result = server.add_breakpoint(0x2000, hardware=True)
        
        assert result is True
        bp = server._breakpoints[0x2000]
        assert bp.hardware is True
        # Hardware breakpoint doesn't save original byte
    
    def test_add_breakpoint_duplicate(self, server):
        """Test adding duplicate breakpoint returns True."""
        server.add_breakpoint(0x1000)
        result = server.add_breakpoint(0x1000)
        
        assert result is True
        assert len(server._breakpoints) == 1
    
    def test_add_breakpoint_mem_read_fails(self, server):
        """Test adding breakpoint when mem_read fails."""
        server.emulator.mem_read.side_effect = Exception("Memory error")
        
        result = server.add_breakpoint(0x3000)
        
        assert result is True
        bp = server._breakpoints[0x3000]
        assert bp.original_byte is None  # Failed to read
    
    def test_remove_breakpoint(self, server):
        """Test removing a breakpoint."""
        server.add_breakpoint(0x1000)
        result = server.remove_breakpoint(0x1000)
        
        assert result is True
        assert 0x1000 not in server._breakpoints
    
    def test_remove_breakpoint_not_found(self, server):
        """Test removing non-existent breakpoint."""
        result = server.remove_breakpoint(0x9999)
        
        assert result is False


class TestGDBServerWatchpoints:
    """Tests for GDBServer watchpoint management."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        return GDBServer(emu)
    
    def test_add_watchpoint_read(self, server):
        """Test adding a read watchpoint."""
        result = server.add_watchpoint(0x5000, 4, read=True)
        
        assert result is True
        assert 0x5000 in server._watchpoints
        wp = server._watchpoints[0x5000]
        assert wp.address == 0x5000
        assert wp.size == 4
        assert wp.read is True
        assert wp.write is False
    
    def test_add_watchpoint_write(self, server):
        """Test adding a write watchpoint."""
        result = server.add_watchpoint(0x6000, 8, write=True)
        
        assert result is True
        wp = server._watchpoints[0x6000]
        assert wp.write is True
    
    def test_add_watchpoint_read_write(self, server):
        """Test adding a read-write watchpoint."""
        result = server.add_watchpoint(0x7000, 4, read=True, write=True)
        
        assert result is True
        wp = server._watchpoints[0x7000]
        assert wp.read is True
        assert wp.write is True
    
    def test_remove_watchpoint(self, server):
        """Test removing a watchpoint."""
        server.add_watchpoint(0x5000, 4)
        result = server.remove_watchpoint(0x5000)
        
        assert result is True
        assert 0x5000 not in server._watchpoints
    
    def test_remove_watchpoint_not_found(self, server):
        """Test removing non-existent watchpoint."""
        result = server.remove_watchpoint(0x9999)
        
        assert result is False


class TestGDBServerMonitorCommands:
    """Tests for GDBServer monitor commands."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        emu.reg_read = Mock(return_value=0xDEADBEEF)
        return GDBServer(emu)
    
    def test_monitor_help(self, server):
        """Test monitor help command."""
        result = server.handle_monitor_command('help')
        
        assert 'PyUniDbg GDB Monitor Commands' in result
        assert 'help' in result
        assert 'reset' in result
        assert 'info' in result
        assert 'regs' in result
    
    def test_monitor_help_empty_command(self, server):
        """Test empty monitor command shows help."""
        result = server.handle_monitor_command('')
        
        assert 'PyUniDbg GDB Monitor Commands' in result
    
    def test_monitor_info(self, server):
        """Test monitor info command."""
        server.add_breakpoint(0x1000)
        server.add_watchpoint(0x2000, 4)
        
        result = server.handle_monitor_command('info')
        
        assert 'Architecture:' in result
        assert 'Breakpoints: 1' in result
        assert 'Watchpoints: 1' in result
    
    def test_monitor_reset(self, server):
        """Test monitor reset command."""
        server.add_breakpoint(0x1000)
        server.add_watchpoint(0x2000, 4)
        server._stop_requested = True
        
        result = server.handle_monitor_command('reset')
        
        assert 'successfully' in result.lower() or 'reset' in result.lower()
        assert len(server._breakpoints) == 0
        assert len(server._watchpoints) == 0
        assert server._stop_requested is False
    
    def test_monitor_reset_with_setup_method(self, server):
        """Test monitor reset when emulator has _setup_initial_state."""
        server.emulator._setup_initial_state = Mock()
        
        result = server.handle_monitor_command('reset')
        
        server.emulator._setup_initial_state.assert_called_once()
    
    def test_monitor_reset_failure(self, server):
        """Test monitor reset when operation fails."""
        # Make clearing breakpoints fail
        server._breakpoints = None  # Will cause error
        
        result = server.handle_monitor_command('reset')
        
        assert 'failed' in result.lower()
    
    def test_monitor_regs(self, server):
        """Test monitor regs command."""
        result = server.handle_monitor_command('regs')
        
        assert 'Registers:' in result
    
    def test_monitor_unknown_command(self, server):
        """Test unknown monitor command."""
        result = server.handle_monitor_command('unknown_cmd')
        
        assert 'Unknown monitor command' in result
        assert 'unknown_cmd' in result
    
    def test_monitor_command_case_insensitive(self, server):
        """Test monitor commands are case-insensitive."""
        result1 = server.handle_monitor_command('HELP')
        result2 = server.handle_monitor_command('Help')
        result3 = server.handle_monitor_command('help')
        
        assert 'PyUniDbg' in result1
        assert 'PyUniDbg' in result2
        assert 'PyUniDbg' in result3
    
    def test_monitor_command_with_args(self, server):
        """Test monitor command with arguments."""
        result = server.handle_monitor_command('help extra args')
        
        assert 'PyUniDbg' in result
    
    def test_register_custom_monitor_command(self, server):
        """Test registering custom monitor command."""
        def custom_handler(args):
            return f"Custom: {args}"
        
        server.register_monitor_command('custom', custom_handler)
        result = server.handle_monitor_command('custom test args')
        
        assert result == 'Custom: test args'


class TestGDBServerSessionControl:
    """Tests for GDBServer session control."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        emu = Mock()
        emu.arch = 'arm64'
        server = GDBServer(emu)
        return server
    
    def test_detach(self, server):
        """Test detaching from target."""
        from pyunidbg.debug.gdb_server import ServerState
        
        mock_client = Mock()
        server._client = mock_client
        server.state = ServerState.CONNECTED
        
        server.detach()
        
        mock_client.close.assert_called_once()
        assert server._client is None
        assert server.state == ServerState.RUNNING
    
    def test_detach_close_fails(self, server):
        """Test detach when close fails."""
        from pyunidbg.debug.gdb_server import ServerState
        
        mock_client = Mock()
        mock_client.close.side_effect = Exception("Close error")
        server._client = mock_client
        server.state = ServerState.CONNECTED
        
        # Should not raise
        server.detach()
        
        assert server._client is None
    
    def test_detach_no_client(self, server):
        """Test detach when no client."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.RUNNING
        server._client = None
        
        server.detach()  # Should not raise
        
        assert server.state == ServerState.RUNNING
    
    def test_kill(self, server):
        """Test kill command stops server."""
        server._running = True
        server.state = server.state
        
        with patch.object(server, 'stop') as mock_stop:
            server.kill()
            mock_stop.assert_called_once()


class TestGDBServerStart:
    """Tests for GDBServer start/stop."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        return GDBServer(emu, port=0)  # Port 0 for random available port
    
    def test_start_already_running(self, server):
        """Test start when already running."""
        from pyunidbg.debug.gdb_server import ServerState
        
        server.state = ServerState.RUNNING
        
        result = server.start()
        
        assert result is False
    
    def test_stop_when_not_running(self, server):
        """Test stop when not running."""
        server._running = False
        
        server.stop()  # Should not raise
    
    def test_stop_closes_client(self, server):
        """Test stop closes client connection."""
        from pyunidbg.debug.gdb_server import ServerState
        
        mock_client = Mock()
        server._client = mock_client
        server._running = True
        server.state = ServerState.CONNECTED
        
        server.stop()
        
        mock_client.close.assert_called()
        assert server._client is None
    
    def test_stop_closes_socket(self, server):
        """Test stop closes server socket."""
        mock_socket = Mock()
        server._socket = mock_socket
        server._running = True
        
        server.stop()
        
        mock_socket.close.assert_called()
        assert server._socket is None
    
    def test_stop_waits_for_thread(self, server):
        """Test stop waits for thread to finish."""
        mock_thread = Mock()
        mock_thread.is_alive.return_value = True
        server._thread = mock_thread
        server._running = True
        
        server.stop()
        
        mock_thread.join.assert_called_with(timeout=2.0)


class TestGDBServerBrkptInstructions:
    """Tests for breakpoint instruction constants."""
    
    def test_arm_bkpt_instruction(self):
        """Test ARM BKPT instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        assert GDBServer.ARM_BKPT == bytes([0x70, 0x00, 0x20, 0xE1])
    
    def test_arm_thumb_bkpt_instruction(self):
        """Test ARM Thumb BKPT instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        assert GDBServer.ARM_THUMB_BKPT == bytes([0x00, 0xBE])
    
    def test_arm64_brk_instruction(self):
        """Test ARM64 BRK instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        assert GDBServer.ARM64_BRK == bytes([0x00, 0x00, 0x20, 0xD4])


class TestGDBServerPacketHandling:
    """Tests for GDBServer packet handling."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        return GDBServer(emu)
    
    def test_send_packet_no_client(self, server):
        """Test send_packet when no client."""
        server._client = None
        
        server._send_packet("OK")  # Should not raise
    
    def test_send_packet_with_client(self, server):
        """Test send_packet with client."""
        mock_client = Mock()
        server._client = mock_client
        
        server._send_packet("OK")
        
        mock_client.sendall.assert_called()
    
    def test_send_packet_error(self, server):
        """Test send_packet handles error."""
        mock_client = Mock()
        mock_client.sendall.side_effect = Exception("Send error")
        server._client = mock_client
        
        server._send_packet("OK")  # Should not raise
    
    def test_send_ack_no_client(self, server):
        """Test send_ack when no client."""
        server._client = None
        
        server._send_ack()  # Should not raise
    
    def test_send_ack_with_client(self, server):
        """Test send_ack sends + character."""
        mock_client = Mock()
        server._client = mock_client
        
        server._send_ack()
        
        mock_client.sendall.assert_called_with(b'+')
    
    def test_send_nack_no_client(self, server):
        """Test send_nack when no client."""
        server._client = None
        
        server._send_nack()  # Should not raise
    
    def test_send_nack_with_client(self, server):
        """Test send_nack sends - character."""
        mock_client = Mock()
        server._client = mock_client
        
        server._send_nack()
        
        mock_client.sendall.assert_called_with(b'-')


class TestGDBServerPCOperations:
    """Tests for GDBServer PC get/set operations."""
    
    @pytest.fixture
    def server_arm(self):
        """Create an ARM GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm'
        emu.reg_read = Mock(return_value=0x1000)
        emu.reg_write = Mock()
        return GDBServer(emu)
    
    @pytest.fixture
    def server_arm64(self):
        """Create an ARM64 GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        emu.reg_read = Mock(return_value=0x2000)
        emu.reg_write = Mock()
        return GDBServer(emu)
    
    def test_get_pc_arm(self, server_arm):
        """Test getting PC on ARM."""
        pc = server_arm._get_pc()
        
        assert pc == 0x1000
        server_arm.emulator.reg_read.assert_called()
    
    def test_get_pc_arm64(self, server_arm64):
        """Test getting PC on ARM64."""
        pc = server_arm64._get_pc()
        
        assert pc == 0x2000
        server_arm64.emulator.reg_read.assert_called()
    
    def test_set_pc_arm(self, server_arm):
        """Test setting PC on ARM."""
        server_arm._set_pc(0x3000)
        
        server_arm.emulator.reg_write.assert_called()
        # Verify the value was 0x3000
        call_args = server_arm.emulator.reg_write.call_args
        assert call_args[0][1] == 0x3000
    
    def test_set_pc_arm64(self, server_arm64):
        """Test setting PC on ARM64."""
        server_arm64._set_pc(0x4000)
        
        server_arm64.emulator.reg_write.assert_called()
        call_args = server_arm64.emulator.reg_write.call_args
        assert call_args[0][1] == 0x4000


class TestCreateGDBServerFunction:
    """Tests for create_gdb_server convenience function."""
    
    def test_create_gdb_server(self):
        """Test create_gdb_server function."""
        from pyunidbg.debug.gdb_server import create_gdb_server, GDBServer
        
        emu = Mock()
        emu.arch = 'arm64'
        
        server = create_gdb_server(emu)
        
        assert isinstance(server, GDBServer)
        assert server.port == 1234  # Default
    
    def test_create_gdb_server_custom_port(self):
        """Test create_gdb_server with custom port."""
        from pyunidbg.debug.gdb_server import create_gdb_server
        
        emu = Mock()
        emu.arch = 'arm64'
        
        server = create_gdb_server(emu, port=5678)
        
        assert server.port == 5678
    
    def test_create_gdb_server_kwargs(self):
        """Test create_gdb_server with kwargs."""
        from pyunidbg.debug.gdb_server import create_gdb_server
        
        emu = Mock()
        emu.arch = 'arm64'
        
        server = create_gdb_server(emu, port=9999, host='0.0.0.0')
        
        assert server.port == 9999
        assert server.host == '0.0.0.0'


class TestGDBServerCheckInterrupt:
    """Tests for interrupt checking."""
    
    @pytest.fixture
    def server(self):
        """Create a GDBServer."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = 'arm64'
        return GDBServer(emu)
    
    def test_check_interrupt_no_client(self, server):
        """Test check_interrupt with no client."""
        server._client = None
        server._stop_requested = True
        
        result = server._check_interrupt()
        
        assert result is True
    
    def test_check_interrupt_no_data(self, server):
        """Test check_interrupt with no data ready."""
        mock_client = Mock()
        server._client = mock_client
        server._stop_requested = False
        
        with patch('pyunidbg.debug.gdb_server.select.select') as mock_select:
            mock_select.return_value = ([], [], [])
            
            result = server._check_interrupt()
        
        assert result is False
    
    def test_check_interrupt_ctrl_c(self, server):
        """Test check_interrupt with Ctrl-C received."""
        mock_client = Mock()
        mock_client.recv.return_value = bytes([0x03])  # Ctrl-C
        server._client = mock_client
        server._stop_requested = False
        
        with patch('pyunidbg.debug.gdb_server.select.select') as mock_select:
            mock_select.return_value = ([mock_client], [], [])
            
            result = server._check_interrupt()
        
        assert result is True
        assert server._stop_requested is True
    
    def test_check_interrupt_exception(self, server):
        """Test check_interrupt handles exception."""
        mock_client = Mock()
        server._client = mock_client
        server._stop_requested = False
        
        with patch('pyunidbg.debug.gdb_server.select.select') as mock_select:
            mock_select.side_effect = Exception("Select error")
            
            result = server._check_interrupt()
        
        assert result is False  # Returns stop_requested value
