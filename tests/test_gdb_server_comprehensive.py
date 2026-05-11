"""
Comprehensive tests for GDB Remote Protocol Server.

Extends existing test_gdb_server.py with additional coverage.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch, PropertyMock
import socket
import threading


# ============================================================
# ServerState Enum Tests
# ============================================================

class TestServerStateComprehensive:
    """Comprehensive tests for ServerState enum."""
    
    def test_all_state_values(self):
        """Should have correct string values for all states."""
        from pyunidbg.debug.gdb_server import ServerState
        assert ServerState.STOPPED.value == "stopped"
        assert ServerState.STARTING.value == "starting"
        assert ServerState.RUNNING.value == "running"
        assert ServerState.CONNECTED.value == "connected"
        assert ServerState.DEBUGGING.value == "debugging"
        assert ServerState.SHUTTING_DOWN.value == "shutting_down"
    
    def test_state_from_value(self):
        """Should create state from string value."""
        from pyunidbg.debug.gdb_server import ServerState
        assert ServerState("stopped") == ServerState.STOPPED
        assert ServerState("running") == ServerState.RUNNING
    
    def test_state_comparison(self):
        """Should support comparison."""
        from pyunidbg.debug.gdb_server import ServerState
        assert ServerState.STOPPED != ServerState.RUNNING
        assert ServerState.CONNECTED == ServerState.CONNECTED
    
    def test_state_iteration(self):
        """Should be iterable."""
        from pyunidbg.debug.gdb_server import ServerState
        states = list(ServerState)
        assert len(states) == 6


# ============================================================
# Breakpoint Dataclass Tests
# ============================================================

class TestBreakpointComprehensive:
    """Comprehensive tests for Breakpoint dataclass."""
    
    def test_default_values(self):
        """Should have correct defaults."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.hardware is False
        assert bp.enabled is True
        assert bp.hit_count == 0
        assert bp.original_byte is None
    
    def test_hardware_breakpoint(self):
        """Should support hardware breakpoints."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x2000, hardware=True)
        assert bp.hardware is True
    
    def test_disabled_breakpoint(self):
        """Should support disabled state."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x3000, enabled=False)
        assert bp.enabled is False
    
    def test_original_byte(self):
        """Should store original instruction byte."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x4000, original_byte=0x90)
        assert bp.original_byte == 0x90
    
    def test_hit_count_increment(self):
        """Should track hit count."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x5000)
        bp.hit_count += 1
        assert bp.hit_count == 1
        bp.hit_count += 5
        assert bp.hit_count == 6
    
    def test_hash_consistency(self):
        """Should have consistent hash."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x1000)
        assert hash(bp1) == hash(bp2)
    
    def test_hash_different_addresses(self):
        """Different addresses should have different hashes."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x2000)
        assert hash(bp1) != hash(bp2)
    
    def test_can_use_in_set(self):
        """Should be usable in sets."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        bp_set = {bp}
        assert bp in bp_set
    
    def test_can_use_as_dict_key(self):
        """Should be usable as dict key."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        bp_dict = {bp: "test"}
        assert bp_dict[bp] == "test"


# ============================================================
# Watchpoint Dataclass Tests
# ============================================================

class TestWatchpointComprehensive:
    """Comprehensive tests for Watchpoint dataclass."""
    
    def test_default_values(self):
        """Should have correct defaults."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4)
        assert wp.address == 0x1000
        assert wp.size == 4
        assert wp.read is False
        assert wp.write is False
        assert wp.enabled is True
        assert wp.hit_count == 0
    
    def test_read_watchpoint(self):
        """Should support read watchpoints."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4, read=True)
        assert wp.read is True
        assert wp.write is False
    
    def test_write_watchpoint(self):
        """Should support write watchpoints."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4, write=True)
        assert wp.read is False
        assert wp.write is True
    
    def test_access_watchpoint(self):
        """Should support access (read+write) watchpoints."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4, read=True, write=True)
        assert wp.read is True
        assert wp.write is True
    
    def test_disabled_watchpoint(self):
        """Should support disabled state."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4, enabled=False)
        assert wp.enabled is False
    
    def test_hit_count(self):
        """Should track hit count."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4)
        wp.hit_count += 1
        assert wp.hit_count == 1
    
    def test_hash_includes_size(self):
        """Hash should include size."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp1 = Watchpoint(address=0x1000, size=4)
        wp2 = Watchpoint(address=0x1000, size=8)
        assert hash(wp1) != hash(wp2)
    
    def test_same_address_size_same_hash(self):
        """Same address and size should have same hash."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp1 = Watchpoint(address=0x1000, size=4)
        wp2 = Watchpoint(address=0x1000, size=4)
        assert hash(wp1) == hash(wp2)
    
    def test_various_sizes(self):
        """Should support various sizes."""
        from pyunidbg.debug.gdb_server import Watchpoint
        sizes = [1, 2, 4, 8, 16, 64]
        for size in sizes:
            wp = Watchpoint(address=0x1000, size=size)
            assert wp.size == size


# ============================================================
# GDBServer Initialization Tests
# ============================================================

class TestGDBServerInit:
    """Test GDBServer initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        emu.reg_write = Mock()
        emu.mem_read = Mock(return_value=b'\x00')
        return emu
    
    def test_default_initialization(self, mock_emulator):
        """Should initialize with defaults."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        assert server.host == "localhost"
        assert server.port == 1234
        assert server.state == ServerState.STOPPED
    
    def test_custom_host(self, mock_emulator):
        """Should accept custom host."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator, host="0.0.0.0")
        assert server.host == "0.0.0.0"
    
    def test_custom_port(self, mock_emulator):
        """Should accept custom port."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator, port=5555)
        assert server.port == 5555
    
    def test_explicit_arch_arm(self, mock_emulator):
        """Should accept explicit ARM arch."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        # TargetArch.ARM.value is "arm"
        server = GDBServer(mock_emulator, arch="arm")
        assert server._arch == TargetArch.ARM
    
    def test_explicit_arch_arm64(self, mock_emulator):
        """Should accept explicit ARM64 arch."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        # TargetArch.ARM64.value is "aarch64", not "arm64"
        server = GDBServer(mock_emulator, arch="aarch64")
        assert server._arch == TargetArch.ARM64
    
    def test_protocol_initialized(self, mock_emulator):
        """Should initialize protocol."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_protocol import GDBProtocol
        server = GDBServer(mock_emulator)
        assert isinstance(server.protocol, GDBProtocol)
    
    def test_target_initialized(self, mock_emulator):
        """Should initialize target."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import GDBTarget
        server = GDBServer(mock_emulator)
        assert isinstance(server.target, GDBTarget)
    
    def test_handler_initialized(self, mock_emulator):
        """Should initialize command handler."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_commands import GDBCommandHandler
        server = GDBServer(mock_emulator)
        assert isinstance(server.handler, GDBCommandHandler)
    
    def test_emulator_stored(self, mock_emulator):
        """Should store emulator reference."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.emulator is mock_emulator
    
    def test_no_socket_initially(self, mock_emulator):
        """Should have no socket initially."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server._socket is None
    
    def test_no_client_initially(self, mock_emulator):
        """Should have no client initially."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server._client is None
    
    def test_not_running_initially(self, mock_emulator):
        """Should not be running initially."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server._running is False


# ============================================================
# Architecture Detection Tests
# ============================================================

class TestArchDetection:
    """Test architecture detection."""
    
    def test_detect_arm64_from_arm64(self):
        """Should detect ARM64 from 'arm64' string."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64
    
    def test_detect_arm64_from_aarch64(self):
        """Should detect ARM64 from 'aarch64' string."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        emu = Mock()
        emu.arch = "aarch64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64
    
    def test_detect_arm_from_arm(self):
        """Should detect ARM from 'arm' string."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        emu = Mock()
        emu.arch = "arm"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM
    
    def test_detect_arm_from_arm32(self):
        """Should detect ARM from 'arm32' string."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        emu = Mock()
        emu.arch = "arm32"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM
    
    def test_default_to_arm64_unknown(self):
        """Should default to ARM64 for unknown arch."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        emu = Mock()
        emu.arch = "x86"  # Unknown
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        server = GDBServer(emu)
        assert server._arch == TargetArch.ARM64


# ============================================================
# Server State Properties Tests
# ============================================================

class TestServerStateProperties:
    """Test server state properties."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_is_running_when_stopped(self, server):
        """is_running should be False when STOPPED."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.STOPPED
        assert server.is_running is False
    
    def test_is_running_when_starting(self, server):
        """is_running should be False when STARTING."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.STARTING
        assert server.is_running is False
    
    def test_is_running_when_running(self, server):
        """is_running should be True when RUNNING."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.RUNNING
        assert server.is_running is True
    
    def test_is_running_when_connected(self, server):
        """is_running should be True when CONNECTED."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.CONNECTED
        assert server.is_running is True
    
    def test_is_running_when_debugging(self, server):
        """is_running should be True when DEBUGGING."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.DEBUGGING
        assert server.is_running is True
    
    def test_is_connected_when_stopped(self, server):
        """is_connected should be False when STOPPED."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.STOPPED
        assert server.is_connected is False
    
    def test_is_connected_when_running(self, server):
        """is_connected should be False when RUNNING."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.RUNNING
        assert server.is_connected is False
    
    def test_is_connected_when_connected(self, server):
        """is_connected should be True when CONNECTED."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.CONNECTED
        assert server.is_connected is True
    
    def test_is_connected_when_debugging(self, server):
        """is_connected should be True when DEBUGGING."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.DEBUGGING
        assert server.is_connected is True


# ============================================================
# Breakpoint Management Tests
# ============================================================

class TestBreakpointManagement:
    """Test breakpoint management methods."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        emu.mem_read = Mock(return_value=b'\x00\x00\x00\x00')
        return GDBServer(emu)
    
    def test_add_software_breakpoint(self, server):
        """Should add software breakpoint."""
        result = server.add_breakpoint(0x1000, hardware=False)
        assert result is True
        assert 0x1000 in server._breakpoints
        assert server._breakpoints[0x1000].hardware is False
    
    def test_add_hardware_breakpoint(self, server):
        """Should add hardware breakpoint."""
        result = server.add_breakpoint(0x2000, hardware=True)
        assert result is True
        assert 0x2000 in server._breakpoints
        assert server._breakpoints[0x2000].hardware is True
    
    def test_add_breakpoint_saves_original_byte(self, server):
        """Should save original byte for software breakpoint."""
        server.emulator.mem_read = Mock(return_value=b'\x90')
        result = server.add_breakpoint(0x3000, hardware=False)
        assert result is True
        assert server._breakpoints[0x3000].original_byte == 0x90
    
    def test_add_breakpoint_duplicate_returns_true(self, server):
        """Should return True for duplicate breakpoint."""
        server.add_breakpoint(0x1000)
        result = server.add_breakpoint(0x1000)
        assert result is True
    
    def test_remove_breakpoint(self, server):
        """Should remove breakpoint."""
        server.add_breakpoint(0x1000)
        result = server.remove_breakpoint(0x1000)
        assert result is True
        assert 0x1000 not in server._breakpoints
    
    def test_remove_nonexistent_breakpoint(self, server):
        """Should return False for nonexistent breakpoint."""
        result = server.remove_breakpoint(0x9999)
        assert result is False
    
    def test_multiple_breakpoints(self, server):
        """Should support multiple breakpoints."""
        server.add_breakpoint(0x1000)
        server.add_breakpoint(0x2000)
        server.add_breakpoint(0x3000)
        assert len(server._breakpoints) == 3


# ============================================================
# Watchpoint Management Tests
# ============================================================

class TestWatchpointManagement:
    """Test watchpoint management methods."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_add_read_watchpoint(self, server):
        """Should add read watchpoint."""
        result = server.add_watchpoint(0x1000, 4, read=True)
        assert result is True
        assert 0x1000 in server._watchpoints
        assert server._watchpoints[0x1000].read is True
    
    def test_add_write_watchpoint(self, server):
        """Should add write watchpoint."""
        result = server.add_watchpoint(0x2000, 4, write=True)
        assert result is True
        assert 0x2000 in server._watchpoints
        assert server._watchpoints[0x2000].write is True
    
    def test_add_access_watchpoint(self, server):
        """Should add access watchpoint."""
        result = server.add_watchpoint(0x3000, 8, read=True, write=True)
        assert result is True
        wp = server._watchpoints[0x3000]
        assert wp.read is True
        assert wp.write is True
        assert wp.size == 8
    
    def test_remove_watchpoint(self, server):
        """Should remove watchpoint."""
        server.add_watchpoint(0x1000, 4, read=True)
        result = server.remove_watchpoint(0x1000)
        assert result is True
        assert 0x1000 not in server._watchpoints
    
    def test_remove_nonexistent_watchpoint(self, server):
        """Should return False for nonexistent watchpoint."""
        result = server.remove_watchpoint(0x9999)
        assert result is False
    
    def test_multiple_watchpoints(self, server):
        """Should support multiple watchpoints."""
        server.add_watchpoint(0x1000, 4, read=True)
        server.add_watchpoint(0x2000, 4, write=True)
        server.add_watchpoint(0x3000, 8, read=True, write=True)
        assert len(server._watchpoints) == 3


# ============================================================
# Monitor Command Tests
# ============================================================

class TestMonitorCommands:
    """Test monitor command handling."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        emu.reg_read = Mock(return_value=0)
        emu._setup_initial_state = Mock()
        return GDBServer(emu)
    
    def test_monitor_help(self, server):
        """Should return help text."""
        result = server._monitor_help("")
        assert "help" in result.lower()
        assert "reset" in result.lower()
        assert "info" in result.lower()
        assert "regs" in result.lower()
    
    def test_monitor_reset_clears_breakpoints(self, server):
        """Should clear breakpoints on reset."""
        server.add_breakpoint(0x1000)
        server.add_breakpoint(0x2000)
        server._monitor_reset("")
        assert len(server._breakpoints) == 0
    
    def test_monitor_reset_clears_watchpoints(self, server):
        """Should clear watchpoints on reset."""
        server.add_watchpoint(0x1000, 4, read=True)
        server._monitor_reset("")
        assert len(server._watchpoints) == 0
    
    def test_monitor_reset_clears_stop_flag(self, server):
        """Should clear stop flag on reset."""
        server._stop_requested = True
        server._monitor_reset("")
        assert server._stop_requested is False
    
    def test_monitor_info(self, server):
        """Should return info with architecture."""
        result = server._monitor_info("")
        assert "Architecture" in result
        assert "Breakpoints" in result
        assert "Watchpoints" in result
    
    def test_monitor_info_shows_breakpoint_count(self, server):
        """Should show breakpoint count in info."""
        server.add_breakpoint(0x1000)
        server.add_breakpoint(0x2000)
        result = server._monitor_info("")
        assert "2" in result
    
    def test_monitor_regs(self, server):
        """Should return register info."""
        result = server._monitor_regs("")
        assert "Registers" in result
    
    def test_handle_monitor_command_help(self, server):
        """Should handle help command."""
        result = server.handle_monitor_command("help")
        assert "help" in result.lower()
    
    def test_handle_monitor_command_reset(self, server):
        """Should handle reset command."""
        result = server.handle_monitor_command("reset")
        assert "reset" in result.lower() or "success" in result.lower()
    
    def test_handle_monitor_command_info(self, server):
        """Should handle info command."""
        result = server.handle_monitor_command("info")
        assert "Architecture" in result
    
    def test_handle_monitor_command_regs(self, server):
        """Should handle regs command."""
        result = server.handle_monitor_command("regs")
        assert "Registers" in result
    
    def test_handle_monitor_command_unknown(self, server):
        """Should handle unknown command."""
        result = server.handle_monitor_command("xyz123")
        assert "unknown" in result.lower()
    
    def test_handle_monitor_command_empty(self, server):
        """Should return help for empty command."""
        result = server.handle_monitor_command("")
        assert "help" in result.lower()
    
    def test_handle_monitor_command_with_args(self, server):
        """Should pass args to handler."""
        result = server.handle_monitor_command("help extra args here")
        assert isinstance(result, str)
    
    def test_register_custom_monitor_command(self, server):
        """Should register custom monitor command."""
        def custom_handler(args):
            return f"Custom response: {args}"
        
        server.register_monitor_command("custom", custom_handler)
        result = server.handle_monitor_command("custom test")
        assert "Custom response: test" in result


# ============================================================
# Session Control Tests
# ============================================================

class TestSessionControl:
    """Test session control methods."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_detach_closes_client(self, server):
        """Should close client on detach."""
        from pyunidbg.debug.gdb_server import ServerState
        server._client = Mock()
        server.state = ServerState.CONNECTED
        server.detach()
        assert server._client is None
    
    def test_detach_sets_state_running(self, server):
        """Should set state to RUNNING on detach."""
        from pyunidbg.debug.gdb_server import ServerState
        server._client = Mock()
        server.state = ServerState.CONNECTED
        server.detach()
        assert server.state == ServerState.RUNNING
    
    def test_detach_handles_no_client(self, server):
        """Should handle detach with no client."""
        server._client = None
        server.detach()  # Should not raise
    
    def test_kill_stops_server(self, server):
        """Should stop server on kill."""
        from pyunidbg.debug.gdb_server import ServerState
        server._running = True
        server.state = ServerState.RUNNING
        server.kill()
        # After kill, state should be STOPPED
        assert server.state == ServerState.STOPPED


# ============================================================
# Start/Stop Tests
# ============================================================

class TestServerStartStop:
    """Test server start and stop methods."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_start_returns_false_if_already_running(self, server):
        """Should return False if already running."""
        from pyunidbg.debug.gdb_server import ServerState
        server.state = ServerState.RUNNING
        result = server.start()
        assert result is False
    
    def test_stop_when_not_running(self, server):
        """Should handle stop when not running."""
        server._running = False
        server.stop()  # Should not raise
    
    def test_stop_closes_client(self, server):
        """Should close client on stop."""
        server._running = True
        server._client = Mock()
        server.stop()
        assert server._client is None
    
    def test_stop_closes_socket(self, server):
        """Should close socket on stop."""
        server._running = True
        server._socket = Mock()
        server.stop()
        assert server._socket is None
    
    def test_stop_sets_state_stopped(self, server):
        """Should set state to STOPPED."""
        from pyunidbg.debug.gdb_server import ServerState
        server._running = True
        server.stop()
        assert server.state == ServerState.STOPPED


# ============================================================
# Packet Handling Tests
# ============================================================

class TestPacketHandling:
    """Test packet sending and receiving."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_send_packet_no_client(self, server):
        """Should handle send with no client."""
        server._client = None
        server._send_packet("OK")  # Should not raise
    
    def test_send_packet_with_client(self, server):
        """Should send packet to client."""
        server._client = Mock()
        server._send_packet("OK")
        server._client.sendall.assert_called()
    
    def test_send_ack_no_client(self, server):
        """Should handle ack with no client."""
        server._client = None
        server._send_ack()  # Should not raise
    
    def test_send_ack_with_client(self, server):
        """Should send ack to client."""
        server._client = Mock()
        server._send_ack()
        server._client.sendall.assert_called_with(b'+')
    
    def test_send_nack_no_client(self, server):
        """Should handle nack with no client."""
        server._client = None
        server._send_nack()  # Should not raise
    
    def test_send_nack_with_client(self, server):
        """Should send nack to client."""
        server._client = Mock()
        server._send_nack()
        server._client.sendall.assert_called_with(b'-')


# ============================================================
# Breakpoint Hook Tests
# ============================================================

class TestBreakpointHooks:
    """Test breakpoint hook installation/removal."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=123)
        emu._uc.hook_del = Mock()
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_install_breakpoint_hooks(self, server):
        """Should install code hook."""
        server._install_breakpoint_hooks()
        server.emulator._uc.hook_add.assert_called()
    
    def test_install_breakpoint_hooks_stores_handle(self, server):
        """Should store hook handle."""
        server._install_breakpoint_hooks()
        assert server._bp_hook_handle == 123
    
    def test_remove_breakpoint_hooks(self, server):
        """Should remove hook."""
        server._bp_hook_handle = 456
        server._remove_breakpoint_hooks()
        server.emulator._uc.hook_del.assert_called_with(456)
    
    def test_remove_breakpoint_hooks_clears_handle(self, server):
        """Should clear hook handle."""
        server._bp_hook_handle = 456
        server._remove_breakpoint_hooks()
        assert server._bp_hook_handle is None
    
    def test_remove_breakpoint_hooks_no_handle(self, server):
        """Should handle remove with no handle."""
        server._remove_breakpoint_hooks()  # Should not raise


# ============================================================
# PC Manipulation Tests
# ============================================================

class TestPCManipulation:
    """Test program counter get/set."""
    
    def test_get_pc_arm64(self):
        """Should get PC for ARM64."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0x12345678)
        
        server = GDBServer(emu)
        pc = server._get_pc()
        
        assert pc == 0x12345678
        emu.reg_read.assert_called()
    
    def test_get_pc_arm(self):
        """Should get PC for ARM."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        emu = Mock()
        emu.arch = "arm"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0xABCDEF00)
        
        server = GDBServer(emu)
        pc = server._get_pc()
        
        assert pc == 0xABCDEF00
    
    def test_set_pc_arm64(self):
        """Should set PC for ARM64."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        emu.reg_write = Mock()
        
        server = GDBServer(emu)
        server._set_pc(0x87654321)
        
        emu.reg_write.assert_called()
    
    def test_set_pc_arm(self):
        """Should set PC for ARM."""
        from pyunidbg.debug.gdb_server import GDBServer
        
        emu = Mock()
        emu.arch = "arm"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        emu.reg_write = Mock()
        
        server = GDBServer(emu)
        server._set_pc(0x11223344)
        
        emu.reg_write.assert_called()


# ============================================================
# Execution Control Tests
# ============================================================

class TestExecutionControl:
    """Test execution control methods."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        emu.reg_read = Mock(return_value=0x1000)
        emu.reg_write = Mock()
        emu.emu_start = Mock()
        return GDBServer(emu)
    
    def test_single_step_returns_step_event(self, server):
        """Should return STEP stop event."""
        from pyunidbg.debug.gdb_commands import StopReason
        event = server.single_step()
        assert event.reason == StopReason.STEP
    
    def test_single_step_with_address(self, server):
        """Should set PC before stepping."""
        server.single_step(address=0x2000)
        server.emulator.reg_write.assert_called()
    
    def test_single_step_calls_emu_start(self, server):
        """Should call emu_start with count=1."""
        server.single_step()
        server.emulator.emu_start.assert_called()
    
    def test_single_step_exception_returns_sigsegv(self, server):
        """Should return SIGSEGV on exception."""
        from pyunidbg.debug.gdb_commands import StopReason
        from pyunidbg.debug.gdb_protocol import GDBSignal
        
        server.emulator.emu_start = Mock(side_effect=Exception("Error"))
        event = server.single_step()
        
        assert event.reason == StopReason.SIGNAL
        assert event.signal == GDBSignal.SIGSEGV


# ============================================================
# Interrupt Check Tests
# ============================================================

class TestInterruptCheck:
    """Test interrupt checking."""
    
    @pytest.fixture
    def server(self):
        """Create server with mock emulator."""
        from pyunidbg.debug.gdb_server import GDBServer
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        return GDBServer(emu)
    
    def test_check_interrupt_no_client(self, server):
        """Should return stop_requested when no client."""
        server._client = None
        server._stop_requested = True
        result = server._check_interrupt()
        assert result is True
    
    def test_check_interrupt_no_client_not_stopped(self, server):
        """Should return False when no client and not stopped."""
        server._client = None
        server._stop_requested = False
        result = server._check_interrupt()
        assert result is False


# ============================================================
# Convenience Function Tests
# ============================================================

class TestCreateGDBServer:
    """Test create_gdb_server convenience function."""
    
    def test_create_gdb_server_returns_server(self):
        """Should return GDBServer instance."""
        from pyunidbg.debug.gdb_server import create_gdb_server, GDBServer
        
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        
        server = create_gdb_server(emu)
        assert isinstance(server, GDBServer)
    
    def test_create_gdb_server_default_port(self):
        """Should use default port."""
        from pyunidbg.debug.gdb_server import create_gdb_server
        
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        
        server = create_gdb_server(emu)
        assert server.port == 1234
    
    def test_create_gdb_server_custom_port(self):
        """Should accept custom port."""
        from pyunidbg.debug.gdb_server import create_gdb_server
        
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        
        server = create_gdb_server(emu, port=9999)
        assert server.port == 9999
    
    def test_create_gdb_server_with_kwargs(self):
        """Should pass kwargs to GDBServer."""
        from pyunidbg.debug.gdb_server import create_gdb_server
        
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        
        server = create_gdb_server(emu, port=8888, host="0.0.0.0")
        assert server.port == 8888
        assert server.host == "0.0.0.0"


# ============================================================
# ARM Breakpoint Constants Tests
# ============================================================

class TestBreakpointConstants:
    """Test breakpoint instruction constants."""
    
    def test_arm_bkpt_constant(self):
        """Should have ARM BKPT instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        assert GDBServer.ARM_BKPT == bytes([0x70, 0x00, 0x20, 0xE1])
    
    def test_arm_thumb_bkpt_constant(self):
        """Should have ARM Thumb BKPT instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        assert GDBServer.ARM_THUMB_BKPT == bytes([0x00, 0xBE])
    
    def test_arm64_brk_constant(self):
        """Should have ARM64 BRK instruction."""
        from pyunidbg.debug.gdb_server import GDBServer
        assert GDBServer.ARM64_BRK == bytes([0x00, 0x00, 0x20, 0xD4])
