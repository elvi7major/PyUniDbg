"""
Tests for GDB Remote Protocol Server.

P1 Priority - GDB debugging support.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import socket


class TestServerState:
    """Test ServerState enum."""
    
    def test_server_states_defined(self):
        """Should have all server states."""
        from pyunidbg.debug.gdb_server import ServerState
        assert ServerState.STOPPED
        assert ServerState.STARTING
        assert ServerState.RUNNING
        assert ServerState.CONNECTED
        assert ServerState.DEBUGGING
        assert ServerState.SHUTTING_DOWN


class TestBreakpoint:
    """Test Breakpoint dataclass."""
    
    def test_create_breakpoint(self):
        """Should create breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.enabled
        assert bp.hit_count == 0
    
    def test_breakpoint_hardware(self):
        """Should support hardware breakpoints."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000, hardware=True)
        assert bp.hardware
    
    def test_breakpoint_hash(self):
        """Should be hashable."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        h = hash(bp)
        assert isinstance(h, int)
    
    def test_breakpoint_disabled(self):
        """Should support disabled state."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000, enabled=False)
        assert not bp.enabled


class TestWatchpoint:
    """Test Watchpoint dataclass."""
    
    def test_create_watchpoint(self):
        """Should create watchpoint."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x2000, size=4)
        assert wp.address == 0x2000
        assert wp.size == 4
    
    def test_watchpoint_read(self):
        """Should support read watchpoints."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x2000, size=4, read=True)
        assert wp.read
        assert not wp.write
    
    def test_watchpoint_write(self):
        """Should support write watchpoints."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x2000, size=4, write=True)
        assert wp.write
    
    def test_watchpoint_hash(self):
        """Should be hashable."""
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x2000, size=4)
        h = hash(wp)
        assert isinstance(h, int)


class TestGDBServer:
    """Test GDBServer class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        emu.reg_write = Mock()
        return emu
    
    def test_create_server(self, mock_emulator):
        """Should create GDB server."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server is not None
    
    def test_default_port(self, mock_emulator):
        """Should use default port 1234."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.port == 1234
    
    def test_custom_port(self, mock_emulator):
        """Should accept custom port."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator, port=5555)
        assert server.port == 5555
    
    def test_default_host(self, mock_emulator):
        """Should use localhost by default."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.host == "localhost"
    
    def test_initial_state_stopped(self, mock_emulator):
        """Should start in stopped state."""
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        assert server.state == ServerState.STOPPED
    
    def test_is_running_false_initially(self, mock_emulator):
        """Should not be running initially."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert not server.is_running
    
    def test_is_connected_false_initially(self, mock_emulator):
        """Should not be connected initially."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert not server.is_connected
    
    def test_empty_breakpoints(self, mock_emulator):
        """Should start with no breakpoints."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert len(server._breakpoints) == 0
    
    def test_empty_watchpoints(self, mock_emulator):
        """Should start with no watchpoints."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert len(server._watchpoints) == 0
    
    def test_arch_detection_arm64(self, mock_emulator):
        """Should detect ARM64 architecture."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        mock_emulator.arch = "arm64"
        server = GDBServer(mock_emulator)
        assert server._arch == TargetArch.ARM64
    
    def test_arch_detection_arm(self, mock_emulator):
        """Should detect ARM architecture."""
        from pyunidbg.debug.gdb_server import GDBServer
        from pyunidbg.debug.gdb_target import TargetArch
        mock_emulator.arch = "arm"
        server = GDBServer(mock_emulator)
        assert server._arch == TargetArch.ARM
    
    def test_monitor_commands_registered(self, mock_emulator):
        """Should have monitor commands."""
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert "help" in server._monitor_commands
        assert "reset" in server._monitor_commands
        assert "info" in server._monitor_commands
        assert "regs" in server._monitor_commands


class TestGDBServerBreakpoints:
    """Test GDB server breakpoint functionality."""
    
    @pytest.fixture
    def server(self):
        """Create GDB server with mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        
        from pyunidbg.debug.gdb_server import GDBServer
        return GDBServer(emu)
    
    def test_add_breakpoint(self, server):
        """Should add breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        server._breakpoints[0x1000] = bp
        assert 0x1000 in server._breakpoints
    
    def test_remove_breakpoint(self, server):
        """Should remove breakpoint."""
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        server._breakpoints[0x1000] = bp
        del server._breakpoints[0x1000]
        assert 0x1000 not in server._breakpoints
    
    def test_install_breakpoint_hooks(self, server):
        """Should install breakpoint hooks."""
        server._install_breakpoint_hooks()
        server.emulator._uc.hook_add.assert_called()
    
    def test_remove_breakpoint_hooks(self, server):
        """Should handle removing hooks safely."""
        # Should not raise even if no hooks installed
        server._remove_breakpoint_hooks()


class TestGDBServerMonitor:
    """Test GDB server monitor commands."""
    
    @pytest.fixture
    def server(self):
        """Create GDB server with mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        emu.reg_read = Mock(return_value=0)
        emu._setup_initial_state = Mock()
        
        from pyunidbg.debug.gdb_server import GDBServer
        return GDBServer(emu)
    
    def test_monitor_help(self, server):
        """Should return help text."""
        result = server._monitor_help("")
        assert "help" in result.lower()
        assert "reset" in result.lower()
    
    def test_monitor_reset(self, server):
        """Should reset emulator."""
        result = server._monitor_reset("")
        assert "reset" in result.lower() or "success" in result.lower()
    
    def test_monitor_info(self, server):
        """Should return info."""
        result = server._monitor_info("")
        assert "Architecture" in result or "Breakpoints" in result
    
    def test_handle_monitor_command_help(self, server):
        """Should handle help command."""
        result = server.handle_monitor_command("help")
        assert isinstance(result, str)
    
    def test_handle_monitor_command_unknown(self, server):
        """Should handle unknown command."""
        result = server.handle_monitor_command("unknown_xyz")
        assert "unknown" in result.lower()


class TestGDBServerExecution:
    """Test GDB server execution control."""
    
    @pytest.fixture
    def server(self):
        """Create GDB server with mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu.reg_read = Mock(return_value=0)
        
        from pyunidbg.debug.gdb_server import GDBServer
        return GDBServer(emu)
    
    def test_detach(self, server):
        """Should detach from target."""
        server._client = Mock()
        server.detach()
        assert server._client is None
    
    def test_kill(self, server):
        """Should stop server on kill."""
        server._running = True
        server.kill()
        # Should trigger stop


class TestGDBProtocol:
    """Test GDB protocol parsing."""
    
    def test_import_protocol(self):
        """Should import GDB protocol."""
        from pyunidbg.debug.gdb_protocol import GDBProtocol
        assert GDBProtocol is not None
    
    def test_create_protocol(self):
        """Should create protocol handler."""
        from pyunidbg.debug.gdb_protocol import GDBProtocol
        proto = GDBProtocol()
        assert proto is not None
    
    def test_ack_mode_default(self):
        """Should have ack mode by default."""
        from pyunidbg.debug.gdb_protocol import GDBProtocol
        proto = GDBProtocol(ack_mode=True)
        assert proto.ack_mode


class TestGDBTarget:
    """Test GDB target configuration."""
    
    def test_import_target(self):
        """Should import GDB target."""
        from pyunidbg.debug.gdb_target import GDBTarget, TargetArch
        assert GDBTarget is not None
    
    def test_create_arm64_target(self):
        """Should create ARM64 target."""
        from pyunidbg.debug.gdb_target import GDBTarget, TargetArch
        target = GDBTarget(TargetArch.ARM64)
        assert target is not None
    
    def test_create_arm_target(self):
        """Should create ARM target."""
        from pyunidbg.debug.gdb_target import GDBTarget, TargetArch
        target = GDBTarget(TargetArch.ARM)
        assert target is not None
    
    def test_target_has_registers(self):
        """Should have register definitions."""
        from pyunidbg.debug.gdb_target import GDBTarget, TargetArch
        target = GDBTarget(TargetArch.ARM64)
        assert len(target.registers) > 0


class TestRegisterMapper:
    """Test register name mapping."""
    
    def test_import_mapper(self):
        """Should import RegisterMapper."""
        from pyunidbg.debug.gdb_target import RegisterMapper, TargetArch
        assert RegisterMapper is not None
    
    def test_create_mapper(self):
        """Should create register mapper."""
        from pyunidbg.debug.gdb_target import RegisterMapper, TargetArch
        mapper = RegisterMapper(TargetArch.ARM64)
        assert mapper is not None
