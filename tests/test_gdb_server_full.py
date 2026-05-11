"""
Comprehensive tests for pyunidbg.debug.gdb_server module.
Tests GDB remote protocol server functionality.
"""

import pytest
from unittest.mock import MagicMock, patch


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock emulator."""
    emulator = MagicMock()
    emulator.arch = 'arm64'
    emulator.memory = MagicMock()
    emulator._uc = MagicMock()
    return emulator


# ==================== Enum Tests ====================

class TestServerState:
    def test_server_states(self):
        from pyunidbg.debug.gdb_server import ServerState
        assert ServerState.STOPPED.value == "stopped"
        assert ServerState.STARTING.value == "starting"
        assert ServerState.RUNNING.value == "running"
        assert ServerState.CONNECTED.value == "connected"
        assert ServerState.DEBUGGING.value == "debugging"
        assert ServerState.SHUTTING_DOWN.value == "shutting_down"


# ==================== Data Classes Tests ====================

class TestBreakpoint:
    def test_breakpoint_creation(self):
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.hardware is False
        assert bp.enabled is True
        assert bp.hit_count == 0

    def test_breakpoint_hardware(self):
        from pyunidbg.debug.gdb_server import Breakpoint
        bp = Breakpoint(address=0x1000, hardware=True)
        assert bp.hardware is True

    def test_breakpoint_hash(self):
        from pyunidbg.debug.gdb_server import Breakpoint
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x1000)
        assert hash(bp1) == hash(bp2)


class TestWatchpoint:
    def test_watchpoint_creation(self):
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4)
        assert wp.address == 0x1000
        assert wp.size == 4
        assert wp.read is False
        assert wp.write is False
        assert wp.enabled is True

    def test_watchpoint_read_write(self):
        from pyunidbg.debug.gdb_server import Watchpoint
        wp = Watchpoint(address=0x1000, size=4, read=True, write=True)
        assert wp.read is True
        assert wp.write is True

    def test_watchpoint_hash(self):
        from pyunidbg.debug.gdb_server import Watchpoint
        wp1 = Watchpoint(address=0x1000, size=4)
        wp2 = Watchpoint(address=0x1000, size=4)
        assert hash(wp1) == hash(wp2)


# ==================== GDBServer Creation Tests ====================

class TestGDBServerCreation:
    def test_creation_default_params(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.emulator == mock_emulator
        assert server.host == 'localhost'
        assert server.port == 1234

    def test_creation_custom_port(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator, port=4444)
        assert server.port == 4444

    def test_creation_custom_host(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator, host='0.0.0.0')
        assert server.host == '0.0.0.0'

    def test_initial_state(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        assert server.state == ServerState.STOPPED
        assert server._running is False

    def test_breakpoints_empty(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert len(server._breakpoints) == 0
        assert len(server._watchpoints) == 0


# ==================== Architecture Detection Tests ====================

class TestArchDetection:
    def test_detect_arch_arm64(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        mock_emulator.arch = 'arm64'
        server = GDBServer(mock_emulator)
        # Should detect ARM64

    def test_detect_arch_arm(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        mock_emulator.arch = 'arm'
        server = GDBServer(mock_emulator)
        # Should detect ARM

    def test_arch_override(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer, TargetArch
        from pyunidbg.debug.gdb_target import TargetArch
        server = GDBServer(mock_emulator, arch='arm')
        assert server._arch == TargetArch.ARM


# ==================== Properties Tests ====================

class TestProperties:
    def test_is_running_false_when_stopped(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        server.state = ServerState.STOPPED
        assert server.is_running is False

    def test_is_running_true_when_running(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        server.state = ServerState.RUNNING
        assert server.is_running is True

    def test_is_connected_false_when_running(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        server.state = ServerState.RUNNING
        assert server.is_connected is False

    def test_is_connected_true_when_connected(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer, ServerState
        server = GDBServer(mock_emulator)
        server.state = ServerState.CONNECTED
        assert server.is_connected is True


# ==================== Breakpoint Constants Tests ====================

class TestBreakpointConstants:
    def test_arm_bkpt(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert len(server.ARM_BKPT) == 4

    def test_arm_thumb_bkpt(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert len(server.ARM_THUMB_BKPT) == 2

    def test_arm64_brk(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert len(server.ARM64_BRK) == 4


# ==================== Monitor Commands Tests ====================

class TestMonitorCommands:
    def test_monitor_commands_registered(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert 'help' in server._monitor_commands
        assert 'reset' in server._monitor_commands
        assert 'info' in server._monitor_commands
        assert 'regs' in server._monitor_commands

    def test_monitor_help(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        result = server._monitor_help("")
        assert isinstance(result, str)

    def test_monitor_info(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        result = server._monitor_info("")
        assert isinstance(result, str)


# ==================== Protocol Integration Tests ====================

class TestProtocolIntegration:
    def test_protocol_created(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.protocol is not None

    def test_target_created(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.target is not None

    def test_handler_created(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.handler is not None

    def test_reg_mapper_created(self, mock_emulator):
        from pyunidbg.debug.gdb_server import GDBServer
        server = GDBServer(mock_emulator)
        assert server.reg_mapper is not None
