"""Comprehensive tests for android/antidebug/proc.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock


class TestDebuggerLibrariesConstant:
    """Tests for DEBUGGER_LIBRARIES constant."""
    
    def test_debugger_libraries_exist(self):
        """Test DEBUGGER_LIBRARIES set exists."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'libfrida' in DEBUGGER_LIBRARIES
        assert 'frida-agent' in DEBUGGER_LIBRARIES
        assert 'frida-gadget' in DEBUGGER_LIBRARIES
        assert 'gdbserver' in DEBUGGER_LIBRARIES
    
    def test_xposed_libraries(self):
        """Test Xposed libraries are in the set."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'libxposed' in DEBUGGER_LIBRARIES
        assert 'substrate' in DEBUGGER_LIBRARIES
    
    def test_ida_libraries(self):
        """Test IDA libraries are in the set."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'android_server' in DEBUGGER_LIBRARIES
        assert 'android_server64' in DEBUGGER_LIBRARIES


class TestDebuggerPortsConstant:
    """Tests for DEBUGGER_PORTS constant."""
    
    def test_debugger_ports_exist(self):
        """Test DEBUGGER_PORTS set exists."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 23946 in DEBUGGER_PORTS  # Frida
        assert 5037 in DEBUGGER_PORTS   # ADB
        assert 5039 in DEBUGGER_PORTS   # GDB
    
    def test_frida_ports(self):
        """Test Frida ports are included."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 23946 in DEBUGGER_PORTS
        assert 27042 in DEBUGGER_PORTS
        assert 27043 in DEBUGGER_PORTS
    
    def test_adb_ports(self):
        """Test ADB ports are included."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 5037 in DEBUGGER_PORTS
        assert 5555 in DEBUGGER_PORTS
    
    def test_jdwp_ports(self):
        """Test JDWP ports are included."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 8700 in DEBUGGER_PORTS
        assert 8600 in DEBUGGER_PORTS


class TestProcState:
    """Tests for ProcState dataclass."""
    
    def test_state_defaults(self):
        """Test ProcState default values."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        assert state.status_reads == 0
        assert state.maps_reads == 0
        assert state.cmdline_reads == 0
        assert state.net_reads == 0
    
    def test_state_hidden_libraries_initialized(self):
        """Test hidden libraries are initialized from DEBUGGER_LIBRARIES."""
        from pyunidbg.android.antidebug.proc import ProcState, DEBUGGER_LIBRARIES
        state = ProcState()
        assert 'libfrida' in state.hidden_libraries
    
    def test_state_hidden_ports_initialized(self):
        """Test hidden ports are initialized from DEBUGGER_PORTS."""
        from pyunidbg.android.antidebug.proc import ProcState, DEBUGGER_PORTS
        state = ProcState()
        assert 23946 in state.hidden_ports
    
    def test_state_file_overrides_empty(self):
        """Test file_overrides dict is empty by default."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        assert state.file_overrides == {}
    
    def test_state_mutable(self):
        """Test state is mutable."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        state.status_reads = 5
        state.hidden_libraries.add("custom_lib")
        state.file_overrides["/proc/test"] = b"data"
        assert state.status_reads == 5
        assert "custom_lib" in state.hidden_libraries
        assert state.file_overrides["/proc/test"] == b"data"


class TestProcBypass:
    """Tests for ProcBypass class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.memory = Mock()
        emu.vfs = Mock()
        return emu
    
    def test_creation(self, mock_emulator):
        """Test ProcBypass creation."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        bypass = ProcBypass(mock_emulator)
        assert bypass.emulator == mock_emulator
    
    def test_state_initialized(self, mock_emulator):
        """Test state is initialized."""
        from pyunidbg.android.antidebug.proc import ProcBypass, ProcState
        bypass = ProcBypass(mock_emulator)
        assert isinstance(bypass.state, ProcState)


class TestHiddenLibrariesDefaults:
    """Tests for hidden library default values."""
    
    def test_contains_frida_variants(self):
        """Test all Frida variants are hidden."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'libfrida' in DEBUGGER_LIBRARIES
        assert 'frida-agent' in DEBUGGER_LIBRARIES
        assert 'frida-gadget' in DEBUGGER_LIBRARIES
    
    def test_contains_debugger_servers(self):
        """Test debugger servers are hidden."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'gdbserver' in DEBUGGER_LIBRARIES
        assert 'lldb-server' in DEBUGGER_LIBRARIES
        assert 'hluda-server' in DEBUGGER_LIBRARIES


class TestHiddenPortsDefaults:
    """Tests for hidden port default values."""
    
    def test_ida_ports(self):
        """Test IDA ports are hidden."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 23456 in DEBUGGER_PORTS
        assert 23457 in DEBUGGER_PORTS
    
    def test_gdb_port(self):
        """Test GDB port is hidden."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 5039 in DEBUGGER_PORTS
