"""
Comprehensive tests for pyunidbg.android.antidebug.proc module.
"""

import pytest
from unittest.mock import MagicMock, PropertyMock


class TestConstants:
    """Tests for module-level constants."""
    
    def test_debugger_libraries_includes_frida(self):
        """Test DEBUGGER_LIBRARIES includes frida."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'libfrida' in DEBUGGER_LIBRARIES
        assert 'frida-agent' in DEBUGGER_LIBRARIES
        assert 'frida-gadget' in DEBUGGER_LIBRARIES
    
    def test_debugger_libraries_includes_ida(self):
        """Test DEBUGGER_LIBRARIES includes IDA."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'android_server' in DEBUGGER_LIBRARIES
        assert 'android_server64' in DEBUGGER_LIBRARIES
    
    def test_debugger_libraries_includes_gdb(self):
        """Test DEBUGGER_LIBRARIES includes GDB."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'gdbserver' in DEBUGGER_LIBRARIES
        assert 'libgdb' in DEBUGGER_LIBRARIES
    
    def test_debugger_libraries_includes_xposed(self):
        """Test DEBUGGER_LIBRARIES includes Xposed."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_LIBRARIES
        assert 'libxposed' in DEBUGGER_LIBRARIES
    
    def test_debugger_ports_includes_frida(self):
        """Test DEBUGGER_PORTS includes Frida ports."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 23946 in DEBUGGER_PORTS
        assert 27042 in DEBUGGER_PORTS
        assert 27043 in DEBUGGER_PORTS
    
    def test_debugger_ports_includes_adb(self):
        """Test DEBUGGER_PORTS includes ADB ports."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 5037 in DEBUGGER_PORTS
        assert 5555 in DEBUGGER_PORTS
    
    def test_debugger_ports_includes_ida(self):
        """Test DEBUGGER_PORTS includes IDA ports."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 23456 in DEBUGGER_PORTS
        assert 23457 in DEBUGGER_PORTS
    
    def test_debugger_ports_includes_jdwp(self):
        """Test DEBUGGER_PORTS includes JDWP ports."""
        from pyunidbg.android.antidebug.proc import DEBUGGER_PORTS
        assert 8700 in DEBUGGER_PORTS
        assert 8600 in DEBUGGER_PORTS


class TestProcState:
    """Tests for ProcState dataclass."""
    
    def test_default_hidden_libraries(self):
        """Test default hidden libraries from DEBUGGER_LIBRARIES."""
        from pyunidbg.android.antidebug.proc import ProcState, DEBUGGER_LIBRARIES
        state = ProcState()
        assert state.hidden_libraries == DEBUGGER_LIBRARIES
    
    def test_default_hidden_ports(self):
        """Test default hidden ports from DEBUGGER_PORTS."""
        from pyunidbg.android.antidebug.proc import ProcState, DEBUGGER_PORTS
        state = ProcState()
        assert state.hidden_ports == DEBUGGER_PORTS
    
    def test_default_counters_zero(self):
        """Test default counters are zero."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        assert state.status_reads == 0
        assert state.maps_reads == 0
        assert state.cmdline_reads == 0
        assert state.net_reads == 0
    
    def test_default_file_overrides_empty(self):
        """Test default file overrides is empty."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        assert state.file_overrides == {}
    
    def test_custom_hidden_libraries(self):
        """Test custom hidden libraries."""
        from pyunidbg.android.antidebug.proc import ProcState
        custom = {'custom_lib1', 'custom_lib2'}
        state = ProcState(hidden_libraries=custom)
        assert state.hidden_libraries == custom
    
    def test_custom_hidden_ports(self):
        """Test custom hidden ports."""
        from pyunidbg.android.antidebug.proc import ProcState
        custom = {1234, 5678}
        state = ProcState(hidden_ports=custom)
        assert state.hidden_ports == custom
    
    def test_hidden_libraries_is_mutable(self):
        """Test hidden libraries set is mutable."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        state.hidden_libraries.add('new_lib')
        assert 'new_lib' in state.hidden_libraries
    
    def test_hidden_ports_is_mutable(self):
        """Test hidden ports set is mutable."""
        from pyunidbg.android.antidebug.proc import ProcState
        state = ProcState()
        state.hidden_ports.add(9999)
        assert 9999 in state.hidden_ports


class TestProcBypassInit:
    """Tests for ProcBypass initialization."""
    
    def test_init_sets_emulator(self):
        """Test emulator is set."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        bypass = ProcBypass(emulator)
        assert bypass.emulator is emulator
    
    def test_init_creates_state(self):
        """Test state is created."""
        from pyunidbg.android.antidebug.proc import ProcBypass, ProcState
        emulator = MagicMock()
        bypass = ProcBypass(emulator)
        assert isinstance(bypass.state, ProcState)
    
    def test_init_disabled_by_default(self):
        """Test bypass is disabled by default."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        bypass = ProcBypass(emulator)
        assert bypass._enabled is False


class TestProcBypassEnableDisable:
    """Tests for enable/disable methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        # Don't have virtual_filesystem by default
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_enable_sets_enabled(self, bypass):
        """Test enable sets _enabled flag."""
        bypass.enable()
        assert bypass._enabled is True
    
    def test_enable_resets_state(self, bypass):
        """Test enable resets state."""
        bypass.state.status_reads = 100
        bypass.enable()
        assert bypass.state.status_reads == 0
    
    def test_enable_twice_no_error(self, bypass):
        """Test enable can be called twice."""
        bypass.enable()
        bypass.enable()
        assert bypass._enabled is True
    
    def test_disable_sets_disabled(self, bypass):
        """Test disable clears _enabled flag."""
        bypass.enable()
        bypass.disable()
        assert bypass._enabled is False
    
    def test_disable_when_not_enabled(self, bypass):
        """Test disable when already disabled."""
        bypass.disable()
        assert bypass._enabled is False
    
    def test_enable_with_virtual_filesystem(self):
        """Test enable sets up virtual files."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        emulator.virtual_filesystem = MagicMock()
        emulator.virtual_filesystem.register_dynamic_file = MagicMock()
        bypass = ProcBypass(emulator)
        bypass.enable()
        assert bypass._enabled is True
    
    def test_enable_with_add_file_fallback(self):
        """Test enable uses add_file fallback."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        emulator.pid = 1234
        vfs = MagicMock()
        # No register_dynamic_file, use add_file instead
        del vfs.register_dynamic_file
        vfs.add_file = MagicMock()
        emulator.virtual_filesystem = vfs
        bypass = ProcBypass(emulator)
        bypass.enable()
        assert vfs.add_file.called


class TestProcBypassConfiguration:
    """Tests for configuration methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_add_hidden_library(self, bypass):
        """Test adding hidden library."""
        bypass.add_hidden_library('my_debug_lib')
        assert 'my_debug_lib' in bypass.state.hidden_libraries
    
    def test_add_hidden_library_lowercased(self, bypass):
        """Test library name is lowercased."""
        bypass.add_hidden_library('MyDebugLib')
        assert 'mydebuglib' in bypass.state.hidden_libraries
    
    def test_add_hidden_port(self, bypass):
        """Test adding hidden port."""
        bypass.add_hidden_port(9999)
        assert 9999 in bypass.state.hidden_ports
    
    def test_set_file_override(self, bypass):
        """Test setting file override."""
        bypass.set_file_override('/proc/self/custom', b'custom content')
        assert bypass.state.file_overrides['/proc/self/custom'] == b'custom content'
    
    def test_set_file_override_replaces(self, bypass):
        """Test file override replaces existing."""
        bypass.set_file_override('/proc/test', b'old')
        bypass.set_file_override('/proc/test', b'new')
        assert bypass.state.file_overrides['/proc/test'] == b'new'


class TestGenerateStatus:
    """Tests for _generate_status method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        emulator.pid = 5678
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_status_returns_bytes(self, bypass):
        """Test _generate_status returns bytes."""
        result = bypass._generate_status()
        assert isinstance(result, bytes)
    
    def test_generate_status_increments_counter(self, bypass):
        """Test _generate_status increments counter."""
        bypass._generate_status()
        assert bypass.state.status_reads == 1
        bypass._generate_status()
        assert bypass.state.status_reads == 2
    
    def test_generate_status_contains_tracerpid_zero(self, bypass):
        """Test status contains TracerPid: 0."""
        result = bypass._generate_status()
        assert b'TracerPid:\t0' in result
    
    def test_generate_status_contains_pid(self, bypass):
        """Test status contains correct PID."""
        result = bypass._generate_status()
        assert b'Pid:\t5678' in result
    
    def test_generate_status_contains_sleeping_state(self, bypass):
        """Test status contains sleeping state."""
        result = bypass._generate_status()
        assert b'State:\tS (sleeping)' in result
    
    def test_generate_status_uses_default_pid(self):
        """Test status uses default pid if not set."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.pid
        del emulator.virtual_filesystem
        bypass = ProcBypass(emulator)
        result = bypass._generate_status()
        assert b'Pid:\t1234' in result


class TestGenerateStat:
    """Tests for _generate_stat method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        emulator.pid = 5678
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_stat_returns_bytes(self, bypass):
        """Test _generate_stat returns bytes."""
        result = bypass._generate_stat()
        assert isinstance(result, bytes)
    
    def test_generate_stat_starts_with_pid(self, bypass):
        """Test stat starts with PID."""
        result = bypass._generate_stat()
        assert result.startswith(b'5678 ')
    
    def test_generate_stat_contains_sleeping_state(self, bypass):
        """Test stat contains S (sleeping) state."""
        result = bypass._generate_stat()
        assert b') S ' in result


class TestGenerateMaps:
    """Tests for _generate_maps method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_maps_returns_bytes(self, bypass):
        """Test _generate_maps returns bytes."""
        result = bypass._generate_maps()
        assert isinstance(result, bytes)
    
    def test_generate_maps_increments_counter(self, bypass):
        """Test _generate_maps increments counter."""
        bypass._generate_maps()
        assert bypass.state.maps_reads == 1
    
    def test_generate_maps_contains_libc(self, bypass):
        """Test maps contains libc."""
        result = bypass._generate_maps()
        assert b'/system/lib64/libc.so' in result
    
    def test_generate_maps_contains_stack(self, bypass):
        """Test maps contains stack."""
        result = bypass._generate_maps()
        assert b'[stack]' in result
    
    def test_generate_maps_contains_heap(self, bypass):
        """Test maps contains heap."""
        result = bypass._generate_maps()
        assert b'[heap]' in result
    
    def test_generate_maps_no_hidden_libraries(self, bypass):
        """Test maps doesn't contain hidden libraries."""
        # Add a library that's in the generated list
        bypass.add_hidden_library('libc.so')
        result = bypass._generate_maps()
        # Should not contain libc.so after hiding
        assert b'/system/lib64/libc.so' not in result


class TestGenerateCmdline:
    """Tests for _generate_cmdline method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_cmdline_returns_bytes(self, bypass):
        """Test _generate_cmdline returns bytes."""
        result = bypass._generate_cmdline()
        assert isinstance(result, bytes)
    
    def test_generate_cmdline_increments_counter(self, bypass):
        """Test _generate_cmdline increments counter."""
        bypass._generate_cmdline()
        assert bypass.state.cmdline_reads == 1
    
    def test_generate_cmdline_null_terminated(self, bypass):
        """Test cmdline is null-terminated."""
        result = bypass._generate_cmdline()
        assert result.endswith(b'\x00')
    
    def test_generate_cmdline_contains_app_name(self, bypass):
        """Test cmdline contains app name."""
        result = bypass._generate_cmdline()
        assert b'com.example.app' in result


class TestGenerateWchan:
    """Tests for _generate_wchan method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_wchan_returns_bytes(self, bypass):
        """Test _generate_wchan returns bytes."""
        result = bypass._generate_wchan()
        assert isinstance(result, bytes)
    
    def test_generate_wchan_normal_value(self, bypass):
        """Test wchan shows normal wait channel."""
        result = bypass._generate_wchan()
        assert b'ep_poll' in result


class TestGenerateComm:
    """Tests for _generate_comm method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_comm_returns_bytes(self, bypass):
        """Test _generate_comm returns bytes."""
        result = bypass._generate_comm()
        assert isinstance(result, bytes)
    
    def test_generate_comm_contains_process_name(self, bypass):
        """Test comm contains process name."""
        result = bypass._generate_comm()
        assert b'app_process64' in result


class TestGenerateNetTcp:
    """Tests for _generate_net_tcp method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_net_tcp_returns_bytes(self, bypass):
        """Test _generate_net_tcp returns bytes."""
        result = bypass._generate_net_tcp()
        assert isinstance(result, bytes)
    
    def test_generate_net_tcp_increments_counter(self, bypass):
        """Test _generate_net_tcp increments counter."""
        bypass._generate_net_tcp()
        assert bypass.state.net_reads == 1
    
    def test_generate_net_tcp_has_header(self, bypass):
        """Test net/tcp has header line."""
        result = bypass._generate_net_tcp()
        assert b'local_address' in result
        assert b'rem_address' in result
    
    def test_generate_net_tcp_normal_ports(self, bypass):
        """Test net/tcp shows normal ports."""
        result = bypass._generate_net_tcp()
        # Port 80 in hex is 0050
        assert b':0050' in result


class TestGenerateNetTcp6:
    """Tests for _generate_net_tcp6 method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_generate_net_tcp6_returns_bytes(self, bypass):
        """Test _generate_net_tcp6 returns bytes."""
        result = bypass._generate_net_tcp6()
        assert isinstance(result, bytes)
    
    def test_generate_net_tcp6_has_header(self, bypass):
        """Test net/tcp6 has header line."""
        result = bypass._generate_net_tcp6()
        assert b'local_address' in result


class TestFilterMapsContent:
    """Tests for filter_maps_content method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_filter_keeps_normal_libs(self, bypass):
        """Test filter keeps normal libraries."""
        content = b"70000000-70001000 r-xp 00000000 fd:00 12345    /system/lib/libc.so\n"
        result = bypass.filter_maps_content(content)
        assert b'libc.so' in result
    
    def test_filter_removes_frida(self, bypass):
        """Test filter removes frida libraries."""
        content = b"70000000-70001000 r-xp 00000000 fd:00 12345    /data/local/tmp/libfrida-gadget.so\n"
        result = bypass.filter_maps_content(content)
        assert b'libfrida' not in result
    
    def test_filter_removes_xposed(self, bypass):
        """Test filter removes xposed libraries."""
        content = b"70000000-70001000 r-xp 00000000 fd:00 12345    /system/lib/libxposed_art.so\n"
        result = bypass.filter_maps_content(content)
        assert b'libxposed' not in result
    
    def test_filter_removes_custom_hidden(self, bypass):
        """Test filter removes custom hidden libraries."""
        bypass.add_hidden_library('mycustomlib')
        content = b"70000000-70001000 r-xp 00000000 fd:00 12345    /data/app/mycustomlib.so\n"
        result = bypass.filter_maps_content(content)
        assert b'mycustomlib' not in result
    
    def test_filter_multiple_lines(self, bypass):
        """Test filter handles multiple lines."""
        content = (
            b"70000000-70001000 r-xp 00000000 fd:00 12345    /system/lib/libc.so\n"
            b"70001000-70002000 r-xp 00000000 fd:00 12346    /data/tmp/frida-agent.so\n"
            b"70002000-70003000 r-xp 00000000 fd:00 12347    /system/lib/libm.so\n"
        )
        result = bypass.filter_maps_content(content)
        assert b'libc.so' in result
        assert b'frida-agent' not in result
        assert b'libm.so' in result


class TestFilterTcpContent:
    """Tests for filter_tcp_content method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_filter_keeps_normal_ports(self, bypass):
        """Test filter keeps normal ports."""
        content = b"   0: 0100007F:0050 00000000:0000 0A 00000000:00000000\n"  # Port 80
        result = bypass.filter_tcp_content(content)
        assert b':0050' in result
    
    def test_filter_removes_frida_port(self, bypass):
        """Test filter removes Frida port."""
        # Port 23946 in hex is 5D8A
        content = b"   0: 0100007F:5D8A 00000000:0000 0A 00000000:00000000\n"
        result = bypass.filter_tcp_content(content)
        assert b':5D8A' not in result
    
    def test_filter_removes_adb_port(self, bypass):
        """Test filter removes ADB port."""
        # Port 5037 in hex is 13AD
        content = b"   0: 0100007F:13AD 00000000:0000 0A 00000000:00000000\n"
        result = bypass.filter_tcp_content(content)
        assert b':13AD' not in result
    
    def test_filter_removes_custom_port(self, bypass):
        """Test filter removes custom hidden port."""
        bypass.add_hidden_port(9999)
        # Port 9999 in hex is 270F
        content = b"   0: 0100007F:270F 00000000:0000 0A 00000000:00000000\n"
        result = bypass.filter_tcp_content(content)
        assert b':270F' not in result
    
    def test_filter_handles_header(self, bypass):
        """Test filter keeps header line."""
        content = b"  sl  local_address rem_address\n   0: 0100007F:5D8A 00000000:0000\n"
        result = bypass.filter_tcp_content(content)
        assert b'sl  local_address' in result


class TestGetStats:
    """Tests for get_stats method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.proc import ProcBypass
        emulator = MagicMock()
        del emulator.virtual_filesystem
        return ProcBypass(emulator)
    
    def test_get_stats_returns_dict(self, bypass):
        """Test get_stats returns dictionary."""
        result = bypass.get_stats()
        assert isinstance(result, dict)
    
    def test_get_stats_contains_enabled(self, bypass):
        """Test stats contains enabled field."""
        result = bypass.get_stats()
        assert 'enabled' in result
        assert result['enabled'] is False
    
    def test_get_stats_contains_counters(self, bypass):
        """Test stats contains read counters."""
        result = bypass.get_stats()
        assert 'status_reads' in result
        assert 'maps_reads' in result
        assert 'cmdline_reads' in result
        assert 'net_reads' in result
    
    def test_get_stats_contains_hidden_libraries(self, bypass):
        """Test stats contains hidden libraries."""
        result = bypass.get_stats()
        assert 'hidden_libraries' in result
        assert isinstance(result['hidden_libraries'], list)
    
    def test_get_stats_contains_hidden_ports(self, bypass):
        """Test stats contains hidden ports."""
        result = bypass.get_stats()
        assert 'hidden_ports' in result
        assert isinstance(result['hidden_ports'], list)
    
    def test_get_stats_reflects_state(self, bypass):
        """Test stats reflects actual state."""
        bypass.enable()
        bypass._generate_status()
        bypass._generate_status()
        bypass._generate_maps()
        result = bypass.get_stats()
        assert result['enabled'] is True
        assert result['status_reads'] == 2
        assert result['maps_reads'] == 1
    
    def test_get_stats_reflects_custom_hidden(self, bypass):
        """Test stats reflects custom hidden items."""
        bypass.add_hidden_library('customlib')
        bypass.add_hidden_port(9999)
        result = bypass.get_stats()
        assert 'customlib' in result['hidden_libraries']
        assert 9999 in result['hidden_ports']
