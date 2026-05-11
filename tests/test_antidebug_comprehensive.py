"""
Comprehensive tests for pyunidbg.android.antidebug module.

Tests bypass.py, timing.py, ptrace.py, proc.py, signals.py, and java_debug.py.
"""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import dataclass


# ============== Fixtures ==============

@pytest.fixture
def mock_emulator():
    """Create a mock emulator."""
    emulator = MagicMock()
    emulator.memory = MagicMock()
    emulator.cpu = MagicMock()
    return emulator


# ============== BypassProfile Tests ==============

class TestBypassProfile:
    """Tests for BypassProfile dataclass."""
    
    def test_create_profile(self):
        """Should create bypass profile."""
        from pyunidbg.android.antidebug.bypass import BypassProfile
        
        profile = BypassProfile(name="test")
        
        assert profile.name == "test"
    
    def test_profile_defaults(self):
        """Should have correct defaults."""
        from pyunidbg.android.antidebug.bypass import BypassProfile
        
        profile = BypassProfile(name="test")
        
        assert profile.timing is True
        assert profile.ptrace is True
        assert profile.proc is True
        assert profile.signals is True
        assert profile.java is True
        assert profile.time_acceleration == 1.0
        assert profile.time_frozen is False
        assert profile.min_time_delta_us == 100
    
    def test_profile_custom_values(self):
        """Should accept custom values."""
        from pyunidbg.android.antidebug.bypass import BypassProfile
        
        profile = BypassProfile(
            name="custom",
            timing=False,
            ptrace=False,
            time_acceleration=2.0,
        )
        
        assert profile.timing is False
        assert profile.ptrace is False
        assert profile.time_acceleration == 2.0
    
    def test_profile_extra_hidden(self):
        """Should accept extra hidden items."""
        from pyunidbg.android.antidebug.bypass import BypassProfile
        
        profile = BypassProfile(
            name="hidden",
            extra_hidden_libraries=['lib1.so', 'lib2.so'],
            extra_hidden_ports=[1234, 5678],
        )
        
        assert profile.extra_hidden_libraries == ['lib1.so', 'lib2.so']
        assert profile.extra_hidden_ports == [1234, 5678]


class TestPredefinedProfiles:
    """Tests for predefined bypass profiles."""
    
    def test_profile_full(self):
        """Should have full profile."""
        from pyunidbg.android.antidebug.bypass import PROFILE_FULL
        
        assert PROFILE_FULL.name == "full"
        assert PROFILE_FULL.timing is True
        assert PROFILE_FULL.ptrace is True
        assert PROFILE_FULL.proc is True
        assert PROFILE_FULL.signals is True
        assert PROFILE_FULL.java is True
    
    def test_profile_minimal(self):
        """Should have minimal profile."""
        from pyunidbg.android.antidebug.bypass import PROFILE_MINIMAL
        
        assert PROFILE_MINIMAL.name == "minimal"
        assert PROFILE_MINIMAL.timing is True
        assert PROFILE_MINIMAL.ptrace is True
        assert PROFILE_MINIMAL.proc is False
        assert PROFILE_MINIMAL.signals is False
        assert PROFILE_MINIMAL.java is False
    
    def test_profile_frida(self):
        """Should have frida profile with hidden libs and ports."""
        from pyunidbg.android.antidebug.bypass import PROFILE_FRIDA
        
        assert PROFILE_FRIDA.name == "frida"
        assert 'frida' in PROFILE_FRIDA.extra_hidden_libraries
        assert 'gadget' in PROFILE_FRIDA.extra_hidden_libraries
        assert 27042 in PROFILE_FRIDA.extra_hidden_ports
    
    def test_profile_ida(self):
        """Should have IDA profile."""
        from pyunidbg.android.antidebug.bypass import PROFILE_IDA
        
        assert PROFILE_IDA.name == "ida"
        assert 'android_server' in PROFILE_IDA.extra_hidden_libraries
        assert 23456 in PROFILE_IDA.extra_hidden_ports


# ============== AntiDebugBypass Tests ==============

class TestAntiDebugBypassCreation:
    """Tests for AntiDebugBypass initialization."""
    
    def test_create_bypass(self, mock_emulator):
        """Should create bypass instance."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass is not None
        assert bypass.emulator is mock_emulator
    
    def test_creates_timing_bypass(self, mock_emulator):
        """Should create timing bypass module."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass.timing is not None
    
    def test_creates_ptrace_bypass(self, mock_emulator):
        """Should create ptrace bypass module."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass.ptrace is not None
    
    def test_creates_proc_bypass(self, mock_emulator):
        """Should create proc bypass module."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass.proc is not None
    
    def test_creates_signals_bypass(self, mock_emulator):
        """Should create signals bypass module."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass.signals is not None
    
    def test_creates_java_bypass(self, mock_emulator):
        """Should create java bypass module."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass.java is not None


class TestAntiDebugBypassEnableDisable:
    """Tests for enabling/disabling bypasses."""
    
    def test_enable_all(self, mock_emulator):
        """Should enable all bypasses."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_all()
        
        assert result is bypass  # Returns self for chaining
    
    def test_disable_all(self, mock_emulator):
        """Should disable all bypasses."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        bypass.enable_all()
        result = bypass.disable_all()
        
        assert result is bypass
    
    def test_enable_timing(self, mock_emulator):
        """Should enable timing bypass only."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_timing()
        
        assert result is bypass
    
    def test_enable_ptrace(self, mock_emulator):
        """Should enable ptrace bypass only."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_ptrace()
        
        assert result is bypass
    
    def test_enable_proc(self, mock_emulator):
        """Should enable proc bypass only."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_proc()
        
        assert result is bypass
    
    def test_enable_signals(self, mock_emulator):
        """Should enable signals bypass only."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_signals()
        
        assert result is bypass
    
    def test_enable_java(self, mock_emulator):
        """Should enable java bypass only."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_java()
        
        assert result is bypass


class TestAntiDebugBypassProfiles:
    """Tests for profile application."""
    
    def test_apply_profile(self, mock_emulator):
        """Should apply a bypass profile."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass, PROFILE_FULL
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.apply_profile(PROFILE_FULL)
        
        assert result is bypass
    
    def test_use_frida_bypass(self, mock_emulator):
        """Should apply frida profile."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.use_frida_bypass()
        
        assert result is bypass
    
    def test_use_ida_bypass(self, mock_emulator):
        """Should apply IDA profile."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.use_ida_bypass()
        
        assert result is bypass
    
    def test_use_minimal_bypass(self, mock_emulator):
        """Should apply minimal profile."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.use_minimal_bypass()
        
        assert result is bypass


class TestAntiDebugBypassConfiguration:
    """Tests for bypass configuration methods."""
    
    def test_hide_library(self, mock_emulator):
        """Should hide a library."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.hide_library("secret.so")
        
        assert result is bypass
    
    def test_hide_port(self, mock_emulator):
        """Should hide a port."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.hide_port(12345)
        
        assert result is bypass
    
    def test_set_time_acceleration(self, mock_emulator):
        """Should set time acceleration."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.set_time_acceleration(2.0)
        
        assert result is bypass
    
    def test_freeze_time(self, mock_emulator):
        """Should freeze time."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.freeze_time(True)
        
        assert result is bypass
    
    def test_set_tracer_pid(self, mock_emulator):
        """Should set tracer PID."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.set_tracer_pid(0)
        
        assert result is bypass
    
    def test_set_system_property(self, mock_emulator):
        """Should set system property."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.set_system_property('ro.debuggable', '0')
        
        assert result is bypass


class TestAntiDebugBypassStats:
    """Tests for stats and summary."""
    
    def test_get_stats(self, mock_emulator):
        """Should get stats dictionary."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        stats = bypass.get_stats()
        
        assert isinstance(stats, dict)
        assert 'timing' in stats
        assert 'ptrace' in stats
        assert 'proc' in stats
        assert 'signals' in stats
        assert 'java' in stats
    
    def test_get_summary(self, mock_emulator):
        """Should get summary string."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        summary = bypass.get_summary()
        
        assert isinstance(summary, str)
        assert "Anti-Debug Bypass Summary" in summary


# ============== ClockId Enum Tests ==============

class TestClockId:
    """Tests for ClockId enum."""
    
    def test_clock_realtime(self):
        """Should have CLOCK_REALTIME."""
        from pyunidbg.android.antidebug.timing import ClockId
        
        assert ClockId.CLOCK_REALTIME == 0
    
    def test_clock_monotonic(self):
        """Should have CLOCK_MONOTONIC."""
        from pyunidbg.android.antidebug.timing import ClockId
        
        assert ClockId.CLOCK_MONOTONIC == 1
    
    def test_clock_boottime(self):
        """Should have CLOCK_BOOTTIME."""
        from pyunidbg.android.antidebug.timing import ClockId
        
        assert ClockId.CLOCK_BOOTTIME == 7


# ============== TimingState Tests ==============

class TestTimingState:
    """Tests for TimingState dataclass."""
    
    def test_create_state(self):
        """Should create timing state."""
        from pyunidbg.android.antidebug.timing import TimingState
        
        state = TimingState()
        
        assert state is not None
    
    def test_default_acceleration(self):
        """Should default to 1.0 acceleration."""
        from pyunidbg.android.antidebug.timing import TimingState
        
        state = TimingState()
        
        assert state.acceleration == 1.0
    
    def test_default_not_frozen(self):
        """Should default to not frozen."""
        from pyunidbg.android.antidebug.timing import TimingState
        
        state = TimingState()
        
        assert state.frozen is False
    
    def test_call_counters_zero(self):
        """Should start with zero call counters."""
        from pyunidbg.android.antidebug.timing import TimingState
        
        state = TimingState()
        
        assert state.gettimeofday_calls == 0
        assert state.clock_gettime_calls == 0
        assert state.time_calls == 0
    
    def test_min_delta_default(self):
        """Should have default min_delta_us."""
        from pyunidbg.android.antidebug.timing import TimingState
        
        state = TimingState()
        
        assert state.min_delta_us == 100


# ============== TimingBypass Tests ==============

class TestTimingBypassCreation:
    """Tests for TimingBypass initialization."""
    
    def test_create_timing_bypass(self, mock_emulator):
        """Should create timing bypass."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass is not None
        assert bypass.emulator is mock_emulator
    
    def test_not_enabled_initially(self, mock_emulator):
        """Should not be enabled initially."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass._enabled is False
    
    def test_has_state(self, mock_emulator):
        """Should have state object."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass.state is not None


class TestTimingBypassEnableDisable:
    """Tests for enable/disable."""
    
    def test_enable(self, mock_emulator):
        """Should enable bypass."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        
        assert bypass._enabled is True
    
    def test_disable(self, mock_emulator):
        """Should disable bypass."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        bypass.disable()
        
        assert bypass._enabled is False
    
    def test_enable_twice_safe(self, mock_emulator):
        """Should handle enabling twice."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        bypass.enable()  # Should not raise
        
        assert bypass._enabled is True
    
    def test_disable_when_not_enabled(self, mock_emulator):
        """Should handle disabling when not enabled."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.disable()  # Should not raise


class TestTimingBypassConfiguration:
    """Tests for timing configuration."""
    
    def test_set_acceleration(self, mock_emulator):
        """Should set acceleration factor."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.set_acceleration(2.0)
        
        assert bypass.state.acceleration == 2.0
    
    def test_freeze_time(self, mock_emulator):
        """Should freeze time."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.freeze_time(True)
        
        assert bypass.state.frozen is True
    
    def test_unfreeze_time(self, mock_emulator):
        """Should unfreeze time."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        bypass.freeze_time(True)
        bypass.freeze_time(False)
        
        assert bypass.state.frozen is False


class TestTimingBypassSyscallNumbers:
    """Tests for syscall number definitions."""
    
    def test_arm64_gettimeofday(self, mock_emulator):
        """Should have ARM64 gettimeofday syscall."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass._syscalls_arm64['gettimeofday'] == 169
    
    def test_arm64_clock_gettime(self, mock_emulator):
        """Should have ARM64 clock_gettime syscall."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass._syscalls_arm64['clock_gettime'] == 113
    
    def test_arm32_gettimeofday(self, mock_emulator):
        """Should have ARM32 gettimeofday syscall."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass._syscalls_arm32['gettimeofday'] == 78
    
    def test_arm32_clock_gettime(self, mock_emulator):
        """Should have ARM32 clock_gettime syscall."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        
        assert bypass._syscalls_arm32['clock_gettime'] == 263


# ============== PtraceBypass Tests ==============

class TestPtraceBypassCreation:
    """Tests for PtraceBypass initialization."""
    
    def test_create_ptrace_bypass(self, mock_emulator):
        """Should create ptrace bypass."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        bypass = PtraceBypass(mock_emulator)
        
        assert bypass is not None


class TestPtraceBypassEnableDisable:
    """Tests for enable/disable."""
    
    def test_enable(self, mock_emulator):
        """Should enable bypass."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        bypass = PtraceBypass(mock_emulator)
        bypass.enable()
        
        assert bypass._enabled is True
    
    def test_disable(self, mock_emulator):
        """Should disable bypass."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        bypass = PtraceBypass(mock_emulator)
        bypass.enable()
        bypass.disable()
        
        assert bypass._enabled is False


class TestPtraceBypassConfiguration:
    """Tests for ptrace configuration."""
    
    def test_set_tracer_pid(self, mock_emulator):
        """Should set tracer PID."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        bypass = PtraceBypass(mock_emulator)
        bypass.set_tracer_pid(0)
        
        assert bypass.state.tracer_pid == 0
    
    def test_set_tracer_pid_nonzero(self, mock_emulator):
        """Should allow non-zero tracer PID."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        bypass = PtraceBypass(mock_emulator)
        bypass.set_tracer_pid(1234)
        
        assert bypass.state.tracer_pid == 1234


# ============== ProcBypass Tests ==============

class TestProcBypassCreation:
    """Tests for ProcBypass initialization."""
    
    def test_create_proc_bypass(self, mock_emulator):
        """Should create proc bypass."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        
        assert bypass is not None


class TestProcBypassEnableDisable:
    """Tests for enable/disable."""
    
    def test_enable(self, mock_emulator):
        """Should enable bypass."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        bypass.enable()
        
        assert bypass._enabled is True
    
    def test_disable(self, mock_emulator):
        """Should disable bypass."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        bypass.enable()
        bypass.disable()
        
        assert bypass._enabled is False


class TestProcBypassConfiguration:
    """Tests for proc configuration."""
    
    def test_add_hidden_library(self, mock_emulator):
        """Should add hidden library."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        bypass.add_hidden_library("secret.so")
        
        assert "secret.so" in bypass.state.hidden_libraries
    
    def test_add_hidden_port(self, mock_emulator):
        """Should add hidden port."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        bypass.add_hidden_port(12345)
        
        assert 12345 in bypass.state.hidden_ports
    
    def test_add_multiple_libraries(self, mock_emulator):
        """Should add multiple hidden libraries."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        bypass.add_hidden_library("lib1.so")
        bypass.add_hidden_library("lib2.so")
        
        assert "lib1.so" in bypass.state.hidden_libraries
        assert "lib2.so" in bypass.state.hidden_libraries


# ============== SignalBypass Tests ==============

class TestSignalBypassCreation:
    """Tests for SignalBypass initialization."""
    
    def test_create_signal_bypass(self, mock_emulator):
        """Should create signal bypass."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        
        bypass = SignalBypass(mock_emulator)
        
        assert bypass is not None


class TestSignalBypassEnableDisable:
    """Tests for enable/disable."""
    
    def test_enable(self, mock_emulator):
        """Should enable bypass."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        
        bypass = SignalBypass(mock_emulator)
        bypass.enable()
        
        assert bypass._enabled is True
    
    def test_disable(self, mock_emulator):
        """Should disable bypass."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        
        bypass = SignalBypass(mock_emulator)
        bypass.enable()
        bypass.disable()
        
        assert bypass._enabled is False


# ============== JavaDebugBypass Tests ==============

class TestJavaDebugBypassCreation:
    """Tests for JavaDebugBypass initialization."""
    
    def test_create_java_bypass(self, mock_emulator):
        """Should create java debug bypass."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        
        bypass = JavaDebugBypass(mock_emulator)
        
        assert bypass is not None


class TestJavaDebugBypassEnableDisable:
    """Tests for enable/disable."""
    
    def test_enable(self, mock_emulator):
        """Should enable bypass."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        
        bypass = JavaDebugBypass(mock_emulator)
        bypass.enable()
        
        assert bypass._enabled is True
    
    def test_disable(self, mock_emulator):
        """Should disable bypass."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        
        bypass = JavaDebugBypass(mock_emulator)
        bypass.enable()
        bypass.disable()
        
        assert bypass._enabled is False


class TestJavaDebugBypassConfiguration:
    """Tests for java debug configuration."""
    
    def test_set_property(self, mock_emulator):
        """Should set system property."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        
        bypass = JavaDebugBypass(mock_emulator)
        bypass.set_property('ro.debuggable', '0')
        
        assert bypass.state.properties.get('ro.debuggable') == '0'
    
    def test_set_multiple_properties(self, mock_emulator):
        """Should set multiple properties."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        
        bypass = JavaDebugBypass(mock_emulator)
        bypass.set_property('ro.debuggable', '0')
        bypass.set_property('ro.secure', '1')
        
        assert bypass.state.properties.get('ro.debuggable') == '0'
        assert bypass.state.properties.get('ro.secure') == '1'


# ============== Stats/Summary Tests ==============

class TestBypassStats:
    """Tests for getting bypass stats."""
    
    def test_timing_get_stats(self, mock_emulator):
        """Should get timing stats."""
        from pyunidbg.android.antidebug.timing import TimingBypass
        
        bypass = TimingBypass(mock_emulator)
        stats = bypass.get_stats()
        
        assert isinstance(stats, dict)
        assert 'enabled' in stats
    
    def test_ptrace_get_stats(self, mock_emulator):
        """Should get ptrace stats."""
        from pyunidbg.android.antidebug.ptrace import PtraceBypass
        
        bypass = PtraceBypass(mock_emulator)
        stats = bypass.get_stats()
        
        assert isinstance(stats, dict)
        assert 'enabled' in stats
    
    def test_proc_get_stats(self, mock_emulator):
        """Should get proc stats."""
        from pyunidbg.android.antidebug.proc import ProcBypass
        
        bypass = ProcBypass(mock_emulator)
        stats = bypass.get_stats()
        
        assert isinstance(stats, dict)
        assert 'enabled' in stats
    
    def test_signals_get_stats(self, mock_emulator):
        """Should get signals stats."""
        from pyunidbg.android.antidebug.signals import SignalBypass
        
        bypass = SignalBypass(mock_emulator)
        stats = bypass.get_stats()
        
        assert isinstance(stats, dict)
        assert 'enabled' in stats
    
    def test_java_get_stats(self, mock_emulator):
        """Should get java stats."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        
        bypass = JavaDebugBypass(mock_emulator)
        stats = bypass.get_stats()
        
        assert isinstance(stats, dict)
        assert 'enabled' in stats


# ============== Method Chaining Tests ==============

class TestMethodChaining:
    """Tests for method chaining support."""
    
    def test_bypass_chaining(self, mock_emulator):
        """Should support method chaining."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        result = (bypass
            .enable_timing()
            .enable_ptrace()
            .set_time_acceleration(1.5)
            .hide_library("test.so"))
        
        assert result is bypass
    
    def test_all_methods_return_self(self, mock_emulator):
        """All configuration methods should return self."""
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        
        bypass = AntiDebugBypass(mock_emulator)
        
        assert bypass.enable_all() is bypass
        assert bypass.disable_all() is bypass
        assert bypass.hide_library("x") is bypass
        assert bypass.hide_port(123) is bypass
        assert bypass.set_time_acceleration(1.0) is bypass
        assert bypass.freeze_time() is bypass
        assert bypass.set_tracer_pid(0) is bypass
        assert bypass.set_system_property("k", "v") is bypass
