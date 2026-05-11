"""
Comprehensive tests for pyunidbg.android.antidebug.bypass module.
Tests anti-debugging bypass functionality.
"""

import pytest
from unittest.mock import MagicMock, patch


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock emulator."""
    emulator = MagicMock()
    return emulator


# ==================== BypassProfile Tests ====================

class TestBypassProfile:
    def test_bypass_profile_creation(self):
        from pyunidbg.android.antidebug.bypass import BypassProfile
        profile = BypassProfile(name="test")
        assert profile.name == "test"
        assert profile.timing is True
        assert profile.ptrace is True

    def test_bypass_profile_defaults(self):
        from pyunidbg.android.antidebug.bypass import BypassProfile
        profile = BypassProfile(name="default")
        assert profile.time_acceleration == 1.0
        assert profile.time_frozen is False
        assert profile.min_time_delta_us == 100

    def test_bypass_profile_custom(self):
        from pyunidbg.android.antidebug.bypass import BypassProfile
        profile = BypassProfile(
            name="custom",
            timing=False,
            ptrace=False,
            time_acceleration=2.0,
            extra_hidden_libraries=['lib.so']
        )
        assert profile.timing is False
        assert profile.time_acceleration == 2.0
        assert profile.extra_hidden_libraries == ['lib.so']


class TestPredefinedProfiles:
    def test_profile_full(self):
        from pyunidbg.android.antidebug.bypass import PROFILE_FULL
        assert PROFILE_FULL.name == "full"
        assert PROFILE_FULL.timing is True
        assert PROFILE_FULL.ptrace is True
        assert PROFILE_FULL.proc is True
        assert PROFILE_FULL.signals is True
        assert PROFILE_FULL.java is True

    def test_profile_minimal(self):
        from pyunidbg.android.antidebug.bypass import PROFILE_MINIMAL
        assert PROFILE_MINIMAL.name == "minimal"
        assert PROFILE_MINIMAL.timing is True
        assert PROFILE_MINIMAL.ptrace is True
        assert PROFILE_MINIMAL.proc is False
        assert PROFILE_MINIMAL.signals is False
        assert PROFILE_MINIMAL.java is False

    def test_profile_frida(self):
        from pyunidbg.android.antidebug.bypass import PROFILE_FRIDA
        assert PROFILE_FRIDA.name == "frida"
        assert 'frida' in PROFILE_FRIDA.extra_hidden_libraries
        assert 27042 in PROFILE_FRIDA.extra_hidden_ports

    def test_profile_ida(self):
        from pyunidbg.android.antidebug.bypass import PROFILE_IDA
        assert PROFILE_IDA.name == "ida"
        assert 'android_server' in PROFILE_IDA.extra_hidden_libraries
        assert 23456 in PROFILE_IDA.extra_hidden_ports


# ==================== AntiDebugBypass Tests ====================

class TestAntiDebugBypassCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        assert bypass.emulator == mock_emulator

    def test_bypass_modules_created(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        assert bypass.timing is not None
        assert bypass.ptrace is not None
        assert bypass.proc is not None
        assert bypass.signals is not None
        assert bypass.java is not None


class TestEnableDisable:
    def test_enable_all(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_all()
        assert result is bypass  # Returns self

    def test_disable_all(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.disable_all()
        assert result is bypass

    def test_enable_timing(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_timing()
        assert result is bypass

    def test_enable_ptrace(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_ptrace()
        assert result is bypass

    def test_enable_proc(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_proc()
        assert result is bypass

    def test_enable_signals(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_signals()
        assert result is bypass

    def test_enable_java(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.enable_java()
        assert result is bypass


class TestApplyProfile:
    def test_apply_profile_full(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass, PROFILE_FULL
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.apply_profile(PROFILE_FULL)
        assert result is bypass

    def test_apply_profile_minimal(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass, PROFILE_MINIMAL
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.apply_profile(PROFILE_MINIMAL)
        assert result is bypass

    def test_apply_profile_frida(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass, PROFILE_FRIDA
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.apply_profile(PROFILE_FRIDA)
        assert result is bypass


class TestConvenienceMethods:
    def test_use_frida_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.use_frida_bypass()
        assert result is bypass

    def test_use_ida_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.use_ida_bypass()
        assert result is bypass

    def test_use_minimal_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.use_minimal_bypass()
        assert result is bypass

    def test_hide_library(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.hide_library("mylib.so")
        assert result is bypass

    def test_hide_port(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.hide_port(8080)
        assert result is bypass


class TestTimingMethods:
    def test_set_time_acceleration(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.set_time_acceleration(2.0)
        assert result is bypass

    def test_freeze_time(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.freeze_time(True)
        assert result is bypass

    def test_freeze_time_default(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.freeze_time()
        assert result is bypass


class TestPtraceMethods:
    def test_set_tracer_pid(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.set_tracer_pid(0)
        assert result is bypass


class TestJavaMethods:
    def test_set_system_property(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        result = bypass.set_system_property('ro.debuggable', '0')
        assert result is bypass


class TestStats:
    def test_get_stats(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        stats = bypass.get_stats()
        assert 'timing' in stats
        assert 'ptrace' in stats
        assert 'proc' in stats
        assert 'signals' in stats
        assert 'java' in stats

    def test_get_summary(self, mock_emulator):
        from pyunidbg.android.antidebug.bypass import AntiDebugBypass
        bypass = AntiDebugBypass(mock_emulator)
        bypass.enable_all()
        summary = bypass.get_summary()
        assert "Anti-Debug Bypass Summary" in summary
