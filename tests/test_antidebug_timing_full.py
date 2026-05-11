"""
Comprehensive tests for pyunidbg.android.antidebug.timing module.
Tests timing bypass for anti-debugging.
"""

import pytest
from unittest.mock import MagicMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock emulator."""
    emulator = MagicMock()
    emulator.hooks = MagicMock()
    return emulator


# ==================== Enum Tests ====================

class TestClockId:
    def test_clock_ids(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_REALTIME == 0
        assert ClockId.CLOCK_MONOTONIC == 1
        assert ClockId.CLOCK_PROCESS_CPUTIME_ID == 2
        assert ClockId.CLOCK_THREAD_CPUTIME_ID == 3
        assert ClockId.CLOCK_MONOTONIC_RAW == 4
        assert ClockId.CLOCK_REALTIME_COARSE == 5
        assert ClockId.CLOCK_MONOTONIC_COARSE == 6
        assert ClockId.CLOCK_BOOTTIME == 7


# ==================== TimingState Tests ====================

class TestTimingState:
    def test_creation(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.acceleration == 1.0
        assert state.frozen is False

    def test_defaults(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.emulated_time == 0.0
        assert state.gettimeofday_calls == 0
        assert state.clock_gettime_calls == 0

    def test_min_delta(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.min_delta_us == 100


# ==================== TimingBypass Creation Tests ====================

class TestTimingBypassCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        assert bypass.emulator == mock_emulator
        assert bypass._enabled is False

    def test_state_created(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        assert bypass.state is not None


# ==================== Enable/Disable Tests ====================

class TestEnableDisable:
    def test_enable(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        assert bypass._enabled is True

    def test_enable_twice(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        bypass.enable()
        assert bypass._enabled is True

    def test_disable(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        bypass.disable()
        assert bypass._enabled is False

    def test_disable_not_enabled(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.disable()
        assert bypass._enabled is False


# ==================== Configuration Tests ====================

class TestConfiguration:
    def test_set_acceleration(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.set_acceleration(2.0)
        assert bypass.state.acceleration == 2.0

    def test_set_acceleration_half(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.set_acceleration(0.5)
        assert bypass.state.acceleration == 0.5

    def test_freeze_time(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.freeze_time(True)
        assert bypass.state.frozen is True

    def test_unfreeze_time(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.freeze_time(True)
        bypass.freeze_time(False)
        assert bypass.state.frozen is False

    def test_set_min_delta(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.set_min_delta(50)
        assert bypass.state.min_delta_us == 50


# ==================== Stats Tests ====================

class TestStats:
    def test_get_stats(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        stats = bypass.get_stats()
        assert 'enabled' in stats
        assert 'acceleration' in stats
        assert 'frozen' in stats

    def test_stats_reflects_state(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        bypass.enable()
        bypass.set_acceleration(2.0)
        stats = bypass.get_stats()
        assert stats['enabled'] is True
        assert stats['acceleration'] == 2.0


# ==================== Syscall Numbers Tests ====================

class TestSyscallNumbers:
    def test_arm64_syscalls(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        assert bypass._syscalls_arm64['gettimeofday'] == 169
        assert bypass._syscalls_arm64['clock_gettime'] == 113

    def test_arm32_syscalls(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        bypass = TimingBypass(mock_emulator)
        assert bypass._syscalls_arm32['gettimeofday'] == 78
        assert bypass._syscalls_arm32['clock_gettime'] == 263
