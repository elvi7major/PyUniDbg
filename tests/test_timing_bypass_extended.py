"""
Extended tests for pyunidbg.android.antidebug.timing module.
Tests the TimingBypass and related components.
"""

import pytest
from unittest.mock import MagicMock, patch
import struct


# ==================== ClockId Tests ====================

class TestClockId:
    def test_clock_realtime(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_REALTIME == 0
    
    def test_clock_monotonic(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_MONOTONIC == 1
    
    def test_clock_process_cputime_id(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_PROCESS_CPUTIME_ID == 2
    
    def test_clock_thread_cputime_id(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_THREAD_CPUTIME_ID == 3
    
    def test_clock_monotonic_raw(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_MONOTONIC_RAW == 4
    
    def test_clock_realtime_coarse(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_REALTIME_COARSE == 5
    
    def test_clock_monotonic_coarse(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_MONOTONIC_COARSE == 6
    
    def test_clock_boottime(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_BOOTTIME == 7
    
    def test_clock_realtime_alarm(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_REALTIME_ALARM == 8
    
    def test_clock_boottime_alarm(self):
        from pyunidbg.android.antidebug.timing import ClockId
        assert ClockId.CLOCK_BOOTTIME_ALARM == 9


# ==================== TimingState Tests ====================

class TestTimingState:
    def test_default_creation(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state is not None
    
    def test_default_acceleration(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.acceleration == 1.0
    
    def test_default_frozen(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.frozen is False
    
    def test_default_call_counters(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.gettimeofday_calls == 0
        assert state.clock_gettime_calls == 0
        assert state.time_calls == 0
    
    def test_default_min_delta(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.min_delta_us == 100
    
    def test_base_times_set(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert state.base_real_time > 0
        assert state.base_monotonic >= 0
    
    def test_last_times_dict(self):
        from pyunidbg.android.antidebug.timing import TimingState
        state = TimingState()
        assert isinstance(state.last_times, dict)


# ==================== TimingBypass Tests ====================

class TestTimingBypass:
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu.memory = MagicMock()
        emu.memory.write = MagicMock()
        emu.memory.read = MagicMock(return_value=struct.pack('<QQ', 0, 0))
        return emu
    
    @pytest.fixture
    def timing_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        return TimingBypass(mock_emulator)
    
    def test_creation(self, timing_bypass):
        assert timing_bypass is not None
    
    def test_default_disabled(self, timing_bypass):
        assert timing_bypass._enabled is False
    
    def test_has_state(self, timing_bypass):
        assert timing_bypass.state is not None
    
    def test_enable(self, timing_bypass):
        timing_bypass.enable()
        assert timing_bypass._enabled is True
    
    def test_enable_twice_safe(self, timing_bypass):
        timing_bypass.enable()
        timing_bypass.enable()  # Should not raise
        assert timing_bypass._enabled is True
    
    def test_disable(self, timing_bypass):
        timing_bypass.enable()
        timing_bypass.disable()
        assert timing_bypass._enabled is False
    
    def test_disable_when_not_enabled(self, timing_bypass):
        timing_bypass.disable()  # Should not raise
        assert timing_bypass._enabled is False
    
    def test_set_acceleration(self, timing_bypass):
        timing_bypass.set_acceleration(2.0)
        assert timing_bypass.state.acceleration == 2.0
    
    def test_set_acceleration_half_speed(self, timing_bypass):
        timing_bypass.set_acceleration(0.5)
        assert timing_bypass.state.acceleration == 0.5
    
    def test_freeze_time(self, timing_bypass):
        timing_bypass.freeze_time(True)
        assert timing_bypass.state.frozen is True
    
    def test_unfreeze_time(self, timing_bypass):
        timing_bypass.freeze_time(True)
        timing_bypass.freeze_time(False)
        assert timing_bypass.state.frozen is False
    
    def test_set_min_delta(self, timing_bypass):
        timing_bypass.set_min_delta(200)
        assert timing_bypass.state.min_delta_us == 200
    
    def test_get_emulated_time(self, timing_bypass):
        result = timing_bypass._get_emulated_time()
        assert isinstance(result, float)
        assert result > 0
    
    def test_get_emulated_time_frozen(self, timing_bypass):
        timing_bypass.freeze_time(True)
        result = timing_bypass._get_emulated_time()
        assert result == timing_bypass.state.frozen_time
    
    def test_get_emulated_monotonic(self, timing_bypass):
        result = timing_bypass._get_emulated_monotonic()
        assert isinstance(result, float)
        assert result >= 0
    
    def test_get_emulated_monotonic_frozen(self, timing_bypass):
        timing_bypass.state.frozen = True
        timing_bypass.state.frozen_time = 123.456
        result = timing_bypass._get_emulated_monotonic()
        assert result == 123.456
    
    def test_get_stats(self, timing_bypass):
        stats = timing_bypass.get_stats()
        assert 'enabled' in stats
        assert 'gettimeofday_calls' in stats
        assert 'clock_gettime_calls' in stats
        assert 'acceleration' in stats
        assert 'frozen' in stats
    
    def test_get_stats_after_enable(self, timing_bypass):
        timing_bypass.enable()
        stats = timing_bypass.get_stats()
        assert stats['enabled'] is True


# ==================== Gettimeofday Handler Tests ====================

class TestGettimeofdayHandler:
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu.memory = MagicMock()
        emu.memory.write = MagicMock()
        return emu
    
    @pytest.fixture
    def timing_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        return TimingBypass(mock_emulator)
    
    def test_handle_gettimeofday_64bit(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_gettimeofday(mock_emulator, 0x1000, 0)
        assert result == 0
        mock_emulator.memory.write.assert_called()
    
    def test_handle_gettimeofday_with_timezone(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_gettimeofday(mock_emulator, 0x1000, 0x2000)
        assert result == 0
        assert mock_emulator.memory.write.call_count >= 2
    
    def test_handle_gettimeofday_no_tv_ptr(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_gettimeofday(mock_emulator, 0, 0)
        assert result == 0
    
    def test_handle_gettimeofday_32bit(self, timing_bypass, mock_emulator):
        mock_emulator.is_64bit = False
        result = timing_bypass._handle_gettimeofday(mock_emulator, 0x1000, 0)
        assert result == 0
    
    def test_gettimeofday_increments_counter(self, timing_bypass, mock_emulator):
        initial = timing_bypass.state.gettimeofday_calls
        timing_bypass._handle_gettimeofday(mock_emulator, 0x1000, 0)
        assert timing_bypass.state.gettimeofday_calls == initial + 1


# ==================== Clock Gettime Handler Tests ====================

class TestClockGettimeHandler:
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu.memory = MagicMock()
        emu.memory.write = MagicMock()
        return emu
    
    @pytest.fixture
    def timing_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        return TimingBypass(mock_emulator)
    
    def test_handle_clock_gettime_realtime(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_REALTIME, 0x1000)
        assert result == 0
    
    def test_handle_clock_gettime_monotonic(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_MONOTONIC, 0x1000)
        assert result == 0
    
    def test_handle_clock_gettime_process_cputime(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_PROCESS_CPUTIME_ID, 0x1000)
        assert result == 0
    
    def test_handle_clock_gettime_thread_cputime(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_THREAD_CPUTIME_ID, 0x1000)
        assert result == 0
    
    def test_handle_clock_gettime_boottime(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_BOOTTIME, 0x1000)
        assert result == 0
    
    def test_handle_clock_gettime_no_ptr(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_REALTIME, 0)
        assert result == -1  # EFAULT
    
    def test_handle_clock_gettime_32bit(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        mock_emulator.is_64bit = False
        result = timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_REALTIME, 0x1000)
        assert result == 0
    
    def test_clock_gettime_increments_counter(self, timing_bypass, mock_emulator):
        from pyunidbg.android.antidebug.timing import ClockId
        initial = timing_bypass.state.clock_gettime_calls
        timing_bypass._handle_clock_gettime(mock_emulator, ClockId.CLOCK_REALTIME, 0x1000)
        assert timing_bypass.state.clock_gettime_calls == initial + 1


# ==================== Clock Getres Handler Tests ====================

class TestClockGetresHandler:
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu.memory = MagicMock()
        emu.memory.write = MagicMock()
        return emu
    
    @pytest.fixture
    def timing_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        return TimingBypass(mock_emulator)
    
    def test_handle_clock_getres(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_clock_getres(mock_emulator, 0, 0x1000)
        assert result == 0
    
    def test_handle_clock_getres_no_ptr(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_clock_getres(mock_emulator, 0, 0)
        assert result == 0
    
    def test_handle_clock_getres_32bit(self, timing_bypass, mock_emulator):
        mock_emulator.is_64bit = False
        result = timing_bypass._handle_clock_getres(mock_emulator, 0, 0x1000)
        assert result == 0


# ==================== Nanosleep Handler Tests ====================

class TestNanosleepHandler:
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu.memory = MagicMock()
        emu.memory.write = MagicMock()
        emu.memory.read = MagicMock(return_value=struct.pack('<QQ', 1, 500000000))
        return emu
    
    @pytest.fixture
    def timing_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        return TimingBypass(mock_emulator)
    
    def test_handle_nanosleep(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_nanosleep(mock_emulator, 0x1000, 0x2000)
        assert result == 0
    
    def test_handle_nanosleep_no_req(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_nanosleep(mock_emulator, 0, 0x2000)
        assert result == 0
    
    def test_handle_nanosleep_no_rem(self, timing_bypass, mock_emulator):
        result = timing_bypass._handle_nanosleep(mock_emulator, 0x1000, 0)
        assert result == 0
    
    def test_handle_nanosleep_32bit(self, timing_bypass, mock_emulator):
        mock_emulator.is_64bit = False
        mock_emulator.memory.read = MagicMock(return_value=struct.pack('<II', 1, 500000000))
        result = timing_bypass._handle_nanosleep(mock_emulator, 0x1000, 0x2000)
        assert result == 0


# ==================== Syscall Numbers Tests ====================

class TestSyscallNumbers:
    @pytest.fixture
    def mock_emulator(self):
        return MagicMock()
    
    @pytest.fixture
    def timing_bypass(self, mock_emulator):
        from pyunidbg.android.antidebug.timing import TimingBypass
        return TimingBypass(mock_emulator)
    
    def test_arm64_syscalls(self, timing_bypass):
        assert 'gettimeofday' in timing_bypass._syscalls_arm64
        assert 'clock_gettime' in timing_bypass._syscalls_arm64
        assert 'clock_getres' in timing_bypass._syscalls_arm64
        assert 'nanosleep' in timing_bypass._syscalls_arm64
    
    def test_arm32_syscalls(self, timing_bypass):
        assert 'gettimeofday' in timing_bypass._syscalls_arm32
        assert 'clock_gettime' in timing_bypass._syscalls_arm32
        assert 'clock_getres' in timing_bypass._syscalls_arm32
        assert 'nanosleep' in timing_bypass._syscalls_arm32
    
    def test_arm64_gettimeofday_number(self, timing_bypass):
        assert timing_bypass._syscalls_arm64['gettimeofday'] == 169
    
    def test_arm32_gettimeofday_number(self, timing_bypass):
        assert timing_bypass._syscalls_arm32['gettimeofday'] == 78
