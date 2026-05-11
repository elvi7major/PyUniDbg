"""
Comprehensive tests for analysis/timewarp.py module.

Tests cover:
- TimeMode enum
- TimeState dataclass
- TimeController class
- TimeWarp class
"""

import pytest
import time
from unittest.mock import Mock, MagicMock, patch
from dataclasses import fields

from pyunidbg.analysis.timewarp import (
    TimeMode,
    TimeState,
    TimeController,
    TimeWarp,
)


# ==============================================================================
# TimeMode Enum Tests
# ==============================================================================

class TestTimeMode:
    """Tests for TimeMode enum."""
    
    def test_real_mode(self):
        """Test REAL mode exists."""
        assert TimeMode.REAL is not None
    
    def test_frozen_mode(self):
        """Test FROZEN mode exists."""
        assert TimeMode.FROZEN is not None
    
    def test_controlled_mode(self):
        """Test CONTROLLED mode exists."""
        assert TimeMode.CONTROLLED is not None
    
    def test_scaled_mode(self):
        """Test SCALED mode exists."""
        assert TimeMode.SCALED is not None
    
    def test_replay_mode(self):
        """Test REPLAY mode exists."""
        assert TimeMode.REPLAY is not None
    
    def test_all_modes_distinct(self):
        """Test all modes have distinct values."""
        modes = [
            TimeMode.REAL, TimeMode.FROZEN, TimeMode.CONTROLLED,
            TimeMode.SCALED, TimeMode.REPLAY,
        ]
        values = [m.value for m in modes]
        assert len(values) == len(set(values))


# ==============================================================================
# TimeState Dataclass Tests
# ==============================================================================

class TestTimeStateCreation:
    """Tests for TimeState creation."""
    
    def test_basic_creation(self):
        """Test basic TimeState creation."""
        state = TimeState(
            real_time=1000.0,
            emulated_time=1000.0,
            monotonic_time=500.0,
            boot_time=900.0,
            thread_cpu_time=10.0,
            process_cpu_time=20.0,
        )
        assert state.real_time == 1000.0
        assert state.emulated_time == 1000.0
        assert state.monotonic_time == 500.0
        assert state.boot_time == 900.0
        assert state.thread_cpu_time == 10.0
        assert state.process_cpu_time == 20.0


class TestTimeStateToDict:
    """Tests for TimeState to_dict method."""
    
    def test_to_dict(self):
        """Test to_dict returns correct dict."""
        state = TimeState(
            real_time=1000.0,
            emulated_time=1001.0,
            monotonic_time=500.0,
            boot_time=900.0,
            thread_cpu_time=10.0,
            process_cpu_time=20.0,
        )
        d = state.to_dict()
        
        assert d['real_time'] == 1000.0
        assert d['emulated_time'] == 1001.0
        assert d['monotonic_time'] == 500.0
        assert d['boot_time'] == 900.0
        assert d['thread_cpu_time'] == 10.0
        assert d['process_cpu_time'] == 20.0


class TestTimeStateFromDict:
    """Tests for TimeState from_dict method."""
    
    def test_from_dict(self):
        """Test from_dict creates correct state."""
        data = {
            'real_time': 1000.0,
            'emulated_time': 1001.0,
            'monotonic_time': 500.0,
            'boot_time': 900.0,
            'thread_cpu_time': 10.0,
            'process_cpu_time': 20.0,
        }
        state = TimeState.from_dict(data)
        
        assert state.real_time == 1000.0
        assert state.emulated_time == 1001.0
        assert state.monotonic_time == 500.0
        assert state.boot_time == 900.0
        assert state.thread_cpu_time == 10.0
        assert state.process_cpu_time == 20.0
    
    def test_roundtrip(self):
        """Test to_dict/from_dict roundtrip."""
        original = TimeState(
            real_time=1234.5,
            emulated_time=1234.6,
            monotonic_time=567.8,
            boot_time=1134.5,
            thread_cpu_time=1.5,
            process_cpu_time=2.5,
        )
        d = original.to_dict()
        restored = TimeState.from_dict(d)
        
        assert restored.real_time == original.real_time
        assert restored.emulated_time == original.emulated_time
        assert restored.monotonic_time == original.monotonic_time
        assert restored.boot_time == original.boot_time


# ==============================================================================
# TimeController Tests
# ==============================================================================

class TestTimeControllerCreation:
    """Tests for TimeController creation."""
    
    def test_basic_creation(self):
        """Test basic creation."""
        ctrl = TimeController('test')
        assert ctrl.name == 'test'
        assert ctrl.mode == TimeMode.REAL
    
    def test_creation_with_initial_value(self):
        """Test creation with initial value."""
        ctrl = TimeController('test', initial_value=1000.0)
        assert ctrl._base_value == 1000.0


class TestTimeControllerModes:
    """Tests for TimeController mode operations."""
    
    def test_set_real(self):
        """Test set_real method."""
        ctrl = TimeController('test')
        ctrl.freeze()
        assert ctrl.mode == TimeMode.FROZEN
        ctrl.set_real()
        assert ctrl.mode == TimeMode.REAL
    
    def test_freeze(self):
        """Test freeze method."""
        ctrl = TimeController('test')
        ctrl.freeze()
        assert ctrl.mode == TimeMode.FROZEN
    
    def test_freeze_at_value(self):
        """Test freeze at specific value."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1234.0)
        assert ctrl.mode == TimeMode.FROZEN
        assert ctrl.get_time() == 1234.0
    
    def test_set_time(self):
        """Test set_time method."""
        ctrl = TimeController('test')
        ctrl.set_time(5000.0)
        assert ctrl.mode == TimeMode.CONTROLLED
        assert ctrl.get_time() == 5000.0
    
    def test_advance(self):
        """Test advance method."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1000.0)
        ctrl.advance(100.0)
        assert ctrl.get_time() == 1100.0
    
    def test_set_scale(self):
        """Test set_scale method."""
        ctrl = TimeController('test')
        ctrl.set_scale(2.0)
        assert ctrl.mode == TimeMode.SCALED
        assert ctrl._scale == 2.0
    
    def test_set_offset(self):
        """Test set_offset method."""
        ctrl = TimeController('test')
        ctrl.set_offset(100.0)
        assert ctrl._offset == 100.0


class TestTimeControllerGetTime:
    """Tests for TimeController get_time method."""
    
    def test_get_time_real_mode(self):
        """Test get_time in REAL mode."""
        ctrl = TimeController('test')
        t1 = ctrl.get_time()
        time.sleep(0.01)
        t2 = ctrl.get_time()
        assert t2 > t1  # Time advances
    
    def test_get_time_frozen_mode(self):
        """Test get_time in FROZEN mode."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1000.0)
        t1 = ctrl.get_time()
        time.sleep(0.01)
        t2 = ctrl.get_time()
        assert t1 == t2 == 1000.0  # Time frozen
    
    def test_get_time_controlled_mode(self):
        """Test get_time in CONTROLLED mode."""
        ctrl = TimeController('test')
        ctrl.set_time(2000.0)
        assert ctrl.get_time() == 2000.0
    
    def test_get_time_with_offset(self):
        """Test get_time with offset."""
        ctrl = TimeController('test')
        ctrl.set_offset(100.0)
        # In REAL mode, time should be real_time + offset
        t = ctrl.get_time()
        assert t > 100.0  # Should be current time + 100


class TestTimeControllerRecording:
    """Tests for TimeController recording/replay."""
    
    def test_record(self):
        """Test record method."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1000.0)
        ctrl.record()
        assert len(ctrl._recorded_times) == 1
    
    def test_start_replay(self):
        """Test start_replay method."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1000.0)
        ctrl.record()
        ctrl.freeze(at_value=1100.0)
        ctrl.record()
        
        ctrl.start_replay()
        assert ctrl.mode == TimeMode.REPLAY
        assert ctrl._replay_index == 0
    
    def test_next_replay(self):
        """Test next_replay method."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1000.0)
        ctrl.record()
        ctrl.freeze(at_value=1100.0)
        ctrl.record()
        
        ctrl.start_replay()
        assert ctrl.get_time() == 1000.0
        ctrl.next_replay()
        assert ctrl.get_time() == 1100.0
    
    def test_reset_recording(self):
        """Test reset_recording method."""
        ctrl = TimeController('test')
        ctrl.record()
        ctrl.record()
        assert len(ctrl._recorded_times) == 2
        ctrl.reset_recording()
        assert len(ctrl._recorded_times) == 0
        assert ctrl._replay_index == 0


class TestTimeControllerState:
    """Tests for TimeController state capture/restore."""
    
    def test_capture_state(self):
        """Test capture_state method."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1234.0)
        value = ctrl.capture_state()
        assert value == 1234.0
    
    def test_restore_state(self):
        """Test restore_state method."""
        ctrl = TimeController('test')
        ctrl.restore_state(5678.0)
        assert ctrl.get_time() == 5678.0
        assert ctrl.mode == TimeMode.CONTROLLED


# ==============================================================================
# TimeWarp Tests
# ==============================================================================

class TestTimeWarpCreation:
    """Tests for TimeWarp creation."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        return Mock()
    
    def test_init(self, mock_emulator):
        """Test TimeWarp initialization."""
        tw = TimeWarp(mock_emulator)
        assert tw.emulator == mock_emulator
    
    def test_init_creates_controllers(self, mock_emulator):
        """Test TimeWarp creates time controllers."""
        tw = TimeWarp(mock_emulator)
        assert tw.realtime is not None
        assert tw.monotonic is not None
        assert tw.boottime is not None
        assert tw.process_cpu is not None
        assert tw.thread_cpu is not None
        assert tw.perf_counter is not None
    
    def test_init_global_mode(self, mock_emulator):
        """Test initial global mode is REAL."""
        tw = TimeWarp(mock_emulator)
        assert tw._global_mode == TimeMode.REAL


class TestTimeWarpConstants:
    """Tests for TimeWarp clock constants."""
    
    def test_clock_realtime(self):
        """Test CLOCK_REALTIME constant."""
        assert TimeWarp.CLOCK_REALTIME == 0
    
    def test_clock_monotonic(self):
        """Test CLOCK_MONOTONIC constant."""
        assert TimeWarp.CLOCK_MONOTONIC == 1
    
    def test_clock_process_cputime_id(self):
        """Test CLOCK_PROCESS_CPUTIME_ID constant."""
        assert TimeWarp.CLOCK_PROCESS_CPUTIME_ID == 2
    
    def test_clock_thread_cputime_id(self):
        """Test CLOCK_THREAD_CPUTIME_ID constant."""
        assert TimeWarp.CLOCK_THREAD_CPUTIME_ID == 3
    
    def test_clock_boottime(self):
        """Test CLOCK_BOOTTIME constant."""
        assert TimeWarp.CLOCK_BOOTTIME == 7


class TestTimeWarpGlobalControl:
    """Tests for TimeWarp global control methods."""
    
    @pytest.fixture
    def timewarp(self):
        """Create TimeWarp with mock emulator."""
        return TimeWarp(Mock())
    
    def test_freeze_all(self, timewarp):
        """Test freeze_all method."""
        timewarp.freeze_all()
        assert timewarp._global_mode == TimeMode.FROZEN
        assert timewarp.realtime.mode == TimeMode.FROZEN
        assert timewarp.monotonic.mode == TimeMode.FROZEN
    
    def test_freeze_all_at_time(self, timewarp):
        """Test freeze_all at specific time."""
        timewarp.freeze_all(at_time=1234567890.0)
        assert timewarp.realtime.get_time() == 1234567890.0
    
    def test_unfreeze_all(self, timewarp):
        """Test unfreeze_all method."""
        timewarp.freeze_all()
        timewarp.unfreeze_all()
        assert timewarp._global_mode == TimeMode.REAL
        assert timewarp.realtime.mode == TimeMode.REAL
    
    def test_set_time(self, timewarp):
        """Test set_time method."""
        timewarp.set_time(1609459200.0)  # 2021-01-01
        assert timewarp._global_mode == TimeMode.CONTROLLED
        assert timewarp.realtime.get_time() == 1609459200.0
    
    def test_set_scale(self, timewarp):
        """Test set_scale method."""
        timewarp.set_scale(2.0)
        assert timewarp._global_mode == TimeMode.SCALED
        assert timewarp.realtime._scale == 2.0
    
    def test_advance_all(self, timewarp):
        """Test advance_all method."""
        timewarp.freeze_all(at_time=1000.0)
        timewarp.advance_all(100.0)
        assert timewarp.realtime.get_time() == 1100.0
        assert timewarp.monotonic.get_time() > 0


class TestTimeWarpInstruction:
    """Tests for instruction-based time control."""
    
    @pytest.fixture
    def timewarp(self):
        """Create TimeWarp with mock emulator."""
        return TimeWarp(Mock())
    
    def test_on_instruction_increments_count(self, timewarp):
        """Test on_instruction increments count."""
        assert timewarp.instruction_count == 0
        timewarp.on_instruction()
        assert timewarp.instruction_count == 1
        timewarp.on_instruction()
        assert timewarp.instruction_count == 2
    
    def test_on_instruction_advances_time_when_frozen(self, timewarp):
        """Test on_instruction advances time in frozen mode."""
        timewarp.freeze_all(at_time=1000.0)
        t1 = timewarp.realtime.get_time()
        timewarp.on_instruction()
        t2 = timewarp.realtime.get_time()
        assert t2 > t1
    
    def test_set_time_per_instruction(self, timewarp):
        """Test set_time_per_instruction method."""
        timewarp.set_time_per_instruction(0.001)
        assert timewarp._time_per_instruction == 0.001
    
    def test_reset_instruction_count(self, timewarp):
        """Test reset_instruction_count method."""
        timewarp.on_instruction()
        timewarp.on_instruction()
        assert timewarp.instruction_count == 2
        timewarp.reset_instruction_count()
        assert timewarp.instruction_count == 0


class TestTimeWarpClockAccess:
    """Tests for clock access methods."""
    
    @pytest.fixture
    def timewarp(self):
        """Create TimeWarp with frozen time."""
        tw = TimeWarp(Mock())
        tw.freeze_all(at_time=1000.5)
        return tw
    
    def test_get_clock_time_realtime(self, timewarp):
        """Test get_clock_time for CLOCK_REALTIME."""
        sec, nsec = timewarp.get_clock_time(TimeWarp.CLOCK_REALTIME)
        assert sec == 1000
        assert 0 <= nsec < 1e9
    
    def test_get_clock_time_monotonic(self, timewarp):
        """Test get_clock_time for CLOCK_MONOTONIC."""
        sec, nsec = timewarp.get_clock_time(TimeWarp.CLOCK_MONOTONIC)
        assert isinstance(sec, int)
        assert isinstance(nsec, int)
    
    def test_get_clock_time_boottime(self, timewarp):
        """Test get_clock_time for CLOCK_BOOTTIME."""
        sec, nsec = timewarp.get_clock_time(TimeWarp.CLOCK_BOOTTIME)
        assert isinstance(sec, int)
    
    def test_get_timeval(self, timewarp):
        """Test get_timeval method."""
        sec, usec = timewarp.get_timeval()
        assert sec == 1000
        assert 0 <= usec < 1e6
    
    def test_get_perf_counter(self, timewarp):
        """Test get_perf_counter method."""
        counter = timewarp.get_perf_counter()
        assert isinstance(counter, int)


class TestTimeWarpRecording:
    """Tests for recording/replay methods."""
    
    @pytest.fixture
    def timewarp(self):
        """Create TimeWarp with mock emulator."""
        return TimeWarp(Mock())
    
    def test_record_all(self, timewarp):
        """Test record_all method."""
        timewarp.record_all()
        assert len(timewarp.realtime._recorded_times) == 1
        assert len(timewarp.monotonic._recorded_times) == 1
    
    def test_start_replay(self, timewarp):
        """Test start_replay method."""
        timewarp.record_all()
        timewarp.start_replay()
        assert timewarp._global_mode == TimeMode.REPLAY
        assert timewarp.realtime.mode == TimeMode.REPLAY
    
    def test_next_replay_step(self, timewarp):
        """Test next_replay_step method."""
        timewarp.freeze_all(at_time=1000.0)
        timewarp.record_all()
        timewarp.freeze_all(at_time=1100.0)
        timewarp.record_all()
        
        timewarp.start_replay()
        timewarp.next_replay_step()
        # Should advance replay index
        assert timewarp.realtime._replay_index == 1
    
    def test_stop_replay(self, timewarp):
        """Test stop_replay method."""
        timewarp.start_replay()
        timewarp.stop_replay()
        assert timewarp._global_mode == TimeMode.CONTROLLED
    
    def test_reset_recording(self, timewarp):
        """Test reset_recording method."""
        timewarp.record_all()
        timewarp.record_all()
        timewarp.reset_recording()
        assert len(timewarp.realtime._recorded_times) == 0


class TestTimeWarpStateCapture:
    """Tests for state capture/restore."""
    
    @pytest.fixture
    def timewarp(self):
        """Create TimeWarp with mock emulator."""
        return TimeWarp(Mock())
    
    def test_capture_state(self, timewarp):
        """Test capture_state method."""
        state = timewarp.capture_state()
        assert isinstance(state, TimeState)
        assert state.real_time > 0
        assert state.emulated_time > 0
    
    def test_restore_state(self, timewarp):
        """Test restore_state method."""
        state = TimeState(
            real_time=1000.0,
            emulated_time=1000.0,
            monotonic_time=500.0,
            boot_time=900.0,
            thread_cpu_time=10.0,
            process_cpu_time=20.0,
        )
        timewarp.restore_state(state, adjust_to_now=False)
        assert timewarp._global_mode == TimeMode.CONTROLLED
        assert timewarp.realtime.get_time() == 1000.0
    
    def test_restore_state_adjust_to_now(self, timewarp):
        """Test restore_state with adjust_to_now."""
        # Capture state at some point
        old_time = time.time() - 60  # 1 minute ago
        state = TimeState(
            real_time=old_time,
            emulated_time=1000.0,
            monotonic_time=500.0,
            boot_time=900.0,
            thread_cpu_time=10.0,
            process_cpu_time=20.0,
        )
        timewarp.restore_state(state, adjust_to_now=True)
        # Time should be adjusted
        t = timewarp.realtime.get_time()
        assert t > 1000.0  # Should be emulated_time + delta


class TestTimeWarpCallbacks:
    """Tests for callback methods."""
    
    @pytest.fixture
    def timewarp(self):
        """Create TimeWarp with mock emulator."""
        return TimeWarp(Mock())
    
    def test_add_callback(self, timewarp):
        """Test add_callback method."""
        callback = Mock()
        timewarp.add_callback(callback)
        assert callback in timewarp._callbacks
    
    def test_remove_callback(self, timewarp):
        """Test remove_callback method."""
        callback = Mock()
        timewarp.add_callback(callback)
        timewarp.remove_callback(callback)
        assert callback not in timewarp._callbacks
    
    def test_remove_nonexistent_callback(self, timewarp):
        """Test remove_callback for nonexistent callback."""
        callback = Mock()
        # Should not raise
        timewarp.remove_callback(callback)
    
    def test_notify_callbacks(self, timewarp):
        """Test _notify_callbacks method."""
        callback = Mock()
        timewarp.add_callback(callback)
        timewarp._notify_callbacks('realtime', 1234.0)
        callback.assert_called_once_with('realtime', 1234.0)
    
    def test_notify_callbacks_exception(self, timewarp):
        """Test _notify_callbacks handles exceptions."""
        bad_callback = Mock(side_effect=Exception("test error"))
        good_callback = Mock()
        
        timewarp.add_callback(bad_callback)
        timewarp.add_callback(good_callback)
        
        # Should not raise, should call all callbacks
        timewarp._notify_callbacks('realtime', 1234.0)
        good_callback.assert_called_once()


# ==============================================================================
# Edge Cases
# ==============================================================================

class TestTimeWarpEdgeCases:
    """Edge case tests."""
    
    def test_replay_past_end(self):
        """Test replay when past recorded times."""
        ctrl = TimeController('test')
        ctrl.freeze(at_value=1000.0)
        ctrl.record()
        ctrl.start_replay()
        ctrl.next_replay()  # Past end
        # Should return frozen value
        t = ctrl.get_time()
        assert t == 1000.0
    
    def test_multiple_freeze_unfreeze(self):
        """Test multiple freeze/unfreeze cycles."""
        tw = TimeWarp(Mock())
        
        tw.freeze_all(at_time=1000.0)
        assert tw.realtime.get_time() == 1000.0
        
        tw.unfreeze_all()
        
        tw.freeze_all(at_time=2000.0)
        assert tw.realtime.get_time() == 2000.0
    
    def test_negative_scale(self):
        """Test with negative time scale (time running backwards)."""
        ctrl = TimeController('test')
        ctrl.set_scale(-1.0)
        # Should be in SCALED mode
        assert ctrl.mode == TimeMode.SCALED
    
    def test_negative_offset(self):
        """Test with negative offset."""
        ctrl = TimeController('test')
        ctrl.set_offset(-100.0)
        t = ctrl.get_time()
        # Time should be real_time - 100
        assert t < time.time()
    
    def test_unknown_clock_id(self):
        """Test get_clock_time with unknown clock ID."""
        tw = TimeWarp(Mock())
        tw.freeze_all(at_time=1234.0)
        sec, nsec = tw.get_clock_time(999)  # Unknown ID
        # Should fallback to realtime
        assert sec == 1234
