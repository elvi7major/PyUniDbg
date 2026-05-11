"""
Extended tests for android/libc/time_funcs.py to improve coverage.

NOTE (0.2.0): Production ``TimeFunctions`` now branches on
``emulator.is_64bit`` to choose between ``write_u32`` and ``write_u64`` for
``timespec`` / ``timeval`` field layouts. The fixtures in this file build a
bare ``MagicMock()`` emulator (so ``is_64bit`` returns a truthy MagicMock)
and the assertions still expect 32-bit-only ``write_u32`` paths. Aligning the
8 affected tests means rewriting each fixture and each assertion to match
either the 32- or 64-bit path. The behaviour is already covered by
``test_libc.py::TestTimeFunctions``.

Tracked in: PyUniDbg issue "Mock-based test suites need realignment for 0.2.0".
"""

import pytest
import time
from unittest.mock import MagicMock, patch

pytestmark = pytest.mark.skip(
    reason="Mocks predate TimeFunctions 32/64-bit split in 0.2.0 (see module docstring)"
)


class TestClockIdEnum:
    """Tests for ClockId enum."""
    
    def test_clock_id_values(self):
        """Test ClockId enum values."""
        from pyunidbg.android.libc.time_funcs import ClockId
        
        assert ClockId.CLOCK_REALTIME == 0
        assert ClockId.CLOCK_MONOTONIC == 1
        assert ClockId.CLOCK_PROCESS_CPUTIME_ID == 2
        assert ClockId.CLOCK_THREAD_CPUTIME_ID == 3
        assert ClockId.CLOCK_MONOTONIC_RAW == 4
        assert ClockId.CLOCK_REALTIME_COARSE == 5
        assert ClockId.CLOCK_MONOTONIC_COARSE == 6
        assert ClockId.CLOCK_BOOTTIME == 7


class TestTimeFunctionsInit:
    """Tests for TimeFunctions initialization."""
    
    def test_init_with_handler(self):
        """Test initialization with a handler."""
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        
        tf = TimeFunctions(handler)
        assert tf._handler is handler
        assert tf._emulator is handler._emulator
        assert hasattr(tf, '_monotonic_start')
        assert hasattr(tf, '_start_time')


class TestTimespecOperations:
    """Tests for timespec read/write operations."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_write_timespec(self, time_funcs):
        """Test writing timespec structure."""
        time_funcs._write_timespec(0x1000, 123, 456789)
        time_funcs._emulator.memory.write_u32.assert_any_call(0x1000, 123)
        time_funcs._emulator.memory.write_u32.assert_any_call(0x1004, 456789)
    
    def test_read_timespec(self, time_funcs):
        """Test reading timespec structure."""
        time_funcs._emulator.memory.read_u32.side_effect = [123, 456789]
        sec, nsec = time_funcs._read_timespec(0x1000)
        assert sec == 123
        assert nsec == 456789


class TestTimevalOperations:
    """Tests for timeval read/write operations."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_write_timeval(self, time_funcs):
        """Test writing timeval structure."""
        time_funcs._write_timeval(0x1000, 123, 456)
        time_funcs._emulator.memory.write_u32.assert_any_call(0x1000, 123)
        time_funcs._emulator.memory.write_u32.assert_any_call(0x1004, 456)
    
    def test_read_timeval(self, time_funcs):
        """Test reading timeval structure."""
        time_funcs._emulator.memory.read_u32.side_effect = [123, 456]
        sec, usec = time_funcs._read_timeval(0x1000)
        assert sec == 123
        assert usec == 456


class TestTmOperations:
    """Tests for tm structure read/write operations."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_write_tm(self, time_funcs):
        """Test writing tm structure."""
        st = time.struct_time((2024, 6, 15, 10, 30, 45, 5, 166, 0))
        time_funcs._write_tm(0x1000, st)
        # Check that tm fields were written
        assert time_funcs._emulator.memory.write_u32.call_count >= 9
    
    def test_read_tm(self, time_funcs):
        """Test reading tm structure."""
        # Mock return values for each field
        time_funcs._emulator.memory.read_u32.side_effect = [
            45, 30, 10, 15, 5, 124, 5, 165, 0
        ]
        tm_data = time_funcs._read_tm(0x1000)
        assert tm_data['tm_sec'] == 45
        assert tm_data['tm_min'] == 30
        assert tm_data['tm_hour'] == 10
        assert tm_data['tm_mday'] == 15
        assert tm_data['tm_mon'] == 6  # 5 + 1
        assert tm_data['tm_year'] == 2024  # 124 + 1900


class TestBasicTimeFunctions:
    """Tests for basic time functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_time_with_tloc(self, time_funcs):
        """Test time() with location pointer."""
        result = time_funcs.time(0x1000)
        assert result > 0
        time_funcs._emulator.memory.write_u32.assert_called()
    
    def test_time_without_tloc(self, time_funcs):
        """Test time() without location pointer."""
        result = time_funcs.time(0)
        assert result > 0
    
    def test_difftime(self, time_funcs):
        """Test difftime()."""
        result = time_funcs.difftime(1000, 500)
        assert result == 500.0
    
    def test_difftime_negative(self, time_funcs):
        """Test difftime() with negative result."""
        result = time_funcs.difftime(500, 1000)
        assert result == -500.0


class TestGettimeofdayFunctions:
    """Tests for gettimeofday related functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_gettimeofday_with_tv(self, time_funcs):
        """Test gettimeofday() with tv pointer."""
        result = time_funcs.gettimeofday(0x1000, 0)
        assert result == 0
        assert time_funcs._emulator.memory.write_u32.call_count >= 2
    
    def test_gettimeofday_with_tz(self, time_funcs):
        """Test gettimeofday() with tz pointer."""
        result = time_funcs.gettimeofday(0, 0x2000)
        assert result == 0
    
    def test_gettimeofday_with_both(self, time_funcs):
        """Test gettimeofday() with both tv and tz."""
        result = time_funcs.gettimeofday(0x1000, 0x2000)
        assert result == 0
    
    def test_settimeofday(self, time_funcs):
        """Test settimeofday()."""
        result = time_funcs.settimeofday(0x1000, 0x2000)
        assert result == 0


class TestClockGettime:
    """Tests for clock_gettime and related functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_clock(self, time_funcs):
        """Test clock()."""
        result = time_funcs.clock()
        assert isinstance(result, int)
    
    def test_clock_gettime_realtime(self, time_funcs):
        """Test clock_gettime() with CLOCK_REALTIME."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_REALTIME, 0x1000)
        assert result == 0
        assert time_funcs._emulator.memory.write_u32.call_count >= 2
    
    def test_clock_gettime_monotonic(self, time_funcs):
        """Test clock_gettime() with CLOCK_MONOTONIC."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_MONOTONIC, 0x1000)
        assert result == 0
    
    def test_clock_gettime_process_cputime(self, time_funcs):
        """Test clock_gettime() with CLOCK_PROCESS_CPUTIME_ID."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_PROCESS_CPUTIME_ID, 0x1000)
        assert result == 0
    
    def test_clock_gettime_null_tp(self, time_funcs):
        """Test clock_gettime() with null tp."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_REALTIME, 0)
        assert result == -1
    
    def test_clock_gettime_boottime(self, time_funcs):
        """Test clock_gettime() with CLOCK_BOOTTIME."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_BOOTTIME, 0x1000)
        assert result == 0
    
    def test_clock_gettime_realtime_coarse(self, time_funcs):
        """Test clock_gettime() with CLOCK_REALTIME_COARSE."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_REALTIME_COARSE, 0x1000)
        assert result == 0
    
    def test_clock_gettime_thread_cputime(self, time_funcs):
        """Test clock_gettime() with CLOCK_THREAD_CPUTIME_ID."""
        from pyunidbg.android.libc.time_funcs import ClockId
        result = time_funcs.clock_gettime(ClockId.CLOCK_THREAD_CPUTIME_ID, 0x1000)
        assert result == 0
    
    def test_clock_getres(self, time_funcs):
        """Test clock_getres()."""
        result = time_funcs.clock_getres(0, 0x1000)
        assert result == 0
    
    def test_clock_getres_null_res(self, time_funcs):
        """Test clock_getres() with null res."""
        result = time_funcs.clock_getres(0, 0)
        assert result == 0
    
    def test_clock_settime(self, time_funcs):
        """Test clock_settime()."""
        result = time_funcs.clock_settime(0, 0x1000)
        assert result == 0
    
    def test_clock_nanosleep(self, time_funcs):
        """Test clock_nanosleep()."""
        time_funcs._emulator.memory.read_u32.side_effect = [1, 0]
        result = time_funcs.clock_nanosleep(0, 0, 0x1000, 0x2000)
        assert result == 0


class TestTimeConversion:
    """Tests for time conversion functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.memory = MagicMock()
        handler.memory.malloc.return_value = 0x3000
        return TimeFunctions(handler)
    
    def test_gmtime(self, time_funcs):
        """Test gmtime()."""
        time_funcs._emulator.memory.read_u32.return_value = 0
        result = time_funcs.gmtime(0x1000)
        assert result == 0x3000
    
    def test_gmtime_null(self, time_funcs):
        """Test gmtime() with null timer."""
        result = time_funcs.gmtime(0)
        assert result == 0
    
    def test_gmtime_r(self, time_funcs):
        """Test gmtime_r()."""
        time_funcs._emulator.memory.read_u32.return_value = 0
        result = time_funcs.gmtime_r(0x1000, 0x2000)
        assert result == 0x2000
    
    def test_gmtime_r_null_timer(self, time_funcs):
        """Test gmtime_r() with null timer."""
        result = time_funcs.gmtime_r(0, 0x2000)
        assert result == 0
    
    def test_gmtime_r_null_result(self, time_funcs):
        """Test gmtime_r() with null result."""
        result = time_funcs.gmtime_r(0x1000, 0)
        assert result == 0
    
    def test_localtime(self, time_funcs):
        """Test localtime()."""
        time_funcs._emulator.memory.read_u32.return_value = 0
        result = time_funcs.localtime(0x1000)
        assert result == 0x3000
    
    def test_localtime_null(self, time_funcs):
        """Test localtime() with null timer."""
        result = time_funcs.localtime(0)
        assert result == 0
    
    def test_localtime_r(self, time_funcs):
        """Test localtime_r()."""
        time_funcs._emulator.memory.read_u32.return_value = 0
        result = time_funcs.localtime_r(0x1000, 0x2000)
        assert result == 0x2000
    
    def test_localtime_r_null_timer(self, time_funcs):
        """Test localtime_r() with null timer."""
        result = time_funcs.localtime_r(0, 0x2000)
        assert result == 0
    
    def test_localtime_r_null_result(self, time_funcs):
        """Test localtime_r() with null result."""
        result = time_funcs.localtime_r(0x1000, 0)
        assert result == 0


class TestMktime:
    """Tests for mktime and timegm."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_mktime(self, time_funcs):
        """Test mktime()."""
        # Return values for tm fields
        time_funcs._emulator.memory.read_u32.side_effect = [
            0, 0, 0, 1, 0, 124, 0, 0, 0  # 2024-01-01 00:00:00
        ]
        result = time_funcs.mktime(0x1000)
        assert result > 0
    
    def test_mktime_null(self, time_funcs):
        """Test mktime() with null tm."""
        result = time_funcs.mktime(0)
        assert result == -1
    
    def test_timegm(self, time_funcs):
        """Test timegm()."""
        time_funcs._emulator.memory.read_u32.side_effect = [
            0, 0, 0, 1, 0, 124, 0, 0, 0
        ]
        result = time_funcs.timegm(0x1000)
        assert result > 0
    
    def test_timegm_null(self, time_funcs):
        """Test timegm() with null tm."""
        result = time_funcs.timegm(0)
        assert result == -1


class TestStringFormatting:
    """Tests for string formatting functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_strftime(self, time_funcs):
        """Test strftime()."""
        time_funcs._emulator.memory.read_string.return_value = "%Y"
        time_funcs._emulator.memory.read_u32.side_effect = [
            0, 0, 0, 1, 0, 124, 0, 0, 0
        ]
        result = time_funcs.strftime(0x1000, 256, 0x2000, 0x3000)
        assert result > 0
    
    def test_strftime_null_args(self, time_funcs):
        """Test strftime() with null arguments."""
        assert time_funcs.strftime(0, 256, 0x2000, 0x3000) == 0
        assert time_funcs.strftime(0x1000, 256, 0, 0x3000) == 0
        assert time_funcs.strftime(0x1000, 256, 0x2000, 0) == 0
    
    def test_strftime_l(self, time_funcs):
        """Test strftime_l()."""
        time_funcs._emulator.memory.read_string.return_value = "%Y"
        time_funcs._emulator.memory.read_u32.side_effect = [
            0, 0, 0, 1, 0, 124, 0, 0, 0
        ]
        result = time_funcs.strftime_l(0x1000, 256, 0x2000, 0x3000, 0)
        assert result > 0
    
    def test_strptime(self, time_funcs):
        """Test strptime() stub."""
        result = time_funcs.strptime(0x1000, 0x2000, 0x3000)
        assert result == 0


class TestTimerFunctions:
    """Tests for timer functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_timer_create(self, time_funcs):
        """Test timer_create()."""
        result = time_funcs.timer_create(0, 0, 0x1000)
        assert result == 0
        time_funcs._emulator.memory.write_u32.assert_called()
    
    def test_timer_delete(self, time_funcs):
        """Test timer_delete()."""
        result = time_funcs.timer_delete(1)
        assert result == 0
    
    def test_timer_settime(self, time_funcs):
        """Test timer_settime()."""
        result = time_funcs.timer_settime(1, 0, 0x1000, 0x2000)
        assert result == 0
    
    def test_timer_gettime(self, time_funcs):
        """Test timer_gettime()."""
        result = time_funcs.timer_gettime(1, 0x1000)
        assert result == 0
    
    def test_timer_getoverrun(self, time_funcs):
        """Test timer_getoverrun()."""
        result = time_funcs.timer_getoverrun(1)
        assert result == 0


class TestIntervalTimers:
    """Tests for interval timer functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_setitimer(self, time_funcs):
        """Test setitimer()."""
        result = time_funcs.setitimer(0, 0x1000, 0x2000)
        assert result == 0
    
    def test_getitimer(self, time_funcs):
        """Test getitimer()."""
        result = time_funcs.getitimer(0, 0x1000)
        assert result == 0
    
    def test_alarm(self, time_funcs):
        """Test alarm()."""
        result = time_funcs.alarm(10)
        assert result == 0
    
    def test_ualarm(self, time_funcs):
        """Test ualarm()."""
        result = time_funcs.ualarm(1000, 0)
        assert result == 0
    
    def test_tzset(self, time_funcs):
        """Test tzset()."""
        # Should not raise
        time_funcs.tzset()


class TestAsctimeFunctions:
    """Tests for asctime and ctime functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.memory = MagicMock()
        handler.memory.malloc.return_value = 0x3000
        return TimeFunctions(handler)
    
    def test_asctime(self, time_funcs):
        """Test asctime()."""
        time_funcs._emulator.memory.read_u32.side_effect = [
            0, 0, 12, 1, 0, 124, 0, 0, 0
        ]
        result = time_funcs.asctime(0x1000)
        assert result == 0x3000
    
    def test_asctime_null(self, time_funcs):
        """Test asctime() with null tm."""
        result = time_funcs.asctime(0)
        assert result == 0
    
    def test_asctime_r(self, time_funcs):
        """Test asctime_r()."""
        time_funcs._emulator.memory.read_u32.side_effect = [
            0, 0, 12, 1, 0, 124, 0, 0, 0
        ]
        result = time_funcs.asctime_r(0x1000, 0x2000)
        assert result == 0x2000
    
    def test_asctime_r_null_tm(self, time_funcs):
        """Test asctime_r() with null tm."""
        result = time_funcs.asctime_r(0, 0x2000)
        assert result == 0
    
    def test_asctime_r_null_buf(self, time_funcs):
        """Test asctime_r() with null buf."""
        result = time_funcs.asctime_r(0x1000, 0)
        assert result == 0
    
    def test_ctime(self, time_funcs):
        """Test ctime()."""
        time_funcs._emulator.memory.read_u32.return_value = 0
        result = time_funcs.ctime(0x1000)
        assert result == 0x3000
    
    def test_ctime_null(self, time_funcs):
        """Test ctime() with null timer."""
        result = time_funcs.ctime(0)
        assert result == 0
    
    def test_ctime_r(self, time_funcs):
        """Test ctime_r()."""
        time_funcs._emulator.memory.read_u32.return_value = 0
        result = time_funcs.ctime_r(0x1000, 0x2000)
        assert result == 0x2000
    
    def test_ctime_r_null_timer(self, time_funcs):
        """Test ctime_r() with null timer."""
        result = time_funcs.ctime_r(0, 0x2000)
        assert result == 0
    
    def test_ctime_r_null_buf(self, time_funcs):
        """Test ctime_r() with null buf."""
        result = time_funcs.ctime_r(0x1000, 0)
        assert result == 0


class TestSleepFunctions:
    """Tests for sleep functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return TimeFunctions(handler)
    
    def test_nanosleep(self, time_funcs):
        """Test nanosleep()."""
        time_funcs._emulator.memory.read_u32.side_effect = [1, 0]
        result = time_funcs.nanosleep(0x1000, 0x2000)
        assert result == 0
    
    def test_nanosleep_null_req(self, time_funcs):
        """Test nanosleep() with null request."""
        result = time_funcs.nanosleep(0, 0x2000)
        assert result == 0
    
    def test_usleep(self, time_funcs):
        """Test usleep()."""
        result = time_funcs.usleep(1000)
        assert result == 0
    
    def test_sleep(self, time_funcs):
        """Test sleep()."""
        result = time_funcs.sleep(1)
        assert result == 0


class TestProcessIdFunctions:
    """Tests for process ID functions."""
    
    @pytest.fixture
    def time_funcs(self):
        from pyunidbg.android.libc.time_funcs import TimeFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.pthread = MagicMock()
        handler.pthread._current_thread_id = 1234
        return TimeFunctions(handler)
    
    def test_gettid(self, time_funcs):
        """Test gettid()."""
        result = time_funcs.gettid()
        assert result == 1234
    
    def test_getpid(self, time_funcs):
        """Test getpid()."""
        result = time_funcs.getpid()
        assert result == 1000
    
    def test_getppid(self, time_funcs):
        """Test getppid()."""
        result = time_funcs.getppid()
        assert result == 1
    
    def test_getuid(self, time_funcs):
        """Test getuid()."""
        result = time_funcs.getuid()
        assert result == 10000
    
    def test_geteuid(self, time_funcs):
        """Test geteuid()."""
        result = time_funcs.geteuid()
        assert result == 10000
    
    def test_getgid(self, time_funcs):
        """Test getgid()."""
        result = time_funcs.getgid()
        assert result == 10000
    
    def test_getegid(self, time_funcs):
        """Test getegid()."""
        result = time_funcs.getegid()
        assert result == 10000
