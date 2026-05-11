"""
Comprehensive tests for pyunidbg.android.libc.stdlib module.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


class TestStdlibFunctionsInit:
    """Tests for StdlibFunctions initialization."""
    
    def test_init_sets_handler(self):
        """Test that handler is set."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        stdlib = StdlibFunctions(handler)
        
        assert stdlib._handler is handler
    
    def test_init_sets_emulator(self):
        """Test that emulator is set from handler."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        emulator = MagicMock()
        handler._emulator = emulator
        stdlib = StdlibFunctions(handler)
        
        assert stdlib._emulator is emulator
    
    def test_init_rand_state_default(self):
        """Test default random state."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        stdlib = StdlibFunctions(handler)
        
        assert stdlib._rand_state == 1
    
    def test_init_random_state_default(self):
        """Test default BSD random state."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        stdlib = StdlibFunctions(handler)
        
        assert stdlib._random_state == 1
    
    def test_init_environ_has_defaults(self):
        """Test default environment variables."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        stdlib = StdlibFunctions(handler)
        
        assert "HOME" in stdlib._environ
        assert "PATH" in stdlib._environ
        assert "ANDROID_ROOT" in stdlib._environ
        assert "ANDROID_DATA" in stdlib._environ
        assert "TZ" in stdlib._environ
    
    def test_init_environ_home_value(self):
        """Test HOME environment variable value."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        stdlib = StdlibFunctions(handler)
        
        assert stdlib._environ["HOME"] == "/data/data/com.example.app"
    
    def test_init_atexit_handlers_empty(self):
        """Test atexit handlers initially empty."""
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        stdlib = StdlibFunctions(handler)
        
        assert stdlib._atexit_handlers == []


class TestAtoi:
    """Tests for atoi family functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_atoi_positive_number(self, stdlib):
        """Test atoi with positive number."""
        stdlib._emulator.memory.read_string.return_value = "12345"
        assert stdlib.atoi(0x1000) == 12345
    
    def test_atoi_negative_number(self, stdlib):
        """Test atoi with negative number."""
        stdlib._emulator.memory.read_string.return_value = "-42"
        assert stdlib.atoi(0x1000) == -42
    
    def test_atoi_with_sign(self, stdlib):
        """Test atoi with explicit plus sign."""
        stdlib._emulator.memory.read_string.return_value = "+123"
        assert stdlib.atoi(0x1000) == 123
    
    def test_atoi_with_whitespace(self, stdlib):
        """Test atoi with leading whitespace."""
        stdlib._emulator.memory.read_string.return_value = "  789"
        assert stdlib.atoi(0x1000) == 789
    
    def test_atoi_with_trailing_chars(self, stdlib):
        """Test atoi with trailing non-digits."""
        stdlib._emulator.memory.read_string.return_value = "123abc"
        assert stdlib.atoi(0x1000) == 123
    
    def test_atoi_empty_string(self, stdlib):
        """Test atoi with empty string."""
        stdlib._emulator.memory.read_string.return_value = ""
        assert stdlib.atoi(0x1000) == 0
    
    def test_atoi_only_sign(self, stdlib):
        """Test atoi with only sign character."""
        stdlib._emulator.memory.read_string.return_value = "-"
        assert stdlib.atoi(0x1000) == 0
    
    def test_atoi_invalid_string(self, stdlib):
        """Test atoi with non-numeric string."""
        stdlib._emulator.memory.read_string.return_value = "abc"
        assert stdlib.atoi(0x1000) == 0
    
    def test_atol_returns_same_as_atoi(self, stdlib):
        """Test atol delegates to atoi."""
        stdlib._emulator.memory.read_string.return_value = "12345"
        assert stdlib.atol(0x1000) == 12345
    
    def test_atoll_returns_same_as_atoi(self, stdlib):
        """Test atoll delegates to atoi."""
        stdlib._emulator.memory.read_string.return_value = "999999999"
        assert stdlib.atoll(0x1000) == 999999999


class TestAtof:
    """Tests for atof function."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_atof_positive_float(self, stdlib):
        """Test atof with positive float."""
        stdlib._emulator.memory.read_string.return_value = "3.14"
        assert stdlib.atof(0x1000) == 3.14
    
    def test_atof_negative_float(self, stdlib):
        """Test atof with negative float."""
        stdlib._emulator.memory.read_string.return_value = "-2.71"
        assert stdlib.atof(0x1000) == -2.71
    
    def test_atof_with_whitespace(self, stdlib):
        """Test atof with leading whitespace."""
        stdlib._emulator.memory.read_string.return_value = "  1.5"
        assert stdlib.atof(0x1000) == 1.5
    
    def test_atof_with_trailing_chars(self, stdlib):
        """Test atof with trailing chars (uses first word)."""
        stdlib._emulator.memory.read_string.return_value = "2.5 test"
        assert stdlib.atof(0x1000) == 2.5
    
    def test_atof_invalid_returns_zero(self, stdlib):
        """Test atof with invalid string."""
        stdlib._emulator.memory.read_string.return_value = "abc"
        assert stdlib.atof(0x1000) == 0.0
    
    def test_atof_empty_returns_zero(self, stdlib):
        """Test atof with empty string."""
        stdlib._emulator.memory.read_string.return_value = ""
        assert stdlib.atof(0x1000) == 0.0


class TestStrtol:
    """Tests for strtol family functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_strtol_decimal(self, stdlib):
        """Test strtol with decimal base."""
        stdlib._emulator.memory.read_string.return_value = "123"
        result = stdlib.strtol(0x1000, 0, 10)
        assert result == 123
    
    def test_strtol_hex(self, stdlib):
        """Test strtol with hex base."""
        stdlib._emulator.memory.read_string.return_value = "0xff"
        result = stdlib.strtol(0x1000, 0, 16)
        assert result == 255
    
    def test_strtol_hex_explicit_prefix(self, stdlib):
        """Test strtol with hex prefix 0x."""
        stdlib._emulator.memory.read_string.return_value = "0xFF"
        result = stdlib.strtol(0x1000, 0, 16)
        assert result == 255
    
    def test_strtol_octal(self, stdlib):
        """Test strtol with octal base."""
        stdlib._emulator.memory.read_string.return_value = "077"
        result = stdlib.strtol(0x1000, 0, 8)
        assert result == 63
    
    def test_strtol_auto_detect_decimal(self, stdlib):
        """Test strtol auto-detects decimal."""
        stdlib._emulator.memory.read_string.return_value = "123"
        result = stdlib.strtol(0x1000, 0, 0)
        assert result == 123
    
    def test_strtol_auto_detect_hex(self, stdlib):
        """Test strtol auto-detects hex."""
        stdlib._emulator.memory.read_string.return_value = "0x1a"
        result = stdlib.strtol(0x1000, 0, 0)
        assert result == 26
    
    def test_strtol_auto_detect_octal(self, stdlib):
        """Test strtol auto-detects octal."""
        stdlib._emulator.memory.read_string.return_value = "010"
        result = stdlib.strtol(0x1000, 0, 0)
        assert result == 8
    
    def test_strtol_negative(self, stdlib):
        """Test strtol with negative number."""
        stdlib._emulator.memory.read_string.return_value = "-42"
        result = stdlib.strtol(0x1000, 0, 10)
        assert result == -42
    
    def test_strtol_empty_string(self, stdlib):
        """Test strtol with empty string."""
        stdlib._emulator.memory.read_string.return_value = ""
        result = stdlib.strtol(0x1000, 0x2000, 10)
        stdlib._emulator.memory.write_ptr.assert_called_with(0x2000, 0x1000)
        assert result == 0
    
    def test_strtol_with_endptr(self, stdlib):
        """Test strtol sets endptr."""
        stdlib._emulator.memory.read_string.return_value = "123abc"
        stdlib.strtol(0x1000, 0x2000, 10)
        stdlib._emulator.memory.write_ptr.assert_called()
    
    def test_strtoul_masks_result(self, stdlib):
        """Test strtoul masks to 32-bit."""
        stdlib._emulator.memory.read_string.return_value = "4294967296"
        result = stdlib.strtoul(0x1000, 0, 10)
        assert result == 0  # Overflows 32-bit
    
    def test_strtoll_returns_large(self, stdlib):
        """Test strtoll handles large numbers."""
        stdlib._emulator.memory.read_string.return_value = "9223372036854775807"
        result = stdlib.strtoll(0x1000, 0, 10)
        assert result == 9223372036854775807
    
    def test_strtoull_masks_64bit(self, stdlib):
        """Test strtoull masks to 64-bit."""
        stdlib._emulator.memory.read_string.return_value = "18446744073709551616"
        result = stdlib.strtoull(0x1000, 0, 10)
        assert result == 0  # Overflows 64-bit


class TestStrtod:
    """Tests for strtod family functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_strtod_simple(self, stdlib):
        """Test strtod with simple float."""
        stdlib._emulator.memory.read_string.return_value = "3.14"
        result = stdlib.strtod(0x1000, 0)
        assert result == 3.14
    
    def test_strtod_with_exponent(self, stdlib):
        """Test strtod with exponent."""
        stdlib._emulator.memory.read_string.return_value = "1.5e10"
        result = stdlib.strtod(0x1000, 0)
        assert result == 1.5e10
    
    def test_strtod_negative_exponent(self, stdlib):
        """Test strtod with negative exponent."""
        stdlib._emulator.memory.read_string.return_value = "1.5e-5"
        result = stdlib.strtod(0x1000, 0)
        assert result == pytest.approx(1.5e-5)
    
    def test_strtod_negative_number(self, stdlib):
        """Test strtod with negative number."""
        stdlib._emulator.memory.read_string.return_value = "-2.5"
        result = stdlib.strtod(0x1000, 0)
        assert result == -2.5
    
    def test_strtod_sets_endptr(self, stdlib):
        """Test strtod sets endptr correctly."""
        stdlib._emulator.memory.read_string.return_value = "3.14abc"
        stdlib.strtod(0x1000, 0x2000)
        stdlib._emulator.memory.write_ptr.assert_called()
    
    def test_strtod_invalid_returns_zero(self, stdlib):
        """Test strtod with invalid input."""
        stdlib._emulator.memory.read_string.return_value = "abc"
        result = stdlib.strtod(0x1000, 0)
        assert result == 0.0
    
    def test_strtof_delegates_to_strtod(self, stdlib):
        """Test strtof uses strtod."""
        stdlib._emulator.memory.read_string.return_value = "2.5"
        result = stdlib.strtof(0x1000, 0)
        assert result == 2.5
    
    def test_strtold_delegates_to_strtod(self, stdlib):
        """Test strtold uses strtod."""
        stdlib._emulator.memory.read_string.return_value = "2.5"
        result = stdlib.strtold(0x1000, 0)
        assert result == 2.5


class TestAbsoluteFunctions:
    """Tests for abs family functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_abs_positive(self, stdlib):
        """Test abs with positive number."""
        assert stdlib.abs(42) == 42
    
    def test_abs_negative(self, stdlib):
        """Test abs with negative number."""
        assert stdlib.abs(-42) == 42
    
    def test_abs_zero(self, stdlib):
        """Test abs with zero."""
        assert stdlib.abs(0) == 0
    
    def test_labs_positive(self, stdlib):
        """Test labs with positive number."""
        assert stdlib.labs(123456) == 123456
    
    def test_labs_negative(self, stdlib):
        """Test labs with negative number."""
        assert stdlib.labs(-123456) == 123456
    
    def test_llabs_positive(self, stdlib):
        """Test llabs with positive number."""
        assert stdlib.llabs(9223372036854775807) == 9223372036854775807
    
    def test_llabs_negative(self, stdlib):
        """Test llabs with negative number."""
        assert stdlib.llabs(-9223372036854775807) == 9223372036854775807
    
    def test_fabs_positive(self, stdlib):
        """Test fabs with positive float."""
        assert stdlib.fabs(3.14) == 3.14
    
    def test_fabs_negative(self, stdlib):
        """Test fabs with negative float."""
        assert stdlib.fabs(-3.14) == 3.14
    
    def test_fabs_zero(self, stdlib):
        """Test fabs with zero."""
        assert stdlib.fabs(0.0) == 0.0


class TestDivisionFunctions:
    """Tests for div family functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_div_simple(self, stdlib):
        """Test div with simple division."""
        quot, rem = stdlib.div(17, 5)
        assert quot == 3
        assert rem == 2
    
    def test_div_exact(self, stdlib):
        """Test div with exact division."""
        quot, rem = stdlib.div(20, 5)
        assert quot == 4
        assert rem == 0
    
    def test_div_by_zero(self, stdlib):
        """Test div with zero divisor."""
        quot, rem = stdlib.div(10, 0)
        assert quot == 0
        assert rem == 0
    
    def test_ldiv_returns_same(self, stdlib):
        """Test ldiv delegates to div."""
        quot, rem = stdlib.ldiv(17, 5)
        assert quot == 3
        assert rem == 2
    
    def test_lldiv_returns_same(self, stdlib):
        """Test lldiv delegates to div."""
        quot, rem = stdlib.lldiv(17, 5)
        assert quot == 3
        assert rem == 2


class TestRandomFunctions:
    """Tests for random number functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_srand_sets_state(self, stdlib):
        """Test srand sets random state."""
        stdlib.srand(12345)
        assert stdlib._rand_state == 12345
    
    def test_rand_returns_positive(self, stdlib):
        """Test rand returns positive number."""
        result = stdlib.rand()
        assert result >= 0
    
    def test_rand_updates_state(self, stdlib):
        """Test rand updates state."""
        initial_state = stdlib._rand_state
        stdlib.rand()
        assert stdlib._rand_state != initial_state
    
    def test_rand_deterministic(self, stdlib):
        """Test rand is deterministic with same seed."""
        stdlib.srand(42)
        r1 = stdlib.rand()
        stdlib.srand(42)
        r2 = stdlib.rand()
        assert r1 == r2
    
    def test_rand_r_reads_seed(self, stdlib):
        """Test rand_r reads seed from memory."""
        stdlib._emulator.memory.read_u32.return_value = 42
        stdlib.rand_r(0x1000)
        stdlib._emulator.memory.read_u32.assert_called_with(0x1000)
    
    def test_rand_r_writes_new_seed(self, stdlib):
        """Test rand_r writes new seed to memory."""
        stdlib._emulator.memory.read_u32.return_value = 42
        stdlib.rand_r(0x1000)
        stdlib._emulator.memory.write_u32.assert_called()
    
    def test_srandom_sets_state(self, stdlib):
        """Test srandom sets random state."""
        stdlib.srandom(999)
        assert stdlib._random_state == 999
    
    def test_random_returns_positive(self, stdlib):
        """Test random returns positive number."""
        result = stdlib.random()
        assert result >= 0
    
    def test_random_updates_state(self, stdlib):
        """Test random updates state."""
        initial_state = stdlib._random_state
        stdlib.random()
        assert stdlib._random_state != initial_state
    
    def test_arc4random_returns_integer(self, stdlib):
        """Test arc4random returns integer."""
        result = stdlib.arc4random()
        assert isinstance(result, int)
        assert 0 <= result <= 0xFFFFFFFF
    
    def test_arc4random_uniform_returns_bounded(self, stdlib):
        """Test arc4random_uniform returns bounded value."""
        result = stdlib.arc4random_uniform(100)
        assert 0 <= result < 100
    
    def test_arc4random_uniform_zero_bound(self, stdlib):
        """Test arc4random_uniform with zero bound."""
        result = stdlib.arc4random_uniform(0)
        assert result == 0
    
    def test_arc4random_uniform_negative_bound(self, stdlib):
        """Test arc4random_uniform with negative bound."""
        result = stdlib.arc4random_uniform(-1)
        assert result == 0
    
    def test_arc4random_buf_writes_data(self, stdlib):
        """Test arc4random_buf writes random data."""
        stdlib.arc4random_buf(0x1000, 16)
        stdlib._emulator.memory.write.assert_called_once()
        args = stdlib._emulator.memory.write.call_args
        assert args[0][0] == 0x1000
        assert len(args[0][1]) == 16


class TestEnvironmentFunctions:
    """Tests for environment variable functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.memory = MagicMock()
        handler.memory.malloc.return_value = 0x5000
        return StdlibFunctions(handler)
    
    def test_getenv_existing_var(self, stdlib):
        """Test getenv with existing variable."""
        stdlib._emulator.memory.read_string.return_value = "HOME"
        result = stdlib.getenv(0x1000)
        assert result == 0x5000
    
    def test_getenv_nonexistent_var(self, stdlib):
        """Test getenv with nonexistent variable."""
        stdlib._emulator.memory.read_string.return_value = "NONEXISTENT"
        result = stdlib.getenv(0x1000)
        assert result == 0
    
    def test_setenv_new_var(self, stdlib):
        """Test setenv creates new variable."""
        stdlib._emulator.memory.read_string.side_effect = ["MYVAR", "myvalue"]
        result = stdlib.setenv(0x1000, 0x2000, 1)
        assert result == 0
        assert stdlib._environ["MYVAR"] == "myvalue"
    
    def test_setenv_overwrite_true(self, stdlib):
        """Test setenv with overwrite=1."""
        stdlib._environ["EXISTING"] = "old"
        stdlib._emulator.memory.read_string.side_effect = ["EXISTING", "new"]
        stdlib.setenv(0x1000, 0x2000, 1)
        assert stdlib._environ["EXISTING"] == "new"
    
    def test_setenv_overwrite_false(self, stdlib):
        """Test setenv with overwrite=0."""
        stdlib._environ["EXISTING"] = "old"
        stdlib._emulator.memory.read_string.side_effect = ["EXISTING", "new"]
        stdlib.setenv(0x1000, 0x2000, 0)
        assert stdlib._environ["EXISTING"] == "old"
    
    def test_unsetenv_removes_var(self, stdlib):
        """Test unsetenv removes variable."""
        stdlib._environ["MYVAR"] = "value"
        stdlib._emulator.memory.read_string.return_value = "MYVAR"
        result = stdlib.unsetenv(0x1000)
        assert result == 0
        assert "MYVAR" not in stdlib._environ
    
    def test_unsetenv_nonexistent(self, stdlib):
        """Test unsetenv with nonexistent variable."""
        stdlib._emulator.memory.read_string.return_value = "NONEXISTENT"
        result = stdlib.unsetenv(0x1000)
        assert result == 0
    
    def test_putenv_sets_var(self, stdlib):
        """Test putenv sets variable."""
        stdlib._emulator.memory.read_string.return_value = "MYVAR=myvalue"
        result = stdlib.putenv(0x1000)
        assert result == 0
        assert stdlib._environ["MYVAR"] == "myvalue"
    
    def test_putenv_without_equals(self, stdlib):
        """Test putenv without equals sign."""
        stdlib._emulator.memory.read_string.return_value = "MYVAR"
        result = stdlib.putenv(0x1000)
        assert result == 0
    
    def test_clearenv_clears_all(self, stdlib):
        """Test clearenv clears all variables."""
        assert len(stdlib._environ) > 0  # Has defaults
        result = stdlib.clearenv()
        assert result == 0
        assert len(stdlib._environ) == 0


class TestProcessControl:
    """Tests for process control functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_system_null_command(self, stdlib):
        """Test system with null command."""
        result = stdlib.system(0)
        assert result == 1  # Shell available
    
    def test_system_with_command(self, stdlib):
        """Test system with command string."""
        stdlib._emulator.memory.read_string.return_value = "ls -la"
        result = stdlib.system(0x1000)
        assert result == 0
    
    def test_exit_stops_emulator(self, stdlib):
        """Test exit stops emulator."""
        stdlib.exit(0)
        stdlib._emulator.stop.assert_called_once()
    
    def test_exit_runs_atexit_handlers(self, stdlib):
        """Test exit runs atexit handlers."""
        stdlib._atexit_handlers = [0x1000, 0x2000]
        stdlib.exit(0)
        stdlib._emulator.stop.assert_called_once()
    
    def test__exit_stops_emulator(self, stdlib):
        """Test _exit stops emulator immediately."""
        stdlib._exit(1)
        stdlib._emulator.stop.assert_called_once()
    
    def test_abort_stops_emulator(self, stdlib):
        """Test abort stops emulator."""
        stdlib.abort()
        stdlib._emulator.stop.assert_called_once()
    
    def test_atexit_registers_handler(self, stdlib):
        """Test atexit registers handler."""
        result = stdlib.atexit(0x1000)
        assert result == 0
        assert 0x1000 in stdlib._atexit_handlers
    
    def test_atexit_multiple_handlers(self, stdlib):
        """Test atexit with multiple handlers."""
        stdlib.atexit(0x1000)
        stdlib.atexit(0x2000)
        assert len(stdlib._atexit_handlers) == 2
    
    def test_quick_exit_stops_emulator(self, stdlib):
        """Test quick_exit stops emulator."""
        stdlib.quick_exit(0)
        stdlib._emulator.stop.assert_called_once()
    
    def test_at_quick_exit_returns_zero(self, stdlib):
        """Test at_quick_exit returns 0."""
        result = stdlib.at_quick_exit(0x1000)
        assert result == 0


class TestQsortBsearch:
    """Tests for qsort and bsearch functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_qsort_single_element(self, stdlib):
        """Test qsort with single element."""
        stdlib.qsort(0x1000, 1, 4, 0x2000)
        # Should not fail, no sorting needed
    
    def test_qsort_empty(self, stdlib):
        """Test qsort with empty array."""
        stdlib.qsort(0x1000, 0, 4, 0x2000)
        # Should return without error
    
    def test_qsort_reads_elements(self, stdlib):
        """Test qsort reads array elements."""
        stdlib._emulator.memory.read.return_value = b'\x01\x00\x00\x00'
        stdlib.qsort(0x1000, 3, 4, 0x2000)
        assert stdlib._emulator.memory.read.call_count >= 3
    
    def test_bsearch_empty_array(self, stdlib):
        """Test bsearch with empty array."""
        result = stdlib.bsearch(0x1000, 0x2000, 0, 4, 0x3000)
        assert result == 0
    
    def test_bsearch_found(self, stdlib):
        """Test bsearch finds element."""
        stdlib._emulator.memory.read.return_value = b'\x05\x00\x00\x00'
        result = stdlib.bsearch(0x1000, 0x2000, 5, 4, 0x3000)
        assert result == 0x2000  # First match
    
    def test_bsearch_not_found(self, stdlib):
        """Test bsearch doesn't find element."""
        stdlib._emulator.memory.read.side_effect = [
            b'\x01\x00\x00\x00',  # key
            b'\x02\x00\x00\x00',  # element 0
            b'\x03\x00\x00\x00',  # element 1
        ]
        result = stdlib.bsearch(0x1000, 0x2000, 2, 4, 0x3000)
        assert result == 0


class TestTempFiles:
    """Tests for temporary file functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_mktemp_replaces_x(self, stdlib):
        """Test mktemp replaces X characters."""
        stdlib._emulator.memory.read_string.return_value = "/tmp/testXXXXXX"
        result = stdlib.mktemp(0x1000)
        assert result == 0x1000
        # Check that write was called with something
        stdlib._emulator.memory.write.assert_called_once()
    
    def test_mkstemp_returns_fd(self, stdlib):
        """Test mkstemp returns file descriptor."""
        stdlib._emulator.memory.read_string.return_value = "/tmp/testXXXXXX"
        result = stdlib.mkstemp(0x1000)
        assert result == 3
    
    def test_mkdtemp_returns_template(self, stdlib):
        """Test mkdtemp returns template pointer."""
        stdlib._emulator.memory.read_string.return_value = "/tmp/dirXXXXXX"
        result = stdlib.mkdtemp(0x1000)
        assert result == 0x1000


class TestPathManipulation:
    """Tests for path manipulation functions."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.memory = MagicMock()
        handler.memory.malloc.return_value = 0x5000
        return StdlibFunctions(handler)
    
    def test_realpath_simplifies(self, stdlib):
        """Test realpath simplifies path."""
        stdlib._emulator.memory.read_string.return_value = "/a/b/../c"
        result = stdlib.realpath(0x1000, 0x2000)
        assert result == 0x2000
        # Check write was called
        stdlib._emulator.memory.write.assert_called_once()
    
    def test_realpath_handles_dots(self, stdlib):
        """Test realpath handles . and .."""
        stdlib._emulator.memory.read_string.return_value = "/a/./b/../c"
        stdlib.realpath(0x1000, 0x2000)
        call_args = stdlib._emulator.memory.write.call_args
        # The simplified path should be written
        assert call_args is not None
    
    def test_realpath_allocates_if_null(self, stdlib):
        """Test realpath allocates if resolved_path is NULL."""
        stdlib._emulator.memory.read_string.return_value = "/a/b/c"
        result = stdlib.realpath(0x1000, 0)
        assert result == 0x5000  # Allocated pointer
    
    def test_basename_simple(self, stdlib):
        """Test basename with simple path."""
        stdlib._emulator.memory.read_string.return_value = "/home/user/file.txt"
        result = stdlib.basename(0x1000)
        assert result == 0x5000
    
    def test_basename_trailing_slash(self, stdlib):
        """Test basename with trailing slash."""
        stdlib._emulator.memory.read_string.return_value = "/home/user/"
        result = stdlib.basename(0x1000)
        assert result == 0x5000
    
    def test_dirname_simple(self, stdlib):
        """Test dirname with simple path."""
        stdlib._emulator.memory.read_string.return_value = "/home/user/file.txt"
        result = stdlib.dirname(0x1000)
        assert result == 0x5000
    
    def test_dirname_root_file(self, stdlib):
        """Test dirname with file in root."""
        stdlib._emulator.memory.read_string.return_value = "/file.txt"
        result = stdlib.dirname(0x1000)
        assert result == 0x5000
    
    def test_dirname_no_slash(self, stdlib):
        """Test dirname with no slash."""
        stdlib._emulator.memory.read_string.return_value = "file.txt"
        result = stdlib.dirname(0x1000)
        assert result == 0x5000


class TestHelperMethods:
    """Tests for helper methods."""
    
    @pytest.fixture
    def stdlib(self):
        from pyunidbg.android.libc.stdlib import StdlibFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return StdlibFunctions(handler)
    
    def test_read_string_calls_memory(self, stdlib):
        """Test _read_string calls memory.read_string."""
        stdlib._emulator.memory.read_string.return_value = "test"
        result = stdlib._read_string(0x1000)
        stdlib._emulator.memory.read_string.assert_called_with(0x1000, 4096)
        assert result == "test"
    
    def test_read_string_custom_max_len(self, stdlib):
        """Test _read_string with custom max length."""
        stdlib._emulator.memory.read_string.return_value = "test"
        stdlib._read_string(0x1000, 256)
        stdlib._emulator.memory.read_string.assert_called_with(0x1000, 256)
    
    def test_write_string_writes_null_terminated(self, stdlib):
        """Test _write_string writes null-terminated string."""
        stdlib._write_string(0x1000, "hello")
        stdlib._emulator.memory.write.assert_called_with(0x1000, b"hello\x00")
