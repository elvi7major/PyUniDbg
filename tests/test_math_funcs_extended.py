"""
Extended tests for android/libc/math_funcs.py to improve coverage.
"""

import pytest
import math
from unittest.mock import MagicMock, patch


class TestMathFunctionsInit:
    """Tests for MathFunctions initialization."""
    
    def test_init_with_handler(self):
        """Test initialization with a handler."""
        from pyunidbg.android.libc.math_funcs import MathFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        
        mf = MathFunctions(handler)
        assert mf._handler is handler
        assert mf._emulator is handler._emulator


class TestTrigonometricFunctions:
    """Tests for trigonometric functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_sin(self, math_funcs):
        """Test sin function."""
        assert math_funcs.sin(0) == 0.0
        assert abs(math_funcs.sin(math.pi / 2) - 1.0) < 1e-10
    
    def test_sinf(self, math_funcs):
        """Test sinf function."""
        assert math_funcs.sinf(0) == 0.0
        assert abs(math_funcs.sinf(math.pi / 2) - 1.0) < 1e-10
    
    def test_cos(self, math_funcs):
        """Test cos function."""
        assert math_funcs.cos(0) == 1.0
        assert abs(math_funcs.cos(math.pi)) - abs(-1.0) < 1e-10
    
    def test_cosf(self, math_funcs):
        """Test cosf function."""
        assert math_funcs.cosf(0) == 1.0
    
    def test_tan(self, math_funcs):
        """Test tan function."""
        assert math_funcs.tan(0) == 0.0
        assert abs(math_funcs.tan(math.pi / 4) - 1.0) < 1e-10
    
    def test_tanf(self, math_funcs):
        """Test tanf function."""
        assert math_funcs.tanf(0) == 0.0
    
    def test_asin(self, math_funcs):
        """Test asin function."""
        assert math_funcs.asin(0) == 0.0
        assert abs(math_funcs.asin(1) - math.pi / 2) < 1e-10
    
    def test_asin_out_of_range(self, math_funcs):
        """Test asin with values outside [-1, 1]."""
        assert math.isnan(math_funcs.asin(2.0))
        assert math.isnan(math_funcs.asin(-2.0))
    
    def test_asinf(self, math_funcs):
        """Test asinf function."""
        assert math_funcs.asinf(0) == 0.0
    
    def test_acos(self, math_funcs):
        """Test acos function."""
        assert math_funcs.acos(1) == 0.0
        assert abs(math_funcs.acos(0) - math.pi / 2) < 1e-10
    
    def test_acos_out_of_range(self, math_funcs):
        """Test acos with values outside [-1, 1]."""
        assert math.isnan(math_funcs.acos(2.0))
        assert math.isnan(math_funcs.acos(-2.0))
    
    def test_acosf(self, math_funcs):
        """Test acosf function."""
        assert math_funcs.acosf(1) == 0.0
    
    def test_atan(self, math_funcs):
        """Test atan function."""
        assert math_funcs.atan(0) == 0.0
    
    def test_atanf(self, math_funcs):
        """Test atanf function."""
        assert math_funcs.atanf(0) == 0.0
    
    def test_atan2(self, math_funcs):
        """Test atan2 function."""
        assert math_funcs.atan2(0, 1) == 0.0
        assert abs(math_funcs.atan2(1, 1) - math.pi / 4) < 1e-10
    
    def test_atan2f(self, math_funcs):
        """Test atan2f function."""
        assert math_funcs.atan2f(0, 1) == 0.0
    
    def test_sincos(self, math_funcs):
        """Test sincos function."""
        sin_val, cos_val = math_funcs.sincos(0)
        assert sin_val == 0.0
        assert cos_val == 1.0
    
    def test_sincosf(self, math_funcs):
        """Test sincosf function."""
        sin_val, cos_val = math_funcs.sincosf(0)
        assert sin_val == 0.0
        assert cos_val == 1.0


class TestHyperbolicFunctions:
    """Tests for hyperbolic functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_sinh(self, math_funcs):
        """Test sinh function."""
        assert math_funcs.sinh(0) == 0.0
    
    def test_sinhf(self, math_funcs):
        """Test sinhf function."""
        assert math_funcs.sinhf(0) == 0.0
    
    def test_cosh(self, math_funcs):
        """Test cosh function."""
        assert math_funcs.cosh(0) == 1.0
    
    def test_coshf(self, math_funcs):
        """Test coshf function."""
        assert math_funcs.coshf(0) == 1.0
    
    def test_tanh(self, math_funcs):
        """Test tanh function."""
        assert math_funcs.tanh(0) == 0.0
    
    def test_tanhf(self, math_funcs):
        """Test tanhf function."""
        assert math_funcs.tanhf(0) == 0.0
    
    def test_asinh(self, math_funcs):
        """Test asinh function."""
        assert math_funcs.asinh(0) == 0.0
    
    def test_asinhf(self, math_funcs):
        """Test asinhf function."""
        assert math_funcs.asinhf(0) == 0.0
    
    def test_acosh(self, math_funcs):
        """Test acosh function."""
        assert math_funcs.acosh(1) == 0.0
    
    def test_acosh_invalid(self, math_funcs):
        """Test acosh with invalid input."""
        assert math.isnan(math_funcs.acosh(0.5))
    
    def test_acoshf(self, math_funcs):
        """Test acoshf function."""
        assert math_funcs.acoshf(1) == 0.0
    
    def test_atanh(self, math_funcs):
        """Test atanh function."""
        assert math_funcs.atanh(0) == 0.0
    
    def test_atanh_invalid(self, math_funcs):
        """Test atanh with invalid input."""
        assert math.isnan(math_funcs.atanh(1.0))
        assert math.isnan(math_funcs.atanh(-1.0))
        assert math.isnan(math_funcs.atanh(2.0))
    
    def test_atanhf(self, math_funcs):
        """Test atanhf function."""
        assert math_funcs.atanhf(0) == 0.0


class TestExponentialFunctions:
    """Tests for exponential and logarithmic functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_exp(self, math_funcs):
        """Test exp function."""
        assert math_funcs.exp(0) == 1.0
    
    def test_expf(self, math_funcs):
        """Test expf function."""
        assert math_funcs.expf(0) == 1.0
    
    def test_exp2(self, math_funcs):
        """Test exp2 function."""
        assert math_funcs.exp2(0) == 1.0
        assert math_funcs.exp2(3) == 8.0
    
    def test_exp2f(self, math_funcs):
        """Test exp2f function."""
        assert math_funcs.exp2f(0) == 1.0
    
    def test_expm1(self, math_funcs):
        """Test expm1 function."""
        assert math_funcs.expm1(0) == 0.0
    
    def test_expm1f(self, math_funcs):
        """Test expm1f function."""
        assert math_funcs.expm1f(0) == 0.0
    
    def test_frexp(self, math_funcs):
        """Test frexp function."""
        m, e = math_funcs.frexp(8.0)
        assert m == 0.5
        assert e == 4
    
    def test_frexpf(self, math_funcs):
        """Test frexpf function."""
        m, e = math_funcs.frexpf(8.0)
        assert m == 0.5
        assert e == 4
    
    def test_ldexp(self, math_funcs):
        """Test ldexp function."""
        assert math_funcs.ldexp(0.5, 4) == 8.0
    
    def test_ldexpf(self, math_funcs):
        """Test ldexpf function."""
        assert math_funcs.ldexpf(0.5, 4) == 8.0
    
    def test_log(self, math_funcs):
        """Test log function."""
        assert abs(math_funcs.log(math.e) - 1.0) < 1e-10
    
    def test_log_invalid(self, math_funcs):
        """Test log with invalid input."""
        assert math_funcs.log(0) == float('-inf')
        assert math.isnan(math_funcs.log(-1))
    
    def test_logf(self, math_funcs):
        """Test logf function."""
        assert abs(math_funcs.logf(math.e) - 1.0) < 1e-10
    
    def test_log10(self, math_funcs):
        """Test log10 function."""
        assert math_funcs.log10(10) == 1.0
    
    def test_log10_invalid(self, math_funcs):
        """Test log10 with invalid input."""
        assert math_funcs.log10(0) == float('-inf')
        assert math.isnan(math_funcs.log10(-1))
    
    def test_log10f(self, math_funcs):
        """Test log10f function."""
        assert math_funcs.log10f(10) == 1.0
    
    def test_log2(self, math_funcs):
        """Test log2 function."""
        assert math_funcs.log2(8) == 3.0
    
    def test_log2_invalid(self, math_funcs):
        """Test log2 with invalid input."""
        assert math_funcs.log2(0) == float('-inf')
        assert math.isnan(math_funcs.log2(-1))
    
    def test_log2f(self, math_funcs):
        """Test log2f function."""
        assert math_funcs.log2f(8) == 3.0
    
    def test_log1p(self, math_funcs):
        """Test log1p function."""
        assert math_funcs.log1p(0) == 0.0
    
    def test_log1p_invalid(self, math_funcs):
        """Test log1p with invalid input."""
        assert math.isnan(math_funcs.log1p(-2))
    
    def test_log1pf(self, math_funcs):
        """Test log1pf function."""
        assert math_funcs.log1pf(0) == 0.0
    
    def test_logb(self, math_funcs):
        """Test logb function."""
        assert math_funcs.logb(8) == 3.0
    
    def test_logb_zero(self, math_funcs):
        """Test logb with zero."""
        assert math_funcs.logb(0) == float('-inf')
    
    def test_logbf(self, math_funcs):
        """Test logbf function."""
        assert math_funcs.logbf(8) == 3.0
    
    def test_ilogb(self, math_funcs):
        """Test ilogb function."""
        assert math_funcs.ilogb(8) == 3
    
    def test_ilogb_zero(self, math_funcs):
        """Test ilogb with zero."""
        assert math_funcs.ilogb(0) == -2147483648
    
    def test_ilogb_special(self, math_funcs):
        """Test ilogb with special values."""
        assert math_funcs.ilogb(float('nan')) == 2147483647
        assert math_funcs.ilogb(float('inf')) == 2147483647
    
    def test_ilogbf(self, math_funcs):
        """Test ilogbf function."""
        assert math_funcs.ilogbf(8) == 3


class TestPowerFunctions:
    """Tests for power functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_pow(self, math_funcs):
        """Test pow function."""
        assert math_funcs.pow(2, 3) == 8.0
    
    def test_pow_invalid(self, math_funcs):
        """Test pow with invalid input."""
        result = math_funcs.pow(-1, 0.5)
        assert math.isnan(result)
    
    def test_powf(self, math_funcs):
        """Test powf function."""
        assert math_funcs.powf(2, 3) == 8.0
    
    def test_sqrt(self, math_funcs):
        """Test sqrt function."""
        assert math_funcs.sqrt(4) == 2.0
    
    def test_sqrt_negative(self, math_funcs):
        """Test sqrt with negative input."""
        assert math.isnan(math_funcs.sqrt(-1))
    
    def test_sqrtf(self, math_funcs):
        """Test sqrtf function."""
        assert math_funcs.sqrtf(4) == 2.0
    
    def test_cbrt(self, math_funcs):
        """Test cbrt function."""
        assert abs(math_funcs.cbrt(8) - 2.0) < 1e-10
    
    def test_cbrt_negative(self, math_funcs):
        """Test cbrt with negative input."""
        assert abs(math_funcs.cbrt(-8) - (-2.0)) < 1e-10
    
    def test_cbrtf(self, math_funcs):
        """Test cbrtf function."""
        assert abs(math_funcs.cbrtf(8) - 2.0) < 1e-10
    
    def test_hypot(self, math_funcs):
        """Test hypot function."""
        assert math_funcs.hypot(3, 4) == 5.0
    
    def test_hypotf(self, math_funcs):
        """Test hypotf function."""
        assert math_funcs.hypotf(3, 4) == 5.0


class TestRoundingFunctions:
    """Tests for rounding functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_ceil(self, math_funcs):
        """Test ceil function."""
        assert math_funcs.ceil(1.5) == 2.0
        assert math_funcs.ceil(-1.5) == -1.0
    
    def test_ceilf(self, math_funcs):
        """Test ceilf function."""
        assert math_funcs.ceilf(1.5) == 2.0
    
    def test_floor(self, math_funcs):
        """Test floor function."""
        assert math_funcs.floor(1.5) == 1.0
        assert math_funcs.floor(-1.5) == -2.0
    
    def test_floorf(self, math_funcs):
        """Test floorf function."""
        assert math_funcs.floorf(1.5) == 1.0
    
    def test_trunc(self, math_funcs):
        """Test trunc function."""
        assert math_funcs.trunc(1.7) == 1.0
        assert math_funcs.trunc(-1.7) == -1.0
    
    def test_truncf(self, math_funcs):
        """Test truncf function."""
        assert math_funcs.truncf(1.7) == 1.0
    
    def test_round(self, math_funcs):
        """Test round function."""
        assert math_funcs.round(1.5) == 2.0
        assert math_funcs.round(2.5) == 2.0  # Python's banker's rounding


class TestRemainderFunctions:
    """Tests for remainder functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_fmod(self, math_funcs):
        """Test fmod function."""
        assert math_funcs.fmod(5, 3) == 2.0
    
    def test_fmodf(self, math_funcs):
        """Test fmodf function."""
        assert math_funcs.fmodf(5, 3) == 2.0
    
    def test_remainder(self, math_funcs):
        """Test remainder function."""
        result = math_funcs.remainder(5, 3)
        assert abs(result - (-1.0)) < 1e-10
    
    def test_remainderf(self, math_funcs):
        """Test remainderf function."""
        result = math_funcs.remainderf(5, 3)
        assert abs(result - (-1.0)) < 1e-10
    
    def test_modf(self, math_funcs):
        """Test modf function."""
        frac, integ = math_funcs.modf(3.5)
        assert frac == 0.5
        assert integ == 3.0
    
    def test_modff(self, math_funcs):
        """Test modff function."""
        frac, integ = math_funcs.modff(3.5)
        assert frac == 0.5
        assert integ == 3.0


class TestFloatingPointFunctions:
    """Tests for floating-point utility functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_copysign(self, math_funcs):
        """Test copysign function."""
        assert math_funcs.copysign(1.0, -1.0) == -1.0
        assert math_funcs.copysign(-1.0, 1.0) == 1.0
    
    def test_copysignf(self, math_funcs):
        """Test copysignf function."""
        assert math_funcs.copysignf(1.0, -1.0) == -1.0
    
    def test_nan(self, math_funcs):
        """Test nan function."""
        assert math.isnan(math_funcs.nan(""))
    
    def test_nanf(self, math_funcs):
        """Test nanf function."""
        assert math.isnan(math_funcs.nanf(""))
    
    def test_fdim(self, math_funcs):
        """Test fdim function."""
        assert math_funcs.fdim(5, 3) == 2.0
        assert math_funcs.fdim(3, 5) == 0.0
    
    def test_fdimf(self, math_funcs):
        """Test fdimf function."""
        assert math_funcs.fdimf(5, 3) == 2.0
    
    def test_fmax(self, math_funcs):
        """Test fmax function."""
        assert math_funcs.fmax(3, 5) == 5.0
    
    def test_fmaxf(self, math_funcs):
        """Test fmaxf function."""
        assert math_funcs.fmaxf(3, 5) == 5.0
    
    def test_fmin(self, math_funcs):
        """Test fmin function."""
        assert math_funcs.fmin(3, 5) == 3.0
    
    def test_fminf(self, math_funcs):
        """Test fminf function."""
        assert math_funcs.fminf(3, 5) == 3.0
    
    def test_fma(self, math_funcs):
        """Test fma function."""
        assert math_funcs.fma(2, 3, 4) == 10.0
    
    def test_fmaf(self, math_funcs):
        """Test fmaf function."""
        assert math_funcs.fmaf(2, 3, 4) == 10.0


class TestClassificationFunctions:
    """Tests for floating-point classification functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_isfinite(self, math_funcs):
        """Test isfinite function."""
        assert math_funcs.isfinite(1.0) == 1
        assert math_funcs.isfinite(float('inf')) == 0
        assert math_funcs.isfinite(float('nan')) == 0
    
    def test_isinf(self, math_funcs):
        """Test isinf function."""
        assert math_funcs.isinf(float('inf')) == 1
        assert math_funcs.isinf(1.0) == 0
    
    def test_isnan(self, math_funcs):
        """Test isnan function."""
        assert math_funcs.isnan(float('nan')) == 1
        assert math_funcs.isnan(1.0) == 0
    
    def test_isnormal(self, math_funcs):
        """Test isnormal function."""
        assert math_funcs.isnormal(1.0) == 1
        assert math_funcs.isnormal(0.0) == 0
    
    def test_signbit(self, math_funcs):
        """Test signbit function."""
        assert math_funcs.signbit(-1.0) == 1
        assert math_funcs.signbit(1.0) == 0


class TestAbsoluteFunctions:
    """Tests for absolute value functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_fabs(self, math_funcs):
        """Test fabs function."""
        assert math_funcs.fabs(-1.5) == 1.5
        assert math_funcs.fabs(1.5) == 1.5
    
    def test_fabsf(self, math_funcs):
        """Test fabsf function."""
        assert math_funcs.fabsf(-1.5) == 1.5


class TestErrorFunctions:
    """Tests for error and gamma functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_erf(self, math_funcs):
        """Test erf function."""
        assert math_funcs.erf(0) == 0.0
    
    def test_erff(self, math_funcs):
        """Test erff function."""
        assert math_funcs.erff(0) == 0.0
    
    def test_erfc(self, math_funcs):
        """Test erfc function."""
        assert math_funcs.erfc(0) == 1.0
    
    def test_erfcf(self, math_funcs):
        """Test erfcf function."""
        assert math_funcs.erfcf(0) == 1.0
    
    def test_lgamma(self, math_funcs):
        """Test lgamma function."""
        assert abs(math_funcs.lgamma(1) - 0.0) < 1e-10
    
    def test_lgammaf(self, math_funcs):
        """Test lgammaf function."""
        assert abs(math_funcs.lgammaf(1) - 0.0) < 1e-10
    
    def test_tgamma(self, math_funcs):
        """Test tgamma function."""
        assert abs(math_funcs.tgamma(1) - 1.0) < 1e-10
    
    def test_tgammaf(self, math_funcs):
        """Test tgammaf function."""
        assert abs(math_funcs.tgammaf(1) - 1.0) < 1e-10


class TestSpecialMathFunctions:
    """Tests for special math functions."""
    
    @pytest.fixture
    def math_funcs(self):
        from pyunidbg.android.libc.math_funcs import MathFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MathFunctions(handler)
    
    def test_nextafter(self, math_funcs):
        """Test nextafter function."""
        result = math_funcs.nextafter(1.0, 2.0)
        assert result > 1.0
    
    def test_nextafterf(self, math_funcs):
        """Test nextafterf function."""
        result = math_funcs.nextafterf(1.0, 2.0)
        assert result > 1.0
    
    def test_nearbyint(self, math_funcs):
        """Test nearbyint function."""
        assert math_funcs.nearbyint(1.5) == 2.0
    
    def test_nearbyintf(self, math_funcs):
        """Test nearbyintf function."""
        assert math_funcs.nearbyintf(1.5) == 2.0
    
    def test_rint(self, math_funcs):
        """Test rint function."""
        assert math_funcs.rint(1.5) == 2.0
    
    def test_rintf(self, math_funcs):
        """Test rintf function."""
        assert math_funcs.rintf(1.5) == 2.0
    
    def test_lrint(self, math_funcs):
        """Test lrint function."""
        assert math_funcs.lrint(1.7) == 2
    
    def test_lrintf(self, math_funcs):
        """Test lrintf function."""
        assert math_funcs.lrintf(1.7) == 2
    
    def test_llrint(self, math_funcs):
        """Test llrint function."""
        assert math_funcs.llrint(1.7) == 2
    
    def test_llrintf(self, math_funcs):
        """Test llrintf function."""
        assert math_funcs.llrintf(1.7) == 2
    
    def test_lround(self, math_funcs):
        """Test lround function."""
        assert math_funcs.lround(1.5) == 2
    
    def test_lroundf(self, math_funcs):
        """Test lroundf function."""
        assert math_funcs.lroundf(1.5) == 2
    
    def test_llround(self, math_funcs):
        """Test llround function."""
        assert math_funcs.llround(1.5) == 2
    
    def test_llroundf(self, math_funcs):
        """Test llroundf function."""
        assert math_funcs.llroundf(1.5) == 2
    
    def test_roundf(self, math_funcs):
        """Test roundf function."""
        assert math_funcs.roundf(1.5) == 2.0
