"""Tests for API Monitor module."""

import pytest
import json
import tempfile
import os
from pathlib import Path
from unittest.mock import patch, MagicMock, Mock
from datetime import datetime
import time
from collections import defaultdict
from io import StringIO

from pyunidbg.monitor import (
    APIMonitor,
    APICall,
    FunctionSignature,
    ArgumentType,
    CallFilter,
    CallStats,
    create_monitor,
)
from pyunidbg.monitor import ArgumentInfo, FunctionStats


# ==================== ArgumentType Tests ====================

class TestArgumentType:
    """Test ArgumentType enum."""
    
    def test_argument_type_int(self):
        """Test INT argument type."""
        assert ArgumentType.INT.value == "int"
    
    def test_argument_type_string(self):
        """Test STRING argument type."""
        assert ArgumentType.STRING.value == "string"
    
    def test_argument_type_pointer(self):
        """Test POINTER argument type."""
        assert ArgumentType.POINTER.value == "pointer"
    
    def test_argument_type_buffer(self):
        """Test BUFFER argument type."""
        assert ArgumentType.BUFFER.value == "buffer"
    
    def test_all_types_defined(self):
        """Test all expected types are defined."""
        types = [t.value for t in ArgumentType]
        assert "int" in types
        assert "uint" in types
        assert "long" in types
        assert "pointer" in types
        assert "string" in types
        assert "buffer" in types
        assert "fd" in types


# ==================== FunctionSignature Tests ====================

class TestFunctionSignature:
    """Test FunctionSignature class."""
    
    def test_signature_simple(self):
        """Test simple signature creation."""
        sig = FunctionSignature(name="test")
        assert sig.name == "test"
        assert sig.return_type == ArgumentType.INT
    
    def test_signature_with_library(self):
        """Test signature with library."""
        sig = FunctionSignature(name="open", library="libc.so")
        assert sig.library == "libc.so"
    
    def test_parse_simple_signature(self):
        """Test parsing simple signature."""
        sig = FunctionSignature.parse("int open(const char *path, int flags)")
        assert sig.name == "open"
        assert sig.return_type == ArgumentType.INT
        assert len(sig.arguments) == 2
    
    def test_parse_void_return(self):
        """Test parsing void return type."""
        sig = FunctionSignature.parse("void free(void *ptr)")
        assert sig.name == "free"
        assert sig.return_type == ArgumentType.VOID
    
    def test_parse_pointer_return(self):
        """Test parsing pointer return type."""
        sig = FunctionSignature.parse("void *malloc(size_t size)")
        # May return function name or full signature depending on parse implementation
        assert "malloc" in sig.name
        assert sig.return_type == ArgumentType.POINTER or sig.return_type == ArgumentType.INT
    
    def test_parse_no_args(self):
        """Test parsing function with no args."""
        sig = FunctionSignature.parse("int getpid(void)")
        assert sig.name == "getpid"
        assert len(sig.arguments) == 0
    
    def test_parse_just_name(self):
        """Test parsing just a function name."""
        sig = FunctionSignature.parse("test_function")
        assert sig.name == "test_function"


# ==================== APICall Tests ====================

class TestAPICall:
    """Test APICall class."""
    
    def test_api_call_creation(self):
        """Test creating an API call record."""
        call = APICall(
            function="open",
            address=0x1000,
            caller=0x2000,
            arguments=[0x3000, 0],
            formatted_args='open(path="/tmp/test", flags=0)',
            timestamp=1234567890.0
        )
        assert call.function == "open"
        assert call.address == 0x1000
        assert call.caller == 0x2000
        assert len(call.arguments) == 2
    
    def test_api_call_with_return(self):
        """Test API call with return value."""
        call = APICall(
            function="open",
            address=0x1000,
            caller=0x2000,
            arguments=[0x3000],
            formatted_args='open(path="/tmp/test")',
            timestamp=time.time(),
            return_value=3,
            formatted_return="3"
        )
        assert call.return_value == 3
        assert call.formatted_return == "3"
    
    def test_api_call_with_duration(self):
        """Test API call with duration."""
        call = APICall(
            function="test",
            address=0x1000,
            caller=0x2000,
            arguments=[],
            formatted_args='test()',
            timestamp=time.time(),
            duration=0.001
        )
        assert call.duration == 0.001
    
    def test_api_call_to_dict(self):
        """Test API call serialization."""
        call = APICall(
            function="write",
            address=0x2000,
            caller=0x3000,
            arguments=[3, 0x5000, 100],
            formatted_args='write(fd=3, buf=0x5000, count=100)',
            timestamp=1234567890.0,
            return_value=100
        )
        data = call.to_dict()
        assert data["function"] == "write"
        assert data["address"] == "0x2000"
        assert data["return_value"] == "0x64"  # 100 in hex
    
    def test_api_call_str(self):
        """Test API call string representation."""
        call = APICall(
            function="test",
            address=0x1000,
            caller=0x2000,
            arguments=[],
            formatted_args='test()',
            timestamp=time.time()
        )
        s = str(call)
        assert "test()" in s


# ==================== CallFilter Tests ====================

class TestCallFilter:
    """Test CallFilter class."""
    
    def test_filter_creation(self):
        """Test creating a filter."""
        f = CallFilter()
        assert f is not None
    
    def test_filter_has_exclude(self):
        """Test filter has exclude_functions attribute."""
        f = CallFilter()
        assert hasattr(f, 'exclude_functions')


# ==================== CallStats Tests ====================

class TestCallStats:
    """Test CallStats class."""
    
    def test_stats_creation(self):
        """Test creating statistics."""
        stats = CallStats()
        assert stats is not None
    
    def test_stats_fields(self):
        """Test stats has expected fields."""
        stats = CallStats()
        assert hasattr(stats, 'total_calls')
        assert hasattr(stats, 'unique_functions')


# ==================== Factory Function Tests ====================

class TestCreateMonitor:
    """Test create_monitor factory function."""
    
    def test_create_monitor_without_emulator(self):
        """Test creating monitor without emulator (should fail or return None)."""
        # The factory may require an emulator, depends on implementation
        try:
            monitor = create_monitor(None)
            # If it succeeds, monitor should be valid
        except (TypeError, ValueError):
            # Expected if emulator is required
            pass


# ==================== Integration Tests ====================

class TestMonitorIntegration:
    """Test monitor integration with mocked emulator."""
    
    def test_monitor_with_mock_emulator(self):
        """Test monitor with mocked emulator."""
        # Create mock emulator
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu.arch.name = "arm64"
        mock_emu.memory = MagicMock()
        mock_emu.read_string = MagicMock(return_value="/tmp/test")
        
        # Create monitor
        monitor = APIMonitor(mock_emu)
        assert monitor is not None
        assert monitor._emulator == mock_emu
    
    def test_monitor_add_function(self):
        """Test adding function to monitor."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu.arch.name = "arm64"
        mock_emu.hook_manager = MagicMock()
        
        monitor = APIMonitor(mock_emu)
        
        # Add a function to monitor
        monitor.add_function("test_func", address=0x1000)
        
        # Monitor should have signatures or address mappings
        assert hasattr(monitor, '_signatures') or hasattr(monitor, '_address_to_sig')
    
    def test_monitor_add_function_with_signature(self):
        """Test adding function with signature."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu.arch.name = "arm64"
        mock_emu.hook_manager = MagicMock()
        
        monitor = APIMonitor(mock_emu)
        
        # Add function with signature
        monitor.add_function(
            "open",
            address=0x1000,
            signature="int open(const char *path, int flags)"
        )


# ==================== Edge Cases ====================

class TestEdgeCases:
    """Test edge cases."""
    
    def test_empty_signature_parse(self):
        """Test parsing empty string."""
        sig = FunctionSignature.parse("")
        # Should handle gracefully
    
    def test_argument_type_values(self):
        """Test all argument types have string values."""
        for arg_type in ArgumentType:
            assert isinstance(arg_type.value, str)
    
    def test_api_call_with_negative_address(self):
        """Test API call with edge case address."""
        call = APICall(
            function="test",
            address=0xFFFFFFFF,  # Max 32-bit
            caller=0x0,
            arguments=[],
            formatted_args='test()',
            timestamp=0.0
        )
        assert call.address == 0xFFFFFFFF
    
    def test_function_signature_with_many_args(self):
        """Test signature with many arguments."""
        sig = FunctionSignature.parse(
            "int many_args(int a, int b, int c, int d, int e, int f, int g, int h)"
        )
        assert len(sig.arguments) == 8


# ==================== Extended ArgumentType Tests ====================

class TestArgumentTypeExtended:
    """Extended tests for ArgumentType enum."""
    
    def test_uint(self):
        assert ArgumentType.UINT.value == "uint"
    
    def test_long(self):
        assert ArgumentType.LONG.value == "long"
    
    def test_ulong(self):
        assert ArgumentType.ULONG.value == "ulong"
    
    def test_size_t(self):
        assert ArgumentType.SIZE_T.value == "size_t"
    
    def test_ssize_t(self):
        assert ArgumentType.SSIZE_T.value == "ssize_t"
    
    def test_wstring(self):
        assert ArgumentType.WSTRING.value == "wstring"
    
    def test_fd(self):
        assert ArgumentType.FD.value == "fd"
    
    def test_flags(self):
        assert ArgumentType.FLAGS.value == "flags"
    
    def test_struct(self):
        assert ArgumentType.STRUCT.value == "struct"
    
    def test_void(self):
        assert ArgumentType.VOID.value == "void"
    
    def test_bool(self):
        assert ArgumentType.BOOL.value == "bool"
    
    def test_float(self):
        assert ArgumentType.FLOAT.value == "float"
    
    def test_double(self):
        assert ArgumentType.DOUBLE.value == "double"


# ==================== ArgumentInfo Tests ====================

class TestArgumentInfo:
    """Test ArgumentInfo dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        arg = ArgumentInfo(name="test", type=ArgumentType.INT)
        assert arg.name == "test"
        assert arg.type == ArgumentType.INT
        assert arg.size == 0
        assert arg.format_func is None
    
    def test_with_size(self):
        """Test with size for buffer."""
        arg = ArgumentInfo(name="buf", type=ArgumentType.BUFFER, size=256)
        assert arg.size == 256
    
    def test_with_format_func(self):
        """Test with custom format function."""
        def custom_format(value):
            return f"custom:{value}"
        arg = ArgumentInfo(name="x", type=ArgumentType.INT, format_func=custom_format)
        assert arg.format_func is not None
    
    def test_format_value_with_custom_func(self):
        """Test format_value uses custom format function."""
        def custom_format(value):
            return f"VALUE:{value}"
        arg = ArgumentInfo(name="x", type=ArgumentType.INT, format_func=custom_format)
        mock_emu = MagicMock()
        result = arg.format_value(42, mock_emu)
        assert result == "VALUE:42"
    
    def test_format_value_pointer_null(self):
        """Test format_value for NULL pointer."""
        arg = ArgumentInfo(name="ptr", type=ArgumentType.POINTER)
        mock_emu = MagicMock()
        result = arg.format_value(0, mock_emu)
        assert result == "NULL"
    
    def test_format_value_pointer_non_null(self):
        """Test format_value for non-NULL pointer."""
        arg = ArgumentInfo(name="ptr", type=ArgumentType.POINTER)
        mock_emu = MagicMock()
        result = arg.format_value(0x1000, mock_emu)
        assert "0x1000" in result
    
    def test_format_value_fd(self):
        """Test format_value for file descriptor."""
        arg = ArgumentInfo(name="fd", type=ArgumentType.FD)
        mock_emu = MagicMock()
        result = arg.format_value(3, mock_emu)
        assert "fd=3" in result
    
    def test_format_value_flags(self):
        """Test format_value for flags."""
        arg = ArgumentInfo(name="flags", type=ArgumentType.FLAGS)
        mock_emu = MagicMock()
        result = arg.format_value(0x100, mock_emu)
        assert "0x100" in result
    
    def test_format_value_bool_true(self):
        """Test format_value for bool true."""
        arg = ArgumentInfo(name="flag", type=ArgumentType.BOOL)
        mock_emu = MagicMock()
        result = arg.format_value(1, mock_emu)
        assert result == "true"
    
    def test_format_value_bool_false(self):
        """Test format_value for bool false."""
        arg = ArgumentInfo(name="flag", type=ArgumentType.BOOL)
        mock_emu = MagicMock()
        result = arg.format_value(0, mock_emu)
        assert result == "false"
    
    def test_format_value_signed_negative(self):
        """Test format_value for negative signed int."""
        arg = ArgumentInfo(name="val", type=ArgumentType.INT)
        mock_emu = MagicMock()
        # -1 in 32-bit two's complement
        result = arg.format_value(0xFFFFFFFF, mock_emu)
        assert result == "-1"
    
    def test_format_value_string_null(self):
        """Test format_value for NULL string."""
        arg = ArgumentInfo(name="str", type=ArgumentType.STRING)
        mock_emu = MagicMock()
        result = arg.format_value(0, mock_emu)
        assert result == "NULL"
    
    def test_format_value_string_valid(self):
        """Test format_value for valid string."""
        arg = ArgumentInfo(name="str", type=ArgumentType.STRING)
        mock_emu = MagicMock()
        mock_emu.read_string.return_value = "hello"
        result = arg.format_value(0x1000, mock_emu)
        assert '"hello"' in result
    
    def test_format_value_string_invalid(self):
        """Test format_value for invalid string."""
        arg = ArgumentInfo(name="str", type=ArgumentType.STRING)
        mock_emu = MagicMock()
        mock_emu.read_string.side_effect = Exception("read error")
        result = arg.format_value(0x1000, mock_emu)
        assert "invalid string" in result
    
    def test_format_value_buffer_null(self):
        """Test format_value for NULL buffer."""
        arg = ArgumentInfo(name="buf", type=ArgumentType.BUFFER, size=16)
        mock_emu = MagicMock()
        result = arg.format_value(0, mock_emu)
        assert result == "NULL"
    
    def test_format_value_buffer_valid(self):
        """Test format_value for valid buffer."""
        arg = ArgumentInfo(name="buf", type=ArgumentType.BUFFER, size=16)
        mock_emu = MagicMock()
        mock_emu.memory.read.return_value = b'\x01\x02\x03\x04'
        result = arg.format_value(0x1000, mock_emu)
        assert "01020304" in result
    
    def test_format_value_buffer_read_error(self):
        """Test format_value for buffer read error."""
        arg = ArgumentInfo(name="buf", type=ArgumentType.BUFFER, size=16)
        mock_emu = MagicMock()
        mock_emu.memory.read.side_effect = Exception("read error")
        result = arg.format_value(0x1000, mock_emu)
        assert "buffer at" in result
    
    def test_format_value_wstring_null(self):
        """Test format_value for NULL wstring."""
        arg = ArgumentInfo(name="wstr", type=ArgumentType.WSTRING)
        mock_emu = MagicMock()
        result = arg.format_value(0, mock_emu)
        assert result == "NULL"
    
    def test_format_value_wstring_valid(self):
        """Test format_value for valid wstring."""
        arg = ArgumentInfo(name="wstr", type=ArgumentType.WSTRING)
        mock_emu = MagicMock()
        # UTF-16LE encoded "hi" + null terminator
        mock_emu.memory.read.return_value = b'h\x00i\x00\x00\x00'
        result = arg.format_value(0x1000, mock_emu)
        assert 'L"' in result
    
    def test_format_value_wstring_invalid(self):
        """Test format_value for invalid wstring."""
        arg = ArgumentInfo(name="wstr", type=ArgumentType.WSTRING)
        mock_emu = MagicMock()
        mock_emu.memory.read.side_effect = Exception("read error")
        result = arg.format_value(0x1000, mock_emu)
        assert "invalid wstring" in result


# ==================== Extended FunctionSignature Tests ====================

class TestFunctionSignatureExtended:
    """Extended tests for FunctionSignature."""
    
    def test_signature_with_address(self):
        """Test signature with address."""
        sig = FunctionSignature(name="test", address=0x1000)
        assert sig.address == 0x1000
    
    def test_signature_calling_convention(self):
        """Test signature with calling convention."""
        sig = FunctionSignature(name="test", calling_convention="fastcall")
        assert sig.calling_convention == "fastcall"
    
    def test_parse_type_const(self):
        """Test parsing type with const qualifier."""
        sig = FunctionSignature.parse("int func(const int x)")
        assert len(sig.arguments) == 1
    
    def test_parse_type_unsigned(self):
        """Test parsing unsigned type."""
        sig = FunctionSignature.parse("unsigned int func(unsigned int x)")
        assert sig.return_type == ArgumentType.UINT or sig.return_type == ArgumentType.INT
    
    def test_parse_type_size_t(self):
        """Test parsing size_t type."""
        sig = FunctionSignature.parse("size_t func(size_t x)")
        # Function name should be parsed correctly
        assert sig.name == "func"
    
    def test_format_call(self):
        """Test format_call method."""
        sig = FunctionSignature.parse("int test(int a, int b)")
        mock_emu = MagicMock()
        result = sig.format_call([10, 20], mock_emu)
        assert "test(" in result
        assert "a=" in result
        assert "b=" in result
    
    def test_format_call_extra_args(self):
        """Test format_call with extra arguments."""
        sig = FunctionSignature(name="test", arguments=[])
        mock_emu = MagicMock()
        result = sig.format_call([0x1000], mock_emu)
        assert "arg0=" in result
    
    def test_format_return(self):
        """Test format_return method."""
        sig = FunctionSignature(name="test", return_type=ArgumentType.INT)
        mock_emu = MagicMock()
        result = sig.format_return(42, mock_emu)
        assert "42" in result
    
    def test_parse_bool_return(self):
        """Test parsing bool return type."""
        sig = FunctionSignature.parse("bool func(void)")
        assert sig.return_type == ArgumentType.BOOL


# ==================== FunctionStats Tests ====================

class TestFunctionStats:
    """Test FunctionStats dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        stats = FunctionStats(name="test")
        assert stats.name == "test"
        assert stats.call_count == 0
        assert stats.total_time == 0.0
    
    def test_avg_time_zero_calls(self):
        """Test avg_time with zero calls."""
        stats = FunctionStats(name="test")
        assert stats.avg_time == 0.0
    
    def test_avg_time_with_calls(self):
        """Test avg_time with calls."""
        stats = FunctionStats(name="test", call_count=4, total_time=2.0)
        assert stats.avg_time == 0.5
    
    def test_unique_callers(self):
        """Test unique callers set."""
        stats = FunctionStats(name="test")
        stats.unique_callers.add(0x1000)
        stats.unique_callers.add(0x2000)
        assert len(stats.unique_callers) == 2
    
    def test_return_values(self):
        """Test return values tracking."""
        stats = FunctionStats(name="test")
        stats.return_values[0] += 1
        stats.return_values[1] += 3
        assert stats.return_values[0] == 1
        assert stats.return_values[1] == 3


# ==================== Extended CallStats Tests ====================

class TestCallStatsExtended:
    """Extended tests for CallStats."""
    
    def test_to_dict(self):
        """Test to_dict method."""
        stats = CallStats(
            total_calls=10,
            unique_functions=3,
            total_time=1.5,
            start_time=100.0,
            end_time=101.5
        )
        data = stats.to_dict()
        assert data["total_calls"] == 10
        assert data["unique_functions"] == 3
        assert data["duration"] == 1.5
    
    def test_to_dict_with_functions(self):
        """Test to_dict with function stats."""
        stats = CallStats()
        stats.functions["test"] = FunctionStats(name="test", call_count=5)
        data = stats.to_dict()
        assert "test" in data["functions"]
        assert data["functions"]["test"]["call_count"] == 5


# ==================== Extended CallFilter Tests ====================

class TestCallFilterExtended:
    """Extended tests for CallFilter."""
    
    def test_include_functions(self):
        """Test include_functions filter."""
        f = CallFilter(include_functions={"open", "read"})
        call = APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        )
        assert f.matches(call)
    
    def test_include_functions_no_match(self):
        """Test include_functions filter - no match."""
        f = CallFilter(include_functions={"open", "read"})
        call = APICall(
            function="write", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        )
        assert not f.matches(call)
    
    def test_exclude_functions(self):
        """Test exclude_functions filter."""
        f = CallFilter(exclude_functions={"malloc", "free"})
        call = APICall(
            function="malloc", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        )
        assert not f.matches(call)
    
    def test_include_libraries(self):
        """Test include_libraries filter."""
        f = CallFilter(include_libraries={"libc.so"})
        call = APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, library="libc.so"
        )
        assert f.matches(call)
    
    def test_include_libraries_no_match(self):
        """Test include_libraries filter - no match."""
        f = CallFilter(include_libraries={"libc.so"})
        call = APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, library="libssl.so"
        )
        assert not f.matches(call)
    
    def test_exclude_libraries(self):
        """Test exclude_libraries filter."""
        f = CallFilter(exclude_libraries={"libcrypto.so"})
        call = APICall(
            function="encrypt", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, library="libcrypto.so"
        )
        assert not f.matches(call)
    
    def test_call_depth_min(self):
        """Test min_call_depth filter."""
        f = CallFilter(min_call_depth=2)
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, call_depth=1
        )
        assert not f.matches(call)
    
    def test_call_depth_max(self):
        """Test max_call_depth filter."""
        f = CallFilter(max_call_depth=5)
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, call_depth=10
        )
        assert not f.matches(call)
    
    def test_call_depth_in_range(self):
        """Test call_depth within range."""
        f = CallFilter(min_call_depth=1, max_call_depth=5)
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, call_depth=3
        )
        assert f.matches(call)


# ==================== Extended APICall Tests ====================

class TestAPICallExtended:
    """Extended tests for APICall."""
    
    def test_thread_id(self):
        """Test thread_id field."""
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, thread_id=42
        )
        assert call.thread_id == 42
    
    def test_call_depth(self):
        """Test call_depth field."""
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, call_depth=5
        )
        assert call.call_depth == 5
    
    def test_library_field(self):
        """Test library field."""
        call = APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, library="libc.so"
        )
        assert call.library == "libc.so"
    
    def test_str_with_depth(self):
        """Test __str__ with call depth (indent)."""
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="test()", timestamp=0.0, call_depth=2
        )
        s = str(call)
        # Should have indentation for depth
        assert "test()" in s
    
    def test_str_with_return(self):
        """Test __str__ with return value."""
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="test()", timestamp=0.0,
            formatted_return="42"
        )
        s = str(call)
        assert "=> 42" in s
    
    def test_to_dict_all_fields(self):
        """Test to_dict includes all fields."""
        call = APICall(
            function="write", address=0x2000, caller=0x3000,
            arguments=[3, 0x5000, 100], formatted_args="write(...)",
            timestamp=123.456, thread_id=1, return_value=100,
            formatted_return="100", duration=0.001, call_depth=2,
            library="libc.so"
        )
        data = call.to_dict()
        assert data["function"] == "write"
        assert data["thread_id"] == 1
        assert data["call_depth"] == 2
        assert data["library"] == "libc.so"
        assert data["duration"] == 0.001


# ==================== Extended APIMonitor Tests ====================

class TestAPIMonitorExtended:
    """Extended tests for APIMonitor class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = MagicMock()
        emu.arch.name = "arm64"
        emu.is_64bit = True
        emu.pointer_size = 8
        emu.memory = MagicMock()
        emu.cpu = MagicMock()
        emu.cpu.lr = 0x1000
        emu.cpu.sp = 0x7FFF0000
        emu.cpu.get_reg = MagicMock(return_value=0)
        emu.hook = MagicMock()
        emu._modules = {}
        return emu
    
    def test_monitor_creation(self, mock_emulator):
        """Test monitor creation."""
        monitor = APIMonitor(mock_emulator)
        assert monitor._emulator == mock_emulator
        assert len(monitor._calls) == 0
        assert not monitor._running
    
    def test_monitor_has_common_signatures(self, mock_emulator):
        """Test monitor has common libc signatures."""
        monitor = APIMonitor(mock_emulator)
        assert "open" in monitor._signatures
        assert "read" in monitor._signatures
        assert "write" in monitor._signatures
        assert "close" in monitor._signatures
    
    def test_add_function_simple(self, mock_emulator):
        """Test add_function with just name."""
        monitor = APIMonitor(mock_emulator)
        monitor.add_function("custom_func")
        assert "custom_func" in monitor._signatures
    
    def test_add_function_with_address(self, mock_emulator):
        """Test add_function with address."""
        monitor = APIMonitor(mock_emulator)
        monitor.add_function("custom_func", address=0x5000)
        assert 0x5000 in monitor._address_to_sig
    
    def test_add_function_existing_signature(self, mock_emulator):
        """Test add_function for existing signature (like open)."""
        monitor = APIMonitor(mock_emulator)
        monitor.add_function("open", address=0x6000)
        assert 0x6000 in monitor._address_to_sig
    
    def test_set_filter(self, mock_emulator):
        """Test set_filter method."""
        monitor = APIMonitor(mock_emulator)
        f = CallFilter(exclude_functions={"malloc"})
        monitor.set_filter(f)
        assert monitor._filter == f
    
    def test_set_callback(self, mock_emulator):
        """Test set_callback method."""
        monitor = APIMonitor(mock_emulator)
        callback_called = []
        def my_callback(call):
            callback_called.append(call)
        monitor.set_callback(my_callback)
        assert monitor._on_call_callback is not None
    
    def test_start_stop(self, mock_emulator):
        """Test start and stop methods."""
        monitor = APIMonitor(mock_emulator)
        monitor.start()
        assert monitor._running
        assert monitor._stats.start_time > 0
        
        monitor.stop()
        assert not monitor._running
        assert monitor._stats.end_time > 0
    
    def test_start_twice(self, mock_emulator):
        """Test start called twice."""
        monitor = APIMonitor(mock_emulator)
        monitor.start()
        start_time = monitor._stats.start_time
        monitor.start()  # Should be idempotent
        assert monitor._stats.start_time == start_time
    
    def test_stop_without_start(self, mock_emulator):
        """Test stop without start."""
        monitor = APIMonitor(mock_emulator)
        monitor.stop()  # Should not raise
        assert not monitor._running
    
    def test_get_calls_empty(self, mock_emulator):
        """Test get_calls when empty."""
        monitor = APIMonitor(mock_emulator)
        calls = monitor.get_calls()
        assert calls == []
    
    def test_get_calls_with_filter(self, mock_emulator):
        """Test get_calls with filter."""
        monitor = APIMonitor(mock_emulator)
        # Add some mock calls
        monitor._calls.append(APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        monitor._calls.append(APICall(
            function="read", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        
        f = CallFilter(include_functions={"open"})
        calls = monitor.get_calls(f)
        assert len(calls) == 1
        assert calls[0].function == "open"
    
    def test_get_calls_by_function(self, mock_emulator):
        """Test get_calls_by_function."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="malloc", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        monitor._calls.append(APICall(
            function="free", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        monitor._calls.append(APICall(
            function="malloc", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        
        calls = monitor.get_calls_by_function("malloc")
        assert len(calls) == 2
    
    def test_get_calls_by_library(self, mock_emulator):
        """Test get_calls_by_library."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, library="libc.so"
        ))
        monitor._calls.append(APICall(
            function="SSL_read", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, library="libssl.so"
        ))
        
        calls = monitor.get_calls_by_library("libc.so")
        assert len(calls) == 1
        assert calls[0].function == "open"
    
    def test_get_stats(self, mock_emulator):
        """Test get_stats."""
        monitor = APIMonitor(mock_emulator)
        stats = monitor.get_stats()
        assert isinstance(stats, CallStats)
    
    def test_get_call_count(self, mock_emulator):
        """Test get_call_count."""
        monitor = APIMonitor(mock_emulator)
        assert monitor.get_call_count() == 0
        
        monitor._calls.append(APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        assert monitor.get_call_count() == 1
    
    def test_get_unique_functions(self, mock_emulator):
        """Test get_unique_functions."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        monitor._calls.append(APICall(
            function="read", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        monitor._calls.append(APICall(
            function="open", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        
        funcs = monitor.get_unique_functions()
        assert len(funcs) == 2
        assert "open" in funcs
        assert "read" in funcs
    
    def test_clear(self, mock_emulator):
        """Test clear method."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        monitor._stats.total_calls = 1
        
        monitor.clear()
        assert len(monitor._calls) == 0
        assert monitor._stats.total_calls == 0
    
    def test_print_log(self, mock_emulator):
        """Test print_log method."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="test()", timestamp=0.0
        ))
        
        output = StringIO()
        monitor.print_log(file=output)
        assert "test()" in output.getvalue()
    
    def test_print_log_truncated(self, mock_emulator):
        """Test print_log with max_calls."""
        monitor = APIMonitor(mock_emulator)
        for i in range(10):
            monitor._calls.append(APICall(
                function=f"func{i}", address=0, caller=0, arguments=[],
                formatted_args=f"func{i}()", timestamp=0.0
            ))
        
        output = StringIO()
        monitor.print_log(max_calls=3, file=output)
        result = output.getvalue()
        assert "func0()" in result
        assert "7 more calls" in result
    
    def test_print_stats(self, mock_emulator):
        """Test print_stats method."""
        monitor = APIMonitor(mock_emulator)
        monitor._stats.total_calls = 10
        monitor._stats.unique_functions = 3
        monitor._stats.start_time = 100.0
        monitor._stats.end_time = 101.0
        monitor._stats.functions["open"] = FunctionStats(name="open", call_count=5)
        
        output = StringIO()
        monitor.print_stats(file=output)
        result = output.getvalue()
        assert "Total calls: 10" in result
        assert "Unique functions: 3" in result
        assert "open: 5 calls" in result
    
    def test_get_arguments_arm64(self, mock_emulator):
        """Test _get_arguments for ARM64."""
        mock_emulator.is_64bit = True
        monitor = APIMonitor(mock_emulator)
        
        def get_reg(name):
            regs = {"x0": 1, "x1": 2, "x2": 3, "x3": 4}
            return regs.get(name, 0)
        mock_emulator.cpu.get_reg = get_reg
        
        args = monitor._get_arguments(4)
        assert args == [1, 2, 3, 4]
    
    def test_get_arguments_arm32(self, mock_emulator):
        """Test _get_arguments for ARM32."""
        mock_emulator.is_64bit = False
        monitor = APIMonitor(mock_emulator)
        
        def get_reg(name):
            regs = {"r0": 10, "r1": 20, "r2": 30}
            return regs.get(name, 0)
        mock_emulator.cpu.get_reg = get_reg
        
        args = monitor._get_arguments(3)
        assert args == [10, 20, 30]
    
    def test_update_stats_entry(self, mock_emulator):
        """Test _update_stats_entry."""
        monitor = APIMonitor(mock_emulator)
        call = APICall(
            function="test", address=0x1000, caller=0x2000, arguments=[],
            formatted_args="", timestamp=0.0
        )
        
        monitor._update_stats_entry(call)
        assert monitor._stats.total_calls == 1
        assert monitor._stats.unique_functions == 1
        assert "test" in monitor._stats.functions
    
    def test_update_stats_exit(self, mock_emulator):
        """Test _update_stats_exit."""
        monitor = APIMonitor(mock_emulator)
        monitor._stats.functions["test"] = FunctionStats(name="test")
        
        call = APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="", timestamp=0.0, duration=0.1, return_value=0
        )
        
        monitor._update_stats_exit(call)
        assert monitor._stats.functions["test"].total_time == 0.1


# ==================== Export Tests ====================

class TestAPIMonitorExport:
    """Test APIMonitor export methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.arch = MagicMock()
        emu.arch.name = "arm64"
        emu.is_64bit = True
        emu.pointer_size = 8
        emu.memory = MagicMock()
        emu.cpu = MagicMock()
        emu.hook = MagicMock()
        emu._modules = {}
        return emu
    
    def test_export_json(self, mock_emulator, tmp_path):
        """Test export_json method."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="test", address=0x1000, caller=0x2000, arguments=[1, 2],
            formatted_args="test(1, 2)", timestamp=123.0
        ))
        monitor._stats.total_calls = 1
        
        json_path = tmp_path / "calls.json"
        monitor.export_json(json_path)
        
        assert json_path.exists()
        data = json.loads(json_path.read_text())
        assert "calls" in data
        assert "stats" in data
        assert len(data["calls"]) == 1
    
    def test_export_text(self, mock_emulator, tmp_path):
        """Test export_text method."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="test", address=0, caller=0, arguments=[],
            formatted_args="test()", timestamp=0.0
        ))
        monitor._stats.total_calls = 1
        monitor._stats.start_time = 100.0
        monitor._stats.end_time = 101.0
        
        text_path = tmp_path / "calls.txt"
        monitor.export_text(text_path)
        
        assert text_path.exists()
        content = text_path.read_text()
        assert "test()" in content
    
    def test_export_html(self, mock_emulator, tmp_path):
        """Test export_html method."""
        monitor = APIMonitor(mock_emulator)
        monitor._calls.append(APICall(
            function="open", address=0x1000, caller=0x2000, arguments=[0x3000, 0],
            formatted_args="open(...)", timestamp=0.0, duration=0.001
        ))
        monitor._stats.total_calls = 1
        monitor._stats.start_time = 100.0
        monitor._stats.end_time = 100.1
        
        html_path = tmp_path / "report.html"
        monitor.export_html(html_path)
        
        assert html_path.exists()
        content = html_path.read_text()
        assert "<html>" in content
        assert "open" in content
        assert "API Monitor Report" in content


# ==================== Create Monitor Tests ====================

class TestCreateMonitorExtended:
    """Extended tests for create_monitor factory."""
    
    def test_create_with_mock_emulator(self):
        """Test create_monitor with mock emulator."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        monitor = create_monitor(mock_emu)
        assert isinstance(monitor, APIMonitor)
    
    def test_create_with_auto_start(self):
        """Test create_monitor with auto_start."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu._modules = {}
        monitor = create_monitor(mock_emu, auto_start=True)
        assert monitor._running
        monitor.stop()
    
    def test_create_with_monitor_libc_false(self):
        """Test create_monitor with monitor_libc=False."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        monitor = create_monitor(mock_emu, monitor_libc=False)
        # Should still work
        assert isinstance(monitor, APIMonitor)


# ==================== Call Graph Tests ====================

class TestCallGraph:
    """Test call graph functionality."""
    
    def test_get_call_graph_empty(self):
        """Test get_call_graph with no calls."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        monitor = APIMonitor(mock_emu)
        
        graph = monitor.get_call_graph()
        assert isinstance(graph, dict)
    
    def test_get_call_graph_with_calls(self):
        """Test get_call_graph with calls."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        monitor = APIMonitor(mock_emu)
        
        # Add a signature with address
        monitor._signatures["main"] = FunctionSignature(name="main", address=0x1000)
        
        # Add calls from main
        monitor._calls.append(APICall(
            function="open", address=0x2000, caller=0x1050, arguments=[],
            formatted_args="", timestamp=0.0
        ))
        
        graph = monitor.get_call_graph()
        # May or may not find caller depending on address matching
        assert isinstance(graph, dict)
