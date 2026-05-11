"""
Comprehensive tests for native_function.py.

Tests for:
- ABI enum
- NativeType class
- NativeFunction class
- NativeCallback class
- SystemFunction class
"""

import pytest
from unittest.mock import Mock, MagicMock, patch

from pyunidbg.scripting.native_function import (
    ABI,
    NativeType,
    NativeFunction,
    NativeCallback,
    SystemFunction,
)
from pyunidbg.scripting.native_pointer import NativePointer


# =============================================================================
# ABI Tests
# =============================================================================

class TestABI:
    """Tests for ABI enum."""
    
    def test_default_abi(self):
        """Test DEFAULT ABI value."""
        assert ABI.DEFAULT.value == "default"
    
    def test_sysv_abi(self):
        """Test SYSV ABI value."""
        assert ABI.SYSV.value == "sysv"
    
    def test_stdcall_abi(self):
        """Test STDCALL ABI value."""
        assert ABI.STDCALL.value == "stdcall"
    
    def test_thiscall_abi(self):
        """Test THISCALL ABI value."""
        assert ABI.THISCALL.value == "thiscall"
    
    def test_fastcall_abi(self):
        """Test FASTCALL ABI value."""
        assert ABI.FASTCALL.value == "fastcall"
    
    def test_win64_abi(self):
        """Test WIN64 ABI value."""
        assert ABI.WIN64.value == "win64"
    
    def test_unix64_abi(self):
        """Test UNIX64 ABI value."""
        assert ABI.UNIX64.value == "unix64"
    
    def test_vfp_abi(self):
        """Test VFP ABI value."""
        assert ABI.VFP.value == "vfp"
    
    def test_abi_from_string(self):
        """Test creating ABI from string value."""
        assert ABI("default") == ABI.DEFAULT
        assert ABI("sysv") == ABI.SYSV
        assert ABI("stdcall") == ABI.STDCALL


# =============================================================================
# NativeType Tests
# =============================================================================

class TestNativeType:
    """Tests for NativeType class."""
    
    def test_void_type(self):
        """Test void type."""
        t = NativeType.void()
        assert t.name == 'void'
        assert t.size == 0
    
    def test_pointer_type(self):
        """Test pointer type."""
        t = NativeType.pointer()
        assert t.name == 'pointer'
        assert t.size == 8
    
    def test_int_type(self):
        """Test int type."""
        t = NativeType.int_()
        assert t.name == 'int'
        assert t.size == 4
    
    def test_uint_type(self):
        """Test uint type."""
        t = NativeType.uint()
        assert t.name == 'uint'
        assert t.size == 4
    
    def test_long_type(self):
        """Test long type."""
        t = NativeType.long_()
        assert t.name == 'long'
        assert t.size == 8
    
    def test_ulong_type(self):
        """Test ulong type."""
        t = NativeType.ulong()
        assert t.name == 'ulong'
        assert t.size == 8
    
    def test_int8_type(self):
        """Test int8 type."""
        t = NativeType.int8()
        assert t.name == 'int8'
        assert t.size == 1
    
    def test_uint8_type(self):
        """Test uint8 type."""
        t = NativeType.uint8()
        assert t.name == 'uint8'
        assert t.size == 1
    
    def test_int16_type(self):
        """Test int16 type."""
        t = NativeType.int16()
        assert t.name == 'int16'
        assert t.size == 2
    
    def test_uint16_type(self):
        """Test uint16 type."""
        t = NativeType.uint16()
        assert t.name == 'uint16'
        assert t.size == 2
    
    def test_int32_type(self):
        """Test int32 type."""
        t = NativeType.int32()
        assert t.name == 'int32'
        assert t.size == 4
    
    def test_uint32_type(self):
        """Test uint32 type."""
        t = NativeType.uint32()
        assert t.name == 'uint32'
        assert t.size == 4
    
    def test_int64_type(self):
        """Test int64 type."""
        t = NativeType.int64()
        assert t.name == 'int64'
        assert t.size == 8
    
    def test_uint64_type(self):
        """Test uint64 type."""
        t = NativeType.uint64()
        assert t.name == 'uint64'
        assert t.size == 8
    
    def test_float_type(self):
        """Test float type."""
        t = NativeType.float_()
        assert t.name == 'float'
        assert t.size == 4
    
    def test_double_type(self):
        """Test double type."""
        t = NativeType.double()
        assert t.name == 'double'
        assert t.size == 8
    
    def test_bool_type(self):
        """Test bool type."""
        t = NativeType.bool_()
        assert t.name == 'bool'
        assert t.size == 1
    
    def test_char_type(self):
        """Test char type."""
        t = NativeType.char()
        assert t.name == 'char'
        assert t.size == 1
    
    def test_uchar_type(self):
        """Test uchar type."""
        t = NativeType.uchar()
        assert t.name == 'uchar'
        assert t.size == 1
    
    def test_size_t_type(self):
        """Test size_t type."""
        t = NativeType.size_t()
        assert t.name == 'size_t'
        assert t.size == 8
    
    def test_custom_type(self):
        """Test creating custom type."""
        t = NativeType("my_struct", 32)
        assert t.name == "my_struct"
        assert t.size == 32
    
    def test_dataclass_behavior(self):
        """Test NativeType is a dataclass."""
        t1 = NativeType("int", 4)
        t2 = NativeType("int", 4)
        assert t1 == t2


# =============================================================================
# NativeFunction Tests
# =============================================================================

class TestNativeFunctionCreation:
    """Tests for NativeFunction creation."""
    
    def test_create_with_int_address(self):
        """Test creating NativeFunction with integer address."""
        func = NativeFunction(0x1000, "int", ["pointer", "int"])
        assert func.address.address == 0x1000
    
    def test_create_with_pointer_address(self):
        """Test creating NativeFunction with NativePointer address."""
        ptr = NativePointer(0x2000)
        func = NativeFunction(ptr, "void", [])
        assert func.address.address == 0x2000
    
    def test_return_type_string(self):
        """Test return type is stored correctly."""
        func = NativeFunction(0x1000, "int", [])
        assert func.return_type == "int"
    
    def test_return_type_native_type(self):
        """Test return type with NativeType."""
        func = NativeFunction(0x1000, NativeType.pointer(), [])
        assert func.return_type == "pointer"
    
    def test_arg_types_strings(self):
        """Test argument types as strings."""
        func = NativeFunction(0x1000, "void", ["pointer", "int", "int"])
        assert func.arg_types == ["pointer", "int", "int"]
    
    def test_arg_types_native_types(self):
        """Test argument types as NativeTypes."""
        func = NativeFunction(
            0x1000, 
            "int", 
            [NativeType.pointer(), NativeType.int_()]
        )
        assert func.arg_types == ["pointer", "int"]
    
    def test_mixed_arg_types(self):
        """Test mixed string and NativeType arguments."""
        func = NativeFunction(
            0x1000,
            "int",
            ["pointer", NativeType.int_(), "uint"]
        )
        assert func.arg_types == ["pointer", "int", "uint"]
    
    def test_default_abi(self):
        """Test default ABI."""
        func = NativeFunction(0x1000, "int", [])
        assert func.abi == ABI.DEFAULT
    
    def test_abi_string(self):
        """Test ABI from string."""
        func = NativeFunction(0x1000, "int", [], abi="sysv")
        assert func.abi == ABI.SYSV
    
    def test_abi_enum(self):
        """Test ABI from enum."""
        func = NativeFunction(0x1000, "int", [], abi=ABI.WIN64)
        assert func.abi == ABI.WIN64


class TestNativeFunctionSetEmulator:
    """Tests for NativeFunction.set_emulator."""
    
    def teardown_method(self):
        """Reset emulator after each test."""
        NativeFunction._emulator = None
    
    def test_set_emulator(self):
        """Test setting emulator."""
        mock_emu = Mock()
        NativeFunction.set_emulator(mock_emu)
        assert NativeFunction._emulator == mock_emu
    
    def test_get_emu_without_set(self):
        """Test error when emulator not set."""
        NativeFunction._emulator = None
        func = NativeFunction(0x1000, "int", [])
        with pytest.raises(RuntimeError, match="set_emulator"):
            func._get_emu()
    
    def test_get_emu_after_set(self):
        """Test getting emulator after set."""
        mock_emu = Mock()
        NativeFunction.set_emulator(mock_emu)
        func = NativeFunction(0x1000, "int", [])
        assert func._get_emu() == mock_emu


class TestNativeFunctionCall:
    """Tests for NativeFunction calling."""
    
    def teardown_method(self):
        """Reset emulator after each test."""
        NativeFunction._emulator = None
    
    def test_call_64bit_sets_registers(self):
        """Test calling sets registers correctly on ARM64."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 42
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", ["int", "int"])
        result = func(1, 2)
        
        # Check x0, x1 were set
        mock_emu.reg_write.assert_any_call('x0', 1)
        mock_emu.reg_write.assert_any_call('x1', 2)
    
    def test_call_32bit_sets_registers(self):
        """Test calling sets registers correctly on ARM32."""
        mock_emu = Mock()
        mock_emu.is_64bit = False
        mock_emu.reg_read.return_value = 42
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", ["int", "int"])
        result = func(1, 2)
        
        # Check r0, r1 were set
        mock_emu.reg_write.assert_any_call('r0', 1)
        mock_emu.reg_write.assert_any_call('r1', 2)
    
    def test_call_with_native_pointer_arg(self):
        """Test calling with NativePointer argument."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", ["pointer"])
        ptr = NativePointer(0x5000)
        result = func(ptr)
        
        mock_emu.reg_write.assert_any_call('x0', 0x5000)
    
    def test_call_returns_int(self):
        """Test call returns integer for int return type."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 123
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", [])
        result = func()
        
        assert result == 123
    
    def test_call_returns_pointer(self):
        """Test call returns NativePointer for pointer return type."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0x3000
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "pointer", [])
        result = func()
        
        assert isinstance(result, NativePointer)
        assert result.address == 0x3000
    
    def test_call_returns_char_pointer(self):
        """Test call returns NativePointer for char* return type."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0x4000
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "char*", [])
        result = func()
        
        assert isinstance(result, NativePointer)
        assert result.address == 0x4000
    
    def test_call_returns_void_pointer(self):
        """Test call returns NativePointer for void* return type."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0x5000
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "void*", [])
        result = func()
        
        assert isinstance(result, NativePointer)
    
    def test_call_void_returns_none(self):
        """Test call returns None for void return type."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "void", [])
        result = func()
        
        assert result is None
    
    def test_call_sets_lr(self):
        """Test call sets LR to sentinel."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", [])
        func()
        
        mock_emu.reg_write.assert_any_call('lr', 0xDEADBEEF)
    
    def test_call_starts_emulation(self):
        """Test call starts emulation at address."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1234, "int", [])
        func()
        
        mock_emu.emu_start.assert_called_once_with(0x1234, 0xDEADBEEF)
    
    def test_call_method(self):
        """Test call() method is alias for __call__."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 99
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", [])
        result = func.call()
        
        assert result == 99


class TestNativeFunctionApply:
    """Tests for NativeFunction.apply method."""
    
    def teardown_method(self):
        """Reset emulator after each test."""
        NativeFunction._emulator = None
    
    def test_apply_with_args(self):
        """Test apply with argument list."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 42
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "int", ["int", "int"])
        result = func.apply([1, 2])
        
        assert result == 42
    
    def test_apply_with_this(self):
        """Test apply with 'this' pointer."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "void", ["pointer", "int"])
        this_ptr = NativePointer(0x8000)
        func.apply([10], this=this_ptr)
        
        # this should be first argument
        mock_emu.reg_write.assert_any_call('x0', 0x8000)


class TestNativeFunctionFloatDouble:
    """Tests for NativeFunction float/double handling."""
    
    def teardown_method(self):
        """Reset emulator after each test."""
        NativeFunction._emulator = None
    
    def test_float_return(self):
        """Test float return type conversion."""
        import struct
        mock_emu = Mock()
        mock_emu.is_64bit = True
        # Return float 3.14 as int bits
        float_val = 3.14
        float_bits = struct.unpack('<I', struct.pack('<f', float_val))[0]
        mock_emu.reg_read.return_value = float_bits
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "float", [])
        result = func()
        
        assert abs(result - 3.14) < 0.01
    
    def test_double_return(self):
        """Test double return type conversion."""
        import struct
        mock_emu = Mock()
        mock_emu.is_64bit = True
        # Return double 3.14159 as int bits
        double_val = 3.14159
        double_bits = struct.unpack('<Q', struct.pack('<d', double_val))[0]
        mock_emu.reg_read.return_value = double_bits
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(0x1000, "double", [])
        result = func()
        
        assert abs(result - 3.14159) < 0.0001


# =============================================================================
# NativeCallback Tests
# =============================================================================

class TestNativeCallbackCreation:
    """Tests for NativeCallback creation."""
    
    def teardown_method(self):
        """Reset state after each test."""
        NativeCallback._emulator = None
        NativeCallback._callbacks = {}
        NativeCallback._next_callback_addr = 0x70000000
    
    def test_create_callback(self):
        """Test creating NativeCallback."""
        def handler(arg):
            return 0
        
        callback = NativeCallback(handler, "int", ["pointer"])
        
        assert callback.callback == handler
        assert callback.return_type == "int"
        assert callback.arg_types == ["pointer"]
    
    def test_callback_address(self):
        """Test callback gets assigned address."""
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [])
        
        assert callback.address.address == 0x70000000
    
    def test_multiple_callbacks_different_addresses(self):
        """Test multiple callbacks get different addresses."""
        def handler1():
            pass
        def handler2():
            pass
        
        cb1 = NativeCallback(handler1, "void", [])
        cb2 = NativeCallback(handler2, "void", [])
        
        assert cb1.address.address != cb2.address.address
        assert cb2.address.address == 0x70001000
    
    def test_callback_registered(self):
        """Test callback is registered in class dict."""
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [])
        
        assert callback._address in NativeCallback._callbacks
        assert NativeCallback._callbacks[callback._address] == callback
    
    def test_callback_with_native_types(self):
        """Test callback with NativeType args."""
        def handler(a, b):
            return 0
        
        callback = NativeCallback(
            handler, 
            NativeType.int_(), 
            [NativeType.pointer(), NativeType.int_()]
        )
        
        assert callback.return_type == "int"
        assert callback.arg_types == ["pointer", "int"]
    
    def test_callback_abi_string(self):
        """Test callback ABI from string."""
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [], abi="sysv")
        
        assert callback.abi == ABI.SYSV
    
    def test_callback_abi_enum(self):
        """Test callback ABI from enum."""
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [], abi=ABI.UNIX64)
        
        assert callback.abi == ABI.UNIX64


class TestNativeCallbackSetEmulator:
    """Tests for NativeCallback.set_emulator."""
    
    def teardown_method(self):
        """Reset state after each test."""
        NativeCallback._emulator = None
        NativeCallback._callbacks = {}
        NativeCallback._next_callback_addr = 0x70000000
    
    def test_set_emulator(self):
        """Test setting emulator on NativeCallback."""
        mock_emu = Mock()
        NativeCallback.set_emulator(mock_emu)
        
        assert NativeCallback._emulator == mock_emu


class TestNativeCallbackInstall:
    """Tests for NativeCallback installation."""
    
    def teardown_method(self):
        """Reset state after each test."""
        NativeCallback._emulator = None
        NativeCallback._callbacks = {}
        NativeCallback._next_callback_addr = 0x70000000
    
    def test_install_without_emulator(self):
        """Test install does nothing without emulator."""
        def handler():
            pass
        
        # Should not raise
        callback = NativeCallback(handler, "void", [])
        assert callback.address is not None
    
    def test_install_maps_memory(self):
        """Test install maps memory for callback."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        mock_emu.is_64bit = True
        NativeCallback.set_emulator(mock_emu)
        
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [])
        
        # Should have tried to map memory
        mock_uc.mem_map.assert_called()
    
    def test_install_writes_ret_instruction_64bit(self):
        """Test install writes RET instruction for ARM64."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        mock_emu.is_64bit = True
        NativeCallback.set_emulator(mock_emu)
        
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [])
        
        # Should have written RET instruction
        mock_emu.mem_write.assert_called()
    
    def test_install_adds_hook(self):
        """Test install adds code hook."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        mock_emu.is_64bit = True
        NativeCallback.set_emulator(mock_emu)
        
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [])
        
        # Should have added hook
        mock_uc.hook_add.assert_called()


# =============================================================================
# SystemFunction Tests
# =============================================================================

class TestSystemFunction:
    """Tests for SystemFunction class."""
    
    def teardown_method(self):
        """Reset emulator after each test."""
        NativeFunction._emulator = None
    
    def test_inherits_native_function(self):
        """Test SystemFunction inherits from NativeFunction."""
        assert issubclass(SystemFunction, NativeFunction)
    
    def test_create_system_function(self):
        """Test creating SystemFunction."""
        func = SystemFunction(0x1000, "int", ["pointer", "int", "int"])
        
        assert func.address.address == 0x1000
        assert func.return_type == "int"
        assert len(func.arg_types) == 3
    
    def test_call_returns_result(self):
        """Test SystemFunction call returns result."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 5
        NativeFunction.set_emulator(mock_emu)
        
        func = SystemFunction(0x1000, "int", ["pointer"])
        result = func(0)
        
        assert result == 5
    
    def test_call_handles_error_return(self):
        """Test SystemFunction handles -1 error return."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        # -1 in unsigned 64-bit
        mock_emu.reg_read.return_value = 0xFFFFFFFFFFFFFFFF
        NativeFunction.set_emulator(mock_emu)
        
        func = SystemFunction(0x1000, "int", [])
        result = func()
        
        # Result should be preserved (could check errno in real implementation)
        assert result == 0xFFFFFFFFFFFFFFFF
    
    def test_system_function_with_abi(self):
        """Test SystemFunction with specific ABI."""
        func = SystemFunction(0x1000, "int", [], abi=ABI.SYSV)
        
        assert func.abi == ABI.SYSV


# =============================================================================
# Integration-style Tests
# =============================================================================

class TestNativeFunctionIntegration:
    """Integration-style tests for native functions."""
    
    def teardown_method(self):
        """Reset state after each test."""
        NativeFunction._emulator = None
        NativeCallback._emulator = None
        NativeCallback._callbacks = {}
        NativeCallback._next_callback_addr = 0x70000000
    
    def test_set_same_emulator_both_classes(self):
        """Test setting same emulator on both NativeFunction and NativeCallback."""
        mock_emu = Mock()
        
        NativeFunction.set_emulator(mock_emu)
        NativeCallback.set_emulator(mock_emu)
        
        assert NativeFunction._emulator == mock_emu
        assert NativeCallback._emulator == mock_emu
    
    def test_multiple_functions_same_emulator(self):
        """Test multiple NativeFunctions share emulator."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func1 = NativeFunction(0x1000, "int", [])
        func2 = NativeFunction(0x2000, "void", ["int"])
        
        func1()
        func2(1)
        
        # Both should have used the emulator
        assert mock_emu.emu_start.call_count == 2
    
    def test_function_with_many_args_64bit(self):
        """Test function with 8 arguments (max in registers)."""
        mock_emu = Mock()
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(
            0x1000, "int",
            ["int"] * 8
        )
        func(0, 1, 2, 3, 4, 5, 6, 7)
        
        # Should set x0-x7
        for i in range(8):
            mock_emu.reg_write.assert_any_call(f'x{i}', i)
    
    def test_function_with_many_args_32bit(self):
        """Test function with 4 arguments (max in registers on ARM32)."""
        mock_emu = Mock()
        mock_emu.is_64bit = False
        mock_emu.reg_read.return_value = 0
        NativeFunction.set_emulator(mock_emu)
        
        func = NativeFunction(
            0x1000, "int",
            ["int"] * 4
        )
        func(0, 1, 2, 3)
        
        # Should set r0-r3
        for i in range(4):
            mock_emu.reg_write.assert_any_call(f'r{i}', i)


class TestEdgeCases:
    """Edge case tests."""
    
    def teardown_method(self):
        """Reset state after each test."""
        NativeFunction._emulator = None
        NativeCallback._callbacks = {}
        NativeCallback._next_callback_addr = 0x70000000
    
    def test_empty_arg_types(self):
        """Test function with no arguments."""
        func = NativeFunction(0x1000, "void", [])
        assert func.arg_types == []
    
    def test_address_zero(self):
        """Test function at address 0."""
        func = NativeFunction(0, "void", [])
        assert func.address.address == 0
    
    def test_large_address(self):
        """Test function at large address."""
        func = NativeFunction(0xFFFFFFFFFFFFFFFF, "int", [])
        assert func.address.address == 0xFFFFFFFFFFFFFFFF
    
    def test_callback_address_property(self):
        """Test callback address is NativePointer."""
        def handler():
            pass
        
        callback = NativeCallback(handler, "void", [])
        
        assert isinstance(callback.address, NativePointer)
