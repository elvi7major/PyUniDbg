"""Tests for Frida-style scripting API."""

import pytest
from pyunidbg.scripting.native_pointer import NativePointer
from pyunidbg.scripting.interceptor import InvocationArgs, InvocationRetval, InvocationContext


class TestNativePointer:
    """Test NativePointer class."""
    
    def test_native_pointer_creation(self):
        """Test creating NativePointer."""
        ptr = NativePointer(0x40001000)
        
        assert ptr.address == 0x40001000
    
    def test_native_pointer_from_string(self):
        """Test creating NativePointer from hex string."""
        ptr = NativePointer("0x40001000")
        
        assert ptr.address == 0x40001000
    
    def test_native_pointer_null(self):
        """Test null pointer."""
        ptr = NativePointer(0)
        
        assert ptr.isNull()
    
    def test_native_pointer_not_null(self):
        """Test non-null pointer."""
        ptr = NativePointer(0x1000)
        
        assert not ptr.isNull()
    
    def test_native_pointer_add(self):
        """Test pointer arithmetic - add."""
        ptr = NativePointer(0x1000)
        result = ptr.add(0x100)
        
        assert result.address == 0x1100
    
    def test_native_pointer_sub(self):
        """Test pointer arithmetic - subtract."""
        ptr = NativePointer(0x1000)
        result = ptr.sub(0x100)
        
        assert result.address == 0x0F00
    
    def test_native_pointer_and(self):
        """Test bitwise AND."""
        ptr = NativePointer(0xFFFF)
        result = ptr.and_(0xFF00)
        
        assert result.address == 0xFF00
    
    def test_native_pointer_or(self):
        """Test bitwise OR."""
        ptr = NativePointer(0xF000)
        result = ptr.or_(0x00F0)
        
        assert result.address == 0xF0F0
    
    def test_native_pointer_xor(self):
        """Test bitwise XOR."""
        ptr = NativePointer(0xFF00)
        result = ptr.xor(0x0F0F)
        
        assert result.address == 0xF00F
    
    def test_native_pointer_shl(self):
        """Test left shift."""
        ptr = NativePointer(0x1)
        result = ptr.shl(4)
        
        assert result.address == 0x10
    
    def test_native_pointer_shr(self):
        """Test right shift."""
        ptr = NativePointer(0x100)
        result = ptr.shr(4)
        
        assert result.address == 0x10
    
    def test_native_pointer_equals(self):
        """Test pointer equality."""
        ptr1 = NativePointer(0x1000)
        ptr2 = NativePointer(0x1000)
        ptr3 = NativePointer(0x2000)
        
        assert ptr1.equals(ptr2)
        assert not ptr1.equals(ptr3)
    
    def test_native_pointer_compare(self):
        """Test pointer comparison."""
        ptr1 = NativePointer(0x1000)
        ptr2 = NativePointer(0x2000)
        
        assert ptr1.compare(ptr2) < 0
        assert ptr2.compare(ptr1) > 0
        assert ptr1.compare(ptr1) == 0
    
    def test_native_pointer_toInt32(self):
        """Test toInt32 conversion."""
        ptr = NativePointer(0xFFFFFFFF)
        
        result = ptr.toInt32()
        assert result == -1
    
    def test_native_pointer_toUInt32(self):
        """Test toUInt32 conversion."""
        ptr = NativePointer(0xFFFFFFFF)
        
        result = ptr.toUInt32()
        assert result == 0xFFFFFFFF
    
    def test_native_pointer_toString(self):
        """Test toString."""
        ptr = NativePointer(0x1000)
        
        s = ptr.toString()
        assert "1000" in s.lower()
    
    def test_native_pointer_not(self):
        """Test bitwise NOT."""
        ptr = NativePointer(0x00FF)
        result = ptr.not_()
        
        # Result depends on bit width, just check it's different
        assert result.address != 0x00FF


class TestInvocationArgs:
    """Test InvocationArgs class."""
    
    def test_invocation_args_get(self):
        """Test getting arguments."""
        args = InvocationArgs()
        args._args = [NativePointer(0x1000), NativePointer(0x2000)]
        
        assert args[0].address == 0x1000
        assert args[1].address == 0x2000
    
    def test_invocation_args_set(self):
        """Test setting arguments."""
        args = InvocationArgs()
        args[0] = 0x1000
        args[1] = NativePointer(0x2000)
        
        assert args[0].address == 0x1000
        assert args[1].address == 0x2000
    
    def test_invocation_args_len(self):
        """Test argument count."""
        args = InvocationArgs()
        args._args = [NativePointer(i) for i in range(5)]
        
        assert len(args) == 5
    
    def test_invocation_args_iter(self):
        """Test iterating over arguments."""
        args = InvocationArgs()
        args._args = [NativePointer(i * 0x1000) for i in range(3)]
        
        addresses = [arg.address for arg in args]
        assert addresses == [0, 0x1000, 0x2000]
    
    def test_invocation_args_out_of_bounds(self):
        """Test out of bounds access."""
        args = InvocationArgs()
        args._args = [NativePointer(0x1000)]
        
        # Out of bounds should return null pointer
        result = args[10]
        assert result.address == 0


class TestInvocationRetval:
    """Test InvocationRetval class."""
    
    def test_retval_creation(self):
        """Test creating InvocationRetval."""
        retval = InvocationRetval()
        retval._value = NativePointer(42)
        
        assert retval.value.address == 42
    
    def test_retval_replace(self):
        """Test replacing return value."""
        retval = InvocationRetval()
        retval.replace(0x1234)
        
        assert retval.value.address == 0x1234
    
    def test_retval_replace_pointer(self):
        """Test replacing return value with NativePointer."""
        retval = InvocationRetval()
        retval.replace(NativePointer(0x5678))
        
        assert retval.value.address == 0x5678
    
    def test_retval_toInt32(self):
        """Test toInt32 conversion."""
        retval = InvocationRetval()
        retval._value = NativePointer(100)
        
        assert retval.toInt32() == 100
    
    def test_retval_toUInt32(self):
        """Test toUInt32 conversion."""
        retval = InvocationRetval()
        retval._value = NativePointer(0xFFFFFFFF)
        
        assert retval.toUInt32() == 0xFFFFFFFF
    
    def test_retval_str(self):
        """Test string representation."""
        retval = InvocationRetval()
        retval._value = NativePointer(0x1000)
        
        s = str(retval)
        assert "1000" in s.lower()


class TestInvocationContext:
    """Test InvocationContext class."""
    
    def test_context_creation(self):
        """Test creating InvocationContext."""
        ctx = InvocationContext(
            returnAddress=NativePointer(0x40001000),
            threadId=1,
            depth=0
        )
        
        assert ctx.returnAddress.address == 0x40001000
        assert ctx.threadId == 1
        assert ctx.depth == 0
    
    def test_context_data_passing(self):
        """Test context data passing."""
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            threadId=1
        )
        
        ctx.context["key"] = "value"
        ctx.context["count"] = 42
        
        assert ctx.context["key"] == "value"
        assert ctx.context["count"] == 42


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
