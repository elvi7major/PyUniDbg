"""Tests for NativePointer (Frida-style pointer wrapper)."""

import pytest
import struct
from unittest.mock import MagicMock, patch

from pyunidbg.scripting.native_pointer import NativePointer, ptr, NULL


# ==================== Basic Creation Tests ====================

class TestNativePointerCreation:
    """Test NativePointer creation."""
    
    def test_create_from_int(self):
        """Test creation from integer."""
        p = NativePointer(0x12345678)
        assert p.address == 0x12345678
    
    def test_create_from_hex_string(self):
        """Test creation from hex string."""
        p = NativePointer("0x12345678")
        assert p.address == 0x12345678
    
    def test_create_from_decimal_string(self):
        """Test creation from decimal string."""
        p = NativePointer("100")
        assert p.address == 100
    
    def test_create_from_native_pointer(self):
        """Test creation from another NativePointer."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(p1)
        assert p2.address == 0x1000
    
    def test_create_zero(self):
        """Test creation of NULL pointer."""
        p = NativePointer(0)
        assert p.address == 0
        assert p.isNull()
    
    def test_ptr_function(self):
        """Test ptr() convenience function."""
        p = ptr(0x1000)
        assert isinstance(p, NativePointer)
        assert p.address == 0x1000
    
    def test_null_constant(self):
        """Test NULL constant."""
        assert NULL.address == 0
        assert NULL.isNull()


# ==================== Property Tests ====================

class TestNativePointerProperties:
    """Test NativePointer properties."""
    
    def test_address_property(self):
        """Test address property."""
        p = NativePointer(0xDEADBEEF)
        assert p.address == 0xDEADBEEF
    
    def test_is_null_true(self):
        """Test isNull returns True for NULL."""
        p = NativePointer(0)
        assert p.isNull() is True
    
    def test_is_null_false(self):
        """Test isNull returns False for non-NULL."""
        p = NativePointer(1)
        assert p.isNull() is False


# ==================== Conversion Tests ====================

class TestNativePointerConversion:
    """Test NativePointer conversion methods."""
    
    def test_to_int32_positive(self):
        """Test toInt32 with positive value."""
        p = NativePointer(0x12345678)
        assert p.toInt32() == 0x12345678
    
    def test_to_int32_negative(self):
        """Test toInt32 with negative value (high bit set)."""
        p = NativePointer(0xFFFFFFFF)
        assert p.toInt32() == -1
    
    def test_to_int32_max_positive(self):
        """Test toInt32 with max positive."""
        p = NativePointer(0x7FFFFFFF)
        assert p.toInt32() == 0x7FFFFFFF
    
    def test_to_uint32(self):
        """Test toUInt32."""
        p = NativePointer(0x12345678ABCDEF00)
        assert p.toUInt32() == 0xABCDEF00
    
    def test_to_int64_positive(self):
        """Test toInt64 with positive value."""
        p = NativePointer(0x123456789ABCDEF0)
        assert p.toInt64() == 0x123456789ABCDEF0
    
    def test_to_int64_negative(self):
        """Test toInt64 with negative value."""
        p = NativePointer(0xFFFFFFFFFFFFFFFF)
        assert p.toInt64() == -1
    
    def test_to_string_hex(self):
        """Test toString with hex (default)."""
        p = NativePointer(0x1234)
        assert p.toString() == "0x1234"
        assert p.toString(16) == "0x1234"
    
    def test_to_string_decimal(self):
        """Test toString with decimal."""
        p = NativePointer(1000)
        assert p.toString(10) == "1000"
    
    def test_to_string_invalid_radix(self):
        """Test toString with invalid radix."""
        p = NativePointer(100)
        with pytest.raises(ValueError, match="Unsupported radix"):
            p.toString(8)
    
    def test_str(self):
        """Test __str__."""
        p = NativePointer(0x1000)
        assert str(p) == "0x1000"
    
    def test_repr(self):
        """Test __repr__."""
        p = NativePointer(0x1000)
        assert repr(p) == "NativePointer(0x1000)"
    
    def test_hash(self):
        """Test __hash__."""
        p = NativePointer(0x1000)
        assert hash(p) == hash(0x1000)


# ==================== Comparison Tests ====================

class TestNativePointerComparison:
    """Test NativePointer comparison operations."""
    
    def test_eq_pointer(self):
        """Test == with another pointer."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x1000)
        assert p1 == p2
    
    def test_eq_int(self):
        """Test == with integer."""
        p = NativePointer(0x1000)
        assert p == 0x1000
    
    def test_eq_false(self):
        """Test == when not equal."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x2000)
        assert not (p1 == p2)
    
    def test_eq_other_type(self):
        """Test == with unsupported type."""
        p = NativePointer(0x1000)
        assert not (p == "0x1000")
    
    def test_lt_pointer(self):
        """Test < with pointer."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x2000)
        assert p1 < p2
    
    def test_lt_int(self):
        """Test < with integer."""
        p = NativePointer(0x1000)
        assert p < 0x2000
    
    def test_le_equal(self):
        """Test <= when equal."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x1000)
        assert p1 <= p2
    
    def test_le_less(self):
        """Test <= when less."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x2000)
        assert p1 <= p2
    
    def test_gt_pointer(self):
        """Test > with pointer."""
        p1 = NativePointer(0x2000)
        p2 = NativePointer(0x1000)
        assert p1 > p2
    
    def test_gt_int(self):
        """Test > with integer."""
        p = NativePointer(0x2000)
        assert p > 0x1000
    
    def test_ge_equal(self):
        """Test >= when equal."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x1000)
        assert p1 >= p2
    
    def test_ge_greater(self):
        """Test >= when greater."""
        p1 = NativePointer(0x2000)
        p2 = NativePointer(0x1000)
        assert p1 >= p2
    
    def test_equals_method(self):
        """Test equals() method."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x1000)
        assert p1.equals(p2)
    
    def test_sign_less(self):
        """Test sign() when less."""
        p = NativePointer(0x1000)
        assert p.sign(0x2000) == -1
    
    def test_sign_equal(self):
        """Test sign() when equal."""
        p = NativePointer(0x1000)
        assert p.sign(0x1000) == 0
    
    def test_sign_greater(self):
        """Test sign() when greater."""
        p = NativePointer(0x2000)
        assert p.sign(0x1000) == 1
    
    def test_compare_with_pointer(self):
        """Test compare() with pointer."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x2000)
        assert p1.compare(p2) == -1
    
    def test_compare_with_int(self):
        """Test compare() with integer."""
        p = NativePointer(0x2000)
        assert p.compare(0x1000) == 1


# ==================== Arithmetic Tests ====================

class TestNativePointerArithmetic:
    """Test NativePointer arithmetic operations."""
    
    def test_add_int(self):
        """Test add() with integer."""
        p = NativePointer(0x1000)
        result = p.add(0x100)
        assert result.address == 0x1100
    
    def test_add_pointer(self):
        """Test add() with pointer."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x100)
        result = p1.add(p2)
        assert result.address == 0x1100
    
    def test_sub_int(self):
        """Test sub() with integer."""
        p = NativePointer(0x1000)
        result = p.sub(0x100)
        assert result.address == 0x0F00
    
    def test_sub_pointer(self):
        """Test sub() with pointer."""
        p1 = NativePointer(0x1000)
        p2 = NativePointer(0x100)
        result = p1.sub(p2)
        assert result.address == 0x0F00
    
    def test_and(self):
        """Test and_() bitwise AND."""
        p = NativePointer(0xFFFF1234)
        result = p.and_(0xFFFF0000)
        assert result.address == 0xFFFF0000
    
    def test_or(self):
        """Test or_() bitwise OR."""
        p = NativePointer(0x1000)
        result = p.or_(0x0FFF)
        assert result.address == 0x1FFF
    
    def test_xor(self):
        """Test xor() bitwise XOR."""
        p = NativePointer(0xFF00)
        result = p.xor(0x0FF0)
        assert result.address == 0xF0F0
    
    def test_shr(self):
        """Test shr() shift right."""
        p = NativePointer(0x1000)
        result = p.shr(4)
        assert result.address == 0x100
    
    def test_shl(self):
        """Test shl() shift left."""
        p = NativePointer(0x100)
        result = p.shl(4)
        assert result.address == 0x1000
    
    def test_not(self):
        """Test not_() bitwise NOT."""
        # For 64-bit pointer
        NativePointer._pointer_size = 8
        p = NativePointer(0)
        result = p.not_()
        assert result.address == 0xFFFFFFFFFFFFFFFF


# ==================== Memory Read Tests ====================

class TestNativePointerMemoryRead:
    """Test NativePointer memory read operations."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read = MagicMock()
        emu.mem_write = MagicMock()
        return emu
    
    @pytest.fixture(autouse=True)
    def setup_emulator(self, mock_emulator):
        """Set up emulator for each test."""
        NativePointer.set_emulator(mock_emulator)
        yield
        NativePointer._emulator = None
    
    def test_read_without_emulator(self):
        """Test read without emulator set raises error."""
        NativePointer._emulator = None
        p = NativePointer(0x1000)
        with pytest.raises(RuntimeError, match="set_emulator"):
            p.readU32()
    
    def test_read_pointer_64bit(self, mock_emulator):
        """Test readPointer on 64-bit."""
        mock_emulator.mem_read.return_value = b'\xEF\xBE\xAD\xDE\x00\x00\x00\x00'
        p = NativePointer(0x1000)
        result = p.readPointer()
        assert isinstance(result, NativePointer)
        assert result.address == 0xDEADBEEF
    
    def test_read_pointer_32bit(self, mock_emulator):
        """Test readPointer on 32-bit."""
        NativePointer._pointer_size = 4
        mock_emulator.mem_read.return_value = b'\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        result = p.readPointer()
        assert result.address == 0x12345678
    
    def test_read_s8(self, mock_emulator):
        """Test readS8."""
        mock_emulator.mem_read.return_value = b'\xFF'  # -1
        p = NativePointer(0x1000)
        assert p.readS8() == -1
    
    def test_read_u8(self, mock_emulator):
        """Test readU8."""
        mock_emulator.mem_read.return_value = b'\xFF'
        p = NativePointer(0x1000)
        assert p.readU8() == 255
    
    def test_read_s16(self, mock_emulator):
        """Test readS16."""
        mock_emulator.mem_read.return_value = b'\xFF\xFF'  # -1
        p = NativePointer(0x1000)
        assert p.readS16() == -1
    
    def test_read_u16(self, mock_emulator):
        """Test readU16."""
        mock_emulator.mem_read.return_value = b'\x34\x12'
        p = NativePointer(0x1000)
        assert p.readU16() == 0x1234
    
    def test_read_s32(self, mock_emulator):
        """Test readS32."""
        mock_emulator.mem_read.return_value = b'\xFF\xFF\xFF\xFF'  # -1
        p = NativePointer(0x1000)
        assert p.readS32() == -1
    
    def test_read_u32(self, mock_emulator):
        """Test readU32."""
        mock_emulator.mem_read.return_value = b'\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        assert p.readU32() == 0x12345678
    
    def test_read_s64(self, mock_emulator):
        """Test readS64."""
        mock_emulator.mem_read.return_value = b'\xFF' * 8  # -1
        p = NativePointer(0x1000)
        assert p.readS64() == -1
    
    def test_read_u64(self, mock_emulator):
        """Test readU64."""
        mock_emulator.mem_read.return_value = b'\xF0\xDE\xBC\x9A\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        assert p.readU64() == 0x123456789ABCDEF0
    
    def test_read_short_alias(self, mock_emulator):
        """Test readShort is alias for readS16."""
        mock_emulator.mem_read.return_value = b'\x34\x12'
        p = NativePointer(0x1000)
        assert p.readShort() == 0x1234
    
    def test_read_ushort_alias(self, mock_emulator):
        """Test readUShort is alias for readU16."""
        mock_emulator.mem_read.return_value = b'\x34\x12'
        p = NativePointer(0x1000)
        assert p.readUShort() == 0x1234
    
    def test_read_int_alias(self, mock_emulator):
        """Test readInt is alias for readS32."""
        mock_emulator.mem_read.return_value = b'\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        assert p.readInt() == 0x12345678
    
    def test_read_uint_alias(self, mock_emulator):
        """Test readUInt is alias for readU32."""
        mock_emulator.mem_read.return_value = b'\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        assert p.readUInt() == 0x12345678
    
    def test_read_long_64bit(self, mock_emulator):
        """Test readLong on 64-bit."""
        NativePointer._pointer_size = 8
        mock_emulator.mem_read.return_value = b'\xFF' * 8
        p = NativePointer(0x1000)
        assert p.readLong() == -1
    
    def test_read_long_32bit(self, mock_emulator):
        """Test readLong on 32-bit."""
        NativePointer._pointer_size = 4
        mock_emulator.mem_read.return_value = b'\xFF\xFF\xFF\xFF'
        p = NativePointer(0x1000)
        assert p.readLong() == -1
    
    def test_read_ulong_64bit(self, mock_emulator):
        """Test readULong on 64-bit."""
        NativePointer._pointer_size = 8
        mock_emulator.mem_read.return_value = b'\xF0\xDE\xBC\x9A\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        assert p.readULong() == 0x123456789ABCDEF0
    
    def test_read_ulong_32bit(self, mock_emulator):
        """Test readULong on 32-bit."""
        NativePointer._pointer_size = 4
        mock_emulator.mem_read.return_value = b'\x78\x56\x34\x12'
        p = NativePointer(0x1000)
        assert p.readULong() == 0x12345678
    
    def test_read_float(self, mock_emulator):
        """Test readFloat."""
        mock_emulator.mem_read.return_value = struct.pack('<f', 3.14)
        p = NativePointer(0x1000)
        assert abs(p.readFloat() - 3.14) < 0.01
    
    def test_read_double(self, mock_emulator):
        """Test readDouble."""
        mock_emulator.mem_read.return_value = struct.pack('<d', 3.14159265358979)
        p = NativePointer(0x1000)
        assert abs(p.readDouble() - 3.14159265358979) < 1e-10
    
    def test_read_byte_array(self, mock_emulator):
        """Test readByteArray."""
        mock_emulator.mem_read.return_value = b'\x01\x02\x03\x04'
        p = NativePointer(0x1000)
        assert p.readByteArray(4) == b'\x01\x02\x03\x04'
    
    def test_read_cstring(self, mock_emulator):
        """Test readCString."""
        def mock_read(addr, size):
            data = b"hello\x00world"
            offset = addr - 0x1000
            return bytes([data[offset]])
        mock_emulator.mem_read.side_effect = mock_read
        p = NativePointer(0x1000)
        assert p.readCString() == "hello"
    
    def test_read_cstring_with_size(self, mock_emulator):
        """Test readCString with size limit."""
        mock_emulator.mem_read.return_value = b"hello\x00"
        p = NativePointer(0x1000)
        assert p.readCString(6) == "hello"
    
    def test_read_utf8_string_alias(self, mock_emulator):
        """Test readUtf8String is alias for readCString."""
        mock_emulator.mem_read.return_value = b"test\x00"
        p = NativePointer(0x1000)
        assert p.readUtf8String(5) == "test"
    
    def test_read_utf16_string(self, mock_emulator):
        """Test readUtf16String."""
        # "hi" in UTF-16LE
        def mock_read(addr, size):
            if size == 2:
                data = {
                    0x1000: b'h\x00',
                    0x1002: b'i\x00',
                    0x1004: b'\x00\x00'
                }
                return data.get(addr, b'\x00\x00')
            return b'\x00' * size
        mock_emulator.mem_read.side_effect = mock_read
        p = NativePointer(0x1000)
        assert p.readUtf16String() == "hi"
    
    def test_read_ansi_string_alias(self, mock_emulator):
        """Test readAnsiString is alias for readCString."""
        mock_emulator.mem_read.return_value = b"test\x00"
        p = NativePointer(0x1000)
        assert p.readAnsiString(5) == "test"


# ==================== Memory Write Tests ====================

class TestNativePointerMemoryWrite:
    """Test NativePointer memory write operations."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read = MagicMock()
        emu.mem_write = MagicMock()
        return emu
    
    @pytest.fixture(autouse=True)
    def setup_emulator(self, mock_emulator):
        """Set up emulator for each test."""
        NativePointer.set_emulator(mock_emulator)
        yield
        NativePointer._emulator = None
    
    def test_write_pointer_64bit(self, mock_emulator):
        """Test writePointer on 64-bit."""
        NativePointer._pointer_size = 8
        p = NativePointer(0x1000)
        result = p.writePointer(0xDEADBEEF)
        mock_emulator.mem_write.assert_called_with(
            0x1000, b'\xEF\xBE\xAD\xDE\x00\x00\x00\x00'
        )
        assert result is p  # Returns self
    
    def test_write_pointer_from_pointer(self, mock_emulator):
        """Test writePointer with NativePointer value."""
        NativePointer._pointer_size = 4
        p = NativePointer(0x1000)
        val = NativePointer(0x2000)
        p.writePointer(val)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x00\x20\x00\x00')
    
    def test_write_s8(self, mock_emulator):
        """Test writeS8."""
        p = NativePointer(0x1000)
        result = p.writeS8(-1)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xFF')
        assert result is p
    
    def test_write_u8(self, mock_emulator):
        """Test writeU8."""
        p = NativePointer(0x1000)
        p.writeU8(0xAB)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xAB')
    
    def test_write_s16(self, mock_emulator):
        """Test writeS16."""
        p = NativePointer(0x1000)
        p.writeS16(-1)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xFF\xFF')
    
    def test_write_u16(self, mock_emulator):
        """Test writeU16."""
        p = NativePointer(0x1000)
        p.writeU16(0x1234)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x34\x12')
    
    def test_write_s32(self, mock_emulator):
        """Test writeS32."""
        p = NativePointer(0x1000)
        p.writeS32(-1)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xFF\xFF\xFF\xFF')
    
    def test_write_u32(self, mock_emulator):
        """Test writeU32."""
        p = NativePointer(0x1000)
        p.writeU32(0x12345678)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x78\x56\x34\x12')
    
    def test_write_s64(self, mock_emulator):
        """Test writeS64."""
        p = NativePointer(0x1000)
        p.writeS64(-1)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xFF' * 8)
    
    def test_write_u64(self, mock_emulator):
        """Test writeU64."""
        p = NativePointer(0x1000)
        p.writeU64(0x123456789ABCDEF0)
        mock_emulator.mem_write.assert_called_with(
            0x1000, b'\xF0\xDE\xBC\x9A\x78\x56\x34\x12'
        )
    
    def test_write_short_alias(self, mock_emulator):
        """Test writeShort is alias for writeS16."""
        p = NativePointer(0x1000)
        p.writeShort(0x1234)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x34\x12')
    
    def test_write_ushort_alias(self, mock_emulator):
        """Test writeUShort is alias for writeU16."""
        p = NativePointer(0x1000)
        p.writeUShort(0x1234)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x34\x12')
    
    def test_write_int_alias(self, mock_emulator):
        """Test writeInt is alias for writeS32."""
        p = NativePointer(0x1000)
        p.writeInt(0x12345678)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x78\x56\x34\x12')
    
    def test_write_uint_alias(self, mock_emulator):
        """Test writeUInt is alias for writeU32."""
        p = NativePointer(0x1000)
        p.writeUInt(0x12345678)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x78\x56\x34\x12')
    
    def test_write_long_64bit(self, mock_emulator):
        """Test writeLong on 64-bit."""
        NativePointer._pointer_size = 8
        p = NativePointer(0x1000)
        p.writeLong(-1)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xFF' * 8)
    
    def test_write_long_32bit(self, mock_emulator):
        """Test writeLong on 32-bit."""
        NativePointer._pointer_size = 4
        p = NativePointer(0x1000)
        p.writeLong(-1)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\xFF\xFF\xFF\xFF')
    
    def test_write_ulong_64bit(self, mock_emulator):
        """Test writeULong on 64-bit."""
        NativePointer._pointer_size = 8
        p = NativePointer(0x1000)
        p.writeULong(0x123456789ABCDEF0)
        mock_emulator.mem_write.assert_called_with(
            0x1000, b'\xF0\xDE\xBC\x9A\x78\x56\x34\x12'
        )
    
    def test_write_ulong_32bit(self, mock_emulator):
        """Test writeULong on 32-bit."""
        NativePointer._pointer_size = 4
        p = NativePointer(0x1000)
        p.writeULong(0x12345678)
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x78\x56\x34\x12')
    
    def test_write_float(self, mock_emulator):
        """Test writeFloat."""
        p = NativePointer(0x1000)
        p.writeFloat(3.14)
        # Check it was called with the correct packed float
        call_args = mock_emulator.mem_write.call_args
        assert call_args[0][0] == 0x1000
        unpacked = struct.unpack('<f', call_args[0][1])[0]
        assert abs(unpacked - 3.14) < 0.01
    
    def test_write_double(self, mock_emulator):
        """Test writeDouble."""
        p = NativePointer(0x1000)
        p.writeDouble(3.14159265358979)
        call_args = mock_emulator.mem_write.call_args
        assert call_args[0][0] == 0x1000
        unpacked = struct.unpack('<d', call_args[0][1])[0]
        assert abs(unpacked - 3.14159265358979) < 1e-10
    
    def test_write_byte_array(self, mock_emulator):
        """Test writeByteArray."""
        p = NativePointer(0x1000)
        result = p.writeByteArray(b'\x01\x02\x03\x04')
        mock_emulator.mem_write.assert_called_with(0x1000, b'\x01\x02\x03\x04')
        assert result is p
    
    def test_write_utf8_string(self, mock_emulator):
        """Test writeUtf8String."""
        p = NativePointer(0x1000)
        result = p.writeUtf8String("hello")
        mock_emulator.mem_write.assert_called_with(0x1000, b'hello\x00')
        assert result is p
    
    def test_write_utf16_string(self, mock_emulator):
        """Test writeUtf16String."""
        p = NativePointer(0x1000)
        p.writeUtf16String("hi")
        call_args = mock_emulator.mem_write.call_args
        assert call_args[0][0] == 0x1000
        assert call_args[0][1] == b'h\x00i\x00\x00\x00'
    
    def test_write_ansi_string_alias(self, mock_emulator):
        """Test writeAnsiString is alias for writeUtf8String."""
        p = NativePointer(0x1000)
        p.writeAnsiString("test")
        mock_emulator.mem_write.assert_called_with(0x1000, b'test\x00')


# ==================== Set Emulator Tests ====================

class TestSetEmulator:
    """Test set_emulator class method."""
    
    def test_set_emulator_64bit(self):
        """Test set_emulator for 64-bit."""
        emu = MagicMock()
        emu.is_64bit = True
        NativePointer.set_emulator(emu)
        assert NativePointer._emulator is emu
        assert NativePointer._pointer_size == 8
        NativePointer._emulator = None
    
    def test_set_emulator_32bit(self):
        """Test set_emulator for 32-bit."""
        emu = MagicMock()
        emu.is_64bit = False
        NativePointer.set_emulator(emu)
        assert NativePointer._emulator is emu
        assert NativePointer._pointer_size == 4
        NativePointer._emulator = None


# ==================== Chaining Tests ====================

class TestMethodChaining:
    """Test that write methods return self for chaining."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        return emu
    
    @pytest.fixture(autouse=True)
    def setup_emulator(self, mock_emulator):
        NativePointer.set_emulator(mock_emulator)
        yield
        NativePointer._emulator = None
    
    def test_chain_writes(self, mock_emulator):
        """Test chaining multiple writes."""
        p = NativePointer(0x1000)
        result = p.writeU8(1).add(1)
        assert isinstance(result, NativePointer)
        assert result.address == 0x1001
