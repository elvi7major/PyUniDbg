"""
Extended tests for android/libc/mem.py to improve coverage.
"""

import pytest
from unittest.mock import MagicMock, patch


class TestMemFunctionsInit:
    """Tests for MemFunctions initialization."""
    
    def test_init_with_handler(self):
        """Test initialization with a handler."""
        from pyunidbg.android.libc.mem import MemFunctions
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        
        mf = MemFunctions(handler)
        assert mf._handler is handler
        assert mf._emulator is handler._emulator


class TestMemoryReadWrite:
    """Tests for internal read/write methods."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_read_bytes(self, mem_funcs):
        """Test _read_bytes method."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs._read_bytes(0x1000, 4)
        assert result == b"test"
        mem_funcs._emulator.memory.read.assert_called_once_with(0x1000, 4)
    
    def test_write_bytes(self, mem_funcs):
        """Test _write_bytes method."""
        mem_funcs._write_bytes(0x1000, b"test")
        mem_funcs._emulator.memory.write.assert_called_once_with(0x1000, b"test")


class TestMemcpyFunctions:
    """Tests for memcpy and related functions."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_memcpy(self, mem_funcs):
        """Test memcpy function."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.memcpy(0x2000, 0x1000, 4)
        assert result == 0x2000
        mem_funcs._emulator.memory.read.assert_called_once_with(0x1000, 4)
        mem_funcs._emulator.memory.write.assert_called_once_with(0x2000, b"test")
    
    def test_memcpy_zero_length(self, mem_funcs):
        """Test memcpy with zero length."""
        result = mem_funcs.memcpy(0x2000, 0x1000, 0)
        assert result == 0x2000
        mem_funcs._emulator.memory.read.assert_not_called()
    
    def test_memcpy_same_address(self, mem_funcs):
        """Test memcpy with same source and dest."""
        result = mem_funcs.memcpy(0x1000, 0x1000, 4)
        assert result == 0x1000
        mem_funcs._emulator.memory.read.assert_not_called()
    
    def test_mempcpy(self, mem_funcs):
        """Test mempcpy function."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.mempcpy(0x2000, 0x1000, 4)
        assert result == 0x2004  # Returns end of dest
    
    def test_memmove(self, mem_funcs):
        """Test memmove function."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.memmove(0x2000, 0x1000, 4)
        assert result == 0x2000
    
    def test_memmove_zero_length(self, mem_funcs):
        """Test memmove with zero length."""
        result = mem_funcs.memmove(0x2000, 0x1000, 0)
        assert result == 0x2000
        mem_funcs._emulator.memory.read.assert_not_called()
    
    def test_memmove_same_address(self, mem_funcs):
        """Test memmove with same source and dest."""
        result = mem_funcs.memmove(0x1000, 0x1000, 4)
        assert result == 0x1000
        mem_funcs._emulator.memory.read.assert_not_called()
    
    def test_memccpy_char_found(self, mem_funcs):
        """Test memccpy when character is found."""
        mem_funcs._emulator.memory.read.return_value = b"te\x00st"
        result = mem_funcs.memccpy(0x2000, 0x1000, 0, 5)
        assert result == 0x2003  # Pointer after the null byte
    
    def test_memccpy_char_not_found(self, mem_funcs):
        """Test memccpy when character is not found."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.memccpy(0x2000, 0x1000, 0, 4)
        assert result == 0  # NULL


class TestMemsetFunctions:
    """Tests for memset and related functions."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_memset(self, mem_funcs):
        """Test memset function."""
        result = mem_funcs.memset(0x1000, 0x42, 4)
        assert result == 0x1000
        mem_funcs._emulator.memory.write.assert_called_once_with(0x1000, b"\x42\x42\x42\x42")
    
    def test_memset_zero_length(self, mem_funcs):
        """Test memset with zero length."""
        result = mem_funcs.memset(0x1000, 0x42, 0)
        assert result == 0x1000
        mem_funcs._emulator.memory.write.assert_not_called()
    
    def test_memset_explicit(self, mem_funcs):
        """Test memset_explicit function."""
        result = mem_funcs.memset_explicit(0x1000, 0x42, 4)
        assert result == 0x1000
        mem_funcs._emulator.memory.write.assert_called_once()


class TestMemcmpFunctions:
    """Tests for memcmp function."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_memcmp_equal(self, mem_funcs):
        """Test memcmp with equal memory."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.memcmp(0x1000, 0x2000, 4)
        assert result == 0
    
    def test_memcmp_less(self, mem_funcs):
        """Test memcmp with first less than second."""
        mem_funcs._emulator.memory.read.side_effect = [b"abc", b"abd"]
        result = mem_funcs.memcmp(0x1000, 0x2000, 3)
        assert result == -1
    
    def test_memcmp_greater(self, mem_funcs):
        """Test memcmp with first greater than second."""
        mem_funcs._emulator.memory.read.side_effect = [b"abd", b"abc"]
        result = mem_funcs.memcmp(0x1000, 0x2000, 3)
        assert result == 1
    
    def test_memcmp_zero_length(self, mem_funcs):
        """Test memcmp with zero length."""
        result = mem_funcs.memcmp(0x1000, 0x2000, 0)
        assert result == 0


class TestSearchFunctions:
    """Tests for memory search functions."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_memchr_found(self, mem_funcs):
        """Test memchr when character is found."""
        mem_funcs._emulator.memory.read.return_value = b"hello"
        result = mem_funcs.memchr(0x1000, ord('l'), 5)
        assert result == 0x1002
    
    def test_memchr_not_found(self, mem_funcs):
        """Test memchr when character is not found."""
        mem_funcs._emulator.memory.read.return_value = b"hello"
        result = mem_funcs.memchr(0x1000, ord('x'), 5)
        assert result == 0
    
    def test_memchr_zero_length(self, mem_funcs):
        """Test memchr with zero length."""
        result = mem_funcs.memchr(0x1000, ord('x'), 0)
        assert result == 0
    
    def test_memrchr_found(self, mem_funcs):
        """Test memrchr when character is found."""
        mem_funcs._emulator.memory.read.return_value = b"hello"
        result = mem_funcs.memrchr(0x1000, ord('l'), 5)
        assert result == 0x1003  # Last 'l'
    
    def test_memrchr_not_found(self, mem_funcs):
        """Test memrchr when character is not found."""
        mem_funcs._emulator.memory.read.return_value = b"hello"
        result = mem_funcs.memrchr(0x1000, ord('x'), 5)
        assert result == 0
    
    def test_memrchr_zero_length(self, mem_funcs):
        """Test memrchr with zero length."""
        result = mem_funcs.memrchr(0x1000, ord('x'), 0)
        assert result == 0
    
    def test_memmem_found(self, mem_funcs):
        """Test memmem when needle is found."""
        mem_funcs._emulator.memory.read.side_effect = [b"hello world", b"world"]
        result = mem_funcs.memmem(0x1000, 11, 0x2000, 5)
        assert result == 0x1006
    
    def test_memmem_not_found(self, mem_funcs):
        """Test memmem when needle is not found."""
        mem_funcs._emulator.memory.read.side_effect = [b"hello world", b"xyz"]
        result = mem_funcs.memmem(0x1000, 11, 0x2000, 3)
        assert result == 0
    
    def test_memmem_empty_needle(self, mem_funcs):
        """Test memmem with empty needle."""
        result = mem_funcs.memmem(0x1000, 11, 0x2000, 0)
        assert result == 0x1000
    
    def test_memmem_needle_too_long(self, mem_funcs):
        """Test memmem with needle longer than haystack."""
        result = mem_funcs.memmem(0x1000, 5, 0x2000, 10)
        assert result == 0
    
    def test_rawmemchr_found(self, mem_funcs):
        """Test rawmemchr when character is found."""
        mem_funcs._emulator.memory.read_u8.side_effect = [ord('a'), ord('b'), ord('c')]
        result = mem_funcs.rawmemchr(0x1000, ord('c'))
        assert result == 0x1002
    
    def test_rawmemchr_safety_limit(self, mem_funcs):
        """Test rawmemchr hits safety limit."""
        mem_funcs._emulator.memory.read_u8.return_value = ord('x')
        result = mem_funcs.rawmemchr(0x1000, ord('z'))
        assert result == 0  # Safety limit hit


class TestBSDLegacyFunctions:
    """Tests for BSD legacy functions."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_bzero(self, mem_funcs):
        """Test bzero function."""
        mem_funcs.bzero(0x1000, 4)
        mem_funcs._emulator.memory.write.assert_called_once_with(0x1000, b"\x00\x00\x00\x00")
    
    def test_explicit_bzero(self, mem_funcs):
        """Test explicit_bzero function."""
        mem_funcs.explicit_bzero(0x1000, 4)
        mem_funcs._emulator.memory.write.assert_called_once_with(0x1000, b"\x00\x00\x00\x00")
    
    def test_bcopy(self, mem_funcs):
        """Test bcopy function (note: reversed args from memcpy)."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        mem_funcs.bcopy(0x1000, 0x2000, 4)  # src, dest, n
        mem_funcs._emulator.memory.read.assert_called_once_with(0x1000, 4)
        mem_funcs._emulator.memory.write.assert_called_once_with(0x2000, b"test")
    
    def test_bcmp(self, mem_funcs):
        """Test bcmp function."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.bcmp(0x1000, 0x2000, 4)
        assert result == 0  # Equal


class TestUtilityFunctions:
    """Tests for utility functions."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_memfrob(self, mem_funcs):
        """Test memfrob function (XOR with 42)."""
        mem_funcs._emulator.memory.read.return_value = b"test"
        result = mem_funcs.memfrob(0x1000, 4)
        assert result == 0x1000
        # Check that data was XORed with 42
        expected = bytes([ord(c) ^ 42 for c in "test"])
        mem_funcs._emulator.memory.write.assert_called_once_with(0x1000, expected)
    
    def test_memfrob_zero_length(self, mem_funcs):
        """Test memfrob with zero length."""
        result = mem_funcs.memfrob(0x1000, 0)
        assert result == 0x1000
        mem_funcs._emulator.memory.read.assert_not_called()
    
    def test_swab(self, mem_funcs):
        """Test swab function (swap adjacent bytes)."""
        mem_funcs._emulator.memory.read.return_value = b"ABCD"
        mem_funcs.swab(0x1000, 0x2000, 4)
        mem_funcs._emulator.memory.write.assert_called_once_with(0x2000, b"BADC")
    
    def test_swab_short(self, mem_funcs):
        """Test swab with length <= 1."""
        mem_funcs.swab(0x1000, 0x2000, 1)
        mem_funcs._emulator.memory.read.assert_not_called()
    
    def test_swab_odd_length(self, mem_funcs):
        """Test swab with odd length (last byte ignored)."""
        mem_funcs._emulator.memory.read.return_value = b"AB"
        mem_funcs.swab(0x1000, 0x2000, 3)
        # Only 2 bytes processed (3 // 2 = 1 pair)
        mem_funcs._emulator.memory.write.assert_called_once_with(0x2000, b"BA")


class TestMemoryOperationsEdgeCases:
    """Tests for edge cases in memory operations."""
    
    @pytest.fixture
    def mem_funcs(self):
        from pyunidbg.android.libc.mem import MemFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemFunctions(handler)
    
    def test_memset_large_byte_value(self, mem_funcs):
        """Test memset with byte value > 255."""
        result = mem_funcs.memset(0x1000, 0x142, 2)  # Should mask to 0x42
        assert result == 0x1000
        mem_funcs._emulator.memory.write.assert_called_once_with(0x1000, b"\x42\x42")
    
    def test_memchr_large_char_value(self, mem_funcs):
        """Test memchr with character value > 255."""
        mem_funcs._emulator.memory.read.return_value = b"\x42\x42"
        result = mem_funcs.memchr(0x1000, 0x142, 2)  # Should mask to 0x42
        assert result == 0x1000
    
    def test_memccpy_large_char_value(self, mem_funcs):
        """Test memccpy with character value > 255."""
        mem_funcs._emulator.memory.read.return_value = b"\x42\x42"
        result = mem_funcs.memccpy(0x2000, 0x1000, 0x142, 2)  # Should mask to 0x42
        assert result == 0x2001  # Found at first byte
