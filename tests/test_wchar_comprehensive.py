"""
Comprehensive tests for pyunidbg.android.libc.wchar module.

Tests WcharFunctions class with all wide character and multibyte operations.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


# ============== Fixtures ==============

@pytest.fixture
def mock_emulator():
    """Create a mock emulator with memory operations."""
    emulator = MagicMock()
    
    # Memory storage
    memory_data = {}
    
    def read_u8(addr):
        return memory_data.get(addr, 0)
    
    def read_u32(addr):
        result = 0
        for i in range(4):
            result |= memory_data.get(addr + i, 0) << (i * 8)
        return result
    
    def read_ptr(addr):
        return read_u32(addr)  # 32-bit ptr for simplicity
    
    def write_u8(addr, val):
        memory_data[addr] = val & 0xFF
    
    def write_u32(addr, val):
        for i in range(4):
            memory_data[addr + i] = (val >> (i * 8)) & 0xFF
    
    def write_ptr(addr, val):
        write_u32(addr, val)
    
    def write(addr, data):
        for i, b in enumerate(data):
            memory_data[addr + i] = b
    
    def read(addr, size):
        return bytes([memory_data.get(addr + i, 0) for i in range(size)])
    
    def read_string(addr, max_len=4096):
        result = []
        for i in range(max_len):
            b = memory_data.get(addr + i, 0)
            if b == 0:
                break
            result.append(chr(b))
        return ''.join(result)
    
    def alloc_string(s):
        # Allocate at fixed address for testing
        addr = 0x8000 + len(memory_data)
        encoded = s.encode('utf-8') + b'\x00'
        write(addr, encoded)
        return addr
    
    emulator.memory = MagicMock()
    emulator.memory.read_u8 = read_u8
    emulator.memory.read_u32 = read_u32
    emulator.memory.read_ptr = read_ptr
    emulator.memory.write_u8 = write_u8
    emulator.memory.write_u32 = write_u32
    emulator.memory.write_ptr = write_ptr
    emulator.memory.write = write
    emulator.memory.read = read
    emulator.memory.read_string = read_string
    emulator.memory.alloc_string = alloc_string
    emulator.memory._data = memory_data  # Expose for testing
    
    return emulator


@pytest.fixture
def mock_handler(mock_emulator):
    """Create a mock LibcHandler."""
    handler = MagicMock()
    handler._emulator = mock_emulator
    handler.memory = MagicMock()
    handler.memory.malloc = MagicMock(return_value=0x10000)
    return handler


@pytest.fixture
def wchar_funcs(mock_handler, mock_emulator):
    """Create WcharFunctions instance."""
    from pyunidbg.android.libc.wchar import WcharFunctions
    return WcharFunctions(mock_handler)


def write_wstring(emulator, addr, s):
    """Helper to write a wide string to memory."""
    for i, ch in enumerate(s):
        emulator.memory.write_u32(addr + i * 4, ord(ch))
    emulator.memory.write_u32(addr + len(s) * 4, 0)


def read_wstring(emulator, addr, max_len=256):
    """Helper to read a wide string from memory."""
    result = []
    for i in range(max_len):
        wchar = emulator.memory.read_u32(addr + i * 4)
        if wchar == 0:
            break
        result.append(chr(wchar))
    return ''.join(result)


# ============== WcharFunctions Creation Tests ==============

class TestWcharFunctionsCreation:
    """Tests for WcharFunctions initialization."""
    
    def test_create_instance(self, wchar_funcs):
        """Should create WcharFunctions instance."""
        assert wchar_funcs is not None
    
    def test_stores_handler(self, wchar_funcs, mock_handler):
        """Should store handler reference."""
        assert wchar_funcs._handler is mock_handler
    
    def test_stores_emulator(self, wchar_funcs, mock_emulator):
        """Should store emulator reference."""
        assert wchar_funcs._emulator is mock_emulator


# ============== Wide String Length Tests ==============

class TestWcslen:
    """Tests for wcslen function."""
    
    def test_wcslen_simple(self, wchar_funcs, mock_emulator):
        """Should return length of wide string."""
        write_wstring(mock_emulator, 0x1000, "hello")
        assert wchar_funcs.wcslen(0x1000) == 5
    
    def test_wcslen_empty(self, wchar_funcs, mock_emulator):
        """Should return 0 for empty string."""
        write_wstring(mock_emulator, 0x1000, "")
        assert wchar_funcs.wcslen(0x1000) == 0
    
    def test_wcslen_null_ptr(self, wchar_funcs):
        """Should return 0 for null pointer."""
        assert wchar_funcs.wcslen(0) == 0
    
    def test_wcslen_unicode(self, wchar_funcs, mock_emulator):
        """Should handle unicode characters."""
        write_wstring(mock_emulator, 0x1000, "日本語")
        assert wchar_funcs.wcslen(0x1000) == 3


class TestWcsnlen:
    """Tests for wcsnlen function."""
    
    def test_wcsnlen_under_limit(self, wchar_funcs, mock_emulator):
        """Should return length when under limit."""
        write_wstring(mock_emulator, 0x1000, "hello")
        assert wchar_funcs.wcsnlen(0x1000, 10) == 5
    
    def test_wcsnlen_at_limit(self, wchar_funcs, mock_emulator):
        """Should respect max length."""
        write_wstring(mock_emulator, 0x1000, "hello")
        assert wchar_funcs.wcsnlen(0x1000, 3) == 3
    
    def test_wcsnlen_null_ptr(self, wchar_funcs):
        """Should return 0 for null pointer."""
        assert wchar_funcs.wcsnlen(0, 10) == 0


# ============== Wide String Copy Tests ==============

class TestWcscpy:
    """Tests for wcscpy function."""
    
    def test_wcscpy_simple(self, wchar_funcs, mock_emulator):
        """Should copy wide string."""
        write_wstring(mock_emulator, 0x1000, "hello")
        result = wchar_funcs.wcscpy(0x2000, 0x1000)
        
        assert result == 0x2000
        assert read_wstring(mock_emulator, 0x2000) == "hello"
    
    def test_wcscpy_empty(self, wchar_funcs, mock_emulator):
        """Should copy empty string."""
        write_wstring(mock_emulator, 0x1000, "")
        wchar_funcs.wcscpy(0x2000, 0x1000)
        assert read_wstring(mock_emulator, 0x2000) == ""


class TestWcsncpy:
    """Tests for wcsncpy function."""
    
    def test_wcsncpy_full_copy(self, wchar_funcs, mock_emulator):
        """Should copy full string when n > length."""
        write_wstring(mock_emulator, 0x1000, "hi")
        result = wchar_funcs.wcsncpy(0x2000, 0x1000, 5)
        
        assert result == 0x2000
        assert read_wstring(mock_emulator, 0x2000) == "hi"
    
    def test_wcsncpy_partial(self, wchar_funcs, mock_emulator):
        """Should truncate when n < length."""
        write_wstring(mock_emulator, 0x1000, "hello")
        wchar_funcs.wcsncpy(0x2000, 0x1000, 3)
        # First 3 chars + null padding
        assert mock_emulator.memory.read_u32(0x2000) == ord('h')
        assert mock_emulator.memory.read_u32(0x2004) == ord('e')
        assert mock_emulator.memory.read_u32(0x2008) == ord('l')


# ============== Wide String Concatenation Tests ==============

class TestWcscat:
    """Tests for wcscat function."""
    
    def test_wcscat_simple(self, wchar_funcs, mock_emulator):
        """Should concatenate wide strings."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, " world")
        
        result = wchar_funcs.wcscat(0x1000, 0x2000)
        
        assert result == 0x1000
        assert read_wstring(mock_emulator, 0x1000) == "hello world"
    
    def test_wcscat_to_empty(self, wchar_funcs, mock_emulator):
        """Should concatenate to empty string."""
        write_wstring(mock_emulator, 0x1000, "")
        write_wstring(mock_emulator, 0x2000, "test")
        
        wchar_funcs.wcscat(0x1000, 0x2000)
        assert read_wstring(mock_emulator, 0x1000) == "test"


class TestWcsncat:
    """Tests for wcsncat function."""
    
    def test_wcsncat_full(self, wchar_funcs, mock_emulator):
        """Should concatenate full string when n > length."""
        write_wstring(mock_emulator, 0x1000, "a")
        write_wstring(mock_emulator, 0x2000, "bc")
        
        result = wchar_funcs.wcsncat(0x1000, 0x2000, 10)
        
        assert result == 0x1000
        assert read_wstring(mock_emulator, 0x1000) == "abc"
    
    def test_wcsncat_limited(self, wchar_funcs, mock_emulator):
        """Should limit concatenation."""
        write_wstring(mock_emulator, 0x1000, "a")
        write_wstring(mock_emulator, 0x2000, "bcdef")
        
        wchar_funcs.wcsncat(0x1000, 0x2000, 2)
        assert read_wstring(mock_emulator, 0x1000) == "abc"


# ============== Wide String Comparison Tests ==============

class TestWcscmp:
    """Tests for wcscmp function."""
    
    def test_wcscmp_equal(self, wchar_funcs, mock_emulator):
        """Should return 0 for equal strings."""
        write_wstring(mock_emulator, 0x1000, "test")
        write_wstring(mock_emulator, 0x2000, "test")
        assert wchar_funcs.wcscmp(0x1000, 0x2000) == 0
    
    def test_wcscmp_less(self, wchar_funcs, mock_emulator):
        """Should return negative for first < second."""
        write_wstring(mock_emulator, 0x1000, "abc")
        write_wstring(mock_emulator, 0x2000, "abd")
        assert wchar_funcs.wcscmp(0x1000, 0x2000) == -1
    
    def test_wcscmp_greater(self, wchar_funcs, mock_emulator):
        """Should return positive for first > second."""
        write_wstring(mock_emulator, 0x1000, "abd")
        write_wstring(mock_emulator, 0x2000, "abc")
        assert wchar_funcs.wcscmp(0x1000, 0x2000) == 1


class TestWcsncmp:
    """Tests for wcsncmp function."""
    
    def test_wcsncmp_equal(self, wchar_funcs, mock_emulator):
        """Should compare first n chars."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, "helXX")
        assert wchar_funcs.wcsncmp(0x1000, 0x2000, 3) == 0
    
    def test_wcsncmp_diff(self, wchar_funcs, mock_emulator):
        """Should detect difference in first n chars."""
        write_wstring(mock_emulator, 0x1000, "abc")
        write_wstring(mock_emulator, 0x2000, "aXc")
        assert wchar_funcs.wcsncmp(0x1000, 0x2000, 2) != 0


class TestWcscasecmp:
    """Tests for wcscasecmp function."""
    
    def test_wcscasecmp_equal(self, wchar_funcs, mock_emulator):
        """Should compare case-insensitively."""
        write_wstring(mock_emulator, 0x1000, "Hello")
        write_wstring(mock_emulator, 0x2000, "HELLO")
        assert wchar_funcs.wcscasecmp(0x1000, 0x2000) == 0
    
    def test_wcscasecmp_diff(self, wchar_funcs, mock_emulator):
        """Should detect differences."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, "hallo")
        assert wchar_funcs.wcscasecmp(0x1000, 0x2000) != 0


class TestWcsncasecmp:
    """Tests for wcsncasecmp function."""
    
    def test_wcsncasecmp_equal(self, wchar_funcs, mock_emulator):
        """Should compare first n chars case-insensitively."""
        write_wstring(mock_emulator, 0x1000, "Hello World")
        write_wstring(mock_emulator, 0x2000, "HELLO xyz")
        assert wchar_funcs.wcsncasecmp(0x1000, 0x2000, 5) == 0


# ============== Wide Character Search Tests ==============

class TestWcschr:
    """Tests for wcschr function."""
    
    def test_wcschr_found(self, wchar_funcs, mock_emulator):
        """Should find character and return pointer."""
        write_wstring(mock_emulator, 0x1000, "hello")
        result = wchar_funcs.wcschr(0x1000, ord('l'))
        assert result == 0x1000 + 2 * 4  # 'l' is at index 2
    
    def test_wcschr_not_found(self, wchar_funcs, mock_emulator):
        """Should return 0 when not found."""
        write_wstring(mock_emulator, 0x1000, "hello")
        result = wchar_funcs.wcschr(0x1000, ord('x'))
        assert result == 0
    
    def test_wcschr_null_char(self, wchar_funcs, mock_emulator):
        """Should find null terminator."""
        write_wstring(mock_emulator, 0x1000, "hi")
        result = wchar_funcs.wcschr(0x1000, 0)
        assert result == 0x1000 + 2 * 4


class TestWcsrchr:
    """Tests for wcsrchr function."""
    
    def test_wcsrchr_found(self, wchar_funcs, mock_emulator):
        """Should find last occurrence."""
        write_wstring(mock_emulator, 0x1000, "hello")
        result = wchar_funcs.wcsrchr(0x1000, ord('l'))
        assert result == 0x1000 + 3 * 4  # Last 'l' is at index 3
    
    def test_wcsrchr_not_found(self, wchar_funcs, mock_emulator):
        """Should return 0 when not found."""
        write_wstring(mock_emulator, 0x1000, "hello")
        result = wchar_funcs.wcsrchr(0x1000, ord('x'))
        assert result == 0


class TestWcsstr:
    """Tests for wcsstr function."""
    
    def test_wcsstr_found(self, wchar_funcs, mock_emulator):
        """Should find substring."""
        write_wstring(mock_emulator, 0x1000, "hello world")
        write_wstring(mock_emulator, 0x2000, "wor")
        
        result = wchar_funcs.wcsstr(0x1000, 0x2000)
        assert result == 0x1000 + 6 * 4
    
    def test_wcsstr_not_found(self, wchar_funcs, mock_emulator):
        """Should return 0 when not found."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, "xyz")
        
        result = wchar_funcs.wcsstr(0x1000, 0x2000)
        assert result == 0
    
    def test_wcsstr_empty_needle(self, wchar_funcs, mock_emulator):
        """Should return haystack for empty needle."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, "")
        
        result = wchar_funcs.wcsstr(0x1000, 0x2000)
        assert result == 0x1000


class TestWcspbrk:
    """Tests for wcspbrk function."""
    
    def test_wcspbrk_found(self, wchar_funcs, mock_emulator):
        """Should find first char from set."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, "ol")
        
        result = wchar_funcs.wcspbrk(0x1000, 0x2000)
        assert result == 0x1000 + 2 * 4  # 'l' at index 2
    
    def test_wcspbrk_not_found(self, wchar_funcs, mock_emulator):
        """Should return 0 when no match."""
        write_wstring(mock_emulator, 0x1000, "hello")
        write_wstring(mock_emulator, 0x2000, "xyz")
        
        result = wchar_funcs.wcspbrk(0x1000, 0x2000)
        assert result == 0


class TestWcsspn:
    """Tests for wcsspn function."""
    
    def test_wcsspn_all_match(self, wchar_funcs, mock_emulator):
        """Should count matching prefix."""
        write_wstring(mock_emulator, 0x1000, "aaabbb")
        write_wstring(mock_emulator, 0x2000, "abc")
        
        result = wchar_funcs.wcsspn(0x1000, 0x2000)
        assert result == 6
    
    def test_wcsspn_partial(self, wchar_funcs, mock_emulator):
        """Should stop at first non-match."""
        write_wstring(mock_emulator, 0x1000, "aaxbb")
        write_wstring(mock_emulator, 0x2000, "abc")
        
        result = wchar_funcs.wcsspn(0x1000, 0x2000)
        assert result == 2


class TestWcscspn:
    """Tests for wcscspn function."""
    
    def test_wcscspn_no_reject(self, wchar_funcs, mock_emulator):
        """Should count until reject char found."""
        write_wstring(mock_emulator, 0x1000, "abcXyz")
        write_wstring(mock_emulator, 0x2000, "XYZ")
        
        result = wchar_funcs.wcscspn(0x1000, 0x2000)
        assert result == 3
    
    def test_wcscspn_all_ok(self, wchar_funcs, mock_emulator):
        """Should return full length if no reject."""
        write_wstring(mock_emulator, 0x1000, "abc")
        write_wstring(mock_emulator, 0x2000, "xyz")
        
        result = wchar_funcs.wcscspn(0x1000, 0x2000)
        assert result == 3


class TestWcstok:
    """Tests for wcstok function."""
    
    def test_wcstok_first_token(self, wchar_funcs, mock_emulator):
        """Should return first token."""
        write_wstring(mock_emulator, 0x1000, "hello,world")
        write_wstring(mock_emulator, 0x2000, ",")
        
        result = wchar_funcs.wcstok(0x1000, 0x2000, 0x3000)
        assert result == 0x1000
    
    def test_wcstok_null_start(self, wchar_funcs, mock_emulator):
        """Should return 0 for null pointer."""
        result = wchar_funcs.wcstok(0, 0, 0)
        assert result == 0


class TestWcsdup:
    """Tests for wcsdup function."""
    
    def test_wcsdup_creates_copy(self, wchar_funcs, mock_emulator, mock_handler):
        """Should duplicate string."""
        write_wstring(mock_emulator, 0x1000, "test")
        mock_handler.memory.malloc.return_value = 0x10000
        
        result = wchar_funcs.wcsdup(0x1000)
        
        assert result == 0x10000
        mock_handler.memory.malloc.assert_called_once_with(5 * 4)  # 4 chars + null


# ============== Multibyte Conversion Tests ==============

class TestMbstowcs:
    """Tests for mbstowcs function."""
    
    def test_mbstowcs_simple(self, wchar_funcs, mock_emulator):
        """Should convert multibyte to wide string."""
        # Write multibyte string
        src = 0x1000
        for i, b in enumerate(b"hi\x00"):
            mock_emulator.memory._data[src + i] = b
        
        result = wchar_funcs.mbstowcs(0x2000, src, 10)
        
        assert result == 2  # Length of "hi"


class TestWcstombs:
    """Tests for wcstombs function."""
    
    def test_wcstombs_simple(self, wchar_funcs, mock_emulator):
        """Should convert wide string to multibyte."""
        write_wstring(mock_emulator, 0x1000, "hi")
        
        result = wchar_funcs.wcstombs(0x2000, 0x1000, 10)
        
        assert result == 2


class TestMbtowc:
    """Tests for mbtowc function."""
    
    def test_mbtowc_ascii(self, wchar_funcs, mock_emulator):
        """Should convert ASCII byte to wide char."""
        mock_emulator.memory._data[0x1000] = ord('A')
        
        result = wchar_funcs.mbtowc(0x2000, 0x1000, 4)
        
        assert result == 1
        assert mock_emulator.memory.read_u32(0x2000) == ord('A')
    
    def test_mbtowc_null_src(self, wchar_funcs, mock_emulator):
        """Should return 0 for null source."""
        result = wchar_funcs.mbtowc(0x2000, 0, 4)
        assert result == 0
    
    def test_mbtowc_null_byte(self, wchar_funcs, mock_emulator):
        """Should handle null byte."""
        mock_emulator.memory._data[0x1000] = 0
        
        result = wchar_funcs.mbtowc(0x2000, 0x1000, 4)
        
        assert result == 0


class TestWctomb:
    """Tests for wctomb function."""
    
    def test_wctomb_ascii(self, wchar_funcs, mock_emulator):
        """Should convert ASCII wide char to byte."""
        result = wchar_funcs.wctomb(0x1000, ord('A'))
        
        assert result == 1
        assert mock_emulator.memory.read_u8(0x1000) == ord('A')
    
    def test_wctomb_null_dest(self, wchar_funcs):
        """Should return 0 for null dest."""
        result = wchar_funcs.wctomb(0, ord('A'))
        assert result == 0


class TestMblen:
    """Tests for mblen function."""
    
    def test_mblen_ascii(self, wchar_funcs, mock_emulator):
        """Should return 1 for ASCII."""
        mock_emulator.memory._data[0x1000] = ord('A')
        assert wchar_funcs.mblen(0x1000, 4) == 1
    
    def test_mblen_null(self, wchar_funcs, mock_emulator):
        """Should return 0 for null byte."""
        mock_emulator.memory._data[0x1000] = 0
        assert wchar_funcs.mblen(0x1000, 4) == 0
    
    def test_mblen_null_ptr(self, wchar_funcs):
        """Should return 0 for null pointer."""
        assert wchar_funcs.mblen(0, 4) == 0
    
    def test_mblen_utf8_2byte(self, wchar_funcs, mock_emulator):
        """Should detect 2-byte UTF-8."""
        mock_emulator.memory._data[0x1000] = 0xC0
        assert wchar_funcs.mblen(0x1000, 4) == 2
    
    def test_mblen_utf8_3byte(self, wchar_funcs, mock_emulator):
        """Should detect 3-byte UTF-8."""
        mock_emulator.memory._data[0x1000] = 0xE0
        assert wchar_funcs.mblen(0x1000, 4) == 3
    
    def test_mblen_utf8_4byte(self, wchar_funcs, mock_emulator):
        """Should detect 4-byte UTF-8."""
        mock_emulator.memory._data[0x1000] = 0xF0
        assert wchar_funcs.mblen(0x1000, 4) == 4


# ============== Wide Memory Tests ==============

class TestWmemcpy:
    """Tests for wmemcpy function."""
    
    def test_wmemcpy_copies_data(self, wchar_funcs, mock_emulator):
        """Should copy wide memory."""
        write_wstring(mock_emulator, 0x1000, "abc")
        
        result = wchar_funcs.wmemcpy(0x2000, 0x1000, 3)
        
        assert result == 0x2000
        assert mock_emulator.memory.read_u32(0x2000) == ord('a')


class TestWmemmove:
    """Tests for wmemmove function."""
    
    def test_wmemmove_copies_data(self, wchar_funcs, mock_emulator):
        """Should copy wide memory (handles overlap)."""
        write_wstring(mock_emulator, 0x1000, "abc")
        
        result = wchar_funcs.wmemmove(0x2000, 0x1000, 3)
        
        assert result == 0x2000


class TestWmemset:
    """Tests for wmemset function."""
    
    def test_wmemset_fills(self, wchar_funcs, mock_emulator):
        """Should fill memory with wide char."""
        result = wchar_funcs.wmemset(0x1000, ord('X'), 3)
        
        assert result == 0x1000
        assert mock_emulator.memory.read_u32(0x1000) == ord('X')
        assert mock_emulator.memory.read_u32(0x1004) == ord('X')
        assert mock_emulator.memory.read_u32(0x1008) == ord('X')


class TestWmemcmp:
    """Tests for wmemcmp function."""
    
    def test_wmemcmp_equal(self, wchar_funcs, mock_emulator):
        """Should return 0 for equal memory."""
        write_wstring(mock_emulator, 0x1000, "abc")
        write_wstring(mock_emulator, 0x2000, "abc")
        
        result = wchar_funcs.wmemcmp(0x1000, 0x2000, 3)
        assert result == 0
    
    def test_wmemcmp_less(self, wchar_funcs, mock_emulator):
        """Should return -1 when first < second."""
        write_wstring(mock_emulator, 0x1000, "abc")
        write_wstring(mock_emulator, 0x2000, "abd")
        
        result = wchar_funcs.wmemcmp(0x1000, 0x2000, 3)
        assert result == -1
    
    def test_wmemcmp_greater(self, wchar_funcs, mock_emulator):
        """Should return 1 when first > second."""
        write_wstring(mock_emulator, 0x1000, "abd")
        write_wstring(mock_emulator, 0x2000, "abc")
        
        result = wchar_funcs.wmemcmp(0x1000, 0x2000, 3)
        assert result == 1


class TestWmemchr:
    """Tests for wmemchr function."""
    
    def test_wmemchr_found(self, wchar_funcs, mock_emulator):
        """Should find character in memory."""
        write_wstring(mock_emulator, 0x1000, "abc")
        
        result = wchar_funcs.wmemchr(0x1000, ord('b'), 3)
        assert result == 0x1000 + 4  # At index 1
    
    def test_wmemchr_not_found(self, wchar_funcs, mock_emulator):
        """Should return 0 when not found."""
        write_wstring(mock_emulator, 0x1000, "abc")
        
        result = wchar_funcs.wmemchr(0x1000, ord('x'), 3)
        assert result == 0


# ============== Wide Character Classification Tests ==============

class TestIswalpha:
    """Tests for iswalpha function."""
    
    def test_iswalpha_letter(self, wchar_funcs):
        """Should return 1 for letters."""
        assert wchar_funcs.iswalpha(ord('A')) == 1
        assert wchar_funcs.iswalpha(ord('z')) == 1
    
    def test_iswalpha_digit(self, wchar_funcs):
        """Should return 0 for digits."""
        assert wchar_funcs.iswalpha(ord('5')) == 0


class TestIswdigit:
    """Tests for iswdigit function."""
    
    def test_iswdigit_digit(self, wchar_funcs):
        """Should return 1 for digits."""
        assert wchar_funcs.iswdigit(ord('0')) == 1
        assert wchar_funcs.iswdigit(ord('9')) == 1
    
    def test_iswdigit_letter(self, wchar_funcs):
        """Should return 0 for letters."""
        assert wchar_funcs.iswdigit(ord('A')) == 0


class TestIswspace:
    """Tests for iswspace function."""
    
    def test_iswspace_space(self, wchar_funcs):
        """Should return 1 for whitespace."""
        assert wchar_funcs.iswspace(ord(' ')) == 1
        assert wchar_funcs.iswspace(ord('\t')) == 1
        assert wchar_funcs.iswspace(ord('\n')) == 1
    
    def test_iswspace_letter(self, wchar_funcs):
        """Should return 0 for non-whitespace."""
        assert wchar_funcs.iswspace(ord('A')) == 0


class TestIswupper:
    """Tests for iswupper function."""
    
    def test_iswupper_upper(self, wchar_funcs):
        """Should return 1 for uppercase."""
        assert wchar_funcs.iswupper(ord('A')) == 1
    
    def test_iswupper_lower(self, wchar_funcs):
        """Should return 0 for lowercase."""
        assert wchar_funcs.iswupper(ord('a')) == 0


class TestIswlower:
    """Tests for iswlower function."""
    
    def test_iswlower_lower(self, wchar_funcs):
        """Should return 1 for lowercase."""
        assert wchar_funcs.iswlower(ord('a')) == 1
    
    def test_iswlower_upper(self, wchar_funcs):
        """Should return 0 for uppercase."""
        assert wchar_funcs.iswlower(ord('A')) == 0


class TestIswalnum:
    """Tests for iswalnum function."""
    
    def test_iswalnum_letter(self, wchar_funcs):
        """Should return 1 for letters."""
        assert wchar_funcs.iswalnum(ord('A')) == 1
    
    def test_iswalnum_digit(self, wchar_funcs):
        """Should return 1 for digits."""
        assert wchar_funcs.iswalnum(ord('5')) == 1
    
    def test_iswalnum_punct(self, wchar_funcs):
        """Should return 0 for punctuation."""
        assert wchar_funcs.iswalnum(ord('.')) == 0


class TestTowupper:
    """Tests for towupper function."""
    
    def test_towupper_lower(self, wchar_funcs):
        """Should convert lowercase to uppercase."""
        assert wchar_funcs.towupper(ord('a')) == ord('A')
    
    def test_towupper_upper(self, wchar_funcs):
        """Should keep uppercase unchanged."""
        assert wchar_funcs.towupper(ord('A')) == ord('A')


class TestTowlower:
    """Tests for towlower function."""
    
    def test_towlower_upper(self, wchar_funcs):
        """Should convert uppercase to lowercase."""
        assert wchar_funcs.towlower(ord('A')) == ord('a')
    
    def test_towlower_lower(self, wchar_funcs):
        """Should keep lowercase unchanged."""
        assert wchar_funcs.towlower(ord('a')) == ord('a')


class TestIswprint:
    """Tests for iswprint function."""
    
    def test_iswprint_printable(self, wchar_funcs):
        """Should return 1 for printable."""
        assert wchar_funcs.iswprint(ord('A')) == 1
    
    def test_iswprint_control(self, wchar_funcs):
        """Should return 0 for control chars."""
        assert wchar_funcs.iswprint(ord('\x00')) == 0


class TestIswpunct:
    """Tests for iswpunct function."""
    
    def test_iswpunct_punct(self, wchar_funcs):
        """Should return 1 for punctuation."""
        assert wchar_funcs.iswpunct(ord('.')) == 1
        assert wchar_funcs.iswpunct(ord(',')) == 1
    
    def test_iswpunct_alnum(self, wchar_funcs):
        """Should return 0 for alphanumeric."""
        assert wchar_funcs.iswpunct(ord('A')) == 0


class TestIswxdigit:
    """Tests for iswxdigit function."""
    
    def test_iswxdigit_hex(self, wchar_funcs):
        """Should return 1 for hex digits."""
        assert wchar_funcs.iswxdigit(ord('0')) == 1
        assert wchar_funcs.iswxdigit(ord('a')) == 1
        assert wchar_funcs.iswxdigit(ord('F')) == 1
    
    def test_iswxdigit_non_hex(self, wchar_funcs):
        """Should return 0 for non-hex."""
        assert wchar_funcs.iswxdigit(ord('g')) == 0


# ============== Wide Number Conversion Tests ==============

class TestWcstol:
    """Tests for wcstol function."""
    
    def test_wcstol_decimal(self, wchar_funcs, mock_emulator):
        """Should convert decimal."""
        write_wstring(mock_emulator, 0x1000, "42")
        assert wchar_funcs.wcstol(0x1000, 0, 10) == 42
    
    def test_wcstol_hex(self, wchar_funcs, mock_emulator):
        """Should convert hex."""
        write_wstring(mock_emulator, 0x1000, "FF")
        assert wchar_funcs.wcstol(0x1000, 0, 16) == 255
    
    def test_wcstol_auto_detect_hex(self, wchar_funcs, mock_emulator):
        """Should auto-detect hex prefix."""
        write_wstring(mock_emulator, 0x1000, "0x10")
        assert wchar_funcs.wcstol(0x1000, 0, 0) == 16
    
    def test_wcstol_auto_detect_octal(self, wchar_funcs, mock_emulator):
        """Should auto-detect octal prefix."""
        write_wstring(mock_emulator, 0x1000, "010")
        assert wchar_funcs.wcstol(0x1000, 0, 0) == 8


class TestWcstoul:
    """Tests for wcstoul function."""
    
    def test_wcstoul_unsigned(self, wchar_funcs, mock_emulator):
        """Should convert to unsigned."""
        write_wstring(mock_emulator, 0x1000, "100")
        result = wchar_funcs.wcstoul(0x1000, 0, 10)
        assert result == 100


class TestWcstod:
    """Tests for wcstod function."""
    
    def test_wcstod_float(self, wchar_funcs, mock_emulator):
        """Should convert to double."""
        write_wstring(mock_emulator, 0x1000, "3.14")
        result = wchar_funcs.wcstod(0x1000, 0)
        assert abs(result - 3.14) < 0.001


class TestWcstof:
    """Tests for wcstof function."""
    
    def test_wcstof_float(self, wchar_funcs, mock_emulator):
        """Should convert to float."""
        write_wstring(mock_emulator, 0x1000, "2.5")
        result = wchar_funcs.wcstof(0x1000, 0)
        assert abs(result - 2.5) < 0.001


class TestWcstold:
    """Tests for wcstold function."""
    
    def test_wcstold_float(self, wchar_funcs, mock_emulator):
        """Should convert to long double."""
        write_wstring(mock_emulator, 0x1000, "1.5")
        result = wchar_funcs.wcstold(0x1000, 0)
        assert abs(result - 1.5) < 0.001


class TestWcstoll:
    """Tests for wcstoll function."""
    
    def test_wcstoll_long(self, wchar_funcs, mock_emulator):
        """Should convert to long long."""
        write_wstring(mock_emulator, 0x1000, "123456789")
        assert wchar_funcs.wcstoll(0x1000, 0, 10) == 123456789


class TestWcstoull:
    """Tests for wcstoull function."""
    
    def test_wcstoull_ulong(self, wchar_funcs, mock_emulator):
        """Should convert to unsigned long long."""
        write_wstring(mock_emulator, 0x1000, "999")
        assert wchar_funcs.wcstoull(0x1000, 0, 10) == 999


# ============== Multibyte Extended Tests ==============

class TestMbrlen:
    """Tests for mbrlen function."""
    
    def test_mbrlen_ascii(self, wchar_funcs, mock_emulator):
        """Should return 1 for ASCII."""
        mock_emulator.memory._data[0x1000] = ord('A')
        assert wchar_funcs.mbrlen(0x1000, 4, 0) == 1
    
    def test_mbrlen_null_ptr(self, wchar_funcs):
        """Should return 0 for null."""
        assert wchar_funcs.mbrlen(0, 4, 0) == 0
    
    def test_mbrlen_null_byte(self, wchar_funcs, mock_emulator):
        """Should return 0 for null byte."""
        mock_emulator.memory._data[0x1000] = 0
        assert wchar_funcs.mbrlen(0x1000, 4, 0) == 0


class TestMbrtowc:
    """Tests for mbrtowc function."""
    
    def test_mbrtowc_ascii(self, wchar_funcs, mock_emulator):
        """Should convert ASCII."""
        mock_emulator.memory._data[0x1000] = ord('X')
        result = wchar_funcs.mbrtowc(0x2000, 0x1000, 4, 0)
        assert result == 1


class TestWcrtomb:
    """Tests for wcrtomb function."""
    
    def test_wcrtomb_ascii(self, wchar_funcs, mock_emulator):
        """Should convert ASCII wide char."""
        result = wchar_funcs.wcrtomb(0x1000, ord('Y'), 0)
        assert result == 1
        assert mock_emulator.memory.read_u8(0x1000) == ord('Y')
    
    def test_wcrtomb_null_dest(self, wchar_funcs):
        """Should return 1 for null dest."""
        result = wchar_funcs.wcrtomb(0, ord('A'), 0)
        assert result == 1


class TestBtowc:
    """Tests for btowc function."""
    
    def test_btowc_ascii(self, wchar_funcs):
        """Should convert ASCII byte."""
        assert wchar_funcs.btowc(ord('A')) == ord('A')
    
    def test_btowc_eof(self, wchar_funcs):
        """Should return WEOF for -1."""
        assert wchar_funcs.btowc(-1) == 0xFFFFFFFF
    
    def test_btowc_high_byte(self, wchar_funcs):
        """Should return WEOF for > 0x7F."""
        assert wchar_funcs.btowc(0x80) == 0xFFFFFFFF


class TestWctob:
    """Tests for wctob function."""
    
    def test_wctob_ascii(self, wchar_funcs):
        """Should convert ASCII wide char."""
        assert wchar_funcs.wctob(ord('A')) == ord('A')
    
    def test_wctob_high_char(self, wchar_funcs):
        """Should return -1 for > 0x7F."""
        assert wchar_funcs.wctob(0x100) == -1


class TestMbsinit:
    """Tests for mbsinit function."""
    
    def test_mbsinit_always_initial(self, wchar_funcs):
        """Should always return 1."""
        assert wchar_funcs.mbsinit(0) == 1
        assert wchar_funcs.mbsinit(0x1000) == 1


class TestWcwidth:
    """Tests for wcwidth function."""
    
    def test_wcwidth_null(self, wchar_funcs):
        """Should return 0 for null char."""
        assert wchar_funcs.wcwidth(0) == 0
    
    def test_wcwidth_ascii(self, wchar_funcs):
        """Should return 1 for ASCII."""
        assert wchar_funcs.wcwidth(ord('A')) == 1
    
    def test_wcwidth_control(self, wchar_funcs):
        """Should return -1 for control chars."""
        assert wchar_funcs.wcwidth(0x01) == -1


class TestWcswidth:
    """Tests for wcswidth function."""
    
    def test_wcswidth_simple(self, wchar_funcs, mock_emulator):
        """Should return width of string."""
        write_wstring(mock_emulator, 0x1000, "abc")
        assert wchar_funcs.wcswidth(0x1000, 10) == 3


# ============== Wide I/O Tests ==============

class TestSwprintf:
    """Tests for swprintf function."""
    
    def test_swprintf_stub(self, wchar_funcs):
        """Should return 0 (stub)."""
        assert wchar_funcs.swprintf(0x1000, 10, 0x2000) == 0


class TestVswprintf:
    """Tests for vswprintf function."""
    
    def test_vswprintf_stub(self, wchar_funcs):
        """Should return 0 (stub)."""
        assert wchar_funcs.vswprintf(0x1000, 10, 0x2000, 0) == 0


class TestSwscanf:
    """Tests for swscanf function."""
    
    def test_swscanf_stub(self, wchar_funcs):
        """Should return 0 (stub)."""
        assert wchar_funcs.swscanf(0x1000, 0x2000) == 0


class TestFwprintf:
    """Tests for fwprintf function."""
    
    def test_fwprintf_stub(self, wchar_funcs):
        """Should return 0 (stub)."""
        assert wchar_funcs.fwprintf(0, 0x1000) == 0


class TestFwscanf:
    """Tests for fwscanf function."""
    
    def test_fwscanf_stub(self, wchar_funcs):
        """Should return 0 (stub)."""
        assert wchar_funcs.fwscanf(0, 0x1000) == 0


class TestWprintf:
    """Tests for wprintf function."""
    
    def test_wprintf_returns_length(self, wchar_funcs, mock_emulator):
        """Should return format length."""
        write_wstring(mock_emulator, 0x1000, "Hello")
        result = wchar_funcs.wprintf(0x1000)
        assert result == 5


class TestWscanf:
    """Tests for wscanf function."""
    
    def test_wscanf_stub(self, wchar_funcs):
        """Should return 0 (stub)."""
        assert wchar_funcs.wscanf(0x1000) == 0


class TestFgetwc:
    """Tests for fgetwc function."""
    
    def test_fgetwc_returns_weof(self, wchar_funcs):
        """Should return WEOF."""
        assert wchar_funcs.fgetwc(0) == 0xFFFFFFFF


class TestFputwc:
    """Tests for fputwc function."""
    
    def test_fputwc_returns_char(self, wchar_funcs):
        """Should return the character."""
        assert wchar_funcs.fputwc(ord('X'), 0) == ord('X')


class TestFgetws:
    """Tests for fgetws function."""
    
    def test_fgetws_returns_null(self, wchar_funcs):
        """Should return NULL."""
        assert wchar_funcs.fgetws(0x1000, 10, 0) == 0


class TestFputws:
    """Tests for fputws function."""
    
    def test_fputws_returns_zero(self, wchar_funcs):
        """Should return 0."""
        assert wchar_funcs.fputws(0x1000, 0) == 0


class TestGetwc:
    """Tests for getwc function."""
    
    def test_getwc_returns_weof(self, wchar_funcs):
        """Should return WEOF."""
        assert wchar_funcs.getwc(0) == 0xFFFFFFFF


class TestPutwc:
    """Tests for putwc function."""
    
    def test_putwc_returns_char(self, wchar_funcs):
        """Should return the character."""
        assert wchar_funcs.putwc(ord('Y'), 0) == ord('Y')


class TestGetwchar:
    """Tests for getwchar function."""
    
    def test_getwchar_returns_weof(self, wchar_funcs):
        """Should return WEOF."""
        assert wchar_funcs.getwchar() == 0xFFFFFFFF


class TestPutwchar:
    """Tests for putwchar function."""
    
    def test_putwchar_returns_char(self, wchar_funcs):
        """Should return the character."""
        assert wchar_funcs.putwchar(ord('Z')) == ord('Z')


class TestUngetwc:
    """Tests for ungetwc function."""
    
    def test_ungetwc_returns_char(self, wchar_funcs):
        """Should return the character."""
        assert wchar_funcs.ungetwc(ord('A'), 0) == ord('A')
