"""
Comprehensive tests for android/libc/* modules.

Tests cover:
- Memory allocation (malloc, free, calloc, realloc, etc.)
- String manipulation (strlen, strcpy, strcmp, strstr, etc.)
- Memory operations (memcpy, memset, memmove, memcmp, etc.)
- Standard I/O (printf, sprintf, fopen, etc.)
- Standard library (atoi, strtol, getenv, rand, etc.)
- Math functions (sin, cos, sqrt, pow, etc.)
- POSIX threads (pthread_mutex_*, pthread_cond_*, etc.)
- Time functions (time, gettimeofday, clock_gettime, etc.)
- Wide character functions (wcslen, wcscpy, mbstowcs, etc.)
"""

import pytest
import math
import struct
from unittest.mock import Mock, MagicMock, patch


# ============================================================================
# Mock Emulator for testing libc functions
# ============================================================================

class MockMemory:
    """Mock memory implementation for testing."""
    
    def __init__(self):
        self._memory: dict[int, int] = {}  # address -> byte
        self._next_alloc = 0x10000000
    
    def read(self, addr: int, size: int) -> bytes:
        """Read bytes from memory."""
        return bytes(self._memory.get(addr + i, 0) for i in range(size))
    
    def write(self, addr: int, data: bytes) -> None:
        """Write bytes to memory."""
        for i, byte in enumerate(data):
            self._memory[addr + i] = byte
    
    def read_u8(self, addr: int) -> int:
        return self._memory.get(addr, 0)
    
    def write_u8(self, addr: int, value: int) -> None:
        self._memory[addr] = value & 0xFF
    
    def read_u16(self, addr: int) -> int:
        return struct.unpack('<H', self.read(addr, 2))[0]
    
    def write_u16(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack('<H', value & 0xFFFF))
    
    def read_u32(self, addr: int) -> int:
        return struct.unpack('<I', self.read(addr, 4))[0]
    
    def write_u32(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack('<I', value & 0xFFFFFFFF))
    
    def read_u64(self, addr: int) -> int:
        return struct.unpack('<Q', self.read(addr, 8))[0]
    
    def write_u64(self, addr: int, value: int) -> None:
        self.write(addr, struct.pack('<Q', value & 0xFFFFFFFFFFFFFFFF))
    
    def write_ptr(self, addr: int, value: int) -> None:
        self.write_u32(addr, value)
    
    def read_ptr(self, addr: int) -> int:
        return self.read_u32(addr)
    
    def read_string(self, addr: int, max_len: int = 4096) -> str:
        """Read null-terminated string."""
        result = []
        for i in range(max_len):
            byte = self._memory.get(addr + i, 0)
            if byte == 0:
                break
            result.append(chr(byte))
        return ''.join(result)
    
    def write_string(self, addr: int, s: str) -> None:
        """Write null-terminated string."""
        self.write(addr, s.encode('utf-8') + b'\x00')
    
    def allocate(self, size: int, name: str = "") -> int:
        """Allocate memory region."""
        addr = self._next_alloc
        self._next_alloc += size
        return addr


class MockEmulator:
    """Mock emulator for testing libc functions."""
    
    def __init__(self):
        self.memory = MockMemory()
        self.pointer_size = 4  # 32-bit
        self.is_64bit = False


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture
def emulator():
    """Create a mock emulator."""
    return MockEmulator()


@pytest.fixture
def libc_handler(emulator):
    """Create a LibcHandler with mock emulator."""
    from pyunidbg.android.libc.handler import LibcHandler
    return LibcHandler(emulator)


@pytest.fixture
def string_funcs(libc_handler):
    """Get StringFunctions instance."""
    return libc_handler.string


@pytest.fixture
def mem_funcs(libc_handler):
    """Get MemFunctions instance."""
    return libc_handler.mem


@pytest.fixture
def memory_funcs(libc_handler):
    """Get MemoryFunctions instance."""
    return libc_handler.memory


@pytest.fixture
def stdlib_funcs(libc_handler):
    """Get StdlibFunctions instance."""
    return libc_handler.stdlib


@pytest.fixture
def stdio_funcs(libc_handler):
    """Get StdioFunctions instance."""
    return libc_handler.stdio


@pytest.fixture
def math_funcs(libc_handler):
    """Get MathFunctions instance."""
    return libc_handler.math


@pytest.fixture
def pthread_funcs(libc_handler):
    """Get PthreadFunctions instance."""
    return libc_handler.pthread


@pytest.fixture
def time_funcs(libc_handler):
    """Get TimeFunctions instance."""
    return libc_handler.time


@pytest.fixture
def wchar_funcs(libc_handler):
    """Get WcharFunctions instance."""
    return libc_handler.wchar


# ============================================================================
# LibcHandler Tests
# ============================================================================

class TestLibcHandler:
    """Tests for the main LibcHandler class."""
    
    def test_handler_initialization(self, libc_handler):
        """Test LibcHandler initializes all modules."""
        assert libc_handler.memory is not None
        assert libc_handler.string is not None
        assert libc_handler.mem is not None
        assert libc_handler.stdio is not None
        assert libc_handler.stdlib is not None
        assert libc_handler.math is not None
        assert libc_handler.pthread is not None
        assert libc_handler.time is not None
        assert libc_handler.wchar is not None
    
    def test_get_function(self, libc_handler):
        """Test getting function by name."""
        malloc_func = libc_handler.get_function("malloc")
        assert malloc_func is not None
        assert callable(malloc_func)
    
    def test_get_function_unknown(self, libc_handler):
        """Test getting unknown function returns None."""
        result = libc_handler.get_function("unknown_function_xyz")
        assert result is None
    
    def test_has_function(self, libc_handler):
        """Test checking if function exists."""
        assert libc_handler.has_function("malloc")
        assert libc_handler.has_function("strlen")
        assert libc_handler.has_function("printf")
        assert not libc_handler.has_function("nonexistent")
    
    def test_list_functions(self, libc_handler):
        """Test listing all available functions."""
        functions = libc_handler.list_functions()
        assert len(functions) > 100  # We have 300+ functions
        assert "malloc" in functions
        assert "free" in functions
        assert "strlen" in functions


# ============================================================================
# String Functions Tests
# ============================================================================

class TestStringFunctions:
    """Tests for string manipulation functions."""
    
    def test_strlen(self, string_funcs, emulator):
        """Test strlen."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "Hello, World!")
        
        assert string_funcs.strlen(addr) == 13
    
    def test_strlen_empty(self, string_funcs, emulator):
        """Test strlen with empty string."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "")
        
        assert string_funcs.strlen(addr) == 0
    
    def test_strlen_null(self, string_funcs):
        """Test strlen with NULL pointer."""
        assert string_funcs.strlen(0) == 0
    
    def test_strnlen(self, string_funcs, emulator):
        """Test strnlen."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "Hello, World!")
        
        assert string_funcs.strnlen(addr, 5) == 5
        assert string_funcs.strnlen(addr, 100) == 13
    
    def test_strcpy(self, string_funcs, emulator):
        """Test strcpy."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        emulator.memory.write_string(src, "Hello")
        
        result = string_funcs.strcpy(dest, src)
        
        assert result == dest
        assert emulator.memory.read_string(dest) == "Hello"
    
    def test_strncpy(self, string_funcs, emulator):
        """Test strncpy."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        emulator.memory.write_string(src, "Hello, World!")
        
        string_funcs.strncpy(dest, src, 5)
        
        # strncpy doesn't null-terminate if src is longer than n
        data = emulator.memory.read(dest, 5)
        assert data == b"Hello"
    
    def test_strncpy_padding(self, string_funcs, emulator):
        """Test strncpy pads with nulls."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        emulator.memory.write_string(src, "Hi")
        
        string_funcs.strncpy(dest, src, 10)
        
        data = emulator.memory.read(dest, 10)
        assert data == b"Hi\x00\x00\x00\x00\x00\x00\x00\x00"
    
    def test_strcat(self, string_funcs, emulator):
        """Test strcat."""
        dest = emulator.memory.allocate(100)
        src = emulator.memory.allocate(100)
        emulator.memory.write_string(dest, "Hello, ")
        emulator.memory.write_string(src, "World!")
        
        result = string_funcs.strcat(dest, src)
        
        assert result == dest
        assert emulator.memory.read_string(dest) == "Hello, World!"
    
    def test_strncat(self, string_funcs, emulator):
        """Test strncat."""
        dest = emulator.memory.allocate(100)
        src = emulator.memory.allocate(100)
        emulator.memory.write_string(dest, "Hello, ")
        emulator.memory.write_string(src, "World!")
        
        string_funcs.strncat(dest, src, 3)
        
        assert emulator.memory.read_string(dest) == "Hello, Wor"
    
    def test_strcmp(self, string_funcs, emulator):
        """Test strcmp."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        emulator.memory.write_string(s1, "abc")
        emulator.memory.write_string(s2, "abc")
        assert string_funcs.strcmp(s1, s2) == 0
        
        emulator.memory.write_string(s1, "abc")
        emulator.memory.write_string(s2, "abd")
        assert string_funcs.strcmp(s1, s2) < 0
        
        emulator.memory.write_string(s1, "abd")
        emulator.memory.write_string(s2, "abc")
        assert string_funcs.strcmp(s1, s2) > 0
    
    def test_strncmp(self, string_funcs, emulator):
        """Test strncmp."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        emulator.memory.write_string(s1, "abcdef")
        emulator.memory.write_string(s2, "abcxyz")
        
        assert string_funcs.strncmp(s1, s2, 3) == 0
        assert string_funcs.strncmp(s1, s2, 4) != 0
    
    def test_strcasecmp(self, string_funcs, emulator):
        """Test strcasecmp (case-insensitive compare)."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        emulator.memory.write_string(s1, "Hello")
        emulator.memory.write_string(s2, "HELLO")
        
        assert string_funcs.strcasecmp(s1, s2) == 0
    
    def test_strchr(self, string_funcs, emulator):
        """Test strchr."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "Hello, World!")
        
        result = string_funcs.strchr(addr, ord(','))
        assert result == addr + 5
        
        result = string_funcs.strchr(addr, ord('x'))
        assert result == 0
    
    def test_strrchr(self, string_funcs, emulator):
        """Test strrchr (find last occurrence)."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "Hello, World!")
        
        result = string_funcs.strrchr(addr, ord('o'))
        assert result == addr + 8  # Last 'o' is in "World"
    
    def test_strstr(self, string_funcs, emulator):
        """Test strstr."""
        haystack = emulator.memory.allocate(100)
        needle = emulator.memory.allocate(100)
        
        emulator.memory.write_string(haystack, "Hello, World!")
        emulator.memory.write_string(needle, "World")
        
        result = string_funcs.strstr(haystack, needle)
        assert result == haystack + 7
    
    def test_strstr_not_found(self, string_funcs, emulator):
        """Test strstr when needle not found."""
        haystack = emulator.memory.allocate(100)
        needle = emulator.memory.allocate(100)
        
        emulator.memory.write_string(haystack, "Hello")
        emulator.memory.write_string(needle, "xyz")
        
        result = string_funcs.strstr(haystack, needle)
        assert result == 0
    
    def test_strdup(self, string_funcs, emulator):
        """Test strdup."""
        src = emulator.memory.allocate(100)
        emulator.memory.write_string(src, "Hello")
        
        result = string_funcs.strdup(src)
        
        assert result != 0
        assert result != src
        assert emulator.memory.read_string(result) == "Hello"
    
    def test_strtok(self, string_funcs, emulator):
        """Test strtok."""
        addr = emulator.memory.allocate(100)
        delim = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "one,two,three")
        emulator.memory.write_string(delim, ",")
        
        # First call
        tok1 = string_funcs.strtok(addr, delim)
        assert emulator.memory.read_string(tok1) == "one"
        
        # Subsequent calls with NULL
        tok2 = string_funcs.strtok(0, delim)
        assert emulator.memory.read_string(tok2) == "two"
        
        tok3 = string_funcs.strtok(0, delim)
        assert emulator.memory.read_string(tok3) == "three"
    
    def test_strspn(self, string_funcs, emulator):
        """Test strspn."""
        s = emulator.memory.allocate(100)
        accept = emulator.memory.allocate(100)
        
        emulator.memory.write_string(s, "123abc456")
        emulator.memory.write_string(accept, "0123456789")
        
        result = string_funcs.strspn(s, accept)
        assert result == 3  # "123" are all digits
    
    def test_strcspn(self, string_funcs, emulator):
        """Test strcspn."""
        s = emulator.memory.allocate(100)
        reject = emulator.memory.allocate(100)
        
        emulator.memory.write_string(s, "abc123def")
        emulator.memory.write_string(reject, "0123456789")
        
        result = string_funcs.strcspn(s, reject)
        assert result == 3  # "abc" before first digit
    
    def test_strerror(self, string_funcs, emulator):
        """Test strerror."""
        result = string_funcs.strerror(2)  # ENOENT
        assert result != 0
        assert "No such file" in emulator.memory.read_string(result)


# ============================================================================
# Memory Operation Tests (mem.py)
# ============================================================================

class TestMemFunctions:
    """Tests for memory manipulation functions."""
    
    def test_memcpy(self, mem_funcs, emulator):
        """Test memcpy."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        emulator.memory.write(src, b"Hello, World!")
        result = mem_funcs.memcpy(dest, src, 13)
        
        assert result == dest
        assert emulator.memory.read(dest, 13) == b"Hello, World!"
    
    def test_memcpy_zero_length(self, mem_funcs, emulator):
        """Test memcpy with zero length."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        result = mem_funcs.memcpy(dest, src, 0)
        assert result == dest
    
    def test_mempcpy(self, mem_funcs, emulator):
        """Test mempcpy (returns end of dest)."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        emulator.memory.write(src, b"Hello")
        result = mem_funcs.mempcpy(dest, src, 5)
        
        assert result == dest + 5
    
    def test_memmove(self, mem_funcs, emulator):
        """Test memmove (handles overlap)."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write(addr, b"Hello, World!")
        
        # Overlapping move
        mem_funcs.memmove(addr + 2, addr, 5)
        
        # Should correctly handle overlap
        data = emulator.memory.read(addr, 7)
        assert data == b"HeHello"
    
    def test_memset(self, mem_funcs, emulator):
        """Test memset."""
        addr = emulator.memory.allocate(100)
        
        mem_funcs.memset(addr, 0x41, 10)
        
        assert emulator.memory.read(addr, 10) == b"AAAAAAAAAA"
    
    def test_memset_zero(self, mem_funcs, emulator):
        """Test memset with zero."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write(addr, b"Hello")
        
        mem_funcs.memset(addr, 0, 5)
        
        assert emulator.memory.read(addr, 5) == b"\x00\x00\x00\x00\x00"
    
    def test_memcmp_equal(self, mem_funcs, emulator):
        """Test memcmp with equal data."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        emulator.memory.write(s1, b"Hello")
        emulator.memory.write(s2, b"Hello")
        
        assert mem_funcs.memcmp(s1, s2, 5) == 0
    
    def test_memcmp_less(self, mem_funcs, emulator):
        """Test memcmp when first is less."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        emulator.memory.write(s1, b"abc")
        emulator.memory.write(s2, b"abd")
        
        assert mem_funcs.memcmp(s1, s2, 3) < 0
    
    def test_memcmp_greater(self, mem_funcs, emulator):
        """Test memcmp when first is greater."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        emulator.memory.write(s1, b"abd")
        emulator.memory.write(s2, b"abc")
        
        assert mem_funcs.memcmp(s1, s2, 3) > 0
    
    def test_memchr(self, mem_funcs, emulator):
        """Test memchr."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write(addr, b"Hello, World!")
        
        result = mem_funcs.memchr(addr, ord(','), 13)
        assert result == addr + 5
    
    def test_memchr_not_found(self, mem_funcs, emulator):
        """Test memchr when not found."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write(addr, b"Hello")
        
        result = mem_funcs.memchr(addr, ord('x'), 5)
        assert result == 0
    
    def test_memrchr(self, mem_funcs, emulator):
        """Test memrchr (reverse search)."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write(addr, b"Hello, World!")
        
        result = mem_funcs.memrchr(addr, ord('o'), 13)
        assert result == addr + 8  # Last 'o'
    
    def test_bzero(self, mem_funcs, emulator):
        """Test bzero (BSD legacy)."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write(addr, b"Hello, World!")
        
        mem_funcs.bzero(addr, 5)
        
        assert emulator.memory.read(addr, 5) == b"\x00\x00\x00\x00\x00"
    
    def test_bcopy(self, mem_funcs, emulator):
        """Test bcopy (BSD legacy, note src/dest order)."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        emulator.memory.write(src, b"Hello")
        mem_funcs.bcopy(src, dest, 5)
        
        assert emulator.memory.read(dest, 5) == b"Hello"


# ============================================================================
# Memory Allocation Tests (memory.py)
# ============================================================================

class TestMemoryFunctions:
    """Tests for memory allocation functions."""
    
    def test_malloc(self, memory_funcs):
        """Test malloc."""
        ptr = memory_funcs.malloc(100)
        
        assert ptr != 0
        assert ptr in memory_funcs._allocations
    
    def test_malloc_zero(self, memory_funcs):
        """Test malloc with zero size."""
        ptr = memory_funcs.malloc(0)
        assert ptr == 0
    
    def test_free(self, memory_funcs):
        """Test free."""
        ptr = memory_funcs.malloc(100)
        assert ptr in memory_funcs._allocations
        
        memory_funcs.free(ptr)
        assert ptr not in memory_funcs._allocations
    
    def test_free_null(self, memory_funcs):
        """Test free with NULL (should be safe)."""
        memory_funcs.free(0)  # Should not raise
    
    def test_calloc(self, memory_funcs, emulator):
        """Test calloc (allocates zeroed memory)."""
        ptr = memory_funcs.calloc(10, 4)
        
        assert ptr != 0
        # Memory should be zeroed
        data = emulator.memory.read(ptr, 40)
        assert data == b'\x00' * 40
    
    def test_realloc_grow(self, memory_funcs, emulator):
        """Test realloc to grow."""
        ptr1 = memory_funcs.malloc(10)
        emulator.memory.write(ptr1, b"Hello")
        
        ptr2 = memory_funcs.realloc(ptr1, 100)
        
        assert ptr2 != 0
        assert emulator.memory.read(ptr2, 5) == b"Hello"
    
    def test_realloc_null(self, memory_funcs):
        """Test realloc with NULL (same as malloc)."""
        ptr = memory_funcs.realloc(0, 100)
        assert ptr != 0
    
    def test_realloc_zero(self, memory_funcs):
        """Test realloc with zero size (same as free)."""
        ptr = memory_funcs.malloc(100)
        result = memory_funcs.realloc(ptr, 0)
        assert result == 0
    
    def test_memalign(self, memory_funcs):
        """Test memalign."""
        ptr = memory_funcs.memalign(16, 100)
        
        assert ptr != 0
        assert ptr % 16 == 0  # Should be aligned
    
    def test_aligned_alloc(self, memory_funcs):
        """Test aligned_alloc."""
        ptr = memory_funcs.aligned_alloc(32, 128)
        
        assert ptr != 0
        assert ptr % 32 == 0
    
    def test_posix_memalign(self, memory_funcs, emulator):
        """Test posix_memalign."""
        memptr = emulator.memory.allocate(8)
        
        result = memory_funcs.posix_memalign(memptr, 64, 100)
        
        assert result == 0  # Success
        ptr = emulator.memory.read_ptr(memptr)
        assert ptr % 64 == 0
    
    def test_malloc_usable_size(self, memory_funcs):
        """Test malloc_usable_size."""
        ptr = memory_funcs.malloc(100)
        
        size = memory_funcs.malloc_usable_size(ptr)
        assert size >= 100
    
    def test_allocation_statistics(self, memory_funcs):
        """Test allocation statistics tracking."""
        initial_count = memory_funcs._alloc_count
        
        ptr1 = memory_funcs.malloc(100)
        ptr2 = memory_funcs.malloc(200)
        
        assert memory_funcs._alloc_count == initial_count + 2
        
        memory_funcs.free(ptr1)
        assert memory_funcs._free_count >= 1


# ============================================================================
# Standard Library Tests (stdlib.py)
# ============================================================================

class TestStdlibFunctions:
    """Tests for standard library functions."""
    
    def test_atoi(self, stdlib_funcs, emulator):
        """Test atoi."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "12345")
        assert stdlib_funcs.atoi(addr) == 12345
        
        emulator.memory.write_string(addr, "-42")
        assert stdlib_funcs.atoi(addr) == -42
        
        emulator.memory.write_string(addr, "  123abc")
        assert stdlib_funcs.atoi(addr) == 123
    
    def test_atoi_invalid(self, stdlib_funcs, emulator):
        """Test atoi with invalid input."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "abc")
        assert stdlib_funcs.atoi(addr) == 0
    
    def test_atol(self, stdlib_funcs, emulator):
        """Test atol."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "123456789")
        
        assert stdlib_funcs.atol(addr) == 123456789
    
    def test_atof(self, stdlib_funcs, emulator):
        """Test atof."""
        addr = emulator.memory.allocate(100)
        emulator.memory.write_string(addr, "3.14159")
        
        result = stdlib_funcs.atof(addr)
        assert abs(result - 3.14159) < 0.00001
    
    def test_strtol_decimal(self, stdlib_funcs, emulator):
        """Test strtol with decimal."""
        addr = emulator.memory.allocate(100)
        endptr = emulator.memory.allocate(8)
        
        emulator.memory.write_string(addr, "123abc")
        result = stdlib_funcs.strtol(addr, endptr, 10)
        
        assert result == 123
    
    def test_strtol_hex(self, stdlib_funcs, emulator):
        """Test strtol with hex."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "0xFF")
        result = stdlib_funcs.strtol(addr, 0, 0)  # Auto-detect base
        
        assert result == 255
    
    def test_strtol_octal(self, stdlib_funcs, emulator):
        """Test strtol with octal."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "0777")
        result = stdlib_funcs.strtol(addr, 0, 0)
        
        assert result == 511  # 0o777
    
    def test_strtol_negative(self, stdlib_funcs, emulator):
        """Test strtol with negative number."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "-100")
        result = stdlib_funcs.strtol(addr, 0, 10)
        
        assert result == -100
    
    def test_strtoul(self, stdlib_funcs, emulator):
        """Test strtoul (unsigned)."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "4294967295")
        result = stdlib_funcs.strtoul(addr, 0, 10)
        
        assert result == 0xFFFFFFFF
    
    def test_strtod(self, stdlib_funcs, emulator):
        """Test strtod."""
        addr = emulator.memory.allocate(100)
        
        emulator.memory.write_string(addr, "3.14159e2")
        result = stdlib_funcs.strtod(addr, 0)
        
        assert abs(result - 314.159) < 0.001
    
    def test_abs(self, stdlib_funcs):
        """Test abs."""
        assert stdlib_funcs.abs(5) == 5
        assert stdlib_funcs.abs(-5) == 5
        assert stdlib_funcs.abs(0) == 0
    
    def test_labs(self, stdlib_funcs):
        """Test labs."""
        assert stdlib_funcs.labs(-1000000) == 1000000
    
    def test_div(self, stdlib_funcs, emulator):
        """Test div returns quotient and remainder."""
        # div returns a tuple (quot, rem)
        quot, rem = stdlib_funcs.div(17, 5)
        assert quot == 3
        assert rem == 2
    
    def test_rand_and_srand(self, stdlib_funcs):
        """Test rand and srand."""
        stdlib_funcs.srand(42)
        r1 = stdlib_funcs.rand()
        r2 = stdlib_funcs.rand()
        
        # Reset seed
        stdlib_funcs.srand(42)
        r3 = stdlib_funcs.rand()
        
        assert r1 == r3  # Same seed produces same sequence
        assert r1 != r2  # Consecutive calls differ
    
    def test_rand_range(self, stdlib_funcs):
        """Test rand returns values in valid range."""
        stdlib_funcs.srand(1)
        for _ in range(100):
            r = stdlib_funcs.rand()
            assert 0 <= r <= 0x7FFFFFFF
    
    def test_getenv(self, stdlib_funcs, emulator):
        """Test getenv."""
        name = emulator.memory.allocate(100)
        
        emulator.memory.write_string(name, "HOME")
        result = stdlib_funcs.getenv(name)
        
        assert result != 0
        value = emulator.memory.read_string(result)
        assert "/data" in value
    
    def test_getenv_not_found(self, stdlib_funcs, emulator):
        """Test getenv with unknown variable."""
        name = emulator.memory.allocate(100)
        emulator.memory.write_string(name, "NONEXISTENT_VAR_XYZ")
        
        result = stdlib_funcs.getenv(name)
        assert result == 0
    
    def test_setenv(self, stdlib_funcs, emulator):
        """Test setenv."""
        name = emulator.memory.allocate(100)
        value = emulator.memory.allocate(100)
        
        emulator.memory.write_string(name, "MY_VAR")
        emulator.memory.write_string(value, "my_value")
        
        result = stdlib_funcs.setenv(name, value, 1)
        assert result == 0
        
        # Verify it was set
        get_result = stdlib_funcs.getenv(name)
        assert emulator.memory.read_string(get_result) == "my_value"
    
    def test_unsetenv(self, stdlib_funcs, emulator):
        """Test unsetenv."""
        name = emulator.memory.allocate(100)
        value = emulator.memory.allocate(100)
        
        emulator.memory.write_string(name, "TEMP_VAR")
        emulator.memory.write_string(value, "temp")
        
        stdlib_funcs.setenv(name, value, 1)
        stdlib_funcs.unsetenv(name)
        
        result = stdlib_funcs.getenv(name)
        assert result == 0


# ============================================================================
# Math Functions Tests
# ============================================================================

class TestMathFunctions:
    """Tests for math functions."""
    
    def test_sin(self, math_funcs):
        """Test sin."""
        assert abs(math_funcs.sin(0)) < 1e-10
        assert abs(math_funcs.sin(math.pi / 2) - 1) < 1e-10
        assert abs(math_funcs.sin(math.pi)) < 1e-10
    
    def test_cos(self, math_funcs):
        """Test cos."""
        assert abs(math_funcs.cos(0) - 1) < 1e-10
        assert abs(math_funcs.cos(math.pi / 2)) < 1e-10
        assert abs(math_funcs.cos(math.pi) + 1) < 1e-10
    
    def test_tan(self, math_funcs):
        """Test tan."""
        assert abs(math_funcs.tan(0)) < 1e-10
        assert abs(math_funcs.tan(math.pi / 4) - 1) < 1e-10
    
    def test_asin(self, math_funcs):
        """Test asin."""
        assert abs(math_funcs.asin(0)) < 1e-10
        assert abs(math_funcs.asin(1) - math.pi / 2) < 1e-10
    
    def test_asin_out_of_range(self, math_funcs):
        """Test asin with out of range value."""
        result = math_funcs.asin(2.0)
        assert math.isnan(result)
    
    def test_acos(self, math_funcs):
        """Test acos."""
        assert abs(math_funcs.acos(1)) < 1e-10
        assert abs(math_funcs.acos(0) - math.pi / 2) < 1e-10
    
    def test_atan(self, math_funcs):
        """Test atan."""
        assert abs(math_funcs.atan(0)) < 1e-10
        assert abs(math_funcs.atan(1) - math.pi / 4) < 1e-10
    
    def test_atan2(self, math_funcs):
        """Test atan2."""
        assert abs(math_funcs.atan2(1, 1) - math.pi / 4) < 1e-10
        assert abs(math_funcs.atan2(0, 1)) < 1e-10
    
    def test_sinh(self, math_funcs):
        """Test sinh."""
        assert abs(math_funcs.sinh(0)) < 1e-10
        assert abs(math_funcs.sinh(1) - math.sinh(1)) < 1e-10
    
    def test_cosh(self, math_funcs):
        """Test cosh."""
        assert abs(math_funcs.cosh(0) - 1) < 1e-10
    
    def test_tanh(self, math_funcs):
        """Test tanh."""
        assert abs(math_funcs.tanh(0)) < 1e-10
        # tanh approaches 1 as x -> infinity
        assert math_funcs.tanh(10) > 0.99
    
    def test_exp(self, math_funcs):
        """Test exp."""
        assert abs(math_funcs.exp(0) - 1) < 1e-10
        assert abs(math_funcs.exp(1) - math.e) < 1e-10
    
    def test_exp2(self, math_funcs):
        """Test exp2."""
        assert abs(math_funcs.exp2(0) - 1) < 1e-10
        assert abs(math_funcs.exp2(3) - 8) < 1e-10
    
    def test_log(self, math_funcs):
        """Test log (natural log)."""
        assert abs(math_funcs.log(1)) < 1e-10
        assert abs(math_funcs.log(math.e) - 1) < 1e-10
    
    def test_log10(self, math_funcs):
        """Test log10."""
        assert abs(math_funcs.log10(1)) < 1e-10
        assert abs(math_funcs.log10(100) - 2) < 1e-10
    
    def test_log2(self, math_funcs):
        """Test log2."""
        assert abs(math_funcs.log2(1)) < 1e-10
        assert abs(math_funcs.log2(8) - 3) < 1e-10
    
    def test_pow(self, math_funcs):
        """Test pow."""
        assert abs(math_funcs.pow(2, 3) - 8) < 1e-10
        assert abs(math_funcs.pow(2, 0.5) - math.sqrt(2)) < 1e-10
    
    def test_sqrt(self, math_funcs):
        """Test sqrt."""
        assert abs(math_funcs.sqrt(4) - 2) < 1e-10
        assert abs(math_funcs.sqrt(2) - math.sqrt(2)) < 1e-10
    
    def test_cbrt(self, math_funcs):
        """Test cbrt (cube root)."""
        assert abs(math_funcs.cbrt(8) - 2) < 1e-10
        assert abs(math_funcs.cbrt(-8) + 2) < 1e-10
    
    def test_hypot(self, math_funcs):
        """Test hypot."""
        assert abs(math_funcs.hypot(3, 4) - 5) < 1e-10
    
    def test_ceil(self, math_funcs):
        """Test ceil."""
        assert math_funcs.ceil(2.3) == 3
        assert math_funcs.ceil(-2.3) == -2
        assert math_funcs.ceil(2.0) == 2
    
    def test_floor(self, math_funcs):
        """Test floor."""
        assert math_funcs.floor(2.7) == 2
        assert math_funcs.floor(-2.7) == -3
        assert math_funcs.floor(2.0) == 2
    
    def test_trunc(self, math_funcs):
        """Test trunc."""
        assert math_funcs.trunc(2.7) == 2
        assert math_funcs.trunc(-2.7) == -2
    
    def test_round(self, math_funcs):
        """Test round."""
        assert math_funcs.round(2.3) == 2
        assert math_funcs.round(2.7) == 3
        assert math_funcs.round(2.5) == 2  # Round half to even
    
    def test_fabs(self, math_funcs):
        """Test fabs."""
        assert math_funcs.fabs(3.14) == 3.14
        assert math_funcs.fabs(-3.14) == 3.14
    
    def test_fmod(self, math_funcs):
        """Test fmod."""
        assert abs(math_funcs.fmod(5.3, 2) - 1.3) < 1e-10
    
    def test_fmax(self, math_funcs):
        """Test fmax."""
        assert math_funcs.fmax(2.0, 3.0) == 3.0
        assert math_funcs.fmax(-1.0, -2.0) == -1.0
    
    def test_fmin(self, math_funcs):
        """Test fmin."""
        assert math_funcs.fmin(2.0, 3.0) == 2.0
        assert math_funcs.fmin(-1.0, -2.0) == -2.0
    
    def test_copysign(self, math_funcs):
        """Test copysign."""
        assert math_funcs.copysign(3.0, -1.0) == -3.0
        assert math_funcs.copysign(-3.0, 1.0) == 3.0
    
    def test_isnan(self, math_funcs):
        """Test isnan."""
        assert math_funcs.isnan(float('nan')) == 1
        assert math_funcs.isnan(1.0) == 0
    
    def test_isinf(self, math_funcs):
        """Test isinf."""
        assert math_funcs.isinf(float('inf')) == 1
        assert math_funcs.isinf(float('-inf')) == 1
        assert math_funcs.isinf(1.0) == 0
    
    def test_isfinite(self, math_funcs):
        """Test isfinite."""
        assert math_funcs.isfinite(1.0) == 1
        assert math_funcs.isfinite(float('inf')) == 0
        assert math_funcs.isfinite(float('nan')) == 0


# ============================================================================
# Pthread Functions Tests
# ============================================================================

class TestPthreadFunctions:
    """Tests for POSIX thread functions."""
    
    def test_mutex_init(self, pthread_funcs, emulator):
        """Test pthread_mutex_init."""
        mutex = emulator.memory.allocate(64)
        attr = 0
        
        result = pthread_funcs.pthread_mutex_init(mutex, attr)
        
        assert result == 0
        assert mutex in pthread_funcs._mutexes
    
    def test_mutex_lock_unlock(self, pthread_funcs, emulator):
        """Test pthread_mutex_lock and unlock."""
        mutex = emulator.memory.allocate(64)
        pthread_funcs.pthread_mutex_init(mutex, 0)
        
        # Lock
        result = pthread_funcs.pthread_mutex_lock(mutex)
        assert result == 0
        assert pthread_funcs._mutexes[mutex].lock_count == 1
        
        # Unlock
        result = pthread_funcs.pthread_mutex_unlock(mutex)
        assert result == 0
        assert pthread_funcs._mutexes[mutex].lock_count == 0
    
    def test_mutex_trylock(self, pthread_funcs, emulator):
        """Test pthread_mutex_trylock."""
        mutex = emulator.memory.allocate(64)
        pthread_funcs.pthread_mutex_init(mutex, 0)
        
        # Should succeed on unlocked mutex
        result = pthread_funcs.pthread_mutex_trylock(mutex)
        assert result == 0
    
    def test_mutex_destroy(self, pthread_funcs, emulator):
        """Test pthread_mutex_destroy."""
        mutex = emulator.memory.allocate(64)
        pthread_funcs.pthread_mutex_init(mutex, 0)
        
        result = pthread_funcs.pthread_mutex_destroy(mutex)
        
        assert result == 0
        assert mutex not in pthread_funcs._mutexes
    
    def test_cond_init(self, pthread_funcs, emulator):
        """Test pthread_cond_init."""
        cond = emulator.memory.allocate(64)
        
        result = pthread_funcs.pthread_cond_init(cond, 0)
        
        assert result == 0
        assert cond in pthread_funcs._conditions
    
    def test_cond_signal(self, pthread_funcs, emulator):
        """Test pthread_cond_signal."""
        cond = emulator.memory.allocate(64)
        pthread_funcs.pthread_cond_init(cond, 0)
        
        result = pthread_funcs.pthread_cond_signal(cond)
        assert result == 0
    
    def test_cond_broadcast(self, pthread_funcs, emulator):
        """Test pthread_cond_broadcast."""
        cond = emulator.memory.allocate(64)
        pthread_funcs.pthread_cond_init(cond, 0)
        
        result = pthread_funcs.pthread_cond_broadcast(cond)
        assert result == 0
    
    def test_cond_destroy(self, pthread_funcs, emulator):
        """Test pthread_cond_destroy."""
        cond = emulator.memory.allocate(64)
        pthread_funcs.pthread_cond_init(cond, 0)
        
        result = pthread_funcs.pthread_cond_destroy(cond)
        
        assert result == 0
        assert cond not in pthread_funcs._conditions
    
    def test_rwlock_init(self, pthread_funcs, emulator):
        """Test pthread_rwlock_init."""
        rwlock = emulator.memory.allocate(64)
        
        result = pthread_funcs.pthread_rwlock_init(rwlock, 0)
        
        assert result == 0
        assert rwlock in pthread_funcs._rwlocks
    
    def test_rwlock_rdlock(self, pthread_funcs, emulator):
        """Test pthread_rwlock_rdlock."""
        rwlock = emulator.memory.allocate(64)
        pthread_funcs.pthread_rwlock_init(rwlock, 0)
        
        result = pthread_funcs.pthread_rwlock_rdlock(rwlock)
        assert result == 0
        assert pthread_funcs._rwlocks[rwlock].readers == 1
    
    def test_rwlock_wrlock(self, pthread_funcs, emulator):
        """Test pthread_rwlock_wrlock."""
        rwlock = emulator.memory.allocate(64)
        pthread_funcs.pthread_rwlock_init(rwlock, 0)
        
        result = pthread_funcs.pthread_rwlock_wrlock(rwlock)
        assert result == 0
        assert pthread_funcs._rwlocks[rwlock].writer != 0
    
    def test_rwlock_unlock(self, pthread_funcs, emulator):
        """Test pthread_rwlock_unlock."""
        rwlock = emulator.memory.allocate(64)
        pthread_funcs.pthread_rwlock_init(rwlock, 0)
        
        pthread_funcs.pthread_rwlock_rdlock(rwlock)
        result = pthread_funcs.pthread_rwlock_unlock(rwlock)
        
        assert result == 0
        assert pthread_funcs._rwlocks[rwlock].readers == 0
    
    def test_pthread_self(self, pthread_funcs):
        """Test pthread_self."""
        result = pthread_funcs.pthread_self()
        assert result == 1  # Main thread
    
    def test_pthread_equal(self, pthread_funcs):
        """Test pthread_equal."""
        assert pthread_funcs.pthread_equal(1, 1) == 1
        assert pthread_funcs.pthread_equal(1, 2) == 0
    
    def test_pthread_key_create(self, pthread_funcs, emulator):
        """Test pthread_key_create."""
        key_ptr = emulator.memory.allocate(8)
        
        result = pthread_funcs.pthread_key_create(key_ptr, 0)
        
        assert result == 0
        key = emulator.memory.read_u32(key_ptr)
        assert key in pthread_funcs._keys
    
    def test_pthread_getspecific_setspecific(self, pthread_funcs, emulator):
        """Test pthread_getspecific and pthread_setspecific."""
        key_ptr = emulator.memory.allocate(8)
        pthread_funcs.pthread_key_create(key_ptr, 0)
        key = emulator.memory.read_u32(key_ptr)
        
        # Set value
        result = pthread_funcs.pthread_setspecific(key, 0x12345678)
        assert result == 0
        
        # Get value
        value = pthread_funcs.pthread_getspecific(key)
        assert value == 0x12345678
    
    def test_pthread_once(self, pthread_funcs, emulator):
        """Test pthread_once ensures init only happens once."""
        once_control = emulator.memory.allocate(8)
        emulator.memory.write_u32(once_control, 0)  # PTHREAD_ONCE_INIT
        
        # pthread_once takes an address (init_routine), not a callable
        # In actual usage, the emulator would call that address
        # Here we just verify the once semantics work
        init_routine_addr = 0x12345678
        
        # First call should mark as done
        result1 = pthread_funcs.pthread_once(once_control, init_routine_addr)
        assert result1 == 0  # SUCCESS
        
        # Second call should also succeed but not re-execute
        result2 = pthread_funcs.pthread_once(once_control, init_routine_addr)
        assert result2 == 0  # SUCCESS


# ============================================================================
# Time Functions Tests
# ============================================================================

class TestTimeFunctions:
    """Tests for time and date functions."""
    
    def test_time(self, time_funcs, emulator):
        """Test time()."""
        import time as pytime
        
        result = time_funcs.time(0)
        
        # Should be close to current time
        assert abs(result - int(pytime.time())) < 2
    
    def test_time_with_ptr(self, time_funcs, emulator):
        """Test time() with pointer."""
        tloc = emulator.memory.allocate(8)
        
        result = time_funcs.time(tloc)
        stored = emulator.memory.read_u32(tloc)
        
        assert result == stored
    
    def test_difftime(self, time_funcs):
        """Test difftime."""
        result = time_funcs.difftime(100, 50)
        assert result == 50.0
        
        result = time_funcs.difftime(50, 100)
        assert result == -50.0
    
    def test_gettimeofday(self, time_funcs, emulator):
        """Test gettimeofday."""
        tv = emulator.memory.allocate(16)
        
        result = time_funcs.gettimeofday(tv, 0)
        
        assert result == 0
        sec = emulator.memory.read_u32(tv)
        usec = emulator.memory.read_u32(tv + 4)
        
        assert sec > 0
        assert 0 <= usec < 1000000
    
    def test_clock_gettime_realtime(self, time_funcs, emulator):
        """Test clock_gettime with CLOCK_REALTIME."""
        tp = emulator.memory.allocate(16)
        
        result = time_funcs.clock_gettime(0, tp)  # CLOCK_REALTIME
        
        assert result == 0
        sec = emulator.memory.read_u32(tp)
        nsec = emulator.memory.read_u32(tp + 4)
        
        assert sec > 0
        assert 0 <= nsec < 1000000000
    
    def test_clock_gettime_monotonic(self, time_funcs, emulator):
        """Test clock_gettime with CLOCK_MONOTONIC."""
        tp = emulator.memory.allocate(16)
        
        result = time_funcs.clock_gettime(1, tp)  # CLOCK_MONOTONIC
        
        assert result == 0
    
    def test_clock_getres(self, time_funcs, emulator):
        """Test clock_getres."""
        res = emulator.memory.allocate(16)
        
        result = time_funcs.clock_getres(0, res)
        
        assert result == 0
        # Resolution should be reasonable (at least nanosecond granularity)
        nsec = emulator.memory.read_u32(res + 4)
        assert nsec > 0
    
    def test_gmtime(self, time_funcs, emulator):
        """Test gmtime."""
        import time as pytime
        
        # Use a known timestamp: 2024-01-15 12:30:45 UTC
        timestamp = 1705321845
        timer = emulator.memory.allocate(8)
        emulator.memory.write_u32(timer, timestamp)
        
        result = time_funcs.gmtime(timer)
        
        assert result != 0
    
    def test_localtime(self, time_funcs, emulator):
        """Test localtime."""
        import time as pytime
        
        timer = emulator.memory.allocate(8)
        emulator.memory.write_u32(timer, int(pytime.time()))
        
        result = time_funcs.localtime(timer)
        
        assert result != 0
    
    def test_mktime(self, time_funcs, emulator):
        """Test mktime."""
        tm = emulator.memory.allocate(64)
        
        # Set up a tm structure for 2024-01-15 12:30:45
        emulator.memory.write_u32(tm + 0, 45)   # tm_sec
        emulator.memory.write_u32(tm + 4, 30)   # tm_min
        emulator.memory.write_u32(tm + 8, 12)   # tm_hour
        emulator.memory.write_u32(tm + 12, 15)  # tm_mday
        emulator.memory.write_u32(tm + 16, 0)   # tm_mon (0-based)
        emulator.memory.write_u32(tm + 20, 124) # tm_year (years since 1900)
        
        result = time_funcs.mktime(tm)
        
        assert result > 0
    
    def test_strftime(self, time_funcs, emulator):
        """Test strftime."""
        buf = emulator.memory.allocate(100)
        fmt = emulator.memory.allocate(100)
        tm = emulator.memory.allocate(64)
        
        # Set up format
        emulator.memory.write_string(fmt, "%Y-%m-%d")
        
        # Set up tm for 2024-01-15
        emulator.memory.write_u32(tm + 0, 0)    # tm_sec
        emulator.memory.write_u32(tm + 4, 0)    # tm_min
        emulator.memory.write_u32(tm + 8, 0)    # tm_hour
        emulator.memory.write_u32(tm + 12, 15)  # tm_mday
        emulator.memory.write_u32(tm + 16, 0)   # tm_mon
        emulator.memory.write_u32(tm + 20, 124) # tm_year
        
        result = time_funcs.strftime(buf, 100, fmt, tm)
        
        assert result > 0
        formatted = emulator.memory.read_string(buf)
        assert "2024" in formatted
    
    def test_nanosleep(self, time_funcs, emulator):
        """Test nanosleep."""
        req = emulator.memory.allocate(16)
        rem = emulator.memory.allocate(16)
        
        # Sleep for 0 seconds (should return immediately)
        emulator.memory.write_u32(req, 0)
        emulator.memory.write_u32(req + 4, 0)
        
        result = time_funcs.nanosleep(req, rem)
        
        assert result == 0
    
    def test_usleep(self, time_funcs):
        """Test usleep."""
        # Sleep for 0 microseconds
        result = time_funcs.usleep(0)
        assert result == 0
    
    def test_sleep(self, time_funcs):
        """Test sleep."""
        # Sleep for 0 seconds
        result = time_funcs.sleep(0)
        assert result == 0


# ============================================================================
# Wide Character Functions Tests
# ============================================================================

class TestWcharFunctions:
    """Tests for wide character functions."""
    
    def test_wcslen(self, wchar_funcs, emulator):
        """Test wcslen."""
        addr = emulator.memory.allocate(100)
        # Write "Hello" as wide string (UTF-32LE)
        for i, c in enumerate("Hello"):
            emulator.memory.write_u32(addr + i * 4, ord(c))
        emulator.memory.write_u32(addr + 5 * 4, 0)  # Null terminator
        
        result = wchar_funcs.wcslen(addr)
        assert result == 5
    
    def test_wcslen_null(self, wchar_funcs):
        """Test wcslen with NULL."""
        assert wchar_funcs.wcslen(0) == 0
    
    def test_wcscpy(self, wchar_funcs, emulator):
        """Test wcscpy."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        # Write source string
        for i, c in enumerate("Test"):
            emulator.memory.write_u32(src + i * 4, ord(c))
        emulator.memory.write_u32(src + 4 * 4, 0)
        
        result = wchar_funcs.wcscpy(dest, src)
        
        assert result == dest
        assert wchar_funcs.wcslen(dest) == 4
    
    def test_wcsncpy(self, wchar_funcs, emulator):
        """Test wcsncpy."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        for i, c in enumerate("Hello"):
            emulator.memory.write_u32(src + i * 4, ord(c))
        emulator.memory.write_u32(src + 5 * 4, 0)
        
        wchar_funcs.wcsncpy(dest, src, 3)
        
        # Check first 3 characters
        assert emulator.memory.read_u32(dest) == ord('H')
        assert emulator.memory.read_u32(dest + 4) == ord('e')
        assert emulator.memory.read_u32(dest + 8) == ord('l')
    
    def test_wcscat(self, wchar_funcs, emulator):
        """Test wcscat."""
        dest = emulator.memory.allocate(100)
        src = emulator.memory.allocate(100)
        
        # Write "Hello" to dest
        for i, c in enumerate("Hello"):
            emulator.memory.write_u32(dest + i * 4, ord(c))
        emulator.memory.write_u32(dest + 5 * 4, 0)
        
        # Write "World" to src
        for i, c in enumerate("World"):
            emulator.memory.write_u32(src + i * 4, ord(c))
        emulator.memory.write_u32(src + 5 * 4, 0)
        
        wchar_funcs.wcscat(dest, src)
        
        assert wchar_funcs.wcslen(dest) == 10
    
    def test_wcscmp(self, wchar_funcs, emulator):
        """Test wcscmp."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        # Equal strings
        for i, c in enumerate("abc"):
            emulator.memory.write_u32(s1 + i * 4, ord(c))
            emulator.memory.write_u32(s2 + i * 4, ord(c))
        emulator.memory.write_u32(s1 + 3 * 4, 0)
        emulator.memory.write_u32(s2 + 3 * 4, 0)
        
        assert wchar_funcs.wcscmp(s1, s2) == 0
    
    def test_wcscmp_different(self, wchar_funcs, emulator):
        """Test wcscmp with different strings."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        for i, c in enumerate("abc"):
            emulator.memory.write_u32(s1 + i * 4, ord(c))
        emulator.memory.write_u32(s1 + 3 * 4, 0)
        
        for i, c in enumerate("abd"):
            emulator.memory.write_u32(s2 + i * 4, ord(c))
        emulator.memory.write_u32(s2 + 3 * 4, 0)
        
        assert wchar_funcs.wcscmp(s1, s2) < 0
    
    def test_wcschr(self, wchar_funcs, emulator):
        """Test wcschr."""
        s = emulator.memory.allocate(100)
        
        for i, c in enumerate("Hello"):
            emulator.memory.write_u32(s + i * 4, ord(c))
        emulator.memory.write_u32(s + 5 * 4, 0)
        
        result = wchar_funcs.wcschr(s, ord('l'))
        assert result == s + 2 * 4
    
    def test_wcschr_not_found(self, wchar_funcs, emulator):
        """Test wcschr when not found."""
        s = emulator.memory.allocate(100)
        
        for i, c in enumerate("Hello"):
            emulator.memory.write_u32(s + i * 4, ord(c))
        emulator.memory.write_u32(s + 5 * 4, 0)
        
        result = wchar_funcs.wcschr(s, ord('x'))
        assert result == 0
    
    def test_mbstowcs(self, wchar_funcs, emulator):
        """Test mbstowcs."""
        dest = emulator.memory.allocate(100)
        src = emulator.memory.allocate(100)
        
        emulator.memory.write_string(src, "Hello")
        
        result = wchar_funcs.mbstowcs(dest, src, 10)
        
        assert result == 5
        assert emulator.memory.read_u32(dest) == ord('H')
    
    def test_wcstombs(self, wchar_funcs, emulator):
        """Test wcstombs."""
        dest = emulator.memory.allocate(100)
        src = emulator.memory.allocate(100)
        
        # Write "Hello" as wide string
        for i, c in enumerate("Hello"):
            emulator.memory.write_u32(src + i * 4, ord(c))
        emulator.memory.write_u32(src + 5 * 4, 0)
        
        result = wchar_funcs.wcstombs(dest, src, 100)
        
        assert result == 5
        assert emulator.memory.read_string(dest) == "Hello"
    
    def test_wmemcpy(self, wchar_funcs, emulator):
        """Test wmemcpy."""
        src = emulator.memory.allocate(100)
        dest = emulator.memory.allocate(100)
        
        for i in range(5):
            emulator.memory.write_u32(src + i * 4, 0x41 + i)
        
        result = wchar_funcs.wmemcpy(dest, src, 5)
        
        assert result == dest
        for i in range(5):
            assert emulator.memory.read_u32(dest + i * 4) == 0x41 + i
    
    def test_wmemset(self, wchar_funcs, emulator):
        """Test wmemset."""
        s = emulator.memory.allocate(100)
        
        result = wchar_funcs.wmemset(s, ord('X'), 5)
        
        assert result == s
        for i in range(5):
            assert emulator.memory.read_u32(s + i * 4) == ord('X')
    
    def test_wmemcmp(self, wchar_funcs, emulator):
        """Test wmemcmp."""
        s1 = emulator.memory.allocate(100)
        s2 = emulator.memory.allocate(100)
        
        for i in range(5):
            emulator.memory.write_u32(s1 + i * 4, 0x41 + i)
            emulator.memory.write_u32(s2 + i * 4, 0x41 + i)
        
        assert wchar_funcs.wmemcmp(s1, s2, 5) == 0
    
    def test_iswalpha(self, wchar_funcs):
        """Test iswalpha."""
        assert wchar_funcs.iswalpha(ord('A')) != 0
        assert wchar_funcs.iswalpha(ord('z')) != 0
        assert wchar_funcs.iswalpha(ord('5')) == 0
    
    def test_iswdigit(self, wchar_funcs):
        """Test iswdigit."""
        assert wchar_funcs.iswdigit(ord('5')) != 0
        assert wchar_funcs.iswdigit(ord('a')) == 0
    
    def test_iswspace(self, wchar_funcs):
        """Test iswspace."""
        assert wchar_funcs.iswspace(ord(' ')) != 0
        assert wchar_funcs.iswspace(ord('\t')) != 0
        assert wchar_funcs.iswspace(ord('\n')) != 0
        assert wchar_funcs.iswspace(ord('a')) == 0
    
    def test_towupper(self, wchar_funcs):
        """Test towupper."""
        assert wchar_funcs.towupper(ord('a')) == ord('A')
        assert wchar_funcs.towupper(ord('A')) == ord('A')
    
    def test_towlower(self, wchar_funcs):
        """Test towlower."""
        assert wchar_funcs.towlower(ord('A')) == ord('a')
        assert wchar_funcs.towlower(ord('a')) == ord('a')


# ============================================================================
# Stdio Functions Tests
# ============================================================================

class TestStdioFunctions:
    """Tests for standard I/O functions."""
    
    def test_standard_streams(self, stdio_funcs):
        """Test standard streams are initialized."""
        assert stdio_funcs._stdin != 0
        assert stdio_funcs._stdout != 0
        assert stdio_funcs._stderr != 0
    
    def test_sprintf(self, stdio_funcs, emulator):
        """Test sprintf."""
        buf = emulator.memory.allocate(100)
        fmt = emulator.memory.allocate(100)
        
        emulator.memory.write_string(fmt, "Hello, %s!")
        
        # We need to pass string pointer
        arg = emulator.memory.allocate(100)
        emulator.memory.write_string(arg, "World")
        
        result = stdio_funcs.sprintf(buf, fmt, arg)
        
        assert result > 0
        assert "Hello" in emulator.memory.read_string(buf)
    
    def test_snprintf(self, stdio_funcs, emulator):
        """Test snprintf."""
        buf = emulator.memory.allocate(100)
        fmt = emulator.memory.allocate(100)
        
        emulator.memory.write_string(fmt, "Test: %d")
        
        result = stdio_funcs.snprintf(buf, 100, fmt, 42)
        
        assert result > 0
        output = emulator.memory.read_string(buf)
        assert "42" in output
    
    def test_snprintf_truncation(self, stdio_funcs, emulator):
        """Test snprintf truncation."""
        buf = emulator.memory.allocate(10)
        fmt = emulator.memory.allocate(100)
        
        emulator.memory.write_string(fmt, "This is a very long string")
        
        result = stdio_funcs.snprintf(buf, 10, fmt)
        
        # snprintf returns what would have been written
        assert result > 10
        # But only writes up to n-1 characters
        output = emulator.memory.read_string(buf)
        assert len(output) <= 9
    
    def test_fopen_fclose(self, stdio_funcs, emulator):
        """Test fopen and fclose."""
        path = emulator.memory.allocate(100)
        mode = emulator.memory.allocate(100)
        
        emulator.memory.write_string(path, "/test/file.txt")
        emulator.memory.write_string(mode, "r")
        
        fp = stdio_funcs.fopen(path, mode)
        
        # File might not exist, but fopen should handle it
        if fp != 0:
            result = stdio_funcs.fclose(fp)
            assert fp not in stdio_funcs._streams
    
    def test_feof(self, stdio_funcs, emulator):
        """Test feof."""
        # Create a stream
        path = emulator.memory.allocate(100)
        mode = emulator.memory.allocate(100)
        emulator.memory.write_string(path, "/test")
        emulator.memory.write_string(mode, "r")
        
        fp = stdio_funcs.fopen(path, mode)
        if fp != 0:
            # Initially not at EOF
            assert stdio_funcs.feof(fp) == 0
    
    def test_ferror(self, stdio_funcs, emulator):
        """Test ferror."""
        path = emulator.memory.allocate(100)
        mode = emulator.memory.allocate(100)
        emulator.memory.write_string(path, "/test")
        emulator.memory.write_string(mode, "r")
        
        fp = stdio_funcs.fopen(path, mode)
        if fp != 0:
            # Initially no error
            assert stdio_funcs.ferror(fp) == 0
    
    def test_clearerr(self, stdio_funcs, emulator):
        """Test clearerr."""
        path = emulator.memory.allocate(100)
        mode = emulator.memory.allocate(100)
        emulator.memory.write_string(path, "/test")
        emulator.memory.write_string(mode, "r")
        
        fp = stdio_funcs.fopen(path, mode)
        if fp != 0:
            stdio_funcs.clearerr(fp)
            stream = stdio_funcs._streams.get(fp)
            if stream:
                assert stream.eof == False
                assert stream.error == False
    
    def test_fileno(self, stdio_funcs):
        """Test fileno."""
        # Standard streams have known file descriptors
        assert stdio_funcs.fileno(stdio_funcs._stdin) == 0
        assert stdio_funcs.fileno(stdio_funcs._stdout) == 1
        assert stdio_funcs.fileno(stdio_funcs._stderr) == 2
    
    def test_puts(self, stdio_funcs, emulator):
        """Test puts."""
        s = emulator.memory.allocate(100)
        emulator.memory.write_string(s, "Hello, World!")
        
        result = stdio_funcs.puts(s)
        
        # puts returns non-negative on success
        assert result >= 0
    
    def test_putchar(self, stdio_funcs):
        """Test putchar."""
        result = stdio_funcs.putchar(ord('A'))
        assert result == ord('A')
    
    def test_getc_putc(self, stdio_funcs, emulator):
        """Test that putc and getc work."""
        # Write to stdout
        result = stdio_funcs.putc(ord('X'), stdio_funcs._stdout)
        assert result == ord('X')


# ============================================================================
# Integration Tests
# ============================================================================

class TestLibcIntegration:
    """Integration tests for libc modules working together."""
    
    def test_string_and_memory(self, libc_handler, emulator):
        """Test string functions with allocated memory."""
        # Allocate memory
        buf = libc_handler.memory.malloc(100)
        assert buf != 0
        
        # Write a string
        src = libc_handler.memory.malloc(50)
        emulator.memory.write_string(src, "Hello, World!")
        
        # Copy string
        libc_handler.string.strcpy(buf, src)
        
        # Verify
        assert libc_handler.string.strlen(buf) == 13
        
        # Clean up
        libc_handler.memory.free(buf)
        libc_handler.memory.free(src)
    
    def test_sprintf_with_multiple_args(self, libc_handler, emulator):
        """Test sprintf with multiple format specifiers."""
        buf = libc_handler.memory.malloc(200)
        fmt = libc_handler.memory.malloc(100)
        
        emulator.memory.write_string(fmt, "Number: %d, Hex: %x")
        
        result = libc_handler.stdio.sprintf(buf, fmt, 42, 255)
        
        output = emulator.memory.read_string(buf)
        assert "42" in output
        
        libc_handler.memory.free(buf)
        libc_handler.memory.free(fmt)
    
    def test_environment_and_strings(self, libc_handler, emulator):
        """Test environment variables with string operations."""
        name = libc_handler.memory.malloc(50)
        value = libc_handler.memory.malloc(50)
        
        emulator.memory.write_string(name, "TEST_VAR")
        emulator.memory.write_string(value, "test_value_123")
        
        # Set environment variable
        libc_handler.stdlib.setenv(name, value, 1)
        
        # Get it back
        result_ptr = libc_handler.stdlib.getenv(name)
        assert result_ptr != 0
        
        # Compare
        result_value = emulator.memory.read_string(result_ptr)
        assert result_value == "test_value_123"
        
        libc_handler.memory.free(name)
        libc_handler.memory.free(value)
    
    def test_math_and_stdlib(self, libc_handler, emulator):
        """Test math functions with stdlib conversions."""
        # Parse a float string
        s = libc_handler.memory.malloc(50)
        emulator.memory.write_string(s, "3.14159")
        
        value = libc_handler.stdlib.atof(s)
        
        # Use in math function
        sine = libc_handler.math.sin(value)
        
        # sin(pi) should be close to 0
        assert abs(sine) < 0.001
        
        libc_handler.memory.free(s)
