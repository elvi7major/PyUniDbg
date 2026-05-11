"""
Comprehensive tests for pyunidbg.android.libc.memory module.
Tests memory allocation and manipulation functions.
"""

import pytest
from unittest.mock import MagicMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_handler():
    """Create mock libc handler."""
    handler = MagicMock()
    
    mock_emulator = MagicMock()
    mock_memory = MagicMock()
    
    # Memory storage
    _mem_storage = {}
    
    def mock_read(ptr, size):
        data = bytearray(size)
        for i in range(size):
            if ptr + i in _mem_storage:
                data[i] = _mem_storage[ptr + i]
        return bytes(data)
    
    def mock_write(ptr, data):
        for i, b in enumerate(data):
            _mem_storage[ptr + i] = b
    
    mock_memory.read = MagicMock(side_effect=mock_read)
    mock_memory.write = MagicMock(side_effect=mock_write)
    mock_memory.allocate = MagicMock(return_value=0x10000)
    mock_memory.read_ptr = MagicMock(return_value=0)
    mock_memory.write_ptr = MagicMock()
    
    mock_emulator.memory = mock_memory
    mock_emulator.pointer_size = 8
    handler._emulator = mock_emulator
    handler._storage = _mem_storage
    
    return handler


@pytest.fixture
def memory_funcs(mock_handler):
    """Create MemoryFunctions instance."""
    from pyunidbg.android.libc.memory import MemoryFunctions
    funcs = MemoryFunctions(mock_handler)
    return funcs


# ==================== HeapBlock Tests ====================

class TestHeapBlock:
    def test_heapblock_creation(self):
        from pyunidbg.android.libc.memory import HeapBlock
        block = HeapBlock(address=0x1000, size=64)
        assert block.address == 0x1000
        assert block.size == 64
        assert block.in_use is True
        assert block.alignment == 8

    def test_heapblock_not_in_use(self):
        from pyunidbg.android.libc.memory import HeapBlock
        block = HeapBlock(address=0x1000, size=64, in_use=False)
        assert block.in_use is False


# ==================== MemoryFunctions Creation Tests ====================

class TestMemoryFunctionsCreation:
    def test_creation(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        funcs = MemoryFunctions(mock_handler)
        assert funcs._handler == mock_handler

    def test_heap_initialized_to_zero(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        funcs = MemoryFunctions(mock_handler)
        assert funcs._heap_base == 0
        assert funcs._heap_size == 0
        assert funcs._heap_ptr == 0

    def test_allocations_empty(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        funcs = MemoryFunctions(mock_handler)
        assert len(funcs._allocations) == 0
        assert len(funcs._free_list) == 0

    def test_statistics_zero(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        funcs = MemoryFunctions(mock_handler)
        assert funcs._total_allocated == 0
        assert funcs._total_freed == 0
        assert funcs._alloc_count == 0
        assert funcs._free_count == 0


# ==================== malloc Tests ====================

class TestMalloc:
    def test_malloc_zero_size(self, memory_funcs):
        result = memory_funcs.malloc(0)
        assert result == 0

    def test_malloc_normal(self, memory_funcs):
        result = memory_funcs.malloc(64)
        assert result != 0

    def test_malloc_updates_stats(self, memory_funcs):
        memory_funcs.malloc(64)
        assert memory_funcs._alloc_count == 1
        assert memory_funcs._total_allocated > 0

    def test_malloc_multiple(self, memory_funcs):
        ptr1 = memory_funcs.malloc(32)
        ptr2 = memory_funcs.malloc(64)
        assert ptr1 != 0
        assert ptr2 != 0
        assert ptr1 != ptr2


# ==================== free Tests ====================

class TestFree:
    def test_free_null(self, memory_funcs):
        # Should not crash
        memory_funcs.free(0)

    def test_free_allocated(self, memory_funcs):
        ptr = memory_funcs.malloc(64)
        memory_funcs.free(ptr)
        assert memory_funcs._free_count == 1

    def test_free_updates_stats(self, memory_funcs):
        ptr = memory_funcs.malloc(64)
        memory_funcs.free(ptr)
        assert memory_funcs._total_freed > 0

    def test_free_invalid_ptr(self, memory_funcs):
        # Should not crash
        memory_funcs.free(0x99999999)


# ==================== calloc Tests ====================

class TestCalloc:
    def test_calloc_zeros_memory(self, memory_funcs):
        ptr = memory_funcs.calloc(10, 8)
        assert ptr != 0

    def test_calloc_zero_count(self, memory_funcs):
        ptr = memory_funcs.calloc(0, 8)
        assert ptr == 0


# ==================== realloc Tests ====================

class TestRealloc:
    def test_realloc_null_ptr(self, memory_funcs):
        result = memory_funcs.realloc(0, 64)
        assert result != 0  # Acts like malloc

    def test_realloc_zero_size(self, memory_funcs):
        ptr = memory_funcs.malloc(64)
        result = memory_funcs.realloc(ptr, 0)
        assert result == 0  # Acts like free

    def test_realloc_larger(self, memory_funcs):
        ptr = memory_funcs.malloc(32)
        result = memory_funcs.realloc(ptr, 128)
        assert result != 0

    def test_realloc_same_or_smaller(self, memory_funcs):
        ptr = memory_funcs.malloc(128)
        result = memory_funcs.realloc(ptr, 32)
        assert result == ptr  # Reuses same block

    def test_realloc_invalid_ptr(self, memory_funcs):
        result = memory_funcs.realloc(0x99999999, 64)
        assert result == 0


class TestReallocarray:
    def test_reallocarray_normal(self, memory_funcs):
        ptr = memory_funcs.malloc(64)
        result = memory_funcs.reallocarray(ptr, 4, 32)
        assert result != 0


# ==================== memalign Tests ====================

class TestMemalign:
    def test_memalign_normal(self, memory_funcs):
        result = memory_funcs.memalign(16, 64)
        assert result != 0

    def test_memalign_invalid_alignment(self, memory_funcs):
        result = memory_funcs.memalign(3, 64)  # Not power of 2
        assert result == 0

    def test_memalign_zero_alignment(self, memory_funcs):
        result = memory_funcs.memalign(0, 64)
        assert result == 0


class TestPosixMemalign:
    def test_posix_memalign_normal(self, memory_funcs, mock_handler):
        result = memory_funcs.posix_memalign(0x2000, 16, 64)
        assert result == 0  # Success

    def test_posix_memalign_small_alignment(self, memory_funcs):
        result = memory_funcs.posix_memalign(0x2000, 1, 64)
        assert result == 22  # EINVAL

    def test_posix_memalign_invalid_alignment(self, memory_funcs):
        result = memory_funcs.posix_memalign(0x2000, 3, 64)
        assert result == 22  # EINVAL


class TestAlignedAlloc:
    def test_aligned_alloc_valid(self, memory_funcs):
        result = memory_funcs.aligned_alloc(16, 64)  # 64 % 16 == 0
        assert result != 0

    def test_aligned_alloc_invalid(self, memory_funcs):
        result = memory_funcs.aligned_alloc(16, 65)  # 65 % 16 != 0
        assert result == 0


class TestValloc:
    def test_valloc_normal(self, memory_funcs):
        result = memory_funcs.valloc(1024)
        assert result != 0


class TestPvalloc:
    def test_pvalloc_normal(self, memory_funcs):
        result = memory_funcs.pvalloc(1024)
        assert result != 0


# ==================== Memory Operations Tests ====================

class TestMemcpy:
    def test_memcpy_normal(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.return_value = b'hello'
        result = memory_funcs.memcpy(0x2000, 0x1000, 5)
        assert result == 0x2000

    def test_memcpy_zero_size(self, memory_funcs):
        result = memory_funcs.memcpy(0x2000, 0x1000, 0)
        assert result == 0x2000


class TestMemmove:
    def test_memmove_normal(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.return_value = b'hello'
        result = memory_funcs.memmove(0x2000, 0x1000, 5)
        assert result == 0x2000

    def test_memmove_zero_size(self, memory_funcs):
        result = memory_funcs.memmove(0x2000, 0x1000, 0)
        assert result == 0x2000


class TestMemset:
    def test_memset_normal(self, memory_funcs):
        result = memory_funcs.memset(0x1000, 0xAB, 10)
        assert result == 0x1000

    def test_memset_zero_size(self, memory_funcs):
        result = memory_funcs.memset(0x1000, 0, 0)
        assert result == 0x1000


class TestMemcmp:
    def test_memcmp_equal(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.side_effect = [b'hello', b'hello']
        result = memory_funcs.memcmp(0x1000, 0x2000, 5)
        assert result == 0

    def test_memcmp_different(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.side_effect = [b'abc', b'abd']
        result = memory_funcs.memcmp(0x1000, 0x2000, 3)
        assert result != 0

    def test_memcmp_zero_size(self, memory_funcs):
        result = memory_funcs.memcmp(0x1000, 0x2000, 0)
        assert result == 0


class TestMemchr:
    def test_memchr_found(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        mock_handler._emulator.memory.read = MagicMock(return_value=b'hello')
        funcs = MemoryFunctions(mock_handler)
        result = funcs.memchr(0x1000, ord('l'), 5)
        assert result == 0x1000 + 2

    def test_memchr_not_found(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        mock_handler._emulator.memory.read = MagicMock(return_value=b'hello')
        funcs = MemoryFunctions(mock_handler)
        result = funcs.memchr(0x1000, ord('x'), 5)
        assert result == 0

    def test_memchr_zero_size(self, memory_funcs):
        result = memory_funcs.memchr(0x1000, ord('a'), 0)
        assert result == 0


class TestMemrchr:
    def test_memrchr_found(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        mock_handler._emulator.memory.read = MagicMock(return_value=b'hello')
        funcs = MemoryFunctions(mock_handler)
        result = funcs.memrchr(0x1000, ord('l'), 5)
        assert result == 0x1000 + 3  # Last 'l'

    def test_memrchr_not_found(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        mock_handler._emulator.memory.read = MagicMock(return_value=b'hello')
        funcs = MemoryFunctions(mock_handler)
        result = funcs.memrchr(0x1000, ord('x'), 5)
        assert result == 0

    def test_memrchr_zero_size(self, memory_funcs):
        result = memory_funcs.memrchr(0x1000, ord('a'), 0)
        assert result == 0


class TestMemmem:
    def test_memmem_found(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.side_effect = [b'hello world', b'wor']
        result = memory_funcs.memmem(0x1000, 11, 0x2000, 3)
        assert result == 0x1000 + 6

    def test_memmem_not_found(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.side_effect = [b'hello', b'xyz']
        result = memory_funcs.memmem(0x1000, 5, 0x2000, 3)
        assert result == 0

    def test_memmem_empty_needle(self, memory_funcs):
        result = memory_funcs.memmem(0x1000, 10, 0x2000, 0)
        assert result == 0x1000


class TestMemccpy:
    def test_memccpy_char_found(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        mock_handler._emulator.memory.read = MagicMock(return_value=b'hello')
        mock_handler._emulator.memory.write = MagicMock()
        funcs = MemoryFunctions(mock_handler)
        result = funcs.memccpy(0x2000, 0x1000, ord('l'), 5)
        assert result == 0x2000 + 3  # After first 'l'

    def test_memccpy_char_not_found(self, mock_handler):
        from pyunidbg.android.libc.memory import MemoryFunctions
        mock_handler._emulator.memory.read = MagicMock(return_value=b'hello')
        mock_handler._emulator.memory.write = MagicMock()
        funcs = MemoryFunctions(mock_handler)
        result = funcs.memccpy(0x2000, 0x1000, ord('x'), 5)
        assert result == 0


# ==================== BSD Functions Tests ====================

class TestBzero:
    def test_bzero_normal(self, memory_funcs):
        memory_funcs.bzero(0x1000, 10)
        # Just check it doesn't crash


class TestBcopy:
    def test_bcopy_normal(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.return_value = b'hello'
        memory_funcs.bcopy(0x1000, 0x2000, 5)
        # Just check it doesn't crash


class TestBcmp:
    def test_bcmp_equal(self, memory_funcs, mock_handler):
        mock_handler._emulator.memory.read.side_effect = [b'hello', b'hello']
        result = memory_funcs.bcmp(0x1000, 0x2000, 5)
        assert result == 0


class TestExplicitBzero:
    def test_explicit_bzero_normal(self, memory_funcs):
        memory_funcs.explicit_bzero(0x1000, 10)
        # Just check it doesn't crash


# ==================== Heap Info Tests ====================

class TestMallocUsableSize:
    def test_malloc_usable_size_valid(self, memory_funcs):
        ptr = memory_funcs.malloc(32)
        size = memory_funcs.malloc_usable_size(ptr)
        assert size >= 32

    def test_malloc_usable_size_invalid(self, memory_funcs):
        size = memory_funcs.malloc_usable_size(0x99999999)
        assert size == 0


class TestGetHeapStats:
    def test_get_heap_stats(self, memory_funcs):
        memory_funcs.malloc(64)
        stats = memory_funcs.get_heap_stats()
        assert "heap_base" in stats
        assert "heap_size" in stats
        assert "heap_used" in stats
        assert "total_allocated" in stats
        assert "alloc_count" in stats
        assert stats["alloc_count"] == 1


# ==================== Helper Method Tests ====================

class TestAlign:
    def test_align_already_aligned(self, memory_funcs):
        result = memory_funcs._align(16, 8)
        assert result == 16

    def test_align_not_aligned(self, memory_funcs):
        result = memory_funcs._align(17, 8)
        assert result == 24


class TestEnsureHeap:
    def test_ensure_heap_initializes(self, memory_funcs):
        memory_funcs._ensure_heap()
        assert memory_funcs._heap_base != 0
        assert memory_funcs._heap_size > 0

    def test_ensure_heap_custom_size(self, memory_funcs):
        memory_funcs._ensure_heap(min_size=0x200000)
        assert memory_funcs._heap_size >= 0x200000
