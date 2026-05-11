"""Tests for core memory management module."""

import pytest
import struct
from unittest.mock import MagicMock, patch, PropertyMock

from pyunidbg.core.memory import (
    MemoryRegion,
    MemoryManager,
    PROT_MAP,
)
from pyunidbg.core.constants import (
    Architecture,
    MemoryProtection,
    MemoryLayout,
    Endianness,
)
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_PROT_ALL


# ==================== PROT_MAP Tests ====================

class TestProtMap:
    """Test protection mapping constants."""
    
    def test_prot_none(self):
        """Test NONE protection maps to 0."""
        assert PROT_MAP[MemoryProtection.NONE] == 0
    
    def test_prot_read(self):
        """Test READ protection."""
        assert PROT_MAP[MemoryProtection.READ] == UC_PROT_READ
    
    def test_prot_write(self):
        """Test WRITE protection."""
        assert PROT_MAP[MemoryProtection.WRITE] == UC_PROT_WRITE
    
    def test_prot_exec(self):
        """Test EXEC protection."""
        assert PROT_MAP[MemoryProtection.EXEC] == UC_PROT_EXEC
    
    def test_prot_read_write(self):
        """Test READ_WRITE protection."""
        assert PROT_MAP[MemoryProtection.READ_WRITE] == (UC_PROT_READ | UC_PROT_WRITE)
    
    def test_prot_read_exec(self):
        """Test READ_EXEC protection."""
        assert PROT_MAP[MemoryProtection.READ_EXEC] == (UC_PROT_READ | UC_PROT_EXEC)
    
    def test_prot_all(self):
        """Test ALL protection."""
        assert PROT_MAP[MemoryProtection.ALL] == UC_PROT_ALL


# ==================== MemoryRegion Tests ====================

class TestMemoryRegion:
    """Test MemoryRegion dataclass."""
    
    def test_creation(self):
        """Test basic region creation."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ_WRITE
        )
        assert region.start == 0x1000
        assert region.size == 0x1000
        assert region.protection == MemoryProtection.READ_WRITE
    
    def test_end_property(self):
        """Test end property."""
        region = MemoryRegion(
            start=0x1000,
            size=0x2000,
            protection=MemoryProtection.READ
        )
        assert region.end == 0x3000
    
    def test_contains_inside(self):
        """Test contains for address inside region."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert region.contains(0x1000)
        assert region.contains(0x1500)
        assert region.contains(0x1FFF)
    
    def test_contains_outside(self):
        """Test contains for address outside region."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert not region.contains(0x0FFF)
        assert not region.contains(0x2000)  # End is exclusive
        assert not region.contains(0x3000)
    
    def test_overlaps_before(self):
        """Test overlaps with range before region."""
        region = MemoryRegion(
            start=0x2000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert not region.overlaps(0x1000, 0x1000)
    
    def test_overlaps_after(self):
        """Test overlaps with range after region."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert not region.overlaps(0x2000, 0x1000)
    
    def test_overlaps_partial_start(self):
        """Test overlaps with partial overlap at start."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert region.overlaps(0x0500, 0x1000)
    
    def test_overlaps_partial_end(self):
        """Test overlaps with partial overlap at end."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert region.overlaps(0x1800, 0x1000)
    
    def test_overlaps_fully_contained(self):
        """Test overlaps with range fully inside region."""
        region = MemoryRegion(
            start=0x1000,
            size=0x3000,
            protection=MemoryProtection.READ
        )
        assert region.overlaps(0x1500, 0x1000)
    
    def test_overlaps_contains_region(self):
        """Test overlaps with range fully containing region."""
        region = MemoryRegion(
            start=0x2000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert region.overlaps(0x1000, 0x4000)
    
    def test_name_default(self):
        """Test default name is empty."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        assert region.name == ""
    
    def test_name_set(self):
        """Test custom name."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ,
            name="[heap]"
        )
        assert region.name == "[heap]"
    
    def test_file_path(self):
        """Test file_path field."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ,
            file_path="/lib/libc.so"
        )
        assert region.file_path == "/lib/libc.so"
    
    def test_file_offset(self):
        """Test file_offset field."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ,
            file_offset=0x400
        )
        assert region.file_offset == 0x400
    
    def test_repr_rwx(self):
        """Test __repr__ with all protections."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ_WRITE_EXEC,
            name="test"
        )
        repr_str = repr(region)
        assert "0x1000" in repr_str
        assert "0x2000" in repr_str
        assert "rwx" in repr_str
        assert "test" in repr_str
    
    def test_repr_read_only(self):
        """Test __repr__ with read-only protection."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.READ
        )
        repr_str = repr(region)
        assert "r--" in repr_str
    
    def test_repr_no_protection(self):
        """Test __repr__ with no protection."""
        region = MemoryRegion(
            start=0x1000,
            size=0x1000,
            protection=MemoryProtection.NONE
        )
        repr_str = repr(region)
        assert "---" in repr_str


# ==================== MemoryManager Tests ====================

class TestMemoryManager:
    """Test MemoryManager class."""
    
    @pytest.fixture
    def mock_uc(self):
        """Create a mock Unicorn instance."""
        uc = MagicMock()
        uc.mem_map = MagicMock()
        uc.mem_unmap = MagicMock()
        uc.mem_protect = MagicMock()
        uc.mem_read = MagicMock(return_value=b'\x00' * 8)
        uc.mem_write = MagicMock()
        return uc
    
    @pytest.fixture
    def mem_manager_arm64(self, mock_uc):
        """Create a MemoryManager for ARM64."""
        return MemoryManager(mock_uc, Architecture.ARM64)
    
    @pytest.fixture
    def mem_manager_arm32(self, mock_uc):
        """Create a MemoryManager for ARM32."""
        return MemoryManager(mock_uc, Architecture.ARM)
    
    def test_creation_arm64(self, mock_uc):
        """Test creation for ARM64."""
        mm = MemoryManager(mock_uc, Architecture.ARM64)
        assert mm._ptr_size == 8
        assert mm._arch == Architecture.ARM64
    
    def test_creation_arm32(self, mock_uc):
        """Test creation for ARM32."""
        mm = MemoryManager(mock_uc, Architecture.ARM)
        assert mm._ptr_size == 4
        assert mm._arch == Architecture.ARM
    
    def test_creation_with_endianness(self, mock_uc):
        """Test creation with big endianness."""
        mm = MemoryManager(mock_uc, Architecture.ARM64, Endianness.BIG)
        assert mm._endianness == Endianness.BIG
    
    def test_stack_setup(self, mock_uc):
        """Test stack is set up on creation."""
        mm = MemoryManager(mock_uc, Architecture.ARM64)
        # Stack region should be mapped
        assert mock_uc.mem_map.called
        # Should have a stack region
        stack_region = mm.find_region(MemoryLayout.STACK_BASE - 1)
        assert stack_region is not None
        assert "[stack]" in stack_region.name
    
    def test_stack_top_property(self, mem_manager_arm64):
        """Test stack_top property."""
        assert mem_manager_arm64.stack_top == MemoryLayout.STACK_BASE
    
    def test_pointer_size_property(self, mem_manager_arm64, mem_manager_arm32):
        """Test pointer_size property."""
        assert mem_manager_arm64.pointer_size == 8
        assert mem_manager_arm32.pointer_size == 4
    
    def test_map_simple(self, mem_manager_arm64, mock_uc):
        """Test simple memory mapping."""
        mock_uc.reset_mock()
        region = mem_manager_arm64.map(0x10000, 0x1000)
        assert region.start == 0x10000
        assert mock_uc.mem_map.called
    
    def test_map_with_name(self, mem_manager_arm64):
        """Test mapping with custom name."""
        region = mem_manager_arm64.map(0x10000, 0x1000, name="test_region")
        assert region.name == "test_region"
    
    def test_map_with_protection(self, mem_manager_arm64):
        """Test mapping with protection."""
        region = mem_manager_arm64.map(
            0x10000, 0x1000,
            protection=MemoryProtection.READ_EXEC
        )
        assert region.protection == MemoryProtection.READ_EXEC
    
    def test_map_overlapping_raises(self, mem_manager_arm64):
        """Test mapping overlapping region raises error."""
        mem_manager_arm64.map(0x10000, 0x2000)
        with pytest.raises(ValueError, match="overlaps"):
            mem_manager_arm64.map(0x11000, 0x1000)
    
    def test_unmap(self, mem_manager_arm64, mock_uc):
        """Test unmapping a region."""
        mem_manager_arm64.map(0x10000, 0x1000)
        mock_uc.reset_mock()
        mem_manager_arm64.unmap(0x10000, 0x1000)
        assert mock_uc.mem_unmap.called
    
    def test_protect(self, mem_manager_arm64, mock_uc):
        """Test changing memory protection."""
        region = mem_manager_arm64.map(0x10000, 0x1000)
        mock_uc.reset_mock()
        mem_manager_arm64.protect(0x10000, 0x1000, MemoryProtection.READ)
        assert mock_uc.mem_protect.called
    
    def test_find_region_found(self, mem_manager_arm64):
        """Test find_region when region exists."""
        mem_manager_arm64.map(0x10000, 0x1000, name="test")
        region = mem_manager_arm64.find_region(0x10500)
        assert region is not None
        assert region.name == "test"
    
    def test_find_region_not_found(self, mem_manager_arm64):
        """Test find_region when no region at address."""
        region = mem_manager_arm64.find_region(0xDEADBEEF)
        assert region is None
    
    def test_is_mapped_true(self, mem_manager_arm64):
        """Test is_mapped returns True for mapped region."""
        mem_manager_arm64.map(0x10000, 0x1000)
        assert mem_manager_arm64.is_mapped(0x10000, 0x1000)
    
    def test_is_mapped_false(self, mem_manager_arm64):
        """Test is_mapped returns False for unmapped address."""
        assert not mem_manager_arm64.is_mapped(0xDEADBEEF)
    
    def test_is_mapped_partial(self, mem_manager_arm64):
        """Test is_mapped for partially mapped range."""
        mem_manager_arm64.map(0x10000, 0x1000)
        # Range extends beyond mapped region
        assert not mem_manager_arm64.is_mapped(0x10000, 0x2000)
    
    def test_allocate(self, mem_manager_arm64):
        """Test heap allocation."""
        addr = mem_manager_arm64.allocate(0x100)
        assert addr == MemoryLayout.HEAP_BASE
    
    def test_allocate_multiple(self, mem_manager_arm64):
        """Test multiple allocations."""
        addr1 = mem_manager_arm64.allocate(0x1000)
        addr2 = mem_manager_arm64.allocate(0x1000)
        assert addr1 != addr2
        assert addr2 > addr1
    
    def test_allocate_lib_space(self, mem_manager_arm64):
        """Test library space allocation."""
        addr = mem_manager_arm64.allocate_lib_space(0x10000)
        assert addr == MemoryLayout.LIBRARY_BASE
    
    def test_allocate_lib_space_exhausted(self, mem_manager_arm64):
        """Test library space exhaustion."""
        # Allocate all available library space
        huge_size = MemoryLayout.LIBRARY_MAX - MemoryLayout.LIBRARY_BASE + 0x1000
        with pytest.raises(MemoryError, match="exhausted"):
            mem_manager_arm64.allocate_lib_space(huge_size)
    
    def test_get_regions(self, mem_manager_arm64):
        """Test get_regions returns list."""
        regions = mem_manager_arm64.get_regions()
        assert isinstance(regions, list)
        # Should have stack region at least
        assert len(regions) >= 1


# ==================== MemoryManager Read Tests ====================

class TestMemoryManagerRead:
    """Test MemoryManager read operations."""
    
    @pytest.fixture
    def mock_uc(self):
        uc = MagicMock()
        uc.mem_map = MagicMock()
        return uc
    
    @pytest.fixture
    def mm_little(self, mock_uc):
        return MemoryManager(mock_uc, Architecture.ARM64, Endianness.LITTLE)
    
    @pytest.fixture
    def mm_big(self, mock_uc):
        return MemoryManager(mock_uc, Architecture.ARM64, Endianness.BIG)
    
    def test_read(self, mm_little, mock_uc):
        """Test raw read."""
        mock_uc.mem_read.return_value = b'\x01\x02\x03\x04'
        data = mm_little.read(0x1000, 4)
        assert data == b'\x01\x02\x03\x04'
        mock_uc.mem_read.assert_called_with(0x1000, 4)
    
    def test_read_u8(self, mm_little, mock_uc):
        """Test read_u8."""
        mock_uc.mem_read.return_value = b'\xAB'
        assert mm_little.read_u8(0x1000) == 0xAB
    
    def test_read_u16_little(self, mm_little, mock_uc):
        """Test read_u16 little endian."""
        mock_uc.mem_read.return_value = b'\x34\x12'
        assert mm_little.read_u16(0x1000) == 0x1234
    
    def test_read_u16_big(self, mm_big, mock_uc):
        """Test read_u16 big endian."""
        mock_uc.mem_read.return_value = b'\x12\x34'
        assert mm_big.read_u16(0x1000) == 0x1234
    
    def test_read_u32_little(self, mm_little, mock_uc):
        """Test read_u32 little endian."""
        mock_uc.mem_read.return_value = b'\x78\x56\x34\x12'
        assert mm_little.read_u32(0x1000) == 0x12345678
    
    def test_read_u32_big(self, mm_big, mock_uc):
        """Test read_u32 big endian."""
        mock_uc.mem_read.return_value = b'\x12\x34\x56\x78'
        assert mm_big.read_u32(0x1000) == 0x12345678
    
    def test_read_u64_little(self, mm_little, mock_uc):
        """Test read_u64 little endian."""
        mock_uc.mem_read.return_value = b'\xEF\xCD\xAB\x90\x78\x56\x34\x12'
        assert mm_little.read_u64(0x1000) == 0x1234567890ABCDEF
    
    def test_read_u64_big(self, mm_big, mock_uc):
        """Test read_u64 big endian."""
        mock_uc.mem_read.return_value = b'\x12\x34\x56\x78\x90\xAB\xCD\xEF'
        assert mm_big.read_u64(0x1000) == 0x1234567890ABCDEF
    
    def test_read_ptr_64bit(self, mm_little, mock_uc):
        """Test read_ptr on 64-bit."""
        mock_uc.mem_read.return_value = b'\xEF\xCD\xAB\x90\x78\x56\x34\x12'
        assert mm_little.read_ptr(0x1000) == 0x1234567890ABCDEF
    
    def test_read_ptr_32bit(self, mock_uc):
        """Test read_ptr on 32-bit."""
        mm = MemoryManager(mock_uc, Architecture.ARM, Endianness.LITTLE)
        mock_uc.mem_read.return_value = b'\x78\x56\x34\x12'
        assert mm.read_ptr(0x1000) == 0x12345678
    
    def test_read_string(self, mm_little, mock_uc):
        """Test read_string."""
        def mock_read(addr, size):
            # Return one byte at a time
            data = b"hello\x00world"
            if addr >= 0x1000 and addr < 0x1000 + len(data):
                return bytes([data[addr - 0x1000]])
            return b'\x00'
        mock_uc.mem_read.side_effect = mock_read
        result = mm_little.read_string(0x1000)
        assert result == "hello"
    
    def test_read_string_max_length(self, mm_little, mock_uc):
        """Test read_string with max length."""
        def mock_read(addr, size):
            return b'A'  # Never terminates
        mock_uc.mem_read.side_effect = mock_read
        result = mm_little.read_string(0x1000, max_length=10)
        assert len(result) == 10
    
    def test_read_wstring(self, mm_little, mock_uc):
        """Test read_wstring."""
        # "hi" in UTF-16LE: h=0x0068, i=0x0069, null=0x0000
        def mock_read(addr, size):
            if size == 2:
                offsets = {
                    0x1000: b'\x68\x00',  # 'h'
                    0x1002: b'\x69\x00',  # 'i'
                    0x1004: b'\x00\x00',  # null
                }
                return offsets.get(addr, b'\x00\x00')
            return b'\x00' * size
        mock_uc.mem_read.side_effect = mock_read
        result = mm_little.read_wstring(0x1000)
        assert result == "hi"


# ==================== MemoryManager Write Tests ====================

class TestMemoryManagerWrite:
    """Test MemoryManager write operations."""
    
    @pytest.fixture
    def mock_uc(self):
        uc = MagicMock()
        uc.mem_map = MagicMock()
        uc.mem_read = MagicMock(return_value=b'\x00' * 8)
        uc.mem_write = MagicMock()
        return uc
    
    @pytest.fixture
    def mm_little(self, mock_uc):
        return MemoryManager(mock_uc, Architecture.ARM64, Endianness.LITTLE)
    
    @pytest.fixture
    def mm_big(self, mock_uc):
        return MemoryManager(mock_uc, Architecture.ARM64, Endianness.BIG)
    
    def test_write(self, mm_little, mock_uc):
        """Test raw write."""
        mm_little.write(0x1000, b'\x01\x02\x03\x04')
        mock_uc.mem_write.assert_called_with(0x1000, b'\x01\x02\x03\x04')
    
    def test_write_u8(self, mm_little, mock_uc):
        """Test write_u8."""
        mm_little.write_u8(0x1000, 0xAB)
        mock_uc.mem_write.assert_called_with(0x1000, b'\xAB')
    
    def test_write_u8_truncates(self, mm_little, mock_uc):
        """Test write_u8 truncates to 8 bits."""
        mm_little.write_u8(0x1000, 0x1AB)
        mock_uc.mem_write.assert_called_with(0x1000, b'\xAB')
    
    def test_write_u16_little(self, mm_little, mock_uc):
        """Test write_u16 little endian."""
        mm_little.write_u16(0x1000, 0x1234)
        mock_uc.mem_write.assert_called_with(0x1000, b'\x34\x12')
    
    def test_write_u16_big(self, mm_big, mock_uc):
        """Test write_u16 big endian."""
        mm_big.write_u16(0x1000, 0x1234)
        mock_uc.mem_write.assert_called_with(0x1000, b'\x12\x34')
    
    def test_write_u32_little(self, mm_little, mock_uc):
        """Test write_u32 little endian."""
        mm_little.write_u32(0x1000, 0x12345678)
        mock_uc.mem_write.assert_called_with(0x1000, b'\x78\x56\x34\x12')
    
    def test_write_u32_big(self, mm_big, mock_uc):
        """Test write_u32 big endian."""
        mm_big.write_u32(0x1000, 0x12345678)
        mock_uc.mem_write.assert_called_with(0x1000, b'\x12\x34\x56\x78')
    
    def test_write_u64_little(self, mm_little, mock_uc):
        """Test write_u64 little endian."""
        mm_little.write_u64(0x1000, 0x123456789ABCDEF0)
        mock_uc.mem_write.assert_called_with(
            0x1000, b'\xF0\xDE\xBC\x9A\x78\x56\x34\x12'
        )
    
    def test_write_u64_big(self, mm_big, mock_uc):
        """Test write_u64 big endian."""
        mm_big.write_u64(0x1000, 0x123456789ABCDEF0)
        mock_uc.mem_write.assert_called_with(
            0x1000, b'\x12\x34\x56\x78\x9A\xBC\xDE\xF0'
        )
    
    def test_write_ptr_64bit(self, mm_little, mock_uc):
        """Test write_ptr on 64-bit."""
        mm_little.write_ptr(0x1000, 0x123456789ABCDEF0)
        mock_uc.mem_write.assert_called_with(
            0x1000, b'\xF0\xDE\xBC\x9A\x78\x56\x34\x12'
        )
    
    def test_write_ptr_32bit(self, mock_uc):
        """Test write_ptr on 32-bit."""
        mock_uc.mem_read.return_value = b'\x00' * 4
        mm = MemoryManager(mock_uc, Architecture.ARM, Endianness.LITTLE)
        mm.write_ptr(0x1000, 0x12345678)
        mock_uc.mem_write.assert_called_with(0x1000, b'\x78\x56\x34\x12')
    
    def test_write_string(self, mm_little, mock_uc):
        """Test write_string."""
        length = mm_little.write_string(0x1000, "hello")
        assert length == 6  # 5 chars + null
        mock_uc.mem_write.assert_called_with(0x1000, b'hello\x00')
    
    def test_alloc_string(self, mm_little, mock_uc):
        """Test alloc_string."""
        mock_uc.reset_mock()
        addr = mm_little.alloc_string("test")
        assert addr == MemoryLayout.HEAP_BASE


# ==================== Stack Operations Tests ====================

class TestStackOperations:
    """Test stack push/pop operations."""
    
    @pytest.fixture
    def mock_uc(self):
        uc = MagicMock()
        uc.mem_map = MagicMock()
        uc.mem_read = MagicMock(return_value=b'\x00' * 8)
        uc.mem_write = MagicMock()
        return uc
    
    @pytest.fixture
    def mm_64(self, mock_uc):
        return MemoryManager(mock_uc, Architecture.ARM64)
    
    @pytest.fixture
    def mm_32(self, mock_uc):
        mock_uc.mem_read.return_value = b'\x00' * 4
        return MemoryManager(mock_uc, Architecture.ARM)
    
    def test_push_64bit(self, mm_64):
        """Test push on 64-bit."""
        initial_sp = mm_64.stack_top
        new_sp = mm_64.push(0xDEADBEEF)
        assert new_sp == initial_sp - 8
        assert mm_64.stack_top == initial_sp - 8
    
    def test_push_32bit(self, mm_32):
        """Test push on 32-bit."""
        initial_sp = mm_32.stack_top
        new_sp = mm_32.push(0xDEADBEEF)
        assert new_sp == initial_sp - 4
        assert mm_32.stack_top == initial_sp - 4
    
    def test_pop_64bit(self, mm_64, mock_uc):
        """Test pop on 64-bit."""
        mm_64.push(0)  # First push to decrement
        initial_sp = mm_64.stack_top
        mock_uc.mem_read.return_value = b'\xEF\xBE\xAD\xDE\x00\x00\x00\x00'
        value = mm_64.pop()
        assert mm_64.stack_top == initial_sp + 8
    
    def test_pop_32bit(self, mm_32, mock_uc):
        """Test pop on 32-bit."""
        mm_32.push(0)  # First push to decrement
        initial_sp = mm_32.stack_top
        mock_uc.mem_read.return_value = b'\x78\x56\x34\x12'
        value = mm_32.pop()
        assert mm_32.stack_top == initial_sp + 4


# ==================== Dump and Output Tests ====================

class TestDumpOperations:
    """Test dump and output operations."""
    
    @pytest.fixture
    def mock_uc(self):
        uc = MagicMock()
        uc.mem_map = MagicMock()
        uc.mem_read = MagicMock(return_value=b'\x00' * 8)
        return uc
    
    @pytest.fixture
    def mm(self, mock_uc):
        return MemoryManager(mock_uc, Architecture.ARM64)
    
    def test_dump_maps(self, mm):
        """Test dump_maps returns string."""
        mm.map(0x10000, 0x1000, name="test_region")
        output = mm.dump_maps()
        assert isinstance(output, str)
        assert "test_region" in output
    
    def test_dump_maps_format(self, mm):
        """Test dump_maps format."""
        mm.map(0x10000, 0x1000, 
               protection=MemoryProtection.READ_WRITE,
               name="test")
        output = mm.dump_maps()
        # Should have address range
        assert "010000" in output
        # Should have permissions
        assert "rw-p" in output or "rw" in output
    
    def test_hexdump(self, mm, mock_uc):
        """Test hexdump output."""
        mock_uc.mem_read.return_value = b'Hello World!\x00\x01\x02\x03'
        output = mm.hexdump(0x1000, 16)
        assert isinstance(output, str)
        # Should have address
        assert "00001000" in output
        # Should have hex bytes
        assert "48 65 6c 6c" in output.lower()  # "Hell" in hex
        # Should have ASCII
        assert "Hello" in output
    
    def test_hexdump_non_printable(self, mm, mock_uc):
        """Test hexdump with non-printable chars."""
        mock_uc.mem_read.return_value = b'\x00\x01\x02\x03'
        output = mm.hexdump(0x1000, 4)
        # Non-printable should be dots
        assert "...." in output
    
    def test_hexdump_width(self, mm, mock_uc):
        """Test hexdump with custom width."""
        mock_uc.mem_read.return_value = b'A' * 32
        output = mm.hexdump(0x1000, 32, width=8)
        lines = output.strip().split('\n')
        assert len(lines) == 4  # 32 bytes / 8 per line
