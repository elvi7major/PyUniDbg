"""
Comprehensive tests for pyunidbg.android.syscalls.memory_ops module.
"""

import pytest
from unittest.mock import MagicMock, PropertyMock


class TestMemoryOperationsInit:
    """Tests for MemoryOperations initialization."""
    
    def test_init_sets_handler(self):
        """Test that handler is set."""
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        mem_ops = MemoryOperations(handler)
        
        assert mem_ops._handler is handler
    
    def test_init_sets_emulator(self):
        """Test that emulator is set from handler."""
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        
        handler = MagicMock()
        emulator = MagicMock()
        handler._emulator = emulator
        mem_ops = MemoryOperations(handler)
        
        assert mem_ops._emulator is emulator
    
    def test_init_brk_addr_zero(self):
        """Test brk_addr is initialized to zero."""
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        mem_ops = MemoryOperations(handler)
        
        assert mem_ops._brk_addr == 0
    
    def test_init_mlocked_regions_empty(self):
        """Test mlocked regions is empty."""
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        
        handler = MagicMock()
        handler._emulator = MagicMock()
        mem_ops = MemoryOperations(handler)
        
        assert mem_ops._mlocked_regions == []


class TestConvertProt:
    """Tests for _convert_prot method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemoryOperations(handler)
    
    def test_convert_prot_none(self, mem_ops):
        """Test converting no protection."""
        from pyunidbg.core.constants import MemoryProtection
        result = mem_ops._convert_prot(0)
        assert result == MemoryProtection.NONE
    
    def test_convert_prot_read(self, mem_ops):
        """Test converting read protection."""
        from pyunidbg.android.syscalls.defs import MmapProt
        from pyunidbg.core.constants import MemoryProtection
        result = mem_ops._convert_prot(MmapProt.PROT_READ)
        assert result & MemoryProtection.READ
    
    def test_convert_prot_write(self, mem_ops):
        """Test converting write protection."""
        from pyunidbg.android.syscalls.defs import MmapProt
        from pyunidbg.core.constants import MemoryProtection
        result = mem_ops._convert_prot(MmapProt.PROT_WRITE)
        assert result & MemoryProtection.WRITE
    
    def test_convert_prot_exec(self, mem_ops):
        """Test converting exec protection."""
        from pyunidbg.android.syscalls.defs import MmapProt
        from pyunidbg.core.constants import MemoryProtection
        result = mem_ops._convert_prot(MmapProt.PROT_EXEC)
        assert result & MemoryProtection.EXEC
    
    def test_convert_prot_combined(self, mem_ops):
        """Test converting combined protection."""
        from pyunidbg.android.syscalls.defs import MmapProt
        from pyunidbg.core.constants import MemoryProtection
        prot = MmapProt.PROT_READ | MmapProt.PROT_WRITE | MmapProt.PROT_EXEC
        result = mem_ops._convert_prot(prot)
        assert result & MemoryProtection.READ
        assert result & MemoryProtection.WRITE
        assert result & MemoryProtection.EXEC


class TestSysMmap:
    """Tests for sys_mmap method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.allocate.return_value = 0x10000
        handler.file_ops = MagicMock()
        return MemoryOperations(handler)
    
    def test_mmap_anonymous(self, mem_ops):
        """Test anonymous mmap."""
        from pyunidbg.android.syscalls.defs import MmapFlags
        result = mem_ops.sys_mmap(0, 0x1000, 3, MmapFlags.MAP_ANONYMOUS | MmapFlags.MAP_PRIVATE, -1, 0)
        assert result == 0x10000
        mem_ops._emulator.memory.allocate.assert_called_once()
    
    def test_mmap_anonymous_zeros_memory(self, mem_ops):
        """Test anonymous mmap zeros memory."""
        from pyunidbg.android.syscalls.defs import MmapFlags
        mem_ops.sys_mmap(0, 0x1000, 3, MmapFlags.MAP_ANONYMOUS | MmapFlags.MAP_PRIVATE, -1, 0)
        # Check that write was called with zeros
        mem_ops._emulator.memory.write.assert_called()
        call_args = mem_ops._emulator.memory.write.call_args
        assert call_args[0][1] == b'\x00' * 0x1000
    
    def test_mmap_fixed_address(self, mem_ops):
        """Test mmap with fixed address."""
        from pyunidbg.android.syscalls.defs import MmapFlags
        result = mem_ops.sys_mmap(0x20000, 0x1000, 3, MmapFlags.MAP_ANONYMOUS | MmapFlags.MAP_FIXED, -1, 0)
        assert result == 0x20000
        mem_ops._emulator.memory.map.assert_called()
    
    def test_mmap_file_backed(self, mem_ops):
        """Test file-backed mmap."""
        from pyunidbg.android.syscalls.defs import MmapFlags
        file = MagicMock()
        file.data = b'Hello World' * 100
        mem_ops._handler.file_ops.get_fd.return_value = file
        
        result = mem_ops.sys_mmap(0, 0x100, 1, MmapFlags.MAP_PRIVATE, 3, 0)
        assert result == 0x10000
    
    def test_mmap_failure_returns_enomem(self, mem_ops):
        """Test mmap failure returns -ENOMEM."""
        from pyunidbg.android.syscalls.defs import MmapFlags, Errno
        mem_ops._emulator.memory.allocate.side_effect = Exception("Out of memory")
        
        result = mem_ops.sys_mmap(0, 0x1000, 3, MmapFlags.MAP_ANONYMOUS, -1, 0)
        assert result == -Errno.ENOMEM


class TestSysMmap2:
    """Tests for sys_mmap2 method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.allocate.return_value = 0x10000
        return MemoryOperations(handler)
    
    def test_mmap2_converts_pages(self, mem_ops):
        """Test mmap2 converts page offset to byte offset."""
        from pyunidbg.android.syscalls.defs import MmapFlags
        # Page 1 = offset 4096
        mem_ops.sys_mmap2(0, 0x1000, 3, MmapFlags.MAP_ANONYMOUS, -1, 1)
        assert mem_ops._emulator.memory.allocate.called


class TestSysMunmap:
    """Tests for sys_munmap method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemoryOperations(handler)
    
    def test_munmap_success(self, mem_ops):
        """Test successful munmap."""
        result = mem_ops.sys_munmap(0x10000, 0x1000)
        assert result == 0
        mem_ops._emulator.memory.unmap.assert_called_with(0x10000, 0x1000)
    
    def test_munmap_failure(self, mem_ops):
        """Test munmap failure."""
        from pyunidbg.android.syscalls.defs import Errno
        mem_ops._emulator.memory.unmap.side_effect = Exception("Invalid region")
        result = mem_ops.sys_munmap(0x10000, 0x1000)
        assert result == -Errno.EINVAL


class TestSysMprotect:
    """Tests for sys_mprotect method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemoryOperations(handler)
    
    def test_mprotect_success(self, mem_ops):
        """Test successful mprotect."""
        result = mem_ops.sys_mprotect(0x10000, 0x1000, 7)
        assert result == 0
        mem_ops._emulator.memory.protect.assert_called()
    
    def test_mprotect_failure(self, mem_ops):
        """Test mprotect failure."""
        from pyunidbg.android.syscalls.defs import Errno
        mem_ops._emulator.memory.protect.side_effect = Exception("Invalid region")
        result = mem_ops.sys_mprotect(0x10000, 0x1000, 7)
        assert result == -Errno.EINVAL


class TestSysMremap:
    """Tests for sys_mremap method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.allocate.return_value = 0x20000
        handler._emulator.memory.read.return_value = b'x' * 0x1000
        return MemoryOperations(handler)
    
    def test_mremap_shrink(self, mem_ops):
        """Test mremap shrinking."""
        result = mem_ops.sys_mremap(0x10000, 0x2000, 0x1000, 0)
        assert result == 0x10000
        mem_ops._emulator.memory.unmap.assert_called_with(0x10000 + 0x1000, 0x1000)
    
    def test_mremap_grow_with_move(self, mem_ops):
        """Test mremap growing with MAYMOVE."""
        MREMAP_MAYMOVE = 1
        result = mem_ops.sys_mremap(0x10000, 0x1000, 0x2000, MREMAP_MAYMOVE)
        assert result == 0x20000
        mem_ops._emulator.memory.allocate.assert_called()
    
    def test_mremap_grow_without_move(self, mem_ops):
        """Test mremap growing without MAYMOVE fails."""
        from pyunidbg.android.syscalls.defs import Errno
        result = mem_ops.sys_mremap(0x10000, 0x1000, 0x2000, 0)
        assert result == -Errno.ENOMEM
    
    def test_mremap_same_size(self, mem_ops):
        """Test mremap with same size."""
        result = mem_ops.sys_mremap(0x10000, 0x1000, 0x1000, 0)
        assert result == 0x10000


class TestSysBrk:
    """Tests for sys_brk method."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory._next_alloc = 0x50000
        return MemoryOperations(handler)
    
    def test_brk_query(self, mem_ops):
        """Test brk with addr=0 returns current brk."""
        result = mem_ops.sys_brk(0)
        assert result == 0x50000
    
    def test_brk_grow(self, mem_ops):
        """Test brk growing heap."""
        mem_ops._brk_addr = 0x50000
        result = mem_ops.sys_brk(0x51000)
        assert result == 0x51000
        mem_ops._emulator.memory.map.assert_called()
    
    def test_brk_shrink(self, mem_ops):
        """Test brk shrinking heap."""
        mem_ops._brk_addr = 0x52000
        result = mem_ops.sys_brk(0x51000)
        assert result == 0x51000
        mem_ops._emulator.memory.unmap.assert_called()
    
    def test_brk_initializes_on_first_call(self, mem_ops):
        """Test brk initializes from _next_alloc."""
        assert mem_ops._brk_addr == 0
        mem_ops.sys_brk(0)
        assert mem_ops._brk_addr == 0x50000


class TestMemoryLocking:
    """Tests for memory locking syscalls."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemoryOperations(handler)
    
    def test_mlock_tracks_region(self, mem_ops):
        """Test mlock tracks region."""
        result = mem_ops.sys_mlock(0x10000, 0x1000)
        assert result == 0
        assert (0x10000, 0x1000) in mem_ops._mlocked_regions
    
    def test_mlock2_same_as_mlock(self, mem_ops):
        """Test mlock2 same as mlock."""
        result = mem_ops.sys_mlock2(0x10000, 0x1000, 0)
        assert result == 0
        assert (0x10000, 0x1000) in mem_ops._mlocked_regions
    
    def test_munlock_removes_region(self, mem_ops):
        """Test munlock removes region."""
        mem_ops._mlocked_regions = [(0x10000, 0x1000), (0x20000, 0x2000)]
        result = mem_ops.sys_munlock(0x10000, 0x1000)
        assert result == 0
        assert (0x10000, 0x1000) not in mem_ops._mlocked_regions
        assert (0x20000, 0x2000) in mem_ops._mlocked_regions
    
    def test_mlockall_returns_zero(self, mem_ops):
        """Test mlockall returns 0."""
        result = mem_ops.sys_mlockall(0)
        assert result == 0
    
    def test_munlockall_clears_regions(self, mem_ops):
        """Test munlockall clears all regions."""
        mem_ops._mlocked_regions = [(0x10000, 0x1000), (0x20000, 0x2000)]
        result = mem_ops.sys_munlockall()
        assert result == 0
        assert mem_ops._mlocked_regions == []


class TestMemoryAdvice:
    """Tests for memory advice syscalls."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemoryOperations(handler)
    
    def test_madvise_returns_zero(self, mem_ops):
        """Test madvise returns 0."""
        result = mem_ops.sys_madvise(0x10000, 0x1000, 0)
        assert result == 0
    
    def test_madvise_dontneed_zeros_memory(self, mem_ops):
        """Test madvise DONTNEED zeros memory."""
        MADV_DONTNEED = 4
        mem_ops.sys_madvise(0x10000, 0x1000, MADV_DONTNEED)
        mem_ops._emulator.memory.write.assert_called_with(0x10000, b'\x00' * 0x1000)
    
    def test_madvise_free_zeros_memory(self, mem_ops):
        """Test madvise FREE zeros memory."""
        MADV_FREE = 8
        mem_ops.sys_madvise(0x10000, 0x1000, MADV_FREE)
        mem_ops._emulator.memory.write.assert_called()
    
    def test_madvise_remove_zeros_memory(self, mem_ops):
        """Test madvise REMOVE zeros memory."""
        MADV_REMOVE = 9
        mem_ops.sys_madvise(0x10000, 0x1000, MADV_REMOVE)
        mem_ops._emulator.memory.write.assert_called()
    
    def test_mincore_marks_all_in_core(self, mem_ops):
        """Test mincore marks all pages in-core."""
        result = mem_ops.sys_mincore(0x10000, 0x3000, 0x20000)
        assert result == 0
        # 3 pages
        mem_ops._emulator.memory.write.assert_called_with(0x20000, b'\x01' * 3)


class TestMemorySync:
    """Tests for memory sync syscalls."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        return MemoryOperations(handler)
    
    def test_msync_returns_zero(self, mem_ops):
        """Test msync returns 0."""
        result = mem_ops.sys_msync(0x10000, 0x1000, 0)
        assert result == 0


class TestMemoryInfo:
    """Tests for memory info syscalls."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        return MemoryOperations(handler)
    
    def test_membarrier_query(self, mem_ops):
        """Test membarrier query returns bitmask."""
        MEMBARRIER_CMD_QUERY = 0
        result = mem_ops.sys_membarrier(MEMBARRIER_CMD_QUERY, 0)
        assert result == 0x3F
    
    def test_membarrier_other_cmd(self, mem_ops):
        """Test membarrier with other command."""
        result = mem_ops.sys_membarrier(1, 0)
        assert result == 0
    
    def test_memfd_create_returns_fd(self, mem_ops):
        """Test memfd_create returns file descriptor."""
        mem_ops._emulator.memory.read_string.return_value = "test_memfd"
        result = mem_ops.sys_memfd_create(0x1000, 0)
        assert result == 5
    
    def test_memfd_create_adds_fd(self, mem_ops):
        """Test memfd_create adds file descriptor."""
        mem_ops._emulator.memory.read_string.return_value = "test_memfd"
        mem_ops.sys_memfd_create(0x1000, 0)
        mem_ops._handler.file_ops.add_fd.assert_called()


class TestProcessVm:
    """Tests for process_vm syscalls."""
    
    @pytest.fixture
    def mem_ops(self):
        from pyunidbg.android.syscalls.memory_ops import MemoryOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        return MemoryOperations(handler)
    
    def test_process_vm_readv_wrong_pid(self, mem_ops):
        """Test process_vm_readv with wrong pid."""
        from pyunidbg.android.syscalls.defs import Errno
        result = mem_ops.sys_process_vm_readv(9999, 0, 0, 0, 0, 0)
        assert result == -Errno.ESRCH
    
    def test_process_vm_readv_self(self, mem_ops):
        """Test process_vm_readv with self (pid=0)."""
        # Set up mock to return proper addresses/lengths
        def mock_read_ptr(addr):
            ptrs = {
                0x1000: 0x2000,  # local base
                0x1008: 0x100,   # local len
                0x2000: 0x3000,  # remote base
                0x2008: 0x100,   # remote len
            }
            return ptrs.get(addr, 0)
        
        mem_ops._emulator.memory.read_ptr.side_effect = mock_read_ptr
        mem_ops._emulator.memory.read.return_value = b'x' * 0x100
        
        result = mem_ops.sys_process_vm_readv(0, 0x1000, 1, 0x2000, 1, 0)
        assert result == 0x100
    
    def test_process_vm_writev_wrong_pid(self, mem_ops):
        """Test process_vm_writev with wrong pid."""
        from pyunidbg.android.syscalls.defs import Errno
        result = mem_ops.sys_process_vm_writev(9999, 0, 0, 0, 0, 0)
        assert result == -Errno.ESRCH
    
    def test_process_vm_writev_self(self, mem_ops):
        """Test process_vm_writev with self."""
        def mock_read_ptr(addr):
            ptrs = {
                0x1000: 0x2000,  # local base
                0x1008: 0x100,   # local len
                0x2000: 0x3000,  # remote base
                0x2008: 0x100,   # remote len
            }
            return ptrs.get(addr, 0)
        
        mem_ops._emulator.memory.read_ptr.side_effect = mock_read_ptr
        mem_ops._emulator.memory.read.return_value = b'x' * 0x100
        
        result = mem_ops.sys_process_vm_writev(0, 0x1000, 1, 0x2000, 1, 0)
        assert result == 0x100
    
    def test_process_vm_readv_allowed_pid_1000(self, mem_ops):
        """Test process_vm_readv allows pid 1000."""
        def mock_read_ptr(addr):
            return 0x100 if addr in (0x1008, 0x2008) else 0x1000
        mem_ops._emulator.memory.read_ptr.side_effect = mock_read_ptr
        mem_ops._emulator.memory.read.return_value = b'x' * 0x100
        
        result = mem_ops.sys_process_vm_readv(1000, 0x1000, 1, 0x2000, 1, 0)
        assert result > 0
