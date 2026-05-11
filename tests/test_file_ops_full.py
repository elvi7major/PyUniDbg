"""
Comprehensive tests for pyunidbg.android.syscalls.file_ops module.
Tests file-related syscall implementations.
"""

import pytest
from unittest.mock import MagicMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_handler():
    """Create mock syscall handler."""
    handler = MagicMock()
    handler._emulator = MagicMock()
    handler._emulator.memory = MagicMock()
    handler._emulator.memory.read_string = MagicMock(return_value="/test/path")
    return handler


# ==================== Data Classes Tests ====================

class TestFileDescriptor:
    def test_creation(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0o644)
        assert fd.fd == 3
        assert fd.path == "/test"
        assert fd.position == 0
        assert fd.data == b""

    def test_defaults(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0)
        assert fd.is_directory is False
        assert fd.is_socket is False
        assert fd.is_pipe is False


class TestDirEntry:
    def test_creation(self):
        from pyunidbg.android.syscalls.file_ops import DirEntry
        entry = DirEntry(inode=1000, name="test.txt", type=8)
        assert entry.inode == 1000
        assert entry.name == "test.txt"
        assert entry.type == 8


# ==================== FileOperations Creation Tests ====================

class TestFileOperationsCreation:
    def test_creation(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops._handler == mock_handler

    def test_default_fds(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        # Should have stdin, stdout, stderr
        assert 0 in ops._fds
        assert 1 in ops._fds
        assert 2 in ops._fds

    def test_default_vfs_entries(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert "/proc/self/cmdline" in ops._vfs
        assert "/proc/self/maps" in ops._vfs
        assert "/proc/self/status" in ops._vfs


# ==================== File Descriptor Management Tests ====================

class TestFdManagement:
    def test_alloc_fd(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        fd1 = ops.alloc_fd()
        fd2 = ops.alloc_fd()
        assert fd1 != fd2
        assert fd1 >= 3

    def test_get_fd(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        fd_obj = ops.get_fd(0)
        assert fd_obj is not None
        assert fd_obj.fd == 0

    def test_get_fd_unknown(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        fd_obj = ops.get_fd(999)
        assert fd_obj is None

    def test_add_fd(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        ops = FileOperations(mock_handler)
        fd_obj = FileDescriptor(fd=10, path="/test", flags=0, mode=0)
        ops.add_fd(fd_obj)
        assert 10 in ops._fds

    def test_close_fd(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        ops = FileOperations(mock_handler)
        fd_obj = FileDescriptor(fd=10, path="/test", flags=0, mode=0)
        ops.add_fd(fd_obj)
        result = ops.close_fd(10)
        assert result is True
        assert 10 not in ops._fds

    def test_close_stdio(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        result = ops.close_fd(0)
        assert result is True  # Succeeds but doesn't actually close


# ==================== Virtual Filesystem Tests ====================

class TestVirtualFilesystem:
    def test_add_virtual_file(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        ops.add_virtual_file("/custom/file", b"test content")
        assert ops._vfs["/custom/file"] == b"test content"

    def test_get_virtual_file(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        content = ops.get_virtual_file("/proc/self/cmdline")
        assert content is not None

    def test_get_virtual_file_unknown(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        content = ops.get_virtual_file("/nonexistent")
        assert content is None


# ==================== Constants Tests ====================

class TestConstants:
    def test_dt_types(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops.DT_UNKNOWN == 0
        assert ops.DT_FIFO == 1
        assert ops.DT_CHR == 2
        assert ops.DT_DIR == 4
        assert ops.DT_BLK == 6
        assert ops.DT_REG == 8
        assert ops.DT_LNK == 10
        assert ops.DT_SOCK == 12


# ==================== Generated Content Tests ====================

class TestGeneratedContent:
    def test_maps_generated(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        maps = ops._vfs.get("/proc/self/maps", b"")
        assert len(maps) > 0

    def test_status_generated(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        status = ops._vfs.get("/proc/self/status", b"")
        assert len(status) > 0

    def test_cpuinfo_generated(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        cpuinfo = ops._vfs.get("/proc/cpuinfo", b"")
        assert len(cpuinfo) > 0


# ==================== Directory Entries Tests ====================

class TestDirectoryEntries:
    def test_proc_self_fd_entries(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        entries = ops._vfs_dirs.get("/proc/self/fd", [])
        assert len(entries) == 3  # stdin, stdout, stderr
