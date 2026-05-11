"""Comprehensive tests for android/syscalls/file_ops.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock


class TestFileDescriptor:
    """Tests for FileDescriptor dataclass."""
    
    def test_file_descriptor_creation(self):
        """Test FileDescriptor creation with defaults."""
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test.txt", flags=0, mode=0o644)
        assert fd.fd == 3
        assert fd.path == "/test.txt"
        assert fd.flags == 0
        assert fd.mode == 0o644
        assert fd.position == 0
        assert fd.data == b""
        assert fd.is_directory == False
        assert fd.is_socket == False
        assert fd.is_pipe == False
    
    def test_file_descriptor_with_data(self):
        """Test FileDescriptor with data."""
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=4, path="/data.bin", flags=0, mode=0, data=b"hello")
        assert fd.data == b"hello"
    
    def test_file_descriptor_directory(self):
        """Test FileDescriptor for directory."""
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=5, path="/mydir", flags=0, mode=0, is_directory=True)
        assert fd.is_directory == True
    
    def test_file_descriptor_socket(self):
        """Test FileDescriptor for socket."""
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=6, path="socket", flags=0, mode=0, is_socket=True)
        assert fd.is_socket == True
    
    def test_file_descriptor_pipe(self):
        """Test FileDescriptor for pipe."""
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=7, path="pipe", flags=0, mode=0, is_pipe=True)
        assert fd.is_pipe == True


class TestDirEntry:
    """Tests for DirEntry dataclass."""
    
    def test_dir_entry_creation(self):
        """Test DirEntry creation."""
        from pyunidbg.android.syscalls.file_ops import DirEntry
        entry = DirEntry(inode=1234, name="test.txt", type=8)  # DT_REG
        assert entry.inode == 1234
        assert entry.name == "test.txt"
        assert entry.type == 8


class TestFileOperationsConstants:
    """Tests for FileOperations class constants."""
    
    def test_dt_constants(self):
        """Test DT_* constants."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_UNKNOWN == 0
        assert FileOperations.DT_FIFO == 1
        assert FileOperations.DT_CHR == 2
        assert FileOperations.DT_DIR == 4
        assert FileOperations.DT_BLK == 6
        assert FileOperations.DT_REG == 8
        assert FileOperations.DT_LNK == 10
        assert FileOperations.DT_SOCK == 12


class TestFileOperationsInit:
    """Tests for FileOperations initialization."""
    
    @pytest.fixture
    def mock_handler(self):
        """Create mock syscall handler."""
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.get_regions = Mock(return_value=[])
        handler._emulator.pointer_size = 8
        return handler
    
    def test_creation(self, mock_handler):
        """Test FileOperations creation."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops._handler == mock_handler
        assert ops._emulator == mock_handler._emulator
    
    def test_default_fds(self, mock_handler):
        """Test default file descriptors are created."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert 0 in ops._fds  # stdin
        assert 1 in ops._fds  # stdout
        assert 2 in ops._fds  # stderr
    
    def test_stdin_path(self, mock_handler):
        """Test stdin path."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops._fds[0].path == "/dev/stdin"
    
    def test_stdout_path(self, mock_handler):
        """Test stdout path."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops._fds[1].path == "/dev/stdout"
    
    def test_stderr_path(self, mock_handler):
        """Test stderr path."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops._fds[2].path == "/dev/stderr"
    
    def test_fd_counter_starts_at_3(self, mock_handler):
        """Test fd counter starts after stderr."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        ops = FileOperations(mock_handler)
        assert ops._fd_counter >= 3


class TestDefaultVFS:
    """Tests for default VFS setup."""
    
    @pytest.fixture
    def file_ops(self):
        """Create FileOperations instance."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.get_regions = Mock(return_value=[])
        handler._emulator.pointer_size = 8
        return FileOperations(handler)
    
    def test_proc_self_cmdline(self, file_ops):
        """Test /proc/self/cmdline is set up."""
        assert "/proc/self/cmdline" in file_ops._vfs
    
    def test_proc_self_exe(self, file_ops):
        """Test /proc/self/exe is set up."""
        assert "/proc/self/exe" in file_ops._vfs
    
    def test_proc_self_maps(self, file_ops):
        """Test /proc/self/maps is set up."""
        assert "/proc/self/maps" in file_ops._vfs
    
    def test_proc_self_status(self, file_ops):
        """Test /proc/self/status is set up."""
        assert "/proc/self/status" in file_ops._vfs
    
    def test_proc_meminfo(self, file_ops):
        """Test /proc/meminfo is set up."""
        assert "/proc/meminfo" in file_ops._vfs
    
    def test_proc_cpuinfo(self, file_ops):
        """Test /proc/cpuinfo is set up."""
        assert "/proc/cpuinfo" in file_ops._vfs
    
    def test_sys_cpu_online(self, file_ops):
        """Test /sys/devices/system/cpu/online is set up."""
        assert "/sys/devices/system/cpu/online" in file_ops._vfs


class TestFDAllocation:
    """Tests for file descriptor allocation."""
    
    @pytest.fixture
    def file_ops(self):
        """Create FileOperations instance."""
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.get_regions = Mock(return_value=[])
        handler._emulator.pointer_size = 8
        return FileOperations(handler)
    
    def test_alloc_fd(self, file_ops):
        """Test allocating a file descriptor."""
        fd = file_ops.alloc_fd()
        assert fd == 3
    
    def test_alloc_fd_increments(self, file_ops):
        """Test alloc_fd increments counter."""
        fd1 = file_ops.alloc_fd()
        fd2 = file_ops.alloc_fd()
        assert fd2 > fd1
    
    def test_add_fd(self, file_ops):
        """Test adding a file descriptor."""
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd_obj = FileDescriptor(fd=10, path="/test", flags=0, mode=0)
        file_ops.add_fd(fd_obj)
        assert 10 in file_ops._fds
