"""Comprehensive tests for pyunidbg.android.syscalls.file_ops module - Extended."""

import pytest
from unittest.mock import MagicMock, PropertyMock


class TestFileDescriptorDataclass:
    """Tests for FileDescriptor dataclass."""
    
    def test_file_descriptor_defaults(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0o644)
        assert fd.fd == 3
        assert fd.path == "/test"
        assert fd.position == 0
        assert fd.data == b""
        assert fd.is_directory is False
        assert fd.is_socket is False
        assert fd.is_pipe is False
    
    def test_file_descriptor_with_data(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/test", flags=0, mode=0, data=b"hello")
        assert fd.data == b"hello"
    
    def test_file_descriptor_is_directory(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/dir", flags=0, mode=0, is_directory=True)
        assert fd.is_directory is True
    
    def test_file_descriptor_is_pipe(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="[pipe:3]", flags=0, mode=0, is_pipe=True)
        assert fd.is_pipe is True
    
    def test_file_descriptor_socket_data(self):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        fd = FileDescriptor(fd=3, path="/socket", flags=0, mode=0, 
                           is_socket=True, socket_data={"port": 8080})
        assert fd.socket_data["port"] == 8080


class TestDirEntryDataclass:
    """Tests for DirEntry dataclass."""
    
    def test_dir_entry_creation(self):
        from pyunidbg.android.syscalls.file_ops import DirEntry
        entry = DirEntry(inode=1234, name="file.txt", type=8)
        assert entry.inode == 1234
        assert entry.name == "file.txt"
        assert entry.type == 8


class TestFileOperationsConstants:
    """Tests for FileOperations class constants."""
    
    def test_dt_unknown(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_UNKNOWN == 0
    
    def test_dt_fifo(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_FIFO == 1
    
    def test_dt_chr(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_CHR == 2
    
    def test_dt_dir(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_DIR == 4
    
    def test_dt_blk(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_BLK == 6
    
    def test_dt_reg(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_REG == 8
    
    def test_dt_lnk(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_LNK == 10
    
    def test_dt_sock(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        assert FileOperations.DT_SOCK == 12


class TestFileOperationsInit:
    """Tests for FileOperations initialization."""
    
    @pytest.fixture
    def mock_handler(self):
        handler = MagicMock()
        emulator = MagicMock()
        emulator.pointer_size = 8
        memory = MagicMock()
        memory.read_string.return_value = "/test/path"
        emulator.memory = memory
        handler._emulator = emulator
        handler.get_emulator_virtual_file.return_value = None
        return handler
    
    @pytest.fixture
    def file_ops(self, mock_handler):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        return FileOperations(mock_handler)
    
    def test_init_creates_stdin(self, file_ops):
        assert 0 in file_ops._fds
        assert file_ops._fds[0].path == "/dev/stdin"
    
    def test_init_creates_stdout(self, file_ops):
        assert 1 in file_ops._fds
        assert file_ops._fds[1].path == "/dev/stdout"
    
    def test_init_creates_stderr(self, file_ops):
        assert 2 in file_ops._fds
        assert file_ops._fds[2].path == "/dev/stderr"
    
    def test_init_fd_counter_starts_at_3(self, file_ops):
        assert file_ops._fd_counter == 3
    
    def test_init_default_vfs_created(self, file_ops):
        assert "/proc/self/cmdline" in file_ops._vfs
        assert "/proc/self/exe" in file_ops._vfs
        assert "/proc/self/maps" in file_ops._vfs


class TestAllocFd:
    """Tests for alloc_fd method."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        return FileOperations(handler)
    
    def test_alloc_fd_returns_incremented(self, file_ops):
        fd1 = file_ops.alloc_fd()
        fd2 = file_ops.alloc_fd()
        assert fd1 == 3
        assert fd2 == 4
    
    def test_alloc_fd_continuous(self, file_ops):
        fds = [file_ops.alloc_fd() for _ in range(10)]
        assert fds == list(range(3, 13))


class TestGetCloseFd:
    """Tests for get_fd and close_fd methods."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        return FileOperations(handler)
    
    def test_get_fd_stdin(self, file_ops):
        fd = file_ops.get_fd(0)
        assert fd is not None
        assert fd.path == "/dev/stdin"
    
    def test_get_fd_not_found(self, file_ops):
        fd = file_ops.get_fd(999)
        assert fd is None
    
    def test_close_fd_regular(self, file_ops):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        file_ops._fds[5] = FileDescriptor(5, "/test", 0, 0)
        assert file_ops.close_fd(5) is True
        assert 5 not in file_ops._fds
    
    def test_close_fd_stdin(self, file_ops):
        assert file_ops.close_fd(0) is True
        assert 0 in file_ops._fds  # Standard fds not removed
    
    def test_close_fd_stdout(self, file_ops):
        assert file_ops.close_fd(1) is True
    
    def test_close_fd_stderr(self, file_ops):
        assert file_ops.close_fd(2) is True


class TestVirtualFiles:
    """Tests for virtual file operations."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        return FileOperations(handler)
    
    def test_add_virtual_file(self, file_ops):
        file_ops.add_virtual_file("/custom/file", b"content")
        assert file_ops._vfs["/custom/file"] == b"content"
    
    def test_get_virtual_file(self, file_ops):
        file_ops._vfs["/test"] = b"data"
        result = file_ops.get_virtual_file("/test")
        assert result == b"data"
    
    def test_get_virtual_file_not_found(self, file_ops):
        result = file_ops.get_virtual_file("/nonexistent")
        assert result is None


class TestSysOpenClose:
    """Tests for open and close syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        emulator = MagicMock()
        emulator.pointer_size = 8
        memory = MagicMock()
        memory.read_string.return_value = "/proc/self/cmdline"
        emulator.memory = memory
        handler._emulator = emulator
        handler.get_emulator_virtual_file.return_value = None
        return FileOperations(handler)
    
    def test_sys_openat_vfs_file(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        file_ops._emulator.memory.read_string.return_value = "/proc/self/cmdline"
        fd = file_ops.sys_openat(AtFlags.AT_FDCWD, 0x1000, 0, 0)
        assert fd >= 3
        assert fd in file_ops._fds
    
    def test_sys_open_delegates_to_openat(self, file_ops):
        file_ops._emulator.memory.read_string.return_value = "/proc/self/cmdline"
        fd = file_ops.sys_open(0x1000, 0, 0)
        assert fd >= 3
    
    def test_sys_close_valid_fd(self, file_ops):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        file_ops._fds[5] = FileDescriptor(5, "/test", 0, 0)
        result = file_ops.sys_close(5)
        assert result == 0
    
    def test_sys_close_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_close(999)
        assert result == -Errno.EBADF


class TestSysDup:
    """Tests for dup syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        return FileOperations(handler)
    
    def test_sys_dup_valid(self, file_ops):
        newfd = file_ops.sys_dup(0)  # dup stdin
        assert newfd >= 3
        assert file_ops._fds[newfd].path == "/dev/stdin"
    
    def test_sys_dup_invalid(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_dup(999)
        assert result == -Errno.EBADF
    
    def test_sys_dup3_valid(self, file_ops):
        result = file_ops.sys_dup3(0, 10, 0)
        assert result == 10
        assert file_ops._fds[10].path == "/dev/stdin"
    
    def test_sys_dup3_same_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_dup3(0, 0, 0)
        assert result == -Errno.EINVAL
    
    def test_sys_dup3_invalid_oldfd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_dup3(999, 10, 0)
        assert result == -Errno.EBADF


class TestSysPipe:
    """Tests for pipe2 syscall."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        return FileOperations(handler)
    
    def test_sys_pipe2_creates_pair(self, file_ops):
        result = file_ops.sys_pipe2(0x1000, 0)
        assert result == 0
        # Should have created 2 new file descriptors
        assert 3 in file_ops._fds
        assert 4 in file_ops._fds
        assert file_ops._fds[3].is_pipe is True
        assert file_ops._fds[4].is_pipe is True


class TestSysReadWrite:
    """Tests for read/write syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read.return_value = b"test data"
        fo = FileOperations(handler)
        # Add a test file
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0, data=b"file content")
        return fo
    
    def test_sys_read_regular_file(self, file_ops):
        result = file_ops.sys_read(5, 0x1000, 100)
        assert result == len(b"file content")
    
    def test_sys_read_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_read(999, 0x1000, 100)
        assert result == -Errno.EBADF
    
    def test_sys_read_dev_urandom(self, file_ops):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        file_ops._fds[10] = FileDescriptor(10, "/dev/urandom", 0, 0)
        result = file_ops.sys_read(10, 0x1000, 16)
        assert result == 16
    
    def test_sys_read_dev_zero(self, file_ops):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        file_ops._fds[10] = FileDescriptor(10, "/dev/zero", 0, 0)
        result = file_ops.sys_read(10, 0x1000, 16)
        assert result == 16
    
    def test_sys_read_dev_null(self, file_ops):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        file_ops._fds[10] = FileDescriptor(10, "/dev/null", 0, 0)
        result = file_ops.sys_read(10, 0x1000, 16)
        assert result == 0
    
    def test_sys_write_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_write(999, 0x1000, 10)
        assert result == -Errno.EBADF
    
    def test_sys_write_regular_file(self, file_ops):
        result = file_ops.sys_write(5, 0x1000, 10)
        assert result == 10


class TestSysPreadPwrite:
    """Tests for pread64/pwrite64 syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read.return_value = b"new data"
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0, data=b"0123456789")
        return fo
    
    def test_sys_pread64_valid(self, file_ops):
        result = file_ops.sys_pread64(5, 0x1000, 5, 2)
        assert result == 5
    
    def test_sys_pread64_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_pread64(999, 0x1000, 5, 0)
        assert result == -Errno.EBADF
    
    def test_sys_pwrite64_valid(self, file_ops):
        result = file_ops.sys_pwrite64(5, 0x1000, 8, 0)
        assert result == 8
    
    def test_sys_pwrite64_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_pwrite64(999, 0x1000, 8, 0)
        assert result == -Errno.EBADF


class TestSysLseek:
    """Tests for lseek syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0, data=b"0123456789")
        return fo
    
    def test_sys_lseek_set(self, file_ops):
        from pyunidbg.android.syscalls.defs import SeekWhence
        result = file_ops.sys_lseek(5, 5, SeekWhence.SEEK_SET)
        assert result == 5
        assert file_ops._fds[5].position == 5
    
    def test_sys_lseek_cur(self, file_ops):
        from pyunidbg.android.syscalls.defs import SeekWhence
        file_ops._fds[5].position = 3
        result = file_ops.sys_lseek(5, 2, SeekWhence.SEEK_CUR)
        assert result == 5
    
    def test_sys_lseek_end(self, file_ops):
        from pyunidbg.android.syscalls.defs import SeekWhence
        result = file_ops.sys_lseek(5, -2, SeekWhence.SEEK_END)
        assert result == 8
    
    def test_sys_lseek_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno, SeekWhence
        result = file_ops.sys_lseek(999, 0, SeekWhence.SEEK_SET)
        assert result == -Errno.EBADF
    
    def test_sys_lseek_pipe_fails(self, file_ops):
        from pyunidbg.android.syscalls.file_ops import FileDescriptor
        from pyunidbg.android.syscalls.defs import Errno, SeekWhence
        file_ops._fds[10] = FileDescriptor(10, "[pipe:10]", 0, 0, is_pipe=True)
        result = file_ops.sys_lseek(10, 0, SeekWhence.SEEK_SET)
        assert result == -Errno.ESPIPE
    
    def test_sys_lseek_invalid_whence(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_lseek(5, 0, 99)
        assert result == -Errno.EINVAL


class TestSysFstat:
    """Tests for fstat syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0, data=b"content")
        return fo
    
    def test_sys_fstat_valid(self, file_ops):
        result = file_ops.sys_fstat(5, 0x1000)
        assert result == 0
    
    def test_sys_fstat_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_fstat(999, 0x1000)
        assert result == -Errno.EBADF


class TestSysStatfs:
    """Tests for statfs syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0)
        return fo
    
    def test_sys_statfs(self, file_ops):
        result = file_ops.sys_statfs(0x1000, 0x2000)
        assert result == 0
    
    def test_sys_fstatfs_valid(self, file_ops):
        result = file_ops.sys_fstatfs(5, 0x2000)
        assert result == 0
    
    def test_sys_fstatfs_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_fstatfs(999, 0x2000)
        assert result == -Errno.EBADF


class TestSysCwd:
    """Tests for getcwd/chdir syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read_string.return_value = "/new/dir"
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test/dir", 0, 0, is_directory=True)
        return fo
    
    def test_sys_getcwd(self, file_ops):
        result = file_ops.sys_getcwd(0x1000, 256)
        assert result == 0x1000
    
    def test_sys_getcwd_buffer_too_small(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_getcwd(0x1000, 5)
        assert result == -Errno.ERANGE
    
    def test_sys_chdir(self, file_ops):
        result = file_ops.sys_chdir(0x1000)
        assert result == 0
    
    def test_sys_fchdir_valid(self, file_ops):
        result = file_ops.sys_fchdir(5)
        assert result == 0
    
    def test_sys_fchdir_invalid(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_fchdir(999)
        assert result == -Errno.EBADF


class TestSysMkdirUnlink:
    """Tests for mkdir/unlink syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read_string.return_value = "/new/dir"
        return FileOperations(handler)
    
    def test_sys_mkdirat(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        result = file_ops.sys_mkdirat(AtFlags.AT_FDCWD, 0x1000, 0o755)
        assert result == 0
        assert "/new/dir/" in file_ops._vfs
    
    def test_sys_unlinkat_file(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        file_ops._vfs["/new/dir"] = b"content"
        result = file_ops.sys_unlinkat(AtFlags.AT_FDCWD, 0x1000, 0)
        assert result == 0
        assert "/new/dir" not in file_ops._vfs


class TestSysRenameLink:
    """Tests for rename/link syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        call_count = [0]
        def mock_read_string(addr):
            call_count[0] += 1
            if call_count[0] % 2 == 1:
                return "/old/path"
            return "/new/path"
        handler._emulator.memory.read_string.side_effect = mock_read_string
        return FileOperations(handler)
    
    def test_sys_renameat(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        file_ops._vfs["/old/path"] = b"content"
        result = file_ops.sys_renameat(AtFlags.AT_FDCWD, 0x1000, AtFlags.AT_FDCWD, 0x2000)
        assert result == 0
    
    def test_sys_linkat(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        file_ops._vfs["/old/path"] = b"content"
        result = file_ops.sys_linkat(AtFlags.AT_FDCWD, 0x1000, AtFlags.AT_FDCWD, 0x2000, 0)
        assert result == 0


class TestSysSymlink:
    """Tests for symlink syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read_string.return_value = "/link/path"
        return FileOperations(handler)
    
    def test_sys_symlinkat(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        result = file_ops.sys_symlinkat(0x1000, AtFlags.AT_FDCWD, 0x2000)
        assert result == 0
    
    def test_sys_readlinkat_proc_self_exe(self, file_ops):
        from pyunidbg.android.syscalls.defs import AtFlags
        file_ops._emulator.memory.read_string.return_value = "/proc/self/exe"
        result = file_ops.sys_readlinkat(AtFlags.AT_FDCWD, 0x1000, 0x2000, 256)
        assert result > 0


class TestSysFcntl:
    """Tests for fcntl syscall."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory = MagicMock()
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0)
        return fo
    
    def test_sys_fcntl_dupfd(self, file_ops):
        from pyunidbg.android.syscalls.defs import FcntlCmd
        result = file_ops.sys_fcntl(5, FcntlCmd.F_DUPFD, 0)
        assert result >= 3
    
    def test_sys_fcntl_getfd(self, file_ops):
        from pyunidbg.android.syscalls.defs import FcntlCmd
        result = file_ops.sys_fcntl(5, FcntlCmd.F_GETFD, 0)
        assert result in (0, 1)
    
    def test_sys_fcntl_setfd(self, file_ops):
        from pyunidbg.android.syscalls.defs import FcntlCmd
        result = file_ops.sys_fcntl(5, FcntlCmd.F_SETFD, 1)
        assert result == 0
    
    def test_sys_fcntl_getfl(self, file_ops):
        from pyunidbg.android.syscalls.defs import FcntlCmd
        result = file_ops.sys_fcntl(5, FcntlCmd.F_GETFL, 0)
        assert result >= 0
    
    def test_sys_fcntl_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno, FcntlCmd
        result = file_ops.sys_fcntl(999, FcntlCmd.F_GETFD, 0)
        assert result == -Errno.EBADF


class TestSysReadvWritev:
    """Tests for readv/writev syscalls."""
    
    @pytest.fixture
    def file_ops(self):
        from pyunidbg.android.syscalls.file_ops import FileOperations, FileDescriptor
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        memory = MagicMock()
        memory.read_ptr.side_effect = [0x2000, 10, 0x3000, 10]  # Two iov entries
        memory.read.return_value = b"test data"
        handler._emulator.memory = memory
        fo = FileOperations(handler)
        fo._fds[5] = FileDescriptor(5, "/test", 0, 0, data=b"file content data")
        return fo
    
    def test_sys_readv_valid(self, file_ops):
        result = file_ops.sys_readv(5, 0x1000, 1)
        assert result >= 0
    
    def test_sys_readv_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_readv(999, 0x1000, 1)
        assert result == -Errno.EBADF
    
    def test_sys_writev_valid(self, file_ops):
        result = file_ops.sys_writev(5, 0x1000, 1)
        assert result >= 0
    
    def test_sys_writev_invalid_fd(self, file_ops):
        from pyunidbg.android.syscalls.defs import Errno
        result = file_ops.sys_writev(999, 0x1000, 1)
        assert result == -Errno.EBADF
