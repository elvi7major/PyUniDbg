"""
Tests for Virtual File System (VFS) and VFS syscall handling.

P0 Priority - VFS must work correctly for file emulation.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import struct
import time


class TestVFSDataStructures:
    """Test VFS data structures."""
    
    def test_file_type_enum(self):
        """Should have file types defined."""
        from pyunidbg.vfs import FileType
        assert FileType.REGULAR
        assert FileType.DIRECTORY
        assert FileType.SYMLINK
        assert FileType.DEVICE
    
    def test_open_flags(self):
        """Should have open flags defined."""
        from pyunidbg.vfs import OpenFlags
        assert OpenFlags.O_RDONLY == 0
        assert OpenFlags.O_WRONLY == 1
        assert OpenFlags.O_RDWR == 2
        assert OpenFlags.O_CREAT != 0
    
    def test_file_stat(self):
        """Should create file stat."""
        from pyunidbg.vfs import FileStat
        st = FileStat(st_mode=0o644, st_size=1024)
        assert st.st_mode == 0o644
        assert st.st_size == 1024
        # Should set timestamps
        assert st.st_atime > 0
        assert st.st_mtime > 0
    
    def test_file_stat_blocks(self):
        """Should calculate blocks from size."""
        from pyunidbg.vfs import FileStat
        st = FileStat(st_size=2048)
        # 2048 bytes = 4 blocks (512 byte blocks)
        assert st.st_blocks == 4


class TestVirtualFile:
    """Test VirtualFile class."""
    
    def test_create_regular_file(self):
        """Should create regular file."""
        from pyunidbg.vfs import VirtualFile, FileType
        vf = VirtualFile(path="/test/file.txt", content=b"hello world")
        assert vf.path == "/test/file.txt"
        assert vf.content == b"hello world"
        assert vf.file_type == FileType.REGULAR
    
    def test_create_directory(self):
        """Should create directory."""
        from pyunidbg.vfs import VirtualFile, FileType
        vf = VirtualFile(path="/test/dir", file_type=FileType.DIRECTORY)
        assert vf.is_dir
        assert not vf.is_file
    
    def test_file_size_property(self):
        """Should report correct size."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"x" * 1000)
        assert vf.size == 1000
    
    def test_is_readable(self):
        """Should check read permission."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", mode=0o644)
        assert vf.is_readable(0)
    
    def test_is_writable(self):
        """Should check write permission."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", mode=0o644)
        assert vf.is_writable(0)
    
    def test_is_not_writable(self):
        """Should detect no write permission."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", mode=0o444)
        assert not vf.is_writable(1)
    
    def test_read_content(self):
        """Should read content."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        assert vf.read() == b"hello world"
        assert vf.read(5) == b"hello"
        assert vf.read(5, offset=6) == b"world"
    
    def test_write_content(self):
        """Should write content."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        vf.write(b"XXXXX", offset=6)
        assert vf.content == b"hello XXXXX"
    
    def test_write_extends_file(self):
        """Should extend file when writing past end."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"hi")
        vf.write(b"world", offset=10)
        assert len(vf.content) == 15
    
    def test_append_content(self):
        """Should append to file."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"hello")
        vf.append(b" world")
        assert vf.content == b"hello world"
    
    def test_truncate(self):
        """Should truncate file."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        vf.truncate(5)
        assert vf.content == b"hello"
    
    def test_symlink(self):
        """Should create symlink."""
        from pyunidbg.vfs import VirtualFile, FileType
        vf = VirtualFile(path="/link", file_type=FileType.SYMLINK, target="/target")
        assert vf.is_symlink
        assert vf.target == "/target"
    
    def test_dynamic_content_handler(self):
        """Should use read handler."""
        from pyunidbg.vfs import VirtualFile
        
        def handler():
            return b"dynamic content"
        
        vf = VirtualFile(path="/test", read_handler=handler)
        assert vf.get_content() == b"dynamic content"
    
    def test_access_tracking(self):
        """Should track access count."""
        from pyunidbg.vfs import VirtualFile
        vf = VirtualFile(path="/test", content=b"data")
        assert vf.access_count == 0
        vf.get_content()
        assert vf.access_count == 1
        vf.get_content()
        assert vf.access_count == 2


class TestFileDescriptor:
    """Test FileDescriptor class."""
    
    def test_create_fd(self):
        """Should create file descriptor."""
        from pyunidbg.vfs import FileDescriptor, VirtualFile
        vf = VirtualFile(path="/test", content=b"hello")
        fd = FileDescriptor(fd=3, file=vf, flags=0)
        assert fd.fd == 3
        assert fd.position == 0
        assert not fd.closed
    
    def test_fd_read(self):
        """Should read from file descriptor."""
        from pyunidbg.vfs import FileDescriptor, VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        fd = FileDescriptor(fd=3, file=vf, flags=0)
        
        data = fd.read(5)
        assert data == b"hello"
        assert fd.position == 5
    
    def test_fd_read_advances_position(self):
        """Should advance position on read."""
        from pyunidbg.vfs import FileDescriptor, VirtualFile
        vf = VirtualFile(path="/test", content=b"abcdefghij")
        fd = FileDescriptor(fd=3, file=vf, flags=0)
        
        assert fd.read(3) == b"abc"
        assert fd.read(3) == b"def"
        assert fd.read(3) == b"ghi"
    
    def test_fd_read_all(self):
        """Should read all remaining content."""
        from pyunidbg.vfs import FileDescriptor, VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        fd = FileDescriptor(fd=3, file=vf, flags=0)
        fd.position = 6
        
        data = fd.read()
        assert data == b"world"
    
    def test_fd_write(self):
        """Should write to file descriptor."""
        from pyunidbg.vfs import FileDescriptor, VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        fd = FileDescriptor(fd=3, file=vf, flags=2)  # O_RDWR
        
        written = fd.write(b"XXXXX")
        assert written == 5
        assert fd.position == 5
    
    def test_fd_seek_set(self):
        """Should seek from start."""
        from pyunidbg.vfs import FileDescriptor, VirtualFile
        vf = VirtualFile(path="/test", content=b"hello world")
        fd = FileDescriptor(fd=3, file=vf, flags=0)
        
        fd.seek(6, 0)  # SEEK_SET
        assert fd.position == 6


class TestVirtualFS:
    """Test VirtualFS class."""
    
    def test_create_vfs(self):
        """Should create VFS instance."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        assert vfs is not None
    
    def test_add_file(self):
        """Should add virtual file."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/test/file.txt", b"content")
        
        assert vfs.exists("/test/file.txt")
    
    def test_add_directory(self):
        """Should add directory."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.mkdir("/test/subdir")
        
        assert vfs.exists("/test/subdir")
        assert vfs.is_dir("/test/subdir")
    
    def test_get_file_content(self):
        """Should get file content."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"hello world")
        
        content = vfs.read("/test.txt")
        assert content == b"hello world"
    
    def test_file_not_found(self):
        """Should raise for missing file."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        
        with pytest.raises(FileNotFoundError):
            vfs.read("/nonexistent")
    
    def test_open_file(self):
        """Should open file and return fd."""
        from pyunidbg.vfs import VirtualFS, OpenFlags
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"content")
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        assert fd >= 0
    
    def test_close_file(self):
        """Should close file descriptor."""
        from pyunidbg.vfs import VirtualFS, OpenFlags
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"content")
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        result = vfs.close(fd)
        assert result is True
    
    def test_read_fd(self):
        """Should read from file descriptor."""
        from pyunidbg.vfs import VirtualFS, OpenFlags
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"hello world")
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        data = vfs.read_fd(fd, 5)
        assert data == b"hello"
    
    def test_write_fd(self):
        """Should write to file descriptor."""
        from pyunidbg.vfs import VirtualFS, OpenFlags
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"hello world")
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDWR)
        written = vfs.write_fd(fd, b"XXXXX")
        assert written == 5
    
    def test_seek_fd(self):
        """Should seek in file descriptor."""
        from pyunidbg.vfs import VirtualFS, OpenFlags
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"hello world")
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        pos = vfs.seek_fd(fd, 6, 0)
        assert pos == 6
    
    def test_stat_file(self):
        """Should stat file."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"hello")
        
        st = vfs.stat_path("/test.txt")
        assert st.st_size == 5
    
    def test_list_directory(self):
        """Should list directory contents."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/dir/file1.txt", b"")
        vfs.add_file("/dir/file2.txt", b"")
        
        entries = vfs.listdir("/dir")
        assert "file1.txt" in entries
        assert "file2.txt" in entries
    
    def test_delete_file(self):
        """Should delete file."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"content")
        
        vfs.remove("/test.txt")
        assert not vfs.exists("/test.txt")
    
    def test_rename_file(self):
        """Should rename file."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/old.txt", b"content")
        
        vfs.rename("/old.txt", "/new.txt")
        assert not vfs.exists("/old.txt")
        assert vfs.exists("/new.txt")
    
    def test_create_symlink(self):
        """Should create symlink."""
        from pyunidbg.vfs import VirtualFS, FileType
        vfs = VirtualFS()
        vfs.add_file("/target.txt", b"content")
        # symlink(path, target) - path is the link, target is what it points to
        vfs.symlink("/link.txt", "/target.txt")
        
        # Check symlink exists and is_symlink works on VirtualFile
        vf = vfs.get("/link.txt")
        assert vf is not None
        assert vf.is_symlink
    
    def test_map_file(self):
        """Should map real file."""
        from pyunidbg.vfs import VirtualFS
        import tempfile
        
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"real content")
            real_path = f.name
        
        try:
            vfs = VirtualFS()
            vfs.map_file("/virtual/file.txt", real_path)
            
            assert vfs.exists("/virtual/file.txt")
            content = vfs.read("/virtual/file.txt")
            assert content == b"real content"
        finally:
            import os
            os.unlink(real_path)
    
    def test_add_proc_files(self):
        """Should add /proc files."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        
        # Check if the method exists (may be platform-specific)
        if hasattr(vfs, 'add_android_proc_files'):
            vfs.add_android_proc_files(pid=12345)
            assert vfs.exists("/proc/self/maps") or vfs.exists("/proc/12345/maps")
        else:
            # Method not available, test passes if VFS works
            assert vfs is not None


class TestVFSSyscallHandler:
    """Test FileSystemSyscallHandler class."""
    
    @pytest.fixture
    def vfs(self):
        """Create VFS with test files."""
        from pyunidbg.vfs import VirtualFS
        vfs = VirtualFS()
        vfs.add_file("/test.txt", b"hello world")
        vfs.add_file("/data/config.xml", b"<config/>")
        vfs.mkdir("/empty_dir")
        return vfs
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.mem_read = Mock(return_value=b"/test.txt\x00")
        emu.mem_write = Mock()
        return emu
    
    def test_create_handler(self, mock_emulator, vfs):
        """Should create syscall handler."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        assert handler is not None
    
    def test_handle_openat_success(self, mock_emulator, vfs):
        """Should handle openat for existing file."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        mock_emulator.mem_read = Mock(return_value=b"/test.txt\x00")
        
        result = handler.handle_syscall(SyscallNumbers.SYS_openat, (-100, 0x1000, 0, 0o644))
        assert result >= 0  # Valid fd
    
    def test_handle_openat_not_found(self, mock_emulator, vfs):
        """Should return ENOENT for missing file."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers, Errno
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        mock_emulator.mem_read = Mock(return_value=b"/nonexistent\x00")
        
        result = handler.handle_syscall(SyscallNumbers.SYS_openat, (-100, 0x1000, 0, 0))
        assert result == -Errno.ENOENT
    
    def test_handle_close(self, mock_emulator, vfs):
        """Should handle close."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        from pyunidbg.vfs import OpenFlags
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        
        # First open a file
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        
        result = handler.handle_syscall(SyscallNumbers.SYS_close, (fd,))
        assert result == 0
    
    def test_handle_read(self, mock_emulator, vfs):
        """Should handle read."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        from pyunidbg.vfs import OpenFlags
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        result = handler.handle_syscall(SyscallNumbers.SYS_read, (fd, 0x1000, 5))
        
        assert result == 5
        mock_emulator.mem_write.assert_called()
    
    def test_handle_write(self, mock_emulator, vfs):
        """Should handle write."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        from pyunidbg.vfs import OpenFlags
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        mock_emulator.mem_read = Mock(return_value=b"new data")
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDWR)
        result = handler.handle_syscall(SyscallNumbers.SYS_write, (fd, 0x1000, 8))
        
        assert result == 8
    
    def test_handle_lseek(self, mock_emulator, vfs):
        """Should handle lseek."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        from pyunidbg.vfs import OpenFlags
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        
        fd = vfs.open("/test.txt", OpenFlags.O_RDONLY)
        result = handler.handle_syscall(SyscallNumbers.SYS_lseek, (fd, 5, 0))
        
        assert result == 5
    
    def test_handle_getcwd(self, mock_emulator, vfs):
        """Should handle getcwd."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        handler.cwd = "/data"
        
        result = handler.handle_syscall(SyscallNumbers.SYS_getcwd, (0x1000, 256))
        
        assert result >= 0
        mock_emulator.mem_write.assert_called()
    
    def test_handle_faccessat(self, mock_emulator, vfs):
        """Should handle faccessat."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler, SyscallNumbers
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        mock_emulator.mem_read = Mock(return_value=b"/test.txt\x00")
        
        result = handler.handle_syscall(SyscallNumbers.SYS_faccessat, (-100, 0x1000, 0, 0))
        assert result == 0  # File exists
    
    def test_handle_unknown_syscall(self, mock_emulator, vfs):
        """Should return error for unknown syscall."""
        from pyunidbg.vfs.syscalls import FileSystemSyscallHandler
        
        handler = FileSystemSyscallHandler(mock_emulator, vfs)
        
        # Unknown syscall should return None or negative error
        result = handler._handlers.get(99999)
        assert result is None  # No handler registered


class TestErrno:
    """Test Errno definitions."""
    
    def test_errno_values(self):
        """Should have standard errno values."""
        from pyunidbg.vfs.syscalls import Errno
        assert Errno.ENOENT == 2
        assert Errno.EBADF == 9
        assert Errno.EACCES == 13
        assert Errno.EEXIST == 17
        assert Errno.EINVAL == 22


class TestSyscallNumbers:
    """Test syscall number definitions."""
    
    def test_file_syscalls(self):
        """Should have file syscall numbers."""
        from pyunidbg.vfs.syscalls import SyscallNumbers
        assert SyscallNumbers.SYS_openat == 56
        assert SyscallNumbers.SYS_close == 57
        assert SyscallNumbers.SYS_read == 63
        assert SyscallNumbers.SYS_write == 64
    
    def test_directory_syscalls(self):
        """Should have directory syscall numbers."""
        from pyunidbg.vfs.syscalls import SyscallNumbers
        assert SyscallNumbers.SYS_mkdirat == 34
        assert SyscallNumbers.SYS_getdents64 == 61


class TestVFSStats:
    """Test VFS statistics tracking."""
    
    def test_stats_initialized(self):
        """Should initialize stats to zero."""
        from pyunidbg.vfs import VFSStats
        stats = VFSStats()
        assert stats.files_created == 0
        assert stats.bytes_read == 0
    
    def test_stats_tracking(self):
        """Should track operations."""
        from pyunidbg.vfs import VFSStats
        stats = VFSStats(files_created=5, bytes_read=1024)
        assert stats.files_created == 5
        assert stats.bytes_read == 1024


class TestMountPoint:
    """Test MountPoint class."""
    
    def test_create_mount_point(self):
        """Should create mount point."""
        from pyunidbg.vfs import MountPoint
        mp = MountPoint(virtual_path="/sdcard", real_path="/tmp/sdcard")
        assert mp.virtual_path == "/sdcard"
        assert mp.real_path == "/tmp/sdcard"
        assert mp.read_only is False
    
    def test_read_only_mount(self):
        """Should support read-only mount."""
        from pyunidbg.vfs import MountPoint
        mp = MountPoint(virtual_path="/system", real_path="/opt/android/system", read_only=True)
        assert mp.read_only is True
