"""Comprehensive tests for android/syscalls/network_ops.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock
import struct


class TestSocketDescriptor:
    """Tests for SocketDescriptor dataclass."""
    
    def test_socket_descriptor_creation(self):
        """Test SocketDescriptor creation with defaults."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        sock = SocketDescriptor(fd=10, domain=2, sock_type=1, protocol=0)
        assert sock.fd == 10
        assert sock.domain == 2
        assert sock.sock_type == 1
        assert sock.protocol == 0
        assert sock.bound_addr == b""
        assert sock.connected_addr == b""
        assert sock.listening == False
        assert sock.backlog == 0
        assert sock.recv_buffer == b""
        assert sock.send_buffer == b""
        assert sock.options == {}
        assert sock.blocking == True
    
    def test_socket_descriptor_with_addresses(self):
        """Test SocketDescriptor with addresses."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        sock = SocketDescriptor(
            fd=11, domain=2, sock_type=1, protocol=6,
            bound_addr=b"\x02\x00\x00\x50\x7f\x00\x00\x01",
            connected_addr=b"\x02\x00\x00\x80\xc0\xa8\x01\x01"
        )
        assert sock.bound_addr == b"\x02\x00\x00\x50\x7f\x00\x00\x01"
        assert sock.connected_addr == b"\x02\x00\x00\x80\xc0\xa8\x01\x01"
    
    def test_socket_descriptor_non_blocking(self):
        """Test non-blocking socket descriptor."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        sock = SocketDescriptor(fd=12, domain=2, sock_type=1, protocol=0, blocking=False)
        assert sock.blocking == False


class TestNetworkOperationsInit:
    """Tests for NetworkOperations initialization."""
    
    @pytest.fixture
    def mock_handler(self):
        """Create mock syscall handler."""
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler.file_ops = Mock()
        handler.file_ops.alloc_fd = Mock(return_value=3)
        handler.file_ops.add_fd = Mock()
        return handler
    
    def test_creation(self, mock_handler):
        """Test NetworkOperations creation."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        ops = NetworkOperations(mock_handler)
        assert ops._handler == mock_handler
        assert ops._emulator == mock_handler._emulator
        assert ops._sockets == {}
        assert ops._epoll_fds == {}
        assert ops._eventfds == {}
        assert ops._timerfds == {}


class TestSocketCreation:
    """Tests for socket creation syscalls."""
    
    @pytest.fixture
    def network_ops(self):
        """Create NetworkOperations instance."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.write_u32 = Mock()
        handler.file_ops = Mock()
        handler.file_ops.alloc_fd = Mock(side_effect=[3, 4, 5, 6, 7])
        handler.file_ops.add_fd = Mock()
        return NetworkOperations(handler)
    
    def test_sys_socket_tcp(self, network_ops):
        """Test creating TCP socket."""
        fd = network_ops.sys_socket(2, 1, 6)  # AF_INET, SOCK_STREAM, IPPROTO_TCP
        assert fd == 3
        assert fd in network_ops._sockets
        sock = network_ops._sockets[fd]
        assert sock.domain == 2
        assert sock.sock_type == 1
        assert sock.protocol == 6
        assert sock.blocking == True
    
    def test_sys_socket_udp(self, network_ops):
        """Test creating UDP socket."""
        fd = network_ops.sys_socket(2, 2, 17)  # AF_INET, SOCK_DGRAM, IPPROTO_UDP
        assert fd == 3
        sock = network_ops._sockets[fd]
        assert sock.sock_type == 2
    
    def test_sys_socket_nonblocking(self, network_ops):
        """Test creating non-blocking socket."""
        from pyunidbg.android.syscalls.defs import SocketType
        fd = network_ops.sys_socket(2, 1 | SocketType.SOCK_NONBLOCK, 0)
        assert fd == 3
        sock = network_ops._sockets[fd]
        assert sock.blocking == False
    
    def test_sys_socketpair(self, network_ops):
        """Test creating socket pair."""
        sv_addr = 0x10000
        result = network_ops.sys_socketpair(1, 1, 0, sv_addr)  # AF_UNIX, SOCK_STREAM
        assert result == 0
        network_ops._emulator.memory.write_u32.assert_called()


class TestSocketOperations:
    """Tests for socket operation syscalls."""
    
    @pytest.fixture
    def network_ops_with_socket(self):
        """Create NetworkOperations with a socket."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations, SocketDescriptor
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.read = Mock(return_value=b"\x02\x00\x00\x50\x7f\x00\x00\x01")
        handler._emulator.memory.read_u32 = Mock(return_value=16)
        handler._emulator.memory.write = Mock()
        handler._emulator.memory.write_u32 = Mock()
        handler.file_ops = Mock()
        
        ops = NetworkOperations(handler)
        ops._sockets[10] = SocketDescriptor(fd=10, domain=2, sock_type=1, protocol=6)
        return ops
    
    def test_sys_bind(self, network_ops_with_socket):
        """Test bind syscall."""
        result = network_ops_with_socket.sys_bind(10, 0x1000, 16)
        assert result == 0
        sock = network_ops_with_socket._sockets[10]
        assert sock.bound_addr != b""
    
    def test_sys_bind_invalid_fd(self, network_ops_with_socket):
        """Test bind with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_bind(999, 0x1000, 16)
        assert result == -Errno.EBADF
    
    def test_sys_listen(self, network_ops_with_socket):
        """Test listen syscall."""
        result = network_ops_with_socket.sys_listen(10, 5)
        assert result == 0
        sock = network_ops_with_socket._sockets[10]
        assert sock.listening == True
        assert sock.backlog == 5
    
    def test_sys_listen_invalid_fd(self, network_ops_with_socket):
        """Test listen with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_listen(999, 5)
        assert result == -Errno.EBADF
    
    def test_sys_accept_not_listening(self, network_ops_with_socket):
        """Test accept on non-listening socket."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_accept(10, 0, 0)
        assert result == -Errno.EINVAL
    
    def test_sys_accept_listening_blocking(self, network_ops_with_socket):
        """Test accept on blocking listening socket."""
        from pyunidbg.android.syscalls.defs import Errno
        network_ops_with_socket._sockets[10].listening = True
        result = network_ops_with_socket.sys_accept(10, 0, 0)
        assert result == -Errno.ECONNABORTED
    
    def test_sys_accept_listening_nonblocking(self, network_ops_with_socket):
        """Test accept on non-blocking listening socket."""
        from pyunidbg.android.syscalls.defs import Errno
        network_ops_with_socket._sockets[10].listening = True
        network_ops_with_socket._sockets[10].blocking = False
        result = network_ops_with_socket.sys_accept(10, 0, 0)
        assert result == -Errno.EAGAIN
    
    def test_sys_accept_invalid_fd(self, network_ops_with_socket):
        """Test accept with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_accept(999, 0, 0)
        assert result == -Errno.EBADF
    
    def test_sys_accept4(self, network_ops_with_socket):
        """Test accept4 syscall."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_accept4(10, 0, 0, 0)
        assert result == -Errno.EINVAL  # Not listening
    
    def test_sys_connect(self, network_ops_with_socket):
        """Test connect syscall."""
        result = network_ops_with_socket.sys_connect(10, 0x2000, 16)
        assert result == 0
        sock = network_ops_with_socket._sockets[10]
        assert sock.connected_addr != b""
    
    def test_sys_connect_invalid_fd(self, network_ops_with_socket):
        """Test connect with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_connect(999, 0x2000, 16)
        assert result == -Errno.EBADF
    
    def test_sys_shutdown(self, network_ops_with_socket):
        """Test shutdown syscall."""
        result = network_ops_with_socket.sys_shutdown(10, 2)  # SHUT_RDWR
        assert result == 0
    
    def test_sys_shutdown_invalid_fd(self, network_ops_with_socket):
        """Test shutdown with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_shutdown(999, 2)
        assert result == -Errno.EBADF


class TestSocketInfo:
    """Tests for socket info syscalls."""
    
    @pytest.fixture
    def network_ops_with_bound_socket(self):
        """Create NetworkOperations with a bound socket."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations, SocketDescriptor
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.read_u32 = Mock(return_value=16)
        handler._emulator.memory.write = Mock()
        handler._emulator.memory.write_u32 = Mock()
        handler.file_ops = Mock()
        
        ops = NetworkOperations(handler)
        ops._sockets[10] = SocketDescriptor(
            fd=10, domain=2, sock_type=1, protocol=6,
            bound_addr=b"\x02\x00\x00\x50\x7f\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00"
        )
        return ops
    
    def test_sys_getsockname(self, network_ops_with_bound_socket):
        """Test getsockname syscall."""
        result = network_ops_with_bound_socket.sys_getsockname(10, 0x1000, 0x2000)
        assert result == 0
        network_ops_with_bound_socket._emulator.memory.write.assert_called()
    
    def test_sys_getsockname_unbound(self, network_ops_with_bound_socket):
        """Test getsockname on unbound socket."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        network_ops_with_bound_socket._sockets[11] = SocketDescriptor(
            fd=11, domain=2, sock_type=1, protocol=6
        )
        result = network_ops_with_bound_socket.sys_getsockname(11, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockname_invalid_fd(self, network_ops_with_bound_socket):
        """Test getsockname with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_bound_socket.sys_getsockname(999, 0, 0)
        assert result == -Errno.EBADF
    
    def test_sys_getpeername_connected(self, network_ops_with_bound_socket):
        """Test getpeername on connected socket."""
        network_ops_with_bound_socket._sockets[10].connected_addr = b"\x02\x00\x00\x80\xc0\xa8\x01\x01"
        result = network_ops_with_bound_socket.sys_getpeername(10, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getpeername_not_connected(self, network_ops_with_bound_socket):
        """Test getpeername on non-connected socket."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_bound_socket.sys_getpeername(10, 0x1000, 0x2000)
        assert result == -Errno.ENOTCONN
    
    def test_sys_getpeername_invalid_fd(self, network_ops_with_bound_socket):
        """Test getpeername with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_bound_socket.sys_getpeername(999, 0, 0)
        assert result == -Errno.EBADF


class TestSocketOptions:
    """Tests for socket option syscalls."""
    
    @pytest.fixture
    def network_ops_with_socket(self):
        """Create NetworkOperations with a socket."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations, SocketDescriptor
        handler = Mock()
        handler._emulator = Mock()
        handler._emulator.memory = Mock()
        handler._emulator.memory.read = Mock(return_value=b"\x01\x00\x00\x00")
        handler._emulator.memory.write_u32 = Mock()
        handler.file_ops = Mock()
        
        ops = NetworkOperations(handler)
        ops._sockets[10] = SocketDescriptor(fd=10, domain=2, sock_type=1, protocol=6)
        return ops
    
    def test_sys_setsockopt(self, network_ops_with_socket):
        """Test setsockopt syscall."""
        result = network_ops_with_socket.sys_setsockopt(10, 1, 2, 0x1000, 4)  # SOL_SOCKET, SO_REUSEADDR
        assert result == 0
        sock = network_ops_with_socket._sockets[10]
        assert (1, 2) in sock.options
    
    def test_sys_setsockopt_invalid_fd(self, network_ops_with_socket):
        """Test setsockopt with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_setsockopt(999, 1, 2, 0x1000, 4)
        assert result == -Errno.EBADF
    
    def test_sys_getsockopt_so_error(self, network_ops_with_socket):
        """Test getsockopt SO_ERROR."""
        result = network_ops_with_socket.sys_getsockopt(10, 1, 4, 0x1000, 0x2000)  # SOL_SOCKET, SO_ERROR
        assert result == 0
    
    def test_sys_getsockopt_so_type(self, network_ops_with_socket):
        """Test getsockopt SO_TYPE."""
        result = network_ops_with_socket.sys_getsockopt(10, 1, 3, 0x1000, 0x2000)  # SOL_SOCKET, SO_TYPE
        assert result == 0
    
    def test_sys_getsockopt_so_sndbuf(self, network_ops_with_socket):
        """Test getsockopt SO_SNDBUF."""
        result = network_ops_with_socket.sys_getsockopt(10, 1, 7, 0x1000, 0x2000)  # SOL_SOCKET, SO_SNDBUF
        assert result == 0
    
    def test_sys_getsockopt_invalid_fd(self, network_ops_with_socket):
        """Test getsockopt with invalid fd."""
        from pyunidbg.android.syscalls.defs import Errno
        result = network_ops_with_socket.sys_getsockopt(999, 1, 4, 0, 0)
        assert result == -Errno.EBADF
