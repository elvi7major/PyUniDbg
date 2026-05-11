"""
Comprehensive tests for pyunidbg.android.syscalls.network_ops module.
"""

import pytest
from unittest.mock import MagicMock


class TestSocketDescriptor:
    """Tests for SocketDescriptor dataclass."""
    
    def test_socket_descriptor_creation(self):
        """Test SocketDescriptor creation."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        sock = SocketDescriptor(fd=5, domain=2, sock_type=1, protocol=6)
        assert sock.fd == 5
        assert sock.domain == 2
        assert sock.sock_type == 1
        assert sock.protocol == 6
    
    def test_socket_descriptor_defaults(self):
        """Test SocketDescriptor default values."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        sock = SocketDescriptor(fd=5, domain=2, sock_type=1, protocol=6)
        assert sock.bound_addr == b""
        assert sock.connected_addr == b""
        assert sock.listening is False
        assert sock.backlog == 0
        assert sock.recv_buffer == b""
        assert sock.send_buffer == b""
        assert sock.options == {}
        assert sock.blocking is True
    
    def test_socket_descriptor_custom_values(self):
        """Test SocketDescriptor with custom values."""
        from pyunidbg.android.syscalls.network_ops import SocketDescriptor
        sock = SocketDescriptor(
            fd=5, domain=2, sock_type=1, protocol=6,
            bound_addr=b"\x02\x00\x1f\x90",
            connected_addr=b"\x02\x00\x00\x50",
            listening=True,
            backlog=128,
            blocking=False
        )
        assert sock.bound_addr == b"\x02\x00\x1f\x90"
        assert sock.connected_addr == b"\x02\x00\x00\x50"
        assert sock.listening is True
        assert sock.backlog == 128
        assert sock.blocking is False


class TestNetworkOperationsInit:
    """Tests for NetworkOperations initialization."""
    
    def test_init_sets_handler(self):
        """Test handler is set."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        net_ops = NetworkOperations(handler)
        assert net_ops._handler is handler
    
    def test_init_sets_emulator(self):
        """Test emulator is set from handler."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        emulator = MagicMock()
        handler._emulator = emulator
        net_ops = NetworkOperations(handler)
        assert net_ops._emulator is emulator
    
    def test_init_sockets_empty(self):
        """Test sockets dict is empty."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        net_ops = NetworkOperations(handler)
        assert net_ops._sockets == {}
    
    def test_init_epoll_fds_empty(self):
        """Test epoll_fds dict is empty."""
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        net_ops = NetworkOperations(handler)
        assert net_ops._epoll_fds == {}


class TestSysSocket:
    """Tests for sys_socket method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        return NetworkOperations(handler)
    
    def test_socket_returns_fd(self, net_ops):
        """Test socket returns file descriptor."""
        result = net_ops.sys_socket(2, 1, 6)  # AF_INET, SOCK_STREAM, IPPROTO_TCP
        assert result == 5
    
    def test_socket_creates_descriptor(self, net_ops):
        """Test socket creates SocketDescriptor."""
        fd = net_ops.sys_socket(2, 1, 6)
        assert fd in net_ops._sockets
        sock = net_ops._sockets[fd]
        assert sock.domain == 2
        assert sock.sock_type == 1
        assert sock.protocol == 6
    
    def test_socket_nonblocking_flag(self, net_ops):
        """Test socket with SOCK_NONBLOCK flag."""
        from pyunidbg.android.syscalls.defs import SocketType
        fd = net_ops.sys_socket(2, 1 | SocketType.SOCK_NONBLOCK, 6)
        sock = net_ops._sockets[fd]
        assert sock.blocking is False
    
    def test_socket_adds_to_file_ops(self, net_ops):
        """Test socket adds to file_ops."""
        net_ops.sys_socket(2, 1, 6)
        net_ops._handler.file_ops.add_fd.assert_called()


class TestSysSocketpair:
    """Tests for sys_socketpair method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.side_effect = [5, 6]
        return NetworkOperations(handler)
    
    def test_socketpair_returns_zero(self, net_ops):
        """Test socketpair returns 0 on success."""
        result = net_ops.sys_socketpair(1, 1, 0, 0x1000)
        assert result == 0
    
    def test_socketpair_writes_fds(self, net_ops):
        """Test socketpair writes fds to memory."""
        net_ops.sys_socketpair(1, 1, 0, 0x1000)
        net_ops._emulator.memory.write_u32.assert_any_call(0x1000, 5)
        net_ops._emulator.memory.write_u32.assert_any_call(0x1004, 6)


class TestSysBind:
    """Tests for sys_bind method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.read.return_value = b"\x02\x00\x1f\x90\x7f\x00\x00\x01"
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_bind_success(self, net_ops):
        """Test bind returns 0 on success."""
        result = net_ops.sys_bind(5, 0x1000, 16)
        assert result == 0
    
    def test_bind_stores_address(self, net_ops):
        """Test bind stores bound address."""
        net_ops.sys_bind(5, 0x1000, 16)
        assert net_ops._sockets[5].bound_addr != b""
    
    def test_bind_invalid_fd(self, net_ops):
        """Test bind with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_bind(999, 0x1000, 16)
        assert result == -Errno.EBADF


class TestSysListen:
    """Tests for sys_listen method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_listen_success(self, net_ops):
        """Test listen returns 0 on success."""
        result = net_ops.sys_listen(5, 128)
        assert result == 0
    
    def test_listen_sets_listening(self, net_ops):
        """Test listen sets listening flag."""
        net_ops.sys_listen(5, 128)
        assert net_ops._sockets[5].listening is True
    
    def test_listen_sets_backlog(self, net_ops):
        """Test listen sets backlog."""
        net_ops.sys_listen(5, 256)
        assert net_ops._sockets[5].backlog == 256
    
    def test_listen_invalid_fd(self, net_ops):
        """Test listen with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_listen(999, 128)
        assert result == -Errno.EBADF


class TestSysConnect:
    """Tests for sys_connect method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.read.return_value = b"\x02\x00\x00\x50\x08\x08\x08\x08"
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_connect_success(self, net_ops):
        """Test connect returns 0 on success."""
        result = net_ops.sys_connect(5, 0x1000, 16)
        assert result == 0
    
    def test_connect_stores_address(self, net_ops):
        """Test connect stores connected address."""
        net_ops.sys_connect(5, 0x1000, 16)
        assert net_ops._sockets[5].connected_addr != b""
    
    def test_connect_invalid_fd(self, net_ops):
        """Test connect with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_connect(999, 0x1000, 16)
        assert result == -Errno.EBADF


class TestSysAccept:
    """Tests for sys_accept method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_accept_not_listening(self, net_ops):
        """Test accept on non-listening socket returns EINVAL."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_accept(5, 0x1000, 0x2000)
        assert result == -Errno.EINVAL
    
    def test_accept_blocking(self, net_ops):
        """Test accept on blocking socket returns ECONNABORTED."""
        from pyunidbg.android.syscalls.defs import Errno
        net_ops.sys_listen(5, 128)
        result = net_ops.sys_accept(5, 0x1000, 0x2000)
        assert result == -Errno.ECONNABORTED
    
    def test_accept_nonblocking(self, net_ops):
        """Test accept on non-blocking socket returns EAGAIN."""
        from pyunidbg.android.syscalls.defs import Errno, SocketType
        # Create non-blocking socket
        net_ops._sockets[5].blocking = False
        net_ops.sys_listen(5, 128)
        result = net_ops.sys_accept(5, 0x1000, 0x2000)
        assert result == -Errno.EAGAIN
    
    def test_accept_invalid_fd(self, net_ops):
        """Test accept with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_accept(999, 0x1000, 0x2000)
        assert result == -Errno.EBADF
    
    def test_accept4_delegates(self, net_ops):
        """Test accept4 delegates to accept."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_accept4(5, 0x1000, 0x2000, 0)
        assert result == -Errno.EINVAL  # Not listening


class TestSysShutdown:
    """Tests for sys_shutdown method."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_shutdown_success(self, net_ops):
        """Test shutdown returns 0."""
        result = net_ops.sys_shutdown(5, 0)
        assert result == 0
    
    def test_shutdown_invalid_fd(self, net_ops):
        """Test shutdown with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_shutdown(999, 0)
        assert result == -Errno.EBADF


class TestSocketOptions:
    """Tests for socket option methods."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.read.return_value = b"\x01\x00\x00\x00"
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_setsockopt_success(self, net_ops):
        """Test setsockopt returns 0."""
        result = net_ops.sys_setsockopt(5, 1, 2, 0x1000, 4)
        assert result == 0
    
    def test_setsockopt_stores_option(self, net_ops):
        """Test setsockopt stores option value."""
        net_ops.sys_setsockopt(5, 1, 2, 0x1000, 4)
        assert (1, 2) in net_ops._sockets[5].options
    
    def test_setsockopt_invalid_fd(self, net_ops):
        """Test setsockopt with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_setsockopt(999, 1, 2, 0x1000, 4)
        assert result == -Errno.EBADF
    
    def test_getsockopt_success(self, net_ops):
        """Test getsockopt returns 0."""
        result = net_ops.sys_getsockopt(5, 1, 4, 0x1000, 0x2000)
        assert result == 0
    
    def test_getsockopt_invalid_fd(self, net_ops):
        """Test getsockopt with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_getsockopt(999, 1, 4, 0x1000, 0x2000)
        assert result == -Errno.EBADF


class TestSendRecv:
    """Tests for send/recv methods."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.read.return_value = b"Hello World"
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_sendto_returns_length(self, net_ops):
        """Test sendto returns length sent."""
        result = net_ops.sys_sendto(5, 0x1000, 11, 0, 0, 0)
        assert result == 11
    
    def test_sendto_stores_buffer(self, net_ops):
        """Test sendto stores send buffer."""
        net_ops.sys_sendto(5, 0x1000, 11, 0, 0, 0)
        assert net_ops._sockets[5].send_buffer == b"Hello World"
    
    def test_sendto_invalid_fd(self, net_ops):
        """Test sendto with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_sendto(999, 0x1000, 11, 0, 0, 0)
        assert result == -Errno.EBADF
    
    def test_send_delegates_to_sendto(self, net_ops):
        """Test send delegates to sendto."""
        result = net_ops.sys_send(5, 0x1000, 11, 0)
        assert result == 11
    
    def test_recvfrom_empty_buffer(self, net_ops):
        """Test recvfrom with empty buffer returns EAGAIN."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recvfrom(5, 0x1000, 100, 0, 0, 0)
        assert result == -Errno.EAGAIN
    
    def test_recvfrom_with_data(self, net_ops):
        """Test recvfrom returns data length."""
        net_ops._sockets[5].recv_buffer = b"Hello"
        result = net_ops.sys_recvfrom(5, 0x1000, 100, 0, 0, 0)
        assert result == 5
    
    def test_recvfrom_invalid_fd(self, net_ops):
        """Test recvfrom with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recvfrom(999, 0x1000, 100, 0, 0, 0)
        assert result == -Errno.EBADF
    
    def test_recv_delegates_to_recvfrom(self, net_ops):
        """Test recv delegates to recvfrom."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recv(5, 0x1000, 100, 0)
        assert result == -Errno.EAGAIN


class TestSendmsgRecvmsg:
    """Tests for sendmsg/recvmsg methods."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.pointer_size = 8
        handler._emulator.memory.read_ptr.return_value = 0
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_sendmsg_returns_total(self, net_ops):
        """Test sendmsg returns total bytes."""
        result = net_ops.sys_sendmsg(5, 0x1000, 0)
        assert result >= 0
    
    def test_sendmsg_invalid_fd(self, net_ops):
        """Test sendmsg with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_sendmsg(999, 0x1000, 0)
        assert result == -Errno.EBADF
    
    def test_recvmsg_empty(self, net_ops):
        """Test recvmsg with empty buffer returns EAGAIN."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recvmsg(5, 0x1000, 0)
        assert result == -Errno.EAGAIN
    
    def test_recvmsg_invalid_fd(self, net_ops):
        """Test recvmsg with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recvmsg(999, 0x1000, 0)
        assert result == -Errno.EBADF


class TestMmsg:
    """Tests for sendmmsg/recvmmsg methods."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)
        return net_ops
    
    def test_sendmmsg_returns_vlen(self, net_ops):
        """Test sendmmsg returns vlen."""
        result = net_ops.sys_sendmmsg(5, 0x1000, 3, 0)
        assert result == 3
    
    def test_sendmmsg_invalid_fd(self, net_ops):
        """Test sendmmsg with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_sendmmsg(999, 0x1000, 3, 0)
        assert result == -Errno.EBADF
    
    def test_recvmmsg_returns_eagain(self, net_ops):
        """Test recvmmsg returns EAGAIN."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recvmmsg(5, 0x1000, 3, 0, 0)
        assert result == -Errno.EAGAIN
    
    def test_recvmmsg_invalid_fd(self, net_ops):
        """Test recvmmsg with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_recvmmsg(999, 0x1000, 3, 0, 0)
        assert result == -Errno.EBADF


class TestEpoll:
    """Tests for epoll methods."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 10
        return NetworkOperations(handler)
    
    def test_epoll_create1_returns_fd(self, net_ops):
        """Test epoll_create1 returns fd."""
        result = net_ops.sys_epoll_create1(0)
        assert result == 10
    
    def test_epoll_create1_creates_instance(self, net_ops):
        """Test epoll_create1 creates epoll instance."""
        fd = net_ops.sys_epoll_create1(0)
        assert fd in net_ops._epoll_fds
    
    def test_epoll_create_delegates(self, net_ops):
        """Test epoll_create delegates to epoll_create1."""
        result = net_ops.sys_epoll_create(256)
        assert result == 10
    
    def test_epoll_ctl_invalid_fd(self, net_ops):
        """Test epoll_ctl with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_epoll_ctl(999, 1, 5, 0x1000)
        assert result == -Errno.EBADF


class TestSocketInfo:
    """Tests for socket info methods."""
    
    @pytest.fixture
    def net_ops(self):
        from pyunidbg.android.syscalls.network_ops import NetworkOperations
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory.read_u32.return_value = 16
        handler.file_ops = MagicMock()
        handler.file_ops.alloc_fd.return_value = 5
        net_ops = NetworkOperations(handler)
        net_ops.sys_socket(2, 1, 6)  # AF_INET socket
        return net_ops
    
    def test_getsockname_success(self, net_ops):
        """Test getsockname returns 0."""
        result = net_ops.sys_getsockname(5, 0x1000, 0x2000)
        assert result == 0
    
    def test_getsockname_writes_address(self, net_ops):
        """Test getsockname writes address."""
        net_ops.sys_getsockname(5, 0x1000, 0x2000)
        net_ops._emulator.memory.write.assert_called()
    
    def test_getsockname_invalid_fd(self, net_ops):
        """Test getsockname with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_getsockname(999, 0x1000, 0x2000)
        assert result == -Errno.EBADF
    
    def test_getpeername_not_connected(self, net_ops):
        """Test getpeername on unconnected socket returns ENOTCONN."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_getpeername(5, 0x1000, 0x2000)
        assert result == -Errno.ENOTCONN
    
    def test_getpeername_connected(self, net_ops):
        """Test getpeername on connected socket returns 0."""
        net_ops._emulator.memory.read.return_value = b"\x02\x00\x00\x50"
        net_ops.sys_connect(5, 0x3000, 16)
        result = net_ops.sys_getpeername(5, 0x1000, 0x2000)
        assert result == 0
    
    def test_getpeername_invalid_fd(self, net_ops):
        """Test getpeername with invalid fd returns EBADF."""
        from pyunidbg.android.syscalls.defs import Errno
        result = net_ops.sys_getpeername(999, 0x1000, 0x2000)
        assert result == -Errno.EBADF
