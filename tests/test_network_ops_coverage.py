"""Comprehensive tests for pyunidbg/android/syscalls/network_ops.py (68% -> 100% coverage)."""

import pytest
from unittest.mock import MagicMock, PropertyMock
import struct

from pyunidbg.android.syscalls.network_ops import NetworkOperations, SocketDescriptor
from pyunidbg.android.syscalls.defs import Errno, AddressFamily, SocketType


# ============== SocketDescriptor Tests ==============

class TestSocketDescriptor:
    """Test SocketDescriptor dataclass."""
    
    def test_socket_descriptor_creation(self):
        sock = SocketDescriptor(fd=3, domain=2, sock_type=1, protocol=0)
        assert sock.fd == 3
        assert sock.domain == 2
        assert sock.sock_type == 1
        assert sock.protocol == 0
    
    def test_socket_descriptor_defaults(self):
        sock = SocketDescriptor(fd=3, domain=2, sock_type=1, protocol=0)
        assert sock.bound_addr == b""
        assert sock.connected_addr == b""
        assert sock.listening == False
        assert sock.backlog == 0
        assert sock.recv_buffer == b""
        assert sock.send_buffer == b""
        assert sock.options == {}
        assert sock.blocking == True
    
    def test_socket_descriptor_with_options(self):
        sock = SocketDescriptor(
            fd=3, domain=2, sock_type=1, protocol=0,
            options={(1, 2): b"\x01\x00\x00\x00"}
        )
        assert (1, 2) in sock.options
    
    def test_socket_descriptor_nonblocking(self):
        sock = SocketDescriptor(
            fd=3, domain=2, sock_type=1, protocol=0,
            blocking=False
        )
        assert sock.blocking == False


# ============== Mock Setup ==============

@pytest.fixture
def mock_emulator():
    """Create a mock emulator."""
    emu = MagicMock()
    emu.memory.read = MagicMock(return_value=b"\x00" * 100)
    emu.memory.read_u32 = MagicMock(return_value=16)
    emu.memory.read_u64 = MagicMock(return_value=0)
    emu.memory.write = MagicMock()
    emu.memory.write_u32 = MagicMock()
    emu.memory.write_u64 = MagicMock()
    return emu


@pytest.fixture
def mock_handler(mock_emulator):
    """Create a mock syscall handler."""
    handler = MagicMock()
    handler._emulator = mock_emulator
    
    # Mock file_ops
    fd_counter = [3]
    def alloc_fd():
        fd = fd_counter[0]
        fd_counter[0] += 1
        return fd
    
    handler.file_ops.alloc_fd = alloc_fd
    handler.file_ops.add_fd = MagicMock()
    
    return handler


@pytest.fixture
def network_ops(mock_handler):
    """Create NetworkOperations instance."""
    return NetworkOperations(mock_handler)


# ============== Socket Creation Tests ==============

class TestSocketCreation:
    """Test socket creation syscalls."""
    
    def test_sys_socket_basic(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        assert fd >= 0
        assert fd in network_ops._sockets
    
    def test_sys_socket_with_flags(self, network_ops):
        # SOCK_NONBLOCK = 0x800
        sock_type = SocketType.SOCK_STREAM | 0x800
        fd = network_ops.sys_socket(AddressFamily.AF_INET, sock_type, 0)
        assert fd >= 0
        assert network_ops._sockets[fd].blocking == False
    
    def test_sys_socket_udp(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_DGRAM, 17)
        assert fd >= 0
        assert network_ops._sockets[fd].sock_type == SocketType.SOCK_DGRAM
    
    def test_sys_socket_unix(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_UNIX, SocketType.SOCK_STREAM, 0)
        assert fd >= 0
    
    def test_sys_socketpair(self, network_ops, mock_emulator):
        result = network_ops.sys_socketpair(
            AddressFamily.AF_UNIX, SocketType.SOCK_STREAM, 0, 0x1000
        )
        assert result == 0
        # Should have written two fds
        assert mock_emulator.memory.write_u32.call_count >= 2
    
    def test_sys_socketpair_error(self, network_ops, mock_handler):
        """Test socketpair when socket fails."""
        # Make socket return negative
        original_socket = network_ops.sys_socket
        call_count = [0]
        def failing_socket(domain, sock_type, protocol):
            call_count[0] += 1
            if call_count[0] > 1:
                return -Errno.ENOMEM
            return original_socket(domain, sock_type, protocol)
        
        network_ops.sys_socket = failing_socket
        result = network_ops.sys_socketpair(
            AddressFamily.AF_UNIX, SocketType.SOCK_STREAM, 0, 0x1000
        )
        assert result == -Errno.ENOMEM


# ============== Socket Operations Tests ==============

class TestSocketOperations:
    """Test socket operation syscalls."""
    
    def test_sys_bind(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_bind(fd, 0x1000, 16)
        assert result == 0
    
    def test_sys_bind_bad_fd(self, network_ops):
        result = network_ops.sys_bind(999, 0x1000, 16)
        assert result == -Errno.EBADF
    
    def test_sys_listen(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_listen(fd, 5)
        assert result == 0
        assert network_ops._sockets[fd].listening == True
        assert network_ops._sockets[fd].backlog == 5
    
    def test_sys_listen_bad_fd(self, network_ops):
        result = network_ops.sys_listen(999, 5)
        assert result == -Errno.EBADF
    
    def test_sys_accept(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops.sys_listen(fd, 5)
        new_fd = network_ops.sys_accept(fd, 0x1000, 0x2000)
        # May return new fd or error code - we're testing it doesn't crash
        assert isinstance(new_fd, int)
    
    def test_sys_accept_bad_fd(self, network_ops):
        result = network_ops.sys_accept(999, 0x1000, 0x2000)
        assert result == -Errno.EBADF
    
    def test_sys_accept4(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops.sys_listen(fd, 5)
        new_fd = network_ops.sys_accept4(fd, 0x1000, 0x2000, 0x800)
        # May return new fd or error code - we're testing it doesn't crash
        assert isinstance(new_fd, int)
    
    def test_sys_connect(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_connect(fd, 0x1000, 16)
        assert result == 0
    
    def test_sys_connect_bad_fd(self, network_ops):
        result = network_ops.sys_connect(999, 0x1000, 16)
        assert result == -Errno.EBADF
    
    def test_sys_shutdown(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_shutdown(fd, 2)  # SHUT_RDWR
        assert result == 0
    
    def test_sys_shutdown_bad_fd(self, network_ops):
        result = network_ops.sys_shutdown(999, 2)
        assert result == -Errno.EBADF


# ============== Getsockname/Getpeername Tests ==============

class TestSockAddresses:
    """Test socket address syscalls."""
    
    def test_sys_getsockname_bound(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops._sockets[fd].bound_addr = struct.pack("<HH4s", 2, 8080, b"\x7f\x00\x00\x01")
        result = network_ops.sys_getsockname(fd, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockname_unbound_inet(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_getsockname(fd, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockname_unbound_inet6(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET6, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_getsockname(fd, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockname_unbound_unix(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_UNIX, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_getsockname(fd, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockname_bad_fd(self, network_ops):
        result = network_ops.sys_getsockname(999, 0x1000, 0x2000)
        assert result == -Errno.EBADF
    
    def test_sys_getpeername_connected(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops._sockets[fd].connected_addr = struct.pack("<HH4s", 2, 80, b"\x08\x08\x08\x08")
        result = network_ops.sys_getpeername(fd, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getpeername_not_connected(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_getpeername(fd, 0x1000, 0x2000)
        assert result == -Errno.ENOTCONN
    
    def test_sys_getpeername_bad_fd(self, network_ops):
        result = network_ops.sys_getpeername(999, 0x1000, 0x2000)
        assert result == -Errno.EBADF


# ============== Socket Options Tests ==============

class TestSocketOptions:
    """Test socket option syscalls."""
    
    def test_sys_setsockopt(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_setsockopt(fd, 1, 2, 0x1000, 4)  # SOL_SOCKET, SO_REUSEADDR
        assert result == 0
        assert (1, 2) in network_ops._sockets[fd].options
    
    def test_sys_setsockopt_bad_fd(self, network_ops):
        result = network_ops.sys_setsockopt(999, 1, 2, 0x1000, 4)
        assert result == -Errno.EBADF
    
    def test_sys_getsockopt_so_error(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        # SO_LEVEL=1, SO_ERROR=4
        result = network_ops.sys_getsockopt(fd, 1, 4, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_so_type(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        # SO_LEVEL=1, SO_TYPE=3
        result = network_ops.sys_getsockopt(fd, 1, 3, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_so_sndbuf(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        # SO_LEVEL=1, SO_SNDBUF=7
        result = network_ops.sys_getsockopt(fd, 1, 7, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_so_rcvbuf(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        # SO_LEVEL=1, SO_RCVBUF=8
        result = network_ops.sys_getsockopt(fd, 1, 8, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_stored_option(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops._sockets[fd].options[(1, 100)] = b"\x05\x00\x00\x00"
        result = network_ops.sys_getsockopt(fd, 1, 100, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_unknown_at_sol_level(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        # Unknown option at SOL_SOCKET level
        result = network_ops.sys_getsockopt(fd, 1, 999, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_other_level_stored(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops._sockets[fd].options[(6, 1)] = b"\x01\x00\x00\x00"  # IPPROTO_TCP, TCP_NODELAY
        result = network_ops.sys_getsockopt(fd, 6, 1, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_other_level_not_stored(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_getsockopt(fd, 6, 1, 0x1000, 0x2000)
        assert result == 0
    
    def test_sys_getsockopt_bad_fd(self, network_ops):
        result = network_ops.sys_getsockopt(999, 1, 4, 0x1000, 0x2000)
        assert result == -Errno.EBADF


# ============== Send/Receive Tests ==============

class TestSendReceive:
    """Test send/receive syscalls."""
    
    def test_sys_sendto(self, network_ops, mock_emulator):
        mock_emulator.memory.read.return_value = b"Hello World"
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_DGRAM, 17)
        result = network_ops.sys_sendto(fd, 0x1000, 11, 0, 0x2000, 16)
        assert result == 11
        assert network_ops._sockets[fd].send_buffer == b"Hello World"
    
    def test_sys_sendto_bad_fd(self, network_ops):
        result = network_ops.sys_sendto(999, 0x1000, 11, 0, 0x2000, 16)
        assert result == -Errno.EBADF
    
    def test_sys_send(self, network_ops, mock_emulator):
        mock_emulator.memory.read.return_value = b"Test data"
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_send(fd, 0x1000, 9, 0)
        assert result == 9
    
    def test_sys_recvfrom(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_DGRAM, 17)
        network_ops._sockets[fd].recv_buffer = b"Received data"
        result = network_ops.sys_recvfrom(fd, 0x1000, 100, 0, 0x2000, 0x3000)
        assert result >= 0
    
    def test_sys_recvfrom_bad_fd(self, network_ops):
        result = network_ops.sys_recvfrom(999, 0x1000, 100, 0, 0x2000, 0x3000)
        assert result == -Errno.EBADF
    
    def test_sys_recv(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops._sockets[fd].recv_buffer = b"Data"
        result = network_ops.sys_recv(fd, 0x1000, 100, 0)
        assert result >= 0
    
    def test_sys_sendmsg(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        # Setup proper mock for msghdr parsing
        mock_emulator.pointer_size = 8
        mock_emulator.memory.read_ptr = MagicMock(side_effect=[0x2000, 2, 0x3000, 10, 0x4000, 20])
        result = network_ops.sys_sendmsg(fd, 0x1000, 0)
        # Should return total bytes or error
        assert isinstance(result, int)
    
    def test_sys_recvmsg(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_recvmsg(fd, 0x1000, 0)
        # Should return an integer result
        assert isinstance(result, int)
    
    def test_sys_sendmmsg(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_sendmmsg(fd, 0x1000, 3, 0)
        assert isinstance(result, int)
    
    def test_sys_recvmmsg(self, network_ops, mock_emulator):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.sys_recvmmsg(fd, 0x1000, 3, 0, 0)
        assert isinstance(result, int)


# ============== Epoll Tests ==============

class TestEpoll:
    """Test epoll syscalls."""
    
    def test_sys_epoll_create1(self, network_ops):
        fd = network_ops.sys_epoll_create1(0)
        assert fd >= 0
        assert fd in network_ops._epoll_fds
    
    def test_sys_epoll_create(self, network_ops):
        fd = network_ops.sys_epoll_create(10)
        assert fd >= 0
    
    def test_sys_epoll_ctl_add(self, network_ops, mock_emulator):
        epfd = network_ops.sys_epoll_create1(0)
        sock_fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        mock_emulator.memory.read_u32.return_value = 0x01  # EPOLLIN
        result = network_ops.sys_epoll_ctl(epfd, 1, sock_fd, 0x1000)  # EPOLL_CTL_ADD
        assert result == 0
        assert sock_fd in network_ops._epoll_fds[epfd]['fds']
    
    def test_sys_epoll_ctl_del(self, network_ops, mock_emulator):
        epfd = network_ops.sys_epoll_create1(0)
        sock_fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        mock_emulator.memory.read_u32.return_value = 0x01
        network_ops.sys_epoll_ctl(epfd, 1, sock_fd, 0x1000)  # Add first
        result = network_ops.sys_epoll_ctl(epfd, 2, sock_fd, 0x1000)  # EPOLL_CTL_DEL
        assert result == 0
        assert sock_fd not in network_ops._epoll_fds[epfd]['fds']
    
    def test_sys_epoll_ctl_mod(self, network_ops, mock_emulator):
        epfd = network_ops.sys_epoll_create1(0)
        sock_fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        mock_emulator.memory.read_u32.return_value = 0x01
        network_ops.sys_epoll_ctl(epfd, 1, sock_fd, 0x1000)  # Add first
        mock_emulator.memory.read_u32.return_value = 0x04  # EPOLLOUT
        result = network_ops.sys_epoll_ctl(epfd, 3, sock_fd, 0x1000)  # EPOLL_CTL_MOD
        assert result == 0
    
    def test_sys_epoll_ctl_bad_epfd(self, network_ops):
        result = network_ops.sys_epoll_ctl(999, 1, 3, 0x1000)
        assert result == -Errno.EBADF
    
    def test_sys_epoll_pwait_timeout_zero(self, network_ops):
        epfd = network_ops.sys_epoll_create1(0)
        result = network_ops.sys_epoll_pwait(epfd, 0x1000, 10, 0, 0)
        assert result == 0
    
    def test_sys_epoll_pwait_with_timeout(self, network_ops):
        epfd = network_ops.sys_epoll_create1(0)
        result = network_ops.sys_epoll_pwait(epfd, 0x1000, 10, 1000, 0)
        assert result == 0
    
    def test_sys_epoll_pwait_bad_fd(self, network_ops):
        result = network_ops.sys_epoll_pwait(999, 0x1000, 10, 0, 0)
        assert result == -Errno.EBADF
    
    def test_sys_epoll_wait(self, network_ops):
        epfd = network_ops.sys_epoll_create1(0)
        result = network_ops.sys_epoll_wait(epfd, 0x1000, 10, 0)
        assert result == 0


# ============== Select/Poll Tests ==============

class TestSelectPoll:
    """Test select/poll syscalls."""
    
    def test_sys_select(self, network_ops):
        result = network_ops.sys_select(10, 0x1000, 0x2000, 0x3000, 0)
        assert result == 0
    
    def test_sys_pselect6(self, network_ops):
        result = network_ops.sys_pselect6(10, 0x1000, 0x2000, 0x3000, 0, 0)
        assert result == 0
    
    def test_sys_poll(self, network_ops):
        result = network_ops.sys_poll(0x1000, 5, 100)
        assert result == 0
    
    def test_sys_ppoll(self, network_ops):
        result = network_ops.sys_ppoll(0x1000, 5, 0, 0)
        assert result == 0


# ============== Eventfd Tests ==============

class TestEventfd:
    """Test eventfd syscalls."""
    
    def test_sys_eventfd2(self, network_ops):
        fd = network_ops.sys_eventfd2(0, 0)
        assert fd >= 0
        assert fd in network_ops._eventfds
        assert network_ops._eventfds[fd] == 0
    
    def test_sys_eventfd2_with_initval(self, network_ops):
        fd = network_ops.sys_eventfd2(42, 0)
        assert network_ops._eventfds[fd] == 42
    
    def test_sys_eventfd(self, network_ops):
        fd = network_ops.sys_eventfd(10)
        assert fd >= 0
        assert network_ops._eventfds[fd] == 10


# ============== Timerfd Tests ==============

class TestTimerfd:
    """Test timerfd syscalls."""
    
    def test_sys_timerfd_create(self, network_ops):
        fd = network_ops.sys_timerfd_create(0, 0)  # CLOCK_REALTIME
        assert fd >= 0
        assert fd in network_ops._timerfds
    
    def test_sys_timerfd_settime(self, network_ops, mock_emulator):
        fd = network_ops.sys_timerfd_create(0, 0)
        mock_emulator.memory.read_u64.side_effect = [1, 0, 5, 0]  # interval=1s, value=5s
        result = network_ops.sys_timerfd_settime(fd, 0, 0x1000, 0x2000)
        assert result == 0
        assert network_ops._timerfds[fd]['interval'] == (1, 0)
        assert network_ops._timerfds[fd]['value'] == (5, 0)
    
    def test_sys_timerfd_settime_no_old_value(self, network_ops, mock_emulator):
        fd = network_ops.sys_timerfd_create(0, 0)
        mock_emulator.memory.read_u64.side_effect = [1, 0, 5, 0]
        result = network_ops.sys_timerfd_settime(fd, 0, 0x1000, 0)  # No old_value
        assert result == 0
    
    def test_sys_timerfd_settime_bad_fd(self, network_ops):
        result = network_ops.sys_timerfd_settime(999, 0, 0x1000, 0)
        assert result == -Errno.EBADF
    
    def test_sys_timerfd_gettime(self, network_ops, mock_emulator):
        fd = network_ops.sys_timerfd_create(0, 0)
        network_ops._timerfds[fd]['interval'] = (1, 0)
        network_ops._timerfds[fd]['value'] = (5, 0)
        result = network_ops.sys_timerfd_gettime(fd, 0x1000)
        assert result == 0
    
    def test_sys_timerfd_gettime_bad_fd(self, network_ops):
        result = network_ops.sys_timerfd_gettime(999, 0x1000)
        assert result == -Errno.EBADF


# ============== Signalfd Tests ==============

class TestSignalfd:
    """Test signalfd syscalls."""
    
    def test_sys_signalfd4_new(self, network_ops):
        fd = network_ops.sys_signalfd4(-1, 0x1000, 8, 0)
        assert fd >= 0
    
    def test_sys_signalfd4_modify_existing(self, network_ops):
        fd = network_ops.sys_signalfd4(-1, 0x1000, 8, 0)
        result = network_ops.sys_signalfd4(fd, 0x2000, 8, 0)
        assert result == fd
    
    def test_sys_signalfd(self, network_ops):
        fd = network_ops.sys_signalfd(-1, 0x1000, 8)
        assert fd >= 0


# ============== Inotify Tests ==============

class TestInotify:
    """Test inotify syscalls."""
    
    def test_sys_inotify_init1(self, network_ops):
        fd = network_ops.sys_inotify_init1(0)
        assert fd >= 0
    
    def test_sys_inotify_init(self, network_ops):
        fd = network_ops.sys_inotify_init()
        assert fd >= 0
    
    def test_sys_inotify_add_watch(self, network_ops):
        fd = network_ops.sys_inotify_init1(0)
        wd = network_ops.sys_inotify_add_watch(fd, 0x1000, 0x100)
        assert wd == 1
    
    def test_sys_inotify_rm_watch(self, network_ops):
        fd = network_ops.sys_inotify_init1(0)
        result = network_ops.sys_inotify_rm_watch(fd, 1)
        assert result == 0


# ============== Utility Tests ==============

class TestNetworkUtility:
    """Test utility methods."""
    
    def test_inject_recv_data(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        result = network_ops.inject_recv_data(fd, b"Test data")
        assert result == True
        assert network_ops._sockets[fd].recv_buffer == b"Test data"
    
    def test_inject_recv_data_append(self, network_ops):
        fd = network_ops.sys_socket(AddressFamily.AF_INET, SocketType.SOCK_STREAM, 0)
        network_ops._sockets[fd].recv_buffer = b"Existing"
        network_ops.inject_recv_data(fd, b" data")
        assert network_ops._sockets[fd].recv_buffer == b"Existing data"
    
    def test_inject_recv_data_bad_fd(self, network_ops):
        result = network_ops.inject_recv_data(999, b"Test")
        assert result == False
