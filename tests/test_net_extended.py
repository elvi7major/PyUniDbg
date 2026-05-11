"""Extended tests for network emulation functionality."""

import pytest
from unittest.mock import MagicMock, patch
import struct
import socket as real_socket

from pyunidbg.net import (
    VirtualSocket,
    VirtualNetwork,
    SocketAddress,
    NetworkPacket,
    NetworkStats,
    ConnectionRule,
    DNSRecord,
    SocketDomain,
    SocketType,
    SocketProtocol,
    SocketOption,
    SocketState,
    ShutdownHow,
)


# ==================== Enum Tests ====================


class TestSocketDomainEnum:
    """Tests for SocketDomain enum."""
    
    def test_af_unspec(self):
        assert SocketDomain.AF_UNSPEC == 0
    
    def test_af_unix(self):
        assert SocketDomain.AF_UNIX == 1
    
    def test_af_local(self):
        assert SocketDomain.AF_LOCAL == 1
    
    def test_af_inet(self):
        assert SocketDomain.AF_INET == 2
    
    def test_af_inet6(self):
        assert SocketDomain.AF_INET6 == 10
    
    def test_af_netlink(self):
        assert SocketDomain.AF_NETLINK == 16
    
    def test_af_packet(self):
        assert SocketDomain.AF_PACKET == 17


class TestSocketTypeEnum:
    """Tests for SocketType enum."""
    
    def test_sock_stream(self):
        assert SocketType.SOCK_STREAM == 1
    
    def test_sock_dgram(self):
        assert SocketType.SOCK_DGRAM == 2
    
    def test_sock_raw(self):
        assert SocketType.SOCK_RAW == 3
    
    def test_sock_seqpacket(self):
        assert SocketType.SOCK_SEQPACKET == 5


class TestSocketProtocolEnum:
    """Tests for SocketProtocol enum."""
    
    def test_ipproto_ip(self):
        assert SocketProtocol.IPPROTO_IP == 0
    
    def test_ipproto_icmp(self):
        assert SocketProtocol.IPPROTO_ICMP == 1
    
    def test_ipproto_tcp(self):
        assert SocketProtocol.IPPROTO_TCP == 6
    
    def test_ipproto_udp(self):
        assert SocketProtocol.IPPROTO_UDP == 17


class TestSocketOptionEnum:
    """Tests for SocketOption enum."""
    
    def test_so_debug(self):
        assert SocketOption.SO_DEBUG == 1
    
    def test_so_reuseaddr(self):
        assert SocketOption.SO_REUSEADDR == 2
    
    def test_so_type(self):
        assert SocketOption.SO_TYPE == 3
    
    def test_so_error(self):
        assert SocketOption.SO_ERROR == 4
    
    def test_so_keepalive(self):
        assert SocketOption.SO_KEEPALIVE == 9
    
    def test_so_rcvbuf(self):
        assert SocketOption.SO_RCVBUF == 8
    
    def test_so_sndbuf(self):
        assert SocketOption.SO_SNDBUF == 7


class TestSocketStateEnum:
    """Tests for SocketState enum."""
    
    def test_closed(self):
        assert SocketState.CLOSED.name == "CLOSED"
    
    def test_created(self):
        assert SocketState.CREATED.name == "CREATED"
    
    def test_bound(self):
        assert SocketState.BOUND.name == "BOUND"
    
    def test_listening(self):
        assert SocketState.LISTENING.name == "LISTENING"
    
    def test_connecting(self):
        assert SocketState.CONNECTING.name == "CONNECTING"
    
    def test_connected(self):
        assert SocketState.CONNECTED.name == "CONNECTED"
    
    def test_closing(self):
        assert SocketState.CLOSING.name == "CLOSING"


class TestShutdownHowEnum:
    """Tests for ShutdownHow enum."""
    
    def test_shut_rd(self):
        assert ShutdownHow.SHUT_RD == 0
    
    def test_shut_wr(self):
        assert ShutdownHow.SHUT_WR == 1
    
    def test_shut_rdwr(self):
        assert ShutdownHow.SHUT_RDWR == 2


# ==================== SocketAddress Tests ====================


class TestSocketAddress:
    """Tests for SocketAddress dataclass."""
    
    def test_default_creation(self):
        """Test default address creation."""
        addr = SocketAddress()
        assert addr.family == SocketDomain.AF_INET
        assert addr.port == 0
        assert addr.address == "0.0.0.0"
        assert addr.path is None
    
    def test_ipv4_address(self):
        """Test IPv4 address creation."""
        addr = SocketAddress(
            family=SocketDomain.AF_INET,
            port=80,
            address="192.168.1.1"
        )
        assert addr.port == 80
        assert addr.address == "192.168.1.1"
    
    def test_ipv6_address(self):
        """Test IPv6 address creation."""
        addr = SocketAddress(
            family=SocketDomain.AF_INET6,
            port=443,
            address="::1"
        )
        assert addr.family == SocketDomain.AF_INET6
        assert addr.address == "::1"
    
    def test_unix_address(self):
        """Test Unix socket address."""
        addr = SocketAddress(
            family=SocketDomain.AF_UNIX,
            path="/tmp/socket.sock"
        )
        assert addr.family == SocketDomain.AF_UNIX
        assert addr.path == "/tmp/socket.sock"
    
    def test_to_sockaddr_in_ipv4(self):
        """Test conversion to sockaddr_in for IPv4."""
        addr = SocketAddress(
            family=SocketDomain.AF_INET,
            port=8080,
            address="127.0.0.1"
        )
        data = addr.to_sockaddr_in()
        assert len(data) > 0
        # Check family
        family = struct.unpack('!H', data[:2])[0]
        assert family == SocketDomain.AF_INET
    
    def test_to_sockaddr_in_ipv6(self):
        """Test conversion to sockaddr_in6 for IPv6."""
        addr = SocketAddress(
            family=SocketDomain.AF_INET6,
            port=443,
            address="::1"
        )
        data = addr.to_sockaddr_in()
        assert len(data) > 0
    
    def test_to_sockaddr_in_unix(self):
        """Test conversion for Unix socket."""
        addr = SocketAddress(
            family=SocketDomain.AF_UNIX,
            path="/tmp/test.sock"
        )
        data = addr.to_sockaddr_in()
        assert len(data) > 0
    
    def test_to_sockaddr_in_unknown(self):
        """Test conversion for unknown family."""
        addr = SocketAddress(family=SocketDomain.AF_PACKET)
        data = addr.to_sockaddr_in()
        assert data == b''
    
    def test_from_sockaddr_too_short(self):
        """Test parsing short data."""
        data = b'\x00'
        addr = SocketAddress.from_sockaddr(data)
        assert addr.family == SocketDomain.AF_INET
    
    def test_from_sockaddr_ipv4(self):
        """Test parsing IPv4 sockaddr."""
        # Build sockaddr_in: family=2, port=80, addr=127.0.0.1
        addr_bytes = real_socket.inet_aton("127.0.0.1")
        data = struct.pack('!HH4s', SocketDomain.AF_INET, 80, addr_bytes)
        
        addr = SocketAddress.from_sockaddr(data)
        assert addr.family == SocketDomain.AF_INET
        assert addr.port == 80
        assert addr.address == "127.0.0.1"
    
    def test_from_sockaddr_ipv6(self):
        """Test parsing IPv6 sockaddr."""
        addr_bytes = real_socket.inet_pton(real_socket.AF_INET6, "::1")
        data = struct.pack('!HHI16s', SocketDomain.AF_INET6, 443, 0, addr_bytes)
        
        addr = SocketAddress.from_sockaddr(data)
        assert addr.family == SocketDomain.AF_INET6
        assert addr.port == 443
    
    def test_from_sockaddr_unix(self):
        """Test parsing Unix sockaddr."""
        path = b"/tmp/test.sock\x00"
        data = struct.pack('!H', SocketDomain.AF_UNIX) + path
        
        addr = SocketAddress.from_sockaddr(data)
        assert addr.family == SocketDomain.AF_UNIX
        assert addr.path == "/tmp/test.sock"
    
    def test_from_sockaddr_unknown_family(self):
        """Test parsing unknown family raises ValueError."""
        data = struct.pack('!H', 99)
        with pytest.raises(ValueError):
            addr = SocketAddress.from_sockaddr(data)


# ==================== NetworkPacket Tests ====================


class TestNetworkPacket:
    """Tests for NetworkPacket dataclass."""
    
    def test_basic_creation(self):
        """Test basic packet creation."""
        packet = NetworkPacket(data=b"hello")
        assert packet.data == b"hello"
        assert packet.src_addr is None
        assert packet.dst_addr is None
        assert packet.timestamp > 0
    
    def test_with_addresses(self):
        """Test packet with addresses."""
        src = SocketAddress(port=1234, address="10.0.0.1")
        dst = SocketAddress(port=80, address="10.0.0.2")
        packet = NetworkPacket(data=b"test", src_addr=src, dst_addr=dst)
        assert packet.src_addr == src
        assert packet.dst_addr == dst
    
    def test_len(self):
        """Test packet length."""
        packet = NetworkPacket(data=b"12345")
        assert len(packet) == 5


# ==================== NetworkStats Tests ====================


class TestNetworkStats:
    """Tests for NetworkStats dataclass."""
    
    def test_default_values(self):
        """Test default stats values."""
        stats = NetworkStats()
        assert stats.sockets_created == 0
        assert stats.sockets_closed == 0
        assert stats.bytes_sent == 0
        assert stats.bytes_received == 0
        assert stats.connections_attempted == 0
        assert stats.connections_established == 0
        assert stats.dns_queries == 0
        assert stats.packets_sent == 0
        assert stats.packets_received == 0


# ==================== ConnectionRule Tests ====================


class TestConnectionRule:
    """Tests for ConnectionRule dataclass."""
    
    def test_default_rule(self):
        """Test default connection rule."""
        rule = ConnectionRule(address_pattern="*")
        assert rule.address_pattern == "*"
        assert rule.port == 0
        assert rule.action == "allow"
        assert rule.delay_ms == 0
    
    def test_block_rule(self):
        """Test block rule."""
        rule = ConnectionRule(
            address_pattern="192.168.1.*",
            port=443,
            action="block"
        )
        assert rule.action == "block"
        assert rule.port == 443
    
    def test_delay_rule(self):
        """Test delay rule."""
        rule = ConnectionRule(
            address_pattern="*",
            action="delay",
            delay_ms=1000
        )
        assert rule.action == "delay"
        assert rule.delay_ms == 1000


# ==================== DNSRecord Tests ====================


class TestDNSRecord:
    """Tests for DNSRecord class."""
    
    def test_basic_creation(self):
        """Test basic DNS record creation."""
        record = DNSRecord(name="example.com", value="1.2.3.4")
        assert record.name == "example.com"
        assert record.record_type == "A"
        assert record.value == "1.2.3.4"
        assert record.ttl == 300
    
    def test_custom_record_type(self):
        """Test custom record type."""
        record = DNSRecord(
            name="example.com",
            record_type="AAAA",
            value="::1",
            ttl=600
        )
        assert record.record_type == "AAAA"
        assert record.ttl == 600
    
    def test_is_expired_false(self):
        """Test is_expired returns False for fresh record."""
        record = DNSRecord(name="test.com", value="1.1.1.1", ttl=300)
        assert record.is_expired() is False
    
    def test_is_expired_true(self):
        """Test is_expired returns True for expired record."""
        import time
        record = DNSRecord(name="test.com", value="1.1.1.1", ttl=0)
        record.created = time.time() - 10  # Created 10 seconds ago
        assert record.is_expired() is True


# ==================== VirtualSocket Tests ====================


class TestVirtualSocketInit:
    """Tests for VirtualSocket initialization."""
    
    @pytest.fixture
    def network(self):
        """Create virtual network."""
        return VirtualNetwork()
    
    def test_basic_creation(self, network):
        """Test basic socket creation."""
        sock = VirtualSocket(
            fd=3,
            domain=SocketDomain.AF_INET,
            sock_type=SocketType.SOCK_STREAM,
            protocol=0,
            network=network
        )
        assert sock.fd == 3
        assert sock.domain == SocketDomain.AF_INET
        assert sock.sock_type == SocketType.SOCK_STREAM
        assert sock.state == SocketState.CREATED
        assert sock.blocking is True


class TestVirtualSocketOperations:
    """Tests for VirtualSocket operations."""
    
    @pytest.fixture
    def network(self):
        """Create virtual network."""
        return VirtualNetwork()
    
    @pytest.fixture
    def socket(self, network):
        """Create test socket."""
        return network.create_socket(
            SocketDomain.AF_INET,
            SocketType.SOCK_STREAM,
            0
        )
    
    def test_bind(self, socket):
        """Test socket bind."""
        addr = SocketAddress(port=8080, address="0.0.0.0")
        result = socket.bind(addr)
        assert result == 0
        assert socket.state == SocketState.BOUND
        assert socket.local_addr == addr
    
    def test_bind_invalid_state(self, socket):
        """Test bind on already bound socket."""
        addr = SocketAddress(port=8080)
        socket.bind(addr)
        result = socket.bind(SocketAddress(port=9090))
        assert result == -1
    
    def test_listen(self, socket):
        """Test socket listen."""
        result = socket.listen(5)
        assert result == 0
        assert socket.state == SocketState.LISTENING
        assert socket.backlog == 5
    
    def test_listen_invalid_state(self, socket, network):
        """Test listen on connected socket."""
        socket.state = SocketState.CONNECTED
        result = socket.listen(5)
        assert result == -1
    
    def test_accept_not_listening(self, socket):
        """Test accept on non-listening socket."""
        client, addr = socket.accept()
        assert client is None
        assert addr is None
    
    def test_accept_no_pending(self, socket):
        """Test accept with no pending connections."""
        socket.listen(5)
        client, addr = socket.accept()
        assert client is None
    
    def test_connect(self, socket, network):
        """Test socket connect."""
        addr = SocketAddress(port=80, address="93.184.216.34")
        result = socket.connect(addr)
        assert result == 0
        assert socket.state == SocketState.CONNECTED
        assert socket.remote_addr == addr
    
    def test_connect_invalid_state(self, socket):
        """Test connect on connected socket."""
        addr = SocketAddress(port=80)
        socket.connect(addr)
        result = socket.connect(SocketAddress(port=443))
        assert result == -1
    
    def test_send(self, socket):
        """Test socket send."""
        socket.state = SocketState.CONNECTED
        result = socket.send(b"hello")
        assert result == 5
        assert socket.bytes_sent == 5
    
    def test_send_not_connected(self, socket):
        """Test send on non-connected socket."""
        result = socket.send(b"hello")
        assert result == -1
    
    def test_sendto(self, socket):
        """Test socket sendto."""
        addr = SocketAddress(port=53, address="8.8.8.8")
        result = socket.sendto(b"query", addr)
        assert result == 5
    
    def test_recv(self, socket):
        """Test socket recv."""
        socket.state = SocketState.CONNECTED
        socket.inject_data(b"response")
        
        data = socket.recv(1024)
        assert data == b"response"
        assert socket.bytes_received == 8
    
    def test_recv_not_connected(self, socket):
        """Test recv on non-connected TCP socket."""
        data = socket.recv(1024)
        assert data == b''
    
    def test_recv_partial(self, socket):
        """Test partial recv."""
        socket.state = SocketState.CONNECTED
        socket.inject_data(b"12345678")
        
        data = socket.recv(4)
        assert data == b"1234"
        
        # Remainder should still be available
        data = socket.recv(4)
        assert data == b"5678"
    
    def test_recvfrom(self, socket):
        """Test socket recvfrom."""
        src_addr = SocketAddress(port=12345, address="10.0.0.1")
        socket.inject_data(b"udp data", src_addr)
        
        data, addr = socket.recvfrom(1024)
        assert data == b"udp data"
        assert addr == src_addr
    
    def test_recvfrom_empty(self, socket):
        """Test recvfrom with empty buffer."""
        data, addr = socket.recvfrom(1024)
        assert data == b''
        assert addr is None
    
    def test_shutdown(self, socket):
        """Test socket shutdown."""
        socket.state = SocketState.CONNECTED
        result = socket.shutdown(ShutdownHow.SHUT_RDWR)
        assert result == 0
        assert socket.state == SocketState.CLOSING
    
    def test_shutdown_closed(self, socket):
        """Test shutdown on closed socket."""
        socket.state = SocketState.CLOSED
        result = socket.shutdown(ShutdownHow.SHUT_RD)
        assert result == -1
    
    def test_close(self, socket, network):
        """Test socket close."""
        result = socket.close()
        assert result == 0
        assert socket.state == SocketState.CLOSED
        assert network.stats.sockets_closed == 1
    
    def test_setsockopt(self, socket):
        """Test setsockopt."""
        result = socket.setsockopt(1, SocketOption.SO_REUSEADDR, 1)
        assert result == 0
        assert socket.options[SocketOption.SO_REUSEADDR] == 1
    
    def test_getsockopt(self, socket):
        """Test getsockopt."""
        socket.options[SocketOption.SO_KEEPALIVE] = 1
        result = socket.getsockopt(1, SocketOption.SO_KEEPALIVE)
        assert result == 1
    
    def test_getsockopt_default(self, socket):
        """Test getsockopt for non-existent option."""
        result = socket.getsockopt(1, 999)
        assert result == 0
    
    def test_setblocking(self, socket):
        """Test setblocking."""
        socket.setblocking(False)
        assert socket.blocking is False
    
    def test_settimeout(self, socket):
        """Test settimeout."""
        socket.settimeout(5.0)
        assert socket.timeout == 5.0
        assert socket.blocking is True
    
    def test_settimeout_none(self, socket):
        """Test settimeout with None."""
        socket.settimeout(None)
        assert socket.timeout is None
        assert socket.blocking is True
    
    def test_getpeername(self, socket):
        """Test getpeername."""
        remote = SocketAddress(port=80, address="1.2.3.4")
        socket.remote_addr = remote
        assert socket.getpeername() == remote
    
    def test_getsockname(self, socket):
        """Test getsockname."""
        local = SocketAddress(port=12345, address="0.0.0.0")
        socket.local_addr = local
        assert socket.getsockname() == local
    
    def test_fileno(self, socket):
        """Test fileno."""
        assert socket.fileno() == socket.fd
    
    def test_inject_data(self, socket):
        """Test inject_data."""
        socket.inject_data(b"injected")
        assert len(socket.recv_buffer) == 1
    
    def test_get_sent_data(self, socket):
        """Test get_sent_data."""
        socket.state = SocketState.CONNECTED
        socket.send(b"data1")
        socket.send(b"data2")
        
        sent = socket.get_sent_data()
        assert len(sent) == 2
        assert b"data1" in sent
        assert b"data2" in sent
    
    def test_clear_buffers(self, socket):
        """Test clear_buffers."""
        socket.state = SocketState.CONNECTED
        socket.inject_data(b"recv")
        socket.send(b"send")
        
        socket.clear_buffers()
        assert len(socket.recv_buffer) == 0
        assert len(socket.send_buffer) == 0


class TestVirtualSocketCallbacks:
    """Tests for VirtualSocket callbacks."""
    
    @pytest.fixture
    def network(self):
        """Create virtual network."""
        return VirtualNetwork()
    
    @pytest.fixture
    def socket(self, network):
        """Create test socket."""
        return network.create_socket(
            SocketDomain.AF_INET,
            SocketType.SOCK_STREAM,
            0
        )
    
    def test_on_connect_callback(self, socket):
        """Test on_connect callback."""
        callback_data = {}
        def on_connect(sock, addr):
            callback_data["called"] = True
            callback_data["addr"] = addr
        
        socket.on_connect = on_connect
        addr = SocketAddress(port=80, address="1.2.3.4")
        socket.connect(addr)
        
        assert callback_data.get("called") is True
        assert callback_data.get("addr") == addr
    
    def test_on_send_callback(self, socket):
        """Test on_send callback."""
        socket.state = SocketState.CONNECTED
        
        def on_send(sock, data):
            return data.upper()  # Transform data
        
        socket.on_send = on_send
        socket.send(b"hello")
        
        # Original data sent, but callback was called
        sent = socket.get_sent_data()
        assert len(sent) == 1
    
    def test_on_recv_callback(self, socket):
        """Test on_recv callback."""
        socket.state = SocketState.CONNECTED
        
        def on_recv(sock, data):
            return data.upper()
        
        socket.on_recv = on_recv
        socket.inject_data(b"hello")
        
        data = socket.recv(1024)
        assert data == b"HELLO"


# ==================== VirtualNetwork Tests ====================


class TestVirtualNetworkInit:
    """Tests for VirtualNetwork initialization."""
    
    def test_basic_creation(self):
        """Test basic network creation."""
        net = VirtualNetwork()
        assert net.stats is not None
        assert net.stats.sockets_created == 0


class TestVirtualNetworkOperations:
    """Tests for VirtualNetwork operations."""
    
    @pytest.fixture
    def network(self):
        """Create virtual network."""
        return VirtualNetwork()
    
    def test_create_socket(self, network):
        """Test creating a socket."""
        sock = network.create_socket(
            SocketDomain.AF_INET,
            SocketType.SOCK_STREAM,
            0
        )
        assert sock is not None
        assert sock.domain == SocketDomain.AF_INET
        assert network.stats.sockets_created == 1
    
    def test_create_multiple_sockets(self, network):
        """Test creating multiple sockets with unique FDs."""
        sock1 = network.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM, 0)
        sock2 = network.create_socket(SocketDomain.AF_INET, SocketType.SOCK_DGRAM, 0)
        
        assert sock1.fd != sock2.fd
        assert network.stats.sockets_created == 2
