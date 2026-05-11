"""
Tests for Network Emulation module.
"""

import pytest
import struct

from pyunidbg.net import (
    VirtualNetwork, VirtualSocket, NetworkPacket,
    SocketDomain, SocketType, SocketState, SocketAddress,
    SocketOption, ShutdownHow, ConnectionRule, DNSRecord,
    NetworkStats, create_network, create_loopback_network
)


class TestSocketAddress:
    """Tests for SocketAddress class."""
    
    def test_create_ipv4_address(self):
        """Test creating IPv4 address."""
        addr = SocketAddress(SocketDomain.AF_INET, 80, "192.168.1.1")
        assert addr.family == SocketDomain.AF_INET
        assert addr.port == 80
        assert addr.address == "192.168.1.1"
    
    def test_create_ipv6_address(self):
        """Test creating IPv6 address."""
        addr = SocketAddress(SocketDomain.AF_INET6, 443, "::1")
        assert addr.family == SocketDomain.AF_INET6
        assert addr.port == 443
        assert addr.address == "::1"
    
    def test_create_unix_address(self):
        """Test creating Unix socket address."""
        addr = SocketAddress(SocketDomain.AF_UNIX, path="/tmp/socket.sock")
        assert addr.family == SocketDomain.AF_UNIX
        assert addr.path == "/tmp/socket.sock"
    
    def test_to_sockaddr_in(self):
        """Test converting to sockaddr_in."""
        addr = SocketAddress(SocketDomain.AF_INET, 80, "127.0.0.1")
        data = addr.to_sockaddr_in()
        assert len(data) >= 8
    
    def test_from_sockaddr(self):
        """Test parsing from sockaddr."""
        # Create sockaddr_in
        original = SocketAddress(SocketDomain.AF_INET, 8080, "10.0.0.1")
        data = original.to_sockaddr_in()
        
        parsed = SocketAddress.from_sockaddr(data)
        assert parsed.family == SocketDomain.AF_INET
        assert parsed.port == 8080
        assert parsed.address == "10.0.0.1"


class TestVirtualSocket:
    """Tests for VirtualSocket class."""
    
    def test_create_socket(self):
        """Test creating a socket."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        assert sock.fd >= 0
        assert sock.domain == SocketDomain.AF_INET
        assert sock.sock_type == SocketType.SOCK_STREAM
        assert sock.state == SocketState.CREATED
    
    def test_socket_bind(self):
        """Test binding socket."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        addr = SocketAddress(SocketDomain.AF_INET, 8080, "0.0.0.0")
        result = sock.bind(addr)
        
        assert result == 0
        assert sock.state == SocketState.BOUND
        assert sock.local_addr.port == 8080
    
    def test_socket_listen(self):
        """Test listening on socket."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.bind(SocketAddress(SocketDomain.AF_INET, 8080))
        result = sock.listen(5)
        
        assert result == 0
        assert sock.state == SocketState.LISTENING
        assert sock.backlog == 5
    
    def test_socket_connect(self):
        """Test connecting socket."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        addr = SocketAddress(SocketDomain.AF_INET, 80, "93.184.216.34")
        result = sock.connect(addr)
        
        assert result == 0
        assert sock.state == SocketState.CONNECTED
        assert sock.remote_addr.address == "93.184.216.34"
    
    def test_socket_send(self):
        """Test sending data."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "127.0.0.1"))
        sent = sock.send(b"GET / HTTP/1.1\r\n\r\n")
        
        assert sent == 18
        assert sock.bytes_sent == 18
    
    def test_socket_recv(self):
        """Test receiving data."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "127.0.0.1"))
        sock.inject_data(b"HTTP/1.1 200 OK\r\n\r\n")
        
        data = sock.recv(1024)
        assert data == b"HTTP/1.1 200 OK\r\n\r\n"
        assert sock.bytes_received == 19
    
    def test_socket_recv_partial(self):
        """Test receiving partial data."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "127.0.0.1"))
        sock.inject_data(b"Hello, World!")
        
        data1 = sock.recv(5)
        data2 = sock.recv(8)
        
        assert data1 == b"Hello"
        assert data2 == b", World!"
    
    def test_socket_sendto_udp(self):
        """Test UDP sendto."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_DGRAM)
        
        addr = SocketAddress(SocketDomain.AF_INET, 53, "8.8.8.8")
        sent = sock.sendto(b"DNS query", addr)
        
        assert sent == 9
    
    def test_socket_recvfrom_udp(self):
        """Test UDP recvfrom."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_DGRAM)
        
        src_addr = SocketAddress(SocketDomain.AF_INET, 53, "8.8.8.8")
        sock.inject_data(b"DNS response", src_addr)
        
        data, addr = sock.recvfrom(1024)
        assert data == b"DNS response"
        assert addr.address == "8.8.8.8"
    
    def test_socket_shutdown(self):
        """Test socket shutdown."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "127.0.0.1"))
        result = sock.shutdown(ShutdownHow.SHUT_RDWR)
        
        assert result == 0
        assert sock.state == SocketState.CLOSING
    
    def test_socket_close(self):
        """Test closing socket."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        result = sock.close()
        assert result == 0
        assert sock.state == SocketState.CLOSED
    
    def test_socket_options(self):
        """Test socket options."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.setsockopt(0, SocketOption.SO_REUSEADDR, 1)
        value = sock.getsockopt(0, SocketOption.SO_REUSEADDR)
        
        assert value == 1
    
    def test_socket_blocking_mode(self):
        """Test blocking mode."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        assert sock.blocking == True
        sock.setblocking(False)
        assert sock.blocking == False
    
    def test_socket_timeout(self):
        """Test socket timeout."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.settimeout(5.0)
        assert sock.timeout == 5.0
    
    def test_socket_get_sent_data(self):
        """Test getting sent data for testing."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "127.0.0.1"))
        sock.send(b"Request 1")
        sock.send(b"Request 2")
        
        sent = sock.get_sent_data()
        assert b"Request 1" in sent
        assert b"Request 2" in sent


class TestVirtualNetwork:
    """Tests for VirtualNetwork class."""
    
    def test_create_network(self):
        """Test creating virtual network."""
        net = VirtualNetwork()
        assert net.stats.sockets_created == 0
    
    def test_create_socket(self):
        """Test creating socket through network."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        assert sock is not None
        assert net.stats.sockets_created == 1
    
    def test_get_socket(self):
        """Test getting socket by fd."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        retrieved = net.get_socket(sock.fd)
        assert retrieved is sock
    
    def test_close_socket(self):
        """Test closing socket."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        fd = sock.fd
        
        net.close_socket(fd)
        assert net.get_socket(fd) is None
        assert net.stats.sockets_closed == 1
    
    def test_get_all_sockets(self):
        """Test getting all sockets."""
        net = VirtualNetwork()
        net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_DGRAM)
        
        sockets = net.get_all_sockets()
        assert len(sockets) == 2
    
    def test_close_all_sockets(self):
        """Test closing all sockets."""
        net = VirtualNetwork()
        net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_DGRAM)
        
        net.close_all()
        assert len(net.get_all_sockets()) == 0


class TestDNS:
    """Tests for DNS functionality."""
    
    def test_add_dns_record(self):
        """Test adding DNS record."""
        net = VirtualNetwork()
        net.add_dns("example.com", "93.184.216.34")
        
        result = net.resolve("example.com")
        assert result == "93.184.216.34"
    
    def test_dns_case_insensitive(self):
        """Test DNS is case insensitive."""
        net = VirtualNetwork()
        net.add_dns("Example.COM", "93.184.216.34")
        
        assert net.resolve("example.com") == "93.184.216.34"
        assert net.resolve("EXAMPLE.COM") == "93.184.216.34"
    
    def test_dns_not_found(self):
        """Test DNS lookup for unknown host."""
        net = VirtualNetwork()
        result = net.resolve("unknown.host")
        assert result is None
    
    def test_remove_dns(self):
        """Test removing DNS record."""
        net = VirtualNetwork()
        net.add_dns("example.com", "1.2.3.4")
        net.remove_dns("example.com")
        
        assert net.resolve("example.com") is None
    
    def test_dns_wildcard(self):
        """Test wildcard DNS."""
        net = VirtualNetwork()
        net.add_dns("*.example.com", "10.0.0.1")
        
        assert net.resolve("api.example.com") == "10.0.0.1"
        assert net.resolve("www.example.com") == "10.0.0.1"
    
    def test_clear_dns_cache(self):
        """Test clearing DNS cache."""
        net = VirtualNetwork()
        net.add_dns("example.com", "1.2.3.4")
        net.clear_dns_cache()
        
        assert net.resolve("example.com") is None
    
    def test_dns_stats(self):
        """Test DNS query stats."""
        net = VirtualNetwork()
        net.add_dns("example.com", "1.2.3.4")
        
        net.resolve("example.com")
        net.resolve("example.com")
        
        assert net.stats.dns_queries == 2


class TestMockResponses:
    """Tests for mock response functionality."""
    
    def test_add_mock_response(self):
        """Test adding mock response."""
        net = VirtualNetwork()
        net.add_response("192.168.1.1", 80, b"Hello, World!")
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "192.168.1.1"))
        
        data = sock.recv(1024)
        assert data == b"Hello, World!"
    
    def test_http_response(self):
        """Test HTTP response helper."""
        net = VirtualNetwork()
        net.add_http_response(
            "api.example.com", 80,
            status=200,
            headers={"Content-Type": "application/json"},
            body=b'{"status": "ok"}'
        )
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "api.example.com"))
        
        response = sock.recv(4096)
        assert b"HTTP/1.1 200 OK" in response
        assert b'{"status": "ok"}' in response
    
    def test_https_response(self):
        """Test HTTPS response helper."""
        net = VirtualNetwork()
        net.add_https_response(
            "secure.example.com",
            status=200,
            body=b"Secure content"
        )
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 443, "secure.example.com"))
        
        response = sock.recv(4096)
        assert b"Secure content" in response
    
    def test_remove_mock_response(self):
        """Test removing mock response."""
        net = VirtualNetwork()
        net.add_response("1.2.3.4", 80, b"Data")
        net.remove_response("1.2.3.4", 80)
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        
        data = sock.recv(1024)
        assert data == b""  # No mock response


class TestConnectionRules:
    """Tests for connection rules."""
    
    def test_block_connection(self):
        """Test blocking connections."""
        net = VirtualNetwork()
        net.block_connection("10.0.0.1")
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        result = sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "10.0.0.1"))
        
        assert result == -1  # Blocked
    
    def test_allow_connection(self):
        """Test allowing connections."""
        net = VirtualNetwork()
        net.allow_connection("10.0.0.1")
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        result = sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "10.0.0.1"))
        
        assert result == 0
    
    def test_block_by_port(self):
        """Test blocking by port."""
        net = VirtualNetwork()
        net.block_connection("*", 22)  # Block SSH
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        result = sock.connect(SocketAddress(SocketDomain.AF_INET, 22, "10.0.0.1"))
        
        assert result == -1
    
    def test_clear_rules(self):
        """Test clearing connection rules."""
        net = VirtualNetwork()
        net.block_connection("10.0.0.1")
        net.clear_rules()
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        result = sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "10.0.0.1"))
        
        assert result == 0  # Now allowed


class TestNetworkConditions:
    """Tests for network condition simulation."""
    
    def test_set_latency(self):
        """Test setting network latency."""
        net = VirtualNetwork()
        net.set_latency(100)
        assert net._latency_ms == 100
    
    def test_set_packet_loss(self):
        """Test setting packet loss rate."""
        net = VirtualNetwork()
        net.set_packet_loss(0.1)
        assert net._packet_loss_rate == 0.1
    
    def test_packet_loss_bounds(self):
        """Test packet loss rate bounds."""
        net = VirtualNetwork()
        
        net.set_packet_loss(-0.5)
        assert net._packet_loss_rate == 0.0
        
        net.set_packet_loss(1.5)
        assert net._packet_loss_rate == 1.0
    
    def test_set_bandwidth_limit(self):
        """Test setting bandwidth limit."""
        net = VirtualNetwork()
        net.set_bandwidth_limit(1024 * 1024)  # 1 MB/s
        assert net._bandwidth_limit == 1024 * 1024
    
    def test_simulate_disconnect(self):
        """Test simulating network disconnect."""
        net = VirtualNetwork()
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        
        net.simulate_disconnect()
        assert sock.state == SocketState.CLOSED


class TestTrafficRecording:
    """Tests for traffic recording."""
    
    def test_start_recording(self):
        """Test starting traffic recording."""
        net = VirtualNetwork()
        net.start_recording()
        assert net._recording == True
    
    def test_stop_recording(self):
        """Test stopping traffic recording."""
        net = VirtualNetwork()
        net.start_recording()
        net.stop_recording()
        assert net._recording == False
    
    def test_record_send_traffic(self):
        """Test recording sent traffic."""
        net = VirtualNetwork()
        net.start_recording()
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        sock.send(b"Test data")
        
        log = net.get_traffic_log()
        assert len(log) == 1
        assert log[0][0] == "send"
        assert log[0][1].data == b"Test data"
    
    def test_clear_traffic_log(self):
        """Test clearing traffic log."""
        net = VirtualNetwork()
        net.start_recording()
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        sock.send(b"Data")
        
        net.clear_traffic_log()
        assert len(net.get_traffic_log()) == 0


class TestNetworkStats:
    """Tests for network statistics."""
    
    def test_initial_stats(self):
        """Test initial statistics."""
        net = VirtualNetwork()
        stats = net.get_stats()
        
        assert stats.sockets_created == 0
        assert stats.bytes_sent == 0
        assert stats.bytes_received == 0
    
    def test_stats_after_operations(self):
        """Test statistics after operations."""
        net = VirtualNetwork()
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        sock.send(b"Hello")
        sock.inject_data(b"World")
        sock.recv(1024)
        
        stats = net.get_stats()
        assert stats.sockets_created == 1
        assert stats.bytes_sent == 5
        assert stats.bytes_received == 5
    
    def test_reset_stats(self):
        """Test resetting statistics."""
        net = VirtualNetwork()
        net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        net.reset_stats()
        assert net.stats.sockets_created == 0


class TestNetworkHooks:
    """Tests for network hooks."""
    
    def test_dns_query_hook(self):
        """Test DNS query hook."""
        net = VirtualNetwork()
        
        custom_responses = {"custom.host": "1.2.3.4"}
        net.on_dns_query(lambda h: custom_responses.get(h))
        
        result = net.resolve("custom.host")
        assert result == "1.2.3.4"
    
    def test_connect_hook(self):
        """Test connection hook."""
        net = VirtualNetwork()
        
        connections = []
        def on_connect(sock, addr):
            connections.append((sock.fd, addr.address))
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.on_connect = on_connect
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        
        assert len(connections) == 1
        assert connections[0][1] == "1.2.3.4"
    
    def test_send_hook(self):
        """Test send data hook."""
        net = VirtualNetwork()
        
        def modify_send(sock, data):
            return data.upper()
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.2.3.4"))
        sock.on_send = modify_send
        sock.send(b"hello")
        
        sent = sock.get_sent_data()
        assert b"HELLO" in sent


class TestConvenienceFunctions:
    """Tests for convenience functions."""
    
    def test_create_network(self):
        """Test create_network function."""
        net = create_network()
        assert isinstance(net, VirtualNetwork)
    
    def test_create_loopback_network(self):
        """Test create_loopback_network function."""
        net = create_loopback_network()
        assert net.resolve("localhost") == "127.0.0.1"


class TestNetworkPacket:
    """Tests for NetworkPacket class."""
    
    def test_create_packet(self):
        """Test creating a packet."""
        packet = NetworkPacket(b"Test data")
        assert packet.data == b"Test data"
        assert len(packet) == 9
    
    def test_packet_with_addresses(self):
        """Test packet with addresses."""
        src = SocketAddress(SocketDomain.AF_INET, 12345, "192.168.1.1")
        dst = SocketAddress(SocketDomain.AF_INET, 80, "93.184.216.34")
        
        packet = NetworkPacket(b"Data", src, dst)
        assert packet.src_addr.address == "192.168.1.1"
        assert packet.dst_addr.address == "93.184.216.34"
    
    def test_packet_timestamp(self):
        """Test packet has timestamp."""
        packet = NetworkPacket(b"Data")
        assert packet.timestamp > 0


class TestNetworkReset:
    """Tests for network reset functionality."""
    
    def test_reset_network(self):
        """Test resetting network state."""
        net = VirtualNetwork()
        
        # Set up various state
        net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        net.add_dns("example.com", "1.2.3.4")
        net.add_response("1.2.3.4", 80, b"Data")
        net.block_connection("10.0.0.1")
        
        net.reset()
        
        assert len(net.get_all_sockets()) == 0
        assert net.resolve("example.com") is None
        assert net.stats.sockets_created == 0


class TestIntegration:
    """Integration tests for network emulation."""
    
    def test_http_client_workflow(self):
        """Test simulating HTTP client workflow."""
        net = VirtualNetwork()
        
        # Set up DNS and response
        net.add_dns("api.example.com", "192.168.1.100")
        net.add_http_response(
            "192.168.1.100", 80,
            status=200,
            headers={"Content-Type": "application/json"},
            body=b'{"message": "Hello"}'
        )
        
        # Simulate client
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        # Resolve DNS
        ip = net.resolve("api.example.com")
        assert ip == "192.168.1.100"
        
        # Connect
        result = sock.connect(SocketAddress(SocketDomain.AF_INET, 80, ip))
        assert result == 0
        
        # Send request
        sock.send(b"GET /api/status HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
        
        # Receive response
        response = sock.recv(4096)
        assert b"200 OK" in response
        assert b'{"message": "Hello"}' in response
        
        # Check stats
        assert net.stats.connections_established == 1
        assert net.stats.bytes_sent > 0
    
    def test_udp_workflow(self):
        """Test simulating UDP workflow."""
        net = VirtualNetwork()
        
        sock = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_DGRAM)
        
        # Send to DNS server
        dns_addr = SocketAddress(SocketDomain.AF_INET, 53, "8.8.8.8")
        sock.sendto(b"\x00\x01\x00\x00", dns_addr)
        
        # Inject response
        sock.inject_data(b"\x00\x02\x00\x00", dns_addr)
        
        # Receive
        data, addr = sock.recvfrom(512)
        assert data == b"\x00\x02\x00\x00"
        assert addr.port == 53
    
    def test_multiple_connections(self):
        """Test multiple simultaneous connections."""
        net = VirtualNetwork()
        
        net.add_response("1.1.1.1", 80, b"Server 1")
        net.add_response("2.2.2.2", 80, b"Server 2")
        
        sock1 = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        sock2 = net.create_socket(SocketDomain.AF_INET, SocketType.SOCK_STREAM)
        
        sock1.connect(SocketAddress(SocketDomain.AF_INET, 80, "1.1.1.1"))
        sock2.connect(SocketAddress(SocketDomain.AF_INET, 80, "2.2.2.2"))
        
        data1 = sock1.recv(1024)
        data2 = sock2.recv(1024)
        
        assert data1 == b"Server 1"
        assert data2 == b"Server 2"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
