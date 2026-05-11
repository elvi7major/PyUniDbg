"""Tests for GDB Remote Protocol implementation."""

import pytest
from pyunidbg.debug.gdb_protocol import (
    GDBProtocol, GDBPacket, PacketType, GDBResponse, GDBSignal
)
from pyunidbg.debug.gdb_target import (
    GDBTarget, RegisterMapper, TargetArch, RegisterDef
)
from pyunidbg.debug.gdb_server import (
    GDBServer, Breakpoint, Watchpoint, ServerState
)
from pyunidbg.debug.gdb_commands import StopEvent, StopReason


class TestGDBProtocol:
    """Test GDB protocol packet handling."""
    
    def test_protocol_creation(self):
        """Test creating GDB protocol handler."""
        proto = GDBProtocol()
        assert proto.ack_mode is True
    
    def test_protocol_no_ack_mode(self):
        """Test no-ack mode."""
        proto = GDBProtocol(ack_mode=False)
        assert proto.ack_mode is False
    
    def test_calculate_checksum(self):
        """Test checksum calculation."""
        # 'g' = 0x67, checksum = 0x67
        assert GDBProtocol.calculate_checksum(b'g') == 0x67
        # 'OK' = 0x4F + 0x4B = 0x9A
        assert GDBProtocol.calculate_checksum(b'OK') == 0x9A
    
    def test_encode_hex(self):
        """Test hex encoding."""
        assert GDBProtocol.encode_hex(b'\x00\x01\xff') == '0001ff'
    
    def test_decode_hex(self):
        """Test hex decoding."""
        assert GDBProtocol.decode_hex('0001ff') == b'\x00\x01\xff'
        assert GDBProtocol.decode_hex('invalid') == b''
    
    def test_create_packet(self):
        """Test packet creation."""
        proto = GDBProtocol()
        packet = proto.create_packet('OK')
        # $OK#9a
        assert packet == b'$OK#9a'
    
    def test_create_packet_g(self):
        """Test 'g' command packet."""
        proto = GDBProtocol()
        packet = proto.create_packet('g')
        assert packet == b'$g#67'
    
    def test_parse_ack(self):
        """Test parsing ACK packet."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'+')
        assert packet.type == PacketType.ACK
        assert remaining == b''
    
    def test_parse_nack(self):
        """Test parsing NACK packet."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'-')
        assert packet.type == PacketType.NACK
    
    def test_parse_interrupt(self):
        """Test parsing interrupt (Ctrl-C)."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'\x03')
        assert packet.type == PacketType.INTERRUPT
    
    def test_parse_data_packet(self):
        """Test parsing data packet."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'$g#67')
        assert packet.type == PacketType.DATA
        assert packet.data == 'g'
        assert packet.valid is True
    
    def test_parse_ok_packet(self):
        """Test parsing OK response."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'$OK#9a')
        assert packet.type == PacketType.DATA
        assert packet.data == 'OK'
        assert packet.valid is True
    
    def test_parse_invalid_checksum(self):
        """Test parsing packet with invalid checksum."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'$OK#00')
        assert packet.type == PacketType.DATA
        assert packet.valid is False
    
    def test_parse_incomplete_packet(self):
        """Test parsing incomplete packet."""
        proto = GDBProtocol()
        packet, remaining = proto.parse_packet(b'$OK')
        assert packet is None
        assert remaining == b'$OK'
    
    def test_parse_multiple_packets(self):
        """Test parsing multiple packets."""
        proto = GDBProtocol()
        packets, remaining = proto.parse_all_packets(b'+$OK#9a+')
        assert len(packets) == 3
        assert packets[0].type == PacketType.ACK
        assert packets[1].type == PacketType.DATA
        assert packets[1].data == 'OK'
        assert packets[2].type == PacketType.ACK
    
    def test_escape_data(self):
        """Test escaping special characters."""
        proto = GDBProtocol()
        # $ (0x24) should become } 0x04
        escaped = proto.escape_data(b'$')
        assert escaped == b'}\x04'
    
    def test_unescape_data(self):
        """Test unescaping special characters."""
        proto = GDBProtocol()
        unescaped = proto.unescape_data(b'}\x04')
        assert unescaped == b'$'
    
    def test_create_ack(self):
        """Test creating ACK."""
        proto = GDBProtocol()
        assert proto.create_ack() == b'+'
    
    def test_create_nack(self):
        """Test creating NACK."""
        proto = GDBProtocol()
        assert proto.create_nack() == b'-'


class TestGDBResponse:
    """Test GDB response helpers."""
    
    def test_ok_response(self):
        """Test OK response."""
        assert GDBResponse.ok() == 'OK'
    
    def test_error_response(self):
        """Test error response."""
        assert GDBResponse.error(1) == 'E01'
        assert GDBResponse.error(255) == 'Eff'
    
    def test_empty_response(self):
        """Test empty response."""
        assert GDBResponse.empty() == ''
    
    def test_hex_bytes(self):
        """Test hex bytes response."""
        assert GDBResponse.hex_bytes(b'\x00\x01\x02') == '000102'
    
    def test_hex_value(self):
        """Test hex value response (little-endian)."""
        # 0x12345678 as 4 bytes little-endian
        result = GDBResponse.hex_value(0x12345678, 4)
        assert result == '78563412'
    
    def test_stop_reply(self):
        """Test stop reply packet."""
        reply = GDBResponse.stop_reply(signal=5, thread=1)
        assert reply == 'T05thread:1;'
    
    def test_exit_reply(self):
        """Test exit reply packet."""
        assert GDBResponse.exit_reply(0) == 'W00'
        assert GDBResponse.exit_reply(1) == 'W01'
    
    def test_signal_reply(self):
        """Test signal termination reply."""
        assert GDBResponse.signal_reply(11) == 'X0b'


class TestGDBSignal:
    """Test GDB signal constants."""
    
    def test_common_signals(self):
        """Test common signal values."""
        assert GDBSignal.SIGTRAP == 5
        assert GDBSignal.SIGSEGV == 11
        assert GDBSignal.SIGINT == 2
        assert GDBSignal.SIGKILL == 9


class TestGDBTarget:
    """Test GDB target description."""
    
    def test_arm_target(self):
        """Test ARM32 target."""
        target = GDBTarget(TargetArch.ARM)
        assert target.arch == TargetArch.ARM
        assert target.pointer_size == 4
    
    def test_arm64_target(self):
        """Test ARM64 target."""
        target = GDBTarget(TargetArch.ARM64)
        assert target.arch == TargetArch.ARM64
        assert target.pointer_size == 8
    
    def test_arm_registers(self):
        """Test ARM register list."""
        target = GDBTarget(TargetArch.ARM)
        assert target.register_count == 17  # r0-r12, sp, lr, pc, cpsr
        
        # Check some registers
        r0 = target.get_register('r0')
        assert r0 is not None
        assert r0.bitsize == 32
        assert r0.regnum == 0
        
        pc = target.get_register('pc')
        assert pc is not None
        assert pc.regnum == 15
    
    def test_arm64_registers(self):
        """Test ARM64 register list."""
        target = GDBTarget(TargetArch.ARM64)
        assert target.register_count == 34  # x0-x30, sp, pc, cpsr
        
        x0 = target.get_register('x0')
        assert x0 is not None
        assert x0.bitsize == 64
        
        pc = target.get_register('pc')
        assert pc is not None
        assert pc.regnum == 32
    
    def test_get_register_by_num(self):
        """Test getting register by number."""
        target = GDBTarget(TargetArch.ARM)
        reg = target.get_register_by_num(15)
        assert reg is not None
        assert reg.name == 'pc'
    
    def test_get_arch_name(self):
        """Test getting GDB architecture name."""
        assert GDBTarget(TargetArch.ARM).get_arch_name() == 'arm'
        assert GDBTarget(TargetArch.ARM64).get_arch_name() == 'aarch64'
    
    def test_target_xml(self):
        """Test generating target XML."""
        target = GDBTarget(TargetArch.ARM)
        xml = target.get_target_xml()
        
        assert '<?xml version="1.0"?>' in xml
        assert '<target version="1.0">' in xml
        assert '<architecture>arm</architecture>' in xml
        assert 'name="r0"' in xml
        assert 'name="pc"' in xml
    
    def test_get_all_registers_size(self):
        """Test total register size."""
        arm_target = GDBTarget(TargetArch.ARM)
        # 16 32-bit regs + 1 32-bit cpsr = 68 bytes
        assert arm_target.get_all_registers_size() == 68


class TestRegisterDef:
    """Test register definition."""
    
    def test_register_def_creation(self):
        """Test creating register definition."""
        reg = RegisterDef('r0', 32, 0)
        assert reg.name == 'r0'
        assert reg.bitsize == 32
        assert reg.regnum == 0
        assert reg.type == 'int'
        assert reg.group == 'general'
    
    def test_register_def_to_xml(self):
        """Test XML generation."""
        reg = RegisterDef('r0', 32, 0, type='int', group='general')
        xml = reg.to_xml()
        assert 'name="r0"' in xml
        assert 'bitsize="32"' in xml
        assert 'regnum="0"' in xml


class TestRegisterMapper:
    """Test register mapping between GDB and Unicorn."""
    
    def test_arm_mapper(self):
        """Test ARM register mapper."""
        mapper = RegisterMapper(TargetArch.ARM)
        
        # Check r0 mapping
        uc_r0 = mapper.gdb_to_unicorn(0)
        assert uc_r0 is not None
    
    def test_arm64_mapper(self):
        """Test ARM64 register mapper."""
        mapper = RegisterMapper(TargetArch.ARM64)
        
        # Check x0 mapping
        uc_x0 = mapper.gdb_to_unicorn(0)
        assert uc_x0 is not None
    
    def test_reverse_mapping(self):
        """Test reverse mapping (Unicorn to GDB)."""
        mapper = RegisterMapper(TargetArch.ARM)
        
        uc_reg = mapper.gdb_to_unicorn(0)
        if uc_reg:
            gdb_reg = mapper.unicorn_to_gdb(uc_reg)
            assert gdb_reg == 0


class TestBreakpoint:
    """Test breakpoint class."""
    
    def test_breakpoint_creation(self):
        """Test creating breakpoint."""
        bp = Breakpoint(address=0x1000)
        assert bp.address == 0x1000
        assert bp.hardware is False
        assert bp.enabled is True
        assert bp.hit_count == 0
    
    def test_hardware_breakpoint(self):
        """Test hardware breakpoint."""
        bp = Breakpoint(address=0x2000, hardware=True)
        assert bp.hardware is True
    
    def test_breakpoint_hash(self):
        """Test breakpoint hashing."""
        bp1 = Breakpoint(address=0x1000)
        bp2 = Breakpoint(address=0x1000)
        assert hash(bp1) == hash(bp2)


class TestWatchpoint:
    """Test watchpoint class."""
    
    def test_watchpoint_creation(self):
        """Test creating watchpoint."""
        wp = Watchpoint(address=0x3000, size=4)
        assert wp.address == 0x3000
        assert wp.size == 4
        assert wp.read is False
        assert wp.write is False
    
    def test_write_watchpoint(self):
        """Test write watchpoint."""
        wp = Watchpoint(address=0x3000, size=4, write=True)
        assert wp.write is True
    
    def test_read_watchpoint(self):
        """Test read watchpoint."""
        wp = Watchpoint(address=0x3000, size=4, read=True)
        assert wp.read is True
    
    def test_access_watchpoint(self):
        """Test access (read+write) watchpoint."""
        wp = Watchpoint(address=0x3000, size=4, read=True, write=True)
        assert wp.read is True
        assert wp.write is True


class TestStopEvent:
    """Test stop event class."""
    
    def test_stop_event_creation(self):
        """Test creating stop event."""
        event = StopEvent(reason=StopReason.BREAKPOINT)
        assert event.reason == StopReason.BREAKPOINT
        assert event.signal == GDBSignal.SIGTRAP
    
    def test_stop_event_with_address(self):
        """Test stop event with address."""
        event = StopEvent(
            reason=StopReason.BREAKPOINT,
            address=0x40001000
        )
        assert event.address == 0x40001000
    
    def test_stop_reply_breakpoint(self):
        """Test stop reply for breakpoint."""
        event = StopEvent(
            reason=StopReason.BREAKPOINT,
            signal=GDBSignal.SIGTRAP,
            thread_id=1
        )
        reply = event.to_stop_reply()
        assert reply == 'T05thread:1;'
    
    def test_stop_reply_exit(self):
        """Test stop reply for exit."""
        event = StopEvent(
            reason=StopReason.EXIT,
            signal=0
        )
        reply = event.to_stop_reply()
        assert reply == 'W00'


class TestStopReason:
    """Test stop reason enum."""
    
    def test_stop_reasons(self):
        """Test stop reason values."""
        assert StopReason.NONE.value == 'none'
        assert StopReason.BREAKPOINT.value == 'breakpoint'
        assert StopReason.STEP.value == 'step'
        assert StopReason.SIGNAL.value == 'signal'
        assert StopReason.EXIT.value == 'exit'


class TestServerState:
    """Test server state enum."""
    
    def test_server_states(self):
        """Test server state values."""
        assert ServerState.STOPPED.value == 'stopped'
        assert ServerState.RUNNING.value == 'running'
        assert ServerState.CONNECTED.value == 'connected'
        assert ServerState.DEBUGGING.value == 'debugging'


class TestTargetArch:
    """Test target architecture enum."""
    
    def test_architectures(self):
        """Test architecture values."""
        assert TargetArch.ARM.value == 'arm'
        assert TargetArch.ARM64.value == 'aarch64'
        assert TargetArch.X86.value == 'i386'
        assert TargetArch.X86_64.value == 'x86_64'
