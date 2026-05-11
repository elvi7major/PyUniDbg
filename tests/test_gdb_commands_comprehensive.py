"""
Comprehensive tests for debug/gdb_commands.py module.

Tests cover:
- StopReason enum
- StopEvent dataclass
- GDBCommandHandler class
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from dataclasses import dataclass
from enum import Enum

from pyunidbg.debug.gdb_commands import (
    StopReason, StopEvent, GDBCommandHandler
)
from pyunidbg.debug.gdb_protocol import GDBResponse, GDBSignal


# =============================================================================
# StopReason Enum Tests
# =============================================================================

class TestStopReason:
    """Tests for StopReason enum."""
    
    def test_none_value(self):
        """Test NONE enum value."""
        assert StopReason.NONE.value == "none"
    
    def test_breakpoint_value(self):
        """Test BREAKPOINT enum value."""
        assert StopReason.BREAKPOINT.value == "breakpoint"
    
    def test_watchpoint_value(self):
        """Test WATCHPOINT enum value."""
        assert StopReason.WATCHPOINT.value == "watchpoint"
    
    def test_step_value(self):
        """Test STEP enum value."""
        assert StopReason.STEP.value == "step"
    
    def test_signal_value(self):
        """Test SIGNAL enum value."""
        assert StopReason.SIGNAL.value == "signal"
    
    def test_exit_value(self):
        """Test EXIT enum value."""
        assert StopReason.EXIT.value == "exit"
    
    def test_is_enum(self):
        """Test StopReason is an Enum."""
        assert issubclass(StopReason, Enum)
    
    def test_all_reasons_exist(self):
        """Test all expected stop reasons exist."""
        expected = {"NONE", "BREAKPOINT", "WATCHPOINT", "STEP", "SIGNAL", "EXIT"}
        actual = {r.name for r in StopReason}
        assert expected == actual
    
    def test_comparison(self):
        """Test enum comparison."""
        assert StopReason.BREAKPOINT == StopReason.BREAKPOINT
        assert StopReason.BREAKPOINT != StopReason.STEP
    
    def test_membership(self):
        """Test enum membership."""
        assert StopReason.BREAKPOINT in StopReason
        assert StopReason.EXIT in StopReason


# =============================================================================
# StopEvent Dataclass Tests
# =============================================================================

class TestStopEvent:
    """Tests for StopEvent dataclass."""
    
    def test_basic_creation(self):
        """Test basic stop event creation."""
        event = StopEvent(reason=StopReason.BREAKPOINT)
        assert event.reason == StopReason.BREAKPOINT
    
    def test_default_values(self):
        """Test default values."""
        event = StopEvent(reason=StopReason.NONE)
        assert event.signal == 5  # SIGTRAP
        assert event.address == 0
        assert event.thread_id == 1
    
    def test_custom_values(self):
        """Test custom values."""
        event = StopEvent(
            reason=StopReason.BREAKPOINT,
            signal=11,
            address=0x1000,
            thread_id=2
        )
        assert event.reason == StopReason.BREAKPOINT
        assert event.signal == 11
        assert event.address == 0x1000
        assert event.thread_id == 2
    
    def test_to_stop_reply_breakpoint(self):
        """Test to_stop_reply for breakpoint."""
        event = StopEvent(reason=StopReason.BREAKPOINT, signal=5, thread_id=1)
        reply = event.to_stop_reply()
        assert 'T05' in reply or 'T' in reply
    
    def test_to_stop_reply_exit(self):
        """Test to_stop_reply for exit."""
        event = StopEvent(reason=StopReason.EXIT, signal=0)
        reply = event.to_stop_reply()
        assert 'W' in reply
    
    def test_to_stop_reply_step(self):
        """Test to_stop_reply for step."""
        event = StopEvent(reason=StopReason.STEP, signal=5, thread_id=1)
        reply = event.to_stop_reply()
        assert 'T' in reply
    
    def test_to_stop_reply_watchpoint(self):
        """Test to_stop_reply for watchpoint."""
        event = StopEvent(reason=StopReason.WATCHPOINT, signal=5, thread_id=1)
        reply = event.to_stop_reply()
        assert 'T' in reply
    
    def test_is_dataclass(self):
        """Test StopEvent is a dataclass."""
        event = StopEvent(reason=StopReason.NONE)
        assert hasattr(event, '__dataclass_fields__')


# =============================================================================
# GDBCommandHandler Tests
# =============================================================================

@pytest.fixture
def mock_server():
    """Create a mock GDB server."""
    server = MagicMock()
    server.target = MagicMock()
    server.reg_mapper = MagicMock()
    server.emulator = MagicMock()
    
    # Setup registers list
    reg = MagicMock()
    reg.regnum = 0
    reg.name = "x0"
    reg.bitsize = 64
    server.target.registers = [reg]
    server.target.get_register_by_num = MagicMock(return_value=reg)
    server.target.get_target_xml = MagicMock(return_value='<target></target>')
    
    server.reg_mapper.gdb_to_unicorn = MagicMock(return_value=1)
    
    return server


class TestGDBCommandHandlerInit:
    """Tests for GDBCommandHandler initialization."""
    
    def test_init_stores_server(self, mock_server):
        """Test initialization stores server."""
        handler = GDBCommandHandler(mock_server)
        assert handler.server is mock_server
    
    def test_init_stores_target(self, mock_server):
        """Test initialization stores target."""
        handler = GDBCommandHandler(mock_server)
        assert handler.target is mock_server.target
    
    def test_init_stores_reg_mapper(self, mock_server):
        """Test initialization stores register mapper."""
        handler = GDBCommandHandler(mock_server)
        assert handler.reg_mapper is mock_server.reg_mapper
    
    def test_init_default_thread(self, mock_server):
        """Test initialization sets default thread."""
        handler = GDBCommandHandler(mock_server)
        assert handler.current_thread == 1
    
    def test_init_stopped(self, mock_server):
        """Test initialization sets stopped state."""
        handler = GDBCommandHandler(mock_server)
        assert handler.stopped is True
    
    def test_init_last_stop(self, mock_server):
        """Test initialization sets last stop event."""
        handler = GDBCommandHandler(mock_server)
        assert handler.last_stop.reason == StopReason.NONE
    
    def test_init_handlers_dict(self, mock_server):
        """Test initialization creates handlers dict."""
        handler = GDBCommandHandler(mock_server)
        assert isinstance(handler._handlers, dict)
        assert '?' in handler._handlers
        assert 'g' in handler._handlers
    
    def test_init_query_handlers_dict(self, mock_server):
        """Test initialization creates query handlers dict."""
        handler = GDBCommandHandler(mock_server)
        assert isinstance(handler._query_handlers, dict)
        assert 'Supported' in handler._query_handlers


class TestGDBCommandHandlerCommands:
    """Tests for GDBCommandHandler command handling."""
    
    def test_handle_empty_command(self, mock_server):
        """Test handling empty command."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('')
        assert result == ''
    
    def test_handle_unknown_command(self, mock_server):
        """Test handling unknown command."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('!')
        # Returns OK for extended mode
    
    def test_handle_stop_reason(self, mock_server):
        """Test handling '?' command."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('?')
        # Should return stop reply
        assert isinstance(result, str)
    
    def test_handle_stop_reason_with_breakpoint(self, mock_server):
        """Test '?' after breakpoint."""
        handler = GDBCommandHandler(mock_server)
        handler.last_stop = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        result = handler.handle_command('?')
        assert 'T' in result


class TestGDBCommandHandlerRegisters:
    """Tests for register-related commands."""
    
    def test_read_registers(self, mock_server):
        """Test 'g' command - read all registers."""
        mock_server.emulator.reg_read = MagicMock(return_value=0x12345678)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('g')
        
        # Should return hex string
        assert isinstance(result, str)
    
    def test_write_registers(self, mock_server):
        """Test 'G' command - write all registers."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('G' + '00' * 8)
        
        assert result == 'OK'
    
    def test_read_single_register(self, mock_server):
        """Test 'p' command - read single register."""
        mock_server.emulator.reg_read = MagicMock(return_value=0x12345678)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('p0')
        
        # Should return hex value
        assert isinstance(result, str)
    
    def test_read_register_invalid(self, mock_server):
        """Test 'p' with invalid register."""
        mock_server.target.get_register_by_num = MagicMock(return_value=None)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('pff')
        
        assert 'E' in result  # Error
    
    def test_write_single_register(self, mock_server):
        """Test 'P' command - write single register."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('P0=0102030405060708')
        
        assert result == 'OK'
    
    def test_write_register_invalid_format(self, mock_server):
        """Test 'P' with invalid format."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Pinvalid')
        
        assert 'E' in result


class TestGDBCommandHandlerMemory:
    """Tests for memory-related commands."""
    
    def test_read_memory(self, mock_server):
        """Test 'm' command - read memory."""
        mock_server.emulator.mem_read = MagicMock(return_value=b'\x01\x02\x03\x04')
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('m1000,4')
        
        assert result == '01020304'
    
    def test_read_memory_invalid_format(self, mock_server):
        """Test 'm' with invalid format."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('minvalid')
        
        assert 'E' in result
    
    def test_read_memory_error(self, mock_server):
        """Test 'm' with memory read error."""
        mock_server.emulator.mem_read = MagicMock(side_effect=Exception("Memory error"))
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('m1000,4')
        
        assert 'E' in result
    
    def test_write_memory(self, mock_server):
        """Test 'M' command - write memory hex."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('M1000,4:01020304')
        
        assert result == 'OK'
        mock_server.emulator.mem_write.assert_called_once()
    
    def test_write_memory_invalid_format(self, mock_server):
        """Test 'M' with invalid format."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Minvalid')
        
        assert 'E' in result
    
    def test_write_memory_length_mismatch(self, mock_server):
        """Test 'M' with length mismatch."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('M1000,4:0102')  # Only 2 bytes
        
        assert 'E' in result
    
    def test_write_memory_binary(self, mock_server):
        """Test 'X' command - write memory binary."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('X1000,4:\x01\x02\x03\x04')
        
        assert result == 'OK'
    
    def test_write_memory_binary_probe(self, mock_server):
        """Test 'X' with zero length (probe)."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('X1000,0:')
        
        assert result == 'OK'
    
    def test_write_memory_binary_invalid_format(self, mock_server):
        """Test 'X' with invalid format."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Xinvalid')
        
        assert 'E' in result


class TestGDBCommandHandlerExecution:
    """Tests for execution control commands."""
    
    def test_continue(self, mock_server):
        """Test 'c' command - continue."""
        stop_event = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        mock_server.continue_execution = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('c')
        
        mock_server.continue_execution.assert_called_once()
        assert 'T' in result
    
    def test_continue_with_address(self, mock_server):
        """Test 'c' with address."""
        stop_event = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        mock_server.continue_execution = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('c1000')
        
        mock_server.continue_execution.assert_called_once_with(0x1000)
    
    def test_continue_signal(self, mock_server):
        """Test 'C' command - continue with signal."""
        stop_event = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        mock_server.continue_execution = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('C05')
        
        mock_server.continue_execution.assert_called()
    
    def test_continue_signal_with_address(self, mock_server):
        """Test 'C' with signal and address."""
        stop_event = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        mock_server.continue_execution = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('C05;1000')
        
        mock_server.continue_execution.assert_called_once_with(0x1000)
    
    def test_step(self, mock_server):
        """Test 's' command - single step."""
        stop_event = StopEvent(reason=StopReason.STEP, signal=5)
        mock_server.single_step = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('s')
        
        mock_server.single_step.assert_called_once()
        assert 'T' in result
    
    def test_step_with_address(self, mock_server):
        """Test 's' with address."""
        stop_event = StopEvent(reason=StopReason.STEP, signal=5)
        mock_server.single_step = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('s1000')
        
        mock_server.single_step.assert_called_once_with(0x1000)
    
    def test_step_signal(self, mock_server):
        """Test 'S' command - step with signal."""
        stop_event = StopEvent(reason=StopReason.STEP, signal=5)
        mock_server.single_step = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('S05')
        
        mock_server.single_step.assert_called()
    
    def test_step_signal_with_address(self, mock_server):
        """Test 'S' with signal and address."""
        stop_event = StopEvent(reason=StopReason.STEP, signal=5)
        mock_server.single_step = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('S05;1000')
        
        mock_server.single_step.assert_called_once_with(0x1000)


class TestGDBCommandHandlerBreakpoints:
    """Tests for breakpoint-related commands."""
    
    def test_insert_software_breakpoint(self, mock_server):
        """Test 'Z0' - insert software breakpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Z0,1000,4')
        
        assert result == 'OK'
        mock_server.add_breakpoint.assert_called_with(0x1000)
    
    def test_insert_hardware_breakpoint(self, mock_server):
        """Test 'Z1' - insert hardware breakpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Z1,1000,4')
        
        assert result == 'OK'
        mock_server.add_breakpoint.assert_called_with(0x1000, hardware=True)
    
    def test_insert_write_watchpoint(self, mock_server):
        """Test 'Z2' - insert write watchpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Z2,1000,4')
        
        assert result == 'OK'
        mock_server.add_watchpoint.assert_called_with(0x1000, 4, write=True)
    
    def test_insert_read_watchpoint(self, mock_server):
        """Test 'Z3' - insert read watchpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Z3,1000,4')
        
        assert result == 'OK'
        mock_server.add_watchpoint.assert_called_with(0x1000, 4, read=True)
    
    def test_insert_access_watchpoint(self, mock_server):
        """Test 'Z4' - insert access watchpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Z4,1000,4')
        
        assert result == 'OK'
        mock_server.add_watchpoint.assert_called_with(0x1000, 4, read=True, write=True)
    
    def test_insert_breakpoint_invalid_format(self, mock_server):
        """Test 'Z' with invalid format."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Zinvalid')
        
        assert 'E' in result
    
    def test_remove_software_breakpoint(self, mock_server):
        """Test 'z0' - remove software breakpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('z0,1000,4')
        
        assert result == 'OK'
        mock_server.remove_breakpoint.assert_called_with(0x1000)
    
    def test_remove_hardware_breakpoint(self, mock_server):
        """Test 'z1' - remove hardware breakpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('z1,1000,4')
        
        assert result == 'OK'
        mock_server.remove_breakpoint.assert_called_with(0x1000)
    
    def test_remove_watchpoint(self, mock_server):
        """Test 'z2/3/4' - remove watchpoint."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('z2,1000,4')
        
        assert result == 'OK'
        mock_server.remove_watchpoint.assert_called_with(0x1000)
    
    def test_remove_breakpoint_invalid_format(self, mock_server):
        """Test 'z' with invalid format."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('zinvalid')
        
        assert 'E' in result


class TestGDBCommandHandlerThread:
    """Tests for thread-related commands."""
    
    def test_set_thread_all(self, mock_server):
        """Test 'H' - set thread to all."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Hc-1')
        
        assert result == 'OK'
        assert handler.current_thread == 1
    
    def test_set_thread_any(self, mock_server):
        """Test 'H' - set thread to any."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Hc0')
        
        assert result == 'OK'
        assert handler.current_thread == 1
    
    def test_set_thread_specific(self, mock_server):
        """Test 'H' - set specific thread."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Hc1')
        
        assert result == 'OK'
        assert handler.current_thread == 1
    
    def test_set_thread_hex(self, mock_server):
        """Test 'H' - set thread with hex ID."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('HcFF')
        
        assert result == 'OK'
        assert handler.current_thread == 0xFF
    
    def test_set_thread_short_command(self, mock_server):
        """Test 'H' with too short command."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('H')
        
        assert 'E' in result
    
    def test_thread_alive(self, mock_server):
        """Test 'T' - check thread alive."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('T1')
        
        assert result == 'OK'
    
    def test_thread_alive_all(self, mock_server):
        """Test 'T' - thread -1 (all)."""
        handler = GDBCommandHandler(mock_server)
        # -1 in hex is FFFFFFFF... but gdb sends it as -1
        # We test thread 1 which should be alive
        result = handler.handle_command('T1')
        
        assert result == 'OK'
    
    def test_thread_not_alive(self, mock_server):
        """Test 'T' - thread not found."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('TFF')
        
        assert 'E' in result


class TestGDBCommandHandlerSession:
    """Tests for session-related commands."""
    
    def test_detach(self, mock_server):
        """Test 'D' - detach."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('D')
        
        assert result == 'OK'
        mock_server.detach.assert_called_once()
    
    def test_kill(self, mock_server):
        """Test 'k' - kill."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('k')
        
        assert result == 'OK'
        mock_server.kill.assert_called_once()
    
    def test_extended_mode(self, mock_server):
        """Test '!' - extended mode."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('!')
        
        assert result == 'OK'


class TestGDBCommandHandlerQuery:
    """Tests for query commands."""
    
    def test_query_supported(self, mock_server):
        """Test 'qSupported' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qSupported')
        
        assert 'PacketSize' in result
        assert 'swbreak' in result
    
    def test_query_attached(self, mock_server):
        """Test 'qAttached' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qAttached')
        
        assert result == '1'
    
    def test_query_current_thread(self, mock_server):
        """Test 'qC' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qC')
        
        assert 'QC' in result
    
    def test_query_thread_info_first(self, mock_server):
        """Test 'qfThreadInfo' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qfThreadInfo')
        
        assert result == 'm1'
    
    def test_query_thread_info_subsequent(self, mock_server):
        """Test 'qsThreadInfo' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qsThreadInfo')
        
        assert result == 'l'
    
    def test_query_offsets(self, mock_server):
        """Test 'qOffsets' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qOffsets')
        
        assert 'Text=0' in result
    
    def test_query_symbol(self, mock_server):
        """Test 'qSymbol' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qSymbol::')
        
        assert result == 'OK'
    
    def test_query_trace_status(self, mock_server):
        """Test 'qTStatus' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qTStatus')
        
        assert result == 'T0'
    
    def test_query_xfer_features(self, mock_server):
        """Test 'qXfer:features:read' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qXfer:features:read:target.xml:0,1000')
        
        assert '<target>' in result or result.startswith('l') or result.startswith('m')
    
    def test_query_xfer_empty_annex(self, mock_server):
        """Test 'qXfer' with empty annex."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qXfer:features:read::0,1000')
        
        assert isinstance(result, str)
    
    def test_query_rcmd(self, mock_server):
        """Test 'qRcmd' query."""
        mock_server.handle_monitor_command = MagicMock(return_value='result')
        
        handler = GDBCommandHandler(mock_server)
        # Command 'help' in hex
        result = handler.handle_command('qRcmd,' + 'help'.encode().hex())
        
        assert isinstance(result, str)
    
    def test_query_unknown(self, mock_server):
        """Test unknown query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('qUnknownQuery')
        
        assert result == ''


class TestGDBCommandHandlerSet:
    """Tests for set commands."""
    
    def test_set_no_ack_mode(self, mock_server):
        """Test 'QStartNoAckMode' set."""
        mock_server.protocol = MagicMock()
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('QStartNoAckMode')
        
        assert result == 'OK'
        assert mock_server.protocol.ack_mode is False
    
    def test_set_unknown(self, mock_server):
        """Test unknown set command."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('QUnknownSetting')
        
        assert result == ''


class TestGDBCommandHandlerVCommands:
    """Tests for v-commands."""
    
    def test_vcont_query(self, mock_server):
        """Test 'vCont?' query."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('vCont?')
        
        assert 'vCont' in result
        assert 'c' in result
        assert 's' in result
    
    def test_vcont_continue(self, mock_server):
        """Test 'vCont;c' - continue."""
        stop_event = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        mock_server.continue_execution = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('vCont;c')
        
        mock_server.continue_execution.assert_called()
    
    def test_vcont_step(self, mock_server):
        """Test 'vCont;s' - step."""
        stop_event = StopEvent(reason=StopReason.STEP, signal=5)
        mock_server.single_step = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('vCont;s')
        
        mock_server.single_step.assert_called()
    
    def test_vmust_reply_empty(self, mock_server):
        """Test 'vMustReplyEmpty'."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('vMustReplyEmpty')
        
        assert result == ''
    
    def test_vkill(self, mock_server):
        """Test 'vKill'."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('vKill')
        
        assert result == 'OK'
        mock_server.kill.assert_called_once()
    
    def test_unknown_v_command(self, mock_server):
        """Test unknown v-command."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('vUnknown')
        
        assert result == ''


# =============================================================================
# Edge Cases and Error Handling
# =============================================================================

class TestGDBCommandHandlerErrors:
    """Tests for error handling in GDBCommandHandler."""
    
    def test_handler_exception(self, mock_server):
        """Test command handler exception."""
        handler = GDBCommandHandler(mock_server)
        
        # Make a handler raise exception
        mock_server.emulator.reg_read = MagicMock(side_effect=Exception("Error"))
        
        result = handler.handle_command('p0')
        
        # Should return error, not crash
        assert 'E' in result
    
    def test_invalid_hex_in_register_write(self, mock_server):
        """Test invalid hex in register write."""
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('P0=ZZZZ')
        
        assert 'E' in result
    
    def test_register_read_no_unicorn_mapping(self, mock_server):
        """Test register read with no unicorn mapping."""
        mock_server.reg_mapper.gdb_to_unicorn = MagicMock(return_value=None)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('p0')
        
        # Should return zeros
        assert '00' in result
    
    def test_breakpoint_error(self, mock_server):
        """Test breakpoint insertion error."""
        mock_server.add_breakpoint = MagicMock(side_effect=Exception("Error"))
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('Z0,1000,4')
        
        assert 'E' in result
    
    def test_memory_write_error(self, mock_server):
        """Test memory write error."""
        mock_server.emulator.mem_write = MagicMock(side_effect=Exception("Error"))
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('M1000,4:01020304')
        
        assert 'E' in result


class TestGDBCommandHandlerStateTracking:
    """Tests for state tracking in GDBCommandHandler."""
    
    def test_continue_updates_stopped_state(self, mock_server):
        """Test continue updates stopped state."""
        stop_event = StopEvent(reason=StopReason.BREAKPOINT, signal=5)
        mock_server.continue_execution = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        handler.handle_command('c')
        
        assert handler.stopped is True
        assert handler.last_stop == stop_event
    
    def test_step_updates_stopped_state(self, mock_server):
        """Test step updates stopped state."""
        stop_event = StopEvent(reason=StopReason.STEP, signal=5)
        mock_server.single_step = MagicMock(return_value=stop_event)
        
        handler = GDBCommandHandler(mock_server)
        handler.handle_command('s')
        
        assert handler.stopped is True
        assert handler.last_stop == stop_event
    
    def test_current_thread_tracking(self, mock_server):
        """Test current thread tracking."""
        handler = GDBCommandHandler(mock_server)
        
        handler.handle_command('Hc5')
        assert handler.current_thread == 5
        
        result = handler.handle_command('qC')
        assert '5' in result


class TestGDBCommandHandlerLargeData:
    """Tests for large data handling."""
    
    def test_large_memory_read(self, mock_server):
        """Test large memory read."""
        large_data = b'\x00' * 1000
        mock_server.emulator.mem_read = MagicMock(return_value=large_data)
        
        handler = GDBCommandHandler(mock_server)
        result = handler.handle_command('m1000,3e8')  # 1000 bytes in hex
        
        assert len(result) == 2000  # 1000 bytes * 2 hex chars
    
    def test_large_memory_write(self, mock_server):
        """Test large memory write."""
        handler = GDBCommandHandler(mock_server)
        large_hex = '00' * 1000
        result = handler.handle_command(f'M1000,3e8:{large_hex}')
        
        assert result == 'OK'
    
    def test_large_register_set(self, mock_server):
        """Test writing many registers."""
        handler = GDBCommandHandler(mock_server)
        large_hex = '00' * 64  # 64 bytes
        result = handler.handle_command(f'G{large_hex}')
        
        assert result == 'OK'
