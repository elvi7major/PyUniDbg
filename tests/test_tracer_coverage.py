"""
Comprehensive tests for pyunidbg/analysis/tracer.py
Target: 100% coverage
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import json


class TestTraceFormatEnum:
    """Tests for TraceFormat enum."""
    
    def test_trace_format_values(self):
        """Test TraceFormat enum values."""
        from pyunidbg.analysis.tracer import TraceFormat
        
        assert TraceFormat.ASSEMBLY is not None
        assert TraceFormat.PSEUDO_C is not None
        assert TraceFormat.HEX_DUMP is not None
        assert TraceFormat.COMPACT is not None
        assert TraceFormat.DETAILED is not None
        assert TraceFormat.JSON is not None


class TestTraceEventEnum:
    """Tests for TraceEvent enum."""
    
    def test_trace_event_values(self):
        """Test TraceEvent enum values."""
        from pyunidbg.analysis.tracer import TraceEvent
        
        assert TraceEvent.INSTRUCTION is not None
        assert TraceEvent.BLOCK is not None
        assert TraceEvent.MEM_READ is not None
        assert TraceEvent.MEM_WRITE is not None
        assert TraceEvent.CALL is not None
        assert TraceEvent.RETURN is not None
        assert TraceEvent.SYSCALL is not None
        assert TraceEvent.EXCEPTION is not None


class TestRegisterStateDataclass:
    """Tests for RegisterState dataclass."""
    
    def test_register_state_creation(self):
        """Test RegisterState creation."""
        from pyunidbg.analysis.tracer import RegisterState
        
        state = RegisterState()
        assert state.values == {}
    
    def test_register_state_with_values(self):
        """Test RegisterState with values."""
        from pyunidbg.analysis.tracer import RegisterState
        
        values = {'x0': 0x100, 'x1': 0x200}
        state = RegisterState(values=values)
        
        assert state.values == values
    
    def test_register_state_diff(self):
        """Test RegisterState diff method."""
        from pyunidbg.analysis.tracer import RegisterState
        
        state1 = RegisterState(values={'x0': 0x100, 'x1': 0x200, 'x2': 0x300})
        state2 = RegisterState(values={'x0': 0x100, 'x1': 0x500, 'x2': 0x300})
        
        changes = state1.diff(state2)
        
        assert 'x1' in changes
        assert changes['x1'] == (0x200, 0x500)
        assert 'x0' not in changes
    
    def test_register_state_to_dict(self):
        """Test RegisterState to_dict method."""
        from pyunidbg.analysis.tracer import RegisterState
        
        values = {'x0': 0x100}
        state = RegisterState(values=values)
        
        d = state.to_dict()
        assert d == values
        assert d is not values  # Should be a copy


class TestTraceEntryDataclass:
    """Tests for TraceEntry dataclass."""
    
    def test_trace_entry_minimal(self):
        """Test TraceEntry with minimal fields."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent
        
        entry = TraceEntry(
            index=0,
            timestamp=1234.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000
        )
        
        assert entry.index == 0
        assert entry.timestamp == 1234.0
        assert entry.event_type == TraceEvent.INSTRUCTION
        assert entry.address == 0x1000
        assert entry.disasm is None
    
    def test_trace_entry_format_assembly(self):
        """Test TraceEntry format with ASSEMBLY."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=5,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000
        )
        
        # Without disasm
        output = entry.format(TraceFormat.ASSEMBLY)
        assert "[     5]" in output
    
    def test_trace_entry_format_mem_read(self):
        """Test formatting MEM_READ event."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=10,
            timestamp=0.0,
            event_type=TraceEvent.MEM_READ,
            address=0x1000,
            mem_address=0x2000,
            mem_value=0x42
        )
        
        output = entry.format(TraceFormat.ASSEMBLY)
        assert "MEM_READ" in output
        assert "0x2000" in output
    
    def test_trace_entry_format_mem_write(self):
        """Test formatting MEM_WRITE event."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=11,
            timestamp=0.0,
            event_type=TraceEvent.MEM_WRITE,
            address=0x1000,
            mem_address=0x3000,
            mem_value=0x99
        )
        
        output = entry.format(TraceFormat.ASSEMBLY)
        assert "MEM_WRITE" in output
        assert "0x3000" in output
    
    def test_trace_entry_format_call(self):
        """Test formatting CALL event."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=12,
            timestamp=0.0,
            event_type=TraceEvent.CALL,
            address=0x1000,
            target=0x5000,
            symbol="my_function"
        )
        
        output = entry.format(TraceFormat.ASSEMBLY)
        assert "CALL" in output
        assert "0x5000" in output
        assert "my_function" in output
    
    def test_trace_entry_format_call_no_symbol(self):
        """Test formatting CALL event without symbol."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=13,
            timestamp=0.0,
            event_type=TraceEvent.CALL,
            address=0x1000,
            target=0x6000
        )
        
        output = entry.format(TraceFormat.ASSEMBLY)
        assert "unknown" in output
    
    def test_trace_entry_format_return(self):
        """Test formatting RETURN event."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=14,
            timestamp=0.0,
            event_type=TraceEvent.RETURN,
            address=0x1000,
            return_address=0x7000
        )
        
        output = entry.format(TraceFormat.ASSEMBLY)
        assert "RETURN" in output
        assert "0x7000" in output
    
    def test_trace_entry_format_pseudo_c(self):
        """Test TraceEntry format with PSEUDO_C."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000
        )
        
        # Falls back to assembly without disasm
        output = entry.format(TraceFormat.PSEUDO_C)
        assert "[     0]" in output
    
    def test_trace_entry_format_hex_dump(self):
        """Test TraceEntry format with HEX_DUMP."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000
        )
        
        output = entry.format(TraceFormat.HEX_DUMP)
        assert "[     0]" in output
    
    def test_trace_entry_format_compact(self):
        """Test TraceEntry format with COMPACT."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.SYSCALL,
            address=0x1000
        )
        
        output = entry.format(TraceFormat.COMPACT)
        assert "0:" in output
        assert "SYSCALL" in output
    
    def test_trace_entry_format_detailed(self):
        """Test TraceEntry format with DETAILED."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat, RegisterState
        
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000,
            regs_before=RegisterState(values={'x0': 0x100}),
            regs_after=RegisterState(values={'x0': 0x200})
        )
        
        output = entry.format(TraceFormat.DETAILED)
        # Should show register changes
        assert "[     0]" in output
    
    def test_trace_entry_format_json(self):
        """Test TraceEntry format with JSON."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent, TraceFormat
        
        entry = TraceEntry(
            index=5,
            timestamp=123.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000
        )
        
        output = entry.format(TraceFormat.JSON)
        data = json.loads(output)
        
        assert data['index'] == 5
        assert data['address'] == 0x1000
    
    def test_trace_entry_format_default(self):
        """Test TraceEntry format with unrecognized format."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent
        
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000
        )
        
        # Should fall back to assembly
        output = entry.format()
        assert "[     0]" in output
    
    def test_trace_entry_to_dict(self):
        """Test TraceEntry to_dict method."""
        from pyunidbg.analysis.tracer import TraceEntry, TraceEvent
        
        entry = TraceEntry(
            index=3,
            timestamp=456.0,
            event_type=TraceEvent.MEM_READ,
            address=0x2000,
            mem_address=0x3000,
            mem_value=0x99,
            symbol="test_sym",
            comment="test comment"
        )
        
        d = entry.to_dict()
        
        assert d['index'] == 3
        assert d['event'] == 'MEM_READ'
        assert d['address'] == 0x2000
        assert d['mem_address'] == 0x3000
        assert d['symbol'] == 'test_sym'


class TestTraceFilterClass:
    """Tests for TraceFilter class."""
    
    def test_trace_filter_creation(self):
        """Test TraceFilter creation."""
        from pyunidbg.analysis.tracer import TraceFilter, TraceEvent
        
        f = TraceFilter()
        
        assert f.address_ranges == []
        assert f.addresses == set()
        assert TraceEvent.INSTRUCTION in f.event_types
        assert f.max_count is None
    
    def test_should_trace_event_type(self):
        """Test should_trace checks event type."""
        from pyunidbg.analysis.tracer import TraceFilter, TraceEvent
        
        f = TraceFilter()
        f.event_types = {TraceEvent.INSTRUCTION}
        
        assert f.should_trace(0x1000, TraceEvent.INSTRUCTION) is True
        assert f.should_trace(0x1000, TraceEvent.MEM_READ) is False
    
    def test_should_trace_skip_address(self):
        """Test should_trace with skip addresses."""
        from pyunidbg.analysis.tracer import TraceFilter, TraceEvent
        
        f = TraceFilter()
        f.skip_addresses.add(0x5000)
        
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x5000) is False
    
    def test_should_trace_skip_range(self):
        """Test should_trace with skip ranges."""
        from pyunidbg.analysis.tracer import TraceFilter, TraceEvent
        
        f = TraceFilter()
        f.skip_ranges.append((0x6000, 0x7000))
        
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x6500) is False
    
    def test_should_trace_no_filter(self):
        """Test should_trace traces everything by default."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x9999) is True
    
    def test_should_trace_specific_address(self):
        """Test should_trace with specific addresses."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        f.addresses.add(0x1000)
        
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x2000) is False
    
    def test_should_trace_address_range(self):
        """Test should_trace with address ranges."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        f.address_ranges.append((0x1000, 0x2000))
        
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x1500) is True
        assert f.should_trace(0x2000) is False
        assert f.should_trace(0x3000) is False
    
    def test_add_range(self):
        """Test add_range method."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        result = f.add_range(0x1000, 0x2000)
        
        assert result is f  # Returns self
        assert (0x1000, 0x2000) in f.address_ranges
    
    def test_add_address(self):
        """Test add_address method."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        result = f.add_address(0x5000)
        
        assert result is f
        assert 0x5000 in f.addresses
    
    def test_skip_address(self):
        """Test skip_address method."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        result = f.skip_address(0x6000)
        
        assert result is f
        assert 0x6000 in f.skip_addresses
    
    def test_skip_range(self):
        """Test skip_range method."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        result = f.skip_range(0x7000, 0x8000)
        
        assert result is f
        assert (0x7000, 0x8000) in f.skip_ranges
    
    def test_trace_events(self):
        """Test trace_events method."""
        from pyunidbg.analysis.tracer import TraceFilter, TraceEvent
        
        f = TraceFilter()
        result = f.trace_events(TraceEvent.MEM_READ, TraceEvent.MEM_WRITE)
        
        assert result is f
        assert TraceEvent.MEM_READ in f.event_types
        assert TraceEvent.MEM_WRITE in f.event_types
        assert TraceEvent.INSTRUCTION not in f.event_types
    
    def test_set_max_count(self):
        """Test set_max_count method."""
        from pyunidbg.analysis.tracer import TraceFilter
        
        f = TraceFilter()
        result = f.set_max_count(1000)
        
        assert result is f
        assert f.max_count == 1000


class TestInstructionTracerInit:
    """Tests for InstructionTracer initialization."""
    
    def test_tracer_creation(self):
        """Test InstructionTracer creation."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        
        assert tracer.emulator is emu
        assert tracer._tracing is False
        assert len(tracer._entries) == 0
    
    def test_tracer_with_timewarp(self):
        """Test InstructionTracer with custom TimeWarp."""
        from pyunidbg.analysis.tracer import InstructionTracer
        from pyunidbg.analysis.timewarp import TimeWarp
        
        emu = Mock()
        emu.arch = "arm64"
        tw = Mock()
        
        tracer = InstructionTracer(emu, timewarp=tw)
        
        assert tracer.timewarp is tw
    
    def test_tracer_properties(self):
        """Test InstructionTracer properties."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceEntry, TraceEvent
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        
        # entries property
        entries = tracer.entries
        assert entries == []
        
        # is_tracing property
        assert tracer.is_tracing is False
        
        # stats property
        stats = tracer.stats
        assert 'instructions' in stats
        assert stats['instructions'] == 0


class TestInstructionTracerControl:
    """Tests for control methods."""
    
    def test_start(self):
        """Test starting tracer."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        
        tracer = InstructionTracer(emu)
        tracer.start()
        
        assert tracer._tracing is True
        assert emu.uc.hook_add.called
    
    def test_start_with_filter(self):
        """Test starting tracer with filter."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceFilter
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        
        tracer = InstructionTracer(emu)
        custom_filter = TraceFilter()
        custom_filter.add_address(0x1000)
        
        tracer.start(filter=custom_filter)
        
        assert tracer._filter is custom_filter
    
    def test_start_already_tracing(self):
        """Test starting when already tracing."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = True
        
        tracer.start()  # Should return early
        
        assert tracer._tracing is True
    
    def test_start_with_mem_events(self):
        """Test starting with memory events in filter."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceFilter, TraceEvent
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        
        tracer = InstructionTracer(emu)
        custom_filter = TraceFilter()
        custom_filter.event_types.add(TraceEvent.MEM_READ)
        custom_filter.event_types.add(TraceEvent.MEM_WRITE)
        
        tracer.start(filter=custom_filter)
        
        # Should add 3 hooks (code, mem_read, mem_write)
        assert emu.uc.hook_add.call_count == 3
    
    def test_stop(self):
        """Test stopping tracer."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        tracer = InstructionTracer(emu)
        tracer._tracing = True
        tracer._code_hook = 1
        tracer._mem_read_hook = 2
        tracer._mem_write_hook = 3
        
        tracer.stop()
        
        assert tracer._tracing is False
        assert emu.uc.hook_del.call_count == 3
    
    def test_stop_with_output_stream(self):
        """Test stopping closes output stream."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        tracer = InstructionTracer(emu)
        tracer._tracing = True
        mock_stream = Mock()
        tracer._output_stream = mock_stream
        
        tracer.stop()
        
        mock_stream.close.assert_called_once()
        assert tracer._output_stream is None
    
    def test_stop_not_tracing(self):
        """Test stopping when not tracing."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        
        tracer.stop()  # Should return early
        
        assert tracer._tracing is False
    
    def test_clear(self):
        """Test clearing trace entries."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._index = 100
        tracer._stats['instructions'] = 50
        tracer._call_stack.append(0x1000)
        
        tracer.clear()
        
        assert tracer._index == 0
        assert len(tracer._entries) == 0
        assert tracer._stats['instructions'] == 0
        assert len(tracer._call_stack) == 0
    
    def test_pause(self):
        """Test pausing tracer."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = True
        
        tracer.pause()
        
        assert tracer._tracing is False
    
    def test_resume(self):
        """Test resuming tracer."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = False
        
        tracer.resume()
        
        assert tracer._tracing is True


class TestInstructionTracerConfiguration:
    """Tests for configuration methods."""
    
    def test_set_format(self):
        """Test set_format method."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceFormat
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer.set_format(TraceFormat.JSON)
        
        assert tracer._format == TraceFormat.JSON
    
    def test_set_filter(self):
        """Test set_filter method."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceFilter
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        new_filter = TraceFilter()
        new_filter.add_address(0x5000)
        
        tracer.set_filter(new_filter)
        
        assert tracer._filter is new_filter
    
    def test_enable_register_tracking(self):
        """Test enable_register_tracking method."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        
        tracer.enable_register_tracking(True)
        assert tracer._track_registers is True
        
        tracer.enable_register_tracking(False)
        assert tracer._track_registers is False
    
    def test_set_max_entries(self):
        """Test set_max_entries method."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer.set_max_entries(500)
        
        assert tracer._entries.maxlen == 500
    
    def test_enable_realtime_output(self):
        """Test enable_realtime_output method."""
        from pyunidbg.analysis.tracer import InstructionTracer
        import io
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        stream = io.StringIO()
        
        tracer.enable_realtime_output(stream)
        
        assert tracer._output_stream is stream
        assert tracer._realtime_output is True
    
    def test_enable_realtime_output_default(self):
        """Test enable_realtime_output with default stream."""
        from pyunidbg.analysis.tracer import InstructionTracer
        import sys
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer.enable_realtime_output()
        
        assert tracer._output_stream is sys.stdout
    
    def test_add_symbol(self):
        """Test add_symbol method."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer.add_symbol(0x1000, "my_func")
        
        assert tracer._symbols[0x1000] == "my_func"
    
    def test_add_symbols(self):
        """Test add_symbols method."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        symbols = {0x1000: "func1", 0x2000: "func2"}
        tracer.add_symbols(symbols)
        
        assert tracer._symbols[0x1000] == "func1"
        assert tracer._symbols[0x2000] == "func2"


class TestInstructionTracerHooks:
    """Tests for hook methods."""
    
    def test_on_instruction_not_tracing(self):
        """Test _on_instruction when not tracing."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = False
        
        tracer._on_instruction(None, 0x1000, 4, None)
        
        assert len(tracer._entries) == 0
    
    def test_on_instruction_filtered_out(self):
        """Test _on_instruction when filtered out."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceFilter
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = True
        tracer._filter = TraceFilter()
        tracer._filter.add_address(0x5000)  # Only trace 0x5000
        
        tracer._on_instruction(None, 0x1000, 4, None)
        
        assert len(tracer._entries) == 0
    
    def test_on_mem_read_not_tracing(self):
        """Test _on_mem_read when not tracing."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = False
        
        tracer._on_mem_read(None, 0, 0x1000, 4, 0x42, None)
        
        assert len(tracer._entries) == 0
    
    def test_on_mem_write_not_tracing(self):
        """Test _on_mem_write when not tracing."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._tracing = False
        
        tracer._on_mem_write(None, 0, 0x1000, 4, 0x42, None)
        
        assert len(tracer._entries) == 0


class TestInstructionTracerOutput:
    """Tests for output methods."""
    
    def test_format_all(self):
        """Test format_all method."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceEntry, TraceEvent, TraceFormat
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        
        # Add some entries
        tracer._entries.append(TraceEntry(
            index=0, timestamp=0.0, event_type=TraceEvent.INSTRUCTION, address=0x1000
        ))
        tracer._entries.append(TraceEntry(
            index=1, timestamp=0.0, event_type=TraceEvent.INSTRUCTION, address=0x1004
        ))
        
        output = tracer.format_all()
        
        assert "[     0]" in output
        assert "[     1]" in output
    
    def test_format_all_with_style(self):
        """Test format_all with specific style."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceEntry, TraceEvent, TraceFormat
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._entries.append(TraceEntry(
            index=0, timestamp=0.0, event_type=TraceEvent.INSTRUCTION, address=0x1000
        ))
        
        output = tracer.format_all(style=TraceFormat.COMPACT)
        
        assert "0:" in output
    
    def test_save_json(self, tmp_path):
        """Test save method with JSON format."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceEntry, TraceEvent, TraceFormat
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._entries.append(TraceEntry(
            index=0, timestamp=0.0, event_type=TraceEvent.INSTRUCTION, address=0x1000
        ))
        
        filepath = tmp_path / "trace.json"
        tracer.save(str(filepath), format=TraceFormat.JSON)
        
        with open(filepath) as f:
            data = json.load(f)
        
        assert len(data) == 1
        assert data[0]['address'] == 0x1000
    
    def test_save_text(self, tmp_path):
        """Test save method with text format."""
        from pyunidbg.analysis.tracer import InstructionTracer, TraceEntry, TraceEvent, TraceFormat
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._entries.append(TraceEntry(
            index=0, timestamp=0.0, event_type=TraceEvent.INSTRUCTION, address=0x1000
        ))
        
        filepath = tmp_path / "trace.txt"
        tracer.save(str(filepath), format=TraceFormat.ASSEMBLY)
        
        with open(filepath) as f:
            content = f.read()
        
        assert "[     0]" in content
    
    def test_print_summary(self, capsys):
        """Test print_summary method."""
        from pyunidbg.analysis.tracer import InstructionTracer
        
        emu = Mock()
        emu.arch = "arm64"
        
        tracer = InstructionTracer(emu)
        tracer._stats = {
            'instructions': 100,
            'mem_reads': 20,
            'mem_writes': 15,
            'calls': 5,
            'returns': 4,
        }
        
        tracer.print_summary()
        
        captured = capsys.readouterr()
        assert "Trace Summary" in captured.out
        assert "100" in captured.out
        assert "20" in captured.out
