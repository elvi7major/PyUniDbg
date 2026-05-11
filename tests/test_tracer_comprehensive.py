"""
Comprehensive tests for analysis/tracer.py module.

Tests cover:
- TraceFormat enum
- TraceEvent enum
- RegisterState dataclass
- TraceEntry dataclass
- TraceFilter class
- InstructionTracer class
"""

import pytest
import json
import tempfile
import os
from unittest.mock import Mock, MagicMock, patch
from collections import deque
from io import StringIO

from pyunidbg.analysis.tracer import (
    TraceFormat,
    TraceEvent,
    RegisterState,
    TraceEntry,
    TraceFilter,
    InstructionTracer,
)
from pyunidbg.analysis.disasm import DisasmOutput


# ==============================================================================
# TraceFormat Enum Tests
# ==============================================================================

class TestTraceFormat:
    """Tests for TraceFormat enum."""
    
    def test_assembly_format(self):
        """Test ASSEMBLY format exists."""
        assert TraceFormat.ASSEMBLY is not None
    
    def test_pseudo_c_format(self):
        """Test PSEUDO_C format exists."""
        assert TraceFormat.PSEUDO_C is not None
    
    def test_hex_dump_format(self):
        """Test HEX_DUMP format exists."""
        assert TraceFormat.HEX_DUMP is not None
    
    def test_compact_format(self):
        """Test COMPACT format exists."""
        assert TraceFormat.COMPACT is not None
    
    def test_detailed_format(self):
        """Test DETAILED format exists."""
        assert TraceFormat.DETAILED is not None
    
    def test_json_format(self):
        """Test JSON format exists."""
        assert TraceFormat.JSON is not None
    
    def test_all_formats_distinct(self):
        """Test all formats have distinct values."""
        formats = [
            TraceFormat.ASSEMBLY, TraceFormat.PSEUDO_C, TraceFormat.HEX_DUMP,
            TraceFormat.COMPACT, TraceFormat.DETAILED, TraceFormat.JSON,
        ]
        values = [f.value for f in formats]
        assert len(values) == len(set(values))


# ==============================================================================
# TraceEvent Enum Tests
# ==============================================================================

class TestTraceEvent:
    """Tests for TraceEvent enum."""
    
    def test_instruction_event(self):
        """Test INSTRUCTION event exists."""
        assert TraceEvent.INSTRUCTION is not None
    
    def test_block_event(self):
        """Test BLOCK event exists."""
        assert TraceEvent.BLOCK is not None
    
    def test_mem_read_event(self):
        """Test MEM_READ event exists."""
        assert TraceEvent.MEM_READ is not None
    
    def test_mem_write_event(self):
        """Test MEM_WRITE event exists."""
        assert TraceEvent.MEM_WRITE is not None
    
    def test_call_event(self):
        """Test CALL event exists."""
        assert TraceEvent.CALL is not None
    
    def test_return_event(self):
        """Test RETURN event exists."""
        assert TraceEvent.RETURN is not None
    
    def test_syscall_event(self):
        """Test SYSCALL event exists."""
        assert TraceEvent.SYSCALL is not None
    
    def test_exception_event(self):
        """Test EXCEPTION event exists."""
        assert TraceEvent.EXCEPTION is not None
    
    def test_all_events_distinct(self):
        """Test all events have distinct values."""
        events = [
            TraceEvent.INSTRUCTION, TraceEvent.BLOCK, TraceEvent.MEM_READ,
            TraceEvent.MEM_WRITE, TraceEvent.CALL, TraceEvent.RETURN,
            TraceEvent.SYSCALL, TraceEvent.EXCEPTION,
        ]
        values = [e.value for e in events]
        assert len(values) == len(set(values))


# ==============================================================================
# RegisterState Dataclass Tests
# ==============================================================================

class TestRegisterStateCreation:
    """Tests for RegisterState creation."""
    
    def test_default_creation(self):
        """Test default creation."""
        regs = RegisterState()
        assert regs.values == {}
    
    def test_creation_with_values(self):
        """Test creation with values."""
        regs = RegisterState(values={'x0': 100, 'x1': 200})
        assert regs.values['x0'] == 100
        assert regs.values['x1'] == 200


class TestRegisterStateDiff:
    """Tests for RegisterState diff method."""
    
    def test_diff_no_changes(self):
        """Test diff with no changes."""
        regs1 = RegisterState(values={'x0': 100, 'x1': 200})
        regs2 = RegisterState(values={'x0': 100, 'x1': 200})
        changes = regs1.diff(regs2)
        assert changes == {}
    
    def test_diff_with_changes(self):
        """Test diff with changes."""
        regs1 = RegisterState(values={'x0': 100, 'x1': 200})
        regs2 = RegisterState(values={'x0': 100, 'x1': 300})
        changes = regs1.diff(regs2)
        assert changes == {'x1': (200, 300)}
    
    def test_diff_multiple_changes(self):
        """Test diff with multiple changes."""
        regs1 = RegisterState(values={'x0': 100, 'x1': 200, 'x2': 300})
        regs2 = RegisterState(values={'x0': 101, 'x1': 201, 'x2': 300})
        changes = regs1.diff(regs2)
        assert 'x0' in changes
        assert 'x1' in changes
        assert 'x2' not in changes
    
    def test_diff_missing_reg(self):
        """Test diff when other has missing reg."""
        regs1 = RegisterState(values={'x0': 100, 'x1': 200})
        regs2 = RegisterState(values={'x0': 100})  # x1 missing
        changes = regs1.diff(regs2)
        # x1 not in other, so no change detected
        assert 'x1' not in changes


class TestRegisterStateToDict:
    """Tests for RegisterState to_dict method."""
    
    def test_to_dict(self):
        """Test to_dict returns copy."""
        regs = RegisterState(values={'x0': 100, 'x1': 200})
        d = regs.to_dict()
        assert d == {'x0': 100, 'x1': 200}
        # Verify it's a copy
        d['x2'] = 300
        assert 'x2' not in regs.values


# ==============================================================================
# TraceEntry Dataclass Tests
# ==============================================================================

class TestTraceEntryCreation:
    """Tests for TraceEntry creation."""
    
    def test_basic_creation(self):
        """Test basic creation."""
        entry = TraceEntry(
            index=0,
            timestamp=1000.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000,
        )
        assert entry.index == 0
        assert entry.timestamp == 1000.0
        assert entry.event_type == TraceEvent.INSTRUCTION
        assert entry.address == 0x1000
    
    def test_default_values(self):
        """Test default values."""
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000,
        )
        assert entry.size == 0
        assert entry.disasm is None
        assert entry.regs_before is None
        assert entry.regs_after is None
        assert entry.mem_address == 0
        assert entry.symbol == ""
        assert entry.comment == ""


class TestTraceEntryFormat:
    """Tests for TraceEntry format method."""
    
    @pytest.fixture
    def instruction_entry(self):
        """Create instruction trace entry."""
        disasm = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x01\x02\x03',
            mnemonic='mov', operands='x0, x1',
            pseudo_c='x0 = x1',
        )
        return TraceEntry(
            index=0,
            timestamp=1000.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000,
            size=4,
            disasm=disasm,
        )
    
    @pytest.fixture
    def mem_read_entry(self):
        """Create memory read trace entry."""
        return TraceEntry(
            index=1,
            timestamp=1001.0,
            event_type=TraceEvent.MEM_READ,
            address=0x1004,
            mem_address=0x2000,
            mem_value=0x12345678,
            mem_size=4,
        )
    
    @pytest.fixture
    def call_entry(self):
        """Create call trace entry."""
        return TraceEntry(
            index=2,
            timestamp=1002.0,
            event_type=TraceEvent.CALL,
            address=0x1008,
            target=0x3000,
            symbol='target_func',
        )
    
    def test_format_assembly(self, instruction_entry):
        """Test ASSEMBLY format."""
        result = instruction_entry.format(TraceFormat.ASSEMBLY)
        assert '[' in result  # Index
        assert 'mov' in result
        assert 'x0, x1' in result or 'x0' in result
    
    def test_format_pseudo_c(self, instruction_entry):
        """Test PSEUDO_C format."""
        result = instruction_entry.format(TraceFormat.PSEUDO_C)
        assert 'x0 = x1' in result
    
    def test_format_hex_dump(self, instruction_entry):
        """Test HEX_DUMP format."""
        result = instruction_entry.format(TraceFormat.HEX_DUMP)
        assert '00 01 02 03' in result
    
    def test_format_compact(self, instruction_entry):
        """Test COMPACT format."""
        result = instruction_entry.format(TraceFormat.COMPACT)
        assert '0:' in result
        assert 'mov' in result
    
    def test_format_json(self, instruction_entry):
        """Test JSON format."""
        result = instruction_entry.format(TraceFormat.JSON)
        parsed = json.loads(result)
        assert parsed['index'] == 0
        assert parsed['address'] == 0x1000
        assert parsed['event'] == 'INSTRUCTION'
    
    def test_format_mem_read(self, mem_read_entry):
        """Test MEM_READ format."""
        result = mem_read_entry.format(TraceFormat.ASSEMBLY)
        assert 'MEM_READ' in result
        assert '0x2000' in result.lower() or '2000' in result
    
    def test_format_call(self, call_entry):
        """Test CALL format."""
        result = call_entry.format(TraceFormat.ASSEMBLY)
        assert 'CALL' in result
        assert 'target_func' in result


class TestTraceEntryDetailedFormat:
    """Tests for TraceEntry detailed format."""
    
    def test_format_detailed_with_reg_changes(self):
        """Test DETAILED format shows register changes."""
        disasm = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='mov', operands='x0, #100',
        )
        regs_before = RegisterState(values={'x0': 0, 'x1': 200})
        regs_after = RegisterState(values={'x0': 100, 'x1': 200})
        
        entry = TraceEntry(
            index=0, timestamp=0.0, event_type=TraceEvent.INSTRUCTION,
            address=0x1000, disasm=disasm,
            regs_before=regs_before, regs_after=regs_after,
        )
        result = entry.format(TraceFormat.DETAILED)
        assert 'x0' in result
        assert '0x0->0x64' in result or '0->100' in result.lower()


class TestTraceEntryToDict:
    """Tests for TraceEntry to_dict method."""
    
    def test_to_dict_basic(self):
        """Test to_dict basic."""
        entry = TraceEntry(
            index=5,
            timestamp=1234.5,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000,
            size=4,
            symbol='test_func',
            comment='Test comment',
        )
        d = entry.to_dict()
        
        assert d['index'] == 5
        assert d['timestamp'] == 1234.5
        assert d['event'] == 'INSTRUCTION'
        assert d['address'] == 0x1000
        assert d['size'] == 4
        assert d['symbol'] == 'test_func'
        assert d['comment'] == 'Test comment'
    
    def test_to_dict_with_disasm(self):
        """Test to_dict with disasm."""
        disasm = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        entry = TraceEntry(
            index=0, timestamp=0.0, event_type=TraceEvent.INSTRUCTION,
            address=0x1000, disasm=disasm,
        )
        d = entry.to_dict()
        assert d['disasm'] is not None
        assert d['disasm']['mnemonic'] == 'nop'


# ==============================================================================
# TraceFilter Tests
# ==============================================================================

class TestTraceFilterCreation:
    """Tests for TraceFilter creation."""
    
    def test_default_creation(self):
        """Test default creation."""
        f = TraceFilter()
        assert f.address_ranges == []
        assert f.addresses == set()
        assert TraceEvent.INSTRUCTION in f.event_types
        assert f.skip_addresses == set()
        assert f.max_count is None
        assert f.custom_filter is None


class TestTraceFilterShouldTrace:
    """Tests for TraceFilter should_trace method."""
    
    def test_should_trace_default(self):
        """Test default behavior (trace everything)."""
        f = TraceFilter()
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x2000) is True
    
    def test_should_trace_wrong_event_type(self):
        """Test filtering by event type."""
        f = TraceFilter()
        f.event_types = {TraceEvent.INSTRUCTION}
        assert f.should_trace(0x1000, TraceEvent.MEM_READ) is False
    
    def test_should_trace_skip_address(self):
        """Test skip address."""
        f = TraceFilter()
        f.skip_addresses.add(0x1000)
        assert f.should_trace(0x1000) is False
        assert f.should_trace(0x1004) is True
    
    def test_should_trace_skip_range(self):
        """Test skip range."""
        f = TraceFilter()
        f.skip_ranges.append((0x1000, 0x2000))
        assert f.should_trace(0x1500) is False
        assert f.should_trace(0x2000) is True  # End is exclusive
    
    def test_should_trace_specific_address(self):
        """Test specific address filter."""
        f = TraceFilter()
        f.addresses.add(0x1000)
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x1004) is False
    
    def test_should_trace_address_range(self):
        """Test address range filter."""
        f = TraceFilter()
        f.address_ranges.append((0x1000, 0x2000))
        assert f.should_trace(0x1000) is True
        assert f.should_trace(0x1500) is True
        assert f.should_trace(0x2000) is False  # End is exclusive
        assert f.should_trace(0x3000) is False


class TestTraceFilterChaining:
    """Tests for TraceFilter fluent API."""
    
    def test_add_range(self):
        """Test add_range returns self."""
        f = TraceFilter()
        result = f.add_range(0x1000, 0x2000)
        assert result is f
        assert (0x1000, 0x2000) in f.address_ranges
    
    def test_add_address(self):
        """Test add_address returns self."""
        f = TraceFilter()
        result = f.add_address(0x1000)
        assert result is f
        assert 0x1000 in f.addresses
    
    def test_skip_address(self):
        """Test skip_address returns self."""
        f = TraceFilter()
        result = f.skip_address(0x1000)
        assert result is f
        assert 0x1000 in f.skip_addresses
    
    def test_skip_range(self):
        """Test skip_range returns self."""
        f = TraceFilter()
        result = f.skip_range(0x1000, 0x2000)
        assert result is f
        assert (0x1000, 0x2000) in f.skip_ranges
    
    def test_trace_events(self):
        """Test trace_events returns self."""
        f = TraceFilter()
        result = f.trace_events(TraceEvent.MEM_READ, TraceEvent.MEM_WRITE)
        assert result is f
        assert f.event_types == {TraceEvent.MEM_READ, TraceEvent.MEM_WRITE}
    
    def test_set_max_count(self):
        """Test set_max_count returns self."""
        f = TraceFilter()
        result = f.set_max_count(100)
        assert result is f
        assert f.max_count == 100
    
    def test_chaining(self):
        """Test method chaining."""
        f = (TraceFilter()
             .add_range(0x1000, 0x2000)
             .add_address(0x3000)
             .skip_address(0x1500)
             .set_max_count(1000))
        
        assert (0x1000, 0x2000) in f.address_ranges
        assert 0x3000 in f.addresses
        assert 0x1500 in f.skip_addresses
        assert f.max_count == 1000


# ==============================================================================
# InstructionTracer Tests
# ==============================================================================

class TestInstructionTracerCreation:
    """Tests for InstructionTracer creation."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        emu.uc.hook_del = Mock()
        return emu
    
    def test_init(self, mock_emulator):
        """Test basic initialization."""
        with patch('pyunidbg.analysis.tracer.Disassembler'):
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                tracer = InstructionTracer(mock_emulator)
                assert tracer.emulator == mock_emulator
    
    def test_init_creates_entries(self, mock_emulator):
        """Test entries deque is created."""
        with patch('pyunidbg.analysis.tracer.Disassembler'):
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                tracer = InstructionTracer(mock_emulator)
                assert isinstance(tracer._entries, deque)
    
    def test_init_not_tracing(self, mock_emulator):
        """Test tracing is initially off."""
        with patch('pyunidbg.analysis.tracer.Disassembler'):
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                tracer = InstructionTracer(mock_emulator)
                assert tracer.is_tracing is False


class TestInstructionTracerProperties:
    """Tests for InstructionTracer properties."""
    
    @pytest.fixture
    def tracer(self):
        """Create tracer with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        with patch('pyunidbg.analysis.tracer.Disassembler'):
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                return InstructionTracer(emu)
    
    def test_entries_property(self, tracer):
        """Test entries property returns list."""
        entries = tracer.entries
        assert isinstance(entries, list)
        assert len(entries) == 0
    
    def test_is_tracing_property(self, tracer):
        """Test is_tracing property."""
        assert tracer.is_tracing is False
    
    def test_stats_property(self, tracer):
        """Test stats property."""
        stats = tracer.stats
        assert 'instructions' in stats
        assert 'mem_reads' in stats
        assert 'mem_writes' in stats
        assert 'calls' in stats
        assert 'returns' in stats
    
    def test_stats_returns_copy(self, tracer):
        """Test stats returns copy."""
        stats1 = tracer.stats
        stats2 = tracer.stats
        assert stats1 is not stats2


class TestInstructionTracerControl:
    """Tests for InstructionTracer control methods."""
    
    @pytest.fixture
    def tracer(self):
        """Create tracer with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        emu.uc.hook_del = Mock()
        with patch('pyunidbg.analysis.tracer.Disassembler'):
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                return InstructionTracer(emu)
    
    def test_start(self, tracer):
        """Test start method."""
        tracer.start()
        assert tracer.is_tracing is True
        tracer.emulator.uc.hook_add.assert_called()
    
    def test_start_already_tracing(self, tracer):
        """Test start when already tracing."""
        tracer.start()
        call_count = tracer.emulator.uc.hook_add.call_count
        tracer.start()  # Should be no-op
        assert tracer.emulator.uc.hook_add.call_count == call_count
    
    def test_start_with_filter(self, tracer):
        """Test start with filter."""
        f = TraceFilter().add_range(0x1000, 0x2000)
        tracer.start(filter=f)
        assert tracer._filter is f
    
    def test_stop(self, tracer):
        """Test stop method."""
        tracer.start()
        tracer.stop()
        assert tracer.is_tracing is False
        tracer.emulator.uc.hook_del.assert_called()
    
    def test_stop_not_tracing(self, tracer):
        """Test stop when not tracing."""
        tracer.stop()  # Should be no-op
        tracer.emulator.uc.hook_del.assert_not_called()
    
    def test_clear(self, tracer):
        """Test clear method."""
        # Add some entries manually
        tracer._entries.append(Mock())
        tracer._index = 5
        tracer._stats['instructions'] = 10
        
        tracer.clear()
        
        assert len(tracer._entries) == 0
        assert tracer._index == 0
        assert tracer._stats['instructions'] == 0
    
    def test_pause(self, tracer):
        """Test pause method."""
        tracer.start()
        tracer.pause()
        assert tracer.is_tracing is False
    
    def test_resume(self, tracer):
        """Test resume method."""
        tracer.start()
        tracer.pause()
        tracer.resume()
        assert tracer.is_tracing is True


class TestInstructionTracerConfiguration:
    """Tests for InstructionTracer configuration methods."""
    
    @pytest.fixture
    def tracer(self):
        """Create tracer with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        with patch('pyunidbg.analysis.tracer.Disassembler') as MockDisasm:
            mock_disasm = Mock()
            MockDisasm.return_value = mock_disasm
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                return InstructionTracer(emu)
    
    def test_set_format(self, tracer):
        """Test set_format method."""
        tracer.set_format(TraceFormat.PSEUDO_C)
        assert tracer._format == TraceFormat.PSEUDO_C
    
    def test_set_filter(self, tracer):
        """Test set_filter method."""
        f = TraceFilter()
        tracer.set_filter(f)
        assert tracer._filter is f
    
    def test_enable_register_tracking(self, tracer):
        """Test enable_register_tracking method."""
        assert tracer._track_registers is False
        tracer.enable_register_tracking(True)
        assert tracer._track_registers is True
    
    def test_set_max_entries(self, tracer):
        """Test set_max_entries method."""
        tracer.set_max_entries(500)
        assert tracer._entries.maxlen == 500
    
    def test_enable_realtime_output(self, tracer):
        """Test enable_realtime_output method."""
        stream = StringIO()
        tracer.enable_realtime_output(stream)
        assert tracer._output_stream == stream
        assert tracer._realtime_output is True
    
    def test_add_symbol(self, tracer):
        """Test add_symbol method."""
        tracer.add_symbol(0x1000, 'main')
        assert tracer._symbols[0x1000] == 'main'
    
    def test_add_symbols(self, tracer):
        """Test add_symbols method."""
        symbols = {0x1000: 'main', 0x2000: 'exit'}
        tracer.add_symbols(symbols)
        assert tracer._symbols == symbols


class TestInstructionTracerOutput:
    """Tests for InstructionTracer output methods."""
    
    @pytest.fixture
    def tracer(self):
        """Create tracer with entries."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        with patch('pyunidbg.analysis.tracer.Disassembler'):
            with patch('pyunidbg.analysis.tracer.TimeWarp'):
                t = InstructionTracer(emu)
                # Add some entries
                for i in range(3):
                    entry = TraceEntry(
                        index=i,
                        timestamp=float(i),
                        event_type=TraceEvent.INSTRUCTION,
                        address=0x1000 + i * 4,
                        disasm=DisasmOutput(
                            address=0x1000 + i * 4, size=4, bytes=b'\x00\x00\x00\x00',
                            mnemonic='nop', operands='',
                        ),
                    )
                    t._entries.append(entry)
                return t
    
    def test_format_all(self, tracer):
        """Test format_all method."""
        result = tracer.format_all()
        lines = result.split('\n')
        assert len(lines) == 3
    
    def test_format_all_with_style(self, tracer):
        """Test format_all with style."""
        result = tracer.format_all(TraceFormat.COMPACT)
        assert '0:' in result
    
    def test_save(self, tracer):
        """Test save method."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False) as f:
            filename = f.name
        
        try:
            tracer.save(filename)
            assert os.path.exists(filename)
            with open(filename, 'r') as f:
                content = f.read()
            assert 'nop' in content
        finally:
            if os.path.exists(filename):
                os.unlink(filename)
    
    def test_save_json(self, tracer):
        """Test save with JSON format."""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json') as f:
            filename = f.name
        
        try:
            tracer.save(filename, format=TraceFormat.JSON)
            with open(filename, 'r') as f:
                data = json.load(f)
            assert isinstance(data, list)
            assert len(data) == 3
        finally:
            if os.path.exists(filename):
                os.unlink(filename)


class TestInstructionTracerHooks:
    """Tests for InstructionTracer hook methods."""
    
    @pytest.fixture
    def tracer(self):
        """Create tracer with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        emu.pc_reg = Mock()
        emu.uc.reg_read = Mock(return_value=0x1000)
        
        with patch('pyunidbg.analysis.tracer.Disassembler') as MockDisasm:
            mock_disasm = Mock()
            mock_disasm.disasm_at = Mock(return_value=DisasmOutput(
                address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
                mnemonic='nop', operands='',
            ))
            MockDisasm.return_value = mock_disasm
            with patch('pyunidbg.analysis.tracer.TimeWarp') as MockTW:
                mock_tw = Mock()
                mock_tw.realtime = Mock()
                mock_tw.realtime.get_time = Mock(return_value=1000.0)
                mock_tw.on_instruction = Mock()
                MockTW.return_value = mock_tw
                return InstructionTracer(emu)
    
    def test_on_instruction_not_tracing(self, tracer):
        """Test _on_instruction when not tracing."""
        tracer._tracing = False
        tracer._on_instruction(None, 0x1000, 4, None)
        assert len(tracer._entries) == 0
    
    def test_on_instruction_filtered_out(self, tracer):
        """Test _on_instruction when filtered out."""
        tracer._tracing = True
        tracer._filter.skip_addresses.add(0x1000)
        tracer._on_instruction(None, 0x1000, 4, None)
        assert len(tracer._entries) == 0
    
    def test_on_instruction_max_count(self, tracer):
        """Test _on_instruction stops at max_count."""
        tracer._tracing = True
        tracer._filter.max_count = 5  # Set a reasonable max
        tracer._index = 5  # Already at max
        tracer._on_instruction(None, 0x1000, 4, None)
        assert tracer._tracing is False
    
    def test_on_mem_read_not_tracing(self, tracer):
        """Test _on_mem_read when not tracing."""
        tracer._tracing = False
        tracer._on_mem_read(None, 0, 0x2000, 4, 0x12345678, None)
        assert tracer._stats['mem_reads'] == 0
    
    def test_on_mem_write_not_tracing(self, tracer):
        """Test _on_mem_write when not tracing."""
        tracer._tracing = False
        tracer._on_mem_write(None, 0, 0x2000, 4, 0x12345678, None)
        assert tracer._stats['mem_writes'] == 0


# ==============================================================================
# Edge Cases
# ==============================================================================

class TestTracerEdgeCases:
    """Edge case tests."""
    
    def test_trace_entry_return_format(self):
        """Test RETURN event format."""
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.RETURN,
            address=0x1000,
            return_address=0x2000,
        )
        result = entry.format(TraceFormat.ASSEMBLY)
        assert 'RETURN' in result
        assert '0x2000' in result.lower() or '2000' in result
    
    def test_trace_entry_no_disasm(self):
        """Test formatting without disasm."""
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x1000,
        )
        result = entry.format(TraceFormat.PSEUDO_C)
        # Should fall back to assembly format
        assert 'INSTRUCTION' in result or '0x1000' in result.lower()
    
    def test_register_state_empty_diff(self):
        """Test diff with empty states."""
        regs1 = RegisterState()
        regs2 = RegisterState()
        changes = regs1.diff(regs2)
        assert changes == {}
    
    def test_filter_empty_ranges(self):
        """Test filter with empty ranges allows all."""
        f = TraceFilter()
        assert f.should_trace(0xDEADBEEF) is True
    
    def test_trace_entry_syscall_event(self):
        """Test SYSCALL event format."""
        entry = TraceEntry(
            index=0,
            timestamp=0.0,
            event_type=TraceEvent.SYSCALL,
            address=0x1000,
        )
        result = entry.format(TraceFormat.ASSEMBLY)
        assert 'SYSCALL' in result
