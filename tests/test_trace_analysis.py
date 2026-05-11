"""
Tests for the trace analysis module.
"""

import pytest
import time
from pyunidbg.trace_analysis import (
    TraceEventType,
    TraceRecordingMode,
    TraceEvent,
    BasicBlock,
    FunctionCall,
    MemoryAccessPattern,
    RegisterHistory,
    CoverageInfo,
    TraceRecorder,
    TraceAnalyzer,
    TraceComparator,
    TraceExporter,
    TracePlayer,
    create_trace_recorder,
    analyze_trace,
)


# =============================================================================
# TraceEventType Tests
# =============================================================================

class TestTraceEventType:
    """Tests for TraceEventType enum."""
    
    def test_instruction_type(self):
        """Test instruction event type."""
        assert TraceEventType.INSTRUCTION.name == "INSTRUCTION"
    
    def test_memory_types(self):
        """Test memory event types."""
        assert TraceEventType.MEMORY_READ.name == "MEMORY_READ"
        assert TraceEventType.MEMORY_WRITE.name == "MEMORY_WRITE"
    
    def test_register_types(self):
        """Test register event types."""
        assert TraceEventType.REGISTER_READ.name == "REGISTER_READ"
        assert TraceEventType.REGISTER_WRITE.name == "REGISTER_WRITE"
    
    def test_control_flow_types(self):
        """Test control flow event types."""
        assert TraceEventType.CALL.name == "CALL"
        assert TraceEventType.RETURN.name == "RETURN"
        assert TraceEventType.BRANCH.name == "BRANCH"
    
    def test_other_types(self):
        """Test other event types."""
        assert TraceEventType.SYSCALL.name == "SYSCALL"
        assert TraceEventType.EXCEPTION.name == "EXCEPTION"
        assert TraceEventType.CUSTOM.name == "CUSTOM"


class TestTraceRecordingMode:
    """Tests for TraceRecordingMode enum."""
    
    def test_disabled_mode(self):
        """Test disabled mode."""
        assert TraceRecordingMode.DISABLED.name == "DISABLED"
    
    def test_full_mode(self):
        """Test full recording mode."""
        assert TraceRecordingMode.FULL.name == "FULL"
    
    def test_filtered_modes(self):
        """Test filtered recording modes."""
        assert TraceRecordingMode.INSTRUCTIONS_ONLY.name == "INSTRUCTIONS_ONLY"
        assert TraceRecordingMode.MEMORY_ONLY.name == "MEMORY_ONLY"
        assert TraceRecordingMode.CALLS_ONLY.name == "CALLS_ONLY"
        assert TraceRecordingMode.FILTERED.name == "FILTERED"


# =============================================================================
# TraceEvent Tests
# =============================================================================

class TestTraceEvent:
    """Tests for TraceEvent dataclass."""
    
    def test_create_instruction_event(self):
        """Test creating instruction event."""
        event = TraceEvent(
            sequence=1,
            event_type=TraceEventType.INSTRUCTION,
            address=0x1000,
            size=4,
            mnemonic="mov",
            operands="eax, ebx",
        )
        assert event.sequence == 1
        assert event.event_type == TraceEventType.INSTRUCTION
        assert event.address == 0x1000
        assert event.size == 4
        assert event.mnemonic == "mov"
        assert event.operands == "eax, ebx"
    
    def test_is_instruction_property(self):
        """Test is_instruction property."""
        event = TraceEvent(sequence=1, event_type=TraceEventType.INSTRUCTION)
        assert event.is_instruction is True
        
        event2 = TraceEvent(sequence=2, event_type=TraceEventType.MEMORY_READ)
        assert event2.is_instruction is False
    
    def test_is_memory_access_property(self):
        """Test is_memory_access property."""
        read_event = TraceEvent(sequence=1, event_type=TraceEventType.MEMORY_READ)
        assert read_event.is_memory_access is True
        
        write_event = TraceEvent(sequence=2, event_type=TraceEventType.MEMORY_WRITE)
        assert write_event.is_memory_access is True
        
        inst_event = TraceEvent(sequence=3, event_type=TraceEventType.INSTRUCTION)
        assert inst_event.is_memory_access is False
    
    def test_is_memory_read_property(self):
        """Test is_memory_read property."""
        event = TraceEvent(sequence=1, event_type=TraceEventType.MEMORY_READ)
        assert event.is_memory_read is True
        assert event.is_memory_write is False
    
    def test_is_memory_write_property(self):
        """Test is_memory_write property."""
        event = TraceEvent(sequence=1, event_type=TraceEventType.MEMORY_WRITE)
        assert event.is_memory_write is True
        assert event.is_memory_read is False
    
    def test_is_control_flow_property(self):
        """Test is_control_flow property."""
        call_event = TraceEvent(sequence=1, event_type=TraceEventType.CALL)
        assert call_event.is_control_flow is True
        
        ret_event = TraceEvent(sequence=2, event_type=TraceEventType.RETURN)
        assert ret_event.is_control_flow is True
        
        branch_event = TraceEvent(sequence=3, event_type=TraceEventType.BRANCH)
        assert branch_event.is_control_flow is True
        
        inst_event = TraceEvent(sequence=4, event_type=TraceEventType.INSTRUCTION)
        assert inst_event.is_control_flow is False
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        event = TraceEvent(
            sequence=1,
            event_type=TraceEventType.INSTRUCTION,
            address=0x1000,
            size=4,
            data=b'\x90\x90\x90\x90',
            mnemonic="nop",
        )
        d = event.to_dict()
        assert d['sequence'] == 1
        assert d['event_type'] == TraceEventType.INSTRUCTION.value
        assert d['address'] == 0x1000
        assert d['size'] == 4
        assert d['data'] == '90909090'
        assert d['mnemonic'] == 'nop'
    
    def test_from_dict(self):
        """Test from_dict construction."""
        d = {
            'sequence': 5,
            'event_type': TraceEventType.MEMORY_READ.value,
            'address': 0x2000,
            'size': 8,
            'data': 'deadbeef',
            'value': 0xdeadbeef,
        }
        event = TraceEvent.from_dict(d)
        assert event.sequence == 5
        assert event.event_type == TraceEventType.MEMORY_READ
        assert event.address == 0x2000
        assert event.size == 8
        assert event.data == b'\xde\xad\xbe\xef'
        assert event.value == 0xdeadbeef
    
    def test_str_instruction(self):
        """Test string representation of instruction."""
        event = TraceEvent(
            sequence=1,
            event_type=TraceEventType.INSTRUCTION,
            address=0x1000,
            mnemonic="mov",
            operands="eax, 5",
        )
        s = str(event)
        assert "[1]" in s
        assert "0x1000" in s
        assert "mov" in s
        assert "eax, 5" in s
    
    def test_str_memory_read(self):
        """Test string representation of memory read."""
        event = TraceEvent(
            sequence=2,
            event_type=TraceEventType.MEMORY_READ,
            address=0x2000,
            size=4,
        )
        s = str(event)
        assert "READ" in s
        assert "0x2000" in s
        assert "4 bytes" in s
    
    def test_str_memory_write(self):
        """Test string representation of memory write."""
        event = TraceEvent(
            sequence=3,
            event_type=TraceEventType.MEMORY_WRITE,
            address=0x3000,
            size=8,
        )
        s = str(event)
        assert "WRITE" in s
        assert "0x3000" in s
        assert "8 bytes" in s
    
    def test_str_call(self):
        """Test string representation of call."""
        event = TraceEvent(
            sequence=4,
            event_type=TraceEventType.CALL,
            address=0x1000,
            target_address=0x5000,
        )
        s = str(event)
        assert "CALL" in s
        assert "0x5000" in s
    
    def test_str_return(self):
        """Test string representation of return."""
        event = TraceEvent(
            sequence=5,
            event_type=TraceEventType.RETURN,
            target_address=0x1004,
        )
        s = str(event)
        assert "RET" in s
    
    def test_timestamp_auto_set(self):
        """Test timestamp is auto-set."""
        before = time.time()
        event = TraceEvent(sequence=1, event_type=TraceEventType.INSTRUCTION)
        after = time.time()
        assert before <= event.timestamp <= after


# =============================================================================
# BasicBlock Tests
# =============================================================================

class TestBasicBlock:
    """Tests for BasicBlock dataclass."""
    
    def test_create_basic_block(self):
        """Test creating basic block."""
        block = BasicBlock(start_address=0x1000, end_address=0x1010)
        assert block.start_address == 0x1000
        assert block.end_address == 0x1010
        assert block.instructions == []
        assert block.successors == set()
        assert block.predecessors == set()
        assert block.hit_count == 0
    
    def test_size_property(self):
        """Test size property."""
        block = BasicBlock(start_address=0x1000, end_address=0x1010)
        assert block.size == 0x10
    
    def test_instruction_count(self):
        """Test instruction_count property."""
        block = BasicBlock(start_address=0x1000, end_address=0x1010)
        assert block.instruction_count == 0
        
        block.instructions.append(TraceEvent(sequence=1, event_type=TraceEventType.INSTRUCTION))
        block.instructions.append(TraceEvent(sequence=2, event_type=TraceEventType.INSTRUCTION))
        assert block.instruction_count == 2
    
    def test_add_instruction(self):
        """Test add_instruction method."""
        block = BasicBlock(start_address=0x1004, end_address=0x1004)
        
        event1 = TraceEvent(sequence=1, event_type=TraceEventType.INSTRUCTION, address=0x1000, size=4)
        block.add_instruction(event1)
        assert block.start_address == 0x1000
        
        event2 = TraceEvent(sequence=2, event_type=TraceEventType.INSTRUCTION, address=0x1010, size=4)
        block.add_instruction(event2)
        assert block.end_address == 0x1014
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        block = BasicBlock(start_address=0x1000, end_address=0x1010)
        block.successors.add(0x1010)
        block.predecessors.add(0x0FF0)
        block.hit_count = 5
        
        d = block.to_dict()
        assert d['start_address'] == 0x1000
        assert d['end_address'] == 0x1010
        assert 0x1010 in d['successors']
        assert 0x0FF0 in d['predecessors']
        assert d['hit_count'] == 5


# =============================================================================
# FunctionCall Tests
# =============================================================================

class TestFunctionCall:
    """Tests for FunctionCall dataclass."""
    
    def test_create_function_call(self):
        """Test creating function call."""
        call = FunctionCall(
            call_address=0x1000,
            target_address=0x5000,
            return_address=0x1004,
        )
        assert call.call_address == 0x1000
        assert call.target_address == 0x5000
        assert call.return_address == 0x1004
        assert call.arguments == []
        assert call.return_value is None
    
    def test_duration_property(self):
        """Test duration property."""
        call = FunctionCall(
            call_address=0x1000,
            target_address=0x5000,
            return_address=0x1004,
            start_sequence=10,
            end_sequence=50,
        )
        assert call.duration == 40
    
    def test_depth_property_no_children(self):
        """Test depth property with no children."""
        call = FunctionCall(
            call_address=0x1000,
            target_address=0x5000,
            return_address=0x1004,
        )
        assert call.depth == 0
    
    def test_depth_property_with_children(self):
        """Test depth property with children."""
        child = FunctionCall(
            call_address=0x5010,
            target_address=0x6000,
            return_address=0x5014,
        )
        parent = FunctionCall(
            call_address=0x1000,
            target_address=0x5000,
            return_address=0x1004,
            child_calls=[child],
        )
        assert parent.depth == 1
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        call = FunctionCall(
            call_address=0x1000,
            target_address=0x5000,
            return_address=0x1004,
            arguments=[1, 2, 3],
            return_value=42,
            start_sequence=10,
            end_sequence=50,
        )
        d = call.to_dict()
        assert d['call_address'] == 0x1000
        assert d['target_address'] == 0x5000
        assert d['return_address'] == 0x1004
        assert d['arguments'] == [1, 2, 3]
        assert d['return_value'] == 42


# =============================================================================
# MemoryAccessPattern Tests
# =============================================================================

class TestMemoryAccessPattern:
    """Tests for MemoryAccessPattern dataclass."""
    
    def test_create_pattern(self):
        """Test creating memory access pattern."""
        pattern = MemoryAccessPattern(address=0x4000, size=4)
        assert pattern.address == 0x4000
        assert pattern.size == 4
        assert pattern.read_count == 0
        assert pattern.write_count == 0
    
    def test_total_accesses(self):
        """Test total_accesses property."""
        pattern = MemoryAccessPattern(address=0x4000, size=4, read_count=5, write_count=3)
        assert pattern.total_accesses == 8
    
    def test_is_read_only(self):
        """Test is_read_only property."""
        pattern = MemoryAccessPattern(address=0x4000, size=4, read_count=5, write_count=0)
        assert pattern.is_read_only is True
        
        pattern2 = MemoryAccessPattern(address=0x4000, size=4, read_count=5, write_count=1)
        assert pattern2.is_read_only is False
    
    def test_is_write_only(self):
        """Test is_write_only property."""
        pattern = MemoryAccessPattern(address=0x4000, size=4, read_count=0, write_count=5)
        assert pattern.is_write_only is True
        
        pattern2 = MemoryAccessPattern(address=0x4000, size=4, read_count=1, write_count=5)
        assert pattern2.is_write_only is False
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        pattern = MemoryAccessPattern(
            address=0x4000,
            size=4,
            read_count=3,
            write_count=2,
            last_value=b'\x01\x02\x03\x04',
        )
        d = pattern.to_dict()
        assert d['address'] == 0x4000
        assert d['size'] == 4
        assert d['read_count'] == 3
        assert d['write_count'] == 2
        assert d['last_value'] == '01020304'
        assert d['total_accesses'] == 5


# =============================================================================
# RegisterHistory Tests
# =============================================================================

class TestRegisterHistory:
    """Tests for RegisterHistory dataclass."""
    
    def test_create_history(self):
        """Test creating register history."""
        history = RegisterHistory(name="eax")
        assert history.name == "eax"
        assert history.changes == []
    
    def test_change_count(self):
        """Test change_count property."""
        history = RegisterHistory(name="eax")
        assert history.change_count == 0
        
        history.add_change(1, 0, 100)
        history.add_change(5, 100, 200)
        assert history.change_count == 2
    
    def test_current_value(self):
        """Test current_value property."""
        history = RegisterHistory(name="eax")
        assert history.current_value is None
        
        history.add_change(1, 0, 100)
        assert history.current_value == 100
        
        history.add_change(5, 100, 200)
        assert history.current_value == 200
    
    def test_add_change(self):
        """Test add_change method."""
        history = RegisterHistory(name="ebx")
        history.add_change(10, 0, 0x1000)
        history.add_change(20, 0x1000, 0x2000)
        
        assert len(history.changes) == 2
        assert history.changes[0] == (10, 0, 0x1000)
        assert history.changes[1] == (20, 0x1000, 0x2000)
    
    def test_value_at_sequence(self):
        """Test value_at_sequence method."""
        history = RegisterHistory(name="ecx")
        history.add_change(5, 0, 100)
        history.add_change(10, 100, 200)
        history.add_change(15, 200, 300)
        
        assert history.value_at_sequence(3) is None  # Before any change
        assert history.value_at_sequence(5) == 100
        assert history.value_at_sequence(7) == 100
        assert history.value_at_sequence(10) == 200
        assert history.value_at_sequence(12) == 200
        assert history.value_at_sequence(15) == 300
        assert history.value_at_sequence(100) == 300


# =============================================================================
# CoverageInfo Tests
# =============================================================================

class TestCoverageInfo:
    """Tests for CoverageInfo dataclass."""
    
    def test_create_coverage(self):
        """Test creating coverage info."""
        coverage = CoverageInfo()
        assert coverage.instruction_count == 0
        assert coverage.block_count == 0
        assert coverage.function_count == 0
    
    def test_record_execution(self):
        """Test record_execution method."""
        coverage = CoverageInfo()
        coverage.record_execution(0x1000)
        coverage.record_execution(0x1004)
        coverage.record_execution(0x1000)  # Hit again
        
        assert coverage.instruction_count == 2
        assert coverage.get_hit_count(0x1000) == 2
        assert coverage.get_hit_count(0x1004) == 1
    
    def test_get_hit_count(self):
        """Test get_hit_count method."""
        coverage = CoverageInfo()
        assert coverage.get_hit_count(0x9999) == 0
        
        coverage.record_execution(0x1000)
        assert coverage.get_hit_count(0x1000) == 1
    
    def test_merge(self):
        """Test merge method."""
        cov1 = CoverageInfo()
        cov1.record_execution(0x1000)
        cov1.record_execution(0x1004)
        
        cov2 = CoverageInfo()
        cov2.record_execution(0x1000)
        cov2.record_execution(0x2000)
        
        cov1.merge(cov2)
        assert cov1.instruction_count == 3
        assert cov1.get_hit_count(0x1000) == 2
        assert cov1.get_hit_count(0x1004) == 1
        assert cov1.get_hit_count(0x2000) == 1
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        coverage = CoverageInfo()
        coverage.record_execution(0x1000)
        coverage.record_execution(0x1004)
        coverage.executed_blocks.add(0x1000)
        coverage.executed_functions.add(0x5000)
        
        d = coverage.to_dict()
        assert d['instruction_count'] == 2
        assert d['block_count'] == 1
        assert d['function_count'] == 1
        assert 0x1000 in d['executed_addresses']


# =============================================================================
# TraceRecorder Tests
# =============================================================================

class TestTraceRecorder:
    """Tests for TraceRecorder class."""
    
    def test_create_recorder(self):
        """Test creating recorder."""
        recorder = TraceRecorder()
        assert recorder.event_count == 0
        assert recorder.is_enabled is False
        assert recorder.mode == TraceRecordingMode.FULL
    
    def test_enable_disable(self):
        """Test enable/disable."""
        recorder = TraceRecorder()
        assert recorder.is_enabled is False
        
        recorder.enable()
        assert recorder.is_enabled is True
        
        recorder.disable()
        assert recorder.is_enabled is False
    
    def test_set_mode(self):
        """Test set_mode method."""
        recorder = TraceRecorder()
        recorder.set_mode(TraceRecordingMode.INSTRUCTIONS_ONLY)
        assert recorder.mode == TraceRecordingMode.INSTRUCTIONS_ONLY
    
    def test_record_when_disabled(self):
        """Test recording when disabled."""
        recorder = TraceRecorder()
        result = recorder.record(TraceEventType.INSTRUCTION, address=0x1000)
        assert result is None
        assert recorder.event_count == 0
    
    def test_record_instruction(self):
        """Test recording instruction."""
        recorder = TraceRecorder()
        recorder.enable()
        
        event = recorder.record_instruction(
            address=0x1000,
            size=4,
            mnemonic="mov",
            operands="eax, 5",
        )
        
        assert event is not None
        assert event.event_type == TraceEventType.INSTRUCTION
        assert event.address == 0x1000
        assert event.size == 4
        assert event.mnemonic == "mov"
        assert recorder.event_count == 1
    
    def test_record_memory_read(self):
        """Test recording memory read."""
        recorder = TraceRecorder()
        recorder.enable()
        
        event = recorder.record_memory_read(
            address=0x2000,
            size=8,
            value=0xDEADBEEF,
        )
        
        assert event is not None
        assert event.event_type == TraceEventType.MEMORY_READ
        assert event.address == 0x2000
        assert event.size == 8
        assert event.value == 0xDEADBEEF
    
    def test_record_memory_write(self):
        """Test recording memory write."""
        recorder = TraceRecorder()
        recorder.enable()
        
        event = recorder.record_memory_write(
            address=0x3000,
            size=4,
            data=b'\x01\x02\x03\x04',
        )
        
        assert event is not None
        assert event.event_type == TraceEventType.MEMORY_WRITE
        assert event.address == 0x3000
        assert event.data == b'\x01\x02\x03\x04'
    
    def test_record_call(self):
        """Test recording function call."""
        recorder = TraceRecorder()
        recorder.enable()
        
        event = recorder.record_call(
            call_address=0x1000,
            target_address=0x5000,
        )
        
        assert event is not None
        assert event.event_type == TraceEventType.CALL
        assert event.address == 0x1000
        assert event.target_address == 0x5000
    
    def test_record_return(self):
        """Test recording function return."""
        recorder = TraceRecorder()
        recorder.enable()
        
        event = recorder.record_return(
            return_address=0x5100,
            target_address=0x1004,
        )
        
        assert event is not None
        assert event.event_type == TraceEventType.RETURN
        assert event.target_address == 0x1004
    
    def test_record_register_write(self):
        """Test recording register write."""
        recorder = TraceRecorder()
        recorder.enable()
        
        event = recorder.record_register_write(
            register_name="eax",
            value=0x12345678,
            address=0x1000,
        )
        
        assert event is not None
        assert event.event_type == TraceEventType.REGISTER_WRITE
        assert event.register_name == "eax"
        assert event.value == 0x12345678
    
    def test_instructions_only_mode(self):
        """Test INSTRUCTIONS_ONLY mode."""
        recorder = TraceRecorder()
        recorder.set_mode(TraceRecordingMode.INSTRUCTIONS_ONLY)
        recorder.enable()
        
        inst = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        mem = recorder.record_memory_read(address=0x2000, size=4)
        
        assert inst is not None
        assert mem is None
        assert recorder.event_count == 1
    
    def test_memory_only_mode(self):
        """Test MEMORY_ONLY mode."""
        recorder = TraceRecorder()
        recorder.set_mode(TraceRecordingMode.MEMORY_ONLY)
        recorder.enable()
        
        inst = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        read = recorder.record_memory_read(address=0x2000, size=4)
        write = recorder.record_memory_write(address=0x3000, size=4)
        
        assert inst is None
        assert read is not None
        assert write is not None
        assert recorder.event_count == 2
    
    def test_calls_only_mode(self):
        """Test CALLS_ONLY mode."""
        recorder = TraceRecorder()
        recorder.set_mode(TraceRecordingMode.CALLS_ONLY)
        recorder.enable()
        
        inst = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        call = recorder.record_call(call_address=0x1000, target_address=0x5000)
        ret = recorder.record_return(return_address=0x5100, target_address=0x1004)
        
        assert inst is None
        assert call is not None
        assert ret is not None
        assert recorder.event_count == 2
    
    def test_disabled_mode(self):
        """Test DISABLED mode."""
        recorder = TraceRecorder()
        recorder.set_mode(TraceRecordingMode.DISABLED)
        recorder.enable()
        
        inst = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        assert inst is None
        assert recorder.event_count == 0
    
    def test_filtered_mode(self):
        """Test FILTERED mode with custom filter."""
        recorder = TraceRecorder()
        recorder.set_mode(TraceRecordingMode.FILTERED)
        recorder.add_filter(lambda e: e.address >= 0x2000)
        recorder.enable()
        
        inst1 = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        inst2 = recorder.record_instruction(address=0x2000, size=4, mnemonic="mov")
        
        assert inst1 is None
        assert inst2 is not None
        assert recorder.event_count == 1
    
    def test_clear_filters(self):
        """Test clear_filters method."""
        recorder = TraceRecorder()
        recorder.add_filter(lambda e: False)  # Reject all
        recorder.set_mode(TraceRecordingMode.FILTERED)
        recorder.enable()
        
        inst1 = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        assert inst1 is None
        
        recorder.clear_filters()
        inst2 = recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        assert inst2 is not None
    
    def test_add_callback(self):
        """Test add_callback method."""
        recorder = TraceRecorder()
        recorder.enable()
        
        captured = []
        recorder.add_callback(lambda e: captured.append(e))
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="mov")
        
        assert len(captured) == 2
        assert captured[0].address == 0x1000
        assert captured[1].address == 0x1004
    
    def test_get_events(self):
        """Test get_events method."""
        recorder = TraceRecorder()
        recorder.enable()
        
        for i in range(10):
            recorder.record_instruction(address=0x1000 + i * 4, size=4, mnemonic="nop")
        
        all_events = recorder.get_events()
        assert len(all_events) == 10
        
        subset = recorder.get_events(start=5, count=3)
        assert len(subset) == 3
        assert subset[0].address == 0x1014
    
    def test_get_events_by_type(self):
        """Test get_events_by_type method."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        recorder.record_memory_read(address=0x2000, size=4)
        recorder.record_instruction(address=0x1004, size=4, mnemonic="mov")
        recorder.record_memory_write(address=0x3000, size=4)
        
        instructions = recorder.get_events_by_type(TraceEventType.INSTRUCTION)
        assert len(instructions) == 2
        
        reads = recorder.get_events_by_type(TraceEventType.MEMORY_READ)
        assert len(reads) == 1
    
    def test_get_events_in_range(self):
        """Test get_events_in_range method."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x2000, size=4, mnemonic="add")
        recorder.record_instruction(address=0x2004, size=4, mnemonic="sub")
        
        range_events = recorder.get_events_in_range(0x1000, 0x1010)
        assert len(range_events) == 2
    
    def test_clear(self):
        """Test clear method."""
        recorder = TraceRecorder()
        recorder.enable()
        
        for i in range(10):
            recorder.record_instruction(address=0x1000 + i * 4, size=4, mnemonic="nop")
        
        assert recorder.event_count == 10
        
        recorder.clear()
        assert recorder.event_count == 0
    
    def test_iteration(self):
        """Test iteration over recorder."""
        recorder = TraceRecorder()
        recorder.enable()
        
        for i in range(5):
            recorder.record_instruction(address=0x1000 + i * 4, size=4, mnemonic="nop")
        
        events = list(recorder)
        assert len(events) == 5
    
    def test_len(self):
        """Test len() on recorder."""
        recorder = TraceRecorder()
        recorder.enable()
        
        assert len(recorder) == 0
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        assert len(recorder) == 1
    
    def test_max_events_limit(self):
        """Test max events limit triggers cleanup."""
        recorder = TraceRecorder(max_events=10)
        recorder.enable()
        
        for i in range(15):
            recorder.record_instruction(address=0x1000 + i * 4, size=4, mnemonic="nop")
        
        # Should have dropped oldest events
        assert recorder.event_count < 15


# =============================================================================
# TraceAnalyzer Tests
# =============================================================================

class TestTraceAnalyzer:
    """Tests for TraceAnalyzer class."""
    
    def test_create_analyzer(self):
        """Test creating analyzer."""
        recorder = TraceRecorder()
        analyzer = TraceAnalyzer(recorder)
        assert analyzer.recorder is recorder
    
    def test_build_basic_blocks(self):
        """Test basic block construction."""
        recorder = TraceRecorder()
        recorder.enable()
        
        # Sequential block
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_instruction(address=0x1008, size=4, mnemonic="cmp")
        
        # Jump to new block
        recorder.record_instruction(address=0x2000, size=4, mnemonic="sub")
        recorder.record_instruction(address=0x2004, size=4, mnemonic="ret")
        
        analyzer = TraceAnalyzer(recorder)
        analyzer.analyze()
        
        blocks = analyzer.get_basic_blocks()
        assert len(blocks) == 2
    
    def test_analyze_calls(self):
        """Test call analysis."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="push")
        recorder.record_call(call_address=0x1004, target_address=0x5000)
        recorder.record_instruction(address=0x5000, size=4, mnemonic="mov")
        recorder.record_return(return_address=0x5010, target_address=0x1008)
        recorder.record_instruction(address=0x1008, size=4, mnemonic="pop")
        
        analyzer = TraceAnalyzer(recorder)
        analyzer.analyze()
        
        calls = analyzer.get_function_calls()
        assert len(calls) == 1
        assert calls[0].target_address == 0x5000
    
    def test_analyze_memory_patterns(self):
        """Test memory pattern analysis."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_memory_read(address=0x4000, size=4)
        recorder.record_memory_read(address=0x4000, size=4)
        recorder.record_memory_write(address=0x4000, size=4, data=b'\x01\x02\x03\x04')
        recorder.record_memory_read(address=0x5000, size=8)
        
        analyzer = TraceAnalyzer(recorder)
        analyzer.analyze()
        
        patterns = analyzer.get_memory_patterns()
        assert len(patterns) == 2
        
        pattern_4000 = next(p for p in patterns if p.address == 0x4000)
        assert pattern_4000.read_count == 2
        assert pattern_4000.write_count == 1
    
    def test_get_hotspots(self):
        """Test hotspot detection."""
        recorder = TraceRecorder()
        recorder.enable()
        
        # Execute some addresses multiple times
        for _ in range(10):
            recorder.record_instruction(address=0x1000, size=4, mnemonic="nop")
        for _ in range(5):
            recorder.record_instruction(address=0x1004, size=4, mnemonic="nop")
        recorder.record_instruction(address=0x1008, size=4, mnemonic="nop")
        
        analyzer = TraceAnalyzer(recorder)
        analyzer.analyze()
        
        hotspots = analyzer.get_hotspots(3)
        assert len(hotspots) == 3
        assert hotspots[0] == (0x1000, 10)
        assert hotspots[1] == (0x1004, 5)
    
    def test_get_coverage(self):
        """Test coverage info."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")  # Repeated
        
        analyzer = TraceAnalyzer(recorder)
        analyzer.analyze()
        
        coverage = analyzer.get_coverage()
        assert coverage.instruction_count == 2  # Unique addresses
    
    def test_find_pattern(self):
        """Test pattern finding."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov", operands="eax, 5")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add", operands="eax, ebx")
        recorder.record_instruction(address=0x1008, size=4, mnemonic="mov", operands="ecx, 10")
        
        analyzer = TraceAnalyzer(recorder)
        
        mov_events = analyzer.find_pattern("mov")
        assert len(mov_events) == 2
        
        mov_eax = analyzer.find_pattern("mov", "eax")
        assert len(mov_eax) == 1
    
    def test_find_memory_access(self):
        """Test finding memory accesses."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_memory_read(address=0x4000, size=4)
        recorder.record_memory_write(address=0x4000, size=4)
        recorder.record_memory_read(address=0x5000, size=4)
        
        analyzer = TraceAnalyzer(recorder)
        
        accesses = analyzer.find_memory_access(0x4000)
        assert len(accesses) == 2
    
    def test_get_execution_path(self):
        """Test execution path extraction."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_instruction(address=0x2000, size=4, mnemonic="jmp")
        
        analyzer = TraceAnalyzer(recorder)
        
        path = analyzer.get_execution_path()
        assert path == [0x1000, 0x1004, 0x2000]


# =============================================================================
# TraceComparator Tests
# =============================================================================

class TestTraceComparator:
    """Tests for TraceComparator class."""
    
    def test_create_comparator(self):
        """Test creating comparator."""
        recorder1 = TraceRecorder()
        recorder2 = TraceRecorder()
        comparator = TraceComparator(recorder1, recorder2)
        assert comparator.trace1 is recorder1
        assert comparator.trace2 is recorder2
    
    def test_compare_identical_paths(self):
        """Test comparing identical paths."""
        recorder1 = TraceRecorder()
        recorder1.enable()
        recorder1.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder1.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        recorder2 = TraceRecorder()
        recorder2.enable()
        recorder2.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder2.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        comparator = TraceComparator(recorder1, recorder2)
        result = comparator.compare_paths()
        
        assert result['same_path'] is True
        assert result['path1_length'] == 2
        assert result['path2_length'] == 2
    
    def test_compare_different_paths(self):
        """Test comparing different paths."""
        recorder1 = TraceRecorder()
        recorder1.enable()
        recorder1.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder1.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder1.record_instruction(address=0x1008, size=4, mnemonic="jmp")
        
        recorder2 = TraceRecorder()
        recorder2.enable()
        recorder2.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder2.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder2.record_instruction(address=0x2000, size=4, mnemonic="call")  # Different
        
        comparator = TraceComparator(recorder1, recorder2)
        result = comparator.compare_paths()
        
        assert result['same_path'] is False
        assert result['divergence_index'] == 2
    
    def test_compare_memory_accesses(self):
        """Test comparing memory accesses."""
        recorder1 = TraceRecorder()
        recorder1.enable()
        recorder1.record_memory_read(address=0x4000, size=4)
        recorder1.record_memory_write(address=0x4004, size=4)
        
        recorder2 = TraceRecorder()
        recorder2.enable()
        recorder2.record_memory_read(address=0x4000, size=4)  # Same
        recorder2.record_memory_read(address=0x5000, size=4)  # Different
        
        comparator = TraceComparator(recorder1, recorder2)
        result = comparator.compare_memory_accesses()
        
        assert result['common_accesses'] == 1
        assert result['unique_to_trace1'] == 1
        assert result['unique_to_trace2'] == 1
    
    def test_compare_coverage(self):
        """Test comparing coverage."""
        recorder1 = TraceRecorder()
        recorder1.enable()
        recorder1.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder1.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        recorder2 = TraceRecorder()
        recorder2.enable()
        recorder2.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder2.record_instruction(address=0x2000, size=4, mnemonic="sub")
        
        comparator = TraceComparator(recorder1, recorder2)
        result = comparator.compare_coverage()
        
        assert result['common_coverage'] == 1  # 0x1000
        assert result['unique_to_trace1'] == 1  # 0x1004
        assert result['unique_to_trace2'] == 1  # 0x2000


# =============================================================================
# TraceExporter Tests
# =============================================================================

class TestTraceExporter:
    """Tests for TraceExporter class."""
    
    def test_create_exporter(self):
        """Test creating exporter."""
        recorder = TraceRecorder()
        exporter = TraceExporter(recorder)
        assert exporter.recorder is recorder
    
    def test_to_json(self):
        """Test JSON export."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        exporter = TraceExporter(recorder)
        json_data = exporter.to_json()
        
        assert len(json_data) == 2
        assert json_data[0]['address'] == 0x1000
        assert json_data[1]['address'] == 0x1004
    
    def test_to_instruction_list(self):
        """Test instruction list export."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov", operands="eax, 5")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add", operands="eax, ebx")
        
        exporter = TraceExporter(recorder)
        lines = exporter.to_instruction_list()
        
        assert len(lines) == 2
        assert "mov" in lines[0]
        assert "add" in lines[1]
    
    def test_to_address_list(self):
        """Test address list export."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_memory_read(address=0x5000, size=4)  # Not an instruction
        
        exporter = TraceExporter(recorder)
        addresses = exporter.to_address_list()
        
        assert addresses == [0x1000, 0x1004]
    
    def test_to_ida_script(self):
        """Test IDA script export."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        exporter = TraceExporter(recorder)
        script = exporter.to_ida_script()
        
        assert "idaapi" in script
        assert "set_color" in script
        assert "0x1000" in script
        assert "0x1004" in script
    
    def test_to_coverage_file(self):
        """Test coverage file export."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")  # Repeat
        
        exporter = TraceExporter(recorder)
        content = exporter.to_coverage_file()
        
        assert "# Coverage data" in content
        assert "0x1000" in content
        assert "0x1004" in content


# =============================================================================
# TracePlayer Tests
# =============================================================================

class TestTracePlayer:
    """Tests for TracePlayer class."""
    
    def test_create_player(self):
        """Test creating player."""
        recorder = TraceRecorder()
        player = TracePlayer(recorder)
        assert player.recorder is recorder
        assert player.position == 0
    
    def test_at_start_and_end(self):
        """Test at_start and at_end properties."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        
        player = TracePlayer(recorder)
        assert player.at_start is True
        assert player.at_end is False
        
        player.step_forward()
        assert player.at_start is False
        assert player.at_end is True
    
    def test_reset(self):
        """Test reset method."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        player = TracePlayer(recorder)
        player.step_forward()
        player.step_forward()
        
        assert player.position == 2
        
        player.reset()
        assert player.position == 0
    
    def test_goto(self):
        """Test goto method."""
        recorder = TraceRecorder()
        recorder.enable()
        for i in range(5):
            recorder.record_instruction(address=0x1000 + i * 4, size=4, mnemonic="nop")
        
        player = TracePlayer(recorder)
        
        assert player.goto(3) is True
        assert player.position == 3
        
        assert player.goto(10) is False  # Out of bounds
        assert player.position == 3  # Unchanged
    
    def test_current(self):
        """Test current method."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        player = TracePlayer(recorder)
        
        event = player.current()
        assert event.address == 0x1000
        
        player.step_forward()
        event = player.current()
        assert event.address == 0x1004
    
    def test_step_forward(self):
        """Test step_forward method."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        player = TracePlayer(recorder)
        
        # step_forward returns the event at current position and advances
        event = player.step_forward()
        assert event.address == 0x1000
        assert player.position == 1
        
        event = player.step_forward()
        assert event.address == 0x1004
        assert player.position == 2
        
        event = player.step_forward()
        assert event is None  # End of trace
    
    def test_step_backward(self):
        """Test step_backward method."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        player = TracePlayer(recorder)
        # Go to end of trace
        player.step_forward()  # position 1
        player.step_forward()  # position 2
        
        # Now step backward
        event = player.step_backward()  # position 1
        assert event is not None
        assert event.address == 0x1004  # Current after stepping back
        assert player.position == 1
        
        event = player.step_backward()  # position 0
        assert event is not None
        assert event.address == 0x1000
        assert player.position == 0
        
        event = player.step_backward()  # Can't go further
        assert event is None  # At start
    
    def test_add_remove_breakpoint(self):
        """Test breakpoint management."""
        recorder = TraceRecorder()
        player = TracePlayer(recorder)
        
        player.add_breakpoint(0x1000)
        player.add_breakpoint(0x2000)
        
        assert 0x1000 in player._breakpoints
        assert 0x2000 in player._breakpoints
        
        assert player.remove_breakpoint(0x1000) is True
        assert 0x1000 not in player._breakpoints
        
        assert player.remove_breakpoint(0x9999) is False
    
    def test_continue_to_breakpoint(self):
        """Test continue_to_breakpoint method."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_instruction(address=0x1008, size=4, mnemonic="cmp")
        recorder.record_instruction(address=0x100C, size=4, mnemonic="jmp")
        
        player = TracePlayer(recorder)
        player.add_breakpoint(0x1008)
        
        event = player.continue_to_breakpoint()
        assert event.address == 0x1008
    
    def test_continue_to_address(self):
        """Test continue_to_address method."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_instruction(address=0x1008, size=4, mnemonic="cmp")
        
        player = TracePlayer(recorder)
        
        event = player.continue_to_address(0x1004)
        assert event.address == 0x1004
    
    def test_step_callback(self):
        """Test step callbacks."""
        recorder = TraceRecorder()
        recorder.enable()
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        
        player = TracePlayer(recorder)
        
        captured = []
        player.add_callback(lambda e: captured.append(e))
        
        player.step_forward()  # Captures 0x1000
        player.step_forward()  # Captures 0x1004
        
        assert len(captured) == 2
        assert captured[0].address == 0x1000
        assert captured[1].address == 0x1004


# =============================================================================
# Helper Function Tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_trace_recorder(self):
        """Test create_trace_recorder helper."""
        recorder = create_trace_recorder(max_events=500, mode=TraceRecordingMode.INSTRUCTIONS_ONLY)
        
        assert recorder.max_events == 500
        assert recorder.mode == TraceRecordingMode.INSTRUCTIONS_ONLY
    
    def test_analyze_trace(self):
        """Test analyze_trace helper."""
        recorder = TraceRecorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add")
        recorder.record_memory_read(address=0x4000, size=4)
        recorder.record_memory_write(address=0x5000, size=4)
        recorder.record_call(call_address=0x1008, target_address=0x2000)
        
        summary = analyze_trace(recorder)
        
        assert summary['total_events'] == 5
        assert summary['instruction_count'] == 2
        assert summary['memory_read_count'] == 1
        assert summary['memory_write_count'] == 1
        assert summary['call_count'] == 1


# =============================================================================
# Integration Tests
# =============================================================================

class TestTraceIntegration:
    """Integration tests for trace analysis."""
    
    def test_full_trace_workflow(self):
        """Test complete trace workflow."""
        # Create and configure recorder
        recorder = create_trace_recorder()
        recorder.enable()
        
        # Simulate program execution
        addresses = [0x1000, 0x1004, 0x1008, 0x100C, 0x1010]
        for i, addr in enumerate(addresses):
            recorder.record_instruction(address=addr, size=4, mnemonic=f"inst{i}")
        
        # Record function call
        recorder.record_call(call_address=0x1010, target_address=0x2000)
        recorder.record_instruction(address=0x2000, size=4, mnemonic="push")
        recorder.record_instruction(address=0x2004, size=4, mnemonic="mov")
        recorder.record_return(return_address=0x2008, target_address=0x1014)
        recorder.record_instruction(address=0x1014, size=4, mnemonic="continue")
        
        # Record memory accesses
        recorder.record_memory_read(address=0x8000, size=4)
        recorder.record_memory_write(address=0x8000, size=4, data=b'\x01\x02\x03\x04')
        
        # Analyze
        analyzer = TraceAnalyzer(recorder)
        analyzer.analyze()
        
        # Verify analysis
        coverage = analyzer.get_coverage()
        assert coverage.instruction_count > 0
        
        calls = analyzer.get_function_calls()
        assert len(calls) == 1
        
        patterns = analyzer.get_memory_patterns()
        assert len(patterns) == 1
        assert patterns[0].read_count == 1
        assert patterns[0].write_count == 1
    
    def test_trace_comparison_workflow(self):
        """Test trace comparison workflow."""
        # First execution
        recorder1 = create_trace_recorder()
        recorder1.enable()
        recorder1.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder1.record_instruction(address=0x1004, size=4, mnemonic="cmp")
        recorder1.record_instruction(address=0x1008, size=4, mnemonic="jz")  # Branch taken
        recorder1.record_instruction(address=0x2000, size=4, mnemonic="path_a")
        
        # Second execution
        recorder2 = create_trace_recorder()
        recorder2.enable()
        recorder2.record_instruction(address=0x1000, size=4, mnemonic="mov")
        recorder2.record_instruction(address=0x1004, size=4, mnemonic="cmp")
        recorder2.record_instruction(address=0x1008, size=4, mnemonic="jz")  # Branch not taken
        recorder2.record_instruction(address=0x100C, size=4, mnemonic="path_b")
        
        # Compare
        comparator = TraceComparator(recorder1, recorder2)
        result = comparator.compare_paths()
        
        assert result['divergence_index'] == 3
        assert result['same_path'] is False
    
    def test_trace_replay_workflow(self):
        """Test trace replay workflow."""
        # Create trace
        recorder = create_trace_recorder()
        recorder.enable()
        
        for i in range(10):
            recorder.record_instruction(address=0x1000 + i * 4, size=4, mnemonic=f"inst{i}")
        
        # Replay with player
        player = TracePlayer(recorder)
        
        # Set breakpoint mid-trace
        player.add_breakpoint(0x1014)  # 5th instruction (index 5)
        
        # Run to breakpoint
        event = player.continue_to_breakpoint()
        assert event.address == 0x1014
        
        # After hitting breakpoint, position is 6 (just past 0x1014)
        # Step forward to get next instruction
        event = player.step_forward()
        assert event.address == 0x1018  # 6th instruction
        
        # Step backward goes back one
        event = player.step_backward()
        assert event is not None
        assert event.address == 0x1018  # Current position after stepping back
    
    def test_export_workflow(self):
        """Test export workflow."""
        recorder = create_trace_recorder()
        recorder.enable()
        
        recorder.record_instruction(address=0x1000, size=4, mnemonic="mov", operands="eax, 5")
        recorder.record_instruction(address=0x1004, size=4, mnemonic="add", operands="eax, 10")
        
        exporter = TraceExporter(recorder)
        
        # Export as JSON
        json_data = exporter.to_json()
        assert len(json_data) == 2
        
        # Export as address list
        addresses = exporter.to_address_list()
        assert addresses == [0x1000, 0x1004]
        
        # Export as IDA script
        script = exporter.to_ida_script()
        assert "color_trace" in script


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
