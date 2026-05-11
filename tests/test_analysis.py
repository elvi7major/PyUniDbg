"""Tests for analysis module functionality."""

import pytest
from pyunidbg.core import Emulator
from pyunidbg.analysis.tracer import TraceFormat, TraceEvent, TraceEntry, RegisterState
from pyunidbg.analysis.disasm import DisasmStyle


class TestTraceFormat:
    """Test TraceFormat enumeration."""
    
    def test_trace_formats(self):
        """Test trace format values."""
        assert TraceFormat.ASSEMBLY is not None
        assert TraceFormat.PSEUDO_C is not None
        assert TraceFormat.HEX_DUMP is not None
        assert TraceFormat.COMPACT is not None
        assert TraceFormat.DETAILED is not None
        assert TraceFormat.JSON is not None


class TestTraceEvent:
    """Test TraceEvent enumeration."""
    
    def test_trace_events(self):
        """Test trace event types."""
        assert TraceEvent.INSTRUCTION is not None
        assert TraceEvent.BLOCK is not None
        assert TraceEvent.MEM_READ is not None
        assert TraceEvent.MEM_WRITE is not None
        assert TraceEvent.CALL is not None
        assert TraceEvent.RETURN is not None
        assert TraceEvent.SYSCALL is not None
        assert TraceEvent.EXCEPTION is not None


class TestRegisterState:
    """Test RegisterState dataclass."""
    
    def test_register_state_creation(self):
        """Test creating RegisterState."""
        state = RegisterState()
        
        assert isinstance(state.values, dict)
    
    def test_register_state_with_values(self):
        """Test RegisterState with values."""
        state = RegisterState(values={"x0": 0x1000, "x1": 0x2000})
        
        assert state.values["x0"] == 0x1000
        assert state.values["x1"] == 0x2000
    
    def test_register_state_diff(self):
        """Test RegisterState diff."""
        state1 = RegisterState(values={"x0": 0x1000, "x1": 0x2000})
        state2 = RegisterState(values={"x0": 0x1000, "x1": 0x3000})
        
        diff = state1.diff(state2)
        
        assert "x1" in diff
        assert diff["x1"] == (0x2000, 0x3000)
        assert "x0" not in diff
    
    def test_register_state_to_dict(self):
        """Test RegisterState to_dict."""
        state = RegisterState(values={"pc": 0x40001000})
        
        d = state.to_dict()
        assert d["pc"] == 0x40001000


class TestTraceEntry:
    """Test TraceEntry dataclass."""
    
    def test_trace_entry_creation(self):
        """Test creating TraceEntry."""
        entry = TraceEntry(
            index=0,
            timestamp=1.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x40001000,
            size=4
        )
        
        assert entry.index == 0
        assert entry.address == 0x40001000
        assert entry.event_type == TraceEvent.INSTRUCTION
    
    def test_trace_entry_format(self):
        """Test TraceEntry formatting."""
        entry = TraceEntry(
            index=1,
            timestamp=1.0,
            event_type=TraceEvent.INSTRUCTION,
            address=0x40001000,
            size=4
        )
        
        formatted = entry.format(TraceFormat.COMPACT)
        assert isinstance(formatted, str)
        assert "1:" in formatted
    
    def test_trace_entry_mem_read(self):
        """Test TraceEntry for memory read."""
        entry = TraceEntry(
            index=0,
            timestamp=1.0,
            event_type=TraceEvent.MEM_READ,
            address=0x40001000,
            mem_address=0x80000000,
            mem_value=0xDEADBEEF,
            mem_size=4
        )
        
        formatted = entry.format()
        assert "MEM_READ" in formatted
    
    def test_trace_entry_call(self):
        """Test TraceEntry for function call."""
        entry = TraceEntry(
            index=0,
            timestamp=1.0,
            event_type=TraceEvent.CALL,
            address=0x40001000,
            target=0x40002000,
            symbol="malloc"
        )
        
        formatted = entry.format()
        assert "CALL" in formatted


class TestDisasmStyle:
    """Test DisasmStyle enumeration."""
    
    def test_disasm_styles(self):
        """Test disassembly style values exist."""
        # Just verify the class is importable
        assert DisasmStyle is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
