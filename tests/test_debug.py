"""Tests for debug module functionality."""

import pytest
from pyunidbg.core import Emulator
from pyunidbg.debug import Debugger, Tracer


class TestDebugger:
    """Test Debugger class."""
    
    def test_debugger_creation(self):
        """Test creating Debugger."""
        emu = Emulator()
        debugger = Debugger(emu)
        
        assert debugger is not None


class TestTracer:
    """Test Tracer class."""
    
    def test_tracer_creation(self):
        """Test creating Tracer."""
        emu = Emulator()
        tracer = Tracer(emu)
        
        assert tracer is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
