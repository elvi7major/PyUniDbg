"""Comprehensive tests for debug/tracer.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock, patch, mock_open
from pathlib import Path
import sys
import io


class TestTraceEntry:
    """Tests for TraceEntry dataclass."""
    
    def test_trace_entry_creation(self):
        """Test TraceEntry creation with defaults."""
        from pyunidbg.debug.tracer import TraceEntry
        entry = TraceEntry(address=0x1000)
        assert entry.address == 0x1000
        assert entry.instruction == ""
        assert entry.registers == {}
        assert entry.memory_access is None
    
    def test_trace_entry_with_instruction(self):
        """Test TraceEntry with instruction."""
        from pyunidbg.debug.tracer import TraceEntry
        entry = TraceEntry(address=0x1000, instruction="mov x0, x1")
        assert entry.instruction == "mov x0, x1"
    
    def test_trace_entry_with_registers(self):
        """Test TraceEntry with registers."""
        from pyunidbg.debug.tracer import TraceEntry
        regs = {"x0": 0x100, "x1": 0x200}
        entry = TraceEntry(address=0x1000, registers=regs)
        assert entry.registers == regs
    
    def test_trace_entry_with_memory_access(self):
        """Test TraceEntry with memory access."""
        from pyunidbg.debug.tracer import TraceEntry
        mem_access = ("R", 0x2000, 8, 0x12345678)
        entry = TraceEntry(address=0x1000, memory_access=mem_access)
        assert entry.memory_access == mem_access
        assert entry.memory_access[0] == "R"
        assert entry.memory_access[1] == 0x2000


class TestTracerInit:
    """Tests for Tracer initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        emu.cpu = Mock()
        emu.cpu.pc = 0x1000
        emu.cpu.dump = Mock(return_value={"x0": 0})
        emu.disassemble = Mock(return_value=[(0x1000, "mov", "x0, x1")])
        return emu
    
    def test_tracer_creation_defaults(self, mock_emulator):
        """Test Tracer creation with defaults."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        assert tracer._emulator == mock_emulator
        assert tracer._trace_instructions == True
        assert tracer._trace_memory == False
        assert tracer._trace_registers == False
        assert tracer._output is None
        assert tracer._enabled == False
    
    def test_tracer_with_all_options(self, mock_emulator):
        """Test Tracer with all tracing options."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(
            mock_emulator,
            trace_instructions=True,
            trace_memory=True,
            trace_registers=True
        )
        assert tracer._trace_instructions == True
        assert tracer._trace_memory == True
        assert tracer._trace_registers == True
    
    def test_tracer_with_string_output(self, mock_emulator, tmp_path):
        """Test Tracer with string output path."""
        from pyunidbg.debug.tracer import Tracer
        output_path = tmp_path / "trace.log"
        tracer = Tracer(mock_emulator, output=str(output_path))
        assert tracer._output is not None
        tracer._output.close()
    
    def test_tracer_with_path_output(self, mock_emulator, tmp_path):
        """Test Tracer with Path output."""
        from pyunidbg.debug.tracer import Tracer
        output_path = tmp_path / "trace.log"
        tracer = Tracer(mock_emulator, output=output_path)
        assert tracer._output is not None
        tracer._output.close()
    
    def test_tracer_with_file_output(self, mock_emulator):
        """Test Tracer with file object output."""
        from pyunidbg.debug.tracer import Tracer
        output = io.StringIO()
        tracer = Tracer(mock_emulator, output=output)
        assert tracer._output == output


class TestTracerStartStop:
    """Tests for Tracer start/stop."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        return emu
    
    def test_start_enables_tracing(self, mock_emulator):
        """Test start enables tracing."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer.start()
        assert tracer._enabled == True
    
    def test_start_adds_hooks(self, mock_emulator):
        """Test start adds unicorn hooks."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator, trace_instructions=True)
        tracer.start()
        mock_emulator._uc.hook_add.assert_called()
        assert len(tracer._hooks) > 0
    
    def test_start_with_memory_trace(self, mock_emulator):
        """Test start with memory tracing."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator, trace_memory=True)
        tracer.start()
        assert mock_emulator._uc.hook_add.call_count >= 1
    
    def test_start_idempotent(self, mock_emulator):
        """Test start is idempotent."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer.start()
        initial_hooks = len(tracer._hooks)
        tracer.start()  # Second call
        assert len(tracer._hooks) == initial_hooks
    
    def test_stop_disables_tracing(self, mock_emulator):
        """Test stop disables tracing."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer.start()
        tracer.stop()
        assert tracer._enabled == False
    
    def test_stop_removes_hooks(self, mock_emulator):
        """Test stop removes unicorn hooks."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer.start()
        tracer.stop()
        mock_emulator._uc.hook_del.assert_called()
        assert len(tracer._hooks) == 0
    
    def test_stop_idempotent(self, mock_emulator):
        """Test stop is idempotent."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer.stop()  # Not started
        tracer.stop()  # Call again
        assert tracer._enabled == False


class TestTracerClear:
    """Tests for Tracer clear."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        return emu
    
    def test_clear_entries(self, mock_emulator):
        """Test clear removes entries."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000))
        tracer._entries.append(TraceEntry(address=0x1004))
        tracer.clear()
        assert len(tracer._entries) == 0


class TestTracerCodeHook:
    """Tests for Tracer code hook."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        emu.cpu = Mock()
        emu.cpu.dump = Mock(return_value={"x0": 0x100})
        emu.disassemble = Mock(return_value=[(0x1000, "mov", "x0, x1")])
        return emu
    
    def test_code_hook_records_entry(self, mock_emulator):
        """Test code hook records trace entry."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer._code_hook(None, 0x1000, 4, None)
        assert len(tracer._entries) == 1
        assert tracer._entries[0].address == 0x1000
    
    def test_code_hook_with_instruction(self, mock_emulator):
        """Test code hook records instruction."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer._code_hook(None, 0x1000, 4, None)
        assert "mov x0, x1" in tracer._entries[0].instruction
    
    def test_code_hook_with_registers(self, mock_emulator):
        """Test code hook records registers."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator, trace_registers=True)
        tracer._code_hook(None, 0x1000, 4, None)
        assert tracer._entries[0].registers == {"x0": 0x100}
    
    def test_code_hook_without_registers(self, mock_emulator):
        """Test code hook without register tracing."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator, trace_registers=False)
        tracer._code_hook(None, 0x1000, 4, None)
        assert tracer._entries[0].registers == {}
    
    def test_code_hook_disasm_failure(self, mock_emulator):
        """Test code hook handles disassembly failure."""
        from pyunidbg.debug.tracer import Tracer
        mock_emulator.disassemble = Mock(side_effect=Exception("disasm error"))
        tracer = Tracer(mock_emulator)
        tracer._code_hook(None, 0x1000, 4, None)
        assert tracer._entries[0].instruction == ""
    
    def test_code_hook_max_entries(self, mock_emulator):
        """Test code hook respects max entries."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        tracer._max_entries = 5
        for i in range(10):
            tracer._code_hook(None, 0x1000 + i * 4, 4, None)
        assert len(tracer._entries) == 5
    
    def test_code_hook_with_output(self, mock_emulator):
        """Test code hook writes to output."""
        from pyunidbg.debug.tracer import Tracer
        output = io.StringIO()
        tracer = Tracer(mock_emulator, output=output)
        tracer._code_hook(None, 0x1000, 4, None)
        assert "0x1000" in output.getvalue()


class TestTracerMemoryHook:
    """Tests for Tracer memory hook."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        emu.cpu = Mock()
        emu.cpu.pc = 0x2000
        return emu
    
    def test_memory_hook_read(self, mock_emulator):
        """Test memory hook records read access."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator, trace_memory=True)
        tracer._memory_hook(None, 16, 0x3000, 8, 0x12345678, None)  # UC_MEM_READ = 16
        assert len(tracer._entries) == 1
        assert tracer._entries[0].memory_access[0] == "R"
        assert tracer._entries[0].memory_access[1] == 0x3000
    
    def test_memory_hook_write(self, mock_emulator):
        """Test memory hook records write access."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator, trace_memory=True)
        tracer._memory_hook(None, 17, 0x3000, 8, 0xABCDEF00, None)  # UC_MEM_WRITE = 17
        assert tracer._entries[0].memory_access[0] == "W"
    
    def test_memory_hook_with_output(self, mock_emulator):
        """Test memory hook writes to output."""
        from pyunidbg.debug.tracer import Tracer
        output = io.StringIO()
        tracer = Tracer(mock_emulator, output=output)
        tracer._memory_hook(None, 16, 0x3000, 8, 0x12345678, None)
        assert "[MEM]" in output.getvalue()


class TestTracerGetTrace:
    """Tests for Tracer get_trace methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        return emu
    
    def test_get_trace(self, mock_emulator):
        """Test get_trace returns copy."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000, instruction="mov x0, x1"))
        trace = tracer.get_trace()
        assert len(trace) == 1
        assert trace is not tracer._entries
    
    def test_get_instruction_trace(self, mock_emulator):
        """Test get_instruction_trace."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000, instruction="mov x0, x1"))
        tracer._entries.append(TraceEntry(address=0x1004, instruction=""))  # No instruction
        tracer._entries.append(TraceEntry(address=0x1008, instruction="ret"))
        result = tracer.get_instruction_trace()
        assert len(result) == 2
        assert result[0] == (0x1000, "mov x0, x1")
        assert result[1] == (0x1008, "ret")


class TestTracerSave:
    """Tests for Tracer save."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        return emu
    
    def test_save_to_file(self, mock_emulator, tmp_path):
        """Test saving trace to file."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000, instruction="mov x0, x1"))
        tracer._entries.append(TraceEntry(
            address=0x1004,
            instruction="ldr x0, [x1]",
            memory_access=("R", 0x2000, 8, 0x100)
        ))
        
        output_path = tmp_path / "trace.log"
        tracer.save(output_path)
        
        content = output_path.read_text()
        assert "0x1000" in content
        assert "mov x0, x1" in content


class TestTracerPrintTrace:
    """Tests for Tracer print_trace."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        return emu
    
    def test_print_trace(self, mock_emulator):
        """Test print_trace."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000, instruction="mov x0, x1"))
        
        output = io.StringIO()
        tracer.print_trace(file=output)
        assert "0x" in output.getvalue()
    
    def test_print_trace_limit(self, mock_emulator):
        """Test print_trace with limit."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        for i in range(100):
            tracer._entries.append(TraceEntry(address=0x1000 + i * 4, instruction="nop"))
        
        output = io.StringIO()
        tracer.print_trace(limit=10, file=output)
        lines = output.getvalue().strip().split("\n")
        assert len(lines) == 10


class TestTracerFind:
    """Tests for Tracer find methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        return emu
    
    def test_find_addresses(self, mock_emulator):
        """Test find_addresses by pattern."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000, instruction="mov x0, x1"))
        tracer._entries.append(TraceEntry(address=0x1004, instruction="ldr x0, [x1]"))
        tracer._entries.append(TraceEntry(address=0x1008, instruction="mov x2, x3"))
        
        results = tracer.find_addresses("mov")
        assert len(results) == 2
    
    def test_find_addresses_case_insensitive(self, mock_emulator):
        """Test find_addresses is case insensitive."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(address=0x1000, instruction="MOV x0, x1"))
        
        results = tracer.find_addresses("mov")
        assert len(results) == 1
    
    def test_find_memory_access(self, mock_emulator):
        """Test find_memory_access."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        tracer._entries.append(TraceEntry(
            address=0x1000,
            memory_access=("R", 0x2000, 8, 0x100)
        ))
        tracer._entries.append(TraceEntry(
            address=0x1004,
            memory_access=("W", 0x3000, 8, 0x200)
        ))
        
        results = tracer.find_memory_access(0x2000)
        assert len(results) == 1
        assert results[0].address == 0x1000


class TestTracerProperties:
    """Tests for Tracer properties."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        return emu
    
    def test_entry_count(self, mock_emulator):
        """Test entry_count property."""
        from pyunidbg.debug.tracer import Tracer, TraceEntry
        tracer = Tracer(mock_emulator)
        assert tracer.entry_count == 0
        tracer._entries.append(TraceEntry(address=0x1000))
        assert tracer.entry_count == 1


class TestTracerContextManager:
    """Tests for Tracer context manager."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        return emu
    
    def test_context_manager_enter(self, mock_emulator):
        """Test context manager enter."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        with tracer as t:
            assert t == tracer
            assert tracer._enabled == True
    
    def test_context_manager_exit(self, mock_emulator):
        """Test context manager exit."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        with tracer:
            pass
        assert tracer._enabled == False
    
    def test_context_manager_exit_returns_false(self, mock_emulator):
        """Test context manager exit returns False."""
        from pyunidbg.debug.tracer import Tracer
        tracer = Tracer(mock_emulator)
        result = tracer.__exit__(None, None, None)
        assert result == False
