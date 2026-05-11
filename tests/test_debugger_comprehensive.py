"""
Comprehensive tests for debug/debugger.py module.

Tests cover:
- BreakpointType enum
- Breakpoint dataclass
- Debugger class
- debug_shell function
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock, call
from dataclasses import dataclass
from enum import Enum

from pyunidbg.debug.debugger import (
    BreakpointType, Breakpoint, Debugger, debug_shell
)


# =============================================================================
# BreakpointType Enum Tests
# =============================================================================

class TestBreakpointType:
    """Tests for BreakpointType enum."""
    
    def test_software_value(self):
        """Test SOFTWARE enum exists."""
        assert BreakpointType.SOFTWARE is not None
        assert isinstance(BreakpointType.SOFTWARE.value, int)
    
    def test_hardware_value(self):
        """Test HARDWARE enum exists."""
        assert BreakpointType.HARDWARE is not None
        assert isinstance(BreakpointType.HARDWARE.value, int)
    
    def test_conditional_value(self):
        """Test CONDITIONAL enum exists."""
        assert BreakpointType.CONDITIONAL is not None
        assert isinstance(BreakpointType.CONDITIONAL.value, int)
    
    def test_is_enum(self):
        """Test BreakpointType is an Enum."""
        assert issubclass(BreakpointType, Enum)
    
    def test_all_types_exist(self):
        """Test all expected breakpoint types exist."""
        expected = {"SOFTWARE", "HARDWARE", "CONDITIONAL"}
        actual = {t.name for t in BreakpointType}
        assert expected == actual
    
    def test_comparison(self):
        """Test enum comparison."""
        assert BreakpointType.SOFTWARE == BreakpointType.SOFTWARE
        assert BreakpointType.SOFTWARE != BreakpointType.HARDWARE
    
    def test_membership(self):
        """Test enum membership."""
        assert BreakpointType.SOFTWARE in BreakpointType
        assert BreakpointType.HARDWARE in BreakpointType


# =============================================================================
# Breakpoint Dataclass Tests
# =============================================================================

class TestBreakpoint:
    """Tests for Breakpoint dataclass."""
    
    def test_basic_creation(self):
        """Test basic breakpoint creation."""
        bp = Breakpoint(id=1, address=0x1000)
        assert bp.id == 1
        assert bp.address == 0x1000
    
    def test_default_values(self):
        """Test default values."""
        bp = Breakpoint(id=1, address=0x1000)
        assert bp.enabled is True
        assert bp.hit_count == 0
        assert bp.temporary is False
        assert bp.condition is None
        assert bp.type == BreakpointType.SOFTWARE
    
    def test_custom_values(self):
        """Test custom values."""
        condition_fn = lambda emu: True
        bp = Breakpoint(
            id=5,
            address=0x2000,
            type=BreakpointType.CONDITIONAL,
            enabled=False,
            hit_count=10,
            temporary=True,
            condition=condition_fn
        )
        assert bp.id == 5
        assert bp.address == 0x2000
        assert bp.type == BreakpointType.CONDITIONAL
        assert bp.enabled is False
        assert bp.hit_count == 10
        assert bp.temporary is True
        assert bp.condition is condition_fn
    
    def test_should_break_disabled(self):
        """Test should_break returns False when disabled."""
        bp = Breakpoint(id=1, address=0x1000, enabled=False)
        emu = MagicMock()
        assert bp.should_break(emu) is False
    
    def test_should_break_enabled_no_condition(self):
        """Test should_break returns True when enabled without condition."""
        bp = Breakpoint(id=1, address=0x1000, enabled=True)
        emu = MagicMock()
        assert bp.should_break(emu) is True
    
    def test_should_break_with_true_condition(self):
        """Test should_break with true condition."""
        bp = Breakpoint(
            id=1, 
            address=0x1000, 
            type=BreakpointType.CONDITIONAL,
            condition=lambda emu: True
        )
        emu = MagicMock()
        assert bp.should_break(emu) is True
    
    def test_should_break_with_false_condition(self):
        """Test should_break with false condition."""
        bp = Breakpoint(
            id=1, 
            address=0x1000, 
            type=BreakpointType.CONDITIONAL,
            condition=lambda emu: False
        )
        emu = MagicMock()
        assert bp.should_break(emu) is False
    
    def test_hardware_breakpoint(self):
        """Test hardware breakpoint type."""
        bp = Breakpoint(id=1, address=0x1000, type=BreakpointType.HARDWARE)
        assert bp.type == BreakpointType.HARDWARE
        emu = MagicMock()
        assert bp.should_break(emu) is True
    
    def test_is_dataclass(self):
        """Test Breakpoint is a dataclass."""
        bp = Breakpoint(id=1, address=0x1000)
        # Dataclasses have __dataclass_fields__
        assert hasattr(bp, '__dataclass_fields__')


# =============================================================================
# Debugger Class Tests
# =============================================================================

class TestDebuggerInit:
    """Tests for Debugger initialization."""
    
    def test_init_sets_emulator(self):
        """Test initialization stores emulator."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        assert dbg._emulator is emu
    
    def test_init_creates_empty_breakpoints(self):
        """Test initialization creates empty breakpoints dict."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        assert dbg._breakpoints == {}
    
    def test_init_not_paused(self):
        """Test initialization not paused."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        assert dbg._paused is False
    
    def test_init_step_mode_off(self):
        """Test initialization step mode off."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        assert dbg._step_mode is False
    
    def test_init_breakpoint_counter(self):
        """Test initialization sets breakpoint counter."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        assert dbg._breakpoint_counter == 0


class TestDebuggerBreakpoints:
    """Tests for Debugger breakpoint management."""
    
    def test_add_breakpoint(self):
        """Test adding a breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp = dbg.add_breakpoint(0x1000)
        
        assert bp.id == 1
        assert 0x1000 in dbg._breakpoints
        assert dbg._breakpoints[0x1000].id == 1
        assert dbg._breakpoints[0x1000].address == 0x1000
    
    def test_add_breakpoint_increments_id(self):
        """Test adding breakpoints increments ID."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp1 = dbg.add_breakpoint(0x1000)
        bp2 = dbg.add_breakpoint(0x2000)
        
        assert bp1.id == 1
        assert bp2.id == 2
    
    def test_add_breakpoint_with_condition(self):
        """Test adding breakpoint with condition."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        condition_fn = lambda e: e.cpu.x0 > 5
        bp = dbg.add_breakpoint(0x1000, condition=condition_fn)
        
        assert dbg._breakpoints[0x1000].condition is condition_fn
    
    def test_add_temporary_breakpoint(self):
        """Test adding temporary breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp = dbg.add_breakpoint(0x1000, temporary=True)
        
        assert dbg._breakpoints[0x1000].temporary is True
    
    def test_add_duplicate_address(self):
        """Test adding breakpoint at same address overwrites."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp1 = dbg.add_breakpoint(0x1000)
        bp2 = dbg.add_breakpoint(0x1000)
        
        # Second overwrites first
        assert bp2.id == 2
        assert dbg._breakpoints[0x1000].id == 2
    
    def test_remove_breakpoint_by_id(self):
        """Test removing breakpoint by ID."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp = dbg.add_breakpoint(0x1000)
        result = dbg.remove_breakpoint(bp.id)
        
        assert result is True
        assert 0x1000 not in dbg._breakpoints
    
    def test_remove_nonexistent_breakpoint(self):
        """Test removing nonexistent breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        result = dbg.remove_breakpoint(999)
        
        assert result is False
    
    def test_enable_breakpoint(self):
        """Test enabling a breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp = dbg.add_breakpoint(0x1000)
        dbg._breakpoints[0x1000].enabled = False
        
        result = dbg.enable_breakpoint(bp.id)
        
        assert result is True
        assert dbg._breakpoints[0x1000].enabled is True
    
    def test_enable_nonexistent_breakpoint(self):
        """Test enabling nonexistent breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        result = dbg.enable_breakpoint(999)
        
        assert result is False
    
    def test_disable_breakpoint(self):
        """Test disabling a breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp = dbg.add_breakpoint(0x1000)
        
        result = dbg.disable_breakpoint(bp.id)
        
        assert result is True
        assert dbg._breakpoints[0x1000].enabled is False
    
    def test_disable_nonexistent_breakpoint(self):
        """Test disabling nonexistent breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        result = dbg.disable_breakpoint(999)
        
        assert result is False
    
    def test_list_breakpoints_empty(self):
        """Test listing breakpoints when empty."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bps = dbg.list_breakpoints()
        
        assert bps == []
    
    def test_list_breakpoints(self):
        """Test listing breakpoints."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        dbg.add_breakpoint(0x1000)
        dbg.add_breakpoint(0x2000)
        
        bps = dbg.list_breakpoints()
        
        assert len(bps) == 2
        assert all(isinstance(bp, Breakpoint) for bp in bps)


class TestDebuggerStepOperations:
    """Tests for Debugger step operations."""
    
    def test_step_into(self):
        """Test step into."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        dbg.step_into()
        
        assert dbg._step_mode is True
        emu.step.assert_called_once_with(1)
    
    def test_step_over_non_call(self):
        """Test step over non-call instruction."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble.return_value = [(0x1000, "mov", "x0, x1")]
        
        dbg = Debugger(emu)
        
        dbg.step_over()
        
        # Should call step since not a call instruction
        emu.step.assert_called()
    
    def test_step_over_call(self):
        """Test step over call instruction."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble.return_value = [(0x1000, "bl", "0x2000")]
        
        dbg = Debugger(emu)
        
        dbg.step_over()
        
        # Should set breakpoint at next instruction
        assert 0x1004 in dbg._breakpoints
        assert dbg._breakpoints[0x1004].temporary is True
    
    def test_step_over_blr(self):
        """Test step over blr instruction."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble.return_value = [(0x1000, "blr", "x30")]
        
        dbg = Debugger(emu)
        
        dbg.step_over()
        
        assert 0x1004 in dbg._breakpoints
    
    def test_step_out(self):
        """Test step out."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.cpu.lr = 0x3000
        
        dbg = Debugger(emu)
        
        dbg.step_out()
        
        # Should set breakpoint at LR
        assert 0x3000 in dbg._breakpoints
        assert dbg._breakpoints[0x3000].temporary is True
    
    def test_continue_execution(self):
        """Test continue execution."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        
        dbg = Debugger(emu)
        
        dbg.continue_execution()
        
        assert dbg._paused is False
        emu.run.assert_called_once()


class TestDebuggerDisplay:
    """Tests for Debugger display operations."""
    
    def test_show_registers(self, capsys):
        """Test showing registers."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.__str__ = MagicMock(return_value="Registers: X0=0")
        
        dbg = Debugger(emu)
        dbg.show_registers()
        
        # Should print CPU state
        captured = capsys.readouterr()
        # Just check it called print
    
    def test_show_memory(self, capsys):
        """Test showing memory."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.hexdump.return_value = "00001000: 00 01 02 03"
        
        dbg = Debugger(emu)
        dbg.show_memory(0x1000, 64)
        
        emu.hexdump.assert_called_once_with(0x1000, 64)
    
    def test_show_disassembly_default_address(self, capsys):
        """Test showing disassembly at current PC."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble_at.return_value = "0x1000: mov x0, x1"
        
        dbg = Debugger(emu)
        dbg.show_disassembly()
        
        emu.disassemble_at.assert_called_once_with(0x1000, 10)
    
    def test_show_disassembly_specific_address(self, capsys):
        """Test showing disassembly at specific address."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.disassemble_at.return_value = "0x2000: mov x0, x1"
        
        dbg = Debugger(emu)
        dbg.show_disassembly(0x2000, 5)
        
        emu.disassemble_at.assert_called_once_with(0x2000, 5)
    
    def test_show_stack(self, capsys):
        """Test showing stack."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.sp = 0x7fff0000
        emu.pointer_size = 8
        emu.memory.read_ptr.side_effect = [0x100, 0x200, 0x300, 0x400, 
                                           0x500, 0x600, 0x700, 0x800]
        
        dbg = Debugger(emu)
        dbg.show_stack(8)
        
        captured = capsys.readouterr()
        assert "Stack" in captured.out


class TestDebuggerMemoryAccess:
    """Tests for Debugger memory access."""
    
    def test_read_memory(self):
        """Test reading memory."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.memory.read.return_value = b'\x01\x02\x03\x04'
        
        dbg = Debugger(emu)
        result = dbg.read_memory(0x1000, 4)
        
        assert result == b'\x01\x02\x03\x04'
        emu.memory.read.assert_called_once_with(0x1000, 4)
    
    def test_write_memory(self):
        """Test writing memory."""
        emu = MagicMock()
        emu._uc = MagicMock()
        
        dbg = Debugger(emu)
        dbg.write_memory(0x1000, b'\x01\x02\x03\x04')
        
        emu.memory.write.assert_called_once_with(0x1000, b'\x01\x02\x03\x04')


class TestDebuggerRegisterAccess:
    """Tests for Debugger register access."""
    
    def test_get_register(self):
        """Test getting register."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.x0 = 0x12345678
        
        dbg = Debugger(emu)
        result = dbg.get_register("X0")
        
        assert result == 0x12345678
    
    def test_get_register_lowercase(self):
        """Test getting register with lowercase name."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.sp = 0x7fff0000
        
        dbg = Debugger(emu)
        result = dbg.get_register("sp")
        
        assert result == 0x7fff0000
    
    def test_get_nonexistent_register(self):
        """Test getting nonexistent register."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.nonexistent = MagicMock(side_effect=AttributeError)
        
        dbg = Debugger(emu)
        result = dbg.get_register("nonexistent")
        # Returns None for missing registers
    
    def test_set_register(self):
        """Test setting register."""
        emu = MagicMock()
        emu._uc = MagicMock()
        
        dbg = Debugger(emu)
        dbg.set_register("X0", 0x12345678)
        
        # Check that setattr was called on cpu
        assert emu.cpu.x0 == 0x12345678


class TestDebuggerProperties:
    """Tests for Debugger properties."""
    
    def test_is_paused_true(self):
        """Test is_paused property when paused."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        dbg._paused = True
        
        assert dbg.is_paused is True
    
    def test_is_paused_false(self):
        """Test is_paused property when not paused."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        dbg._paused = False
        
        assert dbg.is_paused is False


class TestDebuggerCodeHook:
    """Tests for Debugger code hook."""
    
    def test_code_hook_no_breakpoint(self):
        """Test code hook without breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        # Call code hook directly
        result = dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        # Should not pause
        assert dbg._paused is False
    
    def test_code_hook_at_breakpoint(self):
        """Test code hook at breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000  # Set actual integer value
        emu.cpu.sp = 0x7fff0000
        emu.cpu.lr = 0x2000
        emu.disassemble_at.return_value = "0x1000: mov x0, x1"
        
        dbg = Debugger(emu)
        dbg.add_breakpoint(0x1000)
        
        # Call code hook at breakpoint
        dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        # Should pause
        assert dbg._paused is True
    
    def test_code_hook_disabled_breakpoint(self):
        """Test code hook at disabled breakpoint."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        bp = dbg.add_breakpoint(0x1000)
        dbg.disable_breakpoint(bp.id)
        
        # Call code hook
        dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        # Should not pause (disabled breakpoint)
        assert dbg._paused is False
    
    def test_code_hook_increments_hit_count(self):
        """Test code hook increments hit count."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.cpu.sp = 0x7fff0000
        emu.cpu.lr = 0x2000
        emu.disassemble_at.return_value = "0x1000: mov x0, x1"
        
        dbg = Debugger(emu)
        dbg.add_breakpoint(0x1000)
        
        dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        assert dbg._breakpoints[0x1000].hit_count == 1
    
    def test_code_hook_step_mode(self):
        """Test code hook in step mode."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.cpu.sp = 0x7fff0000
        emu.cpu.lr = 0x2000
        emu.disassemble_at.return_value = "0x1000: mov x0, x1"
        
        dbg = Debugger(emu)
        dbg._step_mode = True
        
        dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        assert dbg._paused is True


# =============================================================================
# Debug Shell Tests
# =============================================================================

class TestDebugShell:
    """Tests for debug_shell function."""
    
    def test_debug_shell_has_docstring(self):
        """Test debug_shell has documentation."""
        assert debug_shell.__doc__ is not None
        assert "break" in debug_shell.__doc__
        assert "continue" in debug_shell.__doc__
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_quit(self, mock_print, mock_input):
        """Test debug shell quit command."""
        mock_input.side_effect = ['quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
        
        # Should have printed Bye!
        calls = [str(c) for c in mock_print.call_args_list]
        assert any('Bye!' in str(c) for c in calls)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_exit(self, mock_print, mock_input):
        """Test debug shell exit command."""
        mock_input.side_effect = ['exit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_q(self, mock_print, mock_input):
        """Test debug shell q command."""
        mock_input.side_effect = ['q']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_eof(self, mock_print, mock_input):
        """Test debug shell EOF handling."""
        mock_input.side_effect = EOFError()
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_keyboard_interrupt(self, mock_print, mock_input):
        """Test debug shell keyboard interrupt handling."""
        mock_input.side_effect = KeyboardInterrupt()
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_empty_command(self, mock_print, mock_input):
        """Test debug shell with empty command."""
        mock_input.side_effect = ['', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_break_command(self, mock_print, mock_input):
        """Test debug shell break command."""
        mock_input.side_effect = ['break 0x1000', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_break_b(self, mock_print, mock_input):
        """Test debug shell b command."""
        mock_input.side_effect = ['b 0x1000', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_break_no_address(self, mock_print, mock_input):
        """Test debug shell break without address."""
        mock_input.side_effect = ['break', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
        
        # Should print usage
        calls = [str(c) for c in mock_print.call_args_list]
        assert any('Usage' in str(c) for c in calls)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_delete_command(self, mock_print, mock_input):
        """Test debug shell delete command."""
        mock_input.side_effect = ['delete 1', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_delete_no_id(self, mock_print, mock_input):
        """Test debug shell delete without id."""
        mock_input.side_effect = ['delete', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_breaklist(self, mock_print, mock_input):
        """Test debug shell breaklist command."""
        mock_input.side_effect = ['bl', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_step_command(self, mock_print, mock_input):
        """Test debug shell step command."""
        mock_input.side_effect = ['step', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_next_command(self, mock_print, mock_input):
        """Test debug shell next command."""
        mock_input.side_effect = ['next', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble.return_value = []
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_continue_command(self, mock_print, mock_input):
        """Test debug shell continue command."""
        mock_input.side_effect = ['c', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_regs_command(self, mock_print, mock_input):
        """Test debug shell regs command."""
        mock_input.side_effect = ['regs', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_examine_command(self, mock_print, mock_input):
        """Test debug shell examine command."""
        mock_input.side_effect = ['x 0x1000', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.hexdump.return_value = "hexdump output"
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_examine_with_size(self, mock_print, mock_input):
        """Test debug shell examine with size."""
        mock_input.side_effect = ['x 0x1000 0x100', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.hexdump.return_value = "hexdump output"
        
        debug_shell(emu)
        
        emu.hexdump.assert_called()
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_examine_no_address(self, mock_print, mock_input):
        """Test debug shell examine without address."""
        mock_input.side_effect = ['x', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_disas_command(self, mock_print, mock_input):
        """Test debug shell disas command."""
        mock_input.side_effect = ['disas', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble_at.return_value = "disassembly"
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_disas_with_address(self, mock_print, mock_input):
        """Test debug shell disas with address."""
        mock_input.side_effect = ['disas 0x2000', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.disassemble_at.return_value = "disassembly"
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_stack_command(self, mock_print, mock_input):
        """Test debug shell stack command."""
        mock_input.side_effect = ['stack', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.sp = 0x7fff0000
        emu.pointer_size = 8
        emu.memory.read_ptr.return_value = 0
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_help_command(self, mock_print, mock_input):
        """Test debug shell help command."""
        mock_input.side_effect = ['help', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_unknown_command(self, mock_print, mock_input):
        """Test debug shell unknown command."""
        mock_input.side_effect = ['foobar', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
        
        calls = [str(c) for c in mock_print.call_args_list]
        assert any('Unknown command' in str(c) for c in calls)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_error_handling(self, mock_print, mock_input):
        """Test debug shell error handling."""
        mock_input.side_effect = ['x invalid', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        
        debug_shell(emu)
        
        # Should handle error gracefully
        calls = [str(c) for c in mock_print.call_args_list]
        assert any('Error' in str(c) for c in calls)
    
    @patch('builtins.input')
    @patch('builtins.print')
    def test_debug_shell_finish_command(self, mock_print, mock_input):
        """Test debug shell finish command."""
        mock_input.side_effect = ['finish', 'quit']
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.cpu.lr = 0x2000
        
        debug_shell(emu)


# =============================================================================
# Edge Cases and Integration Tests
# =============================================================================

class TestDebuggerEdgeCases:
    """Edge case tests for Debugger."""
    
    def test_multiple_breakpoints_same_address(self):
        """Test adding multiple breakpoints at same address."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp1 = dbg.add_breakpoint(0x1000)
        bp2 = dbg.add_breakpoint(0x1000)
        
        # Second overwrites first
        assert bp1.id != bp2.id
        assert len(dbg._breakpoints) == 1
        assert dbg._breakpoints[0x1000].id == bp2.id
    
    def test_temporary_breakpoint_removal(self):
        """Test that temporary breakpoints are removed after hit."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.cpu.sp = 0x7fff0000
        emu.cpu.lr = 0x2000
        emu.disassemble_at.return_value = "0x1000: mov x0, x1"
        
        dbg = Debugger(emu)
        dbg.add_breakpoint(0x1000, temporary=True)
        
        # Simulate code hook hitting the breakpoint
        dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        # Temporary breakpoint should be removed
        assert 0x1000 not in dbg._breakpoints
    
    def test_step_over_with_empty_disassembly(self):
        """Test step over when disassembly fails."""
        emu = MagicMock()
        emu._uc = MagicMock()
        emu.cpu.pc = 0x1000
        emu.disassemble.return_value = []
        
        dbg = Debugger(emu)
        dbg.step_over()
        
        # Should fall back to step into
        emu.step.assert_called()
    
    def test_breakpoint_condition_returning_false(self):
        """Test breakpoint condition that returns False."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        dbg.add_breakpoint(0x1000, condition=lambda e: False)
        
        # Hook shouldn't trigger pause
        dbg._code_hook(emu._uc, 0x1000, 4, dbg)
        
        assert dbg._paused is False
    
    def test_large_address_breakpoint(self):
        """Test breakpoint at large address."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        large_addr = 0xFFFF_FFFF_FFFF_0000
        bp = dbg.add_breakpoint(large_addr)
        
        assert large_addr in dbg._breakpoints
    
    def test_zero_address_breakpoint(self):
        """Test breakpoint at address 0."""
        emu = MagicMock()
        emu._uc = MagicMock()
        dbg = Debugger(emu)
        
        bp = dbg.add_breakpoint(0)
        
        assert 0 in dbg._breakpoints
