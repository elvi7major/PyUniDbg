"""
Tests for hardware_breakpoints.py - 100% coverage target.

Tests cover:
- WatchType, WatchSize, HWBPStatus, DebugReg enums
- Watchpoint dataclass
- WatchpointHit dataclass
- HardwareBreakpoint dataclass
- HardwareBreakpointManager class
- WatchpointIntegration class
- Factory function
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from pyunidbg.core.hardware_breakpoints import (
    # Enums
    WatchType,
    WatchSize,
    HWBPStatus,
    DebugReg,
    
    # Data structures
    Watchpoint,
    WatchpointHit,
    HardwareBreakpoint,
    
    # Manager
    HardwareBreakpointManager,
    
    # Integration
    WatchpointIntegration,
    
    # Factory
    create_hardware_breakpoint_manager,
)


# ==================== Enum Tests ====================

class TestWatchType:
    """Tests for WatchType enum."""
    
    def test_none_value(self):
        """Test NONE type."""
        assert WatchType.NONE == 0
    
    def test_execute_value(self):
        """Test EXECUTE type."""
        assert WatchType.EXECUTE == 1
    
    def test_write_value(self):
        """Test WRITE type."""
        assert WatchType.WRITE == 2
    
    def test_read_value(self):
        """Test READ type."""
        assert WatchType.READ == 3
    
    def test_access_value(self):
        """Test ACCESS type."""
        assert WatchType.ACCESS == 4


class TestWatchSize:
    """Tests for WatchSize enum."""
    
    def test_byte_value(self):
        """Test BYTE size."""
        assert WatchSize.BYTE == 1
    
    def test_word_value(self):
        """Test WORD size."""
        assert WatchSize.WORD == 2
    
    def test_dword_value(self):
        """Test DWORD size."""
        assert WatchSize.DWORD == 4
    
    def test_qword_value(self):
        """Test QWORD size."""
        assert WatchSize.QWORD == 8


class TestHWBPStatus:
    """Tests for HWBPStatus flags."""
    
    def test_active_flag(self):
        """Test ACTIVE flag."""
        assert HWBPStatus.ACTIVE == 0x01
    
    def test_local_flag(self):
        """Test LOCAL flag."""
        assert HWBPStatus.LOCAL == 0x02
    
    def test_global_flag(self):
        """Test GLOBAL flag."""
        assert HWBPStatus.GLOBAL == 0x04
    
    def test_triggered_flag(self):
        """Test TRIGGERED flag."""
        assert HWBPStatus.TRIGGERED == 0x08
    
    def test_temporary_flag(self):
        """Test TEMPORARY flag."""
        assert HWBPStatus.TEMPORARY == 0x10
    
    def test_flag_combination(self):
        """Test combining flags."""
        combined = HWBPStatus.ACTIVE | HWBPStatus.TEMPORARY
        assert combined & HWBPStatus.ACTIVE
        assert combined & HWBPStatus.TEMPORARY


class TestDebugReg:
    """Tests for DebugReg enum."""
    
    def test_dr0(self):
        """Test DR0."""
        assert DebugReg.DR0 == 0
    
    def test_dr1(self):
        """Test DR1."""
        assert DebugReg.DR1 == 1
    
    def test_dr2(self):
        """Test DR2."""
        assert DebugReg.DR2 == 2
    
    def test_dr3(self):
        """Test DR3."""
        assert DebugReg.DR3 == 3


# ==================== Watchpoint Tests ====================

class TestWatchpoint:
    """Tests for Watchpoint dataclass."""
    
    def test_basic_creation(self):
        """Test basic watchpoint creation."""
        wp = Watchpoint(id=1, address=0x1000)
        assert wp.id == 1
        assert wp.address == 0x1000
        assert wp.size == WatchSize.DWORD
        assert wp.watch_type == WatchType.ACCESS
    
    def test_end_address(self):
        """Test end_address property."""
        wp = Watchpoint(id=1, address=0x1000, size=WatchSize.QWORD)
        assert wp.end_address == 0x1008
    
    def test_is_execution(self):
        """Test is_execution property."""
        wp1 = Watchpoint(id=1, address=0x1000, watch_type=WatchType.EXECUTE)
        wp2 = Watchpoint(id=2, address=0x2000, watch_type=WatchType.ACCESS)
        assert wp1.is_execution is True
        assert wp2.is_execution is False
    
    def test_watches_reads(self):
        """Test watches_reads property."""
        wp_read = Watchpoint(id=1, address=0x1000, watch_type=WatchType.READ)
        wp_write = Watchpoint(id=2, address=0x2000, watch_type=WatchType.WRITE)
        wp_access = Watchpoint(id=3, address=0x3000, watch_type=WatchType.ACCESS)
        
        assert wp_read.watches_reads is True
        assert wp_write.watches_reads is False
        assert wp_access.watches_reads is True
    
    def test_watches_writes(self):
        """Test watches_writes property."""
        wp_read = Watchpoint(id=1, address=0x1000, watch_type=WatchType.READ)
        wp_write = Watchpoint(id=2, address=0x2000, watch_type=WatchType.WRITE)
        wp_access = Watchpoint(id=3, address=0x3000, watch_type=WatchType.ACCESS)
        
        assert wp_read.watches_writes is False
        assert wp_write.watches_writes is True
        assert wp_access.watches_writes is True
    
    def test_is_temporary(self):
        """Test is_temporary property."""
        wp1 = Watchpoint(id=1, address=0x1000, status=HWBPStatus.ACTIVE)
        wp2 = Watchpoint(id=2, address=0x2000, status=HWBPStatus.ACTIVE | HWBPStatus.TEMPORARY)
        
        assert wp1.is_temporary is False
        assert wp2.is_temporary is True
    
    def test_overlaps(self):
        """Test overlaps method."""
        wp = Watchpoint(id=1, address=0x1000, size=WatchSize.DWORD)  # 0x1000-0x1004
        
        assert wp.overlaps(0x1000, 1) is True   # Start
        assert wp.overlaps(0x1003, 1) is True   # End
        assert wp.overlaps(0x0FFC, 8) is True   # Partial overlap start
        assert wp.overlaps(0x1002, 8) is True   # Partial overlap end
        assert wp.overlaps(0x0FFF, 1) is False  # Just before
        assert wp.overlaps(0x1004, 1) is False  # Just after
    
    def test_matches_access_disabled(self):
        """Test matches_access returns False when disabled."""
        wp = Watchpoint(id=1, address=0x1000, enabled=False)
        assert wp.matches_access(0x1000, 4, True) is False
    
    def test_matches_access_no_overlap(self):
        """Test matches_access returns False for non-overlapping access."""
        wp = Watchpoint(id=1, address=0x1000)
        assert wp.matches_access(0x2000, 4, True) is False
    
    def test_matches_access_wrong_type(self):
        """Test matches_access returns False for wrong access type."""
        wp_read = Watchpoint(id=1, address=0x1000, watch_type=WatchType.READ)
        wp_write = Watchpoint(id=2, address=0x1000, watch_type=WatchType.WRITE)
        
        assert wp_read.matches_access(0x1000, 4, is_write=True) is False  # Write on read-only
        assert wp_write.matches_access(0x1000, 4, is_write=False) is False  # Read on write-only
    
    def test_matches_access_success(self):
        """Test matches_access returns True for matching access."""
        wp = Watchpoint(id=1, address=0x1000, watch_type=WatchType.ACCESS)
        assert wp.matches_access(0x1000, 4, True) is True
        assert wp.matches_access(0x1000, 4, False) is True
    
    def test_check_condition_no_condition(self):
        """Test check_condition with no condition."""
        wp = Watchpoint(id=1, address=0x1000)
        assert wp.check_condition({}) is True
    
    def test_check_condition_true(self):
        """Test check_condition when condition returns True."""
        wp = Watchpoint(id=1, address=0x1000, condition=lambda a, s, w, c: True)
        assert wp.check_condition({}) is True
    
    def test_check_condition_false(self):
        """Test check_condition when condition returns False."""
        wp = Watchpoint(id=1, address=0x1000, condition=lambda a, s, w, c: False)
        assert wp.check_condition({}) is False
    
    def test_check_condition_exception(self):
        """Test check_condition when condition raises exception."""
        def bad_condition(a, s, w, c):
            raise ValueError("Test error")
        
        wp = Watchpoint(id=1, address=0x1000, condition=bad_condition)
        assert wp.check_condition({}) is False  # Should return False on error
    
    def test_str(self):
        """Test string representation."""
        wp = Watchpoint(id=1, address=0x1000, slot=0, name="test_wp")
        s = str(wp)
        assert "Watchpoint[1]" in s
        assert "test_wp" in s
        assert "0x1000" in s
        assert "DR0" in s
    
    def test_str_unassigned_slot(self):
        """Test string with unassigned slot."""
        wp = Watchpoint(id=1, address=0x1000, slot=-1)
        s = str(wp)
        assert "unassigned" in s


# ==================== WatchpointHit Tests ====================

class TestWatchpointHit:
    """Tests for WatchpointHit dataclass."""
    
    def test_basic_creation(self):
        """Test basic creation."""
        wp = Watchpoint(id=1, address=0x1000)
        hit = WatchpointHit(
            watchpoint=wp,
            access_address=0x1000,
            access_size=4,
            is_write=True
        )
        assert hit.watchpoint == wp
        assert hit.access_address == 0x1000
        assert hit.access_size == 4
        assert hit.is_write is True
    
    def test_with_values(self):
        """Test creation with old/new values."""
        wp = Watchpoint(id=1, address=0x1000)
        hit = WatchpointHit(
            watchpoint=wp,
            access_address=0x1000,
            access_size=4,
            is_write=True,
            old_value=b'\x00\x00\x00\x00',
            new_value=b'\x01\x00\x00\x00',
            pc=0x400100
        )
        assert hit.old_value == b'\x00\x00\x00\x00'
        assert hit.new_value == b'\x01\x00\x00\x00'
        assert hit.pc == 0x400100
    
    def test_str_write(self):
        """Test string representation for write."""
        wp = Watchpoint(id=1, address=0x1000)
        hit = WatchpointHit(
            watchpoint=wp,
            access_address=0x1000,
            access_size=4,
            is_write=True,
            pc=0x400100
        )
        s = str(hit)
        assert "WRITE" in s
        assert "0x1000" in s
    
    def test_str_read(self):
        """Test string representation for read."""
        wp = Watchpoint(id=1, address=0x1000)
        hit = WatchpointHit(
            watchpoint=wp,
            access_address=0x1000,
            access_size=4,
            is_write=False
        )
        s = str(hit)
        assert "READ" in s


# ==================== HardwareBreakpoint Tests ====================

class TestHardwareBreakpoint:
    """Tests for HardwareBreakpoint dataclass."""
    
    def test_basic_creation(self):
        """Test basic creation."""
        bp = HardwareBreakpoint(id=1, address=0x1000)
        assert bp.id == 1
        assert bp.address == 0x1000
        assert bp.enabled is True
        assert bp.hit_count == 0
    
    def test_should_break_disabled(self):
        """Test should_break returns False when disabled."""
        bp = HardwareBreakpoint(id=1, address=0x1000, enabled=False)
        emu = MagicMock()
        assert bp.should_break(emu) is False
    
    def test_should_break_enabled(self):
        """Test should_break returns True when enabled."""
        bp = HardwareBreakpoint(id=1, address=0x1000, enabled=True)
        emu = MagicMock()
        assert bp.should_break(emu) is True
    
    def test_should_break_condition_true(self):
        """Test should_break with condition returning True."""
        bp = HardwareBreakpoint(id=1, address=0x1000, condition=lambda e: True)
        emu = MagicMock()
        assert bp.should_break(emu) is True
    
    def test_should_break_condition_false(self):
        """Test should_break with condition returning False."""
        bp = HardwareBreakpoint(id=1, address=0x1000, condition=lambda e: False)
        emu = MagicMock()
        assert bp.should_break(emu) is False
    
    def test_str(self):
        """Test string representation."""
        bp = HardwareBreakpoint(id=1, address=0x1000, slot=0, name="test_bp")
        s = str(bp)
        assert "HWBreakpoint[1]" in s
        assert "test_bp" in s
        assert "0x1000" in s
    
    def test_str_temporary(self):
        """Test string with temporary flag."""
        bp = HardwareBreakpoint(id=1, address=0x1000, temporary=True)
        s = str(bp)
        assert "(temp)" in s
    
    def test_str_unassigned_slot(self):
        """Test string with unassigned slot."""
        bp = HardwareBreakpoint(id=1, address=0x1000, slot=-1)
        s = str(bp)
        assert "unassigned" in s


# ==================== HardwareBreakpointManager Tests ====================

class TestHardwareBreakpointManagerInit:
    """Tests for HardwareBreakpointManager initialization."""
    
    def test_default_init(self):
        """Test default initialization."""
        mgr = HardwareBreakpointManager()
        assert mgr._max_slots == 4
        assert mgr.available_slots == 4
        assert mgr.used_slots == 0
    
    def test_custom_slots(self):
        """Test initialization with custom slot count."""
        mgr = HardwareBreakpointManager(max_slots=8)
        assert mgr._max_slots == 8
        assert mgr.available_slots == 8
    
    def test_with_emulator(self):
        """Test initialization with emulator."""
        emu = MagicMock()
        mgr = HardwareBreakpointManager(emulator=emu)
        assert mgr._emulator == emu


class TestHardwareBreakpointManagerSlots:
    """Tests for slot management."""
    
    def test_get_slot_info_empty(self):
        """Test get_slot_info with no breakpoints."""
        mgr = HardwareBreakpointManager()
        info = mgr.get_slot_info()
        assert len(info) == 4
        assert all(desc is None for _, desc in info)
    
    def test_get_slot_info_with_watchpoint(self):
        """Test get_slot_info with watchpoint."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000)
        info = mgr.get_slot_info()
        assert info[0][1] is not None
        assert "Watchpoint" in info[0][1]
    
    def test_get_slot_info_with_hwbp(self):
        """Test get_slot_info with hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(0x1000)
        info = mgr.get_slot_info()
        assert info[0][1] is not None
        assert "HWBreakpoint" in info[0][1]
    
    def test_allocate_all_slots(self):
        """Test allocating all slots."""
        mgr = HardwareBreakpointManager(max_slots=2)
        wp1 = mgr.add_watchpoint(0x1000)
        wp2 = mgr.add_watchpoint(0x2000)
        
        assert wp1 is not None
        assert wp2 is not None
        assert mgr.available_slots == 0
    
    def test_no_slots_available(self):
        """Test when no slots available."""
        mgr = HardwareBreakpointManager(max_slots=1)
        wp1 = mgr.add_watchpoint(0x1000)
        wp2 = mgr.add_watchpoint(0x2000)  # Should fail
        
        assert wp1 is not None
        assert wp2 is None


class TestHardwareBreakpointManagerHWBP:
    """Tests for hardware breakpoint management."""
    
    def test_add_hardware_breakpoint(self):
        """Test adding hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(0x1000)
        
        assert bp is not None
        assert bp.id == 1
        assert bp.address == 0x1000
        assert bp.slot >= 0
    
    def test_add_hardware_breakpoint_with_options(self):
        """Test adding hardware breakpoint with options."""
        callback = MagicMock()
        condition = MagicMock(return_value=True)
        
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(
            0x1000,
            callback=callback,
            condition=condition,
            temporary=True,
            name="test"
        )
        
        assert bp.callback == callback
        assert bp.condition == condition
        assert bp.temporary is True
        assert bp.name == "test"
    
    def test_add_duplicate_hwbp(self):
        """Test adding duplicate hardware breakpoint returns existing."""
        mgr = HardwareBreakpointManager()
        bp1 = mgr.add_hardware_breakpoint(0x1000)
        bp2 = mgr.add_hardware_breakpoint(0x1000)
        
        assert bp1 is bp2
    
    def test_remove_hardware_breakpoint(self):
        """Test removing hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(0x1000)
        
        result = mgr.remove_hardware_breakpoint(bp.id)
        assert result is True
        assert mgr.get_hardware_breakpoint(bp.id) is None
    
    def test_remove_nonexistent_hwbp(self):
        """Test removing non-existent hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        result = mgr.remove_hardware_breakpoint(999)
        assert result is False
    
    def test_remove_hardware_breakpoint_at(self):
        """Test removing hardware breakpoint by address."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        
        result = mgr.remove_hardware_breakpoint_at(0x1000)
        assert result is True
    
    def test_remove_hardware_breakpoint_at_nonexistent(self):
        """Test removing non-existent hardware breakpoint by address."""
        mgr = HardwareBreakpointManager()
        result = mgr.remove_hardware_breakpoint_at(0x1000)
        assert result is False
    
    def test_enable_disable_hwbp(self):
        """Test enabling and disabling hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(0x1000)
        
        assert bp.enabled is True
        
        mgr.disable_hardware_breakpoint(bp.id)
        assert bp.enabled is False
        
        mgr.enable_hardware_breakpoint(bp.id)
        assert bp.enabled is True
    
    def test_enable_nonexistent_hwbp(self):
        """Test enabling non-existent hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        result = mgr.enable_hardware_breakpoint(999)
        assert result is False
    
    def test_disable_nonexistent_hwbp(self):
        """Test disabling non-existent hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        result = mgr.disable_hardware_breakpoint(999)
        assert result is False
    
    def test_check_hardware_breakpoint_no_match(self):
        """Test checking hardware breakpoint at wrong address."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        
        emu = MagicMock()
        result = mgr.check_hardware_breakpoint(0x2000, emu)
        assert result is None
    
    def test_check_hardware_breakpoint_match(self):
        """Test checking hardware breakpoint at correct address."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        
        emu = MagicMock()
        result = mgr.check_hardware_breakpoint(0x1000, emu)
        assert result is not None
        assert result.hit_count == 1
    
    def test_check_hardware_breakpoint_disabled(self):
        """Test checking disabled hardware breakpoint."""
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(0x1000)
        mgr.disable_hardware_breakpoint(bp.id)
        
        emu = MagicMock()
        result = mgr.check_hardware_breakpoint(0x1000, emu)
        assert result is None
    
    def test_check_hardware_breakpoint_with_callback(self):
        """Test hardware breakpoint with callback."""
        callback = MagicMock()
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000, callback=callback)
        
        emu = MagicMock()
        mgr.check_hardware_breakpoint(0x1000, emu)
        
        callback.assert_called_once_with(emu, 0x1000)
    
    def test_check_hardware_breakpoint_callback_exception(self):
        """Test hardware breakpoint with callback that raises exception."""
        def bad_callback(emu, addr):
            raise ValueError("Test error")
        
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000, callback=bad_callback)
        
        emu = MagicMock()
        # Should not raise, just log
        result = mgr.check_hardware_breakpoint(0x1000, emu)
        assert result is not None
    
    def test_check_hardware_breakpoint_temporary(self):
        """Test temporary hardware breakpoint is removed after hit."""
        mgr = HardwareBreakpointManager()
        bp = mgr.add_hardware_breakpoint(0x1000, temporary=True)
        bp_id = bp.id
        
        emu = MagicMock()
        mgr.check_hardware_breakpoint(0x1000, emu)
        
        assert mgr.get_hardware_breakpoint(bp_id) is None
    
    def test_list_hardware_breakpoints(self):
        """Test listing hardware breakpoints."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        mgr.add_hardware_breakpoint(0x2000)
        
        bps = mgr.list_hardware_breakpoints()
        assert len(bps) == 2


class TestHardwareBreakpointManagerWatchpoints:
    """Tests for watchpoint management."""
    
    def test_add_watchpoint(self):
        """Test adding watchpoint."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000)
        
        assert wp is not None
        assert wp.id == 1
        assert wp.address == 0x1000
    
    def test_add_watchpoint_with_options(self):
        """Test adding watchpoint with all options."""
        callback = MagicMock()
        condition = MagicMock(return_value=True)
        
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(
            0x1000,
            size=8,
            watch_type=WatchType.WRITE,
            callback=callback,
            condition=condition,
            name="test",
            log_accesses=True,
            temporary=True
        )
        
        assert wp.size == WatchSize.QWORD
        assert wp.watch_type == WatchType.WRITE
        assert wp.name == "test"
        assert wp.log_accesses is True
        assert wp.is_temporary is True
    
    def test_add_watchpoint_size_rounding(self):
        """Test watchpoint size rounding."""
        mgr = HardwareBreakpointManager()
        
        # Size 3 should round to DWORD (4)
        wp = mgr.add_watchpoint(0x1000, size=3)
        assert wp.size == WatchSize.DWORD
        
        # Size 5 should round to QWORD (8)
        wp2 = mgr.add_watchpoint(0x2000, size=5)
        assert wp2.size == WatchSize.QWORD
    
    def test_add_write_watchpoint(self):
        """Test convenience method for write watchpoint."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_write_watchpoint(0x1000)
        
        assert wp.watch_type == WatchType.WRITE
    
    def test_add_read_watchpoint(self):
        """Test convenience method for read watchpoint."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_read_watchpoint(0x1000)
        
        assert wp.watch_type == WatchType.READ
    
    def test_remove_watchpoint(self):
        """Test removing watchpoint."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000)
        
        result = mgr.remove_watchpoint(wp.id)
        assert result is True
        assert mgr.get_watchpoint(wp.id) is None
    
    def test_remove_nonexistent_watchpoint(self):
        """Test removing non-existent watchpoint."""
        mgr = HardwareBreakpointManager()
        result = mgr.remove_watchpoint(999)
        assert result is False
    
    def test_remove_watchpoint_at(self):
        """Test removing watchpoint by address."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000)
        
        result = mgr.remove_watchpoint_at(0x1000)
        assert result is True
    
    def test_remove_watchpoint_at_nonexistent(self):
        """Test removing non-existent watchpoint by address."""
        mgr = HardwareBreakpointManager()
        result = mgr.remove_watchpoint_at(0x1000)
        assert result is False
    
    def test_enable_disable_watchpoint(self):
        """Test enabling and disabling watchpoint."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000)
        
        mgr.disable_watchpoint(wp.id)
        assert wp.enabled is False
        assert not (wp.status & HWBPStatus.ACTIVE)
        
        mgr.enable_watchpoint(wp.id)
        assert wp.enabled is True
        assert wp.status & HWBPStatus.ACTIVE
    
    def test_enable_nonexistent_watchpoint(self):
        """Test enabling non-existent watchpoint."""
        mgr = HardwareBreakpointManager()
        result = mgr.enable_watchpoint(999)
        assert result is False
    
    def test_disable_nonexistent_watchpoint(self):
        """Test disabling non-existent watchpoint."""
        mgr = HardwareBreakpointManager()
        result = mgr.disable_watchpoint(999)
        assert result is False
    
    def test_get_watchpoints_at(self):
        """Test getting watchpoints at address."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, size=8)  # 0x1000-0x1008
        
        wps = mgr.get_watchpoints_at(0x1004)
        assert len(wps) == 1
        
        wps = mgr.get_watchpoints_at(0x2000)
        assert len(wps) == 0
    
    def test_list_watchpoints(self):
        """Test listing watchpoints."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000)
        mgr.add_watchpoint(0x2000)
        
        wps = mgr.list_watchpoints()
        assert len(wps) == 2


class TestHardwareBreakpointManagerMemoryAccess:
    """Tests for memory access checking."""
    
    def test_check_memory_access_no_watchpoints(self):
        """Test check with no watchpoints."""
        mgr = HardwareBreakpointManager()
        hits = mgr.check_memory_access(0x1000, 4, True)
        assert len(hits) == 0
    
    def test_check_memory_access_no_match(self):
        """Test check with no matching watchpoint."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, size=4)
        
        hits = mgr.check_memory_access(0x2000, 4, True)
        assert len(hits) == 0
    
    def test_check_memory_access_write_match(self):
        """Test check with matching write."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, size=4, watch_type=WatchType.WRITE)
        
        hits = mgr.check_memory_access(0x1000, 4, True)
        assert len(hits) == 1
        assert hits[0].is_write is True
    
    def test_check_memory_access_read_match(self):
        """Test check with matching read."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, size=4, watch_type=WatchType.READ)
        
        hits = mgr.check_memory_access(0x1000, 4, False)
        assert len(hits) == 1
        assert hits[0].is_write is False
    
    def test_check_memory_access_updates_hit_count(self):
        """Test check updates hit count."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000)
        
        mgr.check_memory_access(0x1000, 4, True)
        mgr.check_memory_access(0x1000, 4, True)
        
        assert wp.hit_count == 2
    
    def test_check_memory_access_with_callback(self):
        """Test check triggers callback."""
        callback = MagicMock()
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, callback=callback)
        
        mgr.check_memory_access(0x1000, 4, True, context={'foo': 'bar'})
        
        callback.assert_called_once()
    
    def test_check_memory_access_callback_exception(self):
        """Test check with callback that raises exception."""
        def bad_callback(a, s, w, c):
            raise ValueError("Test error")
        
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, callback=bad_callback)
        
        # Should not raise
        hits = mgr.check_memory_access(0x1000, 4, True)
        assert len(hits) == 1
    
    def test_check_memory_access_with_condition(self):
        """Test check with condition."""
        condition = MagicMock(return_value=False)
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, condition=condition)
        
        hits = mgr.check_memory_access(0x1000, 4, True)
        assert len(hits) == 0  # Condition returned False
    
    def test_check_memory_access_temporary(self):
        """Test temporary watchpoint is removed after hit."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000, temporary=True)
        wp_id = wp.id
        
        mgr.check_memory_access(0x1000, 4, True)
        
        assert mgr.get_watchpoint(wp_id) is None
    
    def test_check_memory_access_log_accesses(self):
        """Test log_accesses flag."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, log_accesses=True)
        
        # Should not raise, just log
        hits = mgr.check_memory_access(0x1000, 4, True)
        assert len(hits) == 1
    
    def test_check_memory_access_with_pc(self):
        """Test check with PC value."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000)
        
        hits = mgr.check_memory_access(0x1000, 4, True, pc=0x400100)
        assert hits[0].pc == 0x400100
    
    def test_check_memory_access_partial_overlap(self):
        """Test check with partial overlap."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, size=4)  # 0x1000-0x1004
        
        # Access that overlaps
        hits = mgr.check_memory_access(0x1002, 4, True)  # 0x1002-0x1006
        assert len(hits) == 1
    
    def test_check_memory_access_deleted_watchpoint(self):
        """Test check when watchpoint was deleted during iteration."""
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000)
        
        # Manually corrupt the range list to simulate deleted watchpoint
        wp_id = wp.id
        del mgr._watchpoints[wp_id]
        
        # Should handle gracefully
        hits = mgr.check_memory_access(0x1000, 4, True)
        assert len(hits) == 0


class TestHardwareBreakpointManagerUtilities:
    """Tests for utility methods."""
    
    def test_clear_all(self):
        """Test clearing all breakpoints and watchpoints."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        mgr.add_watchpoint(0x2000)
        
        mgr.clear_all()
        
        assert len(mgr._hardware_breakpoints) == 0
        assert len(mgr._watchpoints) == 0
        assert mgr.available_slots == 4
    
    def test_get_statistics(self):
        """Test getting statistics."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        mgr.add_watchpoint(0x2000)
        mgr.check_memory_access(0x2000, 4, True)
        
        stats = mgr.get_statistics()
        
        assert stats['total_slots'] == 4
        assert stats['used_slots'] == 2
        assert stats['hardware_breakpoints'] == 1
        assert stats['watchpoints'] == 1
        assert stats['total_checks'] == 1
        assert stats['total_hits'] == 1
    
    def test_get_summary_empty(self):
        """Test getting summary with no breakpoints."""
        mgr = HardwareBreakpointManager()
        summary = mgr.get_summary()
        
        assert "Hardware Breakpoint Manager Summary" in summary
        assert "0/4 used" in summary
    
    def test_get_summary_with_items(self):
        """Test getting summary with breakpoints."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        mgr.add_watchpoint(0x2000)
        
        summary = mgr.get_summary()
        
        assert "Hardware Breakpoints:" in summary
        assert "Watchpoints:" in summary


class TestHardwareBreakpointManagerSlotUnknown:
    """Tests for edge case where slot has unknown ID."""
    
    def test_get_slot_info_unknown_id(self):
        """Test get_slot_info with unknown ID in slot."""
        mgr = HardwareBreakpointManager()
        
        # Manually set a slot to an unknown ID
        mgr._slots[0] = 999
        
        info = mgr.get_slot_info()
        assert "unknown[999]" in info[0][1]


# ==================== WatchpointIntegration Tests ====================

class TestWatchpointIntegration:
    """Tests for WatchpointIntegration class."""
    
    def test_init(self):
        """Test initialization."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        
        integration = WatchpointIntegration(mgr, emu)
        
        assert integration._manager == mgr
        assert integration._emulator == emu
        assert integration._hooks_installed is False
    
    def test_stop_on_hit_property(self):
        """Test stop_on_hit property."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        integration = WatchpointIntegration(mgr, emu)
        
        assert integration.stop_on_hit is True
        
        integration.stop_on_hit = False
        assert integration.stop_on_hit is False
    
    def test_install_hooks(self):
        """Test installing hooks."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu._uc = MagicMock()
        
        integration = WatchpointIntegration(mgr, emu)
        
        with patch.dict('sys.modules', {'unicorn': MagicMock()}):
            import sys
            sys.modules['unicorn'].UC_HOOK_MEM_READ = 1
            sys.modules['unicorn'].UC_HOOK_MEM_WRITE = 2
            sys.modules['unicorn'].UC_HOOK_CODE = 3
            
            integration.install_hooks()
            
            assert integration._hooks_installed is True
            assert emu._uc.hook_add.call_count == 3
    
    def test_install_hooks_twice(self):
        """Test installing hooks twice does nothing."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu._uc = MagicMock()
        
        integration = WatchpointIntegration(mgr, emu)
        integration._hooks_installed = True
        
        integration.install_hooks()
        
        emu._uc.hook_add.assert_not_called()
    
    def test_install_hooks_exception(self):
        """Test install_hooks handles exception."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu._uc = MagicMock()
        emu._uc.hook_add.side_effect = Exception("Test error")
        
        integration = WatchpointIntegration(mgr, emu)
        
        with patch.dict('sys.modules', {'unicorn': MagicMock()}):
            import sys
            sys.modules['unicorn'].UC_HOOK_MEM_READ = 1
            sys.modules['unicorn'].UC_HOOK_MEM_WRITE = 2
            sys.modules['unicorn'].UC_HOOK_CODE = 3
            
            # Should not raise
            integration.install_hooks()
    
    def test_remove_hooks(self):
        """Test removing hooks."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu._uc = MagicMock()
        
        integration = WatchpointIntegration(mgr, emu)
        integration._hooks_installed = True
        integration._read_hook_id = 1
        integration._write_hook_id = 2
        integration._code_hook_id = 3
        
        integration.remove_hooks()
        
        assert integration._hooks_installed is False
        assert emu._uc.hook_del.call_count == 3
    
    def test_remove_hooks_not_installed(self):
        """Test removing hooks when not installed."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        
        integration = WatchpointIntegration(mgr, emu)
        integration.remove_hooks()  # Should not raise
    
    def test_remove_hooks_exception(self):
        """Test remove_hooks handles exception."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu._uc = MagicMock()
        emu._uc.hook_del.side_effect = Exception("Test error")
        
        integration = WatchpointIntegration(mgr, emu)
        integration._hooks_installed = True
        integration._read_hook_id = 1
        
        # Should not raise
        integration.remove_hooks()
    
    def test_on_mem_read(self):
        """Test memory read hook."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, watch_type=WatchType.READ)
        
        emu = MagicMock()
        emu.get_pc.return_value = 0x400100
        
        integration = WatchpointIntegration(mgr, emu)
        integration._stop_on_hit = True
        
        integration._on_mem_read(None, None, 0x1000, 4, 0, integration)
        
        emu.stop.assert_called_once()
    
    def test_on_mem_read_no_hit(self):
        """Test memory read hook with no hit."""
        mgr = HardwareBreakpointManager()
        
        emu = MagicMock()
        emu.get_pc.return_value = 0x400100
        
        integration = WatchpointIntegration(mgr, emu)
        
        integration._on_mem_read(None, None, 0x1000, 4, 0, integration)
        
        emu.stop.assert_not_called()
    
    def test_on_mem_write(self):
        """Test memory write hook."""
        mgr = HardwareBreakpointManager()
        mgr.add_watchpoint(0x1000, watch_type=WatchType.WRITE)
        
        emu = MagicMock()
        emu.get_pc.return_value = 0x400100
        
        integration = WatchpointIntegration(mgr, emu)
        integration._stop_on_hit = True
        
        integration._on_mem_write(None, None, 0x1000, 4, 0, integration)
        
        emu.stop.assert_called_once()
    
    def test_on_code(self):
        """Test code execution hook."""
        mgr = HardwareBreakpointManager()
        mgr.add_hardware_breakpoint(0x1000)
        
        emu = MagicMock()
        integration = WatchpointIntegration(mgr, emu)
        integration._stop_on_hit = True
        
        integration._on_code(None, 0x1000, 4, integration)
        
        emu.stop.assert_called_once()
    
    def test_on_code_no_hit(self):
        """Test code execution hook with no hit."""
        mgr = HardwareBreakpointManager()
        
        emu = MagicMock()
        integration = WatchpointIntegration(mgr, emu)
        
        integration._on_code(None, 0x1000, 4, integration)
        
        emu.stop.assert_not_called()
    
    def test_get_pc(self):
        """Test _get_pc method."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu.get_pc.return_value = 0x400100
        
        integration = WatchpointIntegration(mgr, emu)
        
        assert integration._get_pc() == 0x400100
    
    def test_get_pc_exception(self):
        """Test _get_pc with exception."""
        mgr = HardwareBreakpointManager()
        emu = MagicMock()
        emu.get_pc.side_effect = Exception("No PC")
        
        integration = WatchpointIntegration(mgr, emu)
        
        assert integration._get_pc() == 0


# ==================== Factory Function Tests ====================

class TestFactoryFunction:
    """Tests for create_hardware_breakpoint_manager factory."""
    
    def test_without_emulator(self):
        """Test factory without emulator."""
        mgr, integration = create_hardware_breakpoint_manager()
        
        assert mgr is not None
        assert integration is None
    
    def test_with_emulator(self):
        """Test factory with emulator."""
        emu = MagicMock()
        emu._uc = MagicMock()
        
        with patch.dict('sys.modules', {'unicorn': MagicMock()}):
            import sys
            sys.modules['unicorn'].UC_HOOK_MEM_READ = 1
            sys.modules['unicorn'].UC_HOOK_MEM_WRITE = 2
            sys.modules['unicorn'].UC_HOOK_CODE = 3
            
            mgr, integration = create_hardware_breakpoint_manager(emulator=emu)
            
            assert mgr is not None
            assert integration is not None
            assert integration._hooks_installed is True
    
    
    def test_with_custom_slots(self):
        """Test factory with custom slot count."""
        mgr, _ = create_hardware_breakpoint_manager(max_slots=8)
        
        assert mgr._max_slots == 8
    
    def test_without_auto_install(self):
        """Test factory without auto-installing hooks."""
        emu = MagicMock()
        
        mgr, integration = create_hardware_breakpoint_manager(
            emulator=emu,
            auto_install_hooks=False
        )
        
        assert integration is not None
        assert integration._hooks_installed is False


# ==================== Coverage Gap Tests ====================

class TestCoverageGaps:
    """Tests to fill coverage gaps."""
    
    def test_hardware_breakpoint_no_slots(self):
        """Test adding hardware breakpoint when no slots available (lines 383-384)."""
        mgr = HardwareBreakpointManager(max_slots=1)
        # Use the only slot with a watchpoint
        mgr.add_watchpoint(0x1000)
        
        # Try to add hardware breakpoint - should fail
        bp = mgr.add_hardware_breakpoint(0x2000)
        assert bp is None
    
    def test_watchpoint_size_byte(self):
        """Test watchpoint with size=1 (BYTE) rounding (line 532)."""
        mgr = HardwareBreakpointManager()
        
        # Size 0 should round to BYTE
        wp = mgr.add_watchpoint(0x1000, size=0)
        assert wp.size == WatchSize.BYTE
    
    def test_watchpoint_size_word(self):
        """Test watchpoint with size=2 (WORD) rounding (line 534)."""
        mgr = HardwareBreakpointManager()
        
        # Size 2 exactly should be WORD
        wp = mgr.add_watchpoint(0x1000, size=2)
        assert wp.size == WatchSize.WORD
    
    def test_check_memory_condition_fails(self):
        """Test watchpoint where condition check fails (line 692)."""
        # Use a condition that returns False
        condition = lambda a, s, w, c: False
        mgr = HardwareBreakpointManager()
        wp = mgr.add_watchpoint(0x1000, condition=condition)
        
        # Access matches but condition fails
        hits = mgr.check_memory_access(0x1000, 4, True)
        
        # Should not trigger because condition returned False
        assert len(hits) == 0
        assert wp.hit_count == 0
    
    def test_check_memory_access_type_mismatch(self):
        """Test watchpoint with access type mismatch (line 689)."""
        mgr = HardwareBreakpointManager()
        # Add write-only watchpoint
        wp = mgr.add_watchpoint(0x1000, watch_type=WatchType.WRITE)
        
        # Try to trigger with READ access - should fail matches_access
        hits = mgr.check_memory_access(0x1000, 4, is_write=False)
        
        assert len(hits) == 0
        assert wp.hit_count == 0

    def test_add_watchpoint_float_size_rounds_to_word(self):
        """Test add_watchpoint with float size 1.5 rounds to WORD (line 534)."""
        mgr = HardwareBreakpointManager()
        # Size 1.5 is invalid for WatchSize enum, so rounds to WORD (next valid >= 1.5)
        wp = mgr.add_watchpoint(0x1000, size=1.5)
        
        assert wp is not None
        assert wp.size == WatchSize.WORD

