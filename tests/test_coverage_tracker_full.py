"""
Comprehensive tests for pyunidbg.analysis.coverage module.
Tests code coverage tracking functionality.
"""

import pytest
from unittest.mock import MagicMock, patch


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock emulator."""
    emulator = MagicMock()
    emulator._uc = MagicMock()
    emulator._uc.hook_add = MagicMock(return_value=123)
    emulator._uc.hook_del = MagicMock()
    return emulator


# ==================== Enum Tests ====================

class TestCoverageMode:
    def test_coverage_mode_values(self):
        from pyunidbg.analysis.coverage import CoverageMode
        assert CoverageMode.INSTRUCTION.value == "instruction"
        assert CoverageMode.BASIC_BLOCK.value == "basic_block"
        assert CoverageMode.FUNCTION.value == "function"
        assert CoverageMode.EDGE.value == "edge"


# ==================== Data Classes Tests ====================

class TestCoverageEntry:
    def test_creation(self):
        from pyunidbg.analysis.coverage import CoverageEntry
        entry = CoverageEntry(address=0x1000, size=4)
        assert entry.address == 0x1000
        assert entry.size == 4
        assert entry.hit_count == 1
        assert entry.module_id == 0

    def test_hash(self):
        from pyunidbg.analysis.coverage import CoverageEntry
        entry1 = CoverageEntry(address=0x1000, size=4)
        entry2 = CoverageEntry(address=0x1000, size=4)
        assert hash(entry1) == hash(entry2)

    def test_different_hash(self):
        from pyunidbg.analysis.coverage import CoverageEntry
        entry1 = CoverageEntry(address=0x1000, size=4)
        entry2 = CoverageEntry(address=0x2000, size=4)
        assert hash(entry1) != hash(entry2)


class TestBasicBlock:
    def test_creation(self):
        from pyunidbg.analysis.coverage import BasicBlock
        block = BasicBlock(start=0x1000, end=0x1010, size=16)
        assert block.start == 0x1000
        assert block.end == 0x1010
        assert block.size == 16
        assert block.instruction_count == 0
        assert block.hit_count == 0

    def test_hash(self):
        from pyunidbg.analysis.coverage import BasicBlock
        block1 = BasicBlock(start=0x1000, end=0x1010, size=16)
        block2 = BasicBlock(start=0x1000, end=0x1010, size=16)
        assert hash(block1) == hash(block2)


class TestModuleInfo:
    def test_creation(self):
        from pyunidbg.analysis.coverage import ModuleInfo
        module = ModuleInfo(
            id=0, name="libc.so", base=0x70000000, size=0x100000
        )
        assert module.id == 0
        assert module.name == "libc.so"
        assert module.base == 0x70000000
        assert module.size == 0x100000


class TestCoverageStats:
    def test_creation(self):
        from pyunidbg.analysis.coverage import CoverageStats
        stats = CoverageStats()
        assert stats.total_instructions == 0
        assert stats.unique_blocks == 0

    def test_duration(self):
        from pyunidbg.analysis.coverage import CoverageStats
        stats = CoverageStats(start_time=100.0, end_time=105.0)
        assert stats.duration == 5.0


# ==================== CoverageTracker Creation Tests ====================

class TestCoverageTrackerCreation:
    def test_creation_default_mode(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker, CoverageMode
        tracker = CoverageTracker(mock_emulator)
        assert tracker.emulator == mock_emulator
        assert tracker.mode == CoverageMode.BASIC_BLOCK

    def test_creation_instruction_mode(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker, CoverageMode
        tracker = CoverageTracker(mock_emulator, mode=CoverageMode.INSTRUCTION)
        assert tracker.mode == CoverageMode.INSTRUCTION

    def test_creation_edge_mode(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker, CoverageMode
        tracker = CoverageTracker(mock_emulator, mode=CoverageMode.EDGE)
        assert tracker.mode == CoverageMode.EDGE

    def test_initial_state(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        assert tracker.is_active is False
        assert len(tracker._instructions) == 0
        assert len(tracker._blocks) == 0


# ==================== Module Management Tests ====================

class TestAddModule:
    def test_add_module(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        module_id = tracker.add_module("libc.so", 0x70000000, 0x100000)
        assert module_id == 0
        assert "libc.so" in tracker._modules[0].name

    def test_add_multiple_modules(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        id1 = tracker.add_module("libc.so", 0x70000000, 0x100000)
        id2 = tracker.add_module("libm.so", 0x71000000, 0x50000)
        assert id1 != id2

    def test_add_module_with_path(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.add_module("test.so", 0x1000, 0x1000, path="/system/lib/test.so")
        assert tracker._modules[0].path == "/system/lib/test.so"


# ==================== Start/Stop Tests ====================

class TestStartStop:
    def test_start(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.start()
        assert tracker.is_active is True

    def test_start_twice(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.start()
        tracker.start()  # Should not crash
        assert tracker.is_active is True

    def test_stop(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.start()
        tracker.stop()
        assert tracker.is_active is False

    def test_stop_not_started(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.stop()  # Should not crash
        assert tracker.is_active is False


# ==================== Reset Tests ====================

class TestReset:
    def test_reset_clears_data(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker, BasicBlock
        tracker = CoverageTracker(mock_emulator)
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16)
        tracker.reset()
        assert len(tracker._blocks) == 0

    def test_reset_clears_stats(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._stats.total_instructions = 100
        tracker.reset()
        assert tracker._stats.total_instructions == 0


# ==================== Recording Tests ====================

class TestRecordInstruction:
    def test_record_new_instruction(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._record_instruction(0x1000, 4)
        assert 0x1000 in tracker._instructions
        assert tracker._stats.total_instructions == 1

    def test_record_same_instruction(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._record_instruction(0x1000, 4)
        tracker._record_instruction(0x1000, 4)
        assert tracker._instructions[0x1000].hit_count == 2


class TestRecordBlock:
    def test_record_new_block(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._record_block(0x1000, 16)
        assert 0x1000 in tracker._blocks
        assert tracker._stats.total_blocks == 1

    def test_record_same_block(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._record_block(0x1000, 16)
        tracker._record_block(0x1000, 16)
        assert tracker._blocks[0x1000].hit_count == 2


# ==================== Find Module Tests ====================

class TestFindModule:
    def test_find_module_in_range(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.add_module("test.so", 0x1000, 0x1000)
        result = tracker._find_module(0x1500)
        assert result == 0

    def test_find_module_not_in_range(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.add_module("test.so", 0x1000, 0x1000)
        result = tracker._find_module(0x5000)
        assert result == 0  # Default


# ==================== Stats Tests ====================

class TestStats:
    def test_get_stats(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        stats = tracker.stats
        assert hasattr(stats, 'total_instructions')
        assert hasattr(stats, 'unique_blocks')

    def test_stats_update(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._record_block(0x1000, 16)
        tracker._record_block(0x2000, 16)
        stats = tracker.stats
        assert stats.unique_blocks == 2


# ==================== Coverage Queries Tests ====================

class TestCoveragePercentage:
    def test_get_coverage_percentage(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.add_module("test.so", 0x1000, 0x1000)
        pct = tracker.get_coverage_percentage(0)
        assert pct >= 0.0

    def test_get_coverage_percentage_unknown_module(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        pct = tracker.get_coverage_percentage(99)
        assert pct == 0.0


class TestUncoveredRanges:
    def test_get_uncovered_ranges_unknown_module(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        result = tracker.get_uncovered_ranges(99)
        assert result == []

    def test_get_uncovered_ranges_empty(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker.add_module("test.so", 0x1000, 0x1000)
        result = tracker.get_uncovered_ranges(0)
        assert len(result) == 1  # Entire module uncovered


# ==================== Hook Management Tests ====================

class TestHookManagement:
    def test_install_instruction_hook(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker, CoverageMode
        tracker = CoverageTracker(mock_emulator, mode=CoverageMode.INSTRUCTION)
        tracker._install_instruction_hook()
        mock_emulator._uc.hook_add.assert_called()

    def test_install_block_hook(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._install_block_hook()
        mock_emulator._uc.hook_add.assert_called()

    def test_remove_hooks(self, mock_emulator):
        from pyunidbg.analysis.coverage import CoverageTracker
        tracker = CoverageTracker(mock_emulator)
        tracker._hook_handle = 123
        tracker._remove_hooks()
        mock_emulator._uc.hook_del.assert_called_with(123)
