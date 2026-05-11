"""
Comprehensive tests for Code Coverage Visualization with 100% coverage target.
"""

import io
import json
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pyunidbg.core.coverage_visualization import (
    CoverageType, CoverageFlags, CoverageEntry, BranchInfo, FunctionCoverage,
    CoverageCollector, CoverageDiff, CoverageExporter, JSONCoverageExporter,
    HTMLCoverageExporter, LCOVExporter, CoverageManager, EmulatorCoverageIntegration,
    create_coverage_manager, merge_coverage
)


# =============================================================================
# CoverageType and CoverageFlags Tests
# =============================================================================

class TestCoverageType:
    """Tests for CoverageType enum."""
    
    def test_instruction_value(self):
        """Test INSTRUCTION value."""
        assert CoverageType.INSTRUCTION == 1
    
    def test_basic_block_value(self):
        """Test BASIC_BLOCK value."""
        assert CoverageType.BASIC_BLOCK == 2
    
    def test_function_value(self):
        """Test FUNCTION value."""
        assert CoverageType.FUNCTION == 3
    
    def test_branch_value(self):
        """Test BRANCH value."""
        assert CoverageType.BRANCH == 4
    
    def test_type_name(self):
        """Test type names."""
        assert CoverageType.INSTRUCTION.name == "INSTRUCTION"
        assert CoverageType.BASIC_BLOCK.name == "BASIC_BLOCK"


class TestCoverageFlags:
    """Tests for CoverageFlags enum."""
    
    def test_none_value(self):
        """Test NONE value."""
        assert CoverageFlags.NONE == 0
    
    def test_executed_value(self):
        """Test EXECUTED value."""
        assert CoverageFlags.EXECUTED == 1
    
    def test_conditional_value(self):
        """Test CONDITIONAL value."""
        assert CoverageFlags.CONDITIONAL == 2
    
    def test_indirect_value(self):
        """Test INDIRECT value."""
        assert CoverageFlags.INDIRECT == 4
    
    def test_call_value(self):
        """Test CALL value."""
        assert CoverageFlags.CALL == 8
    
    def test_return_value(self):
        """Test RETURN value."""
        assert CoverageFlags.RETURN == 16
    
    def test_loop_header_value(self):
        """Test LOOP_HEADER value."""
        assert CoverageFlags.LOOP_HEADER == 32
    
    def test_exception_handler_value(self):
        """Test EXCEPTION_HANDLER value."""
        assert CoverageFlags.EXCEPTION_HANDLER == 64
    
    def test_flags_combination(self):
        """Test combining flags."""
        combined = CoverageFlags.EXECUTED | CoverageFlags.CALL
        assert combined == 9
        assert CoverageFlags.EXECUTED in combined
        assert CoverageFlags.CALL in combined


# =============================================================================
# CoverageEntry Tests
# =============================================================================

class TestCoverageEntry:
    """Tests for CoverageEntry class."""
    
    def test_init_minimal(self):
        """Test minimal initialization."""
        entry = CoverageEntry(address=0x1000, size=4)
        assert entry.address == 0x1000
        assert entry.size == 4
        assert entry.hit_count == 0
        assert entry.flags == CoverageFlags.NONE
        assert entry.first_hit_time == 0.0
        assert entry.last_hit_time == 0.0
        assert entry.source_file is None
        assert entry.source_line is None
        assert entry.function_name is None
    
    def test_init_with_optional_fields(self):
        """Test initialization with optional fields."""
        entry = CoverageEntry(
            address=0x2000,
            size=8,
            hit_count=5,
            flags=CoverageFlags.EXECUTED | CoverageFlags.CALL,
            source_file="test.c",
            source_line=42,
            function_name="test_func",
        )
        assert entry.address == 0x2000
        assert entry.size == 8
        assert entry.hit_count == 5
        assert entry.source_file == "test.c"
        assert entry.source_line == 42
        assert entry.function_name == "test_func"
    
    def test_record_hit_first_time(self):
        """Test recording first hit."""
        entry = CoverageEntry(address=0x1000, size=4)
        before = time.time()
        entry.record_hit()
        after = time.time()
        
        assert entry.hit_count == 1
        assert entry.flags & CoverageFlags.EXECUTED
        assert before <= entry.first_hit_time <= after
        assert before <= entry.last_hit_time <= after
    
    def test_record_hit_multiple_times(self):
        """Test recording multiple hits."""
        entry = CoverageEntry(address=0x1000, size=4)
        entry.record_hit()
        first_time = entry.first_hit_time
        
        time.sleep(0.01)  # Small delay
        entry.record_hit()
        entry.record_hit()
        
        assert entry.hit_count == 3
        assert entry.first_hit_time == first_time  # First time unchanged
        assert entry.last_hit_time > first_time  # Last time updated
    
    def test_was_executed_false(self):
        """Test was_executed returns False when not hit."""
        entry = CoverageEntry(address=0x1000, size=4)
        assert entry.was_executed() is False
    
    def test_was_executed_true(self):
        """Test was_executed returns True after hit."""
        entry = CoverageEntry(address=0x1000, size=4)
        entry.record_hit()
        assert entry.was_executed() is True
    
    def test_to_dict_minimal(self):
        """Test to_dict with minimal fields."""
        entry = CoverageEntry(address=0x1000, size=4)
        d = entry.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["size"] == 4
        assert d["hit_count"] == 0
        assert d["flags"] == 0
        assert d["executed"] is False
        assert "first_hit_time" not in d
        assert "last_hit_time" not in d
        assert "source_file" not in d
        assert "source_line" not in d
        assert "function_name" not in d
    
    def test_to_dict_with_hits(self):
        """Test to_dict after recording hits."""
        entry = CoverageEntry(address=0x1000, size=4)
        entry.record_hit()
        d = entry.to_dict()
        
        assert d["executed"] is True
        assert d["hit_count"] == 1
        assert "first_hit_time" in d
        assert "last_hit_time" in d
    
    def test_to_dict_with_source_info(self):
        """Test to_dict with source information."""
        entry = CoverageEntry(
            address=0x1000, size=4,
            source_file="test.c", source_line=10, function_name="func"
        )
        d = entry.to_dict()
        
        assert d["source_file"] == "test.c"
        assert d["source_line"] == 10
        assert d["function_name"] == "func"
    
    def test_from_dict_minimal(self):
        """Test from_dict with minimal data."""
        data = {"address": "0x1000", "size": 4}
        entry = CoverageEntry.from_dict(data)
        
        assert entry.address == 0x1000
        assert entry.size == 4
        assert entry.hit_count == 0
    
    def test_from_dict_with_int_address(self):
        """Test from_dict with integer address."""
        data = {"address": 0x2000, "size": 8}
        entry = CoverageEntry.from_dict(data)
        
        assert entry.address == 0x2000
    
    def test_from_dict_full(self):
        """Test from_dict with all fields."""
        data = {
            "address": "0x3000",
            "size": 16,
            "hit_count": 10,
            "flags": int(CoverageFlags.EXECUTED | CoverageFlags.CALL),
            "first_hit_time": 1234.5,
            "last_hit_time": 1235.5,
            "source_file": "main.c",
            "source_line": 100,
            "function_name": "main",
        }
        entry = CoverageEntry.from_dict(data)
        
        assert entry.address == 0x3000
        assert entry.size == 16
        assert entry.hit_count == 10
        assert entry.flags == CoverageFlags.EXECUTED | CoverageFlags.CALL
        assert entry.first_hit_time == 1234.5
        assert entry.last_hit_time == 1235.5
        assert entry.source_file == "main.c"
        assert entry.source_line == 100
        assert entry.function_name == "main"
    
    def test_roundtrip_to_from_dict(self):
        """Test roundtrip serialization."""
        original = CoverageEntry(
            address=0x5000,
            size=32,
            source_file="file.c",
            source_line=50,
            function_name="helper"
        )
        original.record_hit()
        original.record_hit()
        
        data = original.to_dict()
        restored = CoverageEntry.from_dict(data)
        
        assert restored.address == original.address
        assert restored.size == original.size
        assert restored.hit_count == original.hit_count
        assert restored.source_file == original.source_file
        assert restored.source_line == original.source_line
        assert restored.function_name == original.function_name


# =============================================================================
# BranchInfo Tests
# =============================================================================

class TestBranchInfo:
    """Tests for BranchInfo class."""
    
    def test_init(self):
        """Test initialization."""
        branch = BranchInfo(
            source_address=0x1000,
            target_taken=0x1010,
            target_not_taken=0x1004,
        )
        assert branch.source_address == 0x1000
        assert branch.target_taken == 0x1010
        assert branch.target_not_taken == 0x1004
        assert branch.taken_count == 0
        assert branch.not_taken_count == 0
    
    def test_is_fully_covered_no_coverage(self):
        """Test is_fully_covered when not covered."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        assert branch.is_fully_covered is False
    
    def test_is_fully_covered_taken_only(self):
        """Test is_fully_covered when only taken."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        assert branch.is_fully_covered is False
    
    def test_is_fully_covered_not_taken_only(self):
        """Test is_fully_covered when only not taken."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_not_taken()
        assert branch.is_fully_covered is False
    
    def test_is_fully_covered_both(self):
        """Test is_fully_covered when both covered."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        branch.record_not_taken()
        assert branch.is_fully_covered is True
    
    def test_coverage_ratio_none(self):
        """Test coverage_ratio when not covered."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        assert branch.coverage_ratio == 0.0
    
    def test_coverage_ratio_half_taken(self):
        """Test coverage_ratio when only taken."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        assert branch.coverage_ratio == 0.5
    
    def test_coverage_ratio_half_not_taken(self):
        """Test coverage_ratio when only not taken."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_not_taken()
        assert branch.coverage_ratio == 0.5
    
    def test_coverage_ratio_full(self):
        """Test coverage_ratio when fully covered."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        branch.record_not_taken()
        assert branch.coverage_ratio == 1.0
    
    def test_record_taken(self):
        """Test record_taken."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        branch.record_taken()
        assert branch.taken_count == 2
    
    def test_record_not_taken(self):
        """Test record_not_taken."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_not_taken()
        branch.record_not_taken()
        branch.record_not_taken()
        assert branch.not_taken_count == 3
    
    def test_to_dict(self):
        """Test to_dict."""
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        branch.record_not_taken()
        
        d = branch.to_dict()
        assert d["source"] == "0x1000"
        assert d["target_taken"] == "0x1010"
        assert d["target_not_taken"] == "0x1004"
        assert d["taken_count"] == 1
        assert d["not_taken_count"] == 1
        assert d["fully_covered"] is True


# =============================================================================
# FunctionCoverage Tests
# =============================================================================

class TestFunctionCoverage:
    """Tests for FunctionCoverage class."""
    
    def test_init(self):
        """Test initialization."""
        func = FunctionCoverage(name="test", start_address=0x1000, end_address=0x1100)
        assert func.name == "test"
        assert func.start_address == 0x1000
        assert func.end_address == 0x1100
        assert func.entry_count == 0
        assert func.blocks == []
        assert func.branches == []
    
    def test_total_blocks_empty(self):
        """Test total_blocks when empty."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        assert func.total_blocks == 0
    
    def test_total_blocks_with_blocks(self):
        """Test total_blocks with blocks."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        func.blocks = [
            CoverageEntry(0x1000, 4),
            CoverageEntry(0x1010, 8),
            CoverageEntry(0x1020, 4),
        ]
        assert func.total_blocks == 3
    
    def test_covered_blocks_none(self):
        """Test covered_blocks when none executed."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        func.blocks = [CoverageEntry(0x1000, 4), CoverageEntry(0x1010, 4)]
        assert func.covered_blocks == 0
    
    def test_covered_blocks_some(self):
        """Test covered_blocks when some executed."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        block1 = CoverageEntry(0x1000, 4)
        block2 = CoverageEntry(0x1010, 4)
        block1.record_hit()
        func.blocks = [block1, block2]
        assert func.covered_blocks == 1
    
    def test_covered_blocks_all(self):
        """Test covered_blocks when all executed."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        block1 = CoverageEntry(0x1000, 4)
        block2 = CoverageEntry(0x1010, 4)
        block1.record_hit()
        block2.record_hit()
        func.blocks = [block1, block2]
        assert func.covered_blocks == 2
    
    def test_block_coverage_percent_empty(self):
        """Test block_coverage_percent when no blocks."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        assert func.block_coverage_percent == 0.0
    
    def test_block_coverage_percent_partial(self):
        """Test block_coverage_percent with partial coverage."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        block1 = CoverageEntry(0x1000, 4)
        block2 = CoverageEntry(0x1010, 4)
        block1.record_hit()
        func.blocks = [block1, block2]
        assert func.block_coverage_percent == 50.0
    
    def test_block_coverage_percent_full(self):
        """Test block_coverage_percent with full coverage."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        block = CoverageEntry(0x1000, 4)
        block.record_hit()
        func.blocks = [block]
        assert func.block_coverage_percent == 100.0
    
    def test_total_branches_empty(self):
        """Test total_branches when empty."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        assert func.total_branches == 0
    
    def test_total_branches_with_branches(self):
        """Test total_branches with branches."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        func.branches = [
            BranchInfo(0x1000, 0x1010, 0x1004),
            BranchInfo(0x1020, 0x1030, 0x1024),
        ]
        assert func.total_branches == 2
    
    def test_fully_covered_branches_none(self):
        """Test fully_covered_branches when none covered."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        func.branches = [BranchInfo(0x1000, 0x1010, 0x1004)]
        assert func.fully_covered_branches == 0
    
    def test_fully_covered_branches_some(self):
        """Test fully_covered_branches with some covered."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        branch1 = BranchInfo(0x1000, 0x1010, 0x1004)
        branch2 = BranchInfo(0x1020, 0x1030, 0x1024)
        branch1.record_taken()
        branch1.record_not_taken()
        func.branches = [branch1, branch2]
        assert func.fully_covered_branches == 1
    
    def test_branch_coverage_percent_empty(self):
        """Test branch_coverage_percent when no branches."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        assert func.branch_coverage_percent == 0.0
    
    def test_branch_coverage_percent_partial(self):
        """Test branch_coverage_percent with partial coverage."""
        func = FunctionCoverage("test", 0x1000, 0x1100)
        branch1 = BranchInfo(0x1000, 0x1010, 0x1004)
        branch2 = BranchInfo(0x1020, 0x1030, 0x1024)
        branch1.record_taken()
        branch1.record_not_taken()
        func.branches = [branch1, branch2]
        assert func.branch_coverage_percent == 50.0
    
    def test_to_dict(self):
        """Test to_dict."""
        func = FunctionCoverage("test_func", 0x1000, 0x1100)
        func.entry_count = 5
        block = CoverageEntry(0x1000, 4)
        block.record_hit()
        func.blocks = [block, CoverageEntry(0x1010, 4)]
        branch = BranchInfo(0x1000, 0x1010, 0x1004)
        branch.record_taken()
        branch.record_not_taken()
        func.branches = [branch]
        
        d = func.to_dict()
        assert d["name"] == "test_func"
        assert d["start"] == "0x1000"
        assert d["end"] == "0x1100"
        assert d["entry_count"] == 5
        assert d["total_blocks"] == 2
        assert d["covered_blocks"] == 1
        assert d["block_coverage_percent"] == 50.0
        assert d["total_branches"] == 1
        assert d["fully_covered_branches"] == 1
        assert d["branch_coverage_percent"] == 100.0


# =============================================================================
# CoverageCollector Tests
# =============================================================================

class TestCoverageCollector:
    """Tests for CoverageCollector class."""
    
    def test_init_default(self):
        """Test default initialization."""
        collector = CoverageCollector()
        assert collector.coverage_type == CoverageType.BASIC_BLOCK
        assert collector.is_enabled is False
        assert collector.total_entries == 0
        assert collector.covered_entries == 0
    
    def test_init_with_type(self):
        """Test initialization with coverage type."""
        collector = CoverageCollector(CoverageType.INSTRUCTION)
        assert collector.coverage_type == CoverageType.INSTRUCTION
    
    def test_enable_disable(self):
        """Test enable and disable."""
        collector = CoverageCollector()
        assert collector.is_enabled is False
        
        collector.enable()
        assert collector.is_enabled is True
        
        collector.disable()
        assert collector.is_enabled is False
    
    def test_enable_sets_start_time(self):
        """Test that enable sets start time."""
        collector = CoverageCollector()
        before = time.time()
        collector.enable()
        after = time.time()
        
        assert before <= collector._start_time <= after
    
    def test_enable_doesnt_reset_start_time(self):
        """Test that re-enabling doesn't reset start time."""
        collector = CoverageCollector()
        collector.enable()
        first_start = collector._start_time
        
        collector.disable()
        collector.enable()
        
        assert collector._start_time == first_start
    
    def test_reset(self):
        """Test reset clears all data."""
        collector = CoverageCollector()
        collector.enable()
        collector.add_entry(0x1000, 4)
        collector.record_execution(0x1000)
        collector.add_branch(0x1000, 0x1010, 0x1004)
        collector.add_function("test", 0x1000, 0x1100)
        
        collector.reset()
        
        assert collector.total_entries == 0
        assert collector._start_time == 0.0
        assert collector.total_instructions_executed == 0
    
    def test_add_module(self):
        """Test add_module."""
        collector = CoverageCollector()
        collector.add_module("libc.so", 0x7F000000)
        
        assert "libc.so" in collector._module_bases
        assert collector._module_bases["libc.so"] == 0x7F000000
    
    def test_add_entry(self):
        """Test add_entry."""
        collector = CoverageCollector()
        entry = collector.add_entry(0x1000, 4)
        
        assert entry.address == 0x1000
        assert entry.size == 4
        assert collector.total_entries == 1
    
    def test_add_entry_with_flags(self):
        """Test add_entry with flags."""
        collector = CoverageCollector()
        entry = collector.add_entry(0x1000, 4, CoverageFlags.CALL)
        
        assert entry.flags == CoverageFlags.CALL
    
    def test_add_entry_duplicate_returns_existing(self):
        """Test add_entry with duplicate address returns existing."""
        collector = CoverageCollector()
        entry1 = collector.add_entry(0x1000, 4)
        entry2 = collector.add_entry(0x1000, 8)  # Different size
        
        assert entry1 is entry2
        assert collector.total_entries == 1
    
    def test_add_branch(self):
        """Test add_branch."""
        collector = CoverageCollector()
        branch = collector.add_branch(0x1000, 0x1010, 0x1004)
        
        assert branch.source_address == 0x1000
        assert branch.target_taken == 0x1010
        assert branch.target_not_taken == 0x1004
    
    def test_add_branch_duplicate_returns_existing(self):
        """Test add_branch with duplicate returns existing."""
        collector = CoverageCollector()
        branch1 = collector.add_branch(0x1000, 0x1010, 0x1004)
        branch2 = collector.add_branch(0x1000, 0x2000, 0x2004)  # Different targets
        
        assert branch1 is branch2
    
    def test_add_function(self):
        """Test add_function."""
        collector = CoverageCollector()
        func = collector.add_function("main", 0x1000, 0x1100)
        
        assert func.name == "main"
        assert func.start_address == 0x1000
        assert func.end_address == 0x1100
    
    def test_add_function_duplicate_returns_existing(self):
        """Test add_function with duplicate returns existing."""
        collector = CoverageCollector()
        func1 = collector.add_function("main", 0x1000, 0x1100)
        func2 = collector.add_function("main", 0x2000, 0x2100)
        
        assert func1 is func2
    
    def test_record_execution_disabled(self):
        """Test record_execution when disabled does nothing."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        
        collector.record_execution(0x1000)
        
        entry = collector.get_entry(0x1000)
        assert entry.hit_count == 0
        assert collector.total_instructions_executed == 0
    
    def test_record_execution_enabled(self):
        """Test record_execution when enabled."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        collector.enable()
        
        collector.record_execution(0x1000)
        
        entry = collector.get_entry(0x1000)
        assert entry.hit_count == 1
        assert collector.total_instructions_executed == 1
    
    def test_record_execution_auto_adds_entry(self):
        """Test record_execution auto-adds entry."""
        collector = CoverageCollector()
        collector.enable()
        
        collector.record_execution(0x1000, 8)
        
        assert collector.total_entries == 1
        entry = collector.get_entry(0x1000)
        assert entry is not None
        assert entry.hit_count == 1
    
    def test_record_branch_taken_disabled(self):
        """Test record_branch_taken when disabled."""
        collector = CoverageCollector()
        collector.add_branch(0x1000, 0x1010, 0x1004)
        
        collector.record_branch_taken(0x1000, 0x1010)
        
        branch = collector.get_branch(0x1000)
        assert branch.taken_count == 0
    
    def test_record_branch_taken_enabled(self):
        """Test record_branch_taken when enabled."""
        collector = CoverageCollector()
        collector.add_branch(0x1000, 0x1010, 0x1004)
        collector.enable()
        
        collector.record_branch_taken(0x1000, 0x1010)
        
        branch = collector.get_branch(0x1000)
        assert branch.taken_count == 1
    
    def test_record_branch_not_taken(self):
        """Test record_branch_taken for not-taken path."""
        collector = CoverageCollector()
        collector.add_branch(0x1000, 0x1010, 0x1004)
        collector.enable()
        
        collector.record_branch_taken(0x1000, 0x1004)
        
        branch = collector.get_branch(0x1000)
        assert branch.not_taken_count == 1
    
    def test_record_branch_unknown_target(self):
        """Test record_branch_taken with unknown target."""
        collector = CoverageCollector()
        collector.add_branch(0x1000, 0x1010, 0x1004)
        collector.enable()
        
        collector.record_branch_taken(0x1000, 0x9999)  # Unknown target
        
        branch = collector.get_branch(0x1000)
        assert branch.taken_count == 0
        assert branch.not_taken_count == 0
    
    def test_record_branch_unknown_source(self):
        """Test record_branch_taken with unknown source."""
        collector = CoverageCollector()
        collector.enable()
        
        # Should not raise, just do nothing
        collector.record_branch_taken(0x9999, 0x1010)
    
    def test_record_function_entry_disabled(self):
        """Test record_function_entry when disabled."""
        collector = CoverageCollector()
        collector.add_function("main", 0x1000, 0x1100)
        
        collector.record_function_entry(0x1000)
        
        func = collector.get_function("main")
        assert func.entry_count == 0
    
    def test_record_function_entry_enabled(self):
        """Test record_function_entry when enabled."""
        collector = CoverageCollector()
        collector.add_function("main", 0x1000, 0x1100)
        collector.enable()
        
        collector.record_function_entry(0x1000)
        collector.record_function_entry(0x1000)
        
        func = collector.get_function("main")
        assert func.entry_count == 2
    
    def test_record_function_entry_unknown(self):
        """Test record_function_entry with unknown function."""
        collector = CoverageCollector()
        collector.enable()
        
        # Should not raise
        collector.record_function_entry(0x9999)
    
    def test_get_entry(self):
        """Test get_entry."""
        collector = CoverageCollector()
        entry = collector.add_entry(0x1000, 4)
        
        result = collector.get_entry(0x1000)
        assert result is entry
        
        assert collector.get_entry(0x9999) is None
    
    def test_get_branch(self):
        """Test get_branch."""
        collector = CoverageCollector()
        branch = collector.add_branch(0x1000, 0x1010, 0x1004)
        
        result = collector.get_branch(0x1000)
        assert result is branch
        
        assert collector.get_branch(0x9999) is None
    
    def test_get_function(self):
        """Test get_function."""
        collector = CoverageCollector()
        func = collector.add_function("main", 0x1000, 0x1100)
        
        result = collector.get_function("main")
        assert result is func
        
        assert collector.get_function("unknown") is None
    
    def test_get_function_at(self):
        """Test get_function_at."""
        collector = CoverageCollector()
        func = collector.add_function("main", 0x1000, 0x1100)
        
        assert collector.get_function_at(0x1000) is func
        assert collector.get_function_at(0x1050) is func
        assert collector.get_function_at(0x10FF) is func
        assert collector.get_function_at(0x1100) is None  # End is exclusive
        assert collector.get_function_at(0x0FFF) is None
    
    def test_coverage_percent_empty(self):
        """Test coverage_percent when empty."""
        collector = CoverageCollector()
        assert collector.coverage_percent == 0.0
    
    def test_coverage_percent_partial(self):
        """Test coverage_percent with partial coverage."""
        collector = CoverageCollector()
        collector.enable()
        collector.add_entry(0x1000, 4)
        collector.add_entry(0x1010, 4)
        collector.record_execution(0x1000)
        
        assert collector.coverage_percent == 50.0
    
    def test_coverage_percent_full(self):
        """Test coverage_percent with full coverage."""
        collector = CoverageCollector()
        collector.enable()
        collector.add_entry(0x1000, 4)
        collector.record_execution(0x1000)
        
        assert collector.coverage_percent == 100.0
    
    def test_entries_iterator(self):
        """Test entries iterator."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        collector.add_entry(0x1010, 8)
        
        entries = list(collector.entries())
        assert len(entries) == 2
    
    def test_branches_iterator(self):
        """Test branches iterator."""
        collector = CoverageCollector()
        collector.add_branch(0x1000, 0x1010, 0x1004)
        collector.add_branch(0x2000, 0x2010, 0x2004)
        
        branches = list(collector.branches())
        assert len(branches) == 2
    
    def test_functions_iterator(self):
        """Test functions iterator."""
        collector = CoverageCollector()
        collector.add_function("main", 0x1000, 0x1100)
        collector.add_function("helper", 0x2000, 0x2100)
        
        functions = list(collector.functions())
        assert len(functions) == 2
    
    def test_get_coverage_summary(self):
        """Test get_coverage_summary."""
        collector = CoverageCollector()
        collector.add_module("test.so", 0x1000)
        collector.add_entry(0x1000, 4)
        collector.add_entry(0x1010, 4)
        collector.add_branch(0x1000, 0x1010, 0x1004)
        collector.add_function("main", 0x1000, 0x1100)
        collector.enable()
        collector.record_execution(0x1000)
        collector.record_branch_taken(0x1000, 0x1010)
        collector.record_function_entry(0x1000)
        
        summary = collector.get_coverage_summary()
        
        assert summary["coverage_type"] == "BASIC_BLOCK"
        assert summary["total_entries"] == 2
        assert summary["covered_entries"] == 1
        assert summary["coverage_percent"] == 50.0
        assert summary["total_branches"] == 1
        assert summary["covered_branches"] == 1
        assert summary["fully_covered_branches"] == 0
        assert summary["total_functions"] == 1
        assert summary["covered_functions"] == 1
        assert summary["total_instructions_executed"] == 1
        assert "test.so" in summary["modules"]
    
    def test_get_coverage_summary_no_branches(self):
        """Test get_coverage_summary with no branches."""
        collector = CoverageCollector()
        
        summary = collector.get_coverage_summary()
        
        assert summary["branch_coverage_percent"] == 0.0


# =============================================================================
# CoverageDiff Tests
# =============================================================================

class TestCoverageDiff:
    """Tests for CoverageDiff class."""
    
    def test_coverage_delta_positive(self):
        """Test positive coverage delta."""
        diff = CoverageDiff(
            baseline_summary={"coverage_percent": 50.0},
            current_summary={"coverage_percent": 75.0},
            new_covered=[0x1000, 0x1010],
            no_longer_covered=[],
        )
        assert diff.coverage_delta == 25.0
    
    def test_coverage_delta_negative(self):
        """Test negative coverage delta."""
        diff = CoverageDiff(
            baseline_summary={"coverage_percent": 75.0},
            current_summary={"coverage_percent": 50.0},
            new_covered=[],
            no_longer_covered=[0x1000],
        )
        assert diff.coverage_delta == -25.0
    
    def test_coverage_delta_missing_keys(self):
        """Test coverage delta with missing keys."""
        diff = CoverageDiff(
            baseline_summary={},
            current_summary={},
            new_covered=[],
            no_longer_covered=[],
        )
        assert diff.coverage_delta == 0.0
    
    def test_entries_delta_positive(self):
        """Test positive entries delta."""
        diff = CoverageDiff(
            baseline_summary={"covered_entries": 10},
            current_summary={"covered_entries": 15},
            new_covered=[],
            no_longer_covered=[],
        )
        assert diff.entries_delta == 5
    
    def test_entries_delta_negative(self):
        """Test negative entries delta."""
        diff = CoverageDiff(
            baseline_summary={"covered_entries": 20},
            current_summary={"covered_entries": 15},
            new_covered=[],
            no_longer_covered=[],
        )
        assert diff.entries_delta == -5
    
    def test_to_dict(self):
        """Test to_dict."""
        diff = CoverageDiff(
            baseline_summary={"coverage_percent": 50.0, "covered_entries": 10},
            current_summary={"coverage_percent": 75.0, "covered_entries": 15},
            new_covered=[0x1000, 0x1010],
            no_longer_covered=[0x2000],
        )
        
        d = diff.to_dict()
        assert d["coverage_delta"] == 25.0
        assert d["entries_delta"] == 5
        assert d["new_covered_count"] == 2
        assert d["no_longer_covered_count"] == 1
        assert "baseline" in d
        assert "current" in d


# =============================================================================
# JSONCoverageExporter Tests
# =============================================================================

class TestJSONCoverageExporter:
    """Tests for JSONCoverageExporter class."""
    
    def test_init_default(self):
        """Test default initialization."""
        exporter = JSONCoverageExporter()
        assert exporter._include_entries is True
        assert exporter._include_branches is True
        assert exporter._include_functions is True
        assert exporter._pretty is True
    
    def test_init_custom(self):
        """Test custom initialization."""
        exporter = JSONCoverageExporter(
            include_entries=False,
            include_branches=False,
            include_functions=False,
            pretty=False,
        )
        assert exporter._include_entries is False
        assert exporter._include_branches is False
        assert exporter._include_functions is False
        assert exporter._pretty is False
    
    def test_export_to_file(self):
        """Test export to file."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        collector.enable()
        collector.record_execution(0x1000)
        
        exporter = JSONCoverageExporter()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            path = f.name
        
        try:
            exporter.export(collector, path)
            
            with open(path) as f:
                data = json.load(f)
            
            assert "summary" in data
            assert "entries" in data
            assert "branches" in data
            assert "functions" in data
            assert "timestamp" in data
        finally:
            Path(path).unlink()
    
    def test_export_to_path(self):
        """Test export to Path object."""
        collector = CoverageCollector()
        exporter = JSONCoverageExporter()
        
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            path = Path(f.name)
        
        try:
            exporter.export(collector, path)
            
            with open(path) as f:
                data = json.load(f)
            
            assert "summary" in data
        finally:
            path.unlink()
    
    def test_export_to_textio(self):
        """Test export to TextIO."""
        collector = CoverageCollector()
        exporter = JSONCoverageExporter()
        
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        buf.seek(0)
        data = json.load(buf)
        assert "summary" in data
    
    def test_export_without_entries(self):
        """Test export without entries."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        
        exporter = JSONCoverageExporter(include_entries=False)
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        buf.seek(0)
        data = json.load(buf)
        assert "entries" not in data
    
    def test_export_without_branches(self):
        """Test export without branches."""
        collector = CoverageCollector()
        collector.add_branch(0x1000, 0x1010, 0x1004)
        
        exporter = JSONCoverageExporter(include_branches=False)
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        buf.seek(0)
        data = json.load(buf)
        assert "branches" not in data
    
    def test_export_without_functions(self):
        """Test export without functions."""
        collector = CoverageCollector()
        collector.add_function("main", 0x1000, 0x1100)
        
        exporter = JSONCoverageExporter(include_functions=False)
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        buf.seek(0)
        data = json.load(buf)
        assert "functions" not in data
    
    def test_export_not_pretty(self):
        """Test export without pretty printing."""
        collector = CoverageCollector()
        exporter = JSONCoverageExporter(pretty=False)
        
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        # Non-pretty JSON should be a single line
        assert "\n" not in content.strip()
    
    def test_export_string(self):
        """Test export_string method."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        
        exporter = JSONCoverageExporter()
        result = exporter.export_string(collector)
        
        data = json.loads(result)
        assert "summary" in data
        assert len(data["entries"]) == 1


# =============================================================================
# HTMLCoverageExporter Tests
# =============================================================================

class TestHTMLCoverageExporter:
    """Tests for HTMLCoverageExporter class."""
    
    def test_init_default(self):
        """Test default initialization."""
        exporter = HTMLCoverageExporter()
        assert exporter._title == "Coverage Report"
        assert exporter._include_details is True
    
    def test_init_custom(self):
        """Test custom initialization."""
        exporter = HTMLCoverageExporter(title="My Report", include_details=False)
        assert exporter._title == "My Report"
        assert exporter._include_details is False
    
    def test_get_coverage_class_high(self):
        """Test _get_coverage_class for high coverage."""
        exporter = HTMLCoverageExporter()
        assert exporter._get_coverage_class(80) == "coverage-high"
        assert exporter._get_coverage_class(100) == "coverage-high"
    
    def test_get_coverage_class_medium(self):
        """Test _get_coverage_class for medium coverage."""
        exporter = HTMLCoverageExporter()
        assert exporter._get_coverage_class(50) == "coverage-medium"
        assert exporter._get_coverage_class(79) == "coverage-medium"
    
    def test_get_coverage_class_low(self):
        """Test _get_coverage_class for low coverage."""
        exporter = HTMLCoverageExporter()
        assert exporter._get_coverage_class(0) == "coverage-low"
        assert exporter._get_coverage_class(49) == "coverage-low"
    
    def test_export_to_file(self):
        """Test export to file."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        collector.add_function("main", 0x1000, 0x1100)
        
        exporter = HTMLCoverageExporter(title="Test Report")
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.html', delete=False) as f:
            path = f.name
        
        try:
            exporter.export(collector, path)
            
            with open(path) as f:
                content = f.read()
            
            assert "<!DOCTYPE html>" in content
            assert "Test Report" in content
            assert "Coverage Summary" in content
        finally:
            Path(path).unlink()
    
    def test_export_to_textio(self):
        """Test export to TextIO."""
        collector = CoverageCollector()
        exporter = HTMLCoverageExporter()
        
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "<!DOCTYPE html>" in content
    
    def test_export_without_details(self):
        """Test export without entry details."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        
        exporter = HTMLCoverageExporter(include_details=False)
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "Entry Details" not in content
    
    def test_export_with_functions(self):
        """Test export with functions."""
        collector = CoverageCollector()
        collector.add_function("test_func", 0x1000, 0x1100)
        collector.enable()
        collector.record_function_entry(0x1000)
        
        exporter = HTMLCoverageExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "Function Coverage" in content
        assert "test_func" in content
    
    def test_export_with_executed_entries(self):
        """Test export with executed entries."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4, flags=CoverageFlags.NONE)
        collector.enable()
        collector.record_execution(0x1000)
        
        exporter = HTMLCoverageExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "executed" in content
        assert "✓" in content
    
    def test_export_with_not_executed_entries(self):
        """Test export with not executed entries."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        
        exporter = HTMLCoverageExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "not-executed" in content
        assert "✗" in content
    
    def test_export_string(self):
        """Test export_string method."""
        collector = CoverageCollector()
        exporter = HTMLCoverageExporter()
        
        result = exporter.export_string(collector)
        assert "<!DOCTYPE html>" in result
    
    def test_generate_summary_html(self):
        """Test _generate_summary_html."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        collector.enable()
        collector.record_execution(0x1000)
        
        exporter = HTMLCoverageExporter()
        summary = collector.get_coverage_summary()
        html = exporter._generate_summary_html(summary)
        
        assert "Coverage Summary" in html
        assert "Code Coverage" in html
    
    def test_generate_functions_html_empty(self):
        """Test _generate_functions_html with no functions."""
        collector = CoverageCollector()
        exporter = HTMLCoverageExporter()
        
        html = exporter._generate_functions_html(collector)
        assert "No functions tracked" in html
    
    def test_generate_entries_html_truncation(self):
        """Test _generate_entries_html truncates at max_entries."""
        collector = CoverageCollector()
        for i in range(100):
            collector.add_entry(0x1000 + i * 4, 4)
        
        exporter = HTMLCoverageExporter()
        html = exporter._generate_entries_html(collector, max_entries=10)
        
        assert "more entries" in html
    
    def test_generate_entries_html_empty(self):
        """Test _generate_entries_html with no entries."""
        collector = CoverageCollector()
        exporter = HTMLCoverageExporter()
        
        html = exporter._generate_entries_html(collector)
        assert "No entries tracked" in html
    
    def test_html_escape_title(self):
        """Test that title is HTML escaped."""
        exporter = HTMLCoverageExporter(title="<script>alert('xss')</script>")
        collector = CoverageCollector()
        
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "<script>" not in content
        assert "&lt;script&gt;" in content


# =============================================================================
# LCOVExporter Tests
# =============================================================================

class TestLCOVExporter:
    """Tests for LCOVExporter class."""
    
    def test_export_empty(self):
        """Test export with empty collector."""
        collector = CoverageCollector()
        exporter = LCOVExporter()
        
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        # Should be empty or minimal
        assert content == ""
    
    def test_export_with_entries(self):
        """Test export with entries."""
        collector = CoverageCollector()
        entry = collector.add_entry(0x1000, 4)
        entry.source_file = "test.c"
        entry.source_line = 10
        entry.hit_count = 5
        
        exporter = LCOVExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "SF:test.c" in content
        assert "DA:10,5" in content
        assert "end_of_record" in content
    
    def test_export_with_functions(self):
        """Test export with functions."""
        collector = CoverageCollector()
        func = collector.add_function("main", 0x1000, 0x1100)
        func.entry_count = 3
        entry = collector.add_entry(0x1000, 4)
        entry.source_file = "main.c"
        
        exporter = LCOVExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "SF:main.c" in content
        assert "FN:" in content
        assert "FNDA:3,main" in content
    
    def test_export_with_branches(self):
        """Test export with branches."""
        collector = CoverageCollector()
        entry = collector.add_entry(0x1000, 4)
        entry.source_file = "branch.c"
        entry.source_line = 20
        branch = collector.add_branch(0x1000, 0x1010, 0x1004)
        branch.taken_count = 2
        branch.not_taken_count = 1
        
        exporter = LCOVExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "BRDA:" in content
    
    def test_export_to_file(self):
        """Test export to file."""
        collector = CoverageCollector()
        entry = collector.add_entry(0x1000, 4)
        entry.source_file = "file.c"
        
        exporter = LCOVExporter()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.lcov', delete=False) as f:
            path = f.name
        
        try:
            exporter.export(collector, path)
            
            with open(path) as f:
                content = f.read()
            
            assert "SF:file.c" in content
        finally:
            Path(path).unlink()
    
    def test_export_unknown_source(self):
        """Test export with unknown source file."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)  # No source_file set
        
        exporter = LCOVExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "SF:unknown" in content
    
    def test_export_summary_lines(self):
        """Test export includes LF and LH summary lines."""
        collector = CoverageCollector()
        entry1 = collector.add_entry(0x1000, 4)
        entry1.source_file = "test.c"
        entry1.hit_count = 1
        entry2 = collector.add_entry(0x1004, 4)
        entry2.source_file = "test.c"
        
        exporter = LCOVExporter()
        buf = io.StringIO()
        exporter.export(collector, buf)
        
        content = buf.getvalue()
        assert "LF:2" in content  # 2 total entries
        assert "LH:1" in content  # 1 hit


# =============================================================================
# CoverageManager Tests
# =============================================================================

class TestCoverageManager:
    """Tests for CoverageManager class."""
    
    def test_init_default(self):
        """Test default initialization."""
        manager = CoverageManager()
        assert manager.collector is not None
        assert manager.collector.coverage_type == CoverageType.BASIC_BLOCK
        assert manager.is_collecting is False
    
    def test_init_with_type(self):
        """Test initialization with coverage type."""
        manager = CoverageManager(CoverageType.INSTRUCTION)
        assert manager.collector.coverage_type == CoverageType.INSTRUCTION
    
    def test_start_stop(self):
        """Test start and stop."""
        manager = CoverageManager()
        
        manager.start()
        assert manager.is_collecting is True
        
        manager.stop()
        assert manager.is_collecting is False
    
    def test_stop_adds_to_history(self):
        """Test that stop adds snapshot to history."""
        manager = CoverageManager()
        manager.start()
        manager.record_execution(0x1000)
        manager.stop()
        
        history = manager.get_history()
        assert len(history) == 1
    
    def test_reset(self):
        """Test reset."""
        manager = CoverageManager()
        manager.start()
        manager.record_execution(0x1000)
        manager.reset()
        
        assert manager.collector.total_entries == 0
    
    def test_add_module(self):
        """Test add_module."""
        manager = CoverageManager()
        manager.add_module("test.so", 0x1000, 0x1000)
        
        assert "test.so" in manager.collector._module_bases
    
    def test_add_function(self):
        """Test add_function."""
        manager = CoverageManager()
        func = manager.add_function("main", 0x1000, 0x1100)
        
        assert func.name == "main"
    
    def test_add_basic_block(self):
        """Test add_basic_block."""
        manager = CoverageManager()
        entry = manager.add_basic_block(0x1000, 4, CoverageFlags.LOOP_HEADER)
        
        assert entry.address == 0x1000
        assert entry.flags == CoverageFlags.LOOP_HEADER
    
    def test_add_branch(self):
        """Test add_branch."""
        manager = CoverageManager()
        branch = manager.add_branch(0x1000, 0x1010, 0x1004)
        
        assert branch.source_address == 0x1000
    
    def test_record_execution(self):
        """Test record_execution."""
        manager = CoverageManager()
        manager.start()
        manager.record_execution(0x1000, 4)
        
        assert manager.collector.total_instructions_executed == 1
    
    def test_record_branch(self):
        """Test record_branch."""
        manager = CoverageManager()
        manager.add_branch(0x1000, 0x1010, 0x1004)
        manager.start()
        manager.record_branch(0x1000, 0x1010)
        
        branch = manager.collector.get_branch(0x1000)
        assert branch.taken_count == 1
    
    def test_record_function_entry(self):
        """Test record_function_entry."""
        manager = CoverageManager()
        manager.add_function("main", 0x1000, 0x1100)
        manager.start()
        manager.record_function_entry(0x1000)
        
        func = manager.collector.get_function("main")
        assert func.entry_count == 1
    
    def test_get_summary(self):
        """Test get_summary."""
        manager = CoverageManager()
        manager.start()
        manager.record_execution(0x1000)
        
        summary = manager.get_summary()
        assert summary["total_instructions_executed"] == 1
    
    def test_diff_with_baseline_collector(self):
        """Test diff_with_baseline with collector."""
        baseline = CoverageCollector()
        baseline.add_entry(0x1000, 4)
        baseline.enable()
        baseline.record_execution(0x1000)
        
        manager = CoverageManager()
        manager.collector.add_entry(0x1000, 4)
        manager.collector.add_entry(0x1010, 4)
        manager.start()
        manager.record_execution(0x1010)
        
        diff = manager.diff_with_baseline(baseline)
        
        assert 0x1010 in diff.new_covered
        assert 0x1000 in diff.no_longer_covered
    
    def test_diff_with_baseline_dict(self):
        """Test diff_with_baseline with dict."""
        baseline_summary = {"coverage_percent": 50.0, "covered_entries": 5}
        
        manager = CoverageManager()
        manager.collector.add_entry(0x1000, 4)
        manager.start()
        manager.record_execution(0x1000)
        
        diff = manager.diff_with_baseline(baseline_summary)
        
        assert diff.baseline_summary == baseline_summary
    
    def test_register_exporter(self):
        """Test register_exporter."""
        manager = CoverageManager()
        custom_exporter = MagicMock(spec=CoverageExporter)
        
        manager.register_exporter("custom", custom_exporter)
        
        assert "custom" in manager._exporters
    
    def test_export_unknown_format(self):
        """Test export with unknown format."""
        manager = CoverageManager()
        
        with pytest.raises(ValueError, match="Unknown format"):
            manager.export("unknown_format", io.StringIO())
    
    def test_export_json(self):
        """Test export_json."""
        manager = CoverageManager()
        manager.collector.add_entry(0x1000, 4)
        
        buf = io.StringIO()
        manager.export_json(buf)
        
        buf.seek(0)
        data = json.load(buf)
        assert "summary" in data
    
    def test_export_html(self):
        """Test export_html."""
        manager = CoverageManager()
        
        buf = io.StringIO()
        manager.export_html(buf, title="Test Title")
        
        content = buf.getvalue()
        assert "Test Title" in content
    
    def test_export_lcov(self):
        """Test export_lcov."""
        manager = CoverageManager()
        entry = manager.add_basic_block(0x1000, 4)
        entry.source_file = "test.c"
        
        buf = io.StringIO()
        manager.export_lcov(buf)
        
        content = buf.getvalue()
        assert "SF:test.c" in content


# =============================================================================
# EmulatorCoverageIntegration Tests
# =============================================================================

class TestEmulatorCoverageIntegration:
    """Tests for EmulatorCoverageIntegration class."""
    
    def test_init(self):
        """Test initialization."""
        manager = CoverageManager()
        integration = EmulatorCoverageIntegration(manager)
        
        assert integration._manager is manager
        assert integration._hook_handles == []
    
    def test_install_hooks_block_hook(self):
        """Test install_hooks with block hook support."""
        manager = CoverageManager()
        integration = EmulatorCoverageIntegration(manager)
        
        emulator = MagicMock()
        emulator.add_block_hook.return_value = "handle1"
        
        integration.install_hooks(emulator)
        
        emulator.add_block_hook.assert_called_once()
        assert "handle1" in integration._hook_handles
    
    def test_install_hooks_code_hook_fallback(self):
        """Test install_hooks falls back to code hook."""
        manager = CoverageManager()
        integration = EmulatorCoverageIntegration(manager)
        
        emulator = MagicMock(spec=['add_code_hook'])
        emulator.add_code_hook.return_value = "handle2"
        
        integration.install_hooks(emulator)
        
        emulator.add_code_hook.assert_called_once()
        assert "handle2" in integration._hook_handles
    
    def test_install_hooks_no_hooks(self):
        """Test install_hooks when no hooks available."""
        manager = CoverageManager()
        integration = EmulatorCoverageIntegration(manager)
        
        emulator = MagicMock(spec=[])  # No hook methods
        
        # Should not raise
        integration.install_hooks(emulator)
        assert integration._hook_handles == []
    
    def test_remove_hooks(self):
        """Test remove_hooks."""
        manager = CoverageManager()
        integration = EmulatorCoverageIntegration(manager)
        
        emulator = MagicMock()
        emulator.add_block_hook.return_value = "handle1"
        
        integration.install_hooks(emulator)
        integration.remove_hooks(emulator)
        
        emulator.remove_hook.assert_called_once_with("handle1")
        assert integration._hook_handles == []
    
    def test_remove_hooks_no_remove_method(self):
        """Test remove_hooks when emulator has no remove method."""
        manager = CoverageManager()
        integration = EmulatorCoverageIntegration(manager)
        
        emulator = MagicMock(spec=['add_block_hook'])
        emulator.add_block_hook.return_value = "handle1"
        
        integration.install_hooks(emulator)
        integration._hook_handles = ["handle1"]
        
        # Should not raise
        integration.remove_hooks(emulator)
        assert integration._hook_handles == []
    
    def test_on_block_callback(self):
        """Test _on_block callback."""
        manager = CoverageManager()
        manager.start()
        integration = EmulatorCoverageIntegration(manager)
        
        integration._on_block(0x1000, 4)
        
        assert manager.collector.total_instructions_executed == 1
    
    def test_on_code_callback(self):
        """Test _on_code callback."""
        manager = CoverageManager()
        manager.start()
        integration = EmulatorCoverageIntegration(manager)
        
        integration._on_code(0x2000, 2)
        
        assert manager.collector.total_instructions_executed == 1


# =============================================================================
# Factory Function Tests
# =============================================================================

class TestCreateCoverageManager:
    """Tests for create_coverage_manager factory."""
    
    def test_default_type(self):
        """Test with default coverage type."""
        manager, integration = create_coverage_manager()
        
        assert isinstance(manager, CoverageManager)
        assert isinstance(integration, EmulatorCoverageIntegration)
        assert manager.collector.coverage_type == CoverageType.BASIC_BLOCK
    
    def test_custom_type(self):
        """Test with custom coverage type."""
        manager, integration = create_coverage_manager(CoverageType.INSTRUCTION)
        
        assert manager.collector.coverage_type == CoverageType.INSTRUCTION


# =============================================================================
# merge_coverage Tests
# =============================================================================

class TestMergeCoverage:
    """Tests for merge_coverage function."""
    
    def test_merge_empty(self):
        """Test merging no collectors."""
        result = merge_coverage()
        
        assert isinstance(result, CoverageCollector)
        assert result.total_entries == 0
    
    def test_merge_single(self):
        """Test merging single collector."""
        collector = CoverageCollector()
        collector.add_entry(0x1000, 4)
        collector.enable()
        collector.record_execution(0x1000)
        
        result = merge_coverage(collector)
        
        assert result.total_entries == 1
    
    def test_merge_multiple_entries(self):
        """Test merging multiple collectors with entries."""
        c1 = CoverageCollector()
        c1.add_entry(0x1000, 4)
        c1.enable()
        c1.record_execution(0x1000)
        
        c2 = CoverageCollector()
        c2.add_entry(0x1000, 4)
        c2.add_entry(0x1010, 4)
        c2.enable()
        c2.record_execution(0x1000)
        c2.record_execution(0x1010)
        
        result = merge_coverage(c1, c2)
        
        assert result.total_entries == 2
        entry = result.get_entry(0x1000)
        assert entry.hit_count == 2  # Combined hits
    
    def test_merge_branches(self):
        """Test merging branch coverage."""
        c1 = CoverageCollector()
        branch1 = c1.add_branch(0x1000, 0x1010, 0x1004)
        branch1.taken_count = 2
        
        c2 = CoverageCollector()
        branch2 = c2.add_branch(0x1000, 0x1010, 0x1004)
        branch2.not_taken_count = 3
        
        result = merge_coverage(c1, c2)
        
        branch = result.get_branch(0x1000)
        assert branch.taken_count == 2
        assert branch.not_taken_count == 3
    
    def test_merge_functions(self):
        """Test merging function coverage."""
        c1 = CoverageCollector()
        func1 = c1.add_function("main", 0x1000, 0x1100)
        func1.entry_count = 5
        
        c2 = CoverageCollector()
        func2 = c2.add_function("main", 0x1000, 0x1100)
        func2.entry_count = 3
        
        result = merge_coverage(c1, c2)
        
        func = result.get_function("main")
        assert func.entry_count == 8
    
    def test_merge_modules(self):
        """Test merging module bases."""
        c1 = CoverageCollector()
        c1.add_module("libc.so", 0x7F000000)
        
        c2 = CoverageCollector()
        c2.add_module("libm.so", 0x7F100000)
        
        result = merge_coverage(c1, c2)
        
        assert "libc.so" in result._module_bases
        assert "libm.so" in result._module_bases
    
    def test_merge_instruction_count(self):
        """Test merging instruction counts."""
        c1 = CoverageCollector()
        c1.enable()
        c1.record_execution(0x1000)
        c1.record_execution(0x1004)
        
        c2 = CoverageCollector()
        c2.enable()
        c2.record_execution(0x1000)
        
        result = merge_coverage(c1, c2)
        
        assert result._total_instructions == 3
    
    def test_merge_preserves_entry_attributes(self):
        """Test that merge preserves entry attributes."""
        c1 = CoverageCollector()
        entry = c1.add_entry(0x1000, 4, CoverageFlags.CALL)
        entry.source_file = "test.c"
        entry.source_line = 10
        entry.function_name = "func"
        
        result = merge_coverage(c1)
        
        merged_entry = result.get_entry(0x1000)
        assert merged_entry.flags == CoverageFlags.CALL
        assert merged_entry.source_file == "test.c"
        assert merged_entry.source_line == 10
        assert merged_entry.function_name == "func"
