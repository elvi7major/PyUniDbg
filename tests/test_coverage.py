"""Tests for Code Coverage Tracking."""

import pytest
import tempfile
import os
import json
from pyunidbg.analysis.coverage import (
    CoverageTracker, CoverageMode, CoverageEntry,
    BasicBlock, ModuleInfo, CoverageStats,
    create_coverage_tracker
)


class TestCoverageMode:
    """Test coverage mode enum."""
    
    def test_coverage_modes(self):
        """Test coverage mode values."""
        assert CoverageMode.INSTRUCTION.value == 'instruction'
        assert CoverageMode.BASIC_BLOCK.value == 'basic_block'
        assert CoverageMode.FUNCTION.value == 'function'
        assert CoverageMode.EDGE.value == 'edge'


class TestCoverageEntry:
    """Test coverage entry dataclass."""
    
    def test_entry_creation(self):
        """Test creating coverage entry."""
        entry = CoverageEntry(address=0x1000, size=4)
        assert entry.address == 0x1000
        assert entry.size == 4
        assert entry.hit_count == 1
        assert entry.module_id == 0
    
    def test_entry_with_hits(self):
        """Test entry with hit count."""
        entry = CoverageEntry(address=0x1000, size=4, hit_count=5)
        assert entry.hit_count == 5
    
    def test_entry_hash(self):
        """Test entry hashing."""
        e1 = CoverageEntry(address=0x1000, size=4)
        e2 = CoverageEntry(address=0x1000, size=4)
        assert hash(e1) == hash(e2)


class TestBasicBlock:
    """Test basic block dataclass."""
    
    def test_block_creation(self):
        """Test creating basic block."""
        block = BasicBlock(start=0x1000, end=0x1010, size=16)
        assert block.start == 0x1000
        assert block.end == 0x1010
        assert block.size == 16
        assert block.hit_count == 0
    
    def test_block_with_hits(self):
        """Test block with hit count."""
        block = BasicBlock(
            start=0x1000,
            end=0x1010,
            size=16,
            hit_count=10
        )
        assert block.hit_count == 10
    
    def test_block_with_module(self):
        """Test block with module ID."""
        block = BasicBlock(
            start=0x1000,
            end=0x1010,
            size=16,
            module_id=2
        )
        assert block.module_id == 2
    
    def test_block_hash(self):
        """Test block hashing."""
        b1 = BasicBlock(start=0x1000, end=0x1010, size=16)
        b2 = BasicBlock(start=0x1000, end=0x1010, size=16)
        assert hash(b1) == hash(b2)


class TestModuleInfo:
    """Test module info dataclass."""
    
    def test_module_creation(self):
        """Test creating module info."""
        module = ModuleInfo(
            id=0,
            name="libnative.so",
            base=0x40000000,
            size=0x10000
        )
        assert module.id == 0
        assert module.name == "libnative.so"
        assert module.base == 0x40000000
        assert module.size == 0x10000
    
    def test_module_with_path(self):
        """Test module with path."""
        module = ModuleInfo(
            id=1,
            name="libtest.so",
            base=0x50000000,
            size=0x8000,
            path="/system/lib64/libtest.so"
        )
        assert module.path == "/system/lib64/libtest.so"


class TestCoverageStats:
    """Test coverage statistics."""
    
    def test_stats_creation(self):
        """Test creating coverage stats."""
        stats = CoverageStats()
        assert stats.total_instructions == 0
        assert stats.unique_instructions == 0
        assert stats.total_blocks == 0
        assert stats.unique_blocks == 0
    
    def test_stats_duration(self):
        """Test duration calculation."""
        stats = CoverageStats(
            start_time=100.0,
            end_time=105.5
        )
        assert stats.duration == 5.5


class TestCoverageTrackerCreation:
    """Test coverage tracker creation."""
    
    def test_tracker_creation(self):
        """Test creating coverage tracker with mock emulator."""
        # Create a mock emulator
        class MockEmulator:
            pass
        
        emu = MockEmulator()
        tracker = CoverageTracker(emu)
        
        assert tracker.emulator == emu
        assert tracker.mode == CoverageMode.BASIC_BLOCK
        assert tracker.is_active is False
    
    def test_tracker_instruction_mode(self):
        """Test instruction-level tracking mode."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(
            MockEmulator(),
            mode=CoverageMode.INSTRUCTION
        )
        assert tracker.mode == CoverageMode.INSTRUCTION
    
    def test_tracker_edge_mode(self):
        """Test edge tracking mode."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(
            MockEmulator(),
            mode=CoverageMode.EDGE
        )
        assert tracker.mode == CoverageMode.EDGE


class TestModuleManagement:
    """Test module management."""
    
    def test_add_module(self):
        """Test adding a module."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        module_id = tracker.add_module(
            name="libnative.so",
            base=0x40000000,
            size=0x10000
        )
        
        assert module_id == 0
        assert 0 in tracker._modules
        assert tracker._modules[0].name == "libnative.so"
        assert tracker._modules[0].base == 0x40000000
    
    def test_add_multiple_modules(self):
        """Test adding multiple modules."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        id1 = tracker.add_module("lib1.so", 0x40000000, 0x10000)
        id2 = tracker.add_module("lib2.so", 0x50000000, 0x20000)
        
        assert id1 == 0
        assert id2 == 1
        assert len(tracker._modules) == 2


class TestCoverageRecording:
    """Test coverage recording (manual)."""
    
    def test_record_block(self):
        """Test recording a basic block."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker.add_module("test.so", 0x1000, 0x1000)
        
        # Manually record a block
        tracker._record_block(0x1000, 16)
        
        assert len(tracker._blocks) == 1
        assert 0x1000 in tracker._blocks
        assert tracker._blocks[0x1000].size == 16
        assert tracker._blocks[0x1000].hit_count == 1
    
    def test_record_block_multiple_hits(self):
        """Test recording same block multiple times."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        
        tracker._record_block(0x1000, 16)
        tracker._record_block(0x1000, 16)
        tracker._record_block(0x1000, 16)
        
        assert len(tracker._blocks) == 1
        assert tracker._blocks[0x1000].hit_count == 3
    
    def test_record_instruction(self):
        """Test recording an instruction."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator(), mode=CoverageMode.INSTRUCTION)
        
        tracker._record_instruction(0x1000, 4)
        
        assert len(tracker._instructions) == 1
        assert 0x1000 in tracker._instructions
    
    def test_edge_tracking(self):
        """Test edge tracking."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator(), mode=CoverageMode.EDGE)
        
        tracker._record_block(0x1000, 16)
        tracker._record_block(0x1010, 16)
        tracker._record_block(0x1020, 16)
        
        assert len(tracker._edges) == 2
        assert (0x1000, 0x1010) in tracker._edges
        assert (0x1010, 0x1020) in tracker._edges


class TestCoverageQueries:
    """Test coverage queries."""
    
    def test_get_hot_blocks(self):
        """Test getting hottest blocks."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        
        # Record blocks with different hit counts
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16, hit_count=100)
        tracker._blocks[0x2000] = BasicBlock(0x2000, 0x2010, 16, hit_count=50)
        tracker._blocks[0x3000] = BasicBlock(0x3000, 0x3010, 16, hit_count=200)
        
        hot = tracker.get_hot_blocks(top_n=2)
        
        assert len(hot) == 2
        assert hot[0].start == 0x3000  # 200 hits
        assert hot[1].start == 0x1000  # 100 hits
    
    def test_contains(self):
        """Test checking if address was covered."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16)
        
        assert tracker.contains(0x1000) is True
        assert tracker.contains(0x2000) is False
    
    def test_get_addresses(self):
        """Test getting all covered addresses."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16)
        tracker._blocks[0x2000] = BasicBlock(0x2000, 0x2010, 16)
        
        addrs = tracker.get_addresses()
        
        assert 0x1000 in addrs
        assert 0x2000 in addrs
        assert len(addrs) == 2


class TestCoverageReset:
    """Test coverage reset."""
    
    def test_reset(self):
        """Test resetting coverage data."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16)
        tracker._instructions[0x1000] = CoverageEntry(0x1000, 4)
        
        tracker.reset()
        
        assert len(tracker._blocks) == 0
        assert len(tracker._instructions) == 0


class TestCoverageMerge:
    """Test coverage merging."""
    
    def test_merge_trackers(self):
        """Test merging two coverage trackers."""
        class MockEmulator:
            pass
        
        tracker1 = CoverageTracker(MockEmulator())
        tracker1._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16, hit_count=5)
        
        tracker2 = CoverageTracker(MockEmulator())
        tracker2._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16, hit_count=3)
        tracker2._blocks[0x2000] = BasicBlock(0x2000, 0x2010, 16, hit_count=1)
        
        tracker1.merge(tracker2)
        
        assert len(tracker1._blocks) == 2
        assert tracker1._blocks[0x1000].hit_count == 8  # 5 + 3
        assert tracker1._blocks[0x2000].hit_count == 1


class TestCoverageExport:
    """Test coverage export functions."""
    
    def test_export_json(self):
        """Test JSON export."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker.add_module("test.so", 0x1000, 0x1000)
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16, hit_count=5, module_id=0)
        tracker._update_stats()
        
        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            filename = f.name
        
        try:
            tracker.export_json(filename)
            
            with open(filename, 'r') as f:
                data = json.load(f)
            
            assert data['version'] == 1
            assert len(data['modules']) == 1
            assert len(data['blocks']) == 1
            assert data['blocks'][0]['start'] == '0x1000'
            assert data['blocks'][0]['hits'] == 5
        finally:
            os.unlink(filename)
    
    def test_export_lcov(self):
        """Test LCOV export."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker.add_module("test.so", 0x1000, 0x1000)
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16, hit_count=5, module_id=0)
        
        with tempfile.NamedTemporaryFile(suffix='.lcov', delete=False) as f:
            filename = f.name
        
        try:
            tracker.export_lcov(filename)
            
            with open(filename, 'r') as f:
                content = f.read()
            
            assert 'SF:test.so' in content
            assert 'DA:0,5' in content  # offset=0 relative to base, hit_count=5
            assert 'end_of_record' in content
        finally:
            os.unlink(filename)
    
    def test_export_drcov(self):
        """Test DrCov export."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker.add_module("test.so", 0x1000, 0x1000)
        tracker._blocks[0x1100] = BasicBlock(0x1100, 0x1110, 16, hit_count=1, module_id=0)
        
        with tempfile.NamedTemporaryFile(suffix='.drcov', delete=False) as f:
            filename = f.name
        
        try:
            tracker.export_drcov(filename)
            
            with open(filename, 'rb') as f:
                content = f.read()
            
            # Check header
            assert b'DRCOV VERSION: 2' in content
            assert b'DRCOV FLAVOR: drcov' in content
            assert b'Module Table:' in content
            assert b'BB Table: 1 bbs' in content
        finally:
            os.unlink(filename)
    
    def test_export_ida_script(self):
        """Test IDA Python script export."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16)
        
        with tempfile.NamedTemporaryFile(suffix='.py', delete=False) as f:
            filename = f.name
        
        try:
            tracker.export_ida_script(filename)
            
            with open(filename, 'r') as f:
                content = f.read()
            
            assert 'import idaapi' in content
            assert 'covered_blocks' in content
            assert '0x1000' in content
        finally:
            os.unlink(filename)
    
    def test_export_binary_ninja(self):
        """Test Binary Ninja export."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker.add_module("test.so", 0x1000, 0x1000)
        tracker._blocks[0x1100] = BasicBlock(0x1100, 0x1110, 16, module_id=0)
        
        with tempfile.NamedTemporaryFile(suffix='.covdb', delete=False) as f:
            filename = f.name
        
        try:
            tracker.export_binary_ninja(filename)
            
            with open(filename, 'r') as f:
                data = json.load(f)
            
            assert data['version'] == 1
            assert len(data['coverage']) == 1
            assert data['coverage'][0]['module'] == 'test.so'
            assert data['coverage'][0]['offset'] == 0x100  # 0x1100 - 0x1000
        finally:
            os.unlink(filename)


class TestCreateCoverageTracker:
    """Test convenience function."""
    
    def test_create_block_mode(self):
        """Test creating tracker with block mode."""
        class MockEmulator:
            pass
        
        tracker = create_coverage_tracker(MockEmulator(), mode='block')
        assert tracker.mode == CoverageMode.BASIC_BLOCK
    
    def test_create_instruction_mode(self):
        """Test creating tracker with instruction mode."""
        class MockEmulator:
            pass
        
        tracker = create_coverage_tracker(MockEmulator(), mode='instruction')
        assert tracker.mode == CoverageMode.INSTRUCTION
    
    def test_create_edge_mode(self):
        """Test creating tracker with edge mode."""
        class MockEmulator:
            pass
        
        tracker = create_coverage_tracker(MockEmulator(), mode='edge')
        assert tracker.mode == CoverageMode.EDGE


class TestCoverageStats:
    """Test coverage statistics updates."""
    
    def test_stats_update(self):
        """Test stats are updated correctly."""
        class MockEmulator:
            pass
        
        tracker = CoverageTracker(MockEmulator())
        tracker._blocks[0x1000] = BasicBlock(0x1000, 0x1010, 16)
        tracker._blocks[0x2000] = BasicBlock(0x2000, 0x2010, 16)
        tracker._instructions[0x1000] = CoverageEntry(0x1000, 4)
        
        stats = tracker.stats
        
        assert stats.unique_blocks == 2
        assert stats.unique_instructions == 1
