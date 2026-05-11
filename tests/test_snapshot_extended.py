"""
Extended tests for analysis/snapshot.py to improve coverage.
"""

import pytest
from unittest.mock import MagicMock, patch
import zlib


class TestSnapshotTypeEnum:
    """Tests for SnapshotType enum."""
    
    def test_snapshot_types(self):
        """Test SnapshotType enum values."""
        from pyunidbg.analysis.snapshot import SnapshotType
        
        assert SnapshotType.FULL.name == "FULL"
        assert SnapshotType.DIFFERENTIAL.name == "DIFFERENTIAL"
        assert SnapshotType.CHECKPOINT.name == "CHECKPOINT"


class TestMemoryRegion:
    """Tests for MemoryRegion dataclass."""
    
    def test_create_region(self):
        """Test creating a MemoryRegion."""
        from pyunidbg.analysis.snapshot import MemoryRegion
        
        region = MemoryRegion(
            address=0x1000,
            size=100,
            data=b"test data"
        )
        assert region.address == 0x1000
        assert region.size == 100
        assert region.data == b"test data"
        assert region.permissions == 7
    
    def test_compress(self):
        """Test MemoryRegion.compress()."""
        from pyunidbg.analysis.snapshot import MemoryRegion
        
        data = b"A" * 1000  # Repetitive data compresses well
        region = MemoryRegion(address=0x1000, size=1000, data=data)
        compressed = region.compress()
        
        assert len(compressed) < len(data)
        assert zlib.decompress(compressed) == data
    
    def test_decompress(self):
        """Test MemoryRegion.decompress()."""
        from pyunidbg.analysis.snapshot import MemoryRegion
        
        data = b"test data"
        compressed = zlib.compress(data)
        
        region = MemoryRegion.decompress(0x1000, len(data), compressed)
        assert region.address == 0x1000
        assert region.data == data
    
    def test_hash(self):
        """Test MemoryRegion.hash()."""
        from pyunidbg.analysis.snapshot import MemoryRegion
        
        region1 = MemoryRegion(address=0x1000, size=4, data=b"test")
        region2 = MemoryRegion(address=0x2000, size=4, data=b"test")
        region3 = MemoryRegion(address=0x1000, size=4, data=b"diff")
        
        assert region1.hash() == region2.hash()  # Same data
        assert region1.hash() != region3.hash()  # Different data


class TestRegisterState:
    """Tests for RegisterState dataclass."""
    
    def test_create_register_state(self):
        """Test creating a RegisterState."""
        from pyunidbg.analysis.snapshot import RegisterState
        
        regs = RegisterState()
        assert regs.x0 == 0
        assert regs.pc == 0
        assert regs.is_64bit == True
    
    def test_to_dict_64bit(self):
        """Test RegisterState.to_dict() for 64-bit."""
        from pyunidbg.analysis.snapshot import RegisterState
        
        regs = RegisterState(x0=1, x1=2, sp=0x1000, pc=0x2000, is_64bit=True)
        d = regs.to_dict()
        
        assert d['x0'] == 1
        assert d['x1'] == 2
        assert d['sp'] == 0x1000
        assert d['pc'] == 0x2000
        assert d['is_64bit'] == True
    
    def test_to_dict_32bit(self):
        """Test RegisterState.to_dict() for 32-bit."""
        from pyunidbg.analysis.snapshot import RegisterState
        
        regs = RegisterState(r0=1, r1=2, r13=0x1000, r15=0x2000, is_64bit=False)
        d = regs.to_dict()
        
        assert d['r0'] == 1
        assert d['r1'] == 2
        assert d['r13'] == 0x1000
        assert d['r15'] == 0x2000
        assert d['is_64bit'] == False
    
    def test_from_dict(self):
        """Test RegisterState.from_dict()."""
        from pyunidbg.analysis.snapshot import RegisterState
        
        data = {'x0': 100, 'x1': 200, 'is_64bit': True}
        regs = RegisterState.from_dict(data)
        assert regs.x0 == 100
        assert regs.x1 == 200


class TestSnapshot:
    """Tests for Snapshot dataclass."""
    
    def test_create_snapshot(self):
        """Test creating a Snapshot."""
        from pyunidbg.analysis.snapshot import Snapshot, SnapshotType, RegisterState
        
        snap = Snapshot(
            id="test123",
            name="Test Snapshot",
            snapshot_type=SnapshotType.FULL,
            timestamp=1234567890.0
        )
        assert snap.id == "test123"
        assert snap.name == "Test Snapshot"
        assert snap.snapshot_type == SnapshotType.FULL
    
    def test_size_bytes(self):
        """Test Snapshot.size_bytes()."""
        from pyunidbg.analysis.snapshot import Snapshot, SnapshotType, MemoryRegion
        
        snap = Snapshot(
            id="test",
            name="test",
            snapshot_type=SnapshotType.FULL,
            timestamp=0.0,
            memory_regions=[
                MemoryRegion(0x1000, 100, b"A" * 100),
                MemoryRegion(0x2000, 50, b"B" * 50),
            ]
        )
        assert snap.size_bytes() == 150
    
    def test_to_dict(self):
        """Test Snapshot.to_dict()."""
        from pyunidbg.analysis.snapshot import Snapshot, SnapshotType
        
        snap = Snapshot(
            id="test123",
            name="Test",
            snapshot_type=SnapshotType.FULL,
            timestamp=1234567890.0,
            description="A test snapshot",
            tags=["tag1", "tag2"]
        )
        d = snap.to_dict()
        
        assert d['id'] == "test123"
        assert d['name'] == "Test"
        assert d['type'] == "FULL"
        assert d['description'] == "A test snapshot"
        assert d['tags'] == ["tag1", "tag2"]


class TestSnapshotManager:
    """Tests for SnapshotManager class."""
    
    @pytest.fixture
    def manager(self):
        from pyunidbg.analysis.snapshot import SnapshotManager
        from pyunidbg.analysis.timewarp import TimeWarp
        
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        emulator.memory.get_regions.return_value = []
        
        timewarp = MagicMock()
        timewarp.instruction_count = 0
        timewarp.capture_state.return_value = None
        
        return SnapshotManager(emulator, timewarp)
    
    def test_init(self, manager):
        """Test SnapshotManager initialization."""
        assert len(manager._snapshots) == 0
        assert manager.page_size == 4096
        assert manager.compress == True
    
    def test_snapshots_property(self, manager):
        """Test snapshots property."""
        assert manager.snapshots == []
    
    def test_stats_property(self, manager):
        """Test stats property."""
        stats = manager.stats
        assert stats['snapshots_taken'] == 0
        assert stats['snapshots_restored'] == 0
    
    def test_take_snapshot(self, manager):
        """Test taking a snapshot."""
        snap_id = manager.take("test_snap")
        
        assert snap_id is not None
        assert len(manager._snapshots) == 1
        assert manager.stats['snapshots_taken'] == 1
    
    def test_take_snapshot_default_name(self, manager):
        """Test taking snapshot with default name."""
        snap_id = manager.take()
        
        snap = manager.get(snap_id)
        assert snap.name.startswith("snapshot_")
    
    def test_restore_snapshot(self, manager):
        """Test restoring a snapshot."""
        snap_id = manager.take("test_snap")
        
        result = manager.restore(snap_id)
        assert result == True
        assert manager.stats['snapshots_restored'] == 1
    
    def test_restore_nonexistent(self, manager):
        """Test restoring non-existent snapshot."""
        result = manager.restore("nonexistent")
        assert result == False
    
    def test_delete_snapshot(self, manager):
        """Test deleting a snapshot."""
        snap_id = manager.take("test_snap")
        
        result = manager.delete(snap_id)
        assert result == True
        assert len(manager._snapshots) == 0
    
    def test_delete_nonexistent(self, manager):
        """Test deleting non-existent snapshot."""
        result = manager.delete("nonexistent")
        assert result == False
    
    def test_get_snapshot(self, manager):
        """Test getting a snapshot."""
        snap_id = manager.take("test_snap")
        
        snap = manager.get(snap_id)
        assert snap is not None
        assert snap.id == snap_id
    
    def test_find_by_name(self, manager):
        """Test finding snapshot by name."""
        manager.take("test_snap")
        
        snap = manager.find_by_name("test_snap")
        assert snap is not None
        assert snap.name == "test_snap"
    
    def test_find_by_name_not_found(self, manager):
        """Test finding non-existent snapshot by name."""
        snap = manager.find_by_name("nonexistent")
        assert snap is None


class TestSnapshotManagerCapture:
    """Tests for SnapshotManager capture methods."""
    
    @pytest.fixture
    def manager(self):
        from pyunidbg.analysis.snapshot import SnapshotManager
        
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        emulator.memory.get_regions.return_value = []
        
        # Mock register reads
        emulator.regs = MagicMock()
        for i in range(31):
            setattr(emulator.regs, f'x{i}', i)
        emulator.regs.sp = 0x7fff0000
        emulator.regs.pc = 0x1000
        
        timewarp = MagicMock()
        timewarp.instruction_count = 1000
        timewarp.capture_state.return_value = None
        
        return SnapshotManager(emulator, timewarp)
    
    def test_capture_registers_64bit(self, manager):
        """Test capturing 64-bit registers."""
        snap_id = manager.take("test")
        snap = manager.get(snap_id)
        
        assert snap.registers.is_64bit == True


class TestSnapshotManagerDifferential:
    """Tests for differential snapshot functionality."""
    
    @pytest.fixture
    def manager(self):
        from pyunidbg.analysis.snapshot import SnapshotManager, SnapshotType
        
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        emulator.memory.get_regions.return_value = []
        
        timewarp = MagicMock()
        timewarp.instruction_count = 0
        timewarp.capture_state.return_value = None
        
        return SnapshotManager(emulator, timewarp)
    
    def test_take_differential_no_parent(self, manager):
        """Test taking differential snapshot without parent."""
        from pyunidbg.analysis.snapshot import SnapshotType
        
        # No parent exists, should still work
        snap_id = manager.take("test", snapshot_type=SnapshotType.DIFFERENTIAL)
        snap = manager.get(snap_id)
        
        # Without parent, it becomes a full snapshot
        assert snap is not None
    
    def test_take_differential_with_parent(self, manager):
        """Test taking differential snapshot with parent."""
        from pyunidbg.analysis.snapshot import SnapshotType
        
        # First take a full snapshot
        parent_id = manager.take("parent", snapshot_type=SnapshotType.FULL)
        
        # Then take a differential
        diff_id = manager.take("diff", snapshot_type=SnapshotType.DIFFERENTIAL)
        diff_snap = manager.get(diff_id)
        
        assert diff_snap.parent_id == parent_id


class TestSnapshotDeletionDependency:
    """Tests for snapshot deletion with dependencies."""
    
    @pytest.fixture
    def manager(self):
        from pyunidbg.analysis.snapshot import SnapshotManager, SnapshotType
        
        emulator = MagicMock()
        emulator.is_64bit = True
        emulator.memory = MagicMock()
        emulator.memory.get_regions.return_value = []
        
        timewarp = MagicMock()
        timewarp.instruction_count = 0
        timewarp.capture_state.return_value = None
        
        return SnapshotManager(emulator, timewarp)
    
    def test_delete_with_dependent(self, manager):
        """Test deleting snapshot that has dependent snapshot."""
        from pyunidbg.analysis.snapshot import SnapshotType
        
        # Create parent
        parent_id = manager.take("parent", snapshot_type=SnapshotType.FULL)
        
        # Create child differential
        manager.take("child", snapshot_type=SnapshotType.DIFFERENTIAL)
        
        # Try to delete parent - should fail
        result = manager.delete(parent_id)
        assert result == False
