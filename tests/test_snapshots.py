"""Tests for Snapshot and Restore functionality."""

import pytest
import tempfile
import os
import zlib
from pyunidbg.core.snapshots import (
    SnapshotManager, Snapshot, SnapshotDiff, SnapshotFlags,
    MemoryRegion, RegisterState, QuickSnapshot,
    create_snapshot_manager
)


class TestSnapshotFlags:
    """Test snapshot flags enum."""
    
    def test_flags_exist(self):
        """Test flag values exist."""
        assert SnapshotFlags.REGISTERS is not None
        assert SnapshotFlags.MEMORY is not None
        assert SnapshotFlags.MEMORY_MAP is not None
        assert SnapshotFlags.HOOKS is not None
        assert SnapshotFlags.ALL is not None


class TestMemoryRegion:
    """Test memory region dataclass."""
    
    def test_region_creation(self):
        """Test creating memory region."""
        region = MemoryRegion(
            address=0x40000000,
            size=0x1000,
            perms=7,  # RWX
            data=b'\x00' * 0x1000
        )
        assert region.address == 0x40000000
        assert region.size == 0x1000
        assert region.perms == 7
        assert len(region.data) == 0x1000
        assert region.compressed is False
    
    def test_region_compress(self):
        """Test compressing region."""
        # Create region with compressible data
        data = b'\x00' * 0x1000
        region = MemoryRegion(
            address=0x40000000,
            size=0x1000,
            perms=7,
            data=data
        )
        
        compressed = region.compress()
        
        assert compressed.compressed is True
        assert len(compressed.data) < len(data)  # Zeros compress well
    
    def test_region_decompress(self):
        """Test decompressing region."""
        original_data = b'\x00' * 0x1000
        region = MemoryRegion(
            address=0x40000000,
            size=0x1000,
            perms=7,
            data=original_data
        )
        
        compressed = region.compress()
        decompressed = compressed.decompress()
        
        assert decompressed.compressed is False
        assert decompressed.data == original_data
    
    def test_region_already_compressed(self):
        """Test compressing already compressed region."""
        data = zlib.compress(b'\x00' * 100)
        region = MemoryRegion(
            address=0x40000000,
            size=100,
            perms=7,
            data=data,
            compressed=True
        )
        
        # Should return same region
        result = region.compress()
        assert result.data == data
    
    def test_region_already_decompressed(self):
        """Test decompressing already decompressed region."""
        data = b'\x00' * 100
        region = MemoryRegion(
            address=0x40000000,
            size=100,
            perms=7,
            data=data,
            compressed=False
        )
        
        result = region.decompress()
        assert result.data == data


class TestRegisterState:
    """Test register state dataclass."""
    
    def test_register_state_creation(self):
        """Test creating register state."""
        state = RegisterState()
        assert state.arch == "arm64"
        assert state.pc == 0
        assert state.sp == 0
        assert state.flags == 0
        assert len(state.general) == 0
    
    def test_register_state_with_values(self):
        """Test register state with values."""
        state = RegisterState(
            arch="arm",
            pc=0x40001000,
            sp=0x80000000,
            flags=0x200,
            general={0: 0x1234, 1: 0x5678}
        )
        
        assert state.arch == "arm"
        assert state.pc == 0x40001000
        assert state.sp == 0x80000000
        assert state.general[0] == 0x1234


class TestSnapshot:
    """Test snapshot dataclass."""
    
    def test_snapshot_creation(self):
        """Test creating snapshot."""
        snap = Snapshot(
            id="snap_1",
            name="test_snapshot",
            timestamp=1234567890.0,
            arch="arm64"
        )
        
        assert snap.id == "snap_1"
        assert snap.name == "test_snapshot"
        assert snap.timestamp == 1234567890.0
        assert snap.arch == "arm64"
    
    def test_snapshot_with_description(self):
        """Test snapshot with description and tags."""
        snap = Snapshot(
            id="snap_1",
            name="before_call",
            timestamp=1234567890.0,
            arch="arm64",
            description="Saved before calling dangerous function",
            tags=["debug", "risky"]
        )
        
        assert snap.description == "Saved before calling dangerous function"
        assert "debug" in snap.tags
        assert "risky" in snap.tags
    
    def test_snapshot_get_size(self):
        """Test getting snapshot size."""
        snap = Snapshot(
            id="snap_1",
            name="test",
            timestamp=1234567890.0,
            arch="arm64",
            memory_regions=[
                MemoryRegion(0x1000, 100, 7, b'\x00' * 100),
                MemoryRegion(0x2000, 200, 7, b'\x00' * 200)
            ]
        )
        
        assert snap.get_size() == 300


class TestSnapshotDiff:
    """Test snapshot diff dataclass."""
    
    def test_diff_creation(self):
        """Test creating snapshot diff."""
        diff = SnapshotDiff(
            snapshot_a_id="snap_1",
            snapshot_b_id="snap_2"
        )
        
        assert diff.snapshot_a_id == "snap_1"
        assert diff.snapshot_b_id == "snap_2"
        assert len(diff.register_changes) == 0
        assert len(diff.memory_changes) == 0
    
    def test_diff_with_register_changes(self):
        """Test diff with register changes."""
        diff = SnapshotDiff(
            snapshot_a_id="snap_1",
            snapshot_b_id="snap_2",
            register_changes={
                'x0': (0x1234, 0x5678),
                'pc': (0x40001000, 0x40001004)
            }
        )
        
        assert len(diff.register_changes) == 2
        assert diff.register_changes['x0'] == (0x1234, 0x5678)
    
    def test_diff_with_memory_changes(self):
        """Test diff with memory region changes."""
        diff = SnapshotDiff(
            snapshot_a_id="snap_1",
            snapshot_b_id="snap_2",
            added_regions=[(0x50000000, 0x1000)],
            removed_regions=[(0x60000000, 0x2000)]
        )
        
        assert len(diff.added_regions) == 1
        assert len(diff.removed_regions) == 1


class TestSnapshotManagerCreation:
    """Test snapshot manager creation."""
    
    def test_manager_creation(self):
        """Test creating snapshot manager."""
        class MockEmulator:
            arch = "arm64"
        
        manager = SnapshotManager(MockEmulator())
        
        assert manager.count == 0
        assert manager.max_snapshots == 100
        assert manager.compress is True
    
    def test_manager_custom_settings(self):
        """Test manager with custom settings."""
        class MockEmulator:
            arch = "arm"
        
        manager = SnapshotManager(
            MockEmulator(),
            max_snapshots=50,
            compress=False
        )
        
        assert manager.max_snapshots == 50
        assert manager.compress is False
    
    def test_create_snapshot_manager_function(self):
        """Test convenience function."""
        class MockEmulator:
            arch = "arm64"
        
        manager = create_snapshot_manager(MockEmulator())
        assert isinstance(manager, SnapshotManager)


class TestSnapshotManagerOperations:
    """Test snapshot manager operations with mock emulator."""
    
    def create_mock_emulator(self):
        """Create a mock emulator for testing."""
        class MockUC:
            def mem_regions(self):
                return [(0x40000000, 0x40000FFF, 7)]
            
            def mem_read(self, addr, size):
                return bytes(size)
            
            def mem_write(self, addr, data):
                pass
        
        class MockEmulator:
            arch = "arm64"
            _uc = MockUC()
            
            def reg_read(self, reg_id):
                return 0x1234
            
            def reg_write(self, reg_id, value):
                pass
        
        return MockEmulator()
    
    def test_save_snapshot(self):
        """Test saving a snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        snap_id = manager.save("test_save")
        
        assert snap_id.startswith("snap_")
        assert manager.count == 1
        
        snap = manager.get(snap_id)
        assert snap is not None
        assert snap.name == "test_save"
    
    def test_save_with_description(self):
        """Test saving snapshot with description."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        snap_id = manager.save(
            name="before_call",
            description="Before calling func",
            tags=["debug"]
        )
        
        snap = manager.get(snap_id)
        assert snap.description == "Before calling func"
        assert "debug" in snap.tags
    
    def test_restore_snapshot(self):
        """Test restoring a snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        snap_id = manager.save("test_restore")
        result = manager.restore(snap_id)
        
        assert result is True
    
    def test_restore_nonexistent(self):
        """Test restoring non-existent snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        result = manager.restore("nonexistent")
        
        assert result is False
    
    def test_delete_snapshot(self):
        """Test deleting a snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        snap_id = manager.save("to_delete")
        assert manager.count == 1
        
        result = manager.delete(snap_id)
        
        assert result is True
        assert manager.count == 0
    
    def test_delete_nonexistent(self):
        """Test deleting non-existent snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        result = manager.delete("nonexistent")
        
        assert result is False
    
    def test_find_by_name(self):
        """Test finding snapshot by name."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        manager.save("unique_name")
        
        snap = manager.find_by_name("unique_name")
        assert snap is not None
        assert snap.name == "unique_name"
        
        snap = manager.find_by_name("nonexistent")
        assert snap is None
    
    def test_find_by_tag(self):
        """Test finding snapshots by tag."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        manager.save("snap1", tags=["debug", "test"])
        manager.save("snap2", tags=["test"])
        manager.save("snap3", tags=["production"])
        
        debug_snaps = manager.find_by_tag("debug")
        assert len(debug_snaps) == 1
        
        test_snaps = manager.find_by_tag("test")
        assert len(test_snaps) == 2
    
    def test_clear_snapshots(self):
        """Test clearing all snapshots."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        manager.save("snap1")
        manager.save("snap2")
        manager.save("snap3")
        assert manager.count == 3
        
        manager.clear()
        
        assert manager.count == 0
    
    def test_eviction(self):
        """Test snapshot eviction when over limit."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu, max_snapshots=3)
        
        id1 = manager.save("snap1")
        id2 = manager.save("snap2")
        id3 = manager.save("snap3")
        assert manager.count == 3
        
        # Add one more, should evict oldest
        id4 = manager.save("snap4")
        
        assert manager.count == 3
        assert manager.get(id1) is None  # Evicted
        assert manager.get(id4) is not None
    
    def test_snapshots_property(self):
        """Test getting all snapshots."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        manager.save("snap1")
        manager.save("snap2")
        
        snaps = manager.snapshots
        assert len(snaps) == 2


class TestSnapshotDiffing:
    """Test snapshot comparison."""
    
    def create_mock_emulator(self):
        """Create mock emulator."""
        class MockUC:
            def mem_regions(self):
                return []
            
            def mem_read(self, addr, size):
                return bytes(size)
            
            def mem_write(self, addr, data):
                pass
        
        class MockEmulator:
            arch = "arm64"
            _uc = MockUC()
            
            def reg_read(self, reg_id):
                return 0
            
            def reg_write(self, reg_id, value):
                pass
        
        return MockEmulator()
    
    def test_diff_snapshots(self):
        """Test diffing two snapshots."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        id1 = manager.save("before")
        id2 = manager.save("after")
        
        diff = manager.diff(id1, id2)
        
        assert diff is not None
        assert diff.snapshot_a_id == id1
        assert diff.snapshot_b_id == id2
    
    def test_diff_nonexistent(self):
        """Test diffing with non-existent snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        id1 = manager.save("exists")
        
        diff = manager.diff(id1, "nonexistent")
        assert diff is None
        
        diff = manager.diff("nonexistent", id1)
        assert diff is None


class TestSnapshotSerialization:
    """Test snapshot file I/O."""
    
    def create_mock_emulator(self):
        """Create mock emulator."""
        class MockUC:
            def mem_regions(self):
                return [(0x1000, 0x1FFF, 7)]
            
            def mem_read(self, addr, size):
                return b'A' * size
            
            def mem_write(self, addr, data):
                pass
        
        class MockEmulator:
            arch = "arm64"
            _uc = MockUC()
            
            def reg_read(self, reg_id):
                return 0x1234
            
            def reg_write(self, reg_id, value):
                pass
        
        return MockEmulator()
    
    def test_save_and_load_file(self):
        """Test saving and loading snapshot file."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        snap_id = manager.save("test_file", description="Test save")
        
        with tempfile.NamedTemporaryFile(suffix='.snap', delete=False) as f:
            filename = f.name
        
        try:
            manager.save_to_file(snap_id, filename)
            assert os.path.exists(filename)
            
            # Load into new manager
            manager2 = SnapshotManager(emu)
            loaded_id = manager2.load_from_file(filename)
            
            loaded = manager2.get(loaded_id)
            assert loaded is not None
            assert loaded.name == "test_file"
            assert loaded.description == "Test save"
        finally:
            os.unlink(filename)
    
    def test_save_nonexistent_snapshot(self):
        """Test saving non-existent snapshot to file."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        with pytest.raises(ValueError):
            manager.save_to_file("nonexistent", "test.snap")
    
    def test_export_registers_json(self):
        """Test exporting registers as JSON."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        snap_id = manager.save("test_json")
        
        result = manager.export_registers_json(snap_id)
        
        assert 'arch' in result
        assert 'pc' in result
        assert 'sp' in result
        assert 'registers' in result
    
    def test_export_registers_json_nonexistent(self):
        """Test exporting registers for non-existent snapshot."""
        emu = self.create_mock_emulator()
        manager = SnapshotManager(emu)
        
        result = manager.export_registers_json("nonexistent")
        
        assert result == {}


class TestQuickSnapshot:
    """Test QuickSnapshot context manager."""
    
    def create_mock_emulator(self):
        """Create mock emulator."""
        class MockUC:
            def mem_regions(self):
                return []
            
            def mem_read(self, addr, size):
                return bytes(size)
            
            def mem_write(self, addr, data):
                pass
        
        class MockEmulator:
            arch = "arm64"
            _uc = MockUC()
            value = 0
            
            def reg_read(self, reg_id):
                return self.value
            
            def reg_write(self, reg_id, value):
                self.value = value
        
        return MockEmulator()
    
    def test_quick_snapshot_restores(self):
        """Test that QuickSnapshot restores state on exit."""
        emu = self.create_mock_emulator()
        
        with QuickSnapshot(emu, "test"):
            pass
        
        # State should be restored (test passes if no exception)
    
    def test_quick_snapshot_on_exception(self):
        """Test QuickSnapshot restores on exception."""
        emu = self.create_mock_emulator()
        
        with pytest.raises(ValueError):
            with QuickSnapshot(emu, "test"):
                raise ValueError("Test error")
        
        # State should still be restored
    
    def test_quick_snapshot_commit(self):
        """Test QuickSnapshot commit (don't restore)."""
        emu = self.create_mock_emulator()
        
        with QuickSnapshot(emu, "test") as snap:
            snap.commit()
        
        # Should not restore after commit
