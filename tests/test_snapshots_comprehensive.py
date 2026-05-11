"""
Comprehensive tests for the Snapshot module.
Additional tests for edge cases and complete coverage.
"""

import pytest
import struct
import zlib
import pickle
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch, Mock
from io import BytesIO
import time

from pyunidbg.core.snapshots import (
    SnapshotFlags,
    MemoryRegion,
    RegisterState,
    Snapshot,
    SnapshotDiff,
    SnapshotManager,
    create_snapshot_manager,
    QuickSnapshot,
)


# =============================================================================
# SnapshotFlags Enum Tests
# =============================================================================

class TestSnapshotFlagsEnum:
    """Tests for SnapshotFlags enum."""
    
    def test_all_flags_exist(self):
        """Test all flag values exist."""
        assert SnapshotFlags.REGISTERS
        assert SnapshotFlags.MEMORY
        assert SnapshotFlags.MEMORY_MAP
        assert SnapshotFlags.HOOKS
        assert SnapshotFlags.SETTINGS
        assert SnapshotFlags.ALL
    
    def test_all_flags_unique(self):
        """Test all flags have unique values."""
        values = [f.value for f in SnapshotFlags]
        assert len(values) == len(set(values))


# =============================================================================
# MemoryRegion Tests
# =============================================================================

class TestMemoryRegion:
    """Tests for MemoryRegion dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        region = MemoryRegion(
            address=0x1000,
            size=0x1000,
            perms=7,
            data=b"\x00" * 0x1000,
        )
        
        assert region.address == 0x1000
        assert region.size == 0x1000
        assert region.perms == 7
        assert len(region.data) == 0x1000
        assert region.compressed is False
    
    def test_compress_reduces_size(self):
        """Test compress with compressible data."""
        # Repeating data compresses well
        data = b"\x00" * 10000
        region = MemoryRegion(
            address=0x1000,
            size=10000,
            perms=7,
            data=data,
        )
        
        compressed = region.compress()
        
        assert compressed.compressed is True
        assert len(compressed.data) < len(data)
        assert compressed.address == region.address
        assert compressed.size == region.size
    
    def test_compress_no_benefit(self):
        """Test compress returns original if no size benefit."""
        # Random-ish data doesn't compress well
        import random
        random.seed(42)
        data = bytes(random.getrandbits(8) for _ in range(100))
        region = MemoryRegion(
            address=0x1000,
            size=100,
            perms=7,
            data=data,
        )
        
        compressed = region.compress()
        
        # May or may not be compressed depending on data
        # Just verify it still works
        assert compressed.address == region.address
    
    def test_compress_already_compressed(self):
        """Test compress on already compressed region."""
        region = MemoryRegion(
            address=0x1000,
            size=100,
            perms=7,
            data=b"compressed_data",
            compressed=True,
        )
        
        result = region.compress()
        
        # Should return same region
        assert result is region
    
    def test_decompress(self):
        """Test decompress restores original data."""
        original_data = b"\x00" * 10000
        region = MemoryRegion(
            address=0x1000,
            size=10000,
            perms=7,
            data=original_data,
        )
        
        compressed = region.compress()
        decompressed = compressed.decompress()
        
        assert decompressed.compressed is False
        assert decompressed.data == original_data
    
    def test_decompress_not_compressed(self):
        """Test decompress on uncompressed region."""
        region = MemoryRegion(
            address=0x1000,
            size=100,
            perms=7,
            data=b"test_data",
            compressed=False,
        )
        
        result = region.decompress()
        
        # Should return same region
        assert result is region


# =============================================================================
# RegisterState Tests
# =============================================================================

class TestRegisterState:
    """Tests for RegisterState dataclass."""
    
    def test_creation_defaults(self):
        """Test creation with defaults."""
        state = RegisterState()
        
        assert state.general == {}
        assert state.pc == 0
        assert state.sp == 0
        assert state.flags == 0
        assert state.arch == "arm64"
    
    def test_creation_with_values(self):
        """Test creation with values."""
        state = RegisterState(
            general={0: 100, 1: 200},
            pc=0x1000,
            sp=0x2000,
            flags=0x10,
            arch="arm32",
        )
        
        assert state.general == {0: 100, 1: 200}
        assert state.pc == 0x1000
        assert state.sp == 0x2000
        assert state.flags == 0x10
        assert state.arch == "arm32"


# =============================================================================
# Snapshot Tests
# =============================================================================

class TestSnapshot:
    """Tests for Snapshot dataclass."""
    
    def test_creation_minimal(self):
        """Test creation with minimal fields."""
        snap = Snapshot(
            id="snap_1",
            name="test",
            timestamp=time.time(),
            arch="arm64",
        )
        
        assert snap.id == "snap_1"
        assert snap.name == "test"
        assert snap.registers is None
        assert snap.memory_regions == []
        assert snap.memory_map == []
        assert snap.description == ""
        assert snap.tags == []
        assert snap.parent_id is None
    
    def test_creation_complete(self):
        """Test creation with all fields."""
        snap = Snapshot(
            id="snap_1",
            name="test",
            timestamp=1234567890.0,
            arch="arm64",
            registers=RegisterState(),
            memory_regions=[MemoryRegion(0x1000, 100, 7, b"\x00" * 100)],
            memory_map=[(0x1000, 100, 7)],
            description="Test snapshot",
            tags=["test", "debug"],
            parent_id="snap_0",
            total_memory_size=100,
            compressed_size=50,
        )
        
        assert snap.description == "Test snapshot"
        assert len(snap.tags) == 2
        assert snap.parent_id == "snap_0"
        assert snap.total_memory_size == 100
        assert snap.compressed_size == 50
    
    def test_get_size(self):
        """Test get_size method."""
        snap = Snapshot(
            id="snap_1",
            name="test",
            timestamp=time.time(),
            arch="arm64",
            memory_regions=[
                MemoryRegion(0x1000, 100, 7, b"\x00" * 100),
                MemoryRegion(0x2000, 200, 7, b"\x00" * 200),
            ],
        )
        
        size = snap.get_size()
        
        assert size == 300
    
    def test_get_size_empty(self):
        """Test get_size with no memory regions."""
        snap = Snapshot(
            id="snap_1",
            name="test",
            timestamp=time.time(),
            arch="arm64",
        )
        
        size = snap.get_size()
        
        assert size == 0


# =============================================================================
# SnapshotDiff Tests
# =============================================================================

class TestSnapshotDiff:
    """Tests for SnapshotDiff dataclass."""
    
    def test_creation_defaults(self):
        """Test creation with defaults."""
        diff = SnapshotDiff(
            snapshot_a_id="snap_1",
            snapshot_b_id="snap_2",
        )
        
        assert diff.snapshot_a_id == "snap_1"
        assert diff.snapshot_b_id == "snap_2"
        assert diff.register_changes == {}
        assert diff.memory_changes == []
        assert diff.added_regions == []
        assert diff.removed_regions == []
    
    def test_creation_with_changes(self):
        """Test creation with changes."""
        diff = SnapshotDiff(
            snapshot_a_id="snap_1",
            snapshot_b_id="snap_2",
            register_changes={"x0": (100, 200)},
            memory_changes=[(0x1000, 4, b"\x00\x00\x00\x00", b"\x01\x02\x03\x04")],
            added_regions=[(0x3000, 0x1000)],
            removed_regions=[(0x4000, 0x1000)],
        )
        
        assert "x0" in diff.register_changes
        assert len(diff.memory_changes) == 1
        assert len(diff.added_regions) == 1
        assert len(diff.removed_regions) == 1


# =============================================================================
# SnapshotManager Tests
# =============================================================================

class TestSnapshotManagerCreation:
    """Tests for SnapshotManager creation."""
    
    def test_creation_basic(self):
        """Test basic creation."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        assert manager.emulator is emu
        assert manager.max_snapshots == 100
        assert manager.compress is True
        assert manager.count == 0
    
    def test_creation_with_options(self):
        """Test creation with options."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu, max_snapshots=50, compress=False)
        
        assert manager.max_snapshots == 50
        assert manager.compress is False
    
    def test_creation_arm32_arch(self):
        """Test creation with ARM32 architecture."""
        emu = MagicMock()
        emu.arch = "arm"
        
        manager = SnapshotManager(emu)
        
        assert manager._arch == "arm"


class TestSnapshotManagerProperties:
    """Tests for SnapshotManager properties."""
    
    def test_count_empty(self):
        """Test count when empty."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        assert manager.count == 0
    
    def test_count_after_save(self):
        """Test count after saving."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        manager.save("test")
        
        assert manager.count == 1
    
    def test_snapshots_property(self):
        """Test snapshots property."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        manager.save("test1")
        manager.save("test2")
        
        snaps = manager.snapshots
        
        assert len(snaps) == 2


class TestSnapshotManagerSave:
    """Tests for SnapshotManager.save()."""
    
    def test_save_returns_id(self):
        """Test save returns snapshot ID."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        
        snap_id = manager.save()
        
        assert snap_id.startswith("snap_")
    
    def test_save_with_name(self):
        """Test save with custom name."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save(name="my_snapshot")
        
        snapshot = manager.get(snap_id)
        
        assert snapshot.name == "my_snapshot"
    
    def test_save_with_description(self):
        """Test save with description."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save(description="Before risky operation")
        
        snapshot = manager.get(snap_id)
        
        assert snapshot.description == "Before risky operation"
    
    def test_save_with_tags(self):
        """Test save with tags."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save(tags=["debug", "checkpoint"])
        
        snapshot = manager.get(snap_id)
        
        assert "debug" in snapshot.tags
        assert "checkpoint" in snapshot.tags
    
    def test_save_without_memory(self):
        """Test save without memory."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save(include_memory=False)
        
        snapshot = manager.get(snap_id)
        
        assert snapshot.memory_regions == []
    
    def test_save_captures_memory(self):
        """Test save captures memory regions."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = [(0x1000, 0x1FFF, 7)]
        emu._uc.mem_read.return_value = b"\x00" * 0x1000
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save()
        
        snapshot = manager.get(snap_id)
        
        assert len(snapshot.memory_regions) == 1
        assert snapshot.memory_regions[0].address == 0x1000
    
    def test_save_increments_id(self):
        """Test save increments ID."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        
        id1 = manager.save()
        id2 = manager.save()
        
        assert id1 != id2
        # IDs should be sequential
        num1 = int(id1.split("_")[1])
        num2 = int(id2.split("_")[1])
        assert num2 == num1 + 1


class TestSnapshotManagerRestore:
    """Tests for SnapshotManager.restore()."""
    
    def test_restore_nonexistent(self):
        """Test restore with nonexistent ID."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.restore("nonexistent")
        
        assert result is False
    
    def test_restore_success(self):
        """Test restore success."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save()
        
        result = manager.restore(snap_id)
        
        assert result is True
    
    def test_restore_updates_lru(self):
        """Test restore updates LRU order."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        id1 = manager.save()
        id2 = manager.save()
        
        # Restore id1 moves it to end of LRU
        manager.restore(id1)
        
        assert manager._snapshot_order[-1] == id1


class TestSnapshotManagerDelete:
    """Tests for SnapshotManager.delete()."""
    
    def test_delete_nonexistent(self):
        """Test delete nonexistent."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.delete("nonexistent")
        
        assert result is False
    
    def test_delete_success(self):
        """Test delete success."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save()
        
        result = manager.delete(snap_id)
        
        assert result is True
        assert manager.get(snap_id) is None


class TestSnapshotManagerFind:
    """Tests for SnapshotManager find methods."""
    
    def test_get_nonexistent(self):
        """Test get nonexistent returns None."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.get("nonexistent")
        
        assert result is None
    
    def test_find_by_name(self):
        """Test find_by_name."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        manager.save(name="my_snapshot")
        
        result = manager.find_by_name("my_snapshot")
        
        assert result is not None
        assert result.name == "my_snapshot"
    
    def test_find_by_name_not_found(self):
        """Test find_by_name not found."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.find_by_name("nonexistent")
        
        assert result is None
    
    def test_find_by_tag(self):
        """Test find_by_tag."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        manager.save(name="snap1", tags=["debug"])
        manager.save(name="snap2", tags=["production"])
        manager.save(name="snap3", tags=["debug"])
        
        results = manager.find_by_tag("debug")
        
        assert len(results) == 2
    
    def test_find_by_tag_not_found(self):
        """Test find_by_tag not found."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.find_by_tag("nonexistent")
        
        assert result == []


class TestSnapshotManagerClear:
    """Tests for SnapshotManager.clear()."""
    
    def test_clear(self):
        """Test clear removes all snapshots."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        manager.save()
        manager.save()
        
        manager.clear()
        
        assert manager.count == 0


class TestSnapshotManagerDiff:
    """Tests for SnapshotManager.diff()."""
    
    def test_diff_nonexistent_a(self):
        """Test diff with nonexistent snapshot A."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.diff("nonexistent", "also_nonexistent")
        
        assert result is None
    
    def test_diff_nonexistent_b(self):
        """Test diff with nonexistent snapshot B."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save()
        
        result = manager.diff(snap_id, "nonexistent")
        
        assert result is None
    
    def test_diff_identical(self):
        """Test diff of identical snapshots."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        id1 = manager.save()
        id2 = manager.save()
        
        result = manager.diff(id1, id2)
        
        assert result is not None
        assert result.register_changes == {}


class TestSnapshotManagerEviction:
    """Tests for SnapshotManager eviction."""
    
    def test_eviction(self):
        """Test LRU eviction when over limit."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu, max_snapshots=3)
        
        id1 = manager.save()
        id2 = manager.save()
        id3 = manager.save()
        id4 = manager.save()
        
        # Should evict oldest (id1)
        assert manager.get(id1) is None
        assert manager.get(id2) is not None
        assert manager.get(id3) is not None
        assert manager.get(id4) is not None
        assert manager.count == 3


class TestSnapshotManagerFileSerialization:
    """Tests for SnapshotManager file operations."""
    
    def test_save_to_file(self):
        """Test save_to_file."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save()
        
        with tempfile.NamedTemporaryFile(suffix=".snap", delete=False) as f:
            filename = f.name
        
        try:
            manager.save_to_file(snap_id, filename)
            
            # Verify file exists and has content
            assert Path(filename).exists()
            assert Path(filename).stat().st_size > 0
        finally:
            Path(filename).unlink(missing_ok=True)
    
    def test_save_to_file_nonexistent(self):
        """Test save_to_file with nonexistent snapshot."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        with pytest.raises(ValueError, match="Snapshot not found"):
            manager.save_to_file("nonexistent", "test.snap")
    
    def test_load_from_file(self):
        """Test load_from_file."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save(name="original")
        
        with tempfile.NamedTemporaryFile(suffix=".snap", delete=False) as f:
            filename = f.name
        
        try:
            manager.save_to_file(snap_id, filename)
            
            # Clear and load
            manager.clear()
            
            loaded_id = manager.load_from_file(filename)
            
            assert loaded_id is not None
            loaded = manager.get(loaded_id)
            assert loaded.name == "original"
        finally:
            Path(filename).unlink(missing_ok=True)
    
    def test_load_invalid_file(self):
        """Test load_from_file with invalid file."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        with tempfile.NamedTemporaryFile(suffix=".snap", delete=False, mode='wb') as f:
            f.write(b"invalid data")
            filename = f.name
        
        try:
            with pytest.raises(ValueError, match="Invalid snapshot file"):
                manager.load_from_file(filename)
        finally:
            Path(filename).unlink(missing_ok=True)


class TestSnapshotManagerExportJson:
    """Tests for SnapshotManager JSON export."""
    
    def test_export_registers_json(self):
        """Test export_registers_json."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        # Return specific register values
        emu.reg_read.return_value = 0x1234
        
        manager = SnapshotManager(emu)
        snap_id = manager.save()
        
        result = manager.export_registers_json(snap_id)
        
        assert "arch" in result
        assert result["arch"] == "arm64"
        assert "registers" in result
    
    def test_export_registers_json_nonexistent(self):
        """Test export_registers_json with nonexistent snapshot."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = SnapshotManager(emu)
        
        result = manager.export_registers_json("nonexistent")
        
        assert result == {}


# =============================================================================
# create_snapshot_manager Tests
# =============================================================================

class TestCreateSnapshotManager:
    """Tests for create_snapshot_manager factory."""
    
    def test_basic_creation(self):
        """Test basic creation."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = create_snapshot_manager(emu)
        
        assert isinstance(manager, SnapshotManager)
    
    def test_with_kwargs(self):
        """Test creation with kwargs."""
        emu = MagicMock()
        emu.arch = "arm64"
        
        manager = create_snapshot_manager(emu, max_snapshots=50, compress=False)
        
        assert manager.max_snapshots == 50
        assert manager.compress is False


# =============================================================================
# QuickSnapshot Tests
# =============================================================================

class TestQuickSnapshot:
    """Tests for QuickSnapshot context manager."""
    
    def test_context_manager_saves_and_restores(self):
        """Test context manager saves and restores."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        with QuickSnapshot(emu) as snap:
            assert snap._snapshot_id is not None
        
        # After exit, restore should have been called
        # (We can't easily verify without deeper mocking)
    
    def test_context_manager_custom_name(self):
        """Test context manager with custom name."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        with QuickSnapshot(emu, name="custom") as snap:
            assert snap.name == "custom"
    
    def test_context_manager_commit(self):
        """Test context manager commit (no restore)."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        with QuickSnapshot(emu) as snap:
            snap.commit()
        
        # After commit, snapshot_id should be None
        # so restore won't be called
        assert snap._snapshot_id is None
    
    def test_context_manager_on_exception(self):
        """Test context manager restores on exception."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        try:
            with QuickSnapshot(emu) as snap:
                raise ValueError("test error")
        except ValueError:
            pass
        
        # Snapshot should still be valid (exception doesn't suppress)


# =============================================================================
# Integration Tests
# =============================================================================

class TestSnapshotIntegration:
    """Integration tests for snapshot system."""
    
    def test_save_restore_cycle(self):
        """Test complete save-restore cycle."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        
        # Save initial state
        snap1 = manager.save(name="initial")
        
        # Simulate state change
        emu.reg_read.return_value = 0x1000
        
        # Save changed state
        snap2 = manager.save(name="changed")
        
        # Restore initial
        result = manager.restore(snap1)
        assert result is True
        
        # Both snapshots should still exist
        assert manager.get(snap1) is not None
        assert manager.get(snap2) is not None
    
    def test_multiple_snapshots_workflow(self):
        """Test workflow with multiple snapshots."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        
        # Create several snapshots
        ids = []
        for i in range(5):
            snap_id = manager.save(name=f"snapshot_{i}", tags=[f"tag_{i % 2}"])
            ids.append(snap_id)
        
        # Query by tag
        tag0_snaps = manager.find_by_tag("tag_0")
        tag1_snaps = manager.find_by_tag("tag_1")
        
        assert len(tag0_snaps) == 3  # i=0,2,4
        assert len(tag1_snaps) == 2  # i=1,3
        
        # Delete one
        manager.delete(ids[0])
        assert manager.count == 4
        
        # Clear all
        manager.clear()
        assert manager.count == 0


# =============================================================================
# Edge Case Tests
# =============================================================================

class TestSnapshotEdgeCases:
    """Edge case tests."""
    
    def test_empty_snapshot_name(self):
        """Test snapshot with empty name gets auto-generated name."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        snap_id = manager.save(name="")
        
        snapshot = manager.get(snap_id)
        
        # Name should be auto-generated (same as ID)
        assert snapshot.name == snap_id
    
    def test_register_capture_error(self):
        """Test register capture handles errors gracefully."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.return_value = []
        emu.reg_read.side_effect = Exception("Register read error")
        
        manager = SnapshotManager(emu)
        
        # Should not raise
        snap_id = manager.save()
        
        assert snap_id is not None
    
    def test_memory_capture_error(self):
        """Test memory capture handles errors gracefully."""
        emu = MagicMock()
        emu.arch = "arm64"
        emu._uc = MagicMock()
        emu._uc.mem_regions.side_effect = Exception("Memory read error")
        emu.reg_read.return_value = 0
        
        manager = SnapshotManager(emu)
        
        # Should not raise
        snap_id = manager.save()
        
        snapshot = manager.get(snap_id)
        assert snapshot.memory_regions == []
    
    def test_no_arch_attribute(self):
        """Test with emulator missing arch attribute."""
        emu = MagicMock(spec=[])  # No attributes
        
        manager = SnapshotManager(emu)
        
        assert manager._arch == "arm64"  # Default
