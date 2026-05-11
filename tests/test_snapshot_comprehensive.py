"""
Comprehensive tests for analysis/snapshot.py module.

Tests cover:
- SnapshotType enum
- MemoryRegion dataclass
- RegisterState dataclass
- Snapshot dataclass
- SnapshotManager class
- ReplayController class
"""

import pytest
import time
import zlib
import hashlib
import json
import pickle
import tempfile
import os
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from dataclasses import fields

from pyunidbg.analysis.snapshot import (
    SnapshotType,
    MemoryRegion,
    RegisterState,
    Snapshot,
    SnapshotManager,
    ReplayController,
)


# ==============================================================================
# SnapshotType Enum Tests
# ==============================================================================

class TestSnapshotType:
    """Tests for SnapshotType enum."""
    
    def test_full_type(self):
        """Test FULL type exists."""
        assert SnapshotType.FULL is not None
    
    def test_differential_type(self):
        """Test DIFFERENTIAL type exists."""
        assert SnapshotType.DIFFERENTIAL is not None
    
    def test_checkpoint_type(self):
        """Test CHECKPOINT type exists."""
        assert SnapshotType.CHECKPOINT is not None
    
    def test_all_types_distinct(self):
        """Test all types have distinct values."""
        types = [SnapshotType.FULL, SnapshotType.DIFFERENTIAL, SnapshotType.CHECKPOINT]
        values = [t.value for t in types]
        assert len(values) == len(set(values))


# ==============================================================================
# MemoryRegion Dataclass Tests
# ==============================================================================

class TestMemoryRegionCreation:
    """Tests for MemoryRegion creation."""
    
    def test_basic_creation(self):
        """Test basic MemoryRegion creation."""
        region = MemoryRegion(
            address=0x1000,
            size=4096,
            data=b'\x00' * 4096,
        )
        assert region.address == 0x1000
        assert region.size == 4096
        assert len(region.data) == 4096
    
    def test_default_permissions(self):
        """Test default permissions (RWX)."""
        region = MemoryRegion(address=0x1000, size=100, data=b'\x00' * 100)
        assert region.permissions == 7  # RWX
    
    def test_custom_permissions(self):
        """Test custom permissions."""
        region = MemoryRegion(
            address=0x1000,
            size=100,
            data=b'\x00' * 100,
            permissions=5,  # R-X
        )
        assert region.permissions == 5


class TestMemoryRegionCompression:
    """Tests for MemoryRegion compression."""
    
    def test_compress(self):
        """Test data compression."""
        data = b'\x00' * 4096  # Highly compressible
        region = MemoryRegion(address=0x1000, size=4096, data=data)
        compressed = region.compress()
        assert len(compressed) < len(data)
        assert zlib.decompress(compressed) == data
    
    def test_decompress(self):
        """Test region creation from compressed data."""
        original_data = b'Hello, World!' * 100
        compressed = zlib.compress(original_data)
        
        region = MemoryRegion.decompress(
            address=0x1000,
            size=len(original_data),
            compressed=compressed,
            permissions=5,
        )
        
        assert region.address == 0x1000
        assert region.size == len(original_data)
        assert region.data == original_data
        assert region.permissions == 5
    
    def test_compress_decompress_roundtrip(self):
        """Test compress/decompress roundtrip."""
        data = bytes(range(256)) * 10
        region = MemoryRegion(address=0x2000, size=len(data), data=data)
        
        compressed = region.compress()
        restored = MemoryRegion.decompress(
            address=region.address,
            size=region.size,
            compressed=compressed,
        )
        
        assert restored.data == data


class TestMemoryRegionHash:
    """Tests for MemoryRegion hash."""
    
    def test_hash_returns_string(self):
        """Test hash returns string."""
        region = MemoryRegion(address=0x1000, size=100, data=b'\x00' * 100)
        h = region.hash()
        assert isinstance(h, str)
    
    def test_hash_deterministic(self):
        """Test hash is deterministic."""
        data = b'test data'
        region1 = MemoryRegion(address=0x1000, size=len(data), data=data)
        region2 = MemoryRegion(address=0x1000, size=len(data), data=data)
        assert region1.hash() == region2.hash()
    
    def test_hash_different_data(self):
        """Test different data produces different hash."""
        region1 = MemoryRegion(address=0x1000, size=10, data=b'aaaaaaaaaa')
        region2 = MemoryRegion(address=0x1000, size=10, data=b'bbbbbbbbbb')
        assert region1.hash() != region2.hash()
    
    def test_hash_uses_md5(self):
        """Test hash uses MD5."""
        data = b'test data'
        region = MemoryRegion(address=0x1000, size=len(data), data=data)
        expected = hashlib.md5(data).hexdigest()
        assert region.hash() == expected


# ==============================================================================
# RegisterState Dataclass Tests
# ==============================================================================

class TestRegisterStateCreation:
    """Tests for RegisterState creation."""
    
    def test_default_creation(self):
        """Test default RegisterState creation."""
        regs = RegisterState()
        assert regs.is_64bit is True
        assert regs.x0 == 0
        assert regs.sp == 0
        assert regs.pc == 0
    
    def test_64bit_registers(self):
        """Test 64-bit register access."""
        regs = RegisterState(is_64bit=True)
        regs.x0 = 0x1234
        regs.x1 = 0x5678
        regs.x30 = 0xABCD  # LR
        regs.sp = 0x7FFF0000
        regs.pc = 0x10000
        
        assert regs.x0 == 0x1234
        assert regs.x1 == 0x5678
        assert regs.x30 == 0xABCD
        assert regs.sp == 0x7FFF0000
        assert regs.pc == 0x10000
    
    def test_32bit_registers(self):
        """Test 32-bit register access."""
        regs = RegisterState(is_64bit=False)
        regs.r0 = 0x1234
        regs.r11 = 0x5678  # FP
        regs.r13 = 0x7FFF0000  # SP
        regs.r14 = 0x1004  # LR
        regs.r15 = 0x1000  # PC
        regs.cpsr = 0x60000010
        
        assert regs.r0 == 0x1234
        assert regs.r11 == 0x5678
        assert regs.r13 == 0x7FFF0000
        assert regs.r14 == 0x1004
        assert regs.r15 == 0x1000
        assert regs.cpsr == 0x60000010


class TestRegisterStateToDict:
    """Tests for RegisterState to_dict method."""
    
    def test_to_dict_64bit(self):
        """Test 64-bit to_dict."""
        regs = RegisterState(is_64bit=True)
        regs.x0 = 100
        regs.sp = 0x8000
        regs.pc = 0x1000
        
        d = regs.to_dict()
        
        assert d['x0'] == 100
        assert d['sp'] == 0x8000
        assert d['pc'] == 0x1000
        assert d['is_64bit'] is True
        # Should not have 32-bit registers
        assert 'r0' not in d
    
    def test_to_dict_32bit(self):
        """Test 32-bit to_dict."""
        regs = RegisterState(is_64bit=False)
        regs.r0 = 100
        regs.r13 = 0x8000  # SP
        regs.r15 = 0x1000  # PC
        regs.cpsr = 0x10
        
        d = regs.to_dict()
        
        assert d['r0'] == 100
        assert d['r13'] == 0x8000
        assert d['r15'] == 0x1000
        assert d['cpsr'] == 0x10
        assert d['is_64bit'] is False
        # Should not have 64-bit registers
        assert 'x0' not in d
    
    def test_to_dict_includes_all_64bit_regs(self):
        """Test all x0-x30 registers included."""
        regs = RegisterState(is_64bit=True)
        d = regs.to_dict()
        
        for i in range(31):
            assert f'x{i}' in d
        assert 'sp' in d
        assert 'pc' in d
    
    def test_to_dict_includes_all_32bit_regs(self):
        """Test all r0-r15 registers included."""
        regs = RegisterState(is_64bit=False)
        d = regs.to_dict()
        
        for i in range(16):
            assert f'r{i}' in d
        assert 'cpsr' in d


class TestRegisterStateFromDict:
    """Tests for RegisterState from_dict method."""
    
    def test_from_dict_64bit(self):
        """Test 64-bit from_dict."""
        data = {
            'x0': 100, 'x1': 200, 'x2': 0, 'x3': 0, 'x4': 0, 'x5': 0, 'x6': 0, 'x7': 0,
            'x8': 0, 'x9': 0, 'x10': 0, 'x11': 0, 'x12': 0, 'x13': 0, 'x14': 0, 'x15': 0,
            'x16': 0, 'x17': 0, 'x18': 0, 'x19': 0, 'x20': 0, 'x21': 0, 'x22': 0, 'x23': 0,
            'x24': 0, 'x25': 0, 'x26': 0, 'x27': 0, 'x28': 0, 'x29': 0, 'x30': 0,
            'sp': 0x8000, 'pc': 0x1000, 'is_64bit': True,
        }
        regs = RegisterState.from_dict(data)
        
        assert regs.x0 == 100
        assert regs.x1 == 200
        assert regs.sp == 0x8000
        assert regs.pc == 0x1000
        assert regs.is_64bit is True
    
    def test_from_dict_32bit(self):
        """Test 32-bit from_dict."""
        data = {
            'r0': 100, 'r1': 200, 'r2': 0, 'r3': 0, 'r4': 0, 'r5': 0, 'r6': 0, 'r7': 0,
            'r8': 0, 'r9': 0, 'r10': 0, 'r11': 0, 'r12': 0, 'r13': 0x8000, 'r14': 0x1004,
            'r15': 0x1000, 'cpsr': 0x10, 'is_64bit': False,
        }
        regs = RegisterState.from_dict(data)
        
        assert regs.r0 == 100
        assert regs.r1 == 200
        assert regs.r13 == 0x8000
        assert regs.r15 == 0x1000
        assert regs.cpsr == 0x10
        assert regs.is_64bit is False


# ==============================================================================
# Snapshot Dataclass Tests
# ==============================================================================

class TestSnapshotCreation:
    """Tests for Snapshot creation."""
    
    def test_basic_creation(self):
        """Test basic Snapshot creation."""
        snap = Snapshot(
            id='test123',
            name='test_snapshot',
            snapshot_type=SnapshotType.FULL,
            timestamp=time.time(),
        )
        assert snap.id == 'test123'
        assert snap.name == 'test_snapshot'
        assert snap.snapshot_type == SnapshotType.FULL
    
    def test_default_values(self):
        """Test default values."""
        snap = Snapshot(
            id='test',
            name='test',
            snapshot_type=SnapshotType.FULL,
            timestamp=0.0,
        )
        assert snap.memory_regions == []
        assert snap.time_state is None
        assert snap.parent_id is None
        assert snap.instruction_count == 0
        assert snap.description == ""
        assert snap.tags == []
        assert snap.memory_hash == ""


class TestSnapshotSizeBytes:
    """Tests for Snapshot size_bytes method."""
    
    def test_size_bytes_empty(self):
        """Test size with no memory regions."""
        snap = Snapshot(
            id='test', name='test', snapshot_type=SnapshotType.FULL, timestamp=0.0,
        )
        assert snap.size_bytes() == 0
    
    def test_size_bytes_with_regions(self):
        """Test size with memory regions."""
        regions = [
            MemoryRegion(address=0x1000, size=100, data=b'\x00' * 100),
            MemoryRegion(address=0x2000, size=200, data=b'\x00' * 200),
        ]
        snap = Snapshot(
            id='test', name='test', snapshot_type=SnapshotType.FULL,
            timestamp=0.0, memory_regions=regions,
        )
        assert snap.size_bytes() == 300


class TestSnapshotToDict:
    """Tests for Snapshot to_dict method."""
    
    def test_to_dict_basic(self):
        """Test basic to_dict."""
        snap = Snapshot(
            id='abc123',
            name='my_snapshot',
            snapshot_type=SnapshotType.FULL,
            timestamp=1234567890.0,
            description='Test description',
            tags=['tag1', 'tag2'],
        )
        d = snap.to_dict()
        
        assert d['id'] == 'abc123'
        assert d['name'] == 'my_snapshot'
        assert d['type'] == 'FULL'
        assert d['timestamp'] == 1234567890.0
        assert d['description'] == 'Test description'
        assert d['tags'] == ['tag1', 'tag2']
    
    def test_to_dict_with_registers(self):
        """Test to_dict includes registers."""
        regs = RegisterState(is_64bit=True)
        regs.x0 = 100
        
        snap = Snapshot(
            id='test', name='test', snapshot_type=SnapshotType.FULL,
            timestamp=0.0, registers=regs,
        )
        d = snap.to_dict()
        
        assert 'registers' in d
        assert d['registers']['x0'] == 100
    
    def test_to_dict_differential_type(self):
        """Test differential type serialization."""
        snap = Snapshot(
            id='test', name='test', snapshot_type=SnapshotType.DIFFERENTIAL,
            timestamp=0.0, parent_id='parent123',
        )
        d = snap.to_dict()
        
        assert d['type'] == 'DIFFERENTIAL'
        assert d['parent_id'] == 'parent123'


# ==============================================================================
# SnapshotManager Tests
# ==============================================================================

class TestSnapshotManagerCreation:
    """Tests for SnapshotManager initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        return emu
    
    @pytest.fixture
    def mock_timewarp(self):
        """Create mock timewarp."""
        tw = Mock()
        tw.capture_state.return_value = None
        tw.instruction_count = 0
        return tw
    
    def test_init_with_emulator(self, mock_emulator):
        """Test initialization with emulator only."""
        with patch('pyunidbg.analysis.snapshot.TimeWarp') as MockTW:
            MockTW.return_value = Mock()
            mgr = SnapshotManager(mock_emulator)
            assert mgr.emulator == mock_emulator
    
    def test_init_with_timewarp(self, mock_emulator, mock_timewarp):
        """Test initialization with timewarp."""
        mgr = SnapshotManager(mock_emulator, mock_timewarp)
        assert mgr.timewarp == mock_timewarp
    
    def test_init_empty_snapshots(self, mock_emulator, mock_timewarp):
        """Test snapshots dict is empty."""
        mgr = SnapshotManager(mock_emulator, mock_timewarp)
        assert mgr._snapshots == {}
        assert mgr._snapshot_order == []
    
    def test_init_settings(self, mock_emulator, mock_timewarp):
        """Test default settings."""
        mgr = SnapshotManager(mock_emulator, mock_timewarp)
        assert mgr.page_size == 4096
        assert mgr.compress is True
        assert mgr.auto_checkpoint is False
        assert mgr.checkpoint_interval == 10000


class TestSnapshotManagerProperties:
    """Tests for SnapshotManager properties."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        tw.instruction_count = 0
        return SnapshotManager(emu, tw)
    
    def test_snapshots_property(self, manager):
        """Test snapshots property returns list."""
        assert manager.snapshots == []
    
    def test_stats_property(self, manager):
        """Test stats property."""
        stats = manager.stats
        assert 'snapshots_taken' in stats
        assert 'snapshots_restored' in stats
        assert 'bytes_saved' in stats
    
    def test_stats_returns_copy(self, manager):
        """Test stats returns copy."""
        stats1 = manager.stats
        stats2 = manager.stats
        assert stats1 is not stats2


class TestSnapshotManagerTake:
    """Tests for SnapshotManager take method."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        emu.uc.reg_read = Mock(return_value=0)
        tw = Mock()
        tw.capture_state.return_value = None
        tw.instruction_count = 0
        mgr = SnapshotManager(emu, tw)
        mgr._capture_registers = Mock(return_value=RegisterState())
        mgr._capture_full_memory = Mock(return_value=[])
        mgr._calculate_memory_hash = Mock(return_value='abcd1234')
        return mgr
    
    def test_take_returns_id(self, manager):
        """Test take returns snapshot ID."""
        snap_id = manager.take("test_snap")
        assert isinstance(snap_id, str)
        assert len(snap_id) == 8
    
    def test_take_auto_name(self, manager):
        """Test take with auto-generated name."""
        snap_id = manager.take()
        snap = manager.get(snap_id)
        assert snap.name.startswith('snapshot_')
    
    def test_take_custom_name(self, manager):
        """Test take with custom name."""
        snap_id = manager.take("my_snapshot")
        snap = manager.get(snap_id)
        assert snap.name == "my_snapshot"
    
    def test_take_with_description(self, manager):
        """Test take with description."""
        snap_id = manager.take("test", description="Test description")
        snap = manager.get(snap_id)
        assert snap.description == "Test description"
    
    def test_take_updates_stats(self, manager):
        """Test take updates stats."""
        initial = manager.stats['snapshots_taken']
        manager.take("test")
        assert manager.stats['snapshots_taken'] == initial + 1
    
    def test_take_sets_current_id(self, manager):
        """Test take sets current_id."""
        snap_id = manager.take("test")
        assert manager._current_id == snap_id
    
    def test_take_adds_to_order(self, manager):
        """Test take adds to snapshot order."""
        snap_id = manager.take("test")
        assert snap_id in manager._snapshot_order


class TestSnapshotManagerRestore:
    """Tests for SnapshotManager restore method."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with a snapshot."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        tw.restore_state = Mock()
        tw.instruction_count = 0
        
        mgr = SnapshotManager(emu, tw)
        mgr._capture_registers = Mock(return_value=RegisterState())
        mgr._capture_full_memory = Mock(return_value=[])
        mgr._restore_registers = Mock()
        mgr._restore_full_memory = Mock()
        mgr._calculate_memory_hash = Mock(return_value='abcd')
        return mgr
    
    def test_restore_valid_snapshot(self, manager):
        """Test restoring valid snapshot."""
        snap_id = manager.take("test")
        result = manager.restore(snap_id)
        assert result is True
    
    def test_restore_invalid_snapshot(self, manager):
        """Test restoring invalid snapshot."""
        result = manager.restore("nonexistent")
        assert result is False
    
    def test_restore_updates_stats(self, manager):
        """Test restore updates stats."""
        snap_id = manager.take("test")
        initial = manager.stats['snapshots_restored']
        manager.restore(snap_id)
        assert manager.stats['snapshots_restored'] == initial + 1
    
    def test_restore_sets_current_id(self, manager):
        """Test restore sets current_id."""
        snap_id = manager.take("test")
        manager._current_id = None
        manager.restore(snap_id)
        assert manager._current_id == snap_id
    
    def test_restore_calls_restore_registers(self, manager):
        """Test restore calls _restore_registers."""
        snap_id = manager.take("test")
        manager.restore(snap_id)
        manager._restore_registers.assert_called()
    
    def test_restore_calls_restore_memory(self, manager):
        """Test restore calls memory restore."""
        snap_id = manager.take("test")
        manager.restore(snap_id)
        manager._restore_full_memory.assert_called()


class TestSnapshotManagerDelete:
    """Tests for SnapshotManager delete method."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with snapshots."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        tw.instruction_count = 0
        
        mgr = SnapshotManager(emu, tw)
        mgr._capture_registers = Mock(return_value=RegisterState())
        mgr._capture_full_memory = Mock(return_value=[])
        mgr._calculate_memory_hash = Mock(return_value='abcd')
        return mgr
    
    def test_delete_valid_snapshot(self, manager):
        """Test deleting valid snapshot."""
        snap_id = manager.take("test")
        result = manager.delete(snap_id)
        assert result is True
        assert snap_id not in manager._snapshots
    
    def test_delete_invalid_snapshot(self, manager):
        """Test deleting invalid snapshot."""
        result = manager.delete("nonexistent")
        assert result is False
    
    def test_delete_removes_from_order(self, manager):
        """Test delete removes from order list."""
        snap_id = manager.take("test")
        manager.delete(snap_id)
        assert snap_id not in manager._snapshot_order
    
    def test_delete_updates_current_id(self, manager):
        """Test delete updates current_id if needed."""
        snap_id = manager.take("test")
        assert manager._current_id == snap_id
        manager.delete(snap_id)
        # Should update current_id


class TestSnapshotManagerGet:
    """Tests for SnapshotManager get methods."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with snapshot."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        tw.instruction_count = 0
        
        mgr = SnapshotManager(emu, tw)
        mgr._capture_registers = Mock(return_value=RegisterState())
        mgr._capture_full_memory = Mock(return_value=[])
        mgr._calculate_memory_hash = Mock(return_value='abcd')
        return mgr
    
    def test_get_valid(self, manager):
        """Test get with valid ID."""
        snap_id = manager.take("test")
        snap = manager.get(snap_id)
        assert snap is not None
        assert snap.id == snap_id
    
    def test_get_invalid(self, manager):
        """Test get with invalid ID."""
        snap = manager.get("nonexistent")
        assert snap is None
    
    def test_find_by_name(self, manager):
        """Test find_by_name."""
        manager.take("unique_name")
        snap = manager.find_by_name("unique_name")
        assert snap is not None
        assert snap.name == "unique_name"
    
    def test_find_by_name_not_found(self, manager):
        """Test find_by_name with nonexistent name."""
        snap = manager.find_by_name("nonexistent")
        assert snap is None


class TestSnapshotManagerNavigation:
    """Tests for SnapshotManager navigation methods."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with multiple snapshots."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        tw.restore_state = Mock()
        tw.instruction_count = 0
        
        mgr = SnapshotManager(emu, tw)
        mgr._capture_registers = Mock(return_value=RegisterState())
        mgr._capture_full_memory = Mock(return_value=[])
        mgr._restore_registers = Mock()
        mgr._restore_full_memory = Mock()
        mgr._calculate_memory_hash = Mock(return_value='abcd')
        return mgr
    
    def test_list_snapshots(self, manager):
        """Test list_snapshots."""
        id1 = manager.take("snap1")
        id2 = manager.take("snap2")
        
        snaplist = manager.list_snapshots()
        assert id1 in snaplist
        assert id2 in snaplist
        assert snaplist.index(id1) < snaplist.index(id2)
    
    def test_list_snapshots_returns_copy(self, manager):
        """Test list_snapshots returns copy."""
        manager.take("test")
        list1 = manager.list_snapshots()
        list2 = manager.list_snapshots()
        assert list1 is not list2
    
    def test_previous_no_snapshots(self, manager):
        """Test previous with no snapshots."""
        result = manager.previous()
        assert result is None
    
    def test_previous_single_snapshot(self, manager):
        """Test previous with single snapshot."""
        manager.take("test")
        result = manager.previous()
        assert result is None
    
    def test_previous_multiple_snapshots(self, manager):
        """Test previous with multiple snapshots."""
        id1 = manager.take("snap1")
        id2 = manager.take("snap2")
        
        result = manager.previous()
        assert result == id1
    
    def test_next_no_snapshots(self, manager):
        """Test next with no snapshots."""
        result = manager.next()
        assert result is None
    
    def test_next_at_end(self, manager):
        """Test next at end of list."""
        manager.take("snap1")
        manager.take("snap2")  # current is at end
        
        result = manager.next()
        assert result is None
    
    def test_next_not_at_end(self, manager):
        """Test next when not at end."""
        id1 = manager.take("snap1")
        id2 = manager.take("snap2")
        
        # Go back to first
        manager.restore(id1)
        
        result = manager.next()
        assert result == id2


class TestSnapshotManagerFileOps:
    """Tests for SnapshotManager file operations."""
    
    @pytest.fixture
    def manager(self):
        """Create manager with snapshot."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        tw.instruction_count = 0
        
        mgr = SnapshotManager(emu, tw)
        mgr._capture_registers = Mock(return_value=RegisterState())
        mgr._capture_full_memory = Mock(return_value=[])
        mgr._calculate_memory_hash = Mock(return_value='abcd')
        return mgr
    
    def test_save_valid(self, manager):
        """Test save with valid snapshot."""
        snap_id = manager.take("test")
        
        with tempfile.NamedTemporaryFile(delete=False) as f:
            filename = f.name
        
        try:
            result = manager.save(snap_id, filename)
            assert result is True
            assert os.path.exists(filename)
        finally:
            if os.path.exists(filename):
                os.unlink(filename)
    
    def test_save_invalid(self, manager):
        """Test save with invalid snapshot."""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            filename = f.name
        
        try:
            result = manager.save("nonexistent", filename)
            assert result is False
        finally:
            if os.path.exists(filename):
                os.unlink(filename)
    
    def test_load(self, manager):
        """Test load snapshot."""
        snap_id = manager.take("test")
        
        with tempfile.NamedTemporaryFile(delete=False) as f:
            filename = f.name
        
        try:
            manager.save(snap_id, filename)
            
            # Clear and reload
            manager._snapshots.clear()
            manager._snapshot_order.clear()
            
            loaded_id = manager.load(filename)
            assert loaded_id is not None
            assert loaded_id in manager._snapshots
        finally:
            if os.path.exists(filename):
                os.unlink(filename)
    
    def test_export_metadata(self, manager):
        """Test export_metadata."""
        manager.take("snap1")
        manager.take("snap2")
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            filename = f.name
        
        try:
            manager.export_metadata(filename)
            
            with open(filename, 'r') as f:
                data = json.load(f)
            
            assert isinstance(data, list)
            assert len(data) == 2
        finally:
            if os.path.exists(filename):
                os.unlink(filename)


class TestSnapshotManagerMemoryCapture:
    """Tests for memory capture methods."""
    
    def test_calculate_memory_hash(self):
        """Test _calculate_memory_hash."""
        emu = Mock()
        emu.is_64bit = True
        emu.uc = Mock()
        emu.uc.mem_regions.return_value = []
        tw = Mock()
        tw.capture_state.return_value = None
        
        mgr = SnapshotManager(emu, tw)
        
        regions = [
            MemoryRegion(address=0x1000, size=10, data=b'0123456789'),
            MemoryRegion(address=0x2000, size=10, data=b'abcdefghij'),
        ]
        
        h = mgr._calculate_memory_hash(regions)
        assert isinstance(h, str)
        assert len(h) == 16  # SHA256 hexdigest[:16]


# ==============================================================================
# ReplayController Tests
# ==============================================================================

class TestReplayControllerCreation:
    """Tests for ReplayController creation."""
    
    @pytest.fixture
    def controller(self):
        """Create controller with mocks."""
        emu = Mock()
        emu.is_64bit = True
        emu.pc_reg = Mock()
        emu.uc = Mock()
        emu.uc.reg_read = Mock(return_value=0x1000)
        
        tw = Mock()
        tw.capture_state.return_value = None
        tw.freeze_all = Mock()
        tw.unfreeze_all = Mock()
        tw.on_instruction = Mock()
        
        mgr = Mock(spec=SnapshotManager)
        mgr.emulator = emu
        mgr.timewarp = tw
        mgr.restore = Mock(return_value=True)
        mgr.take = Mock(return_value='snap_123')
        
        return ReplayController(emu, mgr)
    
    def test_init(self, controller):
        """Test initialization."""
        assert controller._replay_active is False
        assert controller._current_step == 0
        assert controller._branches == []


class TestReplayControllerReplay:
    """Tests for ReplayController replay methods."""
    
    @pytest.fixture
    def controller(self):
        """Create controller."""
        emu = Mock()
        emu.is_64bit = True
        emu.pc_reg = Mock()
        emu.uc = Mock()
        emu.uc.reg_read = Mock(return_value=0x1000)
        
        tw = Mock()
        tw.capture_state.return_value = None
        tw.freeze_all = Mock()
        tw.unfreeze_all = Mock()
        tw.on_instruction = Mock()
        
        mgr = Mock(spec=SnapshotManager)
        mgr.emulator = emu
        mgr.timewarp = tw
        mgr.restore = Mock(return_value=True)
        mgr.take = Mock(return_value='snap_123')
        
        return ReplayController(emu, mgr)
    
    def test_start_replay(self, controller):
        """Test start_replay."""
        result = controller.start_replay("snap_id")
        assert result is True
        assert controller._replay_active is True
        controller.snapmgr.restore.assert_called_with("snap_id", adjust_time=False)
        controller.timewarp.freeze_all.assert_called()
    
    def test_start_replay_fails(self, controller):
        """Test start_replay when restore fails."""
        controller.snapmgr.restore.return_value = False
        result = controller.start_replay("bad_snap")
        assert result is False
        assert controller._replay_active is False
    
    def test_step(self, controller):
        """Test step during replay."""
        controller.start_replay("snap_id")
        count = controller.step(5)
        assert count == 5
        assert controller._current_step == 5
        assert controller.timewarp.on_instruction.call_count == 5
    
    def test_step_not_active(self, controller):
        """Test step when not in replay."""
        count = controller.step(5)
        assert count == 0
    
    def test_stop_replay(self, controller):
        """Test stop_replay."""
        controller.start_replay("snap_id")
        controller.stop_replay()
        assert controller._replay_active is False
        controller.timewarp.unfreeze_all.assert_called()


class TestReplayControllerBranching:
    """Tests for ReplayController branch exploration."""
    
    @pytest.fixture
    def controller(self):
        """Create controller."""
        emu = Mock()
        emu.is_64bit = True
        emu.pc_reg = Mock()
        emu.uc = Mock()
        emu.uc.reg_read = Mock(return_value=0x1000)
        
        tw = Mock()
        tw.capture_state.return_value = None
        tw.freeze_all = Mock()
        tw.unfreeze_all = Mock()
        tw.on_instruction = Mock()
        
        mgr = Mock(spec=SnapshotManager)
        mgr.emulator = emu
        mgr.timewarp = tw
        mgr.restore = Mock(return_value=True)
        mgr.take = Mock(side_effect=['branch_0', 'branch_1', 'branch_2'])
        
        return ReplayController(emu, mgr)
    
    def test_fork_branch(self, controller):
        """Test fork_branch."""
        snap_id = controller.fork_branch("test_branch")
        assert snap_id == 'branch_0'
        assert len(controller._branches) == 1
        assert controller._branches[0] == ('branch_0', 0x1000)
    
    def test_fork_branch_auto_name(self, controller):
        """Test fork_branch with auto name."""
        controller.fork_branch()
        controller.snapmgr.take.assert_called_with("branch_0")
    
    def test_explore_branch(self, controller):
        """Test explore_branch."""
        controller.fork_branch("branch1")
        controller.fork_branch("branch2")
        
        result = controller.explore_branch(0)
        assert result is True
        controller.snapmgr.restore.assert_called_with('branch_0', adjust_time=False)
    
    def test_explore_branch_invalid(self, controller):
        """Test explore_branch with invalid index."""
        result = controller.explore_branch(99)
        assert result is False
    
    def test_list_branches(self, controller):
        """Test list_branches."""
        controller.fork_branch()
        controller.fork_branch()
        
        branches = controller.list_branches()
        assert len(branches) == 2
        # Returns copy
        assert branches is not controller._branches


# ==============================================================================
# Edge Cases
# ==============================================================================

class TestSnapshotEdgeCases:
    """Edge case tests."""
    
    def test_memory_region_empty_data(self):
        """Test MemoryRegion with empty data."""
        region = MemoryRegion(address=0x1000, size=0, data=b'')
        assert region.compress() == zlib.compress(b'')
        assert region.hash() == hashlib.md5(b'').hexdigest()
    
    def test_snapshot_with_tags(self):
        """Test Snapshot with tags."""
        snap = Snapshot(
            id='test', name='test', snapshot_type=SnapshotType.FULL,
            timestamp=0.0, tags=['important', 'checkpoint'],
        )
        d = snap.to_dict()
        assert d['tags'] == ['important', 'checkpoint']
    
    def test_register_state_all_zeros(self):
        """Test RegisterState with all zeros."""
        regs = RegisterState()
        d = regs.to_dict()
        for key, value in d.items():
            if key != 'is_64bit':
                assert value == 0
    
    def test_snapshot_type_names(self):
        """Test SnapshotType name attribute."""
        assert SnapshotType.FULL.name == 'FULL'
        assert SnapshotType.DIFFERENTIAL.name == 'DIFFERENTIAL'
        assert SnapshotType.CHECKPOINT.name == 'CHECKPOINT'
