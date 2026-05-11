"""
Tests for the snapshot system.
"""

import os
import time
import tempfile
import pytest
from pathlib import Path
from pyunidbg.snapshot_system import (
    SnapshotType,
    SnapshotCompression,
    MemoryRegion,
    RegisterState,
    MemoryDiff,
    RegisterDiff,
    SnapshotMetadata,
    Snapshot,
    SnapshotComparison,
    SnapshotManager,
    SnapshotSerializer,
    SnapshotStore,
    SnapshotScheduler,
    create_memory_snapshot,
    compare_memory_states,
)


class TestSnapshotType:
    """Tests for SnapshotType enum."""
    
    def test_full(self):
        assert SnapshotType.FULL is not None
    
    def test_memory_only(self):
        assert SnapshotType.MEMORY_ONLY is not None
    
    def test_registers_only(self):
        assert SnapshotType.REGISTERS_ONLY is not None
    
    def test_differential(self):
        assert SnapshotType.DIFFERENTIAL is not None
    
    def test_types_distinct(self):
        types = [SnapshotType.FULL, SnapshotType.MEMORY_ONLY, 
                 SnapshotType.REGISTERS_ONLY, SnapshotType.DIFFERENTIAL]
        assert len(set(types)) == 4


class TestSnapshotCompression:
    """Tests for SnapshotCompression enum."""
    
    def test_none(self):
        assert SnapshotCompression.NONE is not None
    
    def test_gzip(self):
        assert SnapshotCompression.GZIP is not None
    
    def test_lz4(self):
        assert SnapshotCompression.LZ4 is not None


class TestMemoryRegion:
    """Tests for MemoryRegion dataclass."""
    
    def test_creation(self):
        region = MemoryRegion(
            address=0x1000,
            size=100,
            permissions=7,
            data=b'\x00' * 100,
        )
        assert region.address == 0x1000
        assert region.size == 100
        assert region.permissions == 7
    
    def test_auto_checksum(self):
        region = MemoryRegion(
            address=0x1000,
            size=4,
            permissions=7,
            data=b'\x01\x02\x03\x04',
        )
        assert region.checksum != ""
    
    def test_same_data_same_checksum(self):
        region1 = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')
        region2 = MemoryRegion(address=0x2000, size=4, permissions=7, data=b'test')
        assert region1.checksum == region2.checksum
    
    def test_different_data_different_checksum(self):
        region1 = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')
        region2 = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'abcd')
        assert region1.checksum != region2.checksum
    
    def test_to_dict(self):
        region = MemoryRegion(
            address=0x1000,
            size=4,
            permissions=7,
            data=b'\x01\x02\x03\x04',
            name='test_region',
        )
        d = region.to_dict()
        assert d['address'] == 0x1000
        assert d['name'] == 'test_region'
        assert d['data'] == '01020304'
    
    def test_from_dict(self):
        data = {
            'address': 0x2000,
            'size': 4,
            'permissions': 5,
            'data': 'deadbeef',
            'name': 'loaded',
            'checksum': 'abc123',
        }
        region = MemoryRegion.from_dict(data)
        assert region.address == 0x2000
        assert region.data == b'\xde\xad\xbe\xef'


class TestRegisterState:
    """Tests for RegisterState dataclass."""
    
    def test_creation(self):
        state = RegisterState(
            architecture='x86',
            mode='64',
            values={'rax': 100, 'rbx': 200},
        )
        assert state.architecture == 'x86'
        assert state.values['rax'] == 100
    
    def test_to_dict(self):
        state = RegisterState(architecture='arm', mode='32', values={'r0': 50})
        d = state.to_dict()
        assert d['architecture'] == 'arm'
        assert d['values']['r0'] == 50
    
    def test_from_dict(self):
        data = {
            'architecture': 'mips',
            'mode': 'mips64',
            'values': {'a0': 10, 'a1': 20},
        }
        state = RegisterState.from_dict(data)
        assert state.architecture == 'mips'
        assert state.values['a1'] == 20


class TestMemoryDiff:
    """Tests for MemoryDiff dataclass."""
    
    def test_creation(self):
        diff = MemoryDiff(
            address=0x1000,
            old_value=b'\x00\x00',
            new_value=b'\xff\xff',
        )
        assert diff.address == 0x1000
        assert diff.size == 2
    
    def test_auto_size(self):
        diff = MemoryDiff(address=0, old_value=b'', new_value=b'\x01\x02\x03\x04')
        assert diff.size == 4
    
    def test_to_dict(self):
        diff = MemoryDiff(address=0x1000, old_value=b'\x00', new_value=b'\xff')
        d = diff.to_dict()
        assert d['address'] == 0x1000
        assert d['old_value'] == '00'
        assert d['new_value'] == 'ff'
    
    def test_from_dict(self):
        data = {
            'address': 0x2000,
            'old_value': 'abcd',
            'new_value': '1234',
            'size': 2,
        }
        diff = MemoryDiff.from_dict(data)
        assert diff.address == 0x2000
        assert diff.old_value == b'\xab\xcd'


class TestRegisterDiff:
    """Tests for RegisterDiff dataclass."""
    
    def test_creation(self):
        diff = RegisterDiff(name='rax', old_value=100, new_value=200)
        assert diff.name == 'rax'
        assert diff.old_value == 100
        assert diff.new_value == 200
    
    def test_to_dict(self):
        diff = RegisterDiff(name='rbx', old_value=0, new_value=0xDEADBEEF)
        d = diff.to_dict()
        assert d['name'] == 'rbx'
        assert d['new_value'] == 0xDEADBEEF
    
    def test_from_dict(self):
        data = {'name': 'rcx', 'old_value': 1, 'new_value': 2}
        diff = RegisterDiff.from_dict(data)
        assert diff.name == 'rcx'


class TestSnapshotMetadata:
    """Tests for SnapshotMetadata dataclass."""
    
    def test_creation(self):
        meta = SnapshotMetadata(id='snap1', name='Test Snapshot')
        assert meta.id == 'snap1'
        assert meta.name == 'Test Snapshot'
    
    def test_auto_timestamp(self):
        before = time.time()
        meta = SnapshotMetadata(id='snap1', name='Test')
        after = time.time()
        assert before <= meta.timestamp <= after
    
    def test_description(self):
        meta = SnapshotMetadata(id='snap1', name='Test', description='A test snapshot')
        assert meta.description == 'A test snapshot'
    
    def test_tags(self):
        meta = SnapshotMetadata(id='snap1', name='Test', tags=['important', 'debug'])
        assert 'important' in meta.tags
        assert 'debug' in meta.tags
    
    def test_to_dict(self):
        meta = SnapshotMetadata(
            id='snap1',
            name='Test',
            description='Desc',
            snapshot_type=SnapshotType.FULL,
            tags=['tag1'],
        )
        d = meta.to_dict()
        assert d['id'] == 'snap1'
        assert d['tags'] == ['tag1']
    
    def test_from_dict(self):
        data = {
            'id': 'snap2',
            'name': 'Loaded',
            'description': 'From dict',
            'timestamp': 12345.0,
            'snapshot_type': SnapshotType.MEMORY_ONLY.value,
            'parent_id': 'snap1',
            'tags': ['restored'],
            'custom_data': {'key': 'value'},
        }
        meta = SnapshotMetadata.from_dict(data)
        assert meta.id == 'snap2'
        assert meta.parent_id == 'snap1'


class TestSnapshot:
    """Tests for Snapshot dataclass."""
    
    def test_creation(self):
        meta = SnapshotMetadata(id='snap1', name='Test')
        snap = Snapshot(metadata=meta)
        assert snap.id == 'snap1'
        assert snap.name == 'Test'
    
    def test_with_memory_regions(self):
        meta = SnapshotMetadata(id='snap1', name='Test')
        regions = [
            MemoryRegion(address=0x1000, size=100, permissions=7, data=b'\x00' * 100),
            MemoryRegion(address=0x2000, size=200, permissions=7, data=b'\x00' * 200),
        ]
        snap = Snapshot(metadata=meta, memory_regions=regions)
        assert snap.region_count() == 2
        assert snap.total_memory_size() == 300
    
    def test_with_registers(self):
        meta = SnapshotMetadata(id='snap1', name='Test')
        regs = RegisterState(architecture='x86', mode='64', values={'rax': 100})
        snap = Snapshot(metadata=meta, registers=regs)
        assert snap.registers is not None
        assert snap.registers.values['rax'] == 100
    
    def test_is_differential(self):
        meta = SnapshotMetadata(id='snap1', name='Test', snapshot_type=SnapshotType.DIFFERENTIAL)
        snap = Snapshot(metadata=meta)
        assert snap.is_differential is True
    
    def test_not_differential(self):
        meta = SnapshotMetadata(id='snap1', name='Test', snapshot_type=SnapshotType.FULL)
        snap = Snapshot(metadata=meta)
        assert snap.is_differential is False
    
    def test_to_dict(self):
        meta = SnapshotMetadata(id='snap1', name='Test')
        regions = [MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')]
        snap = Snapshot(metadata=meta, memory_regions=regions)
        d = snap.to_dict()
        assert d['metadata']['id'] == 'snap1'
        assert len(d['memory_regions']) == 1
    
    def test_from_dict(self):
        data = {
            'metadata': {
                'id': 'snap2',
                'name': 'Loaded',
                'description': '',
                'timestamp': 0,
                'snapshot_type': 1,
                'parent_id': None,
                'tags': [],
                'custom_data': {},
            },
            'memory_regions': [],
            'registers': None,
            'memory_diffs': [],
            'register_diffs': [],
            'hooks_state': {},
        }
        snap = Snapshot.from_dict(data)
        assert snap.id == 'snap2'


class TestSnapshotComparison:
    """Tests for SnapshotComparison."""
    
    def test_compare_identical_snapshots(self):
        meta1 = SnapshotMetadata(id='snap1', name='Test1')
        meta2 = SnapshotMetadata(id='snap2', name='Test2')
        
        region = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')
        regs = RegisterState(architecture='x86', mode='64', values={'rax': 100})
        
        snap1 = Snapshot(metadata=meta1, memory_regions=[region], registers=regs)
        snap2 = Snapshot(metadata=meta2, memory_regions=[region], registers=regs)
        
        comp = SnapshotComparison(snap1, snap2)
        assert not comp.has_changes()
    
    def test_compare_different_memory(self):
        meta1 = SnapshotMetadata(id='snap1', name='Test1')
        meta2 = SnapshotMetadata(id='snap2', name='Test2')
        
        region1 = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')
        region2 = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'abcd')
        
        snap1 = Snapshot(metadata=meta1, memory_regions=[region1])
        snap2 = Snapshot(metadata=meta2, memory_regions=[region2])
        
        comp = SnapshotComparison(snap1, snap2)
        diffs = comp.compare_memory()
        assert len(diffs) > 0
    
    def test_compare_different_registers(self):
        meta1 = SnapshotMetadata(id='snap1', name='Test1')
        meta2 = SnapshotMetadata(id='snap2', name='Test2')
        
        regs1 = RegisterState(architecture='x86', mode='64', values={'rax': 100, 'rbx': 200})
        regs2 = RegisterState(architecture='x86', mode='64', values={'rax': 100, 'rbx': 300})
        
        snap1 = Snapshot(metadata=meta1, registers=regs1)
        snap2 = Snapshot(metadata=meta2, registers=regs2)
        
        comp = SnapshotComparison(snap1, snap2)
        diffs = comp.compare_registers()
        assert len(diffs) == 1
        assert diffs[0].name == 'rbx'
    
    def test_compare_added_region(self):
        meta1 = SnapshotMetadata(id='snap1', name='Test1')
        meta2 = SnapshotMetadata(id='snap2', name='Test2')
        
        region1 = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')
        region2 = MemoryRegion(address=0x2000, size=4, permissions=7, data=b'new!')
        
        snap1 = Snapshot(metadata=meta1, memory_regions=[region1])
        snap2 = Snapshot(metadata=meta2, memory_regions=[region1, region2])
        
        comp = SnapshotComparison(snap1, snap2)
        diffs = comp.compare_memory()
        
        # Should have a diff for the new region
        new_region_diffs = [d for d in diffs if d.address == 0x2000]
        assert len(new_region_diffs) == 1
    
    def test_summary(self):
        meta1 = SnapshotMetadata(id='snap1', name='Test1')
        meta2 = SnapshotMetadata(id='snap2', name='Test2')
        
        snap1 = Snapshot(metadata=meta1)
        snap2 = Snapshot(metadata=meta2)
        
        comp = SnapshotComparison(snap1, snap2)
        summary = comp.summary()
        
        assert 'memory_diff_count' in summary
        assert 'register_diff_count' in summary
        assert 'has_changes' in summary


class TestSnapshotManager:
    """Tests for SnapshotManager."""
    
    def test_create_snapshot(self):
        manager = SnapshotManager()
        
        def memory_reader(addr, size):
            return b'\x00' * size
        
        def register_getter():
            return {'rax': 100, 'rbx': 200}
        
        memory_map = {0x1000: (100, 7)}
        
        snap = manager.create_snapshot(
            name='Test Snapshot',
            memory_reader=memory_reader,
            memory_map=memory_map,
            register_getter=register_getter,
            architecture='x86',
            mode='64',
        )
        
        assert snap is not None
        assert snap.name == 'Test Snapshot'
        assert manager.snapshot_count() == 1
    
    def test_get_snapshot(self):
        manager = SnapshotManager()
        
        snap = manager.create_snapshot(
            name='Test',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
        )
        
        retrieved = manager.get_snapshot(snap.id)
        assert retrieved is not None
        assert retrieved.id == snap.id
    
    def test_get_snapshot_by_name(self):
        manager = SnapshotManager()
        
        manager.create_snapshot(
            name='Named Snapshot',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
        )
        
        snap = manager.get_snapshot_by_name('Named Snapshot')
        assert snap is not None
        assert snap.name == 'Named Snapshot'
    
    def test_delete_snapshot(self):
        manager = SnapshotManager()
        
        snap = manager.create_snapshot(
            name='To Delete',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
        )
        
        assert manager.delete_snapshot(snap.id) is True
        assert manager.snapshot_count() == 0
    
    def test_list_snapshots(self):
        manager = SnapshotManager()
        
        for i in range(3):
            manager.create_snapshot(
                name=f'Snapshot {i}',
                memory_reader=lambda a, s: b'',
                memory_map={},
                register_getter=lambda: {},
            )
        
        snapshots = manager.list_snapshots()
        assert len(snapshots) == 3
    
    def test_clear_all(self):
        manager = SnapshotManager()
        
        for i in range(5):
            manager.create_snapshot(
                name=f'Snapshot {i}',
                memory_reader=lambda a, s: b'',
                memory_map={},
                register_getter=lambda: {},
            )
        
        count = manager.clear_all()
        assert count == 5
        assert manager.snapshot_count() == 0
    
    def test_compare_snapshots(self):
        manager = SnapshotManager()
        
        snap1 = manager.create_snapshot(
            name='Snapshot 1',
            memory_reader=lambda a, s: b'\x00' * s,
            memory_map={0x1000: (100, 7)},
            register_getter=lambda: {'rax': 100},
        )
        
        snap2 = manager.create_snapshot(
            name='Snapshot 2',
            memory_reader=lambda a, s: b'\xff' * s,
            memory_map={0x1000: (100, 7)},
            register_getter=lambda: {'rax': 200},
        )
        
        comp = manager.compare_snapshots(snap1.id, snap2.id)
        assert comp is not None
        assert comp.has_changes()
    
    def test_callbacks(self):
        manager = SnapshotManager()
        
        pre_capture_called = []
        post_capture_called = []
        
        manager.add_callback('pre_capture', lambda name: pre_capture_called.append(name))
        manager.add_callback('post_capture', lambda snap: post_capture_called.append(snap.id))
        
        manager.create_snapshot(
            name='Callback Test',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
        )
        
        assert len(pre_capture_called) == 1
        assert pre_capture_called[0] == 'Callback Test'
        assert len(post_capture_called) == 1
    
    def test_remove_callback(self):
        manager = SnapshotManager()
        
        call_count = [0]
        def callback(name):
            call_count[0] += 1
        
        manager.add_callback('pre_capture', callback)
        manager.remove_callback('pre_capture', callback)
        
        manager.create_snapshot(
            name='Test',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
        )
        
        assert call_count[0] == 0
    
    def test_snapshot_with_tags(self):
        manager = SnapshotManager()
        
        manager.create_snapshot(
            name='Tagged 1',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
            tags=['important', 'debug'],
        )
        
        manager.create_snapshot(
            name='Tagged 2',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
            tags=['important'],
        )
        
        manager.create_snapshot(
            name='Untagged',
            memory_reader=lambda a, s: b'',
            memory_map={},
            register_getter=lambda: {},
        )
        
        important = manager.get_snapshots_by_tag('important')
        debug = manager.get_snapshots_by_tag('debug')
        
        assert len(important) == 2
        assert len(debug) == 1


class TestSnapshotSerializer:
    """Tests for SnapshotSerializer."""
    
    def test_serialize_deserialize_uncompressed(self):
        serializer = SnapshotSerializer(compression=SnapshotCompression.NONE)
        
        meta = SnapshotMetadata(id='snap1', name='Test')
        region = MemoryRegion(address=0x1000, size=4, permissions=7, data=b'test')
        snap = Snapshot(metadata=meta, memory_regions=[region])
        
        data = serializer.serialize(snap)
        restored = serializer.deserialize(data)
        
        assert restored.id == snap.id
        assert len(restored.memory_regions) == 1
        assert restored.memory_regions[0].data == b'test'
    
    def test_serialize_deserialize_gzip(self):
        serializer = SnapshotSerializer(compression=SnapshotCompression.GZIP)
        
        meta = SnapshotMetadata(id='snap1', name='Test')
        region = MemoryRegion(address=0x1000, size=100, permissions=7, data=b'\x00' * 100)
        snap = Snapshot(metadata=meta, memory_regions=[region])
        
        data = serializer.serialize(snap)
        restored = serializer.deserialize(data)
        
        assert restored.id == snap.id
        assert len(restored.memory_regions) == 1
    
    def test_gzip_smaller(self):
        serializer_none = SnapshotSerializer(compression=SnapshotCompression.NONE)
        serializer_gzip = SnapshotSerializer(compression=SnapshotCompression.GZIP)
        
        meta = SnapshotMetadata(id='snap1', name='Test')
        # Highly compressible data
        region = MemoryRegion(address=0x1000, size=1000, permissions=7, data=b'\x00' * 1000)
        snap = Snapshot(metadata=meta, memory_regions=[region])
        
        data_none = serializer_none.serialize(snap)
        data_gzip = serializer_gzip.serialize(snap)
        
        assert len(data_gzip) < len(data_none)
    
    def test_save_load_file(self):
        serializer = SnapshotSerializer()
        
        meta = SnapshotMetadata(id='snap1', name='File Test')
        snap = Snapshot(metadata=meta)
        
        with tempfile.TemporaryDirectory() as tmpdir:
            filepath = os.path.join(tmpdir, 'snapshot.snap')
            serializer.save_to_file(snap, filepath)
            
            loaded = serializer.load_from_file(filepath)
            
            assert loaded.id == snap.id
            assert loaded.name == 'File Test'


class TestSnapshotStore:
    """Tests for SnapshotStore."""
    
    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SnapshotStore(tmpdir)
            
            meta = SnapshotMetadata(id='snap1', name='Store Test')
            snap = Snapshot(metadata=meta)
            
            saved_id = store.save(snap)
            loaded = store.load(saved_id)
            
            assert loaded is not None
            assert loaded.id == snap.id
    
    def test_delete(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SnapshotStore(tmpdir)
            
            meta = SnapshotMetadata(id='snap1', name='Delete Test')
            snap = Snapshot(metadata=meta)
            
            store.save(snap)
            assert store.exists(snap.id)
            
            store.delete(snap.id)
            assert not store.exists(snap.id)
    
    def test_list_all(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SnapshotStore(tmpdir)
            
            for i in range(3):
                meta = SnapshotMetadata(id=f'snap{i}', name=f'Snapshot {i}')
                store.save(Snapshot(metadata=meta))
            
            all_snaps = store.list_all()
            assert len(all_snaps) == 3
    
    def test_get_by_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            store = SnapshotStore(tmpdir)
            
            meta = SnapshotMetadata(id='snap1', name='Named Snapshot')
            snap = Snapshot(metadata=meta)
            store.save(snap)
            
            loaded = store.get_by_name('Named Snapshot')
            assert loaded is not None
            assert loaded.id == 'snap1'
    
    def test_persistence(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # First store instance
            store1 = SnapshotStore(tmpdir)
            meta = SnapshotMetadata(id='snap1', name='Persistent')
            store1.save(Snapshot(metadata=meta))
            
            # New store instance should see the snapshot
            store2 = SnapshotStore(tmpdir)
            assert store2.exists('snap1')
            loaded = store2.load('snap1')
            assert loaded is not None


class TestSnapshotScheduler:
    """Tests for SnapshotScheduler."""
    
    def test_enable_disable(self):
        manager = SnapshotManager()
        scheduler = SnapshotScheduler(manager)
        
        assert not scheduler.is_enabled()
        
        scheduler.enable()
        assert scheduler.is_enabled()
        
        scheduler.disable()
        assert not scheduler.is_enabled()
    
    def test_instruction_interval(self):
        manager = SnapshotManager()
        scheduler = SnapshotScheduler(manager)
        
        scheduler.set_instruction_interval(10)
        scheduler.enable()
        
        callback_called = [0]
        scheduler.add_snapshot_callback(lambda: callback_called.__setitem__(0, callback_called[0] + 1))
        
        # Execute 25 instructions
        for _ in range(25):
            scheduler.on_instruction()
        
        # Should have triggered twice (at 10 and 20)
        assert callback_called[0] == 2
    
    def test_time_interval(self):
        manager = SnapshotManager()
        scheduler = SnapshotScheduler(manager)
        
        scheduler.set_time_interval(1)  # 1 second
        scheduler.enable()
        
        # Immediately after enable, should not trigger
        assert scheduler.check_time_interval() is False
    
    def test_reset_counters(self):
        manager = SnapshotManager()
        scheduler = SnapshotScheduler(manager)
        
        scheduler.set_instruction_interval(5)
        scheduler.enable()
        
        # Execute some instructions
        for _ in range(3):
            scheduler.on_instruction()
        
        # Reset
        scheduler.reset_counters()
        
        # Execute more - should need 5 more to trigger
        callback_called = [0]
        scheduler.add_snapshot_callback(lambda: callback_called.__setitem__(0, callback_called[0] + 1))
        
        for _ in range(4):
            scheduler.on_instruction()
        
        assert callback_called[0] == 0
        
        scheduler.on_instruction()
        assert callback_called[0] == 1


class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_memory_snapshot(self):
        memory = {
            0x1000: b'hello',
            0x2000: b'world',
        }
        
        regions = create_memory_snapshot(memory)
        
        assert len(regions) == 2
        
        addrs = [r.address for r in regions]
        assert 0x1000 in addrs
        assert 0x2000 in addrs
    
    def test_compare_memory_states(self):
        state1 = {
            0x1000: b'\x00\x00\x00\x00',
            0x2000: b'same',
        }
        
        state2 = {
            0x1000: b'\xff\xff\xff\xff',
            0x2000: b'same',
        }
        
        diffs = compare_memory_states(state1, state2)
        
        assert len(diffs) == 1
        assert diffs[0].address == 0x1000
    
    def test_compare_memory_states_added_removed(self):
        state1 = {0x1000: b'data'}
        state2 = {0x2000: b'new'}
        
        diffs = compare_memory_states(state1, state2)
        
        assert len(diffs) == 2


class TestSnapshotIntegration:
    """Integration tests for snapshot system."""
    
    def test_full_workflow(self):
        """Test complete snapshot workflow."""
        # Create manager
        manager = SnapshotManager()
        
        # Simulated emulator state
        memory = {0x1000: b'\x01\x02\x03\x04', 0x2000: b'test data here!'}
        registers = {'rax': 0x100, 'rbx': 0x200, 'rcx': 0x300}
        
        # Create initial snapshot
        snap1 = manager.create_snapshot(
            name='Initial State',
            memory_reader=lambda a, s: memory.get(a, b'\x00' * s)[:s],
            memory_map={0x1000: (4, 7), 0x2000: (16, 7)},
            register_getter=lambda: registers.copy(),
            description='Initial emulator state',
            tags=['checkpoint'],
        )
        
        # Modify state
        memory[0x1000] = b'\xff\xff\xff\xff'
        registers['rax'] = 0x999
        
        # Create second snapshot
        snap2 = manager.create_snapshot(
            name='After Modification',
            memory_reader=lambda a, s: memory.get(a, b'\x00' * s)[:s],
            memory_map={0x1000: (4, 7), 0x2000: (16, 7)},
            register_getter=lambda: registers.copy(),
        )
        
        # Compare snapshots
        comparison = manager.compare_snapshots(snap1.id, snap2.id)
        assert comparison is not None
        
        mem_diffs = comparison.compare_memory()
        reg_diffs = comparison.compare_registers()
        
        # Should have memory and register differences
        assert len(mem_diffs) > 0
        assert len(reg_diffs) > 0
        
        # Verify register diff
        rax_diff = next((d for d in reg_diffs if d.name == 'rax'), None)
        assert rax_diff is not None
        assert rax_diff.old_value == 0x100
        assert rax_diff.new_value == 0x999
    
    def test_persistent_storage_workflow(self):
        """Test saving and loading snapshots from disk."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create and save snapshot
            store = SnapshotStore(tmpdir)
            
            meta = SnapshotMetadata(id='persistent_snap', name='Persistent Snapshot')
            region = MemoryRegion(address=0x1000, size=100, permissions=7, data=b'x' * 100)
            regs = RegisterState(architecture='x86', mode='64', values={'rax': 42})
            
            snap = Snapshot(metadata=meta, memory_regions=[region], registers=regs)
            store.save(snap)
            
            # Load in new store instance
            new_store = SnapshotStore(tmpdir)
            loaded = new_store.load('persistent_snap')
            
            assert loaded is not None
            assert loaded.total_memory_size() == 100
            assert loaded.registers.values['rax'] == 42
