"""
Tests for stalker module - Frida-style code tracing.
"""
import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from pyunidbg.scripting.stalker import (
    StalkerEventType,
    StalkerCallEvent,
    StalkerRetEvent,
    StalkerExecEvent,
    StalkerBlockEvent,
    StalkerIterator,
    Stalker,
)
from pyunidbg.scripting.native_pointer import NativePointer
from pyunidbg.scripting.instruction import InstructionInfo


class TestStalkerEventType:
    """Tests for StalkerEventType enum."""
    
    def test_call_event_type(self):
        """Test CALL event type."""
        assert StalkerEventType.CALL.value == "call"
    
    def test_ret_event_type(self):
        """Test RET event type."""
        assert StalkerEventType.RET.value == "ret"
    
    def test_exec_event_type(self):
        """Test EXEC event type."""
        assert StalkerEventType.EXEC.value == "exec"
    
    def test_block_event_type(self):
        """Test BLOCK event type."""
        assert StalkerEventType.BLOCK.value == "block"
    
    def test_compile_event_type(self):
        """Test COMPILE event type."""
        assert StalkerEventType.COMPILE.value == "compile"
    
    def test_all_event_types(self):
        """Test all event types are defined."""
        types = list(StalkerEventType)
        assert len(types) == 5


class TestStalkerCallEvent:
    """Tests for StalkerCallEvent dataclass."""
    
    def test_creation(self):
        """Test call event creation."""
        event = StalkerCallEvent(
            location=NativePointer(0x1000),
            target=NativePointer(0x2000),
            depth=1
        )
        assert event.location.address == 0x1000
        assert event.target.address == 0x2000
        assert event.depth == 1
    
    def test_zero_depth(self):
        """Test call event with zero depth."""
        event = StalkerCallEvent(
            location=NativePointer(0x1000),
            target=NativePointer(0x2000),
            depth=0
        )
        assert event.depth == 0
    
    def test_deep_call(self):
        """Test call event with high depth."""
        event = StalkerCallEvent(
            location=NativePointer(0x1000),
            target=NativePointer(0x2000),
            depth=100
        )
        assert event.depth == 100


class TestStalkerRetEvent:
    """Tests for StalkerRetEvent dataclass."""
    
    def test_creation(self):
        """Test ret event creation."""
        event = StalkerRetEvent(
            location=NativePointer(0x1000),
            target=NativePointer(0x2000),
            depth=1
        )
        assert event.location.address == 0x1000
        assert event.target.address == 0x2000
        assert event.depth == 1
    
    def test_zero_depth(self):
        """Test ret event with zero depth."""
        event = StalkerRetEvent(
            location=NativePointer(0x1000),
            target=NativePointer(0x2000),
            depth=0
        )
        assert event.depth == 0


class TestStalkerExecEvent:
    """Tests for StalkerExecEvent dataclass."""
    
    def test_creation(self):
        """Test exec event creation."""
        event = StalkerExecEvent(location=NativePointer(0x1000))
        assert event.location.address == 0x1000
    
    def test_different_address(self):
        """Test exec event with different address."""
        event = StalkerExecEvent(location=NativePointer(0xFFFFFFFF))
        assert event.location.address == 0xFFFFFFFF


class TestStalkerBlockEvent:
    """Tests for StalkerBlockEvent dataclass."""
    
    def test_creation(self):
        """Test block event creation."""
        event = StalkerBlockEvent(
            begin=NativePointer(0x1000),
            end=NativePointer(0x1100)
        )
        assert event.begin.address == 0x1000
        assert event.end.address == 0x1100
    
    def test_small_block(self):
        """Test block event for small block."""
        event = StalkerBlockEvent(
            begin=NativePointer(0x1000),
            end=NativePointer(0x1004)
        )
        assert event.end.address - event.begin.address == 4


class TestStalkerIterator:
    """Tests for StalkerIterator class."""
    
    def test_creation_empty(self):
        """Test empty iterator creation."""
        it = StalkerIterator()
        assert it._index == 0
        assert it._instructions == []
    
    def test_next_empty(self):
        """Test next on empty iterator."""
        it = StalkerIterator()
        assert it.next() is None
    
    def test_next_with_instructions(self):
        """Test next with instructions."""
        insn1 = InstructionInfo(
            address=NativePointer(0x1000),
            next=NativePointer(0x1004),
            size=4,
            mnemonic="mov",
            opStr="x0, x1",
            groups=[],
            regsRead=[],
            regsWritten=[],
            operands=[]
        )
        insn2 = InstructionInfo(
            address=NativePointer(0x1004),
            next=NativePointer(0x1008),
            size=4,
            mnemonic="add",
            opStr="x0, x0, #1",
            groups=[],
            regsRead=[],
            regsWritten=[],
            operands=[]
        )
        it = StalkerIterator(_instructions=[insn1, insn2])
        
        result1 = it.next()
        assert result1 == insn1
        
        result2 = it.next()
        assert result2 == insn2
        
        result3 = it.next()
        assert result3 is None
    
    def test_keep(self):
        """Test keep method (no-op in current implementation)."""
        it = StalkerIterator()
        it.keep()  # Should not raise
    
    def test_put_callout(self):
        """Test putCallout method."""
        it = StalkerIterator()
        callback = MagicMock()
        it.putCallout(callback)  # Should not raise


class TestStalkerClass:
    """Tests for Stalker class."""
    
    def setup_method(self):
        """Reset Stalker state before each test."""
        Stalker._emulator = None
        Stalker._followed_threads = {}
        Stalker._events = []
        Stalker._transforms = {}
        Stalker._call_probes = {}
        Stalker._trust_threshold = -1
        Stalker._queue_capacity = 16384
        Stalker._queue_drain_interval = 250
    
    def test_set_emulator(self):
        """Test set_emulator."""
        mock_emu = MagicMock()
        Stalker.set_emulator(mock_emu)
        assert Stalker._emulator == mock_emu
    
    def test_get_emu_without_set(self):
        """Test _get_emu without set raises error."""
        with pytest.raises(RuntimeError, match="set_emulator.*must be called"):
            Stalker._get_emu()
    
    def test_get_emu_with_set(self):
        """Test _get_emu with emulator set."""
        mock_emu = MagicMock()
        Stalker.set_emulator(mock_emu)
        assert Stalker._get_emu() == mock_emu


class TestStalkerTrustThreshold:
    """Tests for Stalker trust threshold."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._trust_threshold = -1
    
    def test_get_trust_threshold_default(self):
        """Test default trust threshold."""
        assert Stalker.get_trust_threshold() == -1
    
    def test_set_trust_threshold(self):
        """Test setting trust threshold."""
        Stalker.set_trust_threshold(100)
        assert Stalker.get_trust_threshold() == 100
    
    def test_set_trust_threshold_zero(self):
        """Test setting trust threshold to zero."""
        Stalker.set_trust_threshold(0)
        assert Stalker.get_trust_threshold() == 0


class TestStalkerQueueCapacity:
    """Tests for Stalker queue capacity."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._queue_capacity = 16384
    
    def test_get_queue_capacity_default(self):
        """Test default queue capacity."""
        assert Stalker.get_queue_capacity() == 16384
    
    def test_set_queue_capacity(self):
        """Test setting queue capacity."""
        Stalker.set_queue_capacity(32768)
        assert Stalker.get_queue_capacity() == 32768


class TestStalkerQueueDrainInterval:
    """Tests for Stalker queue drain interval."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._queue_drain_interval = 250
    
    def test_get_queue_drain_interval_default(self):
        """Test default queue drain interval."""
        assert Stalker.get_queue_drain_interval() == 250
    
    def test_set_queue_drain_interval(self):
        """Test setting queue drain interval."""
        Stalker.set_queue_drain_interval(500)
        assert Stalker.get_queue_drain_interval() == 500


class TestStalkerExclude:
    """Tests for Stalker exclude method."""
    
    def test_exclude_range(self):
        """Test excluding a memory range."""
        range_ = {'base': 0x1000, 'size': 0x1000}
        Stalker.exclude(range_)  # Should not raise


class TestStalkerFollow:
    """Tests for Stalker follow/unfollow."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._emulator = None
        Stalker._followed_threads = {}
        Stalker._events = []
    
    def test_follow_default_thread(self):
        """Test following default thread."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        Stalker.follow()
        assert 1 in Stalker._followed_threads
    
    def test_follow_specific_thread(self):
        """Test following specific thread."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        Stalker.follow(42)
        assert 42 in Stalker._followed_threads
    
    def test_follow_with_options(self):
        """Test following with options."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        options = {
            'events': {'call': True, 'ret': True},
            'onReceive': lambda x: None
        }
        Stalker.follow(1, options)
        assert Stalker._followed_threads[1] == options
    
    def test_unfollow_default_thread(self):
        """Test unfollowing default thread."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        Stalker.follow()
        Stalker.unfollow()
        assert 1 not in Stalker._followed_threads
    
    def test_unfollow_specific_thread(self):
        """Test unfollowing specific thread."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        Stalker.follow(42)
        Stalker.unfollow(42)
        assert 42 not in Stalker._followed_threads
    
    def test_unfollow_drains_events(self):
        """Test unfollow drains events."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        received = []
        options = {'onReceive': lambda x: received.extend(x)}
        Stalker.follow(1, options)
        
        # Add some events
        Stalker._events.append(StalkerExecEvent(location=NativePointer(0x1000)))
        
        Stalker.unfollow()
        # Events should be drained
        assert len(received) == 1
    
    def test_unfollow_nonexistent_thread(self):
        """Test unfollowing non-existent thread."""
        Stalker.unfollow(999)  # Should not raise


class TestStalkerFlush:
    """Tests for Stalker flush method."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._emulator = None
        Stalker._followed_threads = {}
        Stalker._events = []
    
    def test_flush_empty(self):
        """Test flush with no followed threads."""
        Stalker.flush()  # Should not raise
    
    def test_flush_with_events(self):
        """Test flush with events."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        received = []
        options = {'onReceive': lambda x: received.extend(x)}
        Stalker._followed_threads[1] = options
        
        Stalker._events.append(StalkerExecEvent(location=NativePointer(0x1000)))
        Stalker.flush()
        
        assert len(received) == 1
        assert Stalker._events == []


class TestStalkerGarbageCollect:
    """Tests for Stalker garbageCollect method."""
    
    def test_garbage_collect(self):
        """Test garbage collection."""
        Stalker.garbageCollect()  # Should not raise


class TestStalkerInvalidate:
    """Tests for Stalker invalidate method."""
    
    def test_invalidate_int_address(self):
        """Test invalidate with int address."""
        Stalker.invalidate(0x1000)  # Should not raise
    
    def test_invalidate_pointer_address(self):
        """Test invalidate with NativePointer."""
        Stalker.invalidate(NativePointer(0x1000))  # Should not raise


class TestStalkerCallProbes:
    """Tests for Stalker call probes."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._call_probes = {}
    
    def test_add_call_probe_int_address(self):
        """Test adding call probe with int address."""
        callback = MagicMock()
        probe_id = Stalker.addCallProbe(0x1000, callback)
        
        assert probe_id == 0
        assert 0 in Stalker._call_probes
        assert Stalker._call_probes[0]['address'] == 0x1000
        assert Stalker._call_probes[0]['callback'] == callback
    
    def test_add_call_probe_pointer_address(self):
        """Test adding call probe with NativePointer."""
        callback = MagicMock()
        probe_id = Stalker.addCallProbe(NativePointer(0x2000), callback)
        
        assert probe_id == 0
        assert Stalker._call_probes[0]['address'] == 0x2000
    
    def test_add_multiple_probes(self):
        """Test adding multiple call probes."""
        callback1 = MagicMock()
        callback2 = MagicMock()
        
        id1 = Stalker.addCallProbe(0x1000, callback1)
        id2 = Stalker.addCallProbe(0x2000, callback2)
        
        assert id1 == 0
        assert id2 == 1
        assert len(Stalker._call_probes) == 2
    
    def test_remove_call_probe(self):
        """Test removing call probe."""
        callback = MagicMock()
        probe_id = Stalker.addCallProbe(0x1000, callback)
        
        Stalker.removeCallProbe(probe_id)
        assert probe_id not in Stalker._call_probes
    
    def test_remove_nonexistent_probe(self):
        """Test removing non-existent probe."""
        Stalker.removeCallProbe(999)  # Should not raise


class TestStalkerParse:
    """Tests for Stalker parse method."""
    
    def test_parse_int_address(self):
        """Test parse with int address."""
        with patch('pyunidbg.scripting.instruction.Instruction') as mock_insn:
            mock_insn.parseN.return_value = []
            
            result = Stalker.parse(0x1000)
            
            assert result['address'].address == 0x1000
            assert result['size'] == 0
            assert result['blocks'] == []
    
    def test_parse_pointer_address(self):
        """Test parse with NativePointer."""
        with patch('pyunidbg.scripting.instruction.Instruction') as mock_insn:
            mock_insn.parseN.return_value = []
            
            result = Stalker.parse(NativePointer(0x2000))
            
            assert result['address'].address == 0x2000
    
    def test_parse_with_instructions(self):
        """Test parse with instructions found."""
        with patch('pyunidbg.scripting.instruction.Instruction') as mock_insn:
            insn1 = InstructionInfo(
                address=NativePointer(0x1000),
                next=NativePointer(0x1004),
                size=4,
                mnemonic="mov",
                opStr="x0, x1",
                groups=[],
                regsRead=[],
                regsWritten=[],
                operands=[]
            )
            insn2 = InstructionInfo(
                address=NativePointer(0x1004),
                next=NativePointer(0x1008),
                size=4,
                mnemonic="ret",
                opStr="",
                groups=[],
                regsRead=[],
                regsWritten=[],
                operands=[]
            )
            mock_insn.parseN.return_value = [insn1, insn2]
            
            result = Stalker.parse(0x1000)
            
            assert result['size'] == 8  # 0x1008 - 0x1000
            assert len(result['blocks']) == 1
            assert result['blocks'][0]['begin'].address == 0x1000
            assert result['blocks'][0]['end'].address == 0x1008
            assert result['blocks'][0]['instructions'] == [insn1, insn2]
    
    def test_parse_with_options(self):
        """Test parse with options."""
        with patch('pyunidbg.scripting.instruction.Instruction') as mock_insn:
            mock_insn.parseN.return_value = []
            
            options = {'someOption': True}
            result = Stalker.parse(0x1000, options)
            
            assert result['address'].address == 0x1000


class TestStalkerDrainEvents:
    """Tests for Stalker _drain_events method."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._events = []
    
    def test_drain_with_on_receive(self):
        """Test drain with onReceive callback."""
        received = []
        Stalker._events = [
            StalkerExecEvent(location=NativePointer(0x1000)),
            StalkerExecEvent(location=NativePointer(0x1004))
        ]
        
        Stalker._drain_events(lambda x: received.extend(x), None, {})
        
        assert len(received) == 2
        assert Stalker._events == []
    
    def test_drain_with_on_call_summary(self):
        """Test drain with onCallSummary callback."""
        summaries = []
        call_summary = {0x1000: 5, 0x2000: 3}
        
        Stalker._drain_events(None, lambda x: summaries.append(x), call_summary)
        
        assert len(summaries) == 1
        assert summaries[0] == call_summary
    
    def test_drain_with_callback_error(self):
        """Test drain handles callback errors."""
        def bad_callback(x):
            raise ValueError("Test error")
        
        Stalker._events = [StalkerExecEvent(location=NativePointer(0x1000))]
        
        # Should not raise, just log error
        Stalker._drain_events(bad_callback, None, {})
        assert Stalker._events == []
    
    def test_drain_empty_events(self):
        """Test drain with empty events."""
        received = []
        Stalker._drain_events(lambda x: received.extend(x), None, {})
        
        assert received == []


class TestStalkerInstallTraceHooks:
    """Tests for Stalker _install_trace_hooks method."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._emulator = None
        Stalker._events = []
    
    def test_install_hooks_adds_code_hook(self):
        """Test hook installation adds code hook."""
        mock_emu = MagicMock()
        mock_uc = MagicMock()
        mock_emu.uc = mock_uc
        Stalker.set_emulator(mock_emu)
        
        options = {'events': {'exec': True}}
        Stalker._install_trace_hooks(1, options)
        
        mock_uc.hook_add.assert_called_once()
    
    def test_install_hooks_failure(self):
        """Test hook installation handles failure."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        mock_emu.uc.hook_add.side_effect = Exception("Hook failed")
        Stalker.set_emulator(mock_emu)
        
        options = {'events': {}}
        Stalker._install_trace_hooks(1, options)  # Should not raise


class TestStalkerIntegration:
    """Integration tests for Stalker."""
    
    def setup_method(self):
        """Reset Stalker state."""
        Stalker._emulator = None
        Stalker._followed_threads = {}
        Stalker._events = []
        Stalker._transforms = {}
        Stalker._call_probes = {}
        Stalker._trust_threshold = -1
        Stalker._queue_capacity = 16384
        Stalker._queue_drain_interval = 250
    
    def test_full_workflow(self):
        """Test complete stalker workflow."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        received_events = []
        received_summaries = []
        
        options = {
            'events': {'call': True, 'ret': True, 'exec': True},
            'onReceive': lambda x: received_events.extend(x),
            'onCallSummary': lambda x: received_summaries.append(x)
        }
        
        # Follow
        Stalker.follow(1, options)
        assert 1 in Stalker._followed_threads
        
        # Simulate some events
        Stalker._events.append(StalkerExecEvent(location=NativePointer(0x1000)))
        Stalker._events.append(StalkerCallEvent(
            location=NativePointer(0x1000),
            target=NativePointer(0x2000),
            depth=0
        ))
        
        # Flush
        Stalker.flush()
        assert len(received_events) == 2
        
        # Unfollow
        Stalker.unfollow(1)
        assert 1 not in Stalker._followed_threads
    
    def test_multiple_threads(self):
        """Test following multiple threads."""
        mock_emu = MagicMock()
        mock_emu.uc = MagicMock()
        Stalker.set_emulator(mock_emu)
        
        Stalker.follow(1)
        Stalker.follow(2)
        Stalker.follow(3)
        
        assert len(Stalker._followed_threads) == 3
        
        Stalker.unfollow(2)
        assert 2 not in Stalker._followed_threads
        assert 1 in Stalker._followed_threads
        assert 3 in Stalker._followed_threads
