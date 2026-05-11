"""
Comprehensive tests for Memory Leak Detection with 100% coverage target.
"""

import io
import json
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pyunidbg.core.memory_leak_detection import (
    AllocationState, AllocationFlags, LeakSeverity,
    AllocationRecord, LeakReport, DoubleFreeReport, UseAfterFreeReport,
    HeapStatistics, HeapTracker, LeakDetector, LeakReporter,
    JSONLeakReporter, TextLeakReporter, MemoryLeakManager,
    EmulatorLeakIntegration, create_memory_leak_manager
)


# =============================================================================
# AllocationState Tests
# =============================================================================

class TestAllocationState:
    """Tests for AllocationState enum."""
    
    def test_active_value(self):
        """Test ACTIVE value."""
        assert AllocationState.ACTIVE == 1
    
    def test_freed_value(self):
        """Test FREED value."""
        assert AllocationState.FREED == 2
    
    def test_reallocated_value(self):
        """Test REALLOCATED value."""
        assert AllocationState.REALLOCATED == 3
    
    def test_names(self):
        """Test state names."""
        assert AllocationState.ACTIVE.name == "ACTIVE"
        assert AllocationState.FREED.name == "FREED"


# =============================================================================
# AllocationFlags Tests
# =============================================================================

class TestAllocationFlags:
    """Tests for AllocationFlags enum."""
    
    def test_none_value(self):
        """Test NONE value."""
        assert AllocationFlags.NONE == 0
    
    def test_malloc_value(self):
        """Test MALLOC value."""
        assert AllocationFlags.MALLOC == 1
    
    def test_calloc_value(self):
        """Test CALLOC value."""
        assert AllocationFlags.CALLOC == 2
    
    def test_realloc_value(self):
        """Test REALLOC value."""
        assert AllocationFlags.REALLOC == 4
    
    def test_mmap_value(self):
        """Test MMAP value."""
        assert AllocationFlags.MMAP == 8
    
    def test_memalign_value(self):
        """Test MEMALIGN value."""
        assert AllocationFlags.MEMALIGN == 16
    
    def test_new_value(self):
        """Test NEW value."""
        assert AllocationFlags.NEW == 32
    
    def test_new_array_value(self):
        """Test NEW_ARRAY value."""
        assert AllocationFlags.NEW_ARRAY == 64
    
    def test_stack_value(self):
        """Test STACK value."""
        assert AllocationFlags.STACK == 128
    
    def test_flag_combination(self):
        """Test combining flags."""
        combined = AllocationFlags.MALLOC | AllocationFlags.REALLOC
        assert AllocationFlags.MALLOC in combined


# =============================================================================
# LeakSeverity Tests
# =============================================================================

class TestLeakSeverity:
    """Tests for LeakSeverity enum."""
    
    def test_info_value(self):
        """Test INFO value."""
        assert LeakSeverity.INFO == 1
    
    def test_warning_value(self):
        """Test WARNING value."""
        assert LeakSeverity.WARNING == 2
    
    def test_error_value(self):
        """Test ERROR value."""
        assert LeakSeverity.ERROR == 3
    
    def test_critical_value(self):
        """Test CRITICAL value."""
        assert LeakSeverity.CRITICAL == 4


# =============================================================================
# AllocationRecord Tests
# =============================================================================

class TestAllocationRecord:
    """Tests for AllocationRecord class."""
    
    def test_init_minimal(self):
        """Test minimal initialization."""
        record = AllocationRecord(address=0x1000, size=64, timestamp=1000.0)
        assert record.address == 0x1000
        assert record.size == 64
        assert record.timestamp == 1000.0
        assert record.state == AllocationState.ACTIVE
        assert record.flags == AllocationFlags.MALLOC
        assert record.call_stack == []
        assert record.free_timestamp is None
        assert record.tag is None
    
    def test_init_with_options(self):
        """Test initialization with options."""
        record = AllocationRecord(
            address=0x2000,
            size=128,
            timestamp=2000.0,
            state=AllocationState.FREED,
            flags=AllocationFlags.CALLOC,
            call_stack=[0x100, 0x200],
            free_timestamp=2500.0,
            tag="test_alloc",
        )
        assert record.state == AllocationState.FREED
        assert record.flags == AllocationFlags.CALLOC
        assert record.call_stack == [0x100, 0x200]
        assert record.free_timestamp == 2500.0
        assert record.tag == "test_alloc"
    
    def test_is_active_true(self):
        """Test is_active returns True for ACTIVE state."""
        record = AllocationRecord(0x1000, 64, 1000.0, state=AllocationState.ACTIVE)
        assert record.is_active is True
    
    def test_is_active_false(self):
        """Test is_active returns False for non-ACTIVE state."""
        record = AllocationRecord(0x1000, 64, 1000.0, state=AllocationState.FREED)
        assert record.is_active is False
    
    def test_is_freed_true(self):
        """Test is_freed returns True for FREED state."""
        record = AllocationRecord(0x1000, 64, 1000.0, state=AllocationState.FREED)
        assert record.is_freed is True
    
    def test_is_freed_false(self):
        """Test is_freed returns False for non-FREED state."""
        record = AllocationRecord(0x1000, 64, 1000.0, state=AllocationState.ACTIVE)
        assert record.is_freed is False
    
    def test_lifetime_active(self):
        """Test lifetime for active allocation."""
        record = AllocationRecord(0x1000, 64, time.time() - 5.0)
        assert 4.9 < record.lifetime < 6.0  # ~5 seconds
    
    def test_lifetime_freed(self):
        """Test lifetime for freed allocation."""
        record = AllocationRecord(
            0x1000, 64, 1000.0,
            free_timestamp=1010.0,
        )
        assert record.lifetime == 10.0
    
    def test_to_dict_minimal(self):
        """Test to_dict with minimal fields."""
        record = AllocationRecord(0x1000, 64, 1000.0)
        d = record.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["size"] == 64
        assert d["timestamp"] == 1000.0
        assert d["state"] == "ACTIVE"
        assert d["is_active"] is True
        assert "call_stack" not in d
        assert "free_timestamp" not in d
        assert "tag" not in d
    
    def test_to_dict_full(self):
        """Test to_dict with all fields."""
        record = AllocationRecord(
            0x2000, 128, 2000.0,
            state=AllocationState.FREED,
            call_stack=[0x100, 0x200],
            free_timestamp=2500.0,
            free_call_stack=[0x300],
            tag="test",
            reallocated_to=0x3000,
        )
        d = record.to_dict()
        
        assert d["call_stack"] == ["0x100", "0x200"]
        assert d["free_timestamp"] == 2500.0
        assert d["free_call_stack"] == ["0x300"]
        assert d["tag"] == "test"
        assert d["reallocated_to"] == "0x3000"


# =============================================================================
# LeakReport Tests
# =============================================================================

class TestLeakReport:
    """Tests for LeakReport class."""
    
    def test_init(self):
        """Test initialization."""
        alloc = AllocationRecord(0x1000, 64, 1000.0, call_stack=[0x100])
        report = LeakReport(
            allocation=alloc,
            severity=LeakSeverity.WARNING,
            description="Test leak",
        )
        assert report.allocation is alloc
        assert report.severity == LeakSeverity.WARNING
        assert report.description == "Test leak"
    
    def test_to_dict(self):
        """Test to_dict."""
        alloc = AllocationRecord(0x1000, 64, 1000.0, call_stack=[0x100, 0x200])
        report = LeakReport(alloc, LeakSeverity.ERROR, "Memory leak detected")
        
        d = report.to_dict()
        assert d["address"] == "0x1000"
        assert d["size"] == 64
        assert d["severity"] == "ERROR"
        assert d["description"] == "Memory leak detected"
        assert d["call_stack"] == ["0x100", "0x200"]


# =============================================================================
# DoubleFreeReport Tests
# =============================================================================

class TestDoubleFreeReport:
    """Tests for DoubleFreeReport class."""
    
    def test_init(self):
        """Test initialization."""
        report = DoubleFreeReport(
            address=0x1000,
            first_free_time=1000.0,
            second_free_time=2000.0,
            first_call_stack=[0x100],
            second_call_stack=[0x200],
        )
        assert report.address == 0x1000
        assert report.first_free_time == 1000.0
        assert report.second_free_time == 2000.0
    
    def test_to_dict(self):
        """Test to_dict."""
        report = DoubleFreeReport(
            0x1000, 1000.0, 2000.0,
            [0x100], [0x200],
        )
        d = report.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["first_free_time"] == 1000.0
        assert d["second_free_time"] == 2000.0
        assert d["first_call_stack"] == ["0x100"]
        assert d["second_call_stack"] == ["0x200"]


# =============================================================================
# UseAfterFreeReport Tests
# =============================================================================

class TestUseAfterFreeReport:
    """Tests for UseAfterFreeReport class."""
    
    def test_init(self):
        """Test initialization."""
        report = UseAfterFreeReport(
            address=0x1000,
            access_address=0x1020,
            access_size=4,
            access_time=2000.0,
            free_time=1000.0,
            is_write=True,
            call_stack=[0x100],
        )
        assert report.address == 0x1000
        assert report.access_address == 0x1020
        assert report.access_size == 4
        assert report.is_write is True
    
    def test_to_dict(self):
        """Test to_dict."""
        report = UseAfterFreeReport(
            0x1000, 0x1020, 4, 2000.0, 1000.0, False, [0x100, 0x200],
        )
        d = report.to_dict()
        
        assert d["allocation_address"] == "0x1000"
        assert d["access_address"] == "0x1020"
        assert d["access_size"] == 4
        assert d["access_time"] == 2000.0
        assert d["free_time"] == 1000.0
        assert d["is_write"] is False
        assert d["call_stack"] == ["0x100", "0x200"]


# =============================================================================
# HeapStatistics Tests
# =============================================================================

class TestHeapStatistics:
    """Tests for HeapStatistics class."""
    
    def test_init_defaults(self):
        """Test default initialization."""
        stats = HeapStatistics()
        assert stats.total_allocations == 0
        assert stats.total_frees == 0
        assert stats.active_allocations == 0
        assert stats.total_bytes_allocated == 0
        assert stats.total_bytes_freed == 0
        assert stats.active_bytes == 0
        assert stats.peak_bytes == 0
        assert stats.peak_allocations == 0
        assert stats.double_frees == 0
        assert stats.use_after_frees == 0
    
    def test_to_dict(self):
        """Test to_dict."""
        stats = HeapStatistics(
            total_allocations=10,
            total_frees=5,
            active_allocations=5,
            total_bytes_allocated=1000,
            total_bytes_freed=500,
            active_bytes=500,
            peak_bytes=800,
            peak_allocations=8,
            double_frees=1,
            use_after_frees=2,
        )
        d = stats.to_dict()
        
        assert d["total_allocations"] == 10
        assert d["total_frees"] == 5
        assert d["active_allocations"] == 5
        assert d["active_bytes"] == 500
        assert d["peak_bytes"] == 800
        assert d["double_frees"] == 1
        assert d["use_after_frees"] == 2


# =============================================================================
# HeapTracker Tests
# =============================================================================

class TestHeapTracker:
    """Tests for HeapTracker class."""
    
    def test_init_default(self):
        """Test default initialization."""
        tracker = HeapTracker()
        assert tracker.is_enabled is False
        assert tracker._track_call_stacks is True
        assert tracker._track_freed is True
        assert tracker._detect_use_after_free is True
    
    def test_init_custom(self):
        """Test custom initialization."""
        tracker = HeapTracker(
            track_call_stacks=False,
            track_freed=False,
            detect_use_after_free=False,
        )
        assert tracker._track_call_stacks is False
        assert tracker._track_freed is False
        assert tracker._detect_use_after_free is False
    
    def test_enable_disable(self):
        """Test enable and disable."""
        tracker = HeapTracker()
        
        tracker.enable()
        assert tracker.is_enabled is True
        
        tracker.disable()
        assert tracker.is_enabled is False
    
    def test_reset(self):
        """Test reset."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        tracker.reset()
        
        assert len(tracker._allocations) == 0
        assert len(tracker._freed_allocations) == 0
        assert tracker.statistics.total_allocations == 0
    
    def test_set_call_stack_provider(self):
        """Test set_call_stack_provider."""
        tracker = HeapTracker()
        provider = lambda: [0x100, 0x200]
        tracker.set_call_stack_provider(provider)
        
        assert tracker._get_call_stack is provider
    
    def test_get_current_call_stack_with_provider(self):
        """Test _get_current_call_stack with provider."""
        tracker = HeapTracker()
        tracker.set_call_stack_provider(lambda: [0x100])
        
        stack = tracker._get_current_call_stack()
        assert stack == [0x100]
    
    def test_get_current_call_stack_without_provider(self):
        """Test _get_current_call_stack without provider."""
        tracker = HeapTracker()
        stack = tracker._get_current_call_stack()
        assert stack == []
    
    def test_get_current_call_stack_disabled(self):
        """Test _get_current_call_stack with tracking disabled."""
        tracker = HeapTracker(track_call_stacks=False)
        tracker.set_call_stack_provider(lambda: [0x100])
        
        stack = tracker._get_current_call_stack()
        assert stack == []
    
    def test_record_allocation_disabled(self):
        """Test record_allocation when disabled."""
        tracker = HeapTracker()
        result = tracker.record_allocation(0x1000, 64)
        
        assert result is None
    
    def test_record_allocation_enabled(self):
        """Test record_allocation when enabled."""
        tracker = HeapTracker()
        tracker.enable()
        
        record = tracker.record_allocation(0x1000, 64)
        
        assert record is not None
        assert record.address == 0x1000
        assert record.size == 64
        assert record.is_active is True
    
    def test_record_allocation_invalid_size(self):
        """Test record_allocation with invalid size."""
        tracker = HeapTracker()
        tracker.enable()
        
        result = tracker.record_allocation(0x1000, 0)
        assert result is None
        
        result = tracker.record_allocation(0x1000, -1)
        assert result is None
    
    def test_record_allocation_with_flags(self):
        """Test record_allocation with flags."""
        tracker = HeapTracker()
        tracker.enable()
        
        record = tracker.record_allocation(0x1000, 64, AllocationFlags.CALLOC)
        assert record.flags == AllocationFlags.CALLOC
    
    def test_record_allocation_with_tag(self):
        """Test record_allocation with tag."""
        tracker = HeapTracker()
        tracker.enable()
        
        record = tracker.record_allocation(0x1000, 64, tag="test_tag")
        assert record.tag == "test_tag"
    
    def test_record_allocation_updates_stats(self):
        """Test record_allocation updates statistics."""
        tracker = HeapTracker()
        tracker.enable()
        
        tracker.record_allocation(0x1000, 64)
        tracker.record_allocation(0x2000, 128)
        
        stats = tracker.statistics
        assert stats.total_allocations == 2
        assert stats.active_allocations == 2
        assert stats.total_bytes_allocated == 192
        assert stats.active_bytes == 192
    
    def test_record_allocation_updates_peak(self):
        """Test record_allocation updates peak values."""
        tracker = HeapTracker()
        tracker.enable()
        
        tracker.record_allocation(0x1000, 100)
        tracker.record_allocation(0x2000, 100)
        
        stats = tracker.statistics
        assert stats.peak_bytes == 200
        assert stats.peak_allocations == 2
    
    def test_record_allocation_with_call_stack(self):
        """Test record_allocation captures call stack."""
        tracker = HeapTracker()
        tracker.set_call_stack_provider(lambda: [0x100, 0x200])
        tracker.enable()
        
        record = tracker.record_allocation(0x1000, 64)
        assert record.call_stack == [0x100, 0x200]
    
    def test_record_free_disabled(self):
        """Test record_free when disabled."""
        tracker = HeapTracker()
        tracker._allocations[0x1000] = AllocationRecord(0x1000, 64, time.time())
        
        result = tracker.record_free(0x1000)
        assert result is True  # Doesn't track, but doesn't fail
    
    def test_record_free_null(self):
        """Test record_free with null address."""
        tracker = HeapTracker()
        tracker.enable()
        
        result = tracker.record_free(0)
        assert result is True  # Null free is OK
    
    def test_record_free_success(self):
        """Test successful free."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        result = tracker.record_free(0x1000)
        
        assert result is True
        assert 0x1000 not in tracker._allocations
        assert 0x1000 in tracker._freed_allocations
    
    def test_record_free_unknown_address(self):
        """Test free of unknown address."""
        tracker = HeapTracker()
        tracker.enable()
        
        result = tracker.record_free(0x9999)
        assert result is False
    
    def test_record_free_double_free_via_freed(self):
        """Test double-free detection via freed allocations."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        result = tracker.record_free(0x1000)
        
        assert result is False
        assert len(tracker.double_frees) == 1
        assert tracker.statistics.double_frees == 1
    
    def test_record_free_double_free_via_state(self):
        """Test double-free detection via allocation state."""
        tracker = HeapTracker(track_freed=False)
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        # Allocation still in _allocations but marked FREED
        result = tracker.record_free(0x1000)
        
        assert result is False
        assert tracker.statistics.double_frees == 1
    
    def test_record_free_updates_stats(self):
        """Test record_free updates statistics."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        stats = tracker.statistics
        assert stats.total_frees == 1
        assert stats.active_allocations == 0
        assert stats.active_bytes == 0
        assert stats.total_bytes_freed == 64
    
    def test_record_free_with_call_stack(self):
        """Test record_free captures free call stack."""
        tracker = HeapTracker()
        tracker.set_call_stack_provider(lambda: [0x300])
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        record = tracker.get_freed_allocation(0x1000)
        assert record.free_call_stack == [0x300]
    
    def test_record_realloc_disabled(self):
        """Test record_realloc when disabled."""
        tracker = HeapTracker()
        result = tracker.record_realloc(0x1000, 0x2000, 128)
        assert result is None
    
    def test_record_realloc_null_old(self):
        """Test realloc(NULL, size) acts like malloc."""
        tracker = HeapTracker()
        tracker.enable()
        
        record = tracker.record_realloc(0, 0x1000, 64)
        
        assert record is not None
        assert record.address == 0x1000
        assert record.flags == AllocationFlags.REALLOC
    
    def test_record_realloc_zero_size(self):
        """Test realloc(ptr, 0) acts like free."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        result = tracker.record_realloc(0x1000, 0, 0)
        
        assert result is None
        assert tracker.get_allocation(0x1000) is None
    
    def test_record_realloc_unknown_old(self):
        """Test realloc of unknown address."""
        tracker = HeapTracker()
        tracker.enable()
        
        record = tracker.record_realloc(0x9999, 0x1000, 64)
        
        assert record is not None  # Still creates new allocation
        assert record.address == 0x1000
    
    def test_record_realloc_same_address(self):
        """Test realloc to same address (in-place resize)."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        record = tracker.record_realloc(0x1000, 0x1000, 128)
        
        assert record.address == 0x1000
        assert record.size == 128
        assert tracker.statistics.active_bytes == 128
    
    def test_record_realloc_same_address_shrink(self):
        """Test realloc to same address (shrink)."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 128)
        
        record = tracker.record_realloc(0x1000, 0x1000, 64)
        
        assert record.size == 64
        assert tracker.statistics.active_bytes == 64
    
    def test_record_realloc_different_address(self):
        """Test realloc to different address."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        record = tracker.record_realloc(0x1000, 0x2000, 128)
        
        assert record.address == 0x2000
        assert record.size == 128
        old_record = tracker.get_freed_allocation(0x1000)
        assert old_record is not None
        assert old_record.state == AllocationState.REALLOCATED
        assert old_record.reallocated_to == 0x2000
    
    def test_check_memory_access_disabled(self):
        """Test check_memory_access when disabled."""
        tracker = HeapTracker()
        tracker._freed_allocations[0x1000] = AllocationRecord(
            0x1000, 64, time.time(), state=AllocationState.FREED
        )
        
        result = tracker.check_memory_access(0x1000, 4, True)
        assert result is None
    
    def test_check_memory_access_uaf_disabled(self):
        """Test check_memory_access when UAF detection disabled."""
        tracker = HeapTracker(detect_use_after_free=False)
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        result = tracker.check_memory_access(0x1000, 4, True)
        assert result is None
    
    def test_check_memory_access_no_uaf(self):
        """Test check_memory_access with no use-after-free."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        result = tracker.check_memory_access(0x1000, 4, True)
        assert result is None
    
    def test_check_memory_access_uaf_detected(self):
        """Test check_memory_access detects use-after-free."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        result = tracker.check_memory_access(0x1010, 4, False)
        
        assert result is not None
        assert result.address == 0x1000
        assert result.access_address == 0x1010
        assert result.is_write is False
        assert len(tracker.use_after_frees) == 1
        assert tracker.statistics.use_after_frees == 1
    
    def test_check_memory_access_uaf_write(self):
        """Test check_memory_access with write access."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        result = tracker.check_memory_access(0x1000, 4, True)
        
        assert result.is_write is True
    
    def test_check_memory_access_outside_freed(self):
        """Test check_memory_access outside freed region."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        result = tracker.check_memory_access(0x2000, 4, True)
        assert result is None
    
    def test_get_allocation(self):
        """Test get_allocation."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        record = tracker.get_allocation(0x1000)
        assert record is not None
        assert record.address == 0x1000
        
        assert tracker.get_allocation(0x9999) is None
    
    def test_get_allocation_containing(self):
        """Test get_allocation_containing."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        record = tracker.get_allocation_containing(0x1020)
        assert record is not None
        assert record.address == 0x1000
        
        assert tracker.get_allocation_containing(0x9999) is None
    
    def test_get_freed_allocation(self):
        """Test get_freed_allocation."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        record = tracker.get_freed_allocation(0x1000)
        assert record is not None
        
        assert tracker.get_freed_allocation(0x9999) is None
    
    def test_active_allocations_iterator(self):
        """Test active_allocations iterator."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_allocation(0x2000, 128)
        tracker.record_free(0x1000)
        
        active = list(tracker.active_allocations())
        assert len(active) == 1
        assert active[0].address == 0x2000
    
    def test_all_allocations_iterator(self):
        """Test all_allocations iterator."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_allocation(0x2000, 128)
        tracker.record_free(0x1000)
        
        all_allocs = list(tracker.all_allocations())
        assert len(all_allocs) == 2
    
    def test_statistics_property(self):
        """Test statistics property."""
        tracker = HeapTracker()
        stats = tracker.statistics
        assert isinstance(stats, HeapStatistics)
    
    def test_double_frees_property(self):
        """Test double_frees property."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        tracker.record_free(0x1000)
        
        dfs = tracker.double_frees
        assert len(dfs) == 1
        # Should return a copy
        dfs.append(DoubleFreeReport(0, 0, 0, [], []))
        assert len(tracker.double_frees) == 1
    
    def test_use_after_frees_property(self):
        """Test use_after_frees property."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        tracker.check_memory_access(0x1000, 4, True)
        
        uafs = tracker.use_after_frees
        assert len(uafs) == 1
        # Should return a copy
        uafs.append(UseAfterFreeReport(0, 0, 0, 0, 0, False, []))
        assert len(tracker.use_after_frees) == 1


# =============================================================================
# LeakDetector Tests
# =============================================================================

class TestLeakDetector:
    """Tests for LeakDetector class."""
    
    def test_init(self):
        """Test initialization."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        assert detector._tracker is tracker
    
    def test_set_severity_thresholds(self):
        """Test set_severity_thresholds."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        
        detector.set_severity_thresholds(100, 1000, 10000)
        
        assert detector._small_threshold == 100
        assert detector._medium_threshold == 1000
        assert detector._large_threshold == 10000
    
    def test_mark_baseline(self):
        """Test mark_baseline."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_allocation(0x2000, 64)
        
        detector = LeakDetector(tracker)
        count = detector.mark_baseline()
        
        assert count == 2
        assert len(detector._baseline_allocations) == 2
    
    def test_clear_baseline(self):
        """Test clear_baseline."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        detector = LeakDetector(tracker)
        detector.mark_baseline()
        detector.clear_baseline()
        
        assert len(detector._baseline_allocations) == 0
    
    def test_get_severity_info(self):
        """Test _get_severity for INFO level."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        
        assert detector._get_severity(100) == LeakSeverity.INFO
    
    def test_get_severity_warning(self):
        """Test _get_severity for WARNING level."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        
        assert detector._get_severity(1000) == LeakSeverity.WARNING
    
    def test_get_severity_error(self):
        """Test _get_severity for ERROR level."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        
        assert detector._get_severity(10000) == LeakSeverity.ERROR
    
    def test_get_severity_critical(self):
        """Test _get_severity for CRITICAL level."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        
        assert detector._get_severity(100000) == LeakSeverity.CRITICAL
    
    def test_detect_leaks_empty(self):
        """Test detect_leaks with no allocations."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        
        leaks = detector.detect_leaks()
        assert len(leaks) == 0
    
    def test_detect_leaks_no_leaks(self):
        """Test detect_leaks when all freed."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        
        detector = LeakDetector(tracker)
        leaks = detector.detect_leaks()
        assert len(leaks) == 0
    
    def test_detect_leaks_with_leaks(self):
        """Test detect_leaks finds leaks."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_allocation(0x2000, 128)
        
        detector = LeakDetector(tracker)
        leaks = detector.detect_leaks()
        
        assert len(leaks) == 2
    
    def test_detect_leaks_excludes_baseline(self):
        """Test detect_leaks excludes baseline allocations."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)  # Baseline
        
        detector = LeakDetector(tracker)
        detector.mark_baseline()
        
        tracker.record_allocation(0x2000, 128)  # New leak
        
        leaks = detector.detect_leaks(exclude_baseline=True)
        assert len(leaks) == 1
        assert leaks[0].allocation.address == 0x2000
    
    def test_detect_leaks_includes_baseline(self):
        """Test detect_leaks includes baseline when not excluded."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        detector = LeakDetector(tracker)
        detector.mark_baseline()
        
        leaks = detector.detect_leaks(exclude_baseline=False)
        assert len(leaks) == 1
    
    def test_detect_leaks_sorted(self):
        """Test detect_leaks results are sorted."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 100)      # INFO
        tracker.record_allocation(0x2000, 100000)   # CRITICAL
        tracker.record_allocation(0x3000, 5000)     # ERROR
        
        detector = LeakDetector(tracker)
        leaks = detector.detect_leaks()
        
        # Should be sorted by severity (highest first), then size
        assert leaks[0].severity == LeakSeverity.CRITICAL
        assert leaks[1].severity == LeakSeverity.ERROR
        assert leaks[2].severity == LeakSeverity.INFO
    
    def test_get_summary(self):
        """Test get_summary."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 100)
        tracker.record_allocation(0x2000, 200)
        
        detector = LeakDetector(tracker)
        summary = detector.get_summary()
        
        assert summary["total_leaks"] == 2
        assert summary["total_leaked_bytes"] == 300
        assert "heap_stats" in summary
        assert "by_severity" in summary


# =============================================================================
# JSONLeakReporter Tests
# =============================================================================

class TestJSONLeakReporter:
    """Tests for JSONLeakReporter class."""
    
    def test_init_default(self):
        """Test default initialization."""
        reporter = JSONLeakReporter()
        assert reporter._include_call_stacks is True
        assert reporter._pretty is True
    
    def test_init_custom(self):
        """Test custom initialization."""
        reporter = JSONLeakReporter(include_call_stacks=False, pretty=False)
        assert reporter._include_call_stacks is False
        assert reporter._pretty is False
    
    def test_report_to_stringio(self):
        """Test report to StringIO."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        detector = LeakDetector(tracker)
        reporter = JSONLeakReporter()
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        buf.seek(0)
        data = json.load(buf)
        
        assert "summary" in data
        assert "leaks" in data
        assert "timestamp" in data
    
    def test_report_to_file(self):
        """Test report to file."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        detector = LeakDetector(tracker)
        reporter = JSONLeakReporter()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            path = f.name
        
        try:
            reporter.report(detector, path)
            
            with open(path) as f:
                data = json.load(f)
            
            assert "summary" in data
        finally:
            Path(path).unlink()
    
    def test_report_without_call_stacks(self):
        """Test report without call stacks."""
        tracker = HeapTracker()
        tracker.set_call_stack_provider(lambda: [0x100])
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        tracker.record_free(0x1000)  # Double free
        
        detector = LeakDetector(tracker)
        reporter = JSONLeakReporter(include_call_stacks=False)
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        buf.seek(0)
        data = json.load(buf)
        
        if data["double_frees"]:
            assert "first_call_stack" not in data["double_frees"][0]
    
    def test_report_not_pretty(self):
        """Test report without pretty printing."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        reporter = JSONLeakReporter(pretty=False)
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        content = buf.getvalue()
        assert "\n" not in content.strip()


# =============================================================================
# TextLeakReporter Tests
# =============================================================================

class TestTextLeakReporter:
    """Tests for TextLeakReporter class."""
    
    def test_init_default(self):
        """Test default initialization."""
        reporter = TextLeakReporter()
        assert reporter._include_call_stacks is True
        assert reporter._max_leaks == 100
    
    def test_init_custom(self):
        """Test custom initialization."""
        reporter = TextLeakReporter(include_call_stacks=False, max_leaks=10)
        assert reporter._include_call_stacks is False
        assert reporter._max_leaks == 10
    
    def test_report_to_stringio(self):
        """Test report to StringIO."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64, tag="test_alloc")
        
        detector = LeakDetector(tracker)
        reporter = TextLeakReporter()
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        content = buf.getvalue()
        assert "MEMORY LEAK REPORT" in content
        assert "HEAP STATISTICS" in content
        assert "0x1000" in content
        assert "test_alloc" in content
    
    def test_report_to_file(self):
        """Test report to file."""
        tracker = HeapTracker()
        detector = LeakDetector(tracker)
        reporter = TextLeakReporter()
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            path = f.name
        
        try:
            reporter.report(detector, path)
            
            with open(path) as f:
                content = f.read()
            
            assert "MEMORY LEAK REPORT" in content
        finally:
            Path(path).unlink()
    
    def test_report_with_errors(self):
        """Test report with double-frees and UAF."""
        tracker = HeapTracker()
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        tracker.record_free(0x1000)
        tracker.record_free(0x1000)  # Double free
        tracker.check_memory_access(0x1000, 4, True)  # UAF
        
        detector = LeakDetector(tracker)
        reporter = TextLeakReporter()
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        content = buf.getvalue()
        assert "DOUBLE-FREES DETECTED" in content
        assert "USE-AFTER-FREES DETECTED" in content
    
    def test_report_with_call_stacks(self):
        """Test report includes call stacks."""
        tracker = HeapTracker()
        tracker.set_call_stack_provider(lambda: [0x100, 0x200])
        tracker.enable()
        tracker.record_allocation(0x1000, 64)
        
        detector = LeakDetector(tracker)
        reporter = TextLeakReporter(include_call_stacks=True)
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        content = buf.getvalue()
        assert "Call stack:" in content
        assert "0x100" in content
    
    def test_report_truncation(self):
        """Test report truncates at max_leaks."""
        tracker = HeapTracker()
        tracker.enable()
        for i in range(20):
            tracker.record_allocation(0x1000 + i * 0x100, 64)
        
        detector = LeakDetector(tracker)
        reporter = TextLeakReporter(max_leaks=5)
        
        buf = io.StringIO()
        reporter.report(detector, buf)
        
        content = buf.getvalue()
        assert "and 15 more leaks" in content


# =============================================================================
# MemoryLeakManager Tests
# =============================================================================

class TestMemoryLeakManager:
    """Tests for MemoryLeakManager class."""
    
    def test_init_default(self):
        """Test default initialization."""
        manager = MemoryLeakManager()
        assert manager.tracker is not None
        assert manager.detector is not None
        assert manager.is_enabled is False
    
    def test_init_custom(self):
        """Test custom initialization."""
        manager = MemoryLeakManager(
            track_call_stacks=False,
            detect_use_after_free=False,
        )
        assert manager.tracker._track_call_stacks is False
        assert manager.tracker._detect_use_after_free is False
    
    def test_start_stop(self):
        """Test start and stop."""
        manager = MemoryLeakManager()
        
        manager.start()
        assert manager.is_enabled is True
        
        manager.stop()
        assert manager.is_enabled is False
    
    def test_reset(self):
        """Test reset."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        manager.detector.mark_baseline()
        
        manager.reset()
        
        assert len(list(manager.tracker.active_allocations())) == 0
    
    def test_mark_baseline(self):
        """Test mark_baseline."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        count = manager.mark_baseline()
        assert count == 1
    
    def test_set_call_stack_provider(self):
        """Test set_call_stack_provider."""
        manager = MemoryLeakManager()
        provider = lambda: [0x100]
        manager.set_call_stack_provider(provider)
        
        assert manager.tracker._get_call_stack is provider
    
    def test_malloc(self):
        """Test malloc shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        
        record = manager.malloc(0x1000, 64, tag="test")
        
        assert record is not None
        assert record.flags == AllocationFlags.MALLOC
        assert record.tag == "test"
    
    def test_calloc(self):
        """Test calloc shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        
        record = manager.calloc(0x1000, 10, 8)  # 10 * 8 = 80 bytes
        
        assert record is not None
        assert record.size == 80
        assert record.flags == AllocationFlags.CALLOC
    
    def test_realloc(self):
        """Test realloc shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        record = manager.realloc(0x1000, 0x2000, 128)
        
        assert record is not None
        assert record.address == 0x2000
    
    def test_free(self):
        """Test free shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        result = manager.free(0x1000)
        assert result is True
    
    def test_check_access(self):
        """Test check_access shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        manager.free(0x1000)
        
        result = manager.check_access(0x1000, 4, True)
        assert result is not None
    
    def test_detect_leaks(self):
        """Test detect_leaks."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        leaks = manager.detect_leaks()
        assert len(leaks) == 1
    
    def test_get_summary(self):
        """Test get_summary."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        summary = manager.get_summary()
        assert summary["total_leaks"] == 1
    
    def test_get_statistics(self):
        """Test get_statistics."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        stats = manager.get_statistics()
        assert stats.total_allocations == 1
    
    def test_register_reporter(self):
        """Test register_reporter."""
        manager = MemoryLeakManager()
        custom = MagicMock(spec=LeakReporter)
        
        manager.register_reporter("custom", custom)
        
        assert "custom" in manager._reporters
    
    def test_report_unknown_format(self):
        """Test report with unknown format."""
        manager = MemoryLeakManager()
        
        with pytest.raises(ValueError, match="Unknown format"):
            manager.report("unknown", io.StringIO())
    
    def test_report_json(self):
        """Test report_json shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        buf = io.StringIO()
        manager.report_json(buf)
        
        buf.seek(0)
        data = json.load(buf)
        assert "summary" in data
    
    def test_report_text(self):
        """Test report_text shortcut."""
        manager = MemoryLeakManager()
        manager.start()
        manager.malloc(0x1000, 64)
        
        buf = io.StringIO()
        manager.report_text(buf)
        
        content = buf.getvalue()
        assert "MEMORY LEAK REPORT" in content


# =============================================================================
# EmulatorLeakIntegration Tests
# =============================================================================

class TestEmulatorLeakIntegration:
    """Tests for EmulatorLeakIntegration class."""
    
    def test_init(self):
        """Test initialization."""
        manager = MemoryLeakManager()
        integration = EmulatorLeakIntegration(manager)
        
        assert integration._manager is manager
    
    def test_install_hooks(self):
        """Test install_hooks."""
        manager = MemoryLeakManager()
        integration = EmulatorLeakIntegration(manager)
        
        emulator = MagicMock()
        integration.install_hooks(emulator, 0x1000, 0x2000)
        
        assert manager.is_enabled is True
    
    def test_install_hooks_with_optional(self):
        """Test install_hooks with optional addresses."""
        manager = MemoryLeakManager()
        integration = EmulatorLeakIntegration(manager)
        
        emulator = MagicMock()
        integration.install_hooks(
            emulator, 0x1000, 0x2000,
            realloc_address=0x3000,
            calloc_address=0x4000,
        )
        
        assert manager.is_enabled is True
    
    def test_remove_hooks(self):
        """Test remove_hooks."""
        manager = MemoryLeakManager()
        integration = EmulatorLeakIntegration(manager)
        manager.start()
        
        emulator = MagicMock()
        integration.remove_hooks(emulator)
        
        assert manager.is_enabled is False


# =============================================================================
# Factory Function Tests
# =============================================================================

class TestCreateMemoryLeakManager:
    """Tests for create_memory_leak_manager factory."""
    
    def test_default(self):
        """Test with default options."""
        manager, integration = create_memory_leak_manager()
        
        assert isinstance(manager, MemoryLeakManager)
        assert isinstance(integration, EmulatorLeakIntegration)
    
    def test_custom_options(self):
        """Test with custom options."""
        manager, integration = create_memory_leak_manager(
            track_call_stacks=False,
            detect_use_after_free=False,
        )
        
        assert manager.tracker._track_call_stacks is False
        assert manager.tracker._detect_use_after_free is False
