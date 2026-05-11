"""
Tests for the Heap Analyzer module.
"""

import json
import pytest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock


class TestHeapChunk:
    """Test HeapChunk dataclass."""
    
    def test_heap_chunk_creation(self):
        """Test creating a heap chunk."""
        from pyunidbg.analysis.heap import HeapChunk, AllocationState
        
        chunk = HeapChunk(address=0x1000, size=64)
        
        assert chunk.address == 0x1000
        assert chunk.size == 64
        assert chunk.state == AllocationState.ALLOCATED
        assert chunk.end_address == 0x1040
    
    def test_heap_chunk_contains(self):
        """Test chunk contains check."""
        from pyunidbg.analysis.heap import HeapChunk
        
        chunk = HeapChunk(address=0x1000, size=64)
        
        assert chunk.contains(0x1000)
        assert chunk.contains(0x1020)
        assert chunk.contains(0x103f)
        assert not chunk.contains(0x0fff)
        assert not chunk.contains(0x1040)
    
    def test_heap_chunk_is_allocated(self):
        """Test allocation state checks."""
        from pyunidbg.analysis.heap import HeapChunk, AllocationState
        
        chunk = HeapChunk(address=0x1000, size=64)
        assert chunk.is_allocated
        assert not chunk.is_freed
        
        chunk.state = AllocationState.FREED
        assert not chunk.is_allocated
        assert chunk.is_freed
    
    def test_heap_chunk_to_dict(self):
        """Test chunk serialization."""
        from pyunidbg.analysis.heap import HeapChunk
        
        chunk = HeapChunk(address=0x1000, size=64, tag="test")
        data = chunk.to_dict()
        
        assert data["address"] == "0x1000"
        assert data["size"] == 64
        assert data["tag"] == "test"


class TestHeapOperation:
    """Test HeapOperation dataclass."""
    
    def test_heap_operation_creation(self):
        """Test creating a heap operation."""
        from pyunidbg.analysis.heap import HeapOperation, OperationType
        
        op = HeapOperation(
            operation=OperationType.MALLOC,
            address=0x1000,
            size=64,
            timestamp=123.456,
        )
        
        assert op.operation == OperationType.MALLOC
        assert op.address == 0x1000
        assert op.size == 64
    
    def test_heap_operation_to_dict(self):
        """Test operation serialization."""
        from pyunidbg.analysis.heap import HeapOperation, OperationType
        
        op = HeapOperation(
            operation=OperationType.FREE,
            address=0x2000,
            size=128,
            timestamp=100.0,
            call_site=0x5000,
        )
        
        data = op.to_dict()
        assert data["operation"] == "free"
        assert data["address"] == "0x2000"


class TestHeapError:
    """Test HeapError dataclass."""
    
    def test_heap_error_creation(self):
        """Test creating a heap error."""
        from pyunidbg.analysis.heap import HeapError, HeapErrorType
        
        error = HeapError(
            error_type=HeapErrorType.DOUBLE_FREE,
            address=0x1000,
            chunk=None,
            access_site=0x5000,
            timestamp=100.0,
            message="Double free detected",
        )
        
        assert error.error_type == HeapErrorType.DOUBLE_FREE
        assert error.address == 0x1000
        assert "Double free" in error.message
    
    def test_heap_error_to_dict(self):
        """Test error serialization."""
        from pyunidbg.analysis.heap import HeapError, HeapErrorType
        
        error = HeapError(
            error_type=HeapErrorType.USE_AFTER_FREE,
            address=0x2000,
            chunk=None,
            access_site=0x6000,
            timestamp=200.0,
            severity="high",
        )
        
        data = error.to_dict()
        assert data["type"] == "use_after_free"
        assert data["severity"] == "high"


class TestHeapStats:
    """Test HeapStats dataclass."""
    
    def test_heap_stats_creation(self):
        """Test creating heap stats."""
        from pyunidbg.analysis.heap import HeapStats
        
        stats = HeapStats()
        
        assert stats.total_allocations == 0
        assert stats.total_frees == 0
        assert stats.current_bytes_used == 0
    
    def test_heap_stats_to_dict(self):
        """Test stats serialization."""
        from pyunidbg.analysis.heap import HeapStats
        
        stats = HeapStats(
            total_allocations=100,
            total_frees=90,
            leaks_detected=10,
        )
        
        data = stats.to_dict()
        assert data["total_allocations"] == 100
        assert data["total_frees"] == 90
        assert data["leaks_detected"] == 10


class TestHeapAnalyzer:
    """Test HeapAnalyzer class."""
    
    def test_analyzer_creation(self):
        """Test creating a heap analyzer."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        
        assert not analyzer.active
        assert len(analyzer.chunks) == 0
        assert len(analyzer.errors) == 0
    
    def test_analyzer_start_stop(self):
        """Test starting and stopping analyzer."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        
        analyzer.start()
        assert analyzer.active
        
        analyzer.stop()
        assert not analyzer.active
    
    def test_malloc_tracking(self):
        """Test malloc tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer, AllocationState
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        
        assert len(analyzer.chunks) == 1
        chunk = analyzer.chunks[0x1000]
        assert chunk.address == 0x1000
        assert chunk.size == 64
        assert chunk.state == AllocationState.ALLOCATED
        
        assert analyzer.stats.total_allocations == 1
        assert analyzer.stats.current_allocations == 1
        assert analyzer.stats.total_bytes_allocated == 64
    
    def test_free_tracking(self):
        """Test free tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_free(0x1000)
        
        assert len(analyzer.chunks) == 0
        assert analyzer.stats.total_frees == 1
        assert analyzer.stats.current_allocations == 0
    
    def test_realloc_tracking(self):
        """Test realloc tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_realloc(0x1000, 0x2000, 128)
        
        assert 0x1000 not in analyzer.chunks
        assert 0x2000 in analyzer.chunks
        assert analyzer.chunks[0x2000].size == 128
        assert analyzer.stats.total_reallocs == 1
    
    def test_realloc_null_is_malloc(self):
        """Test realloc(NULL, size) = malloc(size)."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_realloc(0, 0x1000, 64)
        
        assert 0x1000 in analyzer.chunks
        assert analyzer.stats.total_allocations == 1
    
    def test_calloc_tracking(self):
        """Test calloc tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_calloc(0x1000, 10, 8)  # 10 elements of 8 bytes
        
        assert 0x1000 in analyzer.chunks
        assert analyzer.chunks[0x1000].size == 80
    
    def test_double_free_detection(self):
        """Test double-free detection."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_free(0x1000)
        analyzer.on_free(0x1000)  # Double free!
        
        assert len(analyzer.errors) == 1
        assert analyzer.errors[0].error_type == HeapErrorType.DOUBLE_FREE
        assert analyzer.stats.double_frees == 1
    
    def test_invalid_free_detection(self):
        """Test invalid free detection."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_free(0x9999)  # Never allocated
        
        assert len(analyzer.errors) == 1
        assert analyzer.errors[0].error_type == HeapErrorType.INVALID_FREE
        assert analyzer.stats.invalid_frees == 1
    
    def test_free_null_is_valid(self):
        """Test free(NULL) is valid (no error)."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_free(0)  # free(NULL)
        
        assert len(analyzer.errors) == 0
    
    def test_use_after_free_read(self):
        """Test use-after-free on read."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_free(0x1000)
        analyzer.on_read(0x1000, 4)  # UAF read
        
        assert len(analyzer.errors) == 1
        assert analyzer.errors[0].error_type == HeapErrorType.USE_AFTER_FREE
        assert analyzer.stats.use_after_frees == 1
    
    def test_use_after_free_write(self):
        """Test use-after-free on write."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_free(0x1000)
        analyzer.on_write(0x1000, 4)  # UAF write
        
        assert analyzer.errors[0].error_type == HeapErrorType.USE_AFTER_FREE
    
    def test_heap_overflow_read(self):
        """Test heap overflow on read."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_read(0x1030, 32)  # Reads past end (0x1050 > 0x1040)
        
        assert len(analyzer.errors) == 1
        assert analyzer.errors[0].error_type == HeapErrorType.HEAP_OVERFLOW
    
    def test_heap_overflow_write(self):
        """Test heap overflow on write."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_write(0x1038, 16)  # Writes past end
        
        assert analyzer.errors[0].error_type == HeapErrorType.HEAP_OVERFLOW
        assert analyzer.stats.overflows_detected == 1
    
    def test_leak_detection(self):
        """Test memory leak detection."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_malloc(0x2000, 128)
        analyzer.on_free(0x1000)  # Only free one
        
        leaks = analyzer.detect_leaks()
        
        assert len(leaks) == 1
        assert leaks[0].address == 0x2000
        assert analyzer.stats.leaks_detected == 1
    
    def test_access_tracking(self):
        """Test access count tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_read(0x1000, 4)
        analyzer.on_read(0x1010, 4)
        analyzer.on_write(0x1020, 4)
        
        chunk = analyzer.chunks[0x1000]
        assert chunk.access_count == 3
        assert chunk.read_count == 2
        assert chunk.write_count == 1
    
    def test_get_allocation(self):
        """Test getting allocation by address."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        
        # Exact address
        chunk = analyzer.get_allocation(0x1000)
        assert chunk is not None
        assert chunk.address == 0x1000
        
        # Address within chunk
        chunk = analyzer.get_allocation(0x1020)
        assert chunk is not None
        assert chunk.address == 0x1000
        
        # Address outside
        chunk = analyzer.get_allocation(0x9000)
        assert chunk is None
    
    def test_check_bounds(self):
        """Test bounds checking."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapErrorType
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        
        # Valid access
        error = analyzer.check_bounds(0x1000, 64)
        assert error is None
        
        # Overflow
        error = analyzer.check_bounds(0x1000, 128)
        assert error is not None
        assert error.error_type == HeapErrorType.HEAP_OVERFLOW
    
    def test_get_report(self):
        """Test generating report."""
        from pyunidbg.analysis.heap import HeapAnalyzer, HeapReport
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_malloc(0x2000, 128)
        analyzer.on_free(0x1000)
        
        report = analyzer.get_report()
        
        assert isinstance(report, HeapReport)
        assert report.stats.total_allocations == 2
        assert report.stats.total_frees == 1
        assert len(report.leaks) == 1
    
    def test_report_export(self):
        """Test exporting report to JSON."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        report = analyzer.get_report()
        
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            report.to_json(f.name)
            
            with open(f.name) as rf:
                data = json.load(rf)
        
        assert "stats" in data
        assert "allocations" in data
        Path(f.name).unlink()
    
    def test_print_summary(self):
        """Test printing summary."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_free(0x1000)
        
        summary = analyzer.print_summary()
        
        assert "Heap Analysis Summary" in summary
        assert "Total allocations: 1" in summary
        assert "Total frees: 1" in summary
    
    def test_reset(self):
        """Test resetting analyzer."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_free(0x1000)
        analyzer.on_free(0x1000)  # Error
        
        assert len(analyzer.errors) > 0
        
        analyzer.reset()
        
        assert len(analyzer.chunks) == 0
        assert len(analyzer.errors) == 0
        assert analyzer.stats.total_allocations == 0
    
    def test_callbacks(self):
        """Test callbacks."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        alloc_called = []
        free_called = []
        error_called = []
        
        analyzer = HeapAnalyzer()
        analyzer.set_alloc_callback(lambda c: alloc_called.append(c))
        analyzer.set_free_callback(lambda c: free_called.append(c))
        analyzer.set_error_callback(lambda e: error_called.append(e))
        
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        assert len(alloc_called) == 1
        
        analyzer.on_free(0x1000)
        assert len(free_called) == 1
        
        analyzer.on_free(0x1000)  # Double free
        assert len(error_called) == 1
    
    def test_size_distribution(self):
        """Test size distribution tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 8)    # tiny
        analyzer.on_malloc(0x2000, 32)   # small
        analyzer.on_malloc(0x3000, 100)  # medium
        analyzer.on_malloc(0x4000, 500)  # large
        analyzer.on_malloc(0x5000, 2000) # huge
        analyzer.on_malloc(0x6000, 8000) # giant
        
        stats = analyzer.stats
        assert stats.allocations_by_size["tiny"] == 1
        assert stats.allocations_by_size["small"] == 1
        assert stats.allocations_by_size["medium"] == 1
        assert stats.allocations_by_size["large"] == 1
        assert stats.allocations_by_size["huge"] == 1
        assert stats.allocations_by_size["giant"] == 1
    
    def test_peak_tracking(self):
        """Test peak allocation tracking."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        analyzer.on_malloc(0x1000, 64)
        analyzer.on_malloc(0x2000, 128)
        analyzer.on_malloc(0x3000, 256)
        
        assert analyzer.stats.peak_allocations == 3
        assert analyzer.stats.peak_bytes_used == 64 + 128 + 256
        
        analyzer.on_free(0x1000)
        analyzer.on_free(0x2000)
        
        assert analyzer.stats.current_allocations == 1
        assert analyzer.stats.peak_allocations == 3  # Peak unchanged
    
    def test_hotspots(self):
        """Test allocation hotspot detection."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        analyzer.start()
        
        # Multiple allocations from same site
        for i in range(5):
            analyzer.on_malloc(0x1000 + i * 0x100, 64, call_site=0x5000)
        
        for i in range(3):
            analyzer.on_malloc(0x2000 + i * 0x100, 64, call_site=0x6000)
        
        hotspots = analyzer.get_hotspots(top_n=2)
        
        assert len(hotspots) == 2
        assert hotspots[0][0] == 0x5000
        assert hotspots[0][1] == 5
        assert hotspots[1][0] == 0x6000
        assert hotspots[1][1] == 3
    
    def test_quarantine(self):
        """Test freed chunks quarantine."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer(quarantine_size=5)
        analyzer.start()
        
        # Allocate and free more than quarantine size
        for i in range(10):
            addr = 0x1000 + i * 0x100
            analyzer.on_malloc(addr, 64)
            analyzer.on_free(addr)
        
        # Quarantine should be trimmed
        assert len(analyzer._freed_chunks) <= 5
    
    def test_not_active_no_tracking(self):
        """Test that operations are not tracked when inactive."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        # Not started
        
        analyzer.on_malloc(0x1000, 64)
        
        assert len(analyzer.chunks) == 0
        assert analyzer.stats.total_allocations == 0
    
    def test_repr(self):
        """Test string representation."""
        from pyunidbg.analysis.heap import HeapAnalyzer
        
        analyzer = HeapAnalyzer()
        
        s = repr(analyzer)
        assert "HeapAnalyzer" in s
        assert "inactive" in s
        
        analyzer.start()
        analyzer.on_malloc(0x1000, 64)
        
        s = repr(analyzer)
        assert "active" in s
        assert "chunks=1" in s


class TestEnums:
    """Test enum classes."""
    
    def test_allocation_state(self):
        """Test AllocationState enum."""
        from pyunidbg.analysis.heap import AllocationState
        
        assert AllocationState.ALLOCATED.value == "allocated"
        assert AllocationState.FREED.value == "freed"
        assert AllocationState.REALLOCATED.value == "reallocated"
    
    def test_heap_error_type(self):
        """Test HeapErrorType enum."""
        from pyunidbg.analysis.heap import HeapErrorType
        
        assert HeapErrorType.DOUBLE_FREE.value == "double_free"
        assert HeapErrorType.USE_AFTER_FREE.value == "use_after_free"
        assert HeapErrorType.HEAP_OVERFLOW.value == "heap_overflow"
    
    def test_operation_type(self):
        """Test OperationType enum."""
        from pyunidbg.analysis.heap import OperationType
        
        assert OperationType.MALLOC.value == "malloc"
        assert OperationType.FREE.value == "free"
        assert OperationType.REALLOC.value == "realloc"
        assert OperationType.CALLOC.value == "calloc"
