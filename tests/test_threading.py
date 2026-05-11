"""Tests for core threading functionality."""

import pytest
from pyunidbg.core.threading import Thread, ThreadState, Mutex, CondVar, RWLock, Barrier, ThreadContext


class TestThreadState:
    """Test ThreadState enumeration."""
    
    def test_thread_states(self):
        """Test thread state values."""
        assert ThreadState.CREATED is not None
        assert ThreadState.RUNNING is not None
        assert ThreadState.READY is not None
        assert ThreadState.BLOCKED is not None
        assert ThreadState.SLEEPING is not None
        assert ThreadState.WAITING is not None
        assert ThreadState.TERMINATED is not None
        assert ThreadState.DETACHED is not None


class TestThread:
    """Test Thread dataclass."""
    
    def test_thread_creation(self):
        """Test Thread object creation."""
        thread = Thread(tid=42, name="test_thread")
        
        assert thread.tid == 42
        assert thread.name == "test_thread"
        assert thread.state == ThreadState.CREATED
    
    def test_thread_defaults(self):
        """Test Thread default values."""
        thread = Thread(tid=1)
        
        assert thread.name == ""
        assert thread.stack_base == 0
        assert thread.entry_func == 0
        assert thread.return_value == 0
        assert thread.detached == False
    
    def test_thread_repr(self):
        """Test thread string representation."""
        thread = Thread(tid=5, name="worker", state=ThreadState.RUNNING)
        
        repr_str = repr(thread)
        assert "tid=5" in repr_str
        assert "RUNNING" in repr_str
    
    def test_thread_context(self):
        """Test ThreadContext."""
        ctx = ThreadContext()
        
        ctx.pc = 0x40001000
        ctx.sp = 0x80000000
        
        assert ctx.pc == 0x40001000
        assert ctx.sp == 0x80000000


class TestMutex:
    """Test Mutex class."""
    
    def test_mutex_creation(self):
        """Test Mutex creation."""
        mutex = Mutex(address=0x40001000)
        
        assert mutex.address == 0x40001000
        assert mutex.owner is None
        assert mutex.lock_count == 0
        assert not mutex.recursive
    
    def test_mutex_is_locked(self):
        """Test mutex locked status."""
        mutex = Mutex(address=0x1000)
        assert not mutex.is_locked()
        
        mutex.owner = 1  # Set owner TID
        assert mutex.is_locked()
    
    def test_recursive_mutex(self):
        """Test recursive mutex."""
        mutex = Mutex(address=0x1000, recursive=True)
        
        assert mutex.recursive
    
    def test_mutex_waiters(self):
        """Test mutex waiter list."""
        mutex = Mutex(address=0x1000)
        
        mutex.waiters.append(2)
        mutex.waiters.append(3)
        
        assert len(mutex.waiters) == 2


class TestCondVar:
    """Test condition variable."""
    
    def test_condvar_creation(self):
        """Test CondVar creation."""
        cond = CondVar(address=0x50001000)
        
        assert cond.address == 0x50001000
        assert len(cond.waiters) == 0
    
    def test_condvar_waiters(self):
        """Test condvar waiter list."""
        cond = CondVar(address=0x1000)
        
        cond.waiters.append(1)
        cond.waiters.append(2)
        
        assert len(cond.waiters) == 2


class TestRWLock:
    """Test read-write lock."""
    
    def test_rwlock_creation(self):
        """Test RWLock creation."""
        rwlock = RWLock(address=0x60001000)
        
        assert rwlock.address == 0x60001000
        assert rwlock.writer is None
        assert len(rwlock.readers) == 0
    
    def test_rwlock_readers(self):
        """Test RWLock readers."""
        rwlock = RWLock(address=0x1000)
        
        rwlock.readers.append(1)
        rwlock.readers.append(2)
        
        assert len(rwlock.readers) == 2


class TestBarrier:
    """Test barrier."""
    
    def test_barrier_creation(self):
        """Test Barrier creation."""
        barrier = Barrier(address=0x70001000, count=4)
        
        assert barrier.address == 0x70001000
        assert barrier.count == 4
        assert len(barrier.waiting) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
