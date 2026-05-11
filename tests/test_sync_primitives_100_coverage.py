"""
Comprehensive tests for Thread Synchronization Primitives.

Tests Semaphore, RWLock, and Barrier implementations with 100% coverage.
"""

import pytest
from unittest.mock import MagicMock, patch
from dataclasses import dataclass

# Import the sync primitive classes and ThreadManager
from pyunidbg.core.threading import (
    Semaphore,
    RWLock,
    Barrier,
    Mutex,
    CondVar,
    Thread,
    ThreadState,
    ThreadContext,
    ThreadManager,
    TLSManager,
)


# ==================== Semaphore Dataclass Tests ====================

class TestSemaphoreDataclass:
    """Test Semaphore dataclass initialization and methods."""
    
    def test_semaphore_creation_default(self):
        """Test creating semaphore with default values."""
        sem = Semaphore(address=0x1000)
        assert sem.address == 0x1000
        assert sem.value == 0
        assert sem.max_value == 0x7FFFFFFF
        assert sem.waiters == []
    
    def test_semaphore_creation_with_value(self):
        """Test creating semaphore with initial value."""
        sem = Semaphore(address=0x2000, value=5)
        assert sem.value == 5
        assert sem.is_available() is True
    
    def test_semaphore_creation_with_max_value(self):
        """Test creating semaphore with custom max value."""
        sem = Semaphore(address=0x3000, value=1, max_value=10)
        assert sem.max_value == 10
    
    def test_semaphore_is_available_true(self):
        """Test is_available when value > 0."""
        sem = Semaphore(address=0x1000, value=3)
        assert sem.is_available() is True
    
    def test_semaphore_is_available_false(self):
        """Test is_available when value == 0."""
        sem = Semaphore(address=0x1000, value=0)
        assert sem.is_available() is False
    
    def test_semaphore_waiters_list(self):
        """Test adding waiters to semaphore."""
        sem = Semaphore(address=0x1000)
        sem.waiters.append(1)
        sem.waiters.append(2)
        assert len(sem.waiters) == 2
        assert 1 in sem.waiters
        assert 2 in sem.waiters


# ==================== RWLock Dataclass Tests ====================

class TestRWLockDataclass:
    """Test RWLock dataclass initialization."""
    
    def test_rwlock_creation_default(self):
        """Test creating RWLock with default values."""
        rwlock = RWLock(address=0x1000)
        assert rwlock.address == 0x1000
        assert rwlock.readers == []
        assert rwlock.writer is None
        assert rwlock.read_waiters == []
        assert rwlock.write_waiters == []
    
    def test_rwlock_with_readers(self):
        """Test RWLock with active readers."""
        rwlock = RWLock(address=0x2000)
        rwlock.readers.append(1)
        rwlock.readers.append(2)
        assert len(rwlock.readers) == 2
    
    def test_rwlock_with_writer(self):
        """Test RWLock with active writer."""
        rwlock = RWLock(address=0x3000)
        rwlock.writer = 3
        assert rwlock.writer == 3


# ==================== Barrier Dataclass Tests ====================

class TestBarrierDataclass:
    """Test Barrier dataclass initialization."""
    
    def test_barrier_creation(self):
        """Test creating Barrier."""
        barrier = Barrier(address=0x1000, count=4)
        assert barrier.address == 0x1000
        assert barrier.count == 4
        assert barrier.waiting == []
    
    def test_barrier_with_waiting(self):
        """Test Barrier with waiting threads."""
        barrier = Barrier(address=0x2000, count=3)
        barrier.waiting.append(1)
        barrier.waiting.append(2)
        assert len(barrier.waiting) == 2


# ==================== ThreadManager Semaphore Methods Tests ====================

class TestThreadManagerSemaphore:
    """Test ThreadManager semaphore methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = 'arm64'
        emu.regs = {f'x{i}': i for i in range(31)}
        emu.regs['sp'] = 31
        emu._uc = MagicMock()
        emu._uc.reg_read = MagicMock(return_value=0x7FFF0000)
        emu.memory = MagicMock()
        emu.memory.alloc = MagicMock(return_value=0x80000000)
        return emu
    
    @pytest.fixture
    def thread_manager(self, mock_emulator):
        """Create ThreadManager with mock emulator."""
        return ThreadManager(mock_emulator)
    
    # ========== sem_init ==========
    
    def test_sem_init_success(self, thread_manager):
        """Test successful semaphore initialization."""
        result = thread_manager.sem_init(0x1000, value=5)
        assert result == 0
        assert 0x1000 in thread_manager._semaphores
        assert thread_manager._semaphores[0x1000].value == 5
    
    def test_sem_init_zero_value(self, thread_manager):
        """Test semaphore init with zero value."""
        result = thread_manager.sem_init(0x2000, value=0)
        assert result == 0
        assert thread_manager._semaphores[0x2000].value == 0
    
    def test_sem_init_negative_value(self, thread_manager):
        """Test semaphore init with negative value (should fail)."""
        result = thread_manager.sem_init(0x3000, value=-1)
        assert result == 22  # EINVAL
        assert 0x3000 not in thread_manager._semaphores
    
    def test_sem_init_with_pshared(self, thread_manager):
        """Test semaphore init with pshared flag (ignored)."""
        result = thread_manager.sem_init(0x4000, value=1, pshared=1)
        assert result == 0
    
    # ========== sem_wait ==========
    
    def test_sem_wait_available(self, thread_manager):
        """Test sem_wait when semaphore is available."""
        thread_manager.sem_init(0x1000, value=3)
        result = thread_manager.sem_wait(0x1000)
        assert result == 0
        assert thread_manager._semaphores[0x1000].value == 2
    
    def test_sem_wait_decrement_to_zero(self, thread_manager):
        """Test sem_wait that decrements to zero."""
        thread_manager.sem_init(0x1000, value=1)
        result = thread_manager.sem_wait(0x1000)
        assert result == 0
        assert thread_manager._semaphores[0x1000].value == 0
    
    def test_sem_wait_blocks(self, thread_manager):
        """Test sem_wait blocks when value is 0."""
        thread_manager.sem_init(0x1000, value=0)
        result = thread_manager.sem_wait(0x1000)
        assert result == 0
        # Thread should be blocked
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
        assert thread_manager._current_thread.blocked_on == 0x1000
    
    def test_sem_wait_adds_to_waiters(self, thread_manager):
        """Test sem_wait adds thread to waiters list."""
        thread_manager.sem_init(0x1000, value=0)
        tid = thread_manager.get_current_tid()
        thread_manager.sem_wait(0x1000)
        assert tid in thread_manager._semaphores[0x1000].waiters
    
    def test_sem_wait_invalid_address(self, thread_manager):
        """Test sem_wait on non-existent semaphore."""
        result = thread_manager.sem_wait(0x9999)
        assert result == 22  # EINVAL
    
    # ========== sem_trywait ==========
    
    def test_sem_trywait_success(self, thread_manager):
        """Test sem_trywait when available."""
        thread_manager.sem_init(0x1000, value=2)
        result = thread_manager.sem_trywait(0x1000)
        assert result == 0
        assert thread_manager._semaphores[0x1000].value == 1
    
    def test_sem_trywait_would_block(self, thread_manager):
        """Test sem_trywait returns EAGAIN when would block."""
        thread_manager.sem_init(0x1000, value=0)
        result = thread_manager.sem_trywait(0x1000)
        assert result == 11  # EAGAIN
        # Thread should NOT be blocked
        assert thread_manager._current_thread.state == ThreadState.RUNNING
    
    def test_sem_trywait_invalid_address(self, thread_manager):
        """Test sem_trywait on non-existent semaphore."""
        result = thread_manager.sem_trywait(0x9999)
        assert result == 22  # EINVAL
    
    # ========== sem_timedwait ==========
    
    def test_sem_timedwait_available(self, thread_manager):
        """Test sem_timedwait when immediately available."""
        thread_manager.sem_init(0x1000, value=1)
        result = thread_manager.sem_timedwait(0x1000, timeout_ns=1000000)
        assert result == 0
        assert thread_manager._semaphores[0x1000].value == 0
    
    def test_sem_timedwait_timeout(self, thread_manager):
        """Test sem_timedwait returns timeout when not available."""
        thread_manager.sem_init(0x1000, value=0)
        result = thread_manager.sem_timedwait(0x1000, timeout_ns=1000000)
        assert result == 110  # ETIMEDOUT
    
    def test_sem_timedwait_invalid_address(self, thread_manager):
        """Test sem_timedwait on non-existent semaphore."""
        result = thread_manager.sem_timedwait(0x9999, timeout_ns=1000)
        assert result == 22  # EINVAL
    
    # ========== sem_post ==========
    
    def test_sem_post_increment(self, thread_manager):
        """Test sem_post increments value."""
        thread_manager.sem_init(0x1000, value=0)
        result = thread_manager.sem_post(0x1000)
        assert result == 0
        assert thread_manager._semaphores[0x1000].value == 1
    
    def test_sem_post_wakes_waiter(self, thread_manager):
        """Test sem_post wakes waiting thread."""
        thread_manager.sem_init(0x1000, value=0)
        
        # Create a waiter thread
        tid = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(tid)
        waiter = thread_manager.get_thread(tid)
        waiter.state = ThreadState.BLOCKED
        waiter.blocked_on = 0x1000
        thread_manager._semaphores[0x1000].waiters.append(tid)
        
        # Post should wake waiter
        result = thread_manager.sem_post(0x1000)
        assert result == 0
        assert waiter.state == ThreadState.READY
        assert waiter.blocked_on is None
        assert tid not in thread_manager._semaphores[0x1000].waiters
    
    def test_sem_post_overflow(self, thread_manager):
        """Test sem_post returns overflow when at max."""
        thread_manager.sem_init(0x1000, value=0x7FFFFFFF)
        result = thread_manager.sem_post(0x1000)
        assert result == 75  # EOVERFLOW
    
    def test_sem_post_invalid_address(self, thread_manager):
        """Test sem_post on non-existent semaphore."""
        result = thread_manager.sem_post(0x9999)
        assert result == 22  # EINVAL
    
    # ========== sem_getvalue ==========
    
    def test_sem_getvalue_success(self, thread_manager):
        """Test sem_getvalue returns correct value."""
        thread_manager.sem_init(0x1000, value=7)
        error, value = thread_manager.sem_getvalue(0x1000)
        assert error == 0
        assert value == 7
    
    def test_sem_getvalue_after_operations(self, thread_manager):
        """Test sem_getvalue after wait/post operations."""
        thread_manager.sem_init(0x1000, value=5)
        thread_manager.sem_wait(0x1000)
        thread_manager.sem_wait(0x1000)
        thread_manager.sem_post(0x1000)
        
        error, value = thread_manager.sem_getvalue(0x1000)
        assert error == 0
        assert value == 4
    
    def test_sem_getvalue_invalid_address(self, thread_manager):
        """Test sem_getvalue on non-existent semaphore."""
        error, value = thread_manager.sem_getvalue(0x9999)
        assert error == 22  # EINVAL
        assert value == 0
    
    # ========== sem_destroy ==========
    
    def test_sem_destroy_success(self, thread_manager):
        """Test successful semaphore destruction."""
        thread_manager.sem_init(0x1000, value=0)
        result = thread_manager.sem_destroy(0x1000)
        assert result == 0
        assert 0x1000 not in thread_manager._semaphores
    
    def test_sem_destroy_with_waiters(self, thread_manager):
        """Test sem_destroy fails with waiting threads."""
        thread_manager.sem_init(0x1000, value=0)
        thread_manager._semaphores[0x1000].waiters.append(1)
        result = thread_manager.sem_destroy(0x1000)
        assert result == 16  # EBUSY
        assert 0x1000 in thread_manager._semaphores
    
    def test_sem_destroy_invalid_address(self, thread_manager):
        """Test sem_destroy on non-existent semaphore."""
        result = thread_manager.sem_destroy(0x9999)
        assert result == 22  # EINVAL


# ==================== ThreadManager RWLock Methods Tests ====================

class TestThreadManagerRWLock:
    """Test ThreadManager rwlock methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = 'arm64'
        emu.regs = {f'x{i}': i for i in range(31)}
        emu.regs['sp'] = 31
        emu._uc = MagicMock()
        emu._uc.reg_read = MagicMock(return_value=0x7FFF0000)
        emu.memory = MagicMock()
        emu.memory.alloc = MagicMock(return_value=0x80000000)
        return emu
    
    @pytest.fixture
    def thread_manager(self, mock_emulator):
        """Create ThreadManager with mock emulator."""
        return ThreadManager(mock_emulator)
    
    # ========== rwlock_init ==========
    
    def test_rwlock_init_success(self, thread_manager):
        """Test successful rwlock initialization."""
        result = thread_manager.rwlock_init(0x1000)
        assert result == 0
        assert 0x1000 in thread_manager._rwlocks
    
    # ========== rwlock_rdlock ==========
    
    def test_rwlock_rdlock_success(self, thread_manager):
        """Test acquiring read lock on unlocked rwlock."""
        thread_manager.rwlock_init(0x1000)
        result = thread_manager.rwlock_rdlock(0x1000)
        assert result == 0
        assert thread_manager.get_current_tid() in thread_manager._rwlocks[0x1000].readers
    
    def test_rwlock_rdlock_multiple_readers(self, thread_manager):
        """Test multiple readers can acquire read lock."""
        thread_manager.rwlock_init(0x1000)
        
        # First reader
        thread_manager.rwlock_rdlock(0x1000)
        
        # Create another thread to be second reader
        tid2 = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(tid2)
        thread_manager.switch_to(tid2)
        
        # Second reader should succeed
        result = thread_manager.rwlock_rdlock(0x1000)
        assert result == 0
        assert len(thread_manager._rwlocks[0x1000].readers) == 2
    
    def test_rwlock_rdlock_blocks_when_writer(self, thread_manager):
        """Test read lock blocks when writer holds lock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].writer = 999  # Another thread
        
        result = thread_manager.rwlock_rdlock(0x1000)
        assert result == 0
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
    
    def test_rwlock_rdlock_auto_creates(self, thread_manager):
        """Test rwlock_rdlock auto-creates rwlock if not exists."""
        result = thread_manager.rwlock_rdlock(0x9999)
        assert result == 0
        assert 0x9999 in thread_manager._rwlocks
    
    # ========== rwlock_tryrdlock ==========
    
    def test_rwlock_tryrdlock_success(self, thread_manager):
        """Test tryrdlock succeeds when no writer."""
        thread_manager.rwlock_init(0x1000)
        result = thread_manager.rwlock_tryrdlock(0x1000)
        assert result == 0
    
    def test_rwlock_tryrdlock_fails_when_writer(self, thread_manager):
        """Test tryrdlock fails when writer holds lock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].writer = 999
        result = thread_manager.rwlock_tryrdlock(0x1000)
        assert result == 16  # EBUSY
    
    def test_rwlock_tryrdlock_auto_creates(self, thread_manager):
        """Test rwlock_tryrdlock auto-creates rwlock."""
        result = thread_manager.rwlock_tryrdlock(0x8888)
        assert result == 0
        assert 0x8888 in thread_manager._rwlocks
    
    # ========== rwlock_wrlock ==========
    
    def test_rwlock_wrlock_success(self, thread_manager):
        """Test acquiring write lock on unlocked rwlock."""
        thread_manager.rwlock_init(0x1000)
        result = thread_manager.rwlock_wrlock(0x1000)
        assert result == 0
        assert thread_manager._rwlocks[0x1000].writer == thread_manager.get_current_tid()
    
    def test_rwlock_wrlock_blocks_when_readers(self, thread_manager):
        """Test write lock blocks when readers exist."""
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].readers.append(999)
        
        result = thread_manager.rwlock_wrlock(0x1000)
        assert result == 0
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
    
    def test_rwlock_wrlock_blocks_when_writer(self, thread_manager):
        """Test write lock blocks when another writer exists."""
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].writer = 999
        
        result = thread_manager.rwlock_wrlock(0x1000)
        assert result == 0
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
    
    def test_rwlock_wrlock_auto_creates(self, thread_manager):
        """Test rwlock_wrlock auto-creates rwlock."""
        result = thread_manager.rwlock_wrlock(0x7777)
        assert result == 0
        assert 0x7777 in thread_manager._rwlocks
    
    # ========== rwlock_trywrlock ==========
    
    def test_rwlock_trywrlock_success(self, thread_manager):
        """Test trywrlock succeeds when free."""
        thread_manager.rwlock_init(0x1000)
        result = thread_manager.rwlock_trywrlock(0x1000)
        assert result == 0
    
    def test_rwlock_trywrlock_fails_when_readers(self, thread_manager):
        """Test trywrlock fails when readers exist."""
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].readers.append(999)
        result = thread_manager.rwlock_trywrlock(0x1000)
        assert result == 16  # EBUSY
    
    def test_rwlock_trywrlock_fails_when_writer(self, thread_manager):
        """Test trywrlock fails when writer exists."""
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].writer = 999
        result = thread_manager.rwlock_trywrlock(0x1000)
        assert result == 16  # EBUSY
    
    def test_rwlock_trywrlock_auto_creates(self, thread_manager):
        """Test rwlock_trywrlock auto-creates rwlock."""
        result = thread_manager.rwlock_trywrlock(0x6666)
        assert result == 0
        assert 0x6666 in thread_manager._rwlocks
    
    # ========== rwlock_unlock ==========
    
    def test_rwlock_unlock_writer(self, thread_manager):
        """Test unlocking write lock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_wrlock(0x1000)
        result = thread_manager.rwlock_unlock(0x1000)
        assert result == 0
        assert thread_manager._rwlocks[0x1000].writer is None
    
    def test_rwlock_unlock_reader(self, thread_manager):
        """Test unlocking read lock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_rdlock(0x1000)
        result = thread_manager.rwlock_unlock(0x1000)
        assert result == 0
        assert thread_manager.get_current_tid() not in thread_manager._rwlocks[0x1000].readers
    
    def test_rwlock_unlock_wakes_write_waiter(self, thread_manager):
        """Test unlock wakes write waiter (write-preferring)."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_wrlock(0x1000)
        
        # Add write waiter
        tid2 = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(tid2)
        waiter = thread_manager.get_thread(tid2)
        waiter.state = ThreadState.BLOCKED
        thread_manager._rwlocks[0x1000].write_waiters.append(tid2)
        
        result = thread_manager.rwlock_unlock(0x1000)
        assert result == 0
        assert waiter.state == ThreadState.READY
        assert thread_manager._rwlocks[0x1000].writer == tid2
    
    def test_rwlock_unlock_wakes_read_waiters(self, thread_manager):
        """Test unlock wakes all read waiters when no write waiters."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_wrlock(0x1000)
        
        # Add read waiters
        tid2 = thread_manager.create_thread(0x5000)
        tid3 = thread_manager.create_thread(0x6000)
        thread_manager.start_thread(tid2)
        thread_manager.start_thread(tid3)
        
        waiter2 = thread_manager.get_thread(tid2)
        waiter3 = thread_manager.get_thread(tid3)
        waiter2.state = ThreadState.BLOCKED
        waiter3.state = ThreadState.BLOCKED
        
        thread_manager._rwlocks[0x1000].read_waiters.extend([tid2, tid3])
        
        result = thread_manager.rwlock_unlock(0x1000)
        assert result == 0
        assert waiter2.state == ThreadState.READY
        assert waiter3.state == ThreadState.READY
        assert tid2 in thread_manager._rwlocks[0x1000].readers
        assert tid3 in thread_manager._rwlocks[0x1000].readers
    
    def test_rwlock_unlock_reader_wakes_writer(self, thread_manager):
        """Test last reader unlock wakes write waiter."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_rdlock(0x1000)
        
        # Add write waiter
        tid2 = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(tid2)
        waiter = thread_manager.get_thread(tid2)
        waiter.state = ThreadState.BLOCKED
        thread_manager._rwlocks[0x1000].write_waiters.append(tid2)
        
        result = thread_manager.rwlock_unlock(0x1000)
        assert result == 0
        assert waiter.state == ThreadState.READY
        assert thread_manager._rwlocks[0x1000].writer == tid2
    
    def test_rwlock_unlock_not_holding(self, thread_manager):
        """Test unlock fails when not holding lock."""
        thread_manager.rwlock_init(0x1000)
        result = thread_manager.rwlock_unlock(0x1000)
        assert result == 1  # EPERM
    
    def test_rwlock_unlock_invalid_address(self, thread_manager):
        """Test unlock on non-existent rwlock."""
        result = thread_manager.rwlock_unlock(0x9999)
        assert result == 22  # EINVAL
    
    # ========== rwlock_destroy ==========
    
    def test_rwlock_destroy_success(self, thread_manager):
        """Test successful rwlock destruction."""
        thread_manager.rwlock_init(0x1000)
        result = thread_manager.rwlock_destroy(0x1000)
        assert result == 0
        assert 0x1000 not in thread_manager._rwlocks
    
    def test_rwlock_destroy_with_writer(self, thread_manager):
        """Test destroy fails when writer holds lock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_wrlock(0x1000)
        result = thread_manager.rwlock_destroy(0x1000)
        assert result == 16  # EBUSY
    
    def test_rwlock_destroy_with_readers(self, thread_manager):
        """Test destroy fails when readers hold lock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_rdlock(0x1000)
        result = thread_manager.rwlock_destroy(0x1000)
        assert result == 16  # EBUSY
    
    def test_rwlock_destroy_invalid_address(self, thread_manager):
        """Test destroy on non-existent rwlock."""
        result = thread_manager.rwlock_destroy(0x9999)
        assert result == 22  # EINVAL


# ==================== ThreadManager Barrier Methods Tests ====================

class TestThreadManagerBarrier:
    """Test ThreadManager barrier methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = 'arm64'
        emu.regs = {f'x{i}': i for i in range(31)}
        emu.regs['sp'] = 31
        emu._uc = MagicMock()
        emu._uc.reg_read = MagicMock(return_value=0x7FFF0000)
        emu.memory = MagicMock()
        emu.memory.alloc = MagicMock(return_value=0x80000000)
        return emu
    
    @pytest.fixture
    def thread_manager(self, mock_emulator):
        """Create ThreadManager with mock emulator."""
        return ThreadManager(mock_emulator)
    
    # ========== barrier_init ==========
    
    def test_barrier_init_success(self, thread_manager):
        """Test successful barrier initialization."""
        result = thread_manager.barrier_init(0x1000, count=4)
        assert result == 0
        assert 0x1000 in thread_manager._barriers
        assert thread_manager._barriers[0x1000].count == 4
    
    def test_barrier_init_zero_count(self, thread_manager):
        """Test barrier init with zero count fails."""
        result = thread_manager.barrier_init(0x2000, count=0)
        assert result == 22  # EINVAL
    
    def test_barrier_init_negative_count(self, thread_manager):
        """Test barrier init with negative count fails."""
        result = thread_manager.barrier_init(0x3000, count=-1)
        assert result == 22  # EINVAL
    
    # ========== barrier_wait ==========
    
    def test_barrier_wait_not_last(self, thread_manager):
        """Test barrier wait when not last thread."""
        thread_manager.barrier_init(0x1000, count=3)
        result = thread_manager.barrier_wait(0x1000)
        assert result == 0
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
        assert len(thread_manager._barriers[0x1000].waiting) == 1
    
    def test_barrier_wait_last_thread(self, thread_manager):
        """Test barrier wait when last thread arrives."""
        thread_manager.barrier_init(0x1000, count=1)
        result = thread_manager.barrier_wait(0x1000)
        # Should return PTHREAD_BARRIER_SERIAL_THREAD
        assert result == -1
        assert len(thread_manager._barriers[0x1000].waiting) == 0
    
    def test_barrier_wait_releases_all(self, thread_manager):
        """Test all threads released when barrier count reached."""
        thread_manager.barrier_init(0x1000, count=3)
        
        # Create waiting threads
        tid2 = thread_manager.create_thread(0x5000)
        tid3 = thread_manager.create_thread(0x6000)
        thread_manager.start_thread(tid2)
        thread_manager.start_thread(tid3)
        
        waiter2 = thread_manager.get_thread(tid2)
        waiter3 = thread_manager.get_thread(tid3)
        waiter2.state = ThreadState.BLOCKED
        waiter3.state = ThreadState.BLOCKED
        
        thread_manager._barriers[0x1000].waiting.extend([tid2, tid3])
        
        # Last thread arrives
        result = thread_manager.barrier_wait(0x1000)
        
        # All threads should be ready
        assert waiter2.state == ThreadState.READY
        assert waiter3.state == ThreadState.READY
    
    def test_barrier_wait_invalid_address(self, thread_manager):
        """Test barrier wait on non-existent barrier."""
        result = thread_manager.barrier_wait(0x9999)
        assert result == 22  # EINVAL
    
    def test_barrier_wait_first_gets_serial(self, thread_manager):
        """Test first waiting thread gets SERIAL_THREAD."""
        thread_manager.barrier_init(0x1000, count=2)
        
        # First thread waits
        main_tid = thread_manager.get_current_tid()
        
        # Create second thread
        tid2 = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(tid2)
        
        # Add first thread to waiting
        thread_manager._barriers[0x1000].waiting.append(main_tid)
        
        # Switch to second thread and wait (which completes barrier)
        thread_manager.switch_to(tid2)
        result = thread_manager.barrier_wait(0x1000)
        
        # First thread in list gets -1 (SERIAL_THREAD)
        # Second thread (current) should get 0 since it wasn't first
        assert result == 0
    
    # ========== barrier_destroy ==========
    
    def test_barrier_destroy_success(self, thread_manager):
        """Test successful barrier destruction."""
        thread_manager.barrier_init(0x1000, count=4)
        result = thread_manager.barrier_destroy(0x1000)
        assert result == 0
        assert 0x1000 not in thread_manager._barriers
    
    def test_barrier_destroy_with_waiters(self, thread_manager):
        """Test destroy fails with waiting threads."""
        thread_manager.barrier_init(0x1000, count=4)
        thread_manager._barriers[0x1000].waiting.append(1)
        result = thread_manager.barrier_destroy(0x1000)
        assert result == 16  # EBUSY
    
    def test_barrier_destroy_invalid_address(self, thread_manager):
        """Test destroy on non-existent barrier."""
        result = thread_manager.barrier_destroy(0x9999)
        assert result == 22  # EINVAL


# ==================== Integration Tests ====================

class TestSyncPrimitivesIntegration:
    """Integration tests for sync primitives."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = 'arm64'
        emu.regs = {f'x{i}': i for i in range(31)}
        emu.regs['sp'] = 31
        emu._uc = MagicMock()
        emu._uc.reg_read = MagicMock(return_value=0x7FFF0000)
        emu.memory = MagicMock()
        emu.memory.alloc = MagicMock(return_value=0x80000000)
        return emu
    
    @pytest.fixture
    def thread_manager(self, mock_emulator):
        """Create ThreadManager with mock emulator."""
        return ThreadManager(mock_emulator)
    
    def test_semaphore_producer_consumer_pattern(self, thread_manager):
        """Test producer-consumer pattern with semaphore."""
        # Empty semaphore (consumer blocks)
        thread_manager.sem_init(0x1000, value=0)
        
        # Consumer tries to wait - should block
        thread_manager.sem_wait(0x1000)
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
        
        # Create producer thread
        producer_tid = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(producer_tid)
        thread_manager.switch_to(producer_tid)
        
        # Producer posts - should wake consumer
        consumer_tid = thread_manager._semaphores[0x1000].waiters[0]
        thread_manager.sem_post(0x1000)
        
        consumer = thread_manager.get_thread(consumer_tid)
        assert consumer.state == ThreadState.READY
    
    def test_rwlock_reader_writer_priority(self, thread_manager):
        """Test write-preferring behavior of rwlock."""
        thread_manager.rwlock_init(0x1000)
        thread_manager.rwlock_wrlock(0x1000)
        
        # Add both read and write waiters
        read_tid = thread_manager.create_thread(0x5000)
        write_tid = thread_manager.create_thread(0x6000)
        thread_manager.start_thread(read_tid)
        thread_manager.start_thread(write_tid)
        
        reader = thread_manager.get_thread(read_tid)
        writer = thread_manager.get_thread(write_tid)
        reader.state = ThreadState.BLOCKED
        writer.state = ThreadState.BLOCKED
        
        thread_manager._rwlocks[0x1000].read_waiters.append(read_tid)
        thread_manager._rwlocks[0x1000].write_waiters.append(write_tid)
        
        # Unlock - writer should be preferred
        thread_manager.rwlock_unlock(0x1000)
        
        # Writer should get the lock (write-preferring)
        assert thread_manager._rwlocks[0x1000].writer == write_tid
        assert writer.state == ThreadState.READY
        # Reader still waiting
        assert reader.state == ThreadState.BLOCKED
    
    def test_barrier_sync_point(self, thread_manager):
        """Test barrier as synchronization point."""
        thread_manager.barrier_init(0x1000, count=2)
        
        # Main thread waits
        main_tid = thread_manager.get_current_tid()
        thread_manager.barrier_wait(0x1000)
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
        
        # Create second thread
        second_tid = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(second_tid)
        thread_manager.switch_to(second_tid)
        
        # Second thread waits - releases both
        result = thread_manager.barrier_wait(0x1000)
        
        # Both should be ready now (main was woken)
        main = thread_manager.get_thread(main_tid)
        assert main.state == ThreadState.READY
    
    def test_multiple_sync_primitives(self, thread_manager):
        """Test using multiple sync primitives together."""
        # Initialize all primitives
        thread_manager.sem_init(0x1000, value=1)
        thread_manager.rwlock_init(0x2000)
        thread_manager.barrier_init(0x3000, count=1)
        
        # Use semaphore
        assert thread_manager.sem_wait(0x1000) == 0
        assert thread_manager._semaphores[0x1000].value == 0
        
        # Use rwlock
        assert thread_manager.rwlock_rdlock(0x2000) == 0
        
        # Use barrier (count=1 so immediate release)
        result = thread_manager.barrier_wait(0x3000)
        assert result == -1  # PTHREAD_BARRIER_SERIAL_THREAD
        
        # Cleanup
        thread_manager.sem_post(0x1000)
        thread_manager.rwlock_unlock(0x2000)


# ==================== Edge Cases ====================

class TestSyncPrimitivesEdgeCases:
    """Test edge cases for sync primitives."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = 'arm64'
        emu.regs = {f'x{i}': i for i in range(31)}
        emu.regs['sp'] = 31
        emu._uc = MagicMock()
        emu._uc.reg_read = MagicMock(return_value=0x7FFF0000)
        emu.memory = MagicMock()
        emu.memory.alloc = MagicMock(return_value=0x80000000)
        return emu
    
    @pytest.fixture
    def thread_manager(self, mock_emulator):
        """Create ThreadManager with mock emulator."""
        return ThreadManager(mock_emulator)
    
    def test_semaphore_large_value(self, thread_manager):
        """Test semaphore with large initial value."""
        thread_manager.sem_init(0x1000, value=0x7FFFFFFE)
        thread_manager.sem_post(0x1000)
        assert thread_manager._semaphores[0x1000].value == 0x7FFFFFFF
        
        # Next post should overflow
        result = thread_manager.sem_post(0x1000)
        assert result == 75  # EOVERFLOW
    
    def test_rwlock_multiple_readers_then_writer(self, thread_manager):
        """Test multiple readers don't block writer from waiting."""
        thread_manager.rwlock_init(0x1000)
        
        # Add multiple readers
        thread_manager.rwlock_rdlock(0x1000)
        
        tid2 = thread_manager.create_thread(0x5000)
        thread_manager.start_thread(tid2)
        thread_manager.switch_to(tid2)
        thread_manager.rwlock_rdlock(0x1000)
        
        tid3 = thread_manager.create_thread(0x6000)
        thread_manager.start_thread(tid3)
        thread_manager.switch_to(tid3)
        
        # Writer tries to acquire (should block)
        thread_manager.rwlock_wrlock(0x1000)
        assert thread_manager._current_thread.state == ThreadState.BLOCKED
    
    def test_barrier_reuse_after_release(self, thread_manager):
        """Test barrier can be reused after release."""
        thread_manager.barrier_init(0x1000, count=1)
        
        # First use
        result1 = thread_manager.barrier_wait(0x1000)
        assert result1 == -1
        assert len(thread_manager._barriers[0x1000].waiting) == 0
        
        # Second use
        result2 = thread_manager.barrier_wait(0x1000)
        assert result2 == -1
    
    def test_sem_wait_no_current_thread(self, thread_manager):
        """Test sem_wait behavior when no current thread."""
        thread_manager._current_thread = None
        thread_manager.sem_init(0x1000, value=0)
        
        # Should not crash
        result = thread_manager.sem_wait(0x1000)
        assert result == 0
    
    def test_rwlock_rdlock_no_current_thread(self, thread_manager):
        """Test rwlock_rdlock behavior when no current thread."""
        thread_manager._current_thread = None
        thread_manager.rwlock_init(0x1000)
        thread_manager._rwlocks[0x1000].writer = 999
        
        # Should not crash when trying to block
        result = thread_manager.rwlock_rdlock(0x1000)
        assert result == 0
    
    def test_barrier_wait_no_current_thread(self, thread_manager):
        """Test barrier_wait behavior when no current thread."""
        thread_manager._current_thread = None
        thread_manager.barrier_init(0x1000, count=2)
        
        # Should not crash
        result = thread_manager.barrier_wait(0x1000)
        assert result == 0


# ==================== Stress Tests ====================

class TestSyncPrimitivesStress:
    """Stress tests for sync primitives."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.arch = 'arm64'
        emu.regs = {f'x{i}': i for i in range(31)}
        emu.regs['sp'] = 31
        emu._uc = MagicMock()
        emu._uc.reg_read = MagicMock(return_value=0x7FFF0000)
        emu.memory = MagicMock()
        emu.memory.alloc = MagicMock(return_value=0x80000000)
        return emu
    
    @pytest.fixture
    def thread_manager(self, mock_emulator):
        """Create ThreadManager with mock emulator."""
        return ThreadManager(mock_emulator)
    
    def test_many_semaphores(self, thread_manager):
        """Test creating many semaphores."""
        for i in range(100):
            addr = 0x1000 + i * 0x100
            assert thread_manager.sem_init(addr, value=i) == 0
        
        assert len(thread_manager._semaphores) == 100
    
    def test_many_rwlocks(self, thread_manager):
        """Test creating many rwlocks."""
        for i in range(100):
            addr = 0x2000 + i * 0x100
            assert thread_manager.rwlock_init(addr) == 0
        
        assert len(thread_manager._rwlocks) == 100
    
    def test_many_barriers(self, thread_manager):
        """Test creating many barriers."""
        for i in range(100):
            addr = 0x3000 + i * 0x100
            assert thread_manager.barrier_init(addr, count=i + 1) == 0
        
        assert len(thread_manager._barriers) == 100
    
    def test_semaphore_many_wait_post(self, thread_manager):
        """Test many wait/post operations."""
        thread_manager.sem_init(0x1000, value=50)
        
        for _ in range(50):
            assert thread_manager.sem_wait(0x1000) == 0
        
        assert thread_manager._semaphores[0x1000].value == 0
        
        for _ in range(50):
            assert thread_manager.sem_post(0x1000) == 0
        
        assert thread_manager._semaphores[0x1000].value == 50
