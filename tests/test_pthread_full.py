"""Comprehensive tests for pyunidbg.android.libc.pthread module."""

import pytest
from unittest.mock import MagicMock


class TestPthreadErrorEnum:
    """Tests for PthreadError enum."""
    
    def test_success(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.SUCCESS == 0
    
    def test_einval(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.EINVAL == 22
    
    def test_ebusy(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.EBUSY == 16
    
    def test_edeadlk(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.EDEADLK == 35
    
    def test_eperm(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.EPERM == 1
    
    def test_enomem(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.ENOMEM == 12
    
    def test_eagain(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.EAGAIN == 11
    
    def test_esrch(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.ESRCH == 3
    
    def test_etimedout(self):
        from pyunidbg.android.libc.pthread import PthreadError
        assert PthreadError.ETIMEDOUT == 110


class TestMutexTypeEnum:
    """Tests for MutexType enum."""
    
    def test_normal(self):
        from pyunidbg.android.libc.pthread import MutexType
        assert MutexType.PTHREAD_MUTEX_NORMAL == 0
    
    def test_recursive(self):
        from pyunidbg.android.libc.pthread import MutexType
        assert MutexType.PTHREAD_MUTEX_RECURSIVE == 1
    
    def test_errorcheck(self):
        from pyunidbg.android.libc.pthread import MutexType
        assert MutexType.PTHREAD_MUTEX_ERRORCHECK == 2
    
    def test_default(self):
        from pyunidbg.android.libc.pthread import MutexType
        assert MutexType.PTHREAD_MUTEX_DEFAULT == 0


class TestThreadDataclass:
    """Tests for Thread dataclass."""
    
    def test_thread_creation(self):
        from pyunidbg.android.libc.pthread import Thread
        t = Thread(id=1)
        assert t.id == 1
        assert t.name == ""
        assert t.detached is False
    
    def test_thread_with_name(self):
        from pyunidbg.android.libc.pthread import Thread
        t = Thread(id=1, name="worker")
        assert t.name == "worker"
    
    def test_thread_defaults(self):
        from pyunidbg.android.libc.pthread import Thread
        t = Thread(id=1)
        assert t.stack_addr == 0
        assert t.stack_size == 0x100000
        assert t.started is False
        assert t.finished is False


class TestMutexDataclass:
    """Tests for Mutex dataclass."""
    
    def test_mutex_creation(self):
        from pyunidbg.android.libc.pthread import Mutex, MutexType
        m = Mutex(id=1)
        assert m.id == 1
        assert m.type == MutexType.PTHREAD_MUTEX_DEFAULT
        assert m.owner == 0
        assert m.lock_count == 0


class TestConditionDataclass:
    """Tests for Condition dataclass."""
    
    def test_condition_creation(self):
        from pyunidbg.android.libc.pthread import Condition
        c = Condition(id=1)
        assert c.id == 1
        assert c.clock == 0
        assert c.waiters == []


class TestRWLockDataclass:
    """Tests for RWLock dataclass."""
    
    def test_rwlock_creation(self):
        from pyunidbg.android.libc.pthread import RWLock
        r = RWLock(id=1)
        assert r.id == 1
        assert r.readers == 0
        assert r.writer == 0


class TestBarrierDataclass:
    """Tests for Barrier dataclass."""
    
    def test_barrier_creation(self):
        from pyunidbg.android.libc.pthread import Barrier
        b = Barrier(id=1, count=3)
        assert b.id == 1
        assert b.count == 3
        assert b.waiting == 0


class TestThreadKeyDataclass:
    """Tests for ThreadKey dataclass."""
    
    def test_thread_key_creation(self):
        from pyunidbg.android.libc.pthread import ThreadKey
        k = ThreadKey(key=1)
        assert k.key == 1
        assert k.destructor == 0
        assert k.values == {}


class TestOnceDataclass:
    """Tests for Once dataclass."""
    
    def test_once_creation(self):
        from pyunidbg.android.libc.pthread import Once
        o = Once()
        assert o.done is False


class TestPthreadFunctionsInit:
    """Tests for PthreadFunctions initialization."""
    
    @pytest.fixture
    def mock_handler(self):
        handler = MagicMock()
        emulator = MagicMock()
        emulator.memory = MagicMock()
        emulator.pointer_size = 8
        handler._emulator = emulator
        return handler
    
    @pytest.fixture
    def pthread_funcs(self, mock_handler):
        from pyunidbg.android.libc.pthread import PthreadFunctions
        return PthreadFunctions(mock_handler)
    
    def test_main_thread_created(self, pthread_funcs):
        assert 1 in pthread_funcs._threads
        assert pthread_funcs._threads[1].name == "main"
        assert pthread_funcs._threads[1].started is True
    
    def test_current_thread_id(self, pthread_funcs):
        assert pthread_funcs._current_thread_id == 1
    
    def test_counters_initialized(self, pthread_funcs):
        assert pthread_funcs._next_thread_id == 1
        assert pthread_funcs._next_mutex_id == 1
        assert pthread_funcs._next_cond_id == 1


class TestThreadFunctions:
    """Tests for thread-related functions."""
    
    @pytest.fixture
    def pthread_funcs(self):
        from pyunidbg.android.libc.pthread import PthreadFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read_string.return_value = "worker"
        handler._emulator.pointer_size = 8
        return PthreadFunctions(handler)
    
    def test_pthread_create(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_create(0x1000, 0, 0x5000, 0x6000)
        assert result == PthreadError.SUCCESS
        pthread_funcs._emulator.memory.write_u32.assert_called()
    
    def test_pthread_join_success(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        pthread_funcs.pthread_create(0x1000, 0, 0x5000, 0)
        result = pthread_funcs.pthread_join(1, 0x2000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_join_not_found(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_join(999, 0)
        assert result == PthreadError.ESRCH
    
    def test_pthread_detach(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_detach(1)  # Main thread
        assert result == PthreadError.SUCCESS
        assert pthread_funcs._threads[1].detached is True
    
    def test_pthread_detach_not_found(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_detach(999)
        assert result == PthreadError.ESRCH
    
    def test_pthread_exit(self, pthread_funcs):
        pthread_funcs.pthread_exit(0x1234)
        assert pthread_funcs._threads[1].finished is True
        assert pthread_funcs._threads[1].exit_value == 0x1234
    
    def test_pthread_self(self, pthread_funcs):
        result = pthread_funcs.pthread_self()
        assert result == 1
    
    def test_pthread_equal_same(self, pthread_funcs):
        result = pthread_funcs.pthread_equal(1, 1)
        assert result == 1
    
    def test_pthread_equal_different(self, pthread_funcs):
        result = pthread_funcs.pthread_equal(1, 2)
        assert result == 0
    
    def test_pthread_cancel(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_cancel(1)
        assert result == PthreadError.SUCCESS
        assert pthread_funcs._threads[1].finished is True
    
    def test_pthread_cancel_not_found(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_cancel(999)
        assert result == PthreadError.ESRCH
    
    def test_pthread_setname_np(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_setname_np(1, 0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_setname_np_not_found(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_setname_np(999, 0x1000)
        assert result == PthreadError.ESRCH
    
    def test_pthread_getname_np(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_getname_np(1, 0x1000, 32)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_getname_np_not_found(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_getname_np(999, 0x1000, 32)
        assert result == PthreadError.ESRCH
    
    def test_pthread_yield(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_yield()
        assert result == PthreadError.SUCCESS
    
    def test_sched_yield(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.sched_yield()
        assert result == PthreadError.SUCCESS


class TestThreadAttributes:
    """Tests for thread attribute functions."""
    
    @pytest.fixture
    def pthread_funcs(self):
        from pyunidbg.android.libc.pthread import PthreadFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read_u32.return_value = 0
        handler._emulator.pointer_size = 8
        return PthreadFunctions(handler)
    
    def test_pthread_attr_init(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_init(0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_destroy(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_destroy(0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_setdetachstate(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_setdetachstate(0x1000, 1)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_getdetachstate(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_getdetachstate(0x1000, 0x2000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_setstacksize(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_setstacksize(0x1000, 0x200000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_getstacksize(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_getstacksize(0x1000, 0x2000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_setstack(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_setstack(0x1000, 0x2000, 0x100000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_attr_getstack(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_attr_getstack(0x1000, 0x2000, 0x3000)
        assert result == PthreadError.SUCCESS


class TestMutexFunctions:
    """Tests for mutex functions."""
    
    @pytest.fixture
    def pthread_funcs(self):
        from pyunidbg.android.libc.pthread import PthreadFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.memory.read_u32.return_value = 0
        handler._emulator.pointer_size = 8
        return PthreadFunctions(handler)
    
    def test_pthread_mutex_init(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutex_init(0x1000, 0)
        assert result == PthreadError.SUCCESS
        assert 0x1000 in pthread_funcs._mutexes
    
    def test_pthread_mutex_destroy(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        pthread_funcs.pthread_mutex_init(0x1000, 0)
        result = pthread_funcs.pthread_mutex_destroy(0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_mutex_destroy_locked(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        pthread_funcs.pthread_mutex_init(0x1000, 0)
        pthread_funcs.pthread_mutex_lock(0x1000)
        result = pthread_funcs.pthread_mutex_destroy(0x1000)
        assert result == PthreadError.EBUSY
    
    def test_pthread_mutex_lock(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutex_lock(0x1000)
        assert result == PthreadError.SUCCESS
        assert pthread_funcs._mutexes[0x1000].owner == 1
    
    def test_pthread_mutex_lock_recursive(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError, MutexType, Mutex
        pthread_funcs._mutexes[0x1000] = Mutex(id=1, type=MutexType.PTHREAD_MUTEX_RECURSIVE)
        pthread_funcs.pthread_mutex_lock(0x1000)
        result = pthread_funcs.pthread_mutex_lock(0x1000)
        assert result == PthreadError.SUCCESS
        assert pthread_funcs._mutexes[0x1000].lock_count == 2
    
    def test_pthread_mutex_lock_errorcheck_deadlock(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError, MutexType, Mutex
        pthread_funcs._mutexes[0x1000] = Mutex(id=1, type=MutexType.PTHREAD_MUTEX_ERRORCHECK)
        pthread_funcs.pthread_mutex_lock(0x1000)
        result = pthread_funcs.pthread_mutex_lock(0x1000)
        assert result == PthreadError.EDEADLK
    
    def test_pthread_mutex_trylock(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutex_trylock(0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_mutex_unlock(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        pthread_funcs.pthread_mutex_lock(0x1000)
        result = pthread_funcs.pthread_mutex_unlock(0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_mutex_unlock_not_found(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutex_unlock(0x9999)
        assert result == PthreadError.EINVAL
    
    def test_pthread_mutex_timedlock(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutex_timedlock(0x1000, 0x2000)
        assert result == PthreadError.SUCCESS


class TestMutexAttributes:
    """Tests for mutex attribute functions."""
    
    @pytest.fixture
    def pthread_funcs(self):
        from pyunidbg.android.libc.pthread import PthreadFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        return PthreadFunctions(handler)
    
    def test_pthread_mutexattr_init(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutexattr_init(0x1000)
        assert result == PthreadError.SUCCESS
    
    def test_pthread_mutexattr_destroy(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutexattr_destroy(0x1000)
        assert result == PthreadError.SUCCESS


class TestPthreadJoinDetached:
    """Test pthread_join with detached thread."""
    
    @pytest.fixture
    def pthread_funcs(self):
        from pyunidbg.android.libc.pthread import PthreadFunctions
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        return PthreadFunctions(handler)
    
    def test_join_detached_fails(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        pthread_funcs.pthread_detach(1)
        result = pthread_funcs.pthread_join(1, 0)
        assert result == PthreadError.EINVAL


class TestMutexErrorcheckUnlock:
    """Tests for errorcheck mutex unlock."""
    
    @pytest.fixture
    def pthread_funcs(self):
        from pyunidbg.android.libc.pthread import PthreadFunctions, MutexType, Mutex
        handler = MagicMock()
        handler._emulator = MagicMock()
        handler._emulator.memory = MagicMock()
        handler._emulator.pointer_size = 8
        pf = PthreadFunctions(handler)
        # Create errorcheck mutex owned by different thread
        pf._mutexes[0x1000] = Mutex(
            id=1, 
            type=MutexType.PTHREAD_MUTEX_ERRORCHECK,
            owner=999,  # Different thread
            lock_count=1
        )
        return pf
    
    def test_unlock_not_owner(self, pthread_funcs):
        from pyunidbg.android.libc.pthread import PthreadError
        result = pthread_funcs.pthread_mutex_unlock(0x1000)
        assert result == PthreadError.EPERM
