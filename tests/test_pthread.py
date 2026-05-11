"""Comprehensive tests for core/pthread.py - PthreadHandler."""

import pytest
from unittest.mock import Mock, MagicMock, patch, call
import struct


class TestPthreadHandlerInit:
    """Test PthreadHandler initialization."""
    
    def test_init_with_emulator(self):
        """Test PthreadHandler initialization with emulator."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        assert handler.emulator is mock_emu
        assert handler.threads is mock_threads
        assert handler.is_64bit is True
    
    def test_init_arm32(self):
        """Test PthreadHandler with 32-bit arch."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        assert handler.is_64bit is False
    
    def test_init_handlers_dict(self):
        """Test that all handlers are registered."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # Check main handlers are present
        assert 'pthread_create' in handler._handlers
        assert 'pthread_join' in handler._handlers
        assert 'pthread_exit' in handler._handlers
        assert 'pthread_self' in handler._handlers
        assert 'pthread_equal' in handler._handlers
        assert 'pthread_detach' in handler._handlers
        
        # Attribute handlers
        assert 'pthread_attr_init' in handler._handlers
        assert 'pthread_attr_destroy' in handler._handlers
        assert 'pthread_attr_setdetachstate' in handler._handlers
        assert 'pthread_attr_getdetachstate' in handler._handlers
        assert 'pthread_attr_setstacksize' in handler._handlers
        assert 'pthread_attr_getstacksize' in handler._handlers
        
        # Mutex handlers
        assert 'pthread_mutex_init' in handler._handlers
        assert 'pthread_mutex_destroy' in handler._handlers
        assert 'pthread_mutex_lock' in handler._handlers
        assert 'pthread_mutex_trylock' in handler._handlers
        assert 'pthread_mutex_unlock' in handler._handlers
        
        # Condition variable handlers
        assert 'pthread_cond_init' in handler._handlers
        assert 'pthread_cond_destroy' in handler._handlers
        assert 'pthread_cond_wait' in handler._handlers
        assert 'pthread_cond_timedwait' in handler._handlers
        assert 'pthread_cond_signal' in handler._handlers
        assert 'pthread_cond_broadcast' in handler._handlers
        
        # TLS handlers
        assert 'pthread_key_create' in handler._handlers
        assert 'pthread_key_delete' in handler._handlers
        assert 'pthread_setspecific' in handler._handlers
        assert 'pthread_getspecific' in handler._handlers
        
        # Once handlers
        assert 'pthread_once' in handler._handlers
        
        # RWLock handlers
        assert 'pthread_rwlock_init' in handler._handlers
        assert 'pthread_rwlock_destroy' in handler._handlers
        assert 'pthread_rwlock_rdlock' in handler._handlers
        assert 'pthread_rwlock_wrlock' in handler._handlers
        assert 'pthread_rwlock_unlock' in handler._handlers
        assert 'pthread_rwlock_tryrdlock' in handler._handlers
        assert 'pthread_rwlock_trywrlock' in handler._handlers
    
    def test_attr_defaults(self):
        """Test default attribute values."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        assert 'stack_size' in handler._attr_defaults
        assert handler._attr_defaults['stack_size'] == 0x100000
    
    def test_once_done_tracking(self):
        """Test pthread_once tracking structure."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        assert hasattr(handler, '_once_done')
        assert isinstance(handler._once_done, dict)


class TestGetHandler:
    """Test the get_handler() method."""
    
    def test_get_handler_known_function(self):
        """Test getting a known handler."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        func = handler.get_handler('pthread_self')
        
        assert func is not None
        assert callable(func)
    
    def test_get_handler_unknown_function(self):
        """Test getting an unknown handler returns None."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler.get_handler('unknown_function')
        
        assert result is None
    
    def test_get_handler_case_sensitive(self):
        """Test that get_handler is case sensitive."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # Uppercase should not match
        result = handler.get_handler('PTHREAD_SELF')
        assert result is None
        
        # Correct case should work
        result = handler.get_handler('pthread_self')
        assert result is not None


class TestInstallHooks:
    """Test the install_hooks() method."""
    
    def test_install_hooks_resolves_and_hooks(self):
        """Test installing hooks for resolved functions."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        mock_lib_mgr = Mock()
        mock_lib_mgr.resolve.return_value = 0x1000
        
        count = handler.install_hooks(mock_lib_mgr)
        
        # Should have resolved and hooked functions
        assert mock_lib_mgr.resolve.call_count == len(handler._handlers)
        assert mock_lib_mgr.hook_function.call_count == len(handler._handlers)
        assert count == len(handler._handlers)
    
    def test_install_hooks_skips_unresolved(self):
        """Test that unresolved functions are not hooked."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        mock_lib_mgr = Mock()
        # Only resolve some functions
        mock_lib_mgr.resolve.side_effect = lambda name: 0x1000 if 'mutex' in name else 0
        
        count = handler.install_hooks(mock_lib_mgr)
        
        # Should only hook resolved functions
        assert count < len(handler._handlers)
    
    def test_install_hooks_returns_count(self):
        """Test that install_hooks returns correct count."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        mock_lib_mgr = Mock()
        mock_lib_mgr.resolve.return_value = 0  # Nothing resolved
        
        count = handler.install_hooks(mock_lib_mgr)
        
        assert count == 0


class TestHelperMethods:
    """Test helper methods for memory operations."""
    
    def test_read_ptr_64bit(self):
        """Test reading 64-bit pointer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.uc.mem_read.return_value = struct.pack('<Q', 0xDEADBEEFCAFE)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._read_ptr(0x1000)
        
        mock_emu.uc.mem_read.assert_called_with(0x1000, 8)
        assert result == 0xDEADBEEFCAFE
    
    def test_read_ptr_32bit(self):
        """Test reading 32-bit pointer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_emu.uc.mem_read.return_value = struct.pack('<I', 0xDEADBEEF)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._read_ptr(0x1000)
        
        mock_emu.uc.mem_read.assert_called_with(0x1000, 4)
        assert result == 0xDEADBEEF
    
    def test_write_ptr_64bit(self):
        """Test writing 64-bit pointer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        handler._write_ptr(0x1000, 0xDEADBEEFCAFE)
        
        expected_data = struct.pack('<Q', 0xDEADBEEFCAFE)
        mock_emu.uc.mem_write.assert_called_with(0x1000, expected_data)
    
    def test_write_ptr_32bit(self):
        """Test writing 32-bit pointer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        handler._write_ptr(0x1000, 0xDEADBEEF)
        
        expected_data = struct.pack('<I', 0xDEADBEEF)
        mock_emu.uc.mem_write.assert_called_with(0x1000, expected_data)
    
    def test_read_int(self):
        """Test reading 32-bit integer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.uc.mem_read.return_value = struct.pack('<I', 12345)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._read_int(0x1000)
        
        mock_emu.uc.mem_read.assert_called_with(0x1000, 4)
        assert result == 12345
    
    def test_write_int(self):
        """Test writing 32-bit integer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        handler._write_int(0x1000, 12345)
        
        expected_data = struct.pack('<I', 12345)
        mock_emu.uc.mem_write.assert_called_with(0x1000, expected_data)
    
    def test_write_ptr_32bit_mask(self):
        """Test 32-bit pointer writing masks value."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        # Value too large for 32-bit - should be masked
        handler._write_ptr(0x1000, 0x1FFFFFFFF)
        
        expected_data = struct.pack('<I', 0xFFFFFFFF)
        mock_emu.uc.mem_write.assert_called_with(0x1000, expected_data)
    
    def test_write_int_mask(self):
        """Test int writing masks value."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        # Value too large for 32-bit - should be masked
        handler._write_int(0x1000, 0x1FFFFFFFF)
        
        expected_data = struct.pack('<I', 0xFFFFFFFF)
        mock_emu.uc.mem_write.assert_called_with(0x1000, expected_data)


class TestPthreadCreate:
    """Test pthread_create implementation."""
    
    def test_pthread_create_simple(self):
        """Test simple thread creation."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.create_thread.return_value = 42
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # pthread_create(thread_ptr, attr, start_routine, arg)
        tid_ptr = 0x1000
        attr = 0  # NULL
        start_routine = 0x8000
        arg = 0x2000
        
        result = handler._pthread_create([tid_ptr, attr, start_routine, arg])
        
        # create_thread(entry, arg, stack_size)
        mock_threads.create_thread.assert_called_with(start_routine, arg, 0x100000)
        mock_threads.start_thread.assert_called_with(42)
        mock_emu.uc.mem_write.assert_called()  # Should write TID
        assert result == 0
    
    def test_pthread_create_with_attr_null(self):
        """Test thread creation with NULL attr."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.create_thread.return_value = 5
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_create([0x1000, 0, 0x8000, 0])
        
        # Should use default stack size
        mock_threads.create_thread.assert_called()
        assert result == 0
    
    def test_pthread_create_with_attr(self):
        """Test thread creation with attributes."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        # Mock reading: detach_state (0) then stack size
        mock_emu.uc.mem_read.side_effect = [
            struct.pack('<I', 0),  # detach_state
            struct.pack('<Q', 0x200000)  # stack_size
        ]
        mock_threads = Mock()
        mock_threads.create_thread.return_value = 10
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # attr is non-null
        result = handler._pthread_create([0x1000, 0x2000, 0x8000, 0])
        
        mock_threads.create_thread.assert_called_with(0x8000, 0, 0x200000)
        assert result == 0
    
    def test_pthread_create_detached(self):
        """Test creating a detached thread."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        # First read: detach_state = 1 (PTHREAD_CREATE_DETACHED)
        # Second read: stack_size
        mock_emu.uc.mem_read.side_effect = [
            struct.pack('<I', 1),  # detach_state
            struct.pack('<Q', 0x100000)  # stack_size
        ]
        mock_threads = Mock()
        mock_threads.create_thread.return_value = 10
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_create([0x1000, 0x2000, 0x8000, 0])
        
        mock_threads.detach.assert_called_with(10)
        assert result == 0
    
    def test_pthread_create_writes_tid_64bit(self):
        """Test pthread_create writes TID correctly in 64-bit mode."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.create_thread.return_value = 42
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        handler._pthread_create([0x1000, 0, 0x8000, 0])
        
        # Should write 8-byte TID for 64-bit
        call_args = mock_emu.uc.mem_write.call_args
        assert call_args is not None
        written_data = call_args[0][1]
        assert len(written_data) == 8
        tid = struct.unpack('<Q', written_data)[0]
        assert tid == 42
    
    def test_pthread_create_writes_tid_32bit(self):
        """Test pthread_create writes TID correctly in 32-bit mode."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_threads = Mock()
        mock_threads.create_thread.return_value = 42
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        handler._pthread_create([0x1000, 0, 0x8000, 0])
        
        # Should write 4-byte TID for 32-bit
        call_args = mock_emu.uc.mem_write.call_args
        assert call_args is not None
        written_data = call_args[0][1]
        assert len(written_data) == 4
        tid = struct.unpack('<I', written_data)[0]
        assert tid == 42


class TestPthreadJoin:
    """Test pthread_join implementation."""
    
    def test_pthread_join_simple(self):
        """Test simple thread join."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        # join returns (success, retval)
        mock_threads.join.return_value = (True, 0x12345)
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # pthread_join(thread, retval_ptr)
        result = handler._pthread_join([42, 0])
        
        mock_threads.join.assert_called_with(42)
        assert result == 0
    
    def test_pthread_join_with_retval(self):
        """Test join with return value pointer."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.join.return_value = (True, 0xABCD)
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_join([42, 0x1000])
        
        mock_threads.join.assert_called_with(42)
        # Should write return value
        mock_emu.uc.mem_write.assert_called()
        assert result == 0
    
    def test_pthread_join_failure(self):
        """Test join on invalid thread."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.join.return_value = (False, 0)
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_join([999, 0])
        
        assert result == 3  # ESRCH


class TestPthreadExit:
    """Test pthread_exit implementation."""
    
    def test_pthread_exit(self):
        """Test thread exit."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_exit([0x1234])
        
        mock_threads.exit_thread.assert_called_with(0x1234)
        assert result == 0  # Even though it "never returns"


class TestPthreadDetach:
    """Test pthread_detach implementation."""
    
    def test_pthread_detach_success(self):
        """Test successful thread detach."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.detach.return_value = True
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_detach([42])
        
        mock_threads.detach.assert_called_with(42)
        assert result == 0
    
    def test_pthread_detach_failure(self):
        """Test detach on invalid thread."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.detach.return_value = False
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_detach([999])
        
        assert result == 3  # ESRCH


class TestPthreadSelf:
    """Test pthread_self implementation."""
    
    def test_pthread_self(self):
        """Test getting current thread ID."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.get_current_tid.return_value = 7
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_self([])
        
        assert result == 7


class TestPthreadEqual:
    """Test pthread_equal implementation."""
    
    def test_pthread_equal_same(self):
        """Test comparing same thread IDs."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_equal([5, 5])
        
        assert result == 1
    
    def test_pthread_equal_different(self):
        """Test comparing different thread IDs."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_equal([5, 10])
        
        assert result == 0


class TestPthreadAttr:
    """Test pthread_attr_* functions."""
    
    def test_pthread_attr_init(self):
        """Test attribute initialization."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_init([0x1000])
        
        # Should write default values
        assert mock_emu.uc.mem_write.call_count >= 1
        assert result == 0
    
    def test_pthread_attr_destroy(self):
        """Test attribute destruction."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_destroy([0x1000])
        
        assert result == 0
    
    def test_pthread_attr_setdetachstate(self):
        """Test setting detach state."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_setdetachstate([0x1000, 1])
        
        mock_emu.uc.mem_write.assert_called()
        assert result == 0
    
    def test_pthread_attr_getdetachstate(self):
        """Test getting detach state."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.uc.mem_read.return_value = struct.pack('<I', 1)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_getdetachstate([0x1000, 0x2000])
        
        mock_emu.uc.mem_read.assert_called()
        mock_emu.uc.mem_write.assert_called()
        assert result == 0
    
    def test_pthread_attr_setstacksize(self):
        """Test setting stack size."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_setstacksize([0x1000, 0x200000])
        
        mock_emu.uc.mem_write.assert_called()
        assert result == 0
    
    def test_pthread_attr_getstacksize(self):
        """Test getting stack size."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.uc.mem_read.return_value = struct.pack('<Q', 0x100000)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_getstacksize([0x1000, 0x2000])
        
        assert result == 0
    
    def test_pthread_attr_setstacksize_32bit(self):
        """Test setting stack size on 32-bit."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_setstacksize([0x1000, 0x200000])
        
        # Offset should be 4 for 32-bit
        mock_emu.uc.mem_write.assert_called()
        assert result == 0
    
    def test_pthread_attr_getstacksize_32bit(self):
        """Test getting stack size on 32-bit."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_emu.uc.mem_read.return_value = struct.pack('<I', 0x100000)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_attr_getstacksize([0x1000, 0x2000])
        
        assert result == 0


class TestPthreadMutex:
    """Test pthread_mutex_* functions."""
    
    def test_pthread_mutex_init_default(self):
        """Test mutex init with default attr."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # attr = 0 (NULL)
        result = handler._pthread_mutex_init([0x1000, 0])
        
        mock_threads.mutex_init.assert_called_with(0x1000, False)
        assert result == 0
    
    def test_pthread_mutex_init_recursive(self):
        """Test recursive mutex init."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.uc.mem_read.return_value = struct.pack('<I', 1)  # PTHREAD_MUTEX_RECURSIVE
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_mutex_init([0x1000, 0x2000])
        
        mock_threads.mutex_init.assert_called_with(0x1000, True)
        assert result == 0
    
    def test_pthread_mutex_destroy(self):
        """Test mutex destruction."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_destroy.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_mutex_destroy([0x1000])
        
        mock_threads.mutex_destroy.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_mutex_lock(self):
        """Test mutex lock."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_lock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_mutex_lock([0x1000])
        
        mock_threads.mutex_lock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_mutex_trylock(self):
        """Test mutex trylock."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_trylock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_mutex_trylock([0x1000])
        
        mock_threads.mutex_trylock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_mutex_trylock_busy(self):
        """Test trylock on locked mutex."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_trylock.return_value = 16  # EBUSY
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_mutex_trylock([0x1000])
        
        assert result == 16
    
    def test_pthread_mutex_unlock(self):
        """Test mutex unlock."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_unlock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_mutex_unlock([0x1000])
        
        mock_threads.mutex_unlock.assert_called_with(0x1000)
        assert result == 0


class TestPthreadCondVar:
    """Test pthread_cond_* functions."""
    
    def test_pthread_cond_init(self):
        """Test condition variable initialization."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_cond_init([0x1000])
        
        mock_threads.cond_init.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_cond_destroy(self):
        """Test condition variable destruction."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.cond_destroy.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_cond_destroy([0x1000])
        
        mock_threads.cond_destroy.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_cond_wait(self):
        """Test condition variable wait."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.cond_wait.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_cond_wait([0x1000, 0x2000])
        
        mock_threads.cond_wait.assert_called_with(0x1000, 0x2000)
        assert result == 0
    
    def test_pthread_cond_timedwait(self):
        """Test condition variable timed wait."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.cond_wait.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # Timed wait (timeout ignored for now)
        result = handler._pthread_cond_timedwait([0x1000, 0x2000, 0x3000])
        
        mock_threads.cond_wait.assert_called_with(0x1000, 0x2000)
        assert result == 0
    
    def test_pthread_cond_signal(self):
        """Test condition variable signal."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.cond_signal.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_cond_signal([0x1000])
        
        mock_threads.cond_signal.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_cond_broadcast(self):
        """Test condition variable broadcast."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.cond_broadcast.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_cond_broadcast([0x1000])
        
        mock_threads.cond_broadcast.assert_called_with(0x1000)
        assert result == 0


class TestPthreadTLS:
    """Test pthread TLS (thread-local storage) functions."""
    
    def test_pthread_key_create_success(self):
        """Test TLS key creation."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.tls_key_create.return_value = 5
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_key_create([0x1000, 0])
        
        mock_threads.tls_key_create.assert_called_with(0)
        mock_emu.uc.mem_write.assert_called()
        assert result == 0
    
    def test_pthread_key_create_with_destructor(self):
        """Test TLS key creation with destructor."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.tls_key_create.return_value = 1
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_key_create([0x1000, 0x8000])
        
        mock_threads.tls_key_create.assert_called_with(0x8000)
        assert result == 0
    
    def test_pthread_key_create_failure(self):
        """Test TLS key creation failure."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.tls_key_create.return_value = -1
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_key_create([0x1000, 0])
        
        assert result == 11  # EAGAIN
    
    def test_pthread_key_delete(self):
        """Test TLS key deletion."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.tls_key_delete.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_key_delete([5])
        
        mock_threads.tls_key_delete.assert_called_with(5)
        assert result == 0
    
    def test_pthread_setspecific(self):
        """Test setting TLS value."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.tls_set.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_setspecific([5, 0x12345])
        
        mock_threads.tls_set.assert_called_with(5, 0x12345)
        assert result == 0
    
    def test_pthread_getspecific(self):
        """Test getting TLS value."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.tls_get.return_value = 0x12345
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_getspecific([5])
        
        mock_threads.tls_get.assert_called_with(5)
        assert result == 0x12345


class TestPthreadOnce:
    """Test pthread_once implementation."""
    
    def test_pthread_once_first_call(self):
        """Test pthread_once on first call."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.get_register.return_value = 0x10000
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        once_ptr = 0x1000
        init_routine = 0x8000
        
        result = handler._pthread_once([once_ptr, init_routine])
        
        assert once_ptr in handler._once_done
        mock_emu.uc.emu_start.assert_called()
        assert result == 0
    
    def test_pthread_once_already_done(self):
        """Test pthread_once when already executed."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        once_ptr = 0x1000
        handler._once_done[once_ptr] = True
        
        result = handler._pthread_once([once_ptr, 0x8000])
        
        # Should not call the function again
        mock_emu.uc.emu_start.assert_not_called()
        assert result == 0
    
    def test_pthread_once_null_routine(self):
        """Test pthread_once with NULL routine."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_once([0x1000, 0])
        
        # Should not crash, just mark as done
        assert 0x1000 in handler._once_done
        mock_emu.uc.emu_start.assert_not_called()
        assert result == 0
    
    def test_pthread_once_routine_exception(self):
        """Test pthread_once with routine that throws."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.get_register.return_value = 0x10000
        mock_emu.uc.emu_start.side_effect = Exception("Emulation error")
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_once([0x1000, 0x8000])
        
        # Should handle exception gracefully
        assert result == 0


class TestPthreadRWLock:
    """Test pthread_rwlock_* functions."""
    
    def test_pthread_rwlock_init(self):
        """Test rwlock initialization (uses mutex)."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_init([0x1000, 0])
        
        mock_threads.mutex_init.assert_called()
        assert result == 0
    
    def test_pthread_rwlock_destroy(self):
        """Test rwlock destruction."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_destroy.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_destroy([0x1000])
        
        mock_threads.mutex_destroy.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_rwlock_rdlock(self):
        """Test read lock acquisition."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_lock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_rdlock([0x1000])
        
        mock_threads.mutex_lock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_rwlock_wrlock(self):
        """Test write lock acquisition."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_lock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_wrlock([0x1000])
        
        mock_threads.mutex_lock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_rwlock_unlock(self):
        """Test rwlock unlock."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_unlock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_unlock([0x1000])
        
        mock_threads.mutex_unlock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_rwlock_tryrdlock(self):
        """Test try read lock."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_trylock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_tryrdlock([0x1000])
        
        mock_threads.mutex_trylock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_rwlock_trywrlock(self):
        """Test try write lock."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_trylock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_trywrlock([0x1000])
        
        mock_threads.mutex_trylock.assert_called_with(0x1000)
        assert result == 0
    
    def test_pthread_rwlock_tryrdlock_busy(self):
        """Test try read lock when busy."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_trylock.return_value = 16  # EBUSY
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        result = handler._pthread_rwlock_tryrdlock([0x1000])
        
        assert result == 16


class TestPthreadHandlerEdgeCases:
    """Test edge cases and error handling."""
    
    def test_empty_args(self):
        """Test handlers with empty args where applicable."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.get_current_tid.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # pthread_self takes no args
        result = handler._pthread_self([])
        assert result == 0
    
    def test_all_handlers_callable(self):
        """Test all registered handlers are callable."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        for name, func in handler._handlers.items():
            assert callable(func), f"Handler {name} is not callable"
    
    def test_arch_variations(self):
        """Test different architecture names."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_threads = Mock()
        
        # arm64
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        h1 = PthreadHandler(mock_emu, mock_threads)
        assert h1.is_64bit is True
        
        # aarch64
        mock_emu.arch = 'aarch64'
        h2 = PthreadHandler(mock_emu, mock_threads)
        assert h2.is_64bit is True
        
        # arm
        mock_emu.arch = 'arm'
        h3 = PthreadHandler(mock_emu, mock_threads)
        assert h3.is_64bit is False
        
        # x86
        mock_emu.arch = 'x86'
        h4 = PthreadHandler(mock_emu, mock_threads)
        assert h4.is_64bit is False
    
    def test_memory_operations_with_zero_ptr(self):
        """Test memory operations handle zero pointers."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_emu.uc.mem_read.return_value = struct.pack('<Q', 0)
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # Should not crash on zero address (though may not be valid)
        result = handler._read_ptr(0)
        assert result == 0


class TestHandlerDispatch:
    """Test that handlers get dispatched correctly via get_handler."""
    
    def test_get_handler_dispatches_to_correct_handler(self):
        """Test that get_handler returns correct internal method."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.mutex_lock.return_value = 0
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        func = handler.get_handler('pthread_mutex_lock')
        result = func([0x1000])
        
        mock_threads.mutex_lock.assert_called_with(0x1000)
        assert result == 0
    
    def test_get_handler_returns_handler_result(self):
        """Test that handler returns correct value."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        mock_threads.get_current_tid.return_value = 123
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        func = handler.get_handler('pthread_self')
        result = func([])
        
        assert result == 123
    
    def test_handler_count(self):
        """Test correct number of handlers are registered."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        # Should have all pthread handlers
        expected_handlers = [
            'pthread_create', 'pthread_join', 'pthread_exit', 'pthread_detach',
            'pthread_self', 'pthread_equal',
            'pthread_attr_init', 'pthread_attr_destroy',
            'pthread_attr_setdetachstate', 'pthread_attr_getdetachstate',
            'pthread_attr_setstacksize', 'pthread_attr_getstacksize',
            'pthread_mutex_init', 'pthread_mutex_destroy', 'pthread_mutex_lock',
            'pthread_mutex_trylock', 'pthread_mutex_unlock',
            'pthread_cond_init', 'pthread_cond_destroy', 'pthread_cond_wait',
            'pthread_cond_timedwait', 'pthread_cond_signal', 'pthread_cond_broadcast',
            'pthread_key_create', 'pthread_key_delete',
            'pthread_setspecific', 'pthread_getspecific',
            'pthread_once',
            'pthread_rwlock_init', 'pthread_rwlock_destroy',
            'pthread_rwlock_rdlock', 'pthread_rwlock_wrlock', 'pthread_rwlock_unlock',
            'pthread_rwlock_tryrdlock', 'pthread_rwlock_trywrlock',
        ]
        
        for name in expected_handlers:
            assert name in handler._handlers, f"Missing handler: {name}"


class TestPthreadAttrOffsets:
    """Test correct offset calculations for attributes."""
    
    def test_attr_init_writes_correct_offset_64bit(self):
        """Test attr_init writes stack_size at correct offset for 64-bit."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm64'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        handler._pthread_attr_init([0x1000])
        
        # Should have 2 writes: detach_state at 0, stack_size at offset 8
        calls = mock_emu.uc.mem_write.call_args_list
        assert len(calls) >= 2
        # First write is detach_state at base addr
        assert calls[0][0][0] == 0x1000
        # Second write is stack_size at offset 8
        assert calls[1][0][0] == 0x1000 + 8
    
    def test_attr_init_writes_correct_offset_32bit(self):
        """Test attr_init writes stack_size at correct offset for 32-bit."""
        from pyunidbg.core.pthread import PthreadHandler
        
        mock_emu = Mock()
        mock_emu.arch = 'arm'
        mock_threads = Mock()
        
        handler = PthreadHandler(mock_emu, mock_threads)
        
        handler._pthread_attr_init([0x1000])
        
        # Should have 2 writes: detach_state at 0, stack_size at offset 4
        calls = mock_emu.uc.mem_write.call_args_list
        assert len(calls) >= 2
        # First write is detach_state at base addr
        assert calls[0][0][0] == 0x1000
        # Second write is stack_size at offset 4
        assert calls[1][0][0] == 0x1000 + 4
