"""
Comprehensive tests for core/hooks.py.

Additional tests for:
- HookAction enum
- HookType enum
- Hook dataclass
- HookManager creation
- Hook registration decorators
- Hook dispatcher
- Hook enable/disable
- Hook listing and clearing
"""

import pytest
from unittest.mock import Mock, MagicMock, patch, call
from dataclasses import dataclass

from pyunidbg.core.hooks import (
    HookAction,
    HookType,
    Hook,
    HookManager,
)


# =============================================================================
# HookAction Enum Tests
# =============================================================================

class TestHookActionEnum:
    """Tests for HookAction enum."""
    
    def test_continue_exists(self):
        """Test CONTINUE action exists."""
        assert HookAction.CONTINUE is not None
    
    def test_skip_exists(self):
        """Test SKIP action exists."""
        assert HookAction.SKIP is not None
    
    def test_stop_exists(self):
        """Test STOP action exists."""
        assert HookAction.STOP is not None
    
    def test_retry_exists(self):
        """Test RETRY action exists."""
        assert HookAction.RETRY is not None
    
    def test_all_values_unique(self):
        """Test all action values are unique."""
        values = [a.value for a in HookAction]
        assert len(values) == len(set(values))


# =============================================================================
# HookType Enum Tests
# =============================================================================

class TestHookTypeEnum:
    """Tests for HookType enum."""
    
    def test_code_exists(self):
        """Test CODE type exists."""
        assert HookType.CODE is not None
    
    def test_block_exists(self):
        """Test BLOCK type exists."""
        assert HookType.BLOCK is not None
    
    def test_function_exists(self):
        """Test FUNCTION type exists."""
        assert HookType.FUNCTION is not None
    
    def test_address_exists(self):
        """Test ADDRESS type exists."""
        assert HookType.ADDRESS is not None
    
    def test_memory_read_exists(self):
        """Test MEMORY_READ type exists."""
        assert HookType.MEMORY_READ is not None
    
    def test_memory_write_exists(self):
        """Test MEMORY_WRITE type exists."""
        assert HookType.MEMORY_WRITE is not None
    
    def test_memory_access_exists(self):
        """Test MEMORY_ACCESS type exists."""
        assert HookType.MEMORY_ACCESS is not None
    
    def test_syscall_exists(self):
        """Test SYSCALL type exists."""
        assert HookType.SYSCALL is not None
    
    def test_interrupt_exists(self):
        """Test INTERRUPT type exists."""
        assert HookType.INTERRUPT is not None


# =============================================================================
# Hook Dataclass Tests
# =============================================================================

class TestHookCreation:
    """Tests for Hook dataclass."""
    
    def test_minimal_creation(self):
        """Test minimal Hook creation."""
        callback = Mock()
        hook = Hook(hook_type=HookType.CODE, callback=callback)
        
        assert hook.hook_type == HookType.CODE
        assert hook.callback is callback
        assert hook.enabled is True
    
    def test_full_creation(self):
        """Test full Hook creation."""
        callback = Mock()
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=callback,
            address=0x1000,
            end_address=0x2000,
            name="test_hook",
            enabled=False,
            uc_handle=123,
            priority=5
        )
        
        assert hook.hook_type == HookType.ADDRESS
        assert hook.address == 0x1000
        assert hook.end_address == 0x2000
        assert hook.name == "test_hook"
        assert hook.enabled is False
        assert hook.uc_handle == 123
        assert hook.priority == 5
    
    def test_hook_hash(self):
        """Test Hook __hash__ uses id."""
        callback = Mock()
        hook1 = Hook(hook_type=HookType.CODE, callback=callback)
        hook2 = Hook(hook_type=HookType.CODE, callback=callback)
        
        # Different objects should have different hashes
        assert hash(hook1) != hash(hook2)
    
    def test_hook_hash_consistent(self):
        """Test Hook hash is consistent."""
        callback = Mock()
        hook = Hook(hook_type=HookType.CODE, callback=callback)
        
        h1 = hash(hook)
        h2 = hash(hook)
        
        assert h1 == h2
    
    def test_hook_defaults(self):
        """Test Hook defaults."""
        hook = Hook(hook_type=HookType.BLOCK, callback=lambda: None)
        
        assert hook.address is None
        assert hook.end_address is None
        assert hook.name is None
        assert hook.uc_handle is None
        assert hook.priority == 0


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def mock_emulator():
    """Create mock emulator for HookManager."""
    emu = Mock()
    emu._uc = Mock()
    emu._uc.hook_add = Mock(return_value=1)
    emu._uc.hook_del = Mock()
    emu._uc.emu_stop = Mock()
    
    # Mock CPU for skip action
    emu.cpu = Mock()
    emu.cpu.pc = 0
    
    return emu


@pytest.fixture
def hook_manager(mock_emulator):
    """Create HookManager with mock emulator."""
    return HookManager(mock_emulator)


# =============================================================================
# HookManager Creation Tests
# =============================================================================

class TestHookManagerCreation:
    """Tests for HookManager creation."""
    
    def test_creation(self, mock_emulator):
        """Test HookManager creation."""
        manager = HookManager(mock_emulator)
        
        assert manager._emulator is mock_emulator
        assert manager._uc is mock_emulator._uc
    
    def test_initial_state(self, hook_manager):
        """Test initial state of HookManager."""
        assert len(hook_manager._hooks) == 0
        assert len(hook_manager._function_hooks) == 0
        assert len(hook_manager._address_hooks) == 0
        assert len(hook_manager._syscall_hooks) == 0
    
    def test_setup_base_hooks(self, mock_emulator):
        """Test base hooks are set up."""
        manager = HookManager(mock_emulator)
        
        # Should have called hook_add for code hook
        mock_emulator._uc.hook_add.assert_called()


# =============================================================================
# HookManager add_hook Tests
# =============================================================================

class TestHookManagerAddHook:
    """Tests for add_hook method."""
    
    def test_add_hook_basic(self, hook_manager):
        """Test adding a basic hook."""
        hook = Hook(hook_type=HookType.CODE, callback=Mock())
        
        result = hook_manager.add_hook(hook)
        
        assert result is hook
        assert hook in hook_manager._hooks
    
    def test_add_hook_with_address(self, hook_manager):
        """Test adding hook with address."""
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=Mock(),
            address=0x1000
        )
        
        hook_manager.add_hook(hook)
        
        assert 0x1000 in hook_manager._address_hooks
        assert hook in hook_manager._address_hooks[0x1000]
    
    def test_add_multiple_hooks_same_address(self, hook_manager):
        """Test adding multiple hooks at same address."""
        hook1 = Hook(hook_type=HookType.ADDRESS, callback=Mock(), address=0x1000)
        hook2 = Hook(hook_type=HookType.ADDRESS, callback=Mock(), address=0x1000)
        
        hook_manager.add_hook(hook1)
        hook_manager.add_hook(hook2)
        
        assert len(hook_manager._address_hooks[0x1000]) == 2


# =============================================================================
# HookManager remove_hook Tests
# =============================================================================

class TestHookManagerRemoveHook:
    """Tests for remove_hook method."""
    
    def test_remove_hook(self, hook_manager):
        """Test removing a hook."""
        hook = Hook(hook_type=HookType.CODE, callback=Mock())
        hook_manager.add_hook(hook)
        
        hook_manager.remove_hook(hook)
        
        assert hook not in hook_manager._hooks
    
    def test_remove_hook_with_address(self, hook_manager):
        """Test removing hook with address."""
        hook = Hook(hook_type=HookType.ADDRESS, callback=Mock(), address=0x2000)
        hook_manager.add_hook(hook)
        
        hook_manager.remove_hook(hook)
        
        assert 0x2000 not in hook_manager._address_hooks
    
    def test_remove_hook_with_uc_handle(self, hook_manager, mock_emulator):
        """Test removing hook with Unicorn handle."""
        hook = Hook(
            hook_type=HookType.MEMORY_READ,
            callback=Mock(),
            uc_handle=999
        )
        hook_manager._hooks.append(hook)
        
        hook_manager.remove_hook(hook)
        
        mock_emulator._uc.hook_del.assert_called_with(999)
    
    def test_remove_nonexistent_hook(self, hook_manager):
        """Test removing non-existent hook doesn't crash."""
        hook = Hook(hook_type=HookType.CODE, callback=Mock())
        
        # Should not raise
        hook_manager.remove_hook(hook)


# =============================================================================
# HookManager Decorator Tests - address
# =============================================================================

class TestHookManagerAddressDecorator:
    """Tests for address decorator."""
    
    def test_address_decorator(self, hook_manager):
        """Test address decorator."""
        @hook_manager.address(0x3000)
        def my_hook(emu, address, size):
            pass
        
        assert 0x3000 in hook_manager._address_hooks
        assert hasattr(my_hook, '_hook')
    
    def test_address_decorator_with_name(self, hook_manager):
        """Test address decorator with custom name."""
        @hook_manager.address(0x4000, name="custom_name")
        def my_hook(emu, address, size):
            pass
        
        hook = my_hook._hook
        assert hook.name == "custom_name"
    
    def test_address_decorator_preserves_function(self, hook_manager):
        """Test address decorator preserves function."""
        @hook_manager.address(0x5000)
        def my_hook(emu, address, size):
            return "result"
        
        # Decorated function should be callable
        result = my_hook(None, 0, 0)
        assert result == "result"


# =============================================================================
# HookManager Decorator Tests - function
# =============================================================================

class TestHookManagerFunctionDecorator:
    """Tests for function decorator."""
    
    def test_function_decorator_by_name(self, hook_manager):
        """Test function decorator by name."""
        @hook_manager.function("strlen")
        def hook_strlen(emu, address, args):
            pass
        
        assert "strlen" in hook_manager._function_hooks
        assert hasattr(hook_strlen, '_hook')
    
    def test_function_decorator_by_address(self, hook_manager):
        """Test function decorator by address."""
        @hook_manager.function(0x6000)
        def hook_func(emu, address, args):
            pass
        
        assert 0x6000 in hook_manager._address_hooks
    
    def test_function_decorator_preserves_function(self, hook_manager):
        """Test function decorator preserves function."""
        @hook_manager.function("malloc")
        def hook_malloc(emu, address, args):
            return 42
        
        result = hook_malloc(None, 0, None)
        assert result == 42


# =============================================================================
# HookManager Decorator Tests - syscall
# =============================================================================

class TestHookManagerSyscallDecorator:
    """Tests for syscall decorator."""
    
    def test_syscall_decorator_by_name(self, hook_manager):
        """Test syscall decorator by name."""
        @hook_manager.syscall("open")
        def hook_open(emu, path, flags, mode):
            pass
        
        assert "open" in hook_manager._syscall_hooks
    
    def test_syscall_decorator_by_number(self, hook_manager):
        """Test syscall decorator by number."""
        @hook_manager.syscall(56)
        def hook_syscall_56(emu):
            pass
        
        assert 56 in hook_manager._syscall_hooks
    
    def test_syscall_decorator_preserves_function(self, hook_manager):
        """Test syscall decorator preserves function."""
        @hook_manager.syscall("read")
        def hook_read(emu, fd, buf, count):
            return 100
        
        result = hook_read(None, 0, 0, 0)
        assert result == 100


# =============================================================================
# HookManager Decorator Tests - memory_read
# =============================================================================

class TestHookManagerMemoryReadDecorator:
    """Tests for memory_read decorator."""
    
    def test_memory_read_decorator(self, hook_manager, mock_emulator):
        """Test memory_read decorator."""
        @hook_manager.memory_read(0x1000, 0x2000)
        def on_read(emu, access, address, size, value):
            pass
        
        # Should have added UC hook
        mock_emulator._uc.hook_add.assert_called()
        assert hasattr(on_read, '_hook')
    
    def test_memory_read_without_end(self, hook_manager, mock_emulator):
        """Test memory_read decorator without end address."""
        @hook_manager.memory_read(0x3000)
        def on_read(emu, access, address, size, value):
            pass
        
        hook = on_read._hook
        assert hook.address == 0x3000


# =============================================================================
# HookManager Decorator Tests - memory_write
# =============================================================================

class TestHookManagerMemoryWriteDecorator:
    """Tests for memory_write decorator."""
    
    def test_memory_write_decorator(self, hook_manager, mock_emulator):
        """Test memory_write decorator."""
        @hook_manager.memory_write(0x4000, 0x5000)
        def on_write(emu, access, address, size, value):
            pass
        
        mock_emulator._uc.hook_add.assert_called()
        assert hasattr(on_write, '_hook')


# =============================================================================
# HookManager Decorator Tests - block
# =============================================================================

class TestHookManagerBlockDecorator:
    """Tests for block decorator."""
    
    def test_block_decorator(self, hook_manager, mock_emulator):
        """Test block decorator."""
        @hook_manager.block()
        def on_block(emu, address, size):
            pass
        
        mock_emulator._uc.hook_add.assert_called()
        assert hasattr(on_block, '_hook')
        assert on_block._hook.hook_type == HookType.BLOCK


# =============================================================================
# HookManager Query Tests
# =============================================================================

class TestHookManagerQueries:
    """Tests for query methods."""
    
    def test_get_function_hooks(self, hook_manager):
        """Test get_function_hooks."""
        @hook_manager.function("free")
        def hook_free(emu, address, args):
            pass
        
        hooks = hook_manager.get_function_hooks("free")
        
        assert len(hooks) == 1
    
    def test_get_function_hooks_not_found(self, hook_manager):
        """Test get_function_hooks returns empty list."""
        hooks = hook_manager.get_function_hooks("nonexistent")
        
        assert hooks == []
    
    def test_get_syscall_hooks(self, hook_manager):
        """Test get_syscall_hooks."""
        @hook_manager.syscall("write")
        def hook_write(emu, fd, buf, count):
            pass
        
        hooks = hook_manager.get_syscall_hooks("write")
        
        assert len(hooks) == 1
    
    def test_get_syscall_hooks_not_found(self, hook_manager):
        """Test get_syscall_hooks returns empty list."""
        hooks = hook_manager.get_syscall_hooks(999)
        
        assert hooks == []
    
    def test_list_hooks(self, hook_manager):
        """Test list_hooks."""
        hook1 = Hook(hook_type=HookType.CODE, callback=Mock())
        hook2 = Hook(hook_type=HookType.BLOCK, callback=Mock())
        hook_manager.add_hook(hook1)
        hook_manager.add_hook(hook2)
        
        hooks = hook_manager.list_hooks()
        
        assert len(hooks) == 2
        assert hook1 in hooks
        assert hook2 in hooks


# =============================================================================
# HookManager Enable/Disable Tests
# =============================================================================

class TestHookManagerEnableDisable:
    """Tests for enable_all and disable_all."""
    
    def test_enable_all(self, hook_manager):
        """Test enable_all."""
        hook1 = Hook(hook_type=HookType.CODE, callback=Mock(), enabled=False)
        hook2 = Hook(hook_type=HookType.BLOCK, callback=Mock(), enabled=False)
        hook_manager.add_hook(hook1)
        hook_manager.add_hook(hook2)
        
        hook_manager.enable_all()
        
        assert hook1.enabled is True
        assert hook2.enabled is True
    
    def test_disable_all(self, hook_manager):
        """Test disable_all."""
        hook1 = Hook(hook_type=HookType.CODE, callback=Mock(), enabled=True)
        hook2 = Hook(hook_type=HookType.BLOCK, callback=Mock(), enabled=True)
        hook_manager.add_hook(hook1)
        hook_manager.add_hook(hook2)
        
        hook_manager.disable_all()
        
        assert hook1.enabled is False
        assert hook2.enabled is False


# =============================================================================
# HookManager Clear Tests
# =============================================================================

class TestHookManagerClear:
    """Tests for clear method."""
    
    def test_clear(self, hook_manager):
        """Test clear removes all hooks."""
        hook_manager.add_hook(Hook(hook_type=HookType.CODE, callback=Mock()))
        hook_manager.add_hook(Hook(hook_type=HookType.ADDRESS, callback=Mock(), address=0x1000))
        
        hook_manager.clear()
        
        assert len(hook_manager._hooks) == 0
        assert len(hook_manager._address_hooks) == 0
        assert len(hook_manager._function_hooks) == 0
        assert len(hook_manager._syscall_hooks) == 0


# =============================================================================
# HookManager Code Hook Dispatcher Tests
# =============================================================================

class TestHookManagerCodeDispatcher:
    """Tests for _code_hook_dispatcher."""
    
    def test_dispatcher_calls_callback(self, hook_manager, mock_emulator):
        """Test dispatcher calls registered callback."""
        callback = Mock(return_value=HookAction.CONTINUE)
        hook = Hook(hook_type=HookType.ADDRESS, callback=callback, address=0x1000)
        hook_manager.add_hook(hook)
        
        hook_manager._code_hook_dispatcher(
            mock_emulator._uc, 0x1000, 4, hook_manager
        )
        
        callback.assert_called_once()
    
    def test_dispatcher_stop_action(self, hook_manager, mock_emulator):
        """Test dispatcher handles STOP action."""
        callback = Mock(return_value=HookAction.STOP)
        hook = Hook(hook_type=HookType.ADDRESS, callback=callback, address=0x2000)
        hook_manager.add_hook(hook)
        
        hook_manager._code_hook_dispatcher(
            mock_emulator._uc, 0x2000, 4, hook_manager
        )
        
        mock_emulator._uc.emu_stop.assert_called()
    
    def test_dispatcher_skip_action(self, hook_manager, mock_emulator):
        """Test dispatcher handles SKIP action."""
        callback = Mock(return_value=HookAction.SKIP)
        hook = Hook(hook_type=HookType.ADDRESS, callback=callback, address=0x3000)
        hook_manager.add_hook(hook)
        
        hook_manager._code_hook_dispatcher(
            mock_emulator._uc, 0x3000, 4, hook_manager
        )
        
        # PC should be advanced
        assert mock_emulator.cpu.pc == 0x3000 + 4
    
    def test_dispatcher_disabled_hook_not_called(self, hook_manager, mock_emulator):
        """Test disabled hook is not called."""
        callback = Mock()
        hook = Hook(hook_type=HookType.ADDRESS, callback=callback, address=0x4000, enabled=False)
        hook_manager.add_hook(hook)
        
        hook_manager._code_hook_dispatcher(
            mock_emulator._uc, 0x4000, 4, hook_manager
        )
        
        callback.assert_not_called()
    
    def test_dispatcher_no_hook_at_address(self, hook_manager, mock_emulator):
        """Test dispatcher does nothing if no hook at address."""
        # Just should not raise
        hook_manager._code_hook_dispatcher(
            mock_emulator._uc, 0x9999, 4, hook_manager
        )
    
    def test_dispatcher_callback_exception_propagates(self, hook_manager, mock_emulator):
        """Test callback exception propagates."""
        def bad_callback(emu, addr, size):
            raise RuntimeError("Test error")
        
        hook = Hook(hook_type=HookType.ADDRESS, callback=bad_callback, address=0x5000)
        hook_manager.add_hook(hook)
        
        with pytest.raises(RuntimeError):
            hook_manager._code_hook_dispatcher(
                mock_emulator._uc, 0x5000, 4, hook_manager
            )


# =============================================================================
# Edge Cases Tests
# =============================================================================

class TestHookManagerEdgeCases:
    """Edge case tests."""
    
    def test_hook_at_address_zero(self, hook_manager):
        """Test hook at address 0."""
        hook = Hook(hook_type=HookType.ADDRESS, callback=Mock(), address=0)
        hook_manager.add_hook(hook)
        
        assert 0 in hook_manager._address_hooks
    
    def test_multiple_decorators_same_address(self, hook_manager):
        """Test multiple decorators at same address."""
        @hook_manager.address(0x1000)
        def hook1(emu, addr, size):
            pass
        
        @hook_manager.address(0x1000)
        def hook2(emu, addr, size):
            pass
        
        assert len(hook_manager._address_hooks[0x1000]) == 2
    
    def test_resolve_function_hook_placeholder(self, hook_manager):
        """Test resolve_function_hook is placeholder."""
        # Should not raise
        hook_manager.resolve_function_hook(0x1234)
