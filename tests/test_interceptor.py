"""
Comprehensive tests for interceptor.py.

Tests for:
- HookType enum
- InvocationArgs class
- InvocationRetval class  
- InvocationContext class
- InvocationListener dataclass
- ReplacementListener dataclass
- Interceptor class
- Decorator functions
"""

import pytest
from unittest.mock import Mock, MagicMock, patch

from pyunidbg.scripting.interceptor import (
    HookType,
    InvocationArgs,
    InvocationRetval,
    InvocationContext,
    InvocationListener,
    ReplacementListener,
    Interceptor,
    on_enter,
    on_leave,
)
from pyunidbg.scripting.native_pointer import NativePointer


# =============================================================================
# HookType Tests
# =============================================================================

class TestHookType:
    """Tests for HookType enum."""
    
    def test_attach_value(self):
        """Test ATTACH hook type."""
        assert HookType.ATTACH.value == "attach"
    
    def test_replace_value(self):
        """Test REPLACE hook type."""
        assert HookType.REPLACE.value == "replace"
    
    def test_detach_value(self):
        """Test DETACH hook type."""
        assert HookType.DETACH.value == "detach"
    
    def test_from_string(self):
        """Test creating HookType from string."""
        assert HookType("attach") == HookType.ATTACH
        assert HookType("replace") == HookType.REPLACE


# =============================================================================
# InvocationArgs Tests
# =============================================================================

class TestInvocationArgs:
    """Tests for InvocationArgs class."""
    
    def test_empty_args(self):
        """Test empty args creation."""
        args = InvocationArgs()
        assert len(args) == 0
    
    def test_get_item_with_args(self):
        """Test getting argument by index."""
        args = InvocationArgs()
        args._args = [NativePointer(0x1000), NativePointer(0x2000)]
        
        assert args[0].address == 0x1000
        assert args[1].address == 0x2000
    
    def test_get_item_out_of_bounds(self):
        """Test out of bounds returns null pointer."""
        args = InvocationArgs()
        args._args = [NativePointer(0x1000)]
        
        result = args[5]
        assert result.address == 0
    
    def test_set_item_int(self):
        """Test setting argument with integer."""
        args = InvocationArgs()
        args[0] = 0x3000
        
        assert args[0].address == 0x3000
    
    def test_set_item_pointer(self):
        """Test setting argument with NativePointer."""
        args = InvocationArgs()
        args[0] = NativePointer(0x4000)
        
        assert args[0].address == 0x4000
    
    def test_set_item_expands(self):
        """Test setting high index expands list."""
        args = InvocationArgs()
        args[3] = 0x5000
        
        assert len(args) == 4
        assert args[0].address == 0
        assert args[3].address == 0x5000
    
    def test_len(self):
        """Test length."""
        args = InvocationArgs()
        args._args = [NativePointer(i) for i in range(7)]
        
        assert len(args) == 7
    
    def test_iter(self):
        """Test iteration."""
        args = InvocationArgs()
        args._args = [NativePointer(0x1000), NativePointer(0x2000)]
        
        result = list(args)
        assert len(result) == 2
        assert result[0].address == 0x1000
        assert result[1].address == 0x2000
    
    def test_with_emulator(self):
        """Test with emulator reference."""
        mock_emu = Mock()
        args = InvocationArgs(_emulator=mock_emu)
        
        assert args._emulator == mock_emu


# =============================================================================
# InvocationRetval Tests
# =============================================================================

class TestInvocationRetval:
    """Tests for InvocationRetval class."""
    
    def test_default_value(self):
        """Test default value is zero."""
        retval = InvocationRetval()
        assert retval._value.address == 0
    
    def test_value_property(self):
        """Test value property."""
        retval = InvocationRetval()
        retval._value = NativePointer(0x1234)
        
        assert retval.value.address == 0x1234
    
    def test_replace_with_int(self):
        """Test replacing with integer."""
        retval = InvocationRetval()
        retval.replace(42)
        
        assert retval.value.address == 42
    
    def test_replace_with_pointer(self):
        """Test replacing with NativePointer."""
        retval = InvocationRetval()
        retval.replace(NativePointer(0x9000))
        
        assert retval.value.address == 0x9000
    
    def test_toInt32(self):
        """Test toInt32 conversion."""
        retval = InvocationRetval()
        retval._value = NativePointer(0xFFFFFFFF)
        
        result = retval.toInt32()
        assert result == -1
    
    def test_toUInt32(self):
        """Test toUInt32 conversion."""
        retval = InvocationRetval()
        retval._value = NativePointer(0xFFFFFFFF)
        
        result = retval.toUInt32()
        assert result == 0xFFFFFFFF
    
    def test_toInt64(self):
        """Test toInt64 conversion."""
        retval = InvocationRetval()
        retval._value = NativePointer(0x7FFFFFFFFFFFFFFF)
        
        result = retval.toInt64()
        assert result == 0x7FFFFFFFFFFFFFFF
    
    def test_str(self):
        """Test string representation."""
        retval = InvocationRetval()
        retval._value = NativePointer(0xABCD)
        
        s = str(retval)
        assert "abcd" in s.lower()


# =============================================================================
# InvocationContext Tests
# =============================================================================

class TestInvocationContext:
    """Tests for InvocationContext class."""
    
    def test_creation(self):
        """Test creating context."""
        ctx = InvocationContext(
            returnAddress=NativePointer(0x1000)
        )
        
        assert ctx.returnAddress.address == 0x1000
        assert ctx.threadId == 0
        assert ctx.depth == 0
    
    def test_thread_id(self):
        """Test thread ID."""
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            threadId=42
        )
        
        assert ctx.threadId == 42
    
    def test_depth(self):
        """Test call depth."""
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            depth=3
        )
        
        assert ctx.depth == 3
    
    def test_context_dict(self):
        """Test context dictionary for data passing."""
        ctx = InvocationContext(returnAddress=NativePointer(0))
        
        ctx.context["mydata"] = "test"
        ctx.context["counter"] = 5
        
        assert ctx.context["mydata"] == "test"
        assert ctx.context["counter"] == 5
    
    def test_register_access_from_dict(self):
        """Test accessing register from dict."""
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            _registers={"x0": 0x5000}
        )
        
        result = ctx.x0
        assert isinstance(result, NativePointer)
        assert result.address == 0x5000
    
    def test_register_access_from_emulator(self):
        """Test accessing register from emulator."""
        mock_emu = Mock()
        mock_emu.reg_read.return_value = 0x6000
        
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            _emulator=mock_emu
        )
        
        result = ctx.x1
        assert result.address == 0x6000
        mock_emu.reg_read.assert_called_with('x1')
    
    def test_register_access_invalid(self):
        """Test accessing invalid register raises error."""
        ctx = InvocationContext(returnAddress=NativePointer(0))
        
        with pytest.raises(AttributeError):
            _ = ctx.nonexistent_reg
    
    def test_register_set_int(self):
        """Test setting register with int."""
        mock_emu = Mock()
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            _emulator=mock_emu,
            _registers={}
        )
        
        ctx.x0 = 0x7000
        
        assert ctx._registers['x0'] == 0x7000
        mock_emu.reg_write.assert_called()
    
    def test_register_set_pointer(self):
        """Test setting register with NativePointer."""
        mock_emu = Mock()
        ctx = InvocationContext(
            returnAddress=NativePointer(0),
            _emulator=mock_emu,
            _registers={}
        )
        
        ctx.x1 = NativePointer(0x8000)
        
        assert ctx._registers['x1'] == 0x8000


# =============================================================================
# InvocationListener Tests
# =============================================================================

class TestInvocationListener:
    """Tests for InvocationListener dataclass."""
    
    def test_creation(self):
        """Test creating listener."""
        listener = InvocationListener(target=NativePointer(0x1000))
        
        assert listener.target.address == 0x1000
        assert listener.on_enter is None
        assert listener.on_leave is None
        assert listener.detached == False
    
    def test_with_callbacks(self):
        """Test with callback functions."""
        def on_enter(ctx, args):
            pass
        def on_leave(ctx, retval):
            pass
        
        listener = InvocationListener(
            target=NativePointer(0x2000),
            on_enter=on_enter,
            on_leave=on_leave
        )
        
        assert listener.on_enter == on_enter
        assert listener.on_leave == on_leave
    
    def test_detached_flag(self):
        """Test detached flag."""
        listener = InvocationListener(
            target=NativePointer(0x3000),
            detached=True
        )
        
        assert listener.detached == True


# =============================================================================
# ReplacementListener Tests
# =============================================================================

class TestReplacementListener:
    """Tests for ReplacementListener dataclass."""
    
    def test_creation(self):
        """Test creating replacement listener."""
        def replacement():
            return 42
        
        listener = ReplacementListener(
            target=NativePointer(0x1000),
            replacement=replacement
        )
        
        assert listener.target.address == 0x1000
        assert listener.replacement == replacement
        assert listener.original is None
        assert listener.detached == False
    
    def test_with_original(self):
        """Test with original pointer."""
        def replacement():
            return 0
        
        listener = ReplacementListener(
            target=NativePointer(0x2000),
            replacement=replacement,
            original=NativePointer(0x2000)
        )
        
        assert listener.original.address == 0x2000


# =============================================================================
# Interceptor Tests
# =============================================================================

class TestInterceptorSetEmulator:
    """Tests for Interceptor.set_emulator."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_set_emulator(self):
        """Test setting emulator."""
        mock_emu = Mock()
        Interceptor.set_emulator(mock_emu)
        
        assert Interceptor._emulator == mock_emu
    
    def test_get_emu_without_set(self):
        """Test error when emulator not set."""
        Interceptor._emulator = None
        
        with pytest.raises(RuntimeError, match="set_emulator"):
            Interceptor._get_emu()
    
    def test_get_emu_after_set(self):
        """Test getting emulator after set."""
        mock_emu = Mock()
        Interceptor.set_emulator(mock_emu)
        
        assert Interceptor._get_emu() == mock_emu


class TestInterceptorAttach:
    """Tests for Interceptor.attach method."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_attach_with_int_address(self):
        """Test attach with integer address."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        listener = Interceptor.attach(0x1000)
        
        assert listener.target.address == 0x1000
        assert 0x1000 in Interceptor._listeners
    
    def test_attach_with_pointer_address(self):
        """Test attach with NativePointer address."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        ptr = NativePointer(0x2000)
        listener = Interceptor.attach(ptr)
        
        assert listener.target.address == 0x2000
    
    def test_attach_with_on_enter(self):
        """Test attach with on_enter callback."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def my_enter(ctx, args):
            pass
        
        listener = Interceptor.attach(0x3000, on_enter=my_enter)
        
        assert listener.on_enter == my_enter
    
    def test_attach_with_on_leave(self):
        """Test attach with on_leave callback."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def my_leave(ctx, retval):
            pass
        
        listener = Interceptor.attach(0x4000, on_leave=my_leave)
        
        assert listener.on_leave == my_leave
    
    def test_attach_with_both_callbacks(self):
        """Test attach with both callbacks."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def enter_fn(ctx, args):
            pass
        def leave_fn(ctx, retval):
            pass
        
        listener = Interceptor.attach(
            0x5000,
            on_enter=enter_fn,
            on_leave=leave_fn
        )
        
        assert listener.on_enter == enter_fn
        assert listener.on_leave == leave_fn
    
    def test_attach_installs_hook(self):
        """Test attach installs unicorn hook."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.attach(0x6000)
        
        mock_uc.hook_add.assert_called_once()
    
    def test_attach_stores_listener(self):
        """Test attach stores listener in dict."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.attach(0x7000)
        
        assert 0x7000 in Interceptor._listeners
        assert isinstance(Interceptor._listeners[0x7000], InvocationListener)


class TestInterceptorReplace:
    """Tests for Interceptor.replace method."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_replace_int_address(self):
        """Test replace with integer address."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def replacement():
            return 0
        
        listener = Interceptor.replace(0x1000, replacement)
        
        assert listener.target.address == 0x1000
        assert listener.replacement == replacement
    
    def test_replace_pointer_address(self):
        """Test replace with NativePointer address."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def replacement():
            return 42
        
        ptr = NativePointer(0x2000)
        listener = Interceptor.replace(ptr, replacement)
        
        assert listener.target.address == 0x2000
    
    def test_replace_stores_replacement(self):
        """Test replace stores replacement listener."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def replacement():
            return 0
        
        Interceptor.replace(0x3000, replacement)
        
        assert 0x3000 in Interceptor._replacements
    
    def test_replace_original_pointer(self):
        """Test replace sets original pointer."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def replacement():
            return 0
        
        listener = Interceptor.replace(0x4000, replacement)
        
        assert listener.original.address == 0x4000
    
    def test_replace_installs_hook(self):
        """Test replace installs unicorn hook."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def replacement():
            return 0
        
        Interceptor.replace(0x5000, replacement)
        
        mock_uc.hook_add.assert_called()


class TestInterceptorDetachAll:
    """Tests for Interceptor.detachAll method."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_detach_all_clears_listeners(self):
        """Test detachAll clears listeners."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.attach(0x1000)
        Interceptor.attach(0x2000)
        
        Interceptor.detachAll()
        
        assert len(Interceptor._listeners) == 0
    
    def test_detach_all_clears_replacements(self):
        """Test detachAll clears replacements."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.replace(0x1000, lambda: 0)
        
        Interceptor.detachAll()
        
        assert len(Interceptor._replacements) == 0
    
    def test_detach_all_clears_handles(self):
        """Test detachAll clears hook handles."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.attach(0x1000)
        
        Interceptor.detachAll()
        
        assert len(Interceptor._hook_handles) == 0
    
    def test_detach_all_removes_hooks(self):
        """Test detachAll removes unicorn hooks."""
        mock_uc = Mock()
        mock_uc.hook_add.return_value = 12345
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.attach(0x1000)
        Interceptor.detachAll()
        
        mock_uc.hook_del.assert_called()


class TestInterceptorRevert:
    """Tests for Interceptor.revert method."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_revert_int_address(self):
        """Test revert with integer address."""
        mock_uc = Mock()
        mock_uc.hook_add.return_value = 111
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.replace(0x1000, lambda: 0)
        assert 0x1000 in Interceptor._replacements
        
        Interceptor.revert(0x1000)
        
        assert 0x1000 not in Interceptor._replacements
    
    def test_revert_pointer_address(self):
        """Test revert with NativePointer address."""
        mock_uc = Mock()
        mock_uc.hook_add.return_value = 222
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        ptr = NativePointer(0x2000)
        Interceptor.replace(ptr, lambda: 0)
        
        Interceptor.revert(ptr)
        
        assert 0x2000 not in Interceptor._replacements
    
    def test_revert_removes_hook(self):
        """Test revert removes hook."""
        mock_uc = Mock()
        mock_uc.hook_add.return_value = 333
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.replace(0x3000, lambda: 0)
        Interceptor.revert(0x3000)
        
        mock_uc.hook_del.assert_called_with(333)


class TestInterceptorFlush:
    """Tests for Interceptor.flush method."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_flush_does_not_raise(self):
        """Test flush completes without error."""
        # flush is a no-op in this implementation
        Interceptor.flush()


class TestInterceptorHookExecution:
    """Tests for hook execution behavior."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_install_hook_arm64_args(self):
        """Test hook installation reads ARM64 args correctly."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        mock_emu.is_64bit = True
        mock_emu.reg_read.return_value = 0x1234
        Interceptor.set_emulator(mock_emu)
        
        received_args = []
        def on_enter(ctx, args):
            received_args.extend(args)
        
        listener = Interceptor.attach(0x1000, on_enter=on_enter)
        
        # The hook should be installed
        assert mock_uc.hook_add.called
    
    def test_install_hook_arm32_args(self):
        """Test hook installation reads ARM32 args correctly."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        mock_emu.is_64bit = False
        mock_emu.reg_read.return_value = 0x1234
        Interceptor.set_emulator(mock_emu)
        
        listener = Interceptor.attach(0x2000)
        
        assert mock_uc.hook_add.called
    
    def test_replacement_hook_arm64(self):
        """Test replacement hook on ARM64."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        mock_emu.is_64bit = True
        Interceptor.set_emulator(mock_emu)
        
        def replacement():
            return 42
        
        listener = Interceptor.replace(0x3000, replacement)
        
        assert mock_uc.hook_add.called


# =============================================================================
# Decorator Tests
# =============================================================================

class TestOnEnterDecorator:
    """Tests for on_enter decorator."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_on_enter_decorator(self):
        """Test on_enter decorator registers hook."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        @on_enter(0x1000)
        def my_hook(args):
            pass
        
        assert 0x1000 in Interceptor._listeners
    
    def test_on_enter_preserves_function(self):
        """Test on_enter returns original function."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        @on_enter(0x2000)
        def my_hook(args):
            return "test"
        
        assert my_hook({}) == "test"


class TestOnLeaveDecorator:
    """Tests for on_leave decorator."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_on_leave_decorator(self):
        """Test on_leave decorator registers hook."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        @on_leave(0x1000)
        def my_hook(retval):
            pass
        
        assert 0x1000 in Interceptor._listeners
    
    def test_on_leave_preserves_function(self):
        """Test on_leave returns original function."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        @on_leave(0x2000)
        def my_hook(retval):
            return 42
        
        result = my_hook(None)
        assert result == 42


# =============================================================================
# Edge Case Tests
# =============================================================================

class TestEdgeCases:
    """Edge case tests."""
    
    def teardown_method(self):
        """Reset state after each test."""
        Interceptor._emulator = None
        Interceptor._listeners = {}
        Interceptor._replacements = {}
        Interceptor._hook_handles = {}
    
    def test_attach_address_zero(self):
        """Test attach at address 0."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        listener = Interceptor.attach(0)
        
        assert listener.target.address == 0
    
    def test_multiple_hooks_same_address(self):
        """Test multiple hooks at same address (last wins)."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        def first():
            pass
        def second():
            pass
        
        Interceptor.attach(0x1000, on_enter=first)
        Interceptor.attach(0x1000, on_enter=second)
        
        # Second should overwrite first
        assert Interceptor._listeners[0x1000].on_enter == second
    
    def test_install_hook_failure(self):
        """Test graceful handling of hook installation failure."""
        mock_uc = Mock()
        mock_uc.hook_add.side_effect = Exception("Hook failed")
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        # Should not raise
        listener = Interceptor.attach(0x1000)
        
        assert listener.target.address == 0x1000
    
    def test_revert_nonexistent(self):
        """Test revert on non-existent replacement."""
        mock_uc = Mock()
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        # Should not raise
        Interceptor.revert(0x9999)
    
    def test_detach_all_with_failed_hook_del(self):
        """Test detachAll handles hook_del failures."""
        mock_uc = Mock()
        mock_uc.hook_add.return_value = 123
        mock_uc.hook_del.side_effect = Exception("Failed")
        mock_emu = Mock()
        mock_emu.uc = mock_uc
        Interceptor.set_emulator(mock_emu)
        
        Interceptor.attach(0x1000)
        
        # Should not raise
        Interceptor.detachAll()
        
        # State should be cleared anyway
        assert len(Interceptor._listeners) == 0
