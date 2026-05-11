"""
Comprehensive tests for the analysis/patcher.py module.

Tests dynamic code patching functionality.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
from dataclasses import asdict

from pyunidbg.analysis.patcher import (
    PatchType,
    PatchCondition,
    Patch,
    PatchTemplate,
    DynamicPatcher,
)


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def mock_emulator():
    """Create a mock emulator for testing."""
    emu = MagicMock()
    emu.is_64bit = True
    emu.memory = MagicMock()
    emu.memory.read = MagicMock(return_value=b'\x00\x00\x00\x00\x00\x00\x00\x00')
    emu.memory.write = MagicMock()
    emu.get_register = MagicMock(return_value=0)
    emu.set_return_value = MagicMock()
    emu.uc = MagicMock()
    emu.uc.hook_add = MagicMock(return_value=1)
    return emu


@pytest.fixture
def mock_emulator_32bit():
    """Create a mock 32-bit emulator."""
    emu = MagicMock()
    emu.is_64bit = False
    emu.memory = MagicMock()
    emu.memory.read = MagicMock(return_value=b'\x00\x00\x00\x00')
    emu.memory.write = MagicMock()
    emu.get_register = MagicMock(return_value=0)
    emu.set_return_value = MagicMock()
    emu.uc = MagicMock()
    emu.uc.hook_add = MagicMock(return_value=1)
    return emu


# =============================================================================
# PatchType Tests
# =============================================================================

class TestPatchType:
    """Tests for PatchType enum."""
    
    def test_bytes_type(self):
        """Test BYTES type exists."""
        assert PatchType.BYTES is not None
    
    def test_nop_type(self):
        """Test NOP type exists."""
        assert PatchType.NOP is not None
    
    def test_return_type(self):
        """Test RETURN type exists."""
        assert PatchType.RETURN is not None
    
    def test_return_value_type(self):
        """Test RETURN_VALUE type exists."""
        assert PatchType.RETURN_VALUE is not None
    
    def test_jump_type(self):
        """Test JUMP type exists."""
        assert PatchType.JUMP is not None
    
    def test_call_type(self):
        """Test CALL type exists."""
        assert PatchType.CALL is not None
    
    def test_hook_type(self):
        """Test HOOK type exists."""
        assert PatchType.HOOK is not None
    
    def test_conditional_type(self):
        """Test CONDITIONAL type exists."""
        assert PatchType.CONDITIONAL is not None
    
    def test_all_types_unique(self):
        """Test all types have unique values."""
        values = [t.value for t in PatchType]
        assert len(values) == len(set(values))


# =============================================================================
# PatchCondition Tests
# =============================================================================

class TestPatchCondition:
    """Tests for PatchCondition dataclass."""
    
    def test_default_creation(self):
        """Test default condition creation."""
        cond = PatchCondition()
        
        assert cond.register is None
        assert cond.value is None
        assert cond.operator == "=="
        assert cond.min_calls == 0
        assert cond.max_calls == float('inf')
        assert cond.custom is None
    
    def test_creation_with_register(self):
        """Test condition with register check."""
        cond = PatchCondition(register="x0", value=5, operator="==")
        
        assert cond.register == "x0"
        assert cond.value == 5
        assert cond.operator == "=="
    
    def test_check_call_count_within_range(self, mock_emulator):
        """Test check passes when call count in range."""
        cond = PatchCondition(min_calls=1, max_calls=10)
        
        assert cond.check(mock_emulator, 5) is True
    
    def test_check_call_count_below_min(self, mock_emulator):
        """Test check fails when call count below min."""
        cond = PatchCondition(min_calls=5)
        
        assert cond.check(mock_emulator, 2) is False
    
    def test_check_call_count_above_max(self, mock_emulator):
        """Test check fails when call count above max."""
        cond = PatchCondition(max_calls=5)
        
        assert cond.check(mock_emulator, 10) is False
    
    def test_check_register_equal(self, mock_emulator):
        """Test check with register == value."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(register="x0", value=100, operator="==")
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_register_equal_fails(self, mock_emulator):
        """Test check fails when register != value."""
        mock_emulator.get_register.return_value = 50
        cond = PatchCondition(register="x0", value=100, operator="==")
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_register_not_equal(self, mock_emulator):
        """Test check with register != value."""
        mock_emulator.get_register.return_value = 50
        cond = PatchCondition(register="x0", value=100, operator="!=")
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_register_not_equal_fails(self, mock_emulator):
        """Test check fails when register == value for != operator."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(register="x0", value=100, operator="!=")
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_register_less_than(self, mock_emulator):
        """Test check with register < value."""
        mock_emulator.get_register.return_value = 50
        cond = PatchCondition(register="x0", value=100, operator="<")
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_register_less_than_fails(self, mock_emulator):
        """Test check fails when register >= value for < operator."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(register="x0", value=100, operator="<")
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_register_greater_than(self, mock_emulator):
        """Test check with register > value."""
        mock_emulator.get_register.return_value = 150
        cond = PatchCondition(register="x0", value=100, operator=">")
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_register_greater_than_fails(self, mock_emulator):
        """Test check fails when register <= value for > operator."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(register="x0", value=100, operator=">")
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_register_less_equal(self, mock_emulator):
        """Test check with register <= value."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(register="x0", value=100, operator="<=")
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_register_less_equal_fails(self, mock_emulator):
        """Test check fails when register > value for <= operator."""
        mock_emulator.get_register.return_value = 150
        cond = PatchCondition(register="x0", value=100, operator="<=")
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_register_greater_equal(self, mock_emulator):
        """Test check with register >= value."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(register="x0", value=100, operator=">=")
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_register_greater_equal_fails(self, mock_emulator):
        """Test check fails when register < value for >= operator."""
        mock_emulator.get_register.return_value = 50
        cond = PatchCondition(register="x0", value=100, operator=">=")
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_custom_condition_pass(self, mock_emulator):
        """Test custom condition that passes."""
        cond = PatchCondition(custom=lambda emu: True)
        
        assert cond.check(mock_emulator, 0) is True
    
    def test_check_custom_condition_fail(self, mock_emulator):
        """Test custom condition that fails."""
        cond = PatchCondition(custom=lambda emu: False)
        
        assert cond.check(mock_emulator, 0) is False
    
    def test_check_multiple_conditions(self, mock_emulator):
        """Test multiple conditions combined."""
        mock_emulator.get_register.return_value = 100
        cond = PatchCondition(
            register="x0",
            value=100,
            operator="==",
            min_calls=1,
            max_calls=10,
            custom=lambda emu: True,
        )
        
        assert cond.check(mock_emulator, 5) is True


# =============================================================================
# Patch Tests
# =============================================================================

class TestPatch:
    """Tests for Patch dataclass."""
    
    def test_basic_creation(self):
        """Test basic patch creation."""
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES)
        
        assert patch.address == 0x1000
        assert patch.patch_type == PatchType.BYTES
        assert patch.enabled is True
    
    def test_auto_generated_name(self):
        """Test auto-generated name."""
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES)
        
        assert patch.name == "patch_0x1000"
    
    def test_custom_name(self):
        """Test custom name."""
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES, name="my_patch")
        
        assert patch.name == "my_patch"
    
    def test_default_values(self):
        """Test default values."""
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES)
        
        assert patch.original_bytes == b''
        assert patch.size == 0
        assert patch.new_bytes == b''
        assert patch.return_value == 0
        assert patch.target_address == 0
        assert patch.hook_function is None
        assert patch.condition is None
        assert patch.hit_count == 0
        assert patch.applied_count == 0
    
    def test_with_new_bytes(self):
        """Test patch with new bytes."""
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            new_bytes=b'\x90\x90\x90\x90',
            size=4,
        )
        
        assert patch.new_bytes == b'\x90\x90\x90\x90'
        assert patch.size == 4
    
    def test_with_condition(self):
        """Test patch with condition."""
        cond = PatchCondition(min_calls=5)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            condition=cond,
        )
        
        assert patch.condition is cond


# =============================================================================
# PatchTemplate Tests
# =============================================================================

class TestPatchTemplate:
    """Tests for PatchTemplate class."""
    
    def test_nop_64bit(self):
        """Test NOP template for 64-bit."""
        patch = PatchTemplate.nop(0x1000, 8, is_64bit=True)
        
        assert patch.address == 0x1000
        assert patch.patch_type == PatchType.NOP
        assert patch.size == 8
        assert len(patch.new_bytes) == 8
        assert "nop" in patch.name
    
    def test_nop_32bit(self):
        """Test NOP template for 32-bit."""
        patch = PatchTemplate.nop(0x1000, 4, is_64bit=False)
        
        assert patch.address == 0x1000
        assert patch.patch_type == PatchType.NOP
        assert patch.size == 4
        assert len(patch.new_bytes) == 4
    
    def test_return_zero_64bit(self):
        """Test return zero template for 64-bit."""
        patch = PatchTemplate.return_zero(0x1000, is_64bit=True)
        
        assert patch.address == 0x1000
        assert patch.patch_type == PatchType.RETURN_VALUE
        assert patch.return_value == 0
        assert len(patch.new_bytes) == 8  # mov + ret
        assert "ret0" in patch.name
    
    def test_return_zero_32bit(self):
        """Test return zero template for 32-bit."""
        patch = PatchTemplate.return_zero(0x1000, is_64bit=False)
        
        assert patch.address == 0x1000
        assert patch.patch_type == PatchType.RETURN_VALUE
        assert patch.return_value == 0
        assert len(patch.new_bytes) == 8  # mov + bx lr
    
    def test_return_one_64bit(self):
        """Test return one template for 64-bit."""
        patch = PatchTemplate.return_one(0x1000, is_64bit=True)
        
        assert patch.return_value == 1
        assert "ret1" in patch.name
    
    def test_return_one_32bit(self):
        """Test return one template for 32-bit."""
        patch = PatchTemplate.return_one(0x1000, is_64bit=False)
        
        assert patch.return_value == 1
    
    def test_return_value_small(self):
        """Test return value template with small value."""
        patch = PatchTemplate.return_value(0x1000, 42, is_64bit=True)
        
        assert patch.address == 0x1000
        assert patch.return_value == 42
        assert "retval" in patch.name
    
    def test_return_value_large(self):
        """Test return value template with large value."""
        patch = PatchTemplate.return_value(0x1000, 0x100000, is_64bit=True)
        
        assert patch.return_value == 0x100000
    
    def test_jump_to_64bit(self):
        """Test jump template for 64-bit."""
        patch = PatchTemplate.jump_to(0x1000, 0x2000, is_64bit=True)
        
        assert patch.address == 0x1000
        assert patch.patch_type == PatchType.JUMP
        assert patch.target_address == 0x2000
        assert "jmp" in patch.name
    
    def test_jump_to_32bit(self):
        """Test jump template for 32-bit."""
        patch = PatchTemplate.jump_to(0x1000, 0x2000, is_64bit=False)
        
        assert patch.target_address == 0x2000
    
    def test_force_branch_taken(self):
        """Test force branch taken."""
        patch = PatchTemplate.force_branch(0x1000, taken=True, is_64bit=True)
        
        assert patch.address == 0x1000
        assert "taken" in patch.name
    
    def test_force_branch_not_taken(self):
        """Test force branch not taken (NOP)."""
        patch = PatchTemplate.force_branch(0x1000, taken=False, is_64bit=True)
        
        assert patch.patch_type == PatchType.NOP
        assert "skip" in patch.name


# =============================================================================
# DynamicPatcher Creation Tests
# =============================================================================

class TestDynamicPatcherCreation:
    """Tests for DynamicPatcher creation."""
    
    def test_creation(self, mock_emulator):
        """Test basic creation."""
        patcher = DynamicPatcher(mock_emulator)
        
        assert patcher.emulator is mock_emulator
        assert patcher._patches == {}
        assert patcher._applied == {}
        assert patcher._hooks == {}
    
    def test_patches_property_empty(self, mock_emulator):
        """Test patches property when empty."""
        patcher = DynamicPatcher(mock_emulator)
        
        assert patcher.patches == []
    
    def test_stats_property(self, mock_emulator):
        """Test stats property."""
        patcher = DynamicPatcher(mock_emulator)
        stats = patcher.stats
        
        assert 'patches_applied' in stats
        assert 'patches_reverted' in stats
        assert 'hooks_called' in stats
    
    def test_stats_property_returns_copy(self, mock_emulator):
        """Test stats property returns copy."""
        patcher = DynamicPatcher(mock_emulator)
        stats1 = patcher.stats
        stats2 = patcher.stats
        
        assert stats1 is not stats2


# =============================================================================
# DynamicPatcher Patch Management Tests
# =============================================================================

class TestDynamicPatcherManagement:
    """Tests for patch management methods."""
    
    def test_add_patch(self, mock_emulator):
        """Test adding a patch."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES)
        
        patcher.add(patch)
        
        assert 0x1000 in patcher._patches
        assert patcher._patches[0x1000] is patch
    
    def test_get_patch(self, mock_emulator):
        """Test getting a patch."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES)
        patcher.add(patch)
        
        result = patcher.get(0x1000)
        
        assert result is patch
    
    def test_get_nonexistent_patch(self, mock_emulator):
        """Test getting nonexistent patch."""
        patcher = DynamicPatcher(mock_emulator)
        
        result = patcher.get(0x9999)
        
        assert result is None
    
    def test_remove_patch(self, mock_emulator):
        """Test removing a patch."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES)
        patcher.add(patch)
        
        result = patcher.remove(0x1000)
        
        assert result is True
        assert 0x1000 not in patcher._patches
    
    def test_remove_nonexistent_patch(self, mock_emulator):
        """Test removing nonexistent patch."""
        patcher = DynamicPatcher(mock_emulator)
        
        result = patcher.remove(0x9999)
        
        assert result is False
    
    def test_clear(self, mock_emulator):
        """Test clearing all patches."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(address=0x1000, patch_type=PatchType.BYTES))
        patcher.add(Patch(address=0x2000, patch_type=PatchType.BYTES))
        
        patcher.clear()
        
        assert patcher._patches == {}
        assert patcher._hooks == {}
    
    def test_patches_list(self, mock_emulator):
        """Test patches property returns list."""
        patcher = DynamicPatcher(mock_emulator)
        p1 = Patch(address=0x1000, patch_type=PatchType.BYTES)
        p2 = Patch(address=0x2000, patch_type=PatchType.BYTES)
        patcher.add(p1)
        patcher.add(p2)
        
        patches = patcher.patches
        
        assert len(patches) == 2
        assert p1 in patches
        assert p2 in patches


# =============================================================================
# DynamicPatcher Apply/Revert Tests
# =============================================================================

class TestDynamicPatcherApplyRevert:
    """Tests for apply/revert methods."""
    
    def test_apply_single(self, mock_emulator):
        """Test applying single patch."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            new_bytes=b'\x90\x90\x90\x90',
            size=4,
        )
        patcher.add(patch)
        
        result = patcher.apply(0x1000)
        
        assert result is True
        assert 0x1000 in patcher._applied
        mock_emulator.memory.write.assert_called_with(0x1000, b'\x90\x90\x90\x90')
    
    def test_apply_saves_original_bytes(self, mock_emulator):
        """Test apply saves original bytes."""
        mock_emulator.memory.read.return_value = b'\xaa\xbb\xcc\xdd'
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            new_bytes=b'\x90\x90\x90\x90',
            size=4,
        )
        patcher.add(patch)
        
        patcher.apply(0x1000)
        
        assert patch.original_bytes == b'\xaa\xbb\xcc\xdd'
    
    def test_apply_disabled_patch(self, mock_emulator):
        """Test applying disabled patch fails."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            enabled=False,
        )
        patcher.add(patch)
        
        result = patcher.apply(0x1000)
        
        assert result is False
    
    def test_apply_nonexistent(self, mock_emulator):
        """Test applying nonexistent patch."""
        patcher = DynamicPatcher(mock_emulator)
        
        result = patcher.apply(0x9999)
        
        assert result is False
    
    def test_apply_already_applied(self, mock_emulator):
        """Test applying already applied patch."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            new_bytes=b'\x90',
            size=1,
        )
        patcher.add(patch)
        patcher.apply(0x1000)
        
        result = patcher.apply(0x1000)
        
        assert result is True  # Returns True but doesn't re-apply
    
    def test_apply_with_failing_condition(self, mock_emulator):
        """Test apply with failing condition."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            new_bytes=b'\x90',
            size=1,
            condition=PatchCondition(min_calls=100),  # Won't meet this
        )
        patcher.add(patch)
        
        result = patcher.apply(0x1000)
        
        assert result is False
    
    def test_apply_all(self, mock_emulator):
        """Test applying all patches."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(address=0x1000, patch_type=PatchType.BYTES, new_bytes=b'\x90', size=1))
        patcher.add(Patch(address=0x2000, patch_type=PatchType.BYTES, new_bytes=b'\x91', size=1))
        
        count = patcher.apply_all()
        
        assert count == 2
        assert len(patcher._applied) == 2
    
    def test_revert_single(self, mock_emulator):
        """Test reverting single patch."""
        mock_emulator.memory.read.return_value = b'\xaa\xbb\xcc\xdd'
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            new_bytes=b'\x90\x90\x90\x90',
            size=4,
        )
        patcher.add(patch)
        patcher.apply(0x1000)
        mock_emulator.memory.write.reset_mock()
        
        result = patcher.revert(0x1000)
        
        assert result is True
        assert 0x1000 not in patcher._applied
        mock_emulator.memory.write.assert_called_with(0x1000, b'\xaa\xbb\xcc\xdd')
    
    def test_revert_not_applied(self, mock_emulator):
        """Test reverting not-applied patch."""
        patcher = DynamicPatcher(mock_emulator)
        
        result = patcher.revert(0x1000)
        
        assert result is False
    
    def test_revert_all(self, mock_emulator):
        """Test reverting all patches."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(address=0x1000, patch_type=PatchType.BYTES, new_bytes=b'\x90', size=1))
        patcher.add(Patch(address=0x2000, patch_type=PatchType.BYTES, new_bytes=b'\x91', size=1))
        patcher.apply_all()
        
        count = patcher.revert_all()
        
        assert count == 2
        assert len(patcher._applied) == 0
    
    def test_remove_reverts_applied(self, mock_emulator):
        """Test remove reverts applied patch."""
        patcher = DynamicPatcher(mock_emulator)
        patch = Patch(address=0x1000, patch_type=PatchType.BYTES, new_bytes=b'\x90', size=1)
        patcher.add(patch)
        patcher.apply(0x1000)
        
        patcher.remove(0x1000)
        
        assert 0x1000 not in patcher._applied
    
    def test_stats_updated_on_apply(self, mock_emulator):
        """Test stats updated on apply."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(address=0x1000, patch_type=PatchType.BYTES, new_bytes=b'\x90', size=1))
        
        patcher.apply(0x1000)
        
        assert patcher.stats['patches_applied'] == 1
    
    def test_stats_updated_on_revert(self, mock_emulator):
        """Test stats updated on revert."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(address=0x1000, patch_type=PatchType.BYTES, new_bytes=b'\x90', size=1))
        patcher.apply(0x1000)
        
        patcher.revert(0x1000)
        
        assert patcher.stats['patches_reverted'] == 1


# =============================================================================
# DynamicPatcher Hook Tests
# =============================================================================

class TestDynamicPatcherHooks:
    """Tests for hook methods."""
    
    def test_hook(self, mock_emulator):
        """Test adding hook."""
        patcher = DynamicPatcher(mock_emulator)
        handler = Mock()
        
        patcher.hook(0x1000, handler, "test_hook")
        
        assert 0x1000 in patcher._hooks
        assert 0x1000 in patcher._patches
        assert patcher._patches[0x1000].name == "test_hook"
    
    def test_hook_auto_name(self, mock_emulator):
        """Test hook with auto-generated name."""
        patcher = DynamicPatcher(mock_emulator)
        
        patcher.hook(0x1000, Mock())
        
        assert "hook_0x1000" == patcher._patches[0x1000].name
    
    def test_hook_installs_handler(self, mock_emulator):
        """Test hook installs Unicorn hook."""
        patcher = DynamicPatcher(mock_emulator)
        
        patcher.hook(0x1000, Mock())
        
        mock_emulator.uc.hook_add.assert_called()
    
    def test_unhook(self, mock_emulator):
        """Test removing hook."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.hook(0x1000, Mock())
        
        result = patcher.unhook(0x1000)
        
        assert result is True
        assert 0x1000 not in patcher._hooks
    
    def test_unhook_nonexistent(self, mock_emulator):
        """Test removing nonexistent hook."""
        patcher = DynamicPatcher(mock_emulator)
        
        result = patcher.unhook(0x9999)
        
        assert result is False


# =============================================================================
# DynamicPatcher Convenience Methods Tests
# =============================================================================

class TestDynamicPatcherConvenience:
    """Tests for convenience methods."""
    
    def test_nop(self, mock_emulator):
        """Test nop convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.nop(0x1000, 8)
        
        assert patch.patch_type == PatchType.NOP
        assert patch.size == 8
        assert 0x1000 in patcher._patches
    
    def test_ret_zero(self, mock_emulator):
        """Test ret_zero convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.ret_zero(0x1000)
        
        assert patch.return_value == 0
        assert 0x1000 in patcher._patches
    
    def test_ret_one(self, mock_emulator):
        """Test ret_one convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.ret_one(0x1000)
        
        assert patch.return_value == 1
    
    def test_ret_value(self, mock_emulator):
        """Test ret_value convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.ret_value(0x1000, 42)
        
        assert patch.return_value == 42
    
    def test_force_branch(self, mock_emulator):
        """Test force_branch convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.force_branch(0x1000, taken=True)
        
        assert 0x1000 in patcher._patches
    
    def test_write_bytes(self, mock_emulator):
        """Test write_bytes convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.write_bytes(0x1000, b'\xaa\xbb\xcc\xdd', "my_bytes")
        
        assert patch.new_bytes == b'\xaa\xbb\xcc\xdd'
        assert patch.name == "my_bytes"
        assert patch.size == 4
    
    def test_conditional_patch(self, mock_emulator):
        """Test conditional_patch convenience method."""
        patcher = DynamicPatcher(mock_emulator)
        cond = PatchCondition(min_calls=5)
        
        patch = patcher.conditional_patch(0x1000, b'\x90', cond, "cond_test")
        
        assert patch.condition is cond
        assert patch.patch_type == PatchType.CONDITIONAL


# =============================================================================
# DynamicPatcher Batch Operations Tests
# =============================================================================

class TestDynamicPatcherBatch:
    """Tests for batch operations."""
    
    def test_nop_range(self, mock_emulator):
        """Test NOP range."""
        patcher = DynamicPatcher(mock_emulator)
        
        patches = patcher.nop_range(0x1000, 0x1010)
        
        assert len(patches) == 4  # 16 bytes / 4 bytes per NOP
        assert all(p.patch_type == PatchType.NOP for p in patches)
    
    def test_patch_string(self, mock_emulator):
        """Test patching string."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.patch_string(0x1000, "Hello")
        
        assert patch.new_bytes == b'Hello\x00'
        assert "string" in patch.name


# =============================================================================
# DynamicPatcher Status Tests
# =============================================================================

class TestDynamicPatcherStatus:
    """Tests for status methods."""
    
    def test_print_status(self, mock_emulator, capsys):
        """Test print_status output."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(address=0x1000, patch_type=PatchType.BYTES))
        
        patcher.print_status()
        
        captured = capsys.readouterr()
        assert "Dynamic Patcher Status" in captured.out
        assert "Registered patches: 1" in captured.out
    
    def test_export_patches(self, mock_emulator):
        """Test export_patches."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(
            address=0x1000,
            patch_type=PatchType.BYTES,
            name="test_patch",
            new_bytes=b'\x90\x90',
            size=2,
        ))
        
        exported = patcher.export_patches()
        
        assert len(exported) == 1
        assert exported[0]['address'] == 0x1000
        assert exported[0]['type'] == 'BYTES'
        assert exported[0]['name'] == 'test_patch'
        assert exported[0]['new_bytes'] == '9090'
    
    def test_import_patches(self, mock_emulator):
        """Test import_patches."""
        patcher = DynamicPatcher(mock_emulator)
        data = [
            {
                'address': 0x1000,
                'type': 'BYTES',
                'name': 'imported_patch',
                'size': 2,
                'new_bytes': '9090',
                'original_bytes': '',
                'enabled': True,
            }
        ]
        
        count = patcher.import_patches(data)
        
        assert count == 1
        assert 0x1000 in patcher._patches
        assert patcher._patches[0x1000].name == 'imported_patch'
    
    def test_export_import_roundtrip(self, mock_emulator):
        """Test export/import roundtrip."""
        patcher = DynamicPatcher(mock_emulator)
        patcher.add(Patch(
            address=0x1000,
            patch_type=PatchType.NOP,
            name="nop_patch",
            new_bytes=b'\x1f\x20\x03\xd5',
            size=4,
        ))
        
        exported = patcher.export_patches()
        
        patcher2 = DynamicPatcher(mock_emulator)
        patcher2.import_patches(exported)
        
        assert 0x1000 in patcher2._patches
        assert patcher2._patches[0x1000].name == "nop_patch"


# =============================================================================
# Integration Tests
# =============================================================================

class TestDynamicPatcherIntegration:
    """Integration tests."""
    
    def test_full_workflow(self, mock_emulator):
        """Test full patch workflow."""
        patcher = DynamicPatcher(mock_emulator)
        
        # Add patches
        patcher.nop(0x1000, 4)
        patcher.ret_zero(0x2000)
        
        # Apply all
        count = patcher.apply_all()
        assert count == 2
        
        # Check stats
        assert patcher.stats['patches_applied'] == 2
        
        # Revert all
        count = patcher.revert_all()
        assert count == 2
        
        # Clear
        patcher.clear()
        assert len(patcher.patches) == 0
    
    def test_32bit_workflow(self, mock_emulator_32bit):
        """Test workflow with 32-bit emulator."""
        patcher = DynamicPatcher(mock_emulator_32bit)
        
        patch = patcher.ret_zero(0x1000)
        
        # ARM32 code should be generated
        assert len(patch.new_bytes) == 8
        assert 0x1000 in patcher._patches


# =============================================================================
# Edge Cases
# =============================================================================

class TestDynamicPatcherEdgeCases:
    """Edge case tests."""
    
    def test_zero_address(self, mock_emulator):
        """Test patch at address 0."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.nop(0, 4)
        
        assert patch.address == 0
        assert 0 in patcher._patches
    
    def test_large_address(self, mock_emulator):
        """Test patch at large address."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.nop(0xFFFFFFFF00000000, 4)
        
        assert patch.address == 0xFFFFFFFF00000000
    
    def test_empty_bytes_patch(self, mock_emulator):
        """Test patch with empty bytes."""
        patcher = DynamicPatcher(mock_emulator)
        
        patch = patcher.write_bytes(0x1000, b'')
        
        assert patch.size == 0
        assert patch.new_bytes == b''
    
    def test_multiple_hooks_same_install(self, mock_emulator):
        """Test multiple hooks only install handler once."""
        patcher = DynamicPatcher(mock_emulator)
        
        patcher.hook(0x1000, Mock())
        patcher.hook(0x2000, Mock())
        
        # hook_add should only be called once
        assert mock_emulator.uc.hook_add.call_count == 1
    
    def test_condition_with_exact_call_count(self, mock_emulator):
        """Test condition with exact call count bounds."""
        cond = PatchCondition(min_calls=5, max_calls=5)
        
        assert cond.check(mock_emulator, 5) is True
        assert cond.check(mock_emulator, 4) is False
        assert cond.check(mock_emulator, 6) is False
