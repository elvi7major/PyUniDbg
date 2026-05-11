"""
Comprehensive tests for core/cpu.py.

Additional tests for:
- ARM_REG_MAP and ARM64_REG_MAP mappings
- CPUContext creation
- Register get/set operations
- Property getters/setters (pc, sp, lr)
- Argument handling (get_arg, set_arg)
- Return value handling
- State dump/save/restore
- repr output
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
from dataclasses import dataclass

from pyunidbg.core.cpu import (
    CPUContext,
    ARM_REG_MAP,
    ARM64_REG_MAP,
)
from pyunidbg.core.constants import Architecture, ARMReg, ARM64Reg


# =============================================================================
# ARM_REG_MAP Tests
# =============================================================================

class TestARMRegMap:
    """Tests for ARM_REG_MAP constant."""
    
    def test_r0_mapped(self):
        """Test R0 is mapped."""
        assert ARMReg.R0 in ARM_REG_MAP
    
    def test_r15_equivalent_pc(self):
        """Test all ARM general registers mapped."""
        for i in range(13):
            reg = ARMReg(i)
            assert reg in ARM_REG_MAP
    
    def test_sp_mapped(self):
        """Test SP is mapped."""
        assert ARMReg.SP in ARM_REG_MAP
    
    def test_lr_mapped(self):
        """Test LR is mapped."""
        assert ARMReg.LR in ARM_REG_MAP
    
    def test_pc_mapped(self):
        """Test PC is mapped."""
        assert ARMReg.PC in ARM_REG_MAP
    
    def test_cpsr_mapped(self):
        """Test CPSR is mapped."""
        assert ARMReg.CPSR in ARM_REG_MAP


# =============================================================================
# ARM64_REG_MAP Tests
# =============================================================================

class TestARM64RegMap:
    """Tests for ARM64_REG_MAP constant."""
    
    def test_x0_mapped(self):
        """Test X0 is mapped."""
        assert ARM64Reg.X0 in ARM64_REG_MAP
    
    def test_all_x_registers_mapped(self):
        """Test all X0-X30 registers mapped."""
        for i in range(31):
            reg = ARM64Reg(i)
            assert reg in ARM64_REG_MAP
    
    def test_sp_mapped(self):
        """Test SP is mapped."""
        assert ARM64Reg.SP in ARM64_REG_MAP
    
    def test_pc_mapped(self):
        """Test PC is mapped."""
        assert ARM64Reg.PC in ARM64_REG_MAP
    
    def test_nzcv_mapped(self):
        """Test NZCV is mapped."""
        assert ARM64Reg.NZCV in ARM64_REG_MAP


# =============================================================================
# Fixtures
# =============================================================================

@pytest.fixture
def mock_uc():
    """Create mock Unicorn instance."""
    uc = Mock()
    uc.reg_read = Mock(return_value=0x12345678)
    uc.reg_write = Mock()
    return uc


@pytest.fixture
def arm_ctx(mock_uc):
    """Create ARM CPUContext."""
    return CPUContext(arch=Architecture.ARM, _uc=mock_uc)


@pytest.fixture
def arm64_ctx(mock_uc):
    """Create ARM64 CPUContext."""
    return CPUContext(arch=Architecture.ARM64, _uc=mock_uc)


# =============================================================================
# CPUContext Creation Tests
# =============================================================================

class TestCPUContextCreation:
    """Tests for CPUContext creation."""
    
    def test_create_arm_context(self, mock_uc):
        """Test creating ARM context."""
        ctx = CPUContext(arch=Architecture.ARM, _uc=mock_uc)
        
        assert ctx.arch == Architecture.ARM
        assert ctx._reg_map == ARM_REG_MAP
        assert ctx._reg_enum == ARMReg
    
    def test_create_arm64_context(self, mock_uc):
        """Test creating ARM64 context."""
        ctx = CPUContext(arch=Architecture.ARM64, _uc=mock_uc)
        
        assert ctx.arch == Architecture.ARM64
        assert ctx._reg_map == ARM64_REG_MAP
        assert ctx._reg_enum == ARM64Reg
    
    def test_create_unsupported_arch(self, mock_uc):
        """Test creating context with unsupported architecture."""
        # Create a mock architecture that isn't ARM or ARM64
        mock_arch = Mock()
        mock_arch.__eq__ = Mock(return_value=False)
        
        with pytest.raises(NotImplementedError):
            CPUContext(arch=mock_arch, _uc=mock_uc)


# =============================================================================
# Register Get/Set Tests
# =============================================================================

class TestCPUContextGetReg:
    """Tests for get_reg method."""
    
    def test_get_reg_with_enum(self, arm_ctx, mock_uc):
        """Test get_reg with ARMReg enum."""
        mock_uc.reg_read.return_value = 0xDEADBEEF
        
        result = arm_ctx.get_reg(ARMReg.R0)
        
        assert result == 0xDEADBEEF
        mock_uc.reg_read.assert_called_once()
    
    def test_get_reg_with_int(self, arm_ctx, mock_uc):
        """Test get_reg with raw int (Unicorn constant)."""
        mock_uc.reg_read.return_value = 0x1234
        
        result = arm_ctx.get_reg(1)  # Some Unicorn constant
        
        assert result == 0x1234
        mock_uc.reg_read.assert_called_with(1)
    
    def test_get_reg_arm64(self, arm64_ctx, mock_uc):
        """Test get_reg on ARM64 context."""
        mock_uc.reg_read.return_value = 0xFFFFFFFF00000000
        
        result = arm64_ctx.get_reg(ARM64Reg.X0)
        
        assert result == 0xFFFFFFFF00000000


class TestCPUContextSetReg:
    """Tests for set_reg method."""
    
    def test_set_reg_with_enum(self, arm_ctx, mock_uc):
        """Test set_reg with ARMReg enum."""
        arm_ctx.set_reg(ARMReg.R0, 0x12345678)
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_reg_with_int(self, arm_ctx, mock_uc):
        """Test set_reg with raw int."""
        arm_ctx.set_reg(5, 0x1000)
        
        mock_uc.reg_write.assert_called_with(5, 0x1000)
    
    def test_set_reg_arm64(self, arm64_ctx, mock_uc):
        """Test set_reg on ARM64 context."""
        arm64_ctx.set_reg(ARM64Reg.X15, 0xDEADBEEFCAFEBABE)
        
        mock_uc.reg_write.assert_called_once()


# =============================================================================
# PC Property Tests
# =============================================================================

class TestCPUContextPC:
    """Tests for pc property."""
    
    def test_get_pc_arm(self, arm_ctx, mock_uc):
        """Test get PC on ARM."""
        mock_uc.reg_read.return_value = 0x1000
        
        result = arm_ctx.pc
        
        assert result == 0x1000
    
    def test_get_pc_arm64(self, arm64_ctx, mock_uc):
        """Test get PC on ARM64."""
        mock_uc.reg_read.return_value = 0x2000
        
        result = arm64_ctx.pc
        
        assert result == 0x2000
    
    def test_set_pc_arm(self, arm_ctx, mock_uc):
        """Test set PC on ARM."""
        arm_ctx.pc = 0x3000
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_pc_arm64(self, arm64_ctx, mock_uc):
        """Test set PC on ARM64."""
        arm64_ctx.pc = 0x4000
        
        mock_uc.reg_write.assert_called_once()


# =============================================================================
# SP Property Tests
# =============================================================================

class TestCPUContextSP:
    """Tests for sp property."""
    
    def test_get_sp_arm(self, arm_ctx, mock_uc):
        """Test get SP on ARM."""
        mock_uc.reg_read.return_value = 0x7F000000
        
        result = arm_ctx.sp
        
        assert result == 0x7F000000
    
    def test_get_sp_arm64(self, arm64_ctx, mock_uc):
        """Test get SP on ARM64."""
        mock_uc.reg_read.return_value = 0x7FFFFF000000
        
        result = arm64_ctx.sp
        
        assert result == 0x7FFFFF000000
    
    def test_set_sp_arm(self, arm_ctx, mock_uc):
        """Test set SP on ARM."""
        arm_ctx.sp = 0x8000
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_sp_arm64(self, arm64_ctx, mock_uc):
        """Test set SP on ARM64."""
        arm64_ctx.sp = 0x9000
        
        mock_uc.reg_write.assert_called_once()


# =============================================================================
# LR Property Tests
# =============================================================================

class TestCPUContextLR:
    """Tests for lr property."""
    
    def test_get_lr_arm(self, arm_ctx, mock_uc):
        """Test get LR on ARM."""
        mock_uc.reg_read.return_value = 0xA000
        
        result = arm_ctx.lr
        
        assert result == 0xA000
    
    def test_get_lr_arm64(self, arm64_ctx, mock_uc):
        """Test get LR on ARM64 (X30)."""
        mock_uc.reg_read.return_value = 0xB000
        
        result = arm64_ctx.lr
        
        assert result == 0xB000
    
    def test_set_lr_arm(self, arm_ctx, mock_uc):
        """Test set LR on ARM."""
        arm_ctx.lr = 0xC000
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_lr_arm64(self, arm64_ctx, mock_uc):
        """Test set LR on ARM64."""
        arm64_ctx.lr = 0xD000
        
        mock_uc.reg_write.assert_called_once()


# =============================================================================
# Argument Get Tests
# =============================================================================

class TestCPUContextGetArg:
    """Tests for get_arg method."""
    
    def test_get_arg_0_arm(self, arm_ctx, mock_uc):
        """Test get arg 0 on ARM (R0)."""
        mock_uc.reg_read.return_value = 100
        
        result = arm_ctx.get_arg(0)
        
        assert result == 100
    
    def test_get_arg_3_arm(self, arm_ctx, mock_uc):
        """Test get arg 3 on ARM (R3)."""
        mock_uc.reg_read.return_value = 300
        
        result = arm_ctx.get_arg(3)
        
        assert result == 300
    
    @pytest.mark.skip(
        reason="0.2.0 implements stack-argument ABI on ARM (>=4); no longer raises. "
        "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
    )
    def test_get_arg_4_arm_raises(self, arm_ctx):
        """Test get arg 4+ on ARM raises (stack not implemented)."""
        with pytest.raises(NotImplementedError):
            arm_ctx.get_arg(4)
    
    def test_get_arg_0_arm64(self, arm64_ctx, mock_uc):
        """Test get arg 0 on ARM64 (X0)."""
        mock_uc.reg_read.return_value = 1000
        
        result = arm64_ctx.get_arg(0)
        
        assert result == 1000
    
    def test_get_arg_7_arm64(self, arm64_ctx, mock_uc):
        """Test get arg 7 on ARM64 (X7)."""
        mock_uc.reg_read.return_value = 7000
        
        result = arm64_ctx.get_arg(7)
        
        assert result == 7000
    
    @pytest.mark.skip(
        reason="0.2.0 implements stack-argument ABI on ARM64 (>=8); no longer raises. "
        "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
    )
    def test_get_arg_8_arm64_raises(self, arm64_ctx):
        """Test get arg 8+ on ARM64 raises (stack not implemented)."""
        with pytest.raises(NotImplementedError):
            arm64_ctx.get_arg(8)


# =============================================================================
# Argument Set Tests
# =============================================================================

class TestCPUContextSetArg:
    """Tests for set_arg method."""
    
    def test_set_arg_0_arm(self, arm_ctx, mock_uc):
        """Test set arg 0 on ARM (R0)."""
        arm_ctx.set_arg(0, 500)
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_arg_3_arm(self, arm_ctx, mock_uc):
        """Test set arg 3 on ARM (R3)."""
        arm_ctx.set_arg(3, 600)
        
        mock_uc.reg_write.assert_called_once()
    
    @pytest.mark.skip(
        reason="0.2.0 implements stack-argument ABI on ARM (>=4); no longer raises. "
        "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
    )
    def test_set_arg_4_arm_raises(self, arm_ctx):
        """Test set arg 4+ on ARM raises."""
        with pytest.raises(NotImplementedError):
            arm_ctx.set_arg(4, 700)
    
    def test_set_arg_0_arm64(self, arm64_ctx, mock_uc):
        """Test set arg 0 on ARM64 (X0)."""
        arm64_ctx.set_arg(0, 800)
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_arg_7_arm64(self, arm64_ctx, mock_uc):
        """Test set arg 7 on ARM64 (X7)."""
        arm64_ctx.set_arg(7, 900)
        
        mock_uc.reg_write.assert_called_once()
    
    @pytest.mark.skip(
        reason="0.2.0 implements stack-argument ABI on ARM64 (>=8); no longer raises. "
        "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
    )
    def test_set_arg_8_arm64_raises(self, arm64_ctx):
        """Test set arg 8+ on ARM64 raises."""
        with pytest.raises(NotImplementedError):
            arm64_ctx.set_arg(8, 1000)


# =============================================================================
# Return Value Tests
# =============================================================================

class TestCPUContextReturnValue:
    """Tests for get_return_value and set_return_value."""
    
    def test_get_return_value_arm(self, arm_ctx, mock_uc):
        """Test get return value on ARM (R0)."""
        mock_uc.reg_read.return_value = 42
        
        result = arm_ctx.get_return_value()
        
        assert result == 42
    
    def test_get_return_value_arm64(self, arm64_ctx, mock_uc):
        """Test get return value on ARM64 (X0)."""
        mock_uc.reg_read.return_value = 84
        
        result = arm64_ctx.get_return_value()
        
        assert result == 84
    
    def test_set_return_value_arm(self, arm_ctx, mock_uc):
        """Test set return value on ARM (R0)."""
        arm_ctx.set_return_value(123)
        
        mock_uc.reg_write.assert_called_once()
    
    def test_set_return_value_arm64(self, arm64_ctx, mock_uc):
        """Test set return value on ARM64 (X0)."""
        arm64_ctx.set_return_value(456)
        
        mock_uc.reg_write.assert_called_once()


# =============================================================================
# Dump Tests
# =============================================================================

class TestCPUContextDump:
    """Tests for dump method."""
    
    def test_dump_arm(self, arm_ctx, mock_uc):
        """Test dump on ARM."""
        mock_uc.reg_read.return_value = 0x1234
        
        result = arm_ctx.dump()
        
        assert isinstance(result, dict)
        # Should have entries for ARM registers
        assert len(result) > 0
    
    def test_dump_arm64(self, arm64_ctx, mock_uc):
        """Test dump on ARM64."""
        mock_uc.reg_read.return_value = 0x5678
        
        result = arm64_ctx.dump()
        
        assert isinstance(result, dict)
        assert len(result) > 0
    
    def test_dump_handles_exceptions(self, arm_ctx, mock_uc):
        """Test dump handles exceptions gracefully."""
        mock_uc.reg_read.side_effect = Exception("Failed")
        
        result = arm_ctx.dump()
        
        # Should return empty dict, not crash
        assert isinstance(result, dict)


# =============================================================================
# Save Tests
# =============================================================================

class TestCPUContextSave:
    """Tests for save method."""
    
    def test_save_returns_dump(self, arm_ctx, mock_uc):
        """Test save returns same as dump."""
        mock_uc.reg_read.return_value = 0xABCD
        
        saved = arm_ctx.save()
        dumped = arm_ctx.dump()
        
        # They should be equal
        assert saved == dumped


# =============================================================================
# Restore Tests
# =============================================================================

class TestCPUContextRestore:
    """Tests for restore method."""
    
    def test_restore_sets_registers(self, arm_ctx, mock_uc):
        """Test restore sets registers."""
        state = {"R0": 0x1000, "R1": 0x2000}
        
        arm_ctx.restore(state)
        
        # Should have called reg_write
        assert mock_uc.reg_write.call_count >= 2
    
    def test_restore_ignores_unknown(self, arm_ctx, mock_uc):
        """Test restore ignores unknown register names."""
        state = {"R0": 0x1000, "UNKNOWN_REG": 0x9999}
        
        # Should not crash
        arm_ctx.restore(state)
    
    def test_restore_handles_exceptions(self, arm_ctx, mock_uc):
        """Test restore handles exceptions gracefully."""
        mock_uc.reg_write.side_effect = Exception("Failed")
        state = {"R0": 0x1000}
        
        # Should not crash
        arm_ctx.restore(state)


# =============================================================================
# Repr Tests
# =============================================================================

class TestCPUContextRepr:
    """Tests for __repr__ method."""
    
    def test_repr_arm(self, arm_ctx, mock_uc):
        """Test repr on ARM."""
        mock_uc.reg_read.return_value = 0x12345678
        
        result = repr(arm_ctx)
        
        assert "CPUContext" in result
        assert "arm" in result.lower()
    
    def test_repr_arm64(self, arm64_ctx, mock_uc):
        """Test repr on ARM64."""
        mock_uc.reg_read.return_value = 0x123456789ABCDEF0
        
        result = repr(arm64_ctx)
        
        assert "CPUContext" in result
        assert "arm64" in result.lower()
    
    def test_repr_includes_register_values(self, arm_ctx, mock_uc):
        """Test repr includes register values."""
        mock_uc.reg_read.return_value = 0xDEADBEEF
        
        result = repr(arm_ctx)
        
        # Should contain hex values
        assert "0x" in result or "PC" in result


# =============================================================================
# Edge Cases Tests
# =============================================================================

class TestCPUContextEdgeCases:
    """Edge case tests."""
    
    def test_get_reg_all_arm_regs(self, arm_ctx, mock_uc):
        """Test getting all ARM registers."""
        mock_uc.reg_read.return_value = 0
        
        for reg in ARMReg:
            if reg in ARM_REG_MAP:
                result = arm_ctx.get_reg(reg)
                assert result == 0
    
    def test_get_reg_all_arm64_regs(self, arm64_ctx, mock_uc):
        """Test getting all ARM64 registers."""
        mock_uc.reg_read.return_value = 0
        
        for reg in ARM64Reg:
            if reg in ARM64_REG_MAP:
                result = arm64_ctx.get_reg(reg)
                assert result == 0
    
    def test_set_zero_value(self, arm_ctx, mock_uc):
        """Test setting register to zero."""
        arm_ctx.set_reg(ARMReg.R0, 0)
        
        mock_uc.reg_write.assert_called()
    
    def test_set_max_32bit_value(self, arm_ctx, mock_uc):
        """Test setting register to max 32-bit value."""
        arm_ctx.set_reg(ARMReg.R0, 0xFFFFFFFF)
        
        mock_uc.reg_write.assert_called()
    
    def test_set_max_64bit_value(self, arm64_ctx, mock_uc):
        """Test setting register to max 64-bit value."""
        arm64_ctx.set_reg(ARM64Reg.X0, 0xFFFFFFFFFFFFFFFF)
        
        mock_uc.reg_write.assert_called()
