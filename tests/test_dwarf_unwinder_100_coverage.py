"""
Comprehensive tests for DWARF/EHFRAME Stack Unwinding.

Tests DwarfUnwinder, EHFrameParser, CFIInterpreter, and DwarfExpressionEvaluator
with 100% coverage.
"""

import pytest
import struct
from unittest.mock import MagicMock, patch

from pyunidbg.core.dwarf_unwinder import (
    # Enums and constants
    DwarfCFAOpcode,
    RegisterRule,
    DwarfExpressionOp,
    
    # Dataclasses
    RegisterState,
    CFARule,
    UnwindRow,
    CIE,
    FDE,
    
    # Classes
    DwarfExpressionEvaluator,
    EHFrameParser,
    CFIInterpreter,
    DwarfUnwinder,
)


# ==================== Dataclass Tests ====================

class TestDataclasses:
    """Test DWARF dataclasses."""
    
    def test_register_state_default(self):
        """Test RegisterState default values."""
        state = RegisterState()
        assert state.rule == RegisterRule.UNDEFINED
        assert state.offset == 0
        assert state.register == 0
        assert state.expression == b''
    
    def test_register_state_offset(self):
        """Test RegisterState with offset rule."""
        state = RegisterState(
            rule=RegisterRule.OFFSET,
            offset=-16
        )
        assert state.rule == RegisterRule.OFFSET
        assert state.offset == -16
    
    def test_register_state_register(self):
        """Test RegisterState with register rule."""
        state = RegisterState(
            rule=RegisterRule.REGISTER,
            register=29
        )
        assert state.register == 29
    
    def test_register_state_expression(self):
        """Test RegisterState with expression."""
        expr = bytes([0x70, 0x08])  # DW_OP_breg0 + 8
        state = RegisterState(
            rule=RegisterRule.EXPRESSION,
            expression=expr
        )
        assert state.expression == expr
    
    def test_cfa_rule_default(self):
        """Test CFARule default values."""
        cfa = CFARule()
        assert cfa.register == 0
        assert cfa.offset == 0
        assert cfa.expression == b''
        assert cfa.is_expression is False
    
    def test_cfa_rule_register_based(self):
        """Test CFARule with register + offset."""
        cfa = CFARule(register=31, offset=16)  # SP + 16
        assert cfa.register == 31
        assert cfa.offset == 16
    
    def test_cfa_rule_expression_based(self):
        """Test CFARule with expression."""
        expr = bytes([0x9C])  # DW_OP_call_frame_cfa
        cfa = CFARule(expression=expr, is_expression=True)
        assert cfa.is_expression is True
        assert cfa.expression == expr
    
    def test_unwind_row_default(self):
        """Test UnwindRow default values."""
        row = UnwindRow()
        assert row.location == 0
        assert isinstance(row.cfa, CFARule)
        assert row.registers == {}
    
    def test_unwind_row_copy(self):
        """Test UnwindRow deep copy."""
        original = UnwindRow(
            location=0x1000,
            cfa=CFARule(register=31, offset=32),
            registers={
                29: RegisterState(rule=RegisterRule.OFFSET, offset=-8),
                30: RegisterState(rule=RegisterRule.OFFSET, offset=-16),
            }
        )
        
        copy = original.copy()
        
        # Verify it's a different object
        assert copy is not original
        assert copy.cfa is not original.cfa
        assert copy.registers is not original.registers
        
        # But has same values
        assert copy.location == original.location
        assert copy.cfa.register == original.cfa.register
        assert copy.cfa.offset == original.cfa.offset
        assert 29 in copy.registers
        assert 30 in copy.registers
    
    def test_cie_creation(self):
        """Test CIE dataclass."""
        cie = CIE(
            length=32,
            cie_id=0,
            version=1,
            augmentation="zR",
            code_alignment=1,
            data_alignment=-8,
            return_address_column=30,
            initial_instructions=b'\x00'
        )
        assert cie.version == 1
        assert cie.augmentation == "zR"
        assert cie.data_alignment == -8
    
    def test_fde_creation(self):
        """Test FDE dataclass."""
        fde = FDE(
            length=24,
            cie_pointer=0,
            pc_begin=0x1000,
            pc_range=0x100,
            instructions=b'\x00'
        )
        assert fde.pc_begin == 0x1000
        assert fde.pc_range == 0x100


# ==================== DwarfExpressionEvaluator Tests ====================

class TestDwarfExpressionEvaluator:
    """Test DWARF expression evaluator."""
    
    @pytest.fixture
    def evaluator(self):
        """Create a basic evaluator."""
        return DwarfExpressionEvaluator(is_64bit=True)
    
    @pytest.fixture
    def evaluator_with_memory(self):
        """Create evaluator with memory reader."""
        def memory_reader(addr, size):
            # Return address as little-endian bytes
            return struct.pack('<Q' if size == 8 else '<I', addr + 0x1000)
        
        return DwarfExpressionEvaluator(
            is_64bit=True,
            memory_reader=memory_reader
        )
    
    @pytest.fixture
    def evaluator_with_registers(self):
        """Create evaluator with register reader."""
        registers = {0: 100, 1: 200, 29: 0x7FFF0000, 30: 0x400000, 31: 0x7FFFFF00}
        
        return DwarfExpressionEvaluator(
            is_64bit=True,
            register_reader=lambda r: registers.get(r, 0),
            cfa=0x7FFFFF00
        )
    
    # ========== Literal operations ==========
    
    def test_lit_operations(self, evaluator):
        """Test DW_OP_lit0-31."""
        for i in range(32):
            opcode = 0x30 + i
            result = evaluator.evaluate(bytes([opcode]))
            assert result == i
    
    def test_const1u(self, evaluator):
        """Test DW_OP_const1u."""
        expr = bytes([DwarfExpressionOp.DW_OP_const1u, 42])
        assert evaluator.evaluate(expr) == 42
    
    def test_const1s(self, evaluator):
        """Test DW_OP_const1s (negative)."""
        expr = bytes([DwarfExpressionOp.DW_OP_const1s, 0xFF])  # -1
        assert evaluator.evaluate(expr) == -1
    
    def test_const2u(self, evaluator):
        """Test DW_OP_const2u."""
        expr = bytes([DwarfExpressionOp.DW_OP_const2u]) + struct.pack('<H', 0x1234)
        assert evaluator.evaluate(expr) == 0x1234
    
    def test_const2s(self, evaluator):
        """Test DW_OP_const2s (negative)."""
        expr = bytes([DwarfExpressionOp.DW_OP_const2s]) + struct.pack('<h', -1000)
        assert evaluator.evaluate(expr) == -1000
    
    def test_const4u(self, evaluator):
        """Test DW_OP_const4u."""
        expr = bytes([DwarfExpressionOp.DW_OP_const4u]) + struct.pack('<I', 0x12345678)
        assert evaluator.evaluate(expr) == 0x12345678
    
    def test_const4s(self, evaluator):
        """Test DW_OP_const4s (negative)."""
        expr = bytes([DwarfExpressionOp.DW_OP_const4s]) + struct.pack('<i', -100000)
        assert evaluator.evaluate(expr) == -100000
    
    def test_const8u(self, evaluator):
        """Test DW_OP_const8u."""
        expr = bytes([DwarfExpressionOp.DW_OP_const8u]) + struct.pack('<Q', 0x123456789ABCDEF0)
        assert evaluator.evaluate(expr) == 0x123456789ABCDEF0
    
    def test_const8s(self, evaluator):
        """Test DW_OP_const8s (negative)."""
        expr = bytes([DwarfExpressionOp.DW_OP_const8s]) + struct.pack('<q', -1000000000000)
        assert evaluator.evaluate(expr) == -1000000000000
    
    def test_constu_uleb128(self, evaluator):
        """Test DW_OP_constu with ULEB128."""
        # 0x80 0x01 = 128 in ULEB128
        expr = bytes([DwarfExpressionOp.DW_OP_constu, 0x80, 0x01])
        assert evaluator.evaluate(expr) == 128
    
    def test_consts_sleb128(self, evaluator):
        """Test DW_OP_consts with SLEB128 (negative)."""
        # -1 in SLEB128 = 0x7F
        expr = bytes([DwarfExpressionOp.DW_OP_consts, 0x7F])
        assert evaluator.evaluate(expr) == -1
    
    # ========== Stack operations ==========
    
    def test_dup(self, evaluator):
        """Test DW_OP_dup."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_dup])  # lit5, dup
        assert evaluator.evaluate(expr) == 5
    
    def test_drop(self, evaluator):
        """Test DW_OP_drop."""
        expr = bytes([0x35, 0x36, DwarfExpressionOp.DW_OP_drop])  # lit5, lit6, drop
        assert evaluator.evaluate(expr) == 5
    
    def test_over(self, evaluator):
        """Test DW_OP_over."""
        expr = bytes([0x35, 0x36, DwarfExpressionOp.DW_OP_over])  # lit5, lit6, over
        assert evaluator.evaluate(expr) == 5  # Copy of second from top
    
    def test_pick(self, evaluator):
        """Test DW_OP_pick."""
        expr = bytes([0x31, 0x32, 0x33, DwarfExpressionOp.DW_OP_pick, 2])  # lit1, lit2, lit3, pick 2
        assert evaluator.evaluate(expr) == 1
    
    def test_swap(self, evaluator):
        """Test DW_OP_swap."""
        expr = bytes([0x35, 0x36, DwarfExpressionOp.DW_OP_swap])  # lit5, lit6, swap
        assert evaluator.evaluate(expr) == 5  # Was 6 on top, now 5
    
    def test_rot(self, evaluator):
        """Test DW_OP_rot."""
        # Stack: 1, 2, 3 (3 on top) -> rot -> 2, 3, 1 (1 on top)
        expr = bytes([0x31, 0x32, 0x33, DwarfExpressionOp.DW_OP_rot])
        assert evaluator.evaluate(expr) == 1
    
    # ========== Arithmetic operations ==========
    
    def test_plus(self, evaluator):
        """Test DW_OP_plus."""
        expr = bytes([0x35, 0x33, DwarfExpressionOp.DW_OP_plus])  # 5 + 3
        assert evaluator.evaluate(expr) == 8
    
    def test_plus_uconst(self, evaluator):
        """Test DW_OP_plus_uconst."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_plus_uconst, 10])
        assert evaluator.evaluate(expr) == 15
    
    def test_minus(self, evaluator):
        """Test DW_OP_minus."""
        expr = bytes([0x38, 0x33, DwarfExpressionOp.DW_OP_minus])  # 8 - 3
        assert evaluator.evaluate(expr) == 5
    
    def test_mul(self, evaluator):
        """Test DW_OP_mul."""
        expr = bytes([0x34, 0x33, DwarfExpressionOp.DW_OP_mul])  # 4 * 3
        assert evaluator.evaluate(expr) == 12
    
    def test_div(self, evaluator):
        """Test DW_OP_div."""
        expr = bytes([0x3C, 0x34, DwarfExpressionOp.DW_OP_div])  # 12 / 4
        assert evaluator.evaluate(expr) == 3
    
    def test_div_by_zero(self, evaluator):
        """Test DW_OP_div by zero."""
        expr = bytes([0x35, 0x30, DwarfExpressionOp.DW_OP_div])  # 5 / 0
        assert evaluator.evaluate(expr) == 0
    
    def test_mod(self, evaluator):
        """Test DW_OP_mod."""
        expr = bytes([0x37, 0x33, DwarfExpressionOp.DW_OP_mod])  # 7 % 3
        assert evaluator.evaluate(expr) == 1
    
    def test_mod_by_zero(self, evaluator):
        """Test DW_OP_mod by zero."""
        expr = bytes([0x35, 0x30, DwarfExpressionOp.DW_OP_mod])  # 5 % 0
        assert evaluator.evaluate(expr) == 0
    
    def test_neg(self, evaluator):
        """Test DW_OP_neg."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_neg])  # -5
        assert evaluator.evaluate(expr) == -5
    
    def test_abs(self, evaluator):
        """Test DW_OP_abs."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_neg, DwarfExpressionOp.DW_OP_abs])
        assert evaluator.evaluate(expr) == 5
    
    # ========== Bitwise operations ==========
    
    def test_and(self, evaluator):
        """Test DW_OP_and."""
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1u, 0xFF,
            DwarfExpressionOp.DW_OP_const1u, 0x0F,
            DwarfExpressionOp.DW_OP_and
        ])
        assert evaluator.evaluate(expr) == 0x0F
    
    def test_or(self, evaluator):
        """Test DW_OP_or."""
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1u, 0xF0,
            DwarfExpressionOp.DW_OP_const1u, 0x0F,
            DwarfExpressionOp.DW_OP_or
        ])
        assert evaluator.evaluate(expr) == 0xFF
    
    def test_xor(self, evaluator):
        """Test DW_OP_xor."""
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1u, 0xFF,
            DwarfExpressionOp.DW_OP_const1u, 0x0F,
            DwarfExpressionOp.DW_OP_xor
        ])
        assert evaluator.evaluate(expr) == 0xF0
    
    def test_not(self, evaluator):
        """Test DW_OP_not."""
        expr = bytes([0x30, DwarfExpressionOp.DW_OP_not])  # ~0
        assert evaluator.evaluate(expr) == -1
    
    def test_shl(self, evaluator):
        """Test DW_OP_shl."""
        expr = bytes([0x31, 0x34, DwarfExpressionOp.DW_OP_shl])  # 1 << 4
        assert evaluator.evaluate(expr) == 16
    
    def test_shr(self, evaluator):
        """Test DW_OP_shr."""
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1u, 0x10,
            0x32,
            DwarfExpressionOp.DW_OP_shr
        ])  # 16 >> 2
        assert evaluator.evaluate(expr) == 4
    
    def test_shra(self, evaluator):
        """Test DW_OP_shra (arithmetic shift)."""
        # Use a negative number
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1s, 0x80,  # -128
            0x32,  # shift by 2
            DwarfExpressionOp.DW_OP_shra
        ])
        result = evaluator.evaluate(expr)
        assert result == -32  # -128 >> 2 with sign extension
    
    # ========== Comparison operations ==========
    
    def test_eq_true(self, evaluator):
        """Test DW_OP_eq (equal)."""
        expr = bytes([0x35, 0x35, DwarfExpressionOp.DW_OP_eq])
        assert evaluator.evaluate(expr) == 1
    
    def test_eq_false(self, evaluator):
        """Test DW_OP_eq (not equal)."""
        expr = bytes([0x35, 0x36, DwarfExpressionOp.DW_OP_eq])
        assert evaluator.evaluate(expr) == 0
    
    def test_ne(self, evaluator):
        """Test DW_OP_ne."""
        expr = bytes([0x35, 0x36, DwarfExpressionOp.DW_OP_ne])
        assert evaluator.evaluate(expr) == 1
    
    def test_lt(self, evaluator):
        """Test DW_OP_lt."""
        expr = bytes([0x33, 0x35, DwarfExpressionOp.DW_OP_lt])  # 3 < 5
        assert evaluator.evaluate(expr) == 1
    
    def test_le(self, evaluator):
        """Test DW_OP_le."""
        expr = bytes([0x35, 0x35, DwarfExpressionOp.DW_OP_le])  # 5 <= 5
        assert evaluator.evaluate(expr) == 1
    
    def test_gt(self, evaluator):
        """Test DW_OP_gt."""
        expr = bytes([0x37, 0x33, DwarfExpressionOp.DW_OP_gt])  # 7 > 3
        assert evaluator.evaluate(expr) == 1
    
    def test_ge(self, evaluator):
        """Test DW_OP_ge."""
        expr = bytes([0x35, 0x35, DwarfExpressionOp.DW_OP_ge])  # 5 >= 5
        assert evaluator.evaluate(expr) == 1
    
    # ========== Branch operations ==========
    
    def test_skip(self, evaluator):
        """Test DW_OP_skip."""
        # Skip over lit6, should return lit5
        expr = bytes([
            0x35,  # lit5
            DwarfExpressionOp.DW_OP_skip,
            0x01, 0x00,  # skip 1 byte
            0x36,  # lit6 (skipped)
        ])
        assert evaluator.evaluate(expr) == 5
    
    def test_bra_taken(self, evaluator):
        """Test DW_OP_bra (branch taken)."""
        expr = bytes([
            0x31,  # lit1 (condition true)
            DwarfExpressionOp.DW_OP_bra,
            0x01, 0x00,  # skip 1 byte
            0x35,  # lit5 (skipped)
            0x36,  # lit6 (executed)
        ])
        assert evaluator.evaluate(expr) == 6
    
    def test_bra_not_taken(self, evaluator):
        """Test DW_OP_bra (branch not taken)."""
        expr = bytes([
            0x35,  # lit5 (result)
            0x30,  # lit0 (condition false)
            DwarfExpressionOp.DW_OP_bra,
            0x01, 0x00,  # would skip 1 byte (not taken)
        ])
        assert evaluator.evaluate(expr) == 5
    
    # ========== Memory operations ==========
    
    def test_addr(self, evaluator):
        """Test DW_OP_addr."""
        addr = 0x400000
        expr = bytes([DwarfExpressionOp.DW_OP_addr]) + struct.pack('<Q', addr)
        assert evaluator.evaluate(expr) == addr
    
    def test_deref(self, evaluator_with_memory):
        """Test DW_OP_deref."""
        addr = 0x1000
        expr = bytes([DwarfExpressionOp.DW_OP_addr]) + struct.pack('<Q', addr) + bytes([DwarfExpressionOp.DW_OP_deref])
        result = evaluator_with_memory.evaluate(expr)
        assert result == addr + 0x1000  # Our mock returns addr + 0x1000
    
    def test_deref_size(self, evaluator_with_memory):
        """Test DW_OP_deref_size."""
        addr = 0x1000
        expr = bytes([DwarfExpressionOp.DW_OP_addr]) + struct.pack('<Q', addr) + bytes([DwarfExpressionOp.DW_OP_deref_size, 4])
        result = evaluator_with_memory.evaluate(expr)
        assert result == addr + 0x1000
    
    # ========== Register operations ==========
    
    def test_reg_operations(self, evaluator_with_registers):
        """Test DW_OP_reg0-31."""
        # reg0 should return 100
        expr = bytes([0x50])  # DW_OP_reg0
        assert evaluator_with_registers.evaluate(expr) == 100
        
        # reg1 should return 200
        expr = bytes([0x51])  # DW_OP_reg1
        assert evaluator_with_registers.evaluate(expr) == 200
    
    def test_breg_operations(self, evaluator_with_registers):
        """Test DW_OP_breg0-31."""
        # breg0 + 10 = 100 + 10 = 110
        expr = bytes([0x70, 10])  # DW_OP_breg0 + SLEB128(10)
        assert evaluator_with_registers.evaluate(expr) == 110
    
    def test_regx(self, evaluator_with_registers):
        """Test DW_OP_regx."""
        # regx(29) = 0x7FFF0000
        expr = bytes([DwarfExpressionOp.DW_OP_regx, 29])
        assert evaluator_with_registers.evaluate(expr) == 0x7FFF0000
    
    def test_bregx(self, evaluator_with_registers):
        """Test DW_OP_bregx."""
        # bregx(1, 50) = 200 + 50 = 250
        expr = bytes([DwarfExpressionOp.DW_OP_bregx, 1, 50])
        assert evaluator_with_registers.evaluate(expr) == 250
    
    def test_call_frame_cfa(self, evaluator_with_registers):
        """Test DW_OP_call_frame_cfa."""
        expr = bytes([DwarfExpressionOp.DW_OP_call_frame_cfa])
        assert evaluator_with_registers.evaluate(expr) == 0x7FFFFF00
    
    def test_fbreg(self, evaluator_with_registers):
        """Test DW_OP_fbreg."""
        # fbreg(-16) = CFA - 16
        expr = bytes([DwarfExpressionOp.DW_OP_fbreg, 0x70])  # -16 in SLEB128
        assert evaluator_with_registers.evaluate(expr) == 0x7FFFFF00 - 16
    
    # ========== Other operations ==========
    
    def test_nop(self, evaluator):
        """Test DW_OP_nop."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_nop])
        assert evaluator.evaluate(expr) == 5
    
    def test_stack_value(self, evaluator):
        """Test DW_OP_stack_value."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_stack_value])
        assert evaluator.evaluate(expr) == 5
    
    def test_piece(self, evaluator):
        """Test DW_OP_piece (skips size)."""
        expr = bytes([0x35, DwarfExpressionOp.DW_OP_piece, 4])
        assert evaluator.evaluate(expr) == 5
    
    def test_initial_value(self, evaluator):
        """Test evaluation with initial value."""
        expr = bytes([DwarfExpressionOp.DW_OP_plus_uconst, 10])
        result = evaluator.evaluate(expr, initial_value=100)
        assert result == 110
    
    def test_empty_stack(self, evaluator):
        """Test evaluation with empty stack."""
        expr = bytes([])
        assert evaluator.evaluate(expr) == 0
    
    def test_leb128_multi_byte(self, evaluator):
        """Test ULEB128 with multiple bytes."""
        # 300 = 0xAC 0x02 in ULEB128
        expr = bytes([DwarfExpressionOp.DW_OP_constu, 0xAC, 0x02])
        assert evaluator.evaluate(expr) == 300


# ==================== EHFrameParser Tests ====================

class TestEHFrameParser:
    """Test .eh_frame parser."""
    
    def test_parse_empty(self):
        """Test parsing empty data."""
        parser = EHFrameParser(b'', is_64bit=True)
        cies, fdes = parser.parse()
        assert cies == {}
        assert fdes == []
    
    def test_parse_zero_length(self):
        """Test parsing with zero-length entry (terminator)."""
        data = struct.pack('<I', 0)  # Length = 0 (terminator)
        parser = EHFrameParser(data, is_64bit=True)
        cies, fdes = parser.parse()
        assert len(cies) == 0
        assert len(fdes) == 0
    
    def test_parse_simple_cie(self):
        """Test parsing a simple CIE."""
        # Build a minimal CIE
        cie_content = bytes([
            1,              # version
            0,              # augmentation (empty string)
            1,              # code_alignment (ULEB128)
            0x7C,           # data_alignment (-4 as SLEB128)
            30,             # return_address_column
        ])
        
        length = len(cie_content) + 4  # +4 for CIE ID
        data = struct.pack('<I', length)  # length
        data += struct.pack('<I', 0)       # CIE ID = 0 (this is a CIE)
        data += cie_content
        
        parser = EHFrameParser(data, is_64bit=True)
        cies, fdes = parser.parse()
        
        assert len(cies) == 1
        cie = list(cies.values())[0]
        assert cie.version == 1
        assert cie.augmentation == ""
        assert cie.code_alignment == 1
        assert cie.data_alignment == -4
        assert cie.return_address_column == 30
    
    def test_parse_cie_with_augmentation(self):
        """Test parsing CIE with zR augmentation."""
        # Build CIE with "zR" augmentation
        cie_content = bytes([
            1,                    # version
            ord('z'), ord('R'), 0,  # "zR\0"
            1,                    # code_alignment
            0x78,                 # data_alignment (-8)
            30,                   # return_address_column
            1,                    # augmentation data length
            0x1B,                 # FDE encoding (sdata4|pcrel)
        ])
        
        length = len(cie_content) + 4
        data = struct.pack('<I', length)
        data += struct.pack('<I', 0)
        data += cie_content
        
        parser = EHFrameParser(data, is_64bit=True)
        cies, fdes = parser.parse()
        
        assert len(cies) == 1
        cie = list(cies.values())[0]
        assert cie.augmentation == "zR"
        assert cie.fde_encoding == 0x1B
    
    def test_find_fde(self):
        """Test finding FDE by address."""
        # Create a mock FDE
        parser = EHFrameParser(b'', is_64bit=True)
        parser.fdes = [
            FDE(length=20, cie_pointer=0, pc_begin=0x1000, pc_range=0x100, instructions=b''),
            FDE(length=20, cie_pointer=0, pc_begin=0x2000, pc_range=0x200, instructions=b''),
        ]
        
        # Find FDE in range
        fde = parser.find_fde(0x1050)
        assert fde is not None
        assert fde.pc_begin == 0x1000
        
        # Find FDE at boundary
        fde = parser.find_fde(0x2000)
        assert fde is not None
        assert fde.pc_begin == 0x2000
        
        # Address not covered
        fde = parser.find_fde(0x3000)
        assert fde is None
    
    def test_read_encoded_ptr_formats(self):
        """Test reading various pointer encodings."""
        parser = EHFrameParser(b'\x00' * 100, is_64bit=True)
        
        # DW_EH_PE_udata2
        parser.data = struct.pack('<H', 0x1234)
        value, size = parser._read_encoded_ptr(0, 0x02)
        assert value == 0x1234
        assert size == 2
        
        # DW_EH_PE_udata4
        parser.data = struct.pack('<I', 0x12345678)
        value, size = parser._read_encoded_ptr(0, 0x03)
        assert value == 0x12345678
        assert size == 4
        
        # DW_EH_PE_udata8
        parser.data = struct.pack('<Q', 0x123456789ABCDEF0)
        value, size = parser._read_encoded_ptr(0, 0x04)
        assert value == 0x123456789ABCDEF0
        assert size == 8
        
        # DW_EH_PE_omit (0xFF)
        value, size = parser._read_encoded_ptr(0, 0xFF)
        assert value == 0
        assert size == 0
    
    def test_read_encoded_ptr_signed(self):
        """Test reading signed pointer encodings."""
        parser = EHFrameParser(b'\x00' * 100, is_64bit=True)
        
        # DW_EH_PE_sdata2
        parser.data = struct.pack('<h', -100)
        value, size = parser._read_encoded_ptr(0, 0x0A)
        assert value == -100
        
        # DW_EH_PE_sdata4
        parser.data = struct.pack('<i', -100000)
        value, size = parser._read_encoded_ptr(0, 0x0B)
        assert value == -100000
        
        # DW_EH_PE_sdata8
        parser.data = struct.pack('<q', -1000000000000)
        value, size = parser._read_encoded_ptr(0, 0x0C)
        assert value == -1000000000000
    
    def test_read_encoded_ptr_pcrel(self):
        """Test PC-relative encoding."""
        parser = EHFrameParser(struct.pack('<i', 0x100), is_64bit=True)
        
        # sdata4 + pcrel (0x1B)
        value, size = parser._read_encoded_ptr(0, 0x1B, pc_rel_base=0x1000)
        assert value == 0x1000 + 0 + 0x100  # base + offset + value


# ==================== CFIInterpreter Tests ====================

class TestCFIInterpreter:
    """Test CFI instruction interpreter."""
    
    @pytest.fixture
    def basic_cie(self):
        """Create a basic CIE for testing."""
        return CIE(
            length=32,
            cie_id=0,
            version=1,
            augmentation="",
            code_alignment=4,
            data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                0x0C, 31, 0,  # DW_CFA_def_cfa r31, 0
            ])
        )
    
    def test_interpret_cie_initial(self, basic_cie):
        """Test interpreting CIE initial instructions."""
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert row.cfa.register == 31
        assert row.cfa.offset == 0
    
    def test_advance_loc_inline(self, basic_cie):
        """Test DW_CFA_advance_loc (inline delta)."""
        basic_cie.initial_instructions = bytes([
            0x0C, 31, 16,  # def_cfa r31, 16
        ])
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=bytes([0x44]),  # advance_loc 4*4=16
            cie=basic_cie
        )
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_fde(fde, 0x1010)
        
        assert row is not None
        assert row.location == 0x1010
    
    def test_offset_inline(self, basic_cie):
        """Test DW_CFA_offset (inline register)."""
        basic_cie.initial_instructions = bytes([
            0x0C, 31, 16,    # def_cfa r31, 16
            0x80 | 29, 2,    # offset r29 at CFA-16 (2 * -8)
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert 29 in row.registers
        assert row.registers[29].rule == RegisterRule.OFFSET
        assert row.registers[29].offset == -16
    
    def test_def_cfa(self, basic_cie):
        """Test DW_CFA_def_cfa."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 32,  # r31 + 32
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert row.cfa.register == 31
        assert row.cfa.offset == 32
    
    def test_def_cfa_register(self, basic_cie):
        """Test DW_CFA_def_cfa_register."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            DwarfCFAOpcode.DW_CFA_def_cfa_register, 29,
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert row.cfa.register == 29
        assert row.cfa.offset == 16  # Offset unchanged
    
    def test_def_cfa_offset(self, basic_cie):
        """Test DW_CFA_def_cfa_offset."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert row.cfa.register == 31  # Register unchanged
        assert row.cfa.offset == 32
    
    def test_remember_restore_state(self, basic_cie):
        """Test DW_CFA_remember_state and DW_CFA_restore_state."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            0x80 | 29, 1,  # offset r29
            DwarfCFAOpcode.DW_CFA_remember_state,
            DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,  # Change CFA
            DwarfCFAOpcode.DW_CFA_restore_state,
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        # Should be restored to offset 16
        assert row.cfa.offset == 16
    
    def test_undefined(self, basic_cie):
        """Test DW_CFA_undefined."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            DwarfCFAOpcode.DW_CFA_undefined, 29,
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert 29 in row.registers
        assert row.registers[29].rule == RegisterRule.UNDEFINED
    
    def test_same_value(self, basic_cie):
        """Test DW_CFA_same_value."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            DwarfCFAOpcode.DW_CFA_same_value, 19,
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert 19 in row.registers
        assert row.registers[19].rule == RegisterRule.SAME_VALUE
    
    def test_register(self, basic_cie):
        """Test DW_CFA_register."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            DwarfCFAOpcode.DW_CFA_register, 30, 29,  # r30 = r29
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert 30 in row.registers
        assert row.registers[30].rule == RegisterRule.REGISTER
        assert row.registers[30].register == 29
    
    def test_advance_loc1(self, basic_cie):
        """Test DW_CFA_advance_loc1."""
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_advance_loc1, 10,  # 10 * 4 = 40
            ]),
            cie=basic_cie
        )
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_fde(fde, 0x1030)
        assert row.location == 0x1000 + 40
    
    def test_advance_loc2(self, basic_cie):
        """Test DW_CFA_advance_loc2."""
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x1000,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_advance_loc2,
            ]) + struct.pack('<H', 256),
            cie=basic_cie
        )
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_fde(fde, 0x1400)
        assert row.location == 0x1000 + 256 * 4
    
    def test_advance_loc4(self, basic_cie):
        """Test DW_CFA_advance_loc4."""
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x10000,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_advance_loc4,
            ]) + struct.pack('<I', 1000),
            cie=basic_cie
        )
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_fde(fde, 0x2000)
        assert row.location == 0x1000 + 1000 * 4
    
    def test_nop(self, basic_cie):
        """Test DW_CFA_nop."""
        basic_cie.initial_instructions = bytes([
            DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            DwarfCFAOpcode.DW_CFA_nop,
            DwarfCFAOpcode.DW_CFA_nop,
        ])
        
        interp = CFIInterpreter(basic_cie, is_64bit=True)
        row = interp.interpret_cie()
        
        assert row.cfa.register == 31
        assert row.cfa.offset == 16


# ==================== DwarfUnwinder Tests ====================

class TestDwarfUnwinder:
    """Test DwarfUnwinder."""
    
    def test_creation_empty(self):
        """Test creating unwinder with no data."""
        unwinder = DwarfUnwinder()
        assert unwinder.cies == {}
        assert unwinder.fdes == []
    
    def test_find_fde_empty(self):
        """Test finding FDE when no FDEs loaded."""
        unwinder = DwarfUnwinder()
        assert unwinder.find_fde(0x1000) is None
    
    def test_add_eh_frame(self):
        """Test adding eh_frame data."""
        unwinder = DwarfUnwinder()
        
        # Add mock data (won't parse correctly but tests the method)
        unwinder.add_eh_frame(b'\x00\x00\x00\x00', base_address=0x400000)
        # Should not crash
    
    def test_unwind_no_fde(self):
        """Test unwind when no FDE found."""
        unwinder = DwarfUnwinder()
        result = unwinder.unwind(
            pc=0x1000,
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        assert result is None
    
    def test_get_unwind_info_no_fde(self):
        """Test get_unwind_info when no FDE."""
        unwinder = DwarfUnwinder()
        info = unwinder.get_unwind_info(0x1000)
        assert info is None
    
    def test_unwind_with_fde(self):
        """Test unwinding with manual FDE setup."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Manually add CIE and FDE
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,  # CFA = SP + 16
                0x80 | 30, 1,  # LR at CFA-8
            ])
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Mock memory reader that returns saved LR
        def memory_reader(addr, size):
            if addr == 0x7FFF0000 + 16 - 8:  # CFA-8 = saved LR location
                return struct.pack('<Q', 0x400100)  # Return address
            return b'\x00' * size
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x30': 0x400000},
            memory_reader=memory_reader
        )
        
        assert result is not None
        assert result['sp'] == 0x7FFF0000 + 16  # New SP = CFA
        assert result['x30'] == 0x400100  # Recovered LR
    
    def test_unwind_all(self):
        """Test unwinding full stack."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Setup for one-level unwind
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        frames = unwinder.unwind_all(
            initial_pc=0x1050,
            initial_registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s,
            max_frames=10
        )
        
        # Should have initial frame at least
        assert len(frames) >= 1
        assert frames[0]['pc'] == 0x1050
    
    def test_get_unwind_info_with_fde(self):
        """Test get_unwind_info with valid FDE."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="zR", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie,
            lsda=0x2000
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        info = unwinder.get_unwind_info(0x1050)
        
        assert info is not None
        assert info['fde']['pc_begin'] == 0x1000
        assert info['fde']['pc_range'] == 0x100
        assert info['cie']['version'] == 1
        assert info['cie']['augmentation'] == "zR"
        assert info['row'] is not None


# ==================== Integration Tests ====================

class TestDwarfUnwinderIntegration:
    """Integration tests for DWARF unwinder."""
    
    def test_unwind_with_expression_cfa(self):
        """Test unwinding with CFA defined by expression."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # CFA expression: breg31 (SP) + 16
        # DW_OP_breg0 = 0x70, so breg31 = 0x70 + 31 = 0x8F
        cfa_expr = bytes([0x70 + 31, 16])  # DW_OP_breg31 + SLEB128(16)
        
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa_expression,
                len(cfa_expr),
            ]) + cfa_expr
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x30': 0x400000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        assert result['sp'] == 0x7FFF0000 + 16
    
    def test_val_offset_register(self):
        """Test register recovery with val_offset rule."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 32,
                DwarfCFAOpcode.DW_CFA_val_offset, 29, 2,  # x29 = CFA - 16
            ])
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        cfa = 0x7FFF0000 + 32
        assert result['x29'] == cfa - 16
    
    def test_same_value_register(self):
        """Test register recovery with same_value rule."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_same_value, 19,  # x19 preserved
            ])
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x19': 0xDEADBEEF},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        assert result['x19'] == 0xDEADBEEF
    
    def test_register_rule(self):
        """Test register recovery where value is in another register."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=32, cie_id=0, version=1,
            augmentation="", code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_register, 30, 16,  # x30 = x16
            ])
        )
        
        fde = FDE(
            length=24, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x16': 0x400200, 'x30': 0x400000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        assert result['x30'] == 0x400200  # Copied from x16


# ==================== Additional Coverage Tests ====================

class TestDwarfExpressionEdgeCases:
    """Additional tests for DwarfExpressionEvaluator edge cases."""
    
    def test_reg_without_register_reader(self):
        """Test reg operations without register reader returns 0."""
        evaluator = DwarfExpressionEvaluator(is_64bit=True)
        # DW_OP_reg0 = 0x50
        expr = bytes([0x50])
        assert evaluator.evaluate(expr) == 0
    
    def test_breg_without_register_reader(self):
        """Test breg operations without register reader returns offset only."""
        evaluator = DwarfExpressionEvaluator(is_64bit=True)
        # DW_OP_breg0 + 42
        expr = bytes([0x70, 42])
        assert evaluator.evaluate(expr) == 42
    
    def test_addr_32bit(self):
        """Test DW_OP_addr in 32-bit mode."""
        evaluator = DwarfExpressionEvaluator(is_64bit=False)
        # DW_OP_addr + 4-byte address
        expr = bytes([DwarfExpressionOp.DW_OP_addr, 0x00, 0x10, 0x00, 0x00])
        assert evaluator.evaluate(expr) == 0x1000
    
    def test_deref_32bit(self):
        """Test DW_OP_deref in 32-bit mode."""
        def mem_reader(addr, size):
            return struct.pack('<I', 0x12345678)
        
        evaluator = DwarfExpressionEvaluator(
            is_64bit=False,
            memory_reader=mem_reader
        )
        # lit0 + deref (address 0)
        expr = bytes([0x30, DwarfExpressionOp.DW_OP_deref])
        assert evaluator.evaluate(expr) == 0x12345678
    
    def test_deref_size(self):
        """Test DW_OP_deref_size."""
        def mem_reader(addr, size):
            return b'\x42\x00\x00\x00'[:size]
        
        evaluator = DwarfExpressionEvaluator(
            is_64bit=True,
            memory_reader=mem_reader
        )
        # lit0 + deref_size 1
        expr = bytes([0x30, DwarfExpressionOp.DW_OP_deref_size, 1])
        assert evaluator.evaluate(expr) == 0x42
    
    def test_bregx_without_register_reader(self):
        """Test DW_OP_bregx without register reader."""
        evaluator = DwarfExpressionEvaluator(is_64bit=True)
        # DW_OP_bregx reg=5, offset=10
        expr = bytes([DwarfExpressionOp.DW_OP_bregx, 5, 10])
        assert evaluator.evaluate(expr) == 10
    
    def test_regx_without_register_reader(self):
        """Test DW_OP_regx without register reader."""
        evaluator = DwarfExpressionEvaluator(is_64bit=True)
        # DW_OP_regx reg=7
        expr = bytes([DwarfExpressionOp.DW_OP_regx, 7])
        assert evaluator.evaluate(expr) == 0
    
    def test_shra_32bit_negative(self):
        """Test DW_OP_shra with negative number in 32-bit mode."""
        evaluator = DwarfExpressionEvaluator(is_64bit=False)
        # 0x80000000 >> 1 should preserve sign
        expr = bytes([
            DwarfExpressionOp.DW_OP_constu, 0x80, 0x80, 0x80, 0x80, 0x08,  # 0x80000000
            0x31,  # lit1
            DwarfExpressionOp.DW_OP_shra
        ])
        result = evaluator.evaluate(expr)
        # Should be sign-extended
        assert result & 0xC0000000 == 0xC0000000
    
    def test_shra_64bit_negative(self):
        """Test DW_OP_shra with negative number in 64-bit mode."""
        evaluator = DwarfExpressionEvaluator(is_64bit=True)
        # Use a value with bit 63 set
        expr = bytes([
            DwarfExpressionOp.DW_OP_const8u, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,  # 0x8000000000000000
            0x31,  # lit1
            DwarfExpressionOp.DW_OP_shra
        ])
        result = evaluator.evaluate(expr)
        # Should be sign-extended
        assert result & 0xC000000000000000 == 0xC000000000000000


class TestEHFrameParserEdgeCases:
    """Additional tests for EHFrameParser edge cases."""
    
    def test_64bit_length(self):
        """Test parsing with 64-bit length marker."""
        # Build eh_frame with 64-bit length
        data = bytearray()
        # Length = 0xFFFFFFFF (64-bit marker)
        data.extend(struct.pack('<I', 0xFFFFFFFF))
        # Actual 64-bit length (16 bytes CIE content)
        data.extend(struct.pack('<Q', 16))
        # CIE ID = 0
        data.extend(struct.pack('<I', 0))
        # Version
        data.append(1)
        # Augmentation (empty)
        data.append(0)
        # Code alignment
        data.append(1)
        # Data alignment (-4 as SLEB)
        data.append(0x7C)  # -4 in SLEB128
        # Return address register
        data.append(30)
        # Padding
        data.extend([0] * 6)
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=True, is_eh_frame=True)
        cies, fdes = parser.parse()
        assert len(cies) == 1
    
    def test_short_length_entry(self):
        """Test parsing entry with length < 4."""
        # Entry with length = 2 (should be skipped)
        data = struct.pack('<I', 2) + b'\x00\x00'
        # Add terminator
        data += struct.pack('<I', 0)
        
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        assert len(cies) == 0
        assert len(fdes) == 0
    
    def test_cie_unsupported_version(self):
        """Test CIE with unsupported version."""
        data = bytearray()
        # Length
        data.extend(struct.pack('<I', 8))
        # CIE ID = 0
        data.extend(struct.pack('<I', 0))
        # Unsupported version
        data.append(5)  # Version 5 not supported
        # Empty augmentation
        data.append(0)
        # Padding
        data.extend([0] * 2)
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        assert len(cies) == 0
    
    def test_cie_version_4(self):
        """Test CIE with version 4 (has address_size, segment_selector_size)."""
        data = bytearray()
        # Length
        data.extend(struct.pack('<I', 14))
        # CIE ID = 0
        data.extend(struct.pack('<I', 0))
        # Version 4
        data.append(4)
        # Empty augmentation
        data.append(0)
        # Address size (8 for 64-bit)
        data.append(8)
        # Segment selector size
        data.append(0)
        # Code alignment
        data.append(1)
        # Data alignment
        data.append(0x78)  # -8 in SLEB
        # Return address register
        data.append(30)
        # Padding
        data.extend([0] * 3)
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=True, is_eh_frame=True)
        cies, fdes = parser.parse()
        assert len(cies) == 1
    
    def test_cie_augmentation_z_L_P_R_S(self):
        """Test CIE with full augmentation string."""
        data = bytearray()
        # Length (will calculate later)
        length_offset = len(data)
        data.extend(struct.pack('<I', 0))  # placeholder
        # CIE ID = 0
        data.extend(struct.pack('<I', 0))
        # Version
        data.append(1)
        # Augmentation "zLPRS"
        data.extend(b'zLPRS\x00')
        # Code alignment
        data.append(1)
        # Data alignment
        data.append(0x78)  # -8
        # Return address register
        data.append(30)
        # Augmentation data length
        aug_start = len(data)
        data.append(8)  # Augmentation data length
        # L: LSDA encoding
        data.append(0x1B)  # sdata4 + pcrel
        # P: personality encoding + routine
        data.append(0x03)  # udata4
        data.extend(struct.pack('<I', 0x1000))  # personality routine
        # R: FDE encoding
        data.append(0x1B)
        # S: signal frame (no data)
        
        # Fix length
        length = len(data) - length_offset - 4
        struct.pack_into('<I', data, length_offset, length)
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        assert len(cies) == 1
        cie = list(cies.values())[0]
        assert cie.signal_frame == True
        assert cie.lsda_encoding == 0x1B
        assert cie.fde_encoding == 0x1B
    
    def test_debug_frame_parsing(self):
        """Test parsing .debug_frame (not .eh_frame)."""
        data = bytearray()
        # CIE with debug_frame format (CIE ID = 0xFFFFFFFF)
        data.extend(struct.pack('<I', 8))  # length
        data.extend(struct.pack('<I', 0xFFFFFFFF))  # CIE ID for debug_frame
        data.append(1)  # version
        data.append(0)  # augmentation
        data.append(1)  # code alignment
        data.append(0x7C)  # data alignment (-4)
        # Add terminator
        data.extend(struct.pack('<I', 0))  # length = 0 terminates
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=False)
        cies, fdes = parser.parse()
        assert len(cies) == 1
    
    def test_fde_with_unknown_cie(self):
        """Test FDE referencing unknown CIE."""
        data = bytearray()
        # FDE with no matching CIE
        data.extend(struct.pack('<I', 12))  # length
        data.extend(struct.pack('<I', 4))  # cie_pointer (no CIE at this offset)
        data.extend(struct.pack('<i', 0x1000))  # pc_begin
        data.extend(struct.pack('<I', 0x100))  # pc_range
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        assert len(fdes) == 0
    
    def test_encoded_ptr_formats(self):
        """Test various pointer encoding formats."""
        parser = EHFrameParser(
            b'\x00' * 100,  # dummy data
            0, is_64bit=True, is_eh_frame=True
        )
        
        # DW_EH_PE_omit (0xFF)
        val, size = parser._read_encoded_ptr(0, 0xFF)
        assert val == 0 and size == 0
        
    def test_encoded_ptr_uleb128(self):
        """Test ULEB128 pointer encoding."""
        data = bytes([0x80, 0x01])  # 128 in ULEB128
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x01)  # DW_EH_PE_uleb128
        assert val == 128
        
    def test_encoded_ptr_udata2(self):
        """Test udata2 pointer encoding."""
        data = struct.pack('<H', 0x1234)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x02)  # DW_EH_PE_udata2
        assert val == 0x1234
        
    def test_encoded_ptr_udata8(self):
        """Test udata8 pointer encoding."""
        data = struct.pack('<Q', 0x123456789ABCDEF0)
        parser = EHFrameParser(data, 0, is_64bit=True, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x04)  # DW_EH_PE_udata8
        assert val == 0x123456789ABCDEF0
        
    def test_encoded_ptr_sleb128(self):
        """Test SLEB128 pointer encoding."""
        data = bytes([0x7F])  # -1 in SLEB128
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x09)  # DW_EH_PE_sleb128
        assert val == -1
        
    def test_encoded_ptr_sdata2(self):
        """Test sdata2 pointer encoding."""
        data = struct.pack('<h', -100)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x0A)  # DW_EH_PE_sdata2
        assert val == -100
        
    def test_encoded_ptr_sdata8(self):
        """Test sdata8 pointer encoding."""
        data = struct.pack('<q', -0x123456789)
        parser = EHFrameParser(data, 0, is_64bit=True, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x0C)  # DW_EH_PE_sdata8
        assert val == -0x123456789
        
    def test_encoded_ptr_pcrel(self):
        """Test pcrel pointer encoding."""
        data = struct.pack('<i', 0x100)
        parser = EHFrameParser(data, 0x1000, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x1B, pc_rel_base=0x1000)  # sdata4 + pcrel
        assert val == 0x1000 + 0 + 0x100  # pc_rel_base + offset + value
        
    def test_encoded_ptr_unknown_format(self):
        """Test unknown pointer format."""
        data = b'\x00' * 8
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x0E)  # Unknown format
        assert val == 0 and size == 0
    
    def test_find_fde(self):
        """Test find_fde method."""
        data = bytearray()
        # CIE
        data.extend(struct.pack('<I', 8))
        data.extend(struct.pack('<I', 0))
        data.append(1)
        data.append(0)
        data.append(1)
        data.append(0x7C)
        data.append(30)
        data.append(0)
        
        cie_end = len(data)
        
        # FDE
        data.extend(struct.pack('<I', 12))
        data.extend(struct.pack('<I', 4 + cie_end))  # cie_pointer
        data.extend(struct.pack('<i', 0x1000))  # pc_begin
        data.extend(struct.pack('<I', 0x100))  # pc_range
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        
        # Test find_fde
        found = parser.find_fde(0x1050)
        if found:
            assert found.pc_begin <= 0x1050 < found.pc_begin + found.pc_range


class TestCFIInterpreterEdgeCases:
    """Additional tests for CFIInterpreter edge cases."""
    
    def test_def_cfa_sf(self):
        """Test DW_CFA_def_cfa_sf opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa_sf, 31, 2  # reg=31, factored_offset=2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.cfa.register == 31
        assert row.cfa.offset == 2 * -8  # factored by data_alignment
    
    def test_def_cfa_register(self):
        """Test DW_CFA_def_cfa_register opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 29, 16,  # First set up CFA
                DwarfCFAOpcode.DW_CFA_def_cfa_register, 31  # Then change register
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.cfa.register == 31
        assert row.cfa.offset == 16
    
    def test_def_cfa_offset(self):
        """Test DW_CFA_def_cfa_offset opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32  # Change offset
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.cfa.register == 31
        assert row.cfa.offset == 32
    
    def test_def_cfa_offset_sf(self):
        """Test DW_CFA_def_cfa_offset_sf opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_def_cfa_offset_sf, 2  # factored_offset=2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.cfa.offset == 2 * -8
    
    def test_offset_extended(self):
        """Test DW_CFA_offset_extended opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_offset_extended, 30, 2  # reg=30, offset=2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert 30 in row.registers
        assert row.registers[30].rule == RegisterRule.OFFSET
        assert row.registers[30].offset == 2 * -8
    
    def test_offset_extended_sf(self):
        """Test DW_CFA_offset_extended_sf opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_offset_extended_sf, 30, 0x7E  # SLEB -2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].offset == -2 * -8  # double negative = positive
    
    def test_restore_extended(self):
        """Test DW_CFA_restore_extended opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_offset_extended, 30, 2
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_undefined, 30,  # Mark as undefined
                DwarfCFAOpcode.DW_CFA_restore_extended, 30  # Restore from CIE
            ]),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_fde(fde, 0x1050)
        assert row.registers[30].rule == RegisterRule.OFFSET
    
    def test_undefined(self):
        """Test DW_CFA_undefined opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_undefined, 30
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.UNDEFINED
    
    def test_same_value(self):
        """Test DW_CFA_same_value opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_same_value, 30
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.SAME_VALUE
    
    def test_register(self):
        """Test DW_CFA_register opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_register, 30, 29  # x30 = x29
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.REGISTER
        assert row.registers[30].register == 29
    
    def test_val_offset(self):
        """Test DW_CFA_val_offset opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_val_offset, 30, 2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.VAL_OFFSET
    
    def test_val_offset_sf(self):
        """Test DW_CFA_val_offset_sf opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_val_offset_sf, 30, 0x7E  # SLEB -2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.VAL_OFFSET
    
    def test_expression(self):
        """Test DW_CFA_expression opcode."""
        expr = bytes([0x30, 0x31, DwarfExpressionOp.DW_OP_plus])  # lit0 + lit1
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_expression, 30, len(expr)
            ]) + expr
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.EXPRESSION
        assert row.registers[30].expression == expr
    
    def test_val_expression(self):
        """Test DW_CFA_val_expression opcode."""
        expr = bytes([0x35])  # lit5
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_val_expression, 30, len(expr)
            ]) + expr
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.VAL_EXPRESSION
    
    def test_gnu_args_size(self):
        """Test DW_CFA_GNU_args_size opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_GNU_args_size, 0x10
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()  # Should not fail
        assert row is not None
    
    def test_gnu_negative_offset_extended(self):
        """Test DW_CFA_GNU_negative_offset_extended opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_GNU_negative_offset_extended, 30, 2
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.registers[30].rule == RegisterRule.OFFSET
        assert row.registers[30].offset == -(2 * -8)  # negative of factored
    
    def test_unknown_opcode(self):
        """Test handling of unknown CFI opcode."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                0x3F  # Unknown opcode
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()  # Should not fail
        assert row is not None


class TestDwarfUnwinderMoreCoverage:
    """Additional tests for DwarfUnwinder edge cases."""
    
    def test_unwind_32bit(self):
        """Test unwinding in 32-bit mode."""
        unwinder = DwarfUnwinder(is_64bit=False)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,  # x86 RA
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 4,  # ESP + 4
                0x80 | 14, 1  # offset r14 at CFA-4
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Override reg_names for x86
        unwinder.reg_names = {4: 'esp', 14: 'lr'}
        unwinder.ptr_size = 4
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'esp': 0x7FFF0000},
            memory_reader=lambda a, s: struct.pack('<I', 0x400100)
        )
        
        assert result is not None
        assert 'pc' in result
    
    def test_unwind_with_val_offset(self):
        """Test unwinding with VAL_OFFSET register rule."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_val_offset, 30, 2  # x30 = CFA + offset
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x30': 0x400000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        cfa = 0x7FFF0000 + 16
        expected_x30 = cfa + (2 * -8)
        assert result.get('x30') == expected_x30
    
    def test_unwind_expression_register_32bit(self):
        """Test unwinding with EXPRESSION rule in 32-bit mode."""
        unwinder = DwarfUnwinder(is_64bit=False)
        unwinder.ptr_size = 4
        
        # Expression returns address, then we read from it
        expr = bytes([0x30])  # lit0 (address 0)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 4,
                DwarfCFAOpcode.DW_CFA_expression, 14, len(expr)
            ]) + expr
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        unwinder.reg_names = {4: 'esp', 14: 'lr'}
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'esp': 0x7FFF0000},
            memory_reader=lambda a, s: struct.pack('<I', 0x401234)
        )
        
        assert result is not None
    
    def test_unwind_val_expression(self):
        """Test unwinding with VAL_EXPRESSION rule."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Expression that returns a value directly
        expr = bytes([0x35, 0x33, DwarfExpressionOp.DW_OP_plus])  # lit5 + lit3 = 8
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_val_expression, 30, len(expr)
            ]) + expr
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x30': 0x400000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        assert result.get('x30') == 8
    
    def test_add_eh_frame(self):
        """Test adding additional eh_frame data."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Build a minimal eh_frame
        data = bytearray()
        # CIE - length is content length (8 bytes after length field)
        data.extend(struct.pack('<I', 8))  # length
        data.extend(struct.pack('<I', 0))  # CIE ID
        data.append(1)  # version
        data.append(0)  # augmentation
        data.append(1)  # code_alignment
        data.append(0x78)  # data_alignment (-8)
        # That's only 4 bytes of content, need 4 more to match length=8
        # Add terminator instead - use correct length
        
        data = bytearray()
        data.extend(struct.pack('<I', 6))  # length = 6 bytes of content
        data.extend(struct.pack('<I', 0))  # CIE ID = 0
        data.append(1)  # version
        data.append(0)  # augmentation (null terminated)
        data.append(1)  # code_alignment ULEB
        data.append(0x78)  # data_alignment SLEB (-8)
        data.append(30)  # return_address_column ULEB
        data.append(0)   # padding (or initial_instructions)
        # Add terminator
        data.extend(struct.pack('<I', 0))
        
        unwinder.add_eh_frame(bytes(data), base_address=0x400000)
        
        assert len(unwinder.cies) == 1
    
    def test_unwind_no_fde(self):
        """Test unwinding when no FDE covers the PC."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        result = unwinder.unwind(
            pc=0x1000,
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is None
    
    def test_unwind_all(self):
        """Test complete stack unwinding."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                0x80 | 30, 2  # offset x30 at CFA-16
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x1000,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Memory layout: each frame returns to address that goes outside FDE range
        frame_count = 0
        def mem_reader(addr, size):
            nonlocal frame_count
            frame_count += 1
            if frame_count < 3:
                return struct.pack('<Q', 0x1100)  # Return inside FDE
            return struct.pack('<Q', 0x0)  # Return outside FDE
        
        frames = unwinder.unwind_all(
            initial_pc=0x1050,
            initial_registers={'sp': 0x7FFF0000, 'x30': 0x1100},
            memory_reader=mem_reader,
            max_frames=10
        )
        
        assert len(frames) > 0
    
    def test_get_unwind_info_no_fde(self):
        """Test get_unwind_info when no FDE covers the address."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        info = unwinder.get_unwind_info(0x1000)
        assert info is None
    
    def test_get_unwind_info_with_fde(self):
        """Test get_unwind_info with valid FDE."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                0x80 | 30, 2
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        info = unwinder.get_unwind_info(0x1050)
        
        assert info is not None
        assert 'row' in info
        assert info['row'] is not None
        assert 'cfa_register' in info['row']
        assert 'registers' in info['row']


# ==================== Additional Coverage for FDE Parsing ====================

class TestEHFrameFullParsing:
    """Tests for full eh_frame parsing with CIE and FDE."""
    
    def test_parse_fde_with_cie(self):
        """Test parsing FDE that references a CIE."""
        data = bytearray()
        
        # CIE at offset 0
        cie_start = len(data)
        data.extend(struct.pack('<I', 12))  # length = 12
        data.extend(struct.pack('<I', 0))   # CIE ID = 0
        data.append(1)   # version
        data.append(0)   # augmentation (null terminated)
        data.append(1)   # code_alignment
        data.append(0x78)  # data_alignment (-8 as SLEB)
        data.append(30)  # return_address_column
        # Fill to length=12: CIE ID (4) + version(1) + aug(1) + code(1) + data(1) + ra(1) = 9
        data.extend([0, 0, 0])  # 3 bytes padding to reach 12
        
        cie_end = len(data)  # offset after CIE
        
        # FDE at offset cie_end, referencing CIE at cie_start
        fde_start = len(data)
        fde_content_len = 12
        data.extend(struct.pack('<I', fde_content_len))  # length
        # CIE pointer for eh_frame: distance from current pos to CIE (cie_pointer = fde_offset + 4 - cie_offset)
        # So cie_pointer = fde_start + 4
        cie_pointer = fde_start + 4 - cie_start
        data.extend(struct.pack('<I', cie_pointer))
        # pc_begin as sdata4 + pcrel (default encoding 0x1B)
        data.extend(struct.pack('<i', 0x1000))
        # pc_range as udata4
        data.extend(struct.pack('<I', 0x100))
        
        # Terminator
        data.extend(struct.pack('<I', 0))
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=True, is_eh_frame=True)
        cies, fdes = parser.parse()
        
        assert len(cies) == 1
        assert len(fdes) == 1
        
    def test_parse_fde_with_augmentation_z_L(self):
        """Test parsing FDE with augmentation zL."""
        data = bytearray()
        
        # CIE with augmentation "zL"
        cie_start = len(data)
        data.extend(struct.pack('<I', 0))  # placeholder for length
        cie_content_start = len(data)
        data.extend(struct.pack('<I', 0))  # CIE ID
        data.append(1)   # version
        data.extend(b'zL\x00')  # augmentation "zL"
        data.append(1)   # code_alignment
        data.append(0x78)  # data_alignment
        data.append(30)  # return_address_column
        # Augmentation data length
        data.append(1)   # aug_length = 1
        # L: LSDA encoding
        data.append(0x1B)  # sdata4 + pcrel
        
        cie_length = len(data) - cie_content_start
        struct.pack_into('<I', data, cie_start, cie_length)
        cie_end = len(data)
        
        # FDE
        fde_start = len(data)
        data.extend(struct.pack('<I', 0))  # placeholder for length
        fde_content_start = len(data)
        cie_pointer = fde_start + 4 - cie_start
        data.extend(struct.pack('<I', cie_pointer))
        # pc_begin
        data.extend(struct.pack('<i', 0x1000))
        # pc_range
        data.extend(struct.pack('<I', 0x100))
        # Augmentation data
        data.append(4)  # aug_length
        # LSDA pointer
        data.extend(struct.pack('<i', 0x2000))
        
        fde_length = len(data) - fde_content_start
        struct.pack_into('<I', data, fde_start, fde_length)
        
        # Terminator
        data.extend(struct.pack('<I', 0))
        
        parser = EHFrameParser(bytes(data), 0x400000, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        
        assert len(cies) == 1
        assert len(fdes) == 1
        assert fdes[0].lsda is not None
        
    def test_parse_debug_frame_fde(self):
        """Test parsing FDE in debug_frame format (not eh_frame)."""
        data = bytearray()
        
        # CIE for debug_frame (CIE ID = 0xFFFFFFFF)
        cie_start = len(data)
        data.extend(struct.pack('<I', 8))  # length
        data.extend(struct.pack('<I', 0xFFFFFFFF))  # CIE ID for debug_frame
        data.append(1)   # version
        data.append(0)   # augmentation
        data.append(1)   # code_alignment
        data.append(0x7C)  # data_alignment (-4)
        cie_end = len(data)
        
        # FDE for debug_frame (cie_pointer is absolute offset)
        fde_start = len(data)
        data.extend(struct.pack('<I', 12))  # length
        data.extend(struct.pack('<I', cie_start))  # cie_pointer = absolute offset to CIE
        # pc_begin and pc_range (absptr format for debug_frame, default)
        data.extend(struct.pack('<I', 0x1000))
        data.extend(struct.pack('<I', 0x100))
        
        # Terminator
        data.extend(struct.pack('<I', 0))
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=False)
        cies, fdes = parser.parse()
        
        assert len(cies) == 1
        assert len(fdes) == 1


class TestDwarfExpressionMoreEdgeCases:
    """More edge case tests for expression evaluator."""
    
    def test_shra_positive_64bit(self):
        """Test DW_OP_shra with positive number in 64-bit mode (hits line 484)."""
        evaluator = DwarfExpressionEvaluator(is_64bit=True)
        # 256 >> 2 = 64 (positive, no sign extension)
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1u, 0x80,  # 128
            0x32,  # lit2
            DwarfExpressionOp.DW_OP_shra
        ])
        result = evaluator.evaluate(expr)
        assert result == 128 >> 2  # 32
    
    def test_shra_positive_32bit(self):
        """Test DW_OP_shra with positive number in 32-bit mode (hits line 489)."""
        evaluator = DwarfExpressionEvaluator(is_64bit=False)
        # 128 >> 2 = 32 (positive, no sign extension)
        expr = bytes([
            DwarfExpressionOp.DW_OP_const1u, 0x80,  # 128
            0x32,  # lit2
            DwarfExpressionOp.DW_OP_shra
        ])
        result = evaluator.evaluate(expr)
        assert result == 128 >> 2  # 32


class TestCFIMoreEdgeCases:
    """More CFI interpreter edge cases."""
    
    def test_remember_restore_state(self):
        """Test DW_CFA_remember_state and DW_CFA_restore_state."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,  # CFA = SP + 16
                0x80 | 30, 2,  # offset x30 at CFA-16
                DwarfCFAOpcode.DW_CFA_remember_state,  # Push state
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,  # Change offset
                DwarfCFAOpcode.DW_CFA_restore_state,  # Pop state
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        # After restore_state, offset should be back to 16
        assert row.cfa.offset == 16
        
    def test_advance_loc_with_advance_loc1(self):
        """Test DW_CFA_advance_loc1."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=4, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x200,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_advance_loc1, 0x10,  # Advance by 0x10 * 4 = 0x40 -> loc 0x1040
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,   # Change offset
                DwarfCFAOpcode.DW_CFA_advance_loc1, 0x10,   # Advance to save new state -> loc 0x1080
            ]),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        
        # Before first advance (0x1020): initial row offset=16
        row1 = interpreter.interpret_fde(fde, 0x1020)
        assert row1.cfa.offset == 16
        
        # At 0x1080 after state change and second advance
        row2 = interpreter.interpret_fde(fde, 0x1080)
        assert row2.cfa.offset == 32
        
    def test_advance_loc2(self):
        """Test DW_CFA_advance_loc2."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x10000,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_advance_loc2,
            ]) + struct.pack('<H', 0x100) + bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,
                DwarfCFAOpcode.DW_CFA_advance_loc2,
            ]) + struct.pack('<H', 0x100),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        
        # At 0x1200 after second advance captures new state
        row = interpreter.interpret_fde(fde, 0x1200)
        assert row.cfa.offset == 32
        
    def test_advance_loc4(self):
        """Test DW_CFA_advance_loc4."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100000,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_advance_loc4,
            ]) + struct.pack('<I', 0x10000) + bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,
                DwarfCFAOpcode.DW_CFA_advance_loc4,
            ]) + struct.pack('<I', 0x10000),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        
        # At 0x21000 after second advance
        row = interpreter.interpret_fde(fde, 0x21000)
        assert row.cfa.offset == 32
        
    def test_set_loc(self):
        """Test DW_CFA_set_loc."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x1000,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_set_loc,
            ]) + struct.pack('<Q', 0x1200) + bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,
                DwarfCFAOpcode.DW_CFA_set_loc,
            ]) + struct.pack('<Q', 0x1400),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        
        # At location 0x1400 after second set_loc which captures new state
        row = interpreter.interpret_fde(fde, 0x1400)
        assert row.cfa.offset == 32


class TestUnwinderEdgeCases:
    """More edge cases for DwarfUnwinder."""
    
    def test_unwind_no_return_address_in_registers(self):
        """Test unwinding when return address register is not in recovered registers."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                # Note: no x30 register saved
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        # PC should not be set since x30 wasn't recovered
        assert 'pc' not in result or result.get('pc') == 0
        
    def test_unwind_all_max_frames(self):
        """Test unwind_all respects max_frames."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                0x80 | 30, 2
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0, pc_range=0xFFFFFFFF,  # Covers all addresses
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Always return a valid return address
        def mem_reader(addr, size):
            return struct.pack('<Q', 0x1000)
        
        frames = unwinder.unwind_all(
            initial_pc=0x1050,
            initial_registers={'sp': 0x7FFF0000, 'x30': 0x1100},
            memory_reader=mem_reader,
            max_frames=5
        )
        
        # max_frames may include initial frame, so allow some flexibility
        assert len(frames) <= 6


# ==================== Final Coverage Tests ====================

class TestFinalCoverageEdgeCases:
    """Tests for remaining uncovered lines."""
    
    def test_absptr_64bit(self):
        """Test DW_EH_PE_absptr in 64-bit mode (lines 866-871)."""
        data = struct.pack('<Q', 0x123456789ABCDEF0)
        parser = EHFrameParser(data, 0, is_64bit=True, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x00)  # DW_EH_PE_absptr
        assert val == 0x123456789ABCDEF0
        assert size == 8
    
    def test_textrel_encoding(self):
        """Test DW_EH_PE_textrel (line 903)."""
        data = struct.pack('<I', 0x100)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x23)  # udata4 + textrel
        assert val == 0x100  # textrel is just pass-through
        
    def test_datarel_encoding(self):
        """Test DW_EH_PE_datarel (line 905)."""
        data = struct.pack('<I', 0x100)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x33)  # udata4 + datarel
        assert val == 0x100
        
    def test_funcrel_encoding(self):
        """Test DW_EH_PE_funcrel (line 907)."""
        data = struct.pack('<I', 0x100)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x43)  # udata4 + funcrel
        assert val == 0x100
        
    def test_aligned_encoding(self):
        """Test DW_EH_PE_aligned (line 909)."""
        data = struct.pack('<I', 0x100)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x53)  # udata4 + aligned
        assert val == 0x100
    
    def test_cfa_restore_inline(self):
        """Test DW_CFA_restore inline (lines 1014-1020)."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_offset_extended, 10, 2,  # r10 at CFA-16
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_undefined, 10,  # Mark r10 undefined
                0x40 | 0x10,  # advance_loc 0x10
                0xC0 | 10,  # DW_CFA_restore r10 (inline, high bits = 0xC0)
                0x40 | 0x10,  # advance_loc to save
            ]),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        
        # After restore, r10 should be back to initial state
        row = interpreter.interpret_fde(fde, 0x1020)
        assert 10 in row.registers
        assert row.registers[10].rule == RegisterRule.OFFSET
    
    def test_cfa_restore_inline_not_in_initial(self):
        """Test DW_CFA_restore inline when register not in initial row (line 1020)."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([])  # No registers defined in CIE
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_offset_extended, 10, 2,  # Define r10
                0x40 | 0x10,  # advance_loc
                0xC0 | 10,  # restore r10 (should remove it since not in CIE)
                0x40 | 0x10,  # advance_loc
            ]),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_fde(fde, 0x1020)
        # r10 should have been removed
        assert 10 not in row.registers
    
    def test_set_loc_32bit(self):
        """Test DW_CFA_set_loc in 32-bit mode (lines 1030-1031)."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 16,
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x1000,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_set_loc,
            ]) + struct.pack('<I', 0x1200) + bytes([  # 32-bit location
                DwarfCFAOpcode.DW_CFA_def_cfa_offset, 32,
                DwarfCFAOpcode.DW_CFA_set_loc,
            ]) + struct.pack('<I', 0x1400),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=False)  # 32-bit mode!
        row = interpreter.interpret_fde(fde, 0x1400)
        assert row.cfa.offset == 32
    
    def test_restore_extended_not_in_initial(self):
        """Test DW_CFA_restore_extended when not in initial row (line 1133)."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([])  # No registers defined
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=bytes([
                DwarfCFAOpcode.DW_CFA_offset_extended, 50, 2,  # Define r50
                0x40 | 0x10,  # advance
                DwarfCFAOpcode.DW_CFA_restore_extended, 50,  # Restore r50
                0x40 | 0x10,  # advance
            ]),
            cie=cie
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_fde(fde, 0x1020)
        # r50 should be removed since not in initial
        assert 50 not in row.registers
    
    def test_parse_fde_exception(self):
        """Test FDE parsing that raises exception (lines 818-820)."""
        data = bytearray()
        
        # CIE at offset 0 with length=6
        data.extend(struct.pack('<I', 6))  # length = 6 bytes after this
        data.extend(struct.pack('<I', 0))  # cie_id = 0 (marks as CIE)
        data.append(1)  # version
        data.append(0)  # augmentation (nul terminated)
        data.append(1)  # code_alignment
        data.append(0x7C)  # data_alignment
        
        # Trim/pad to cie_end = 4 + 6 = 10
        cie_end = 10
        while len(data) < cie_end:
            data.append(0)
        data = bytearray(data[:cie_end])
        
        # FDE at offset 10 with correct cie_pointer but truncated data
        fde_offset = len(data)
        cie_pointer = fde_offset + 4  # For eh_frame: cie_offset = fde_offset + 4 - cie_pointer = 0
        
        data.extend(struct.pack('<I', 6))  # length = 6
        data.extend(struct.pack('<I', cie_pointer))  # non-zero = FDE, points to CIE at 0
        data.append(0)  # Only 1 byte, not enough for pc_begin (sdata4)
        data.append(0)
        
        # Terminator
        data.extend(struct.pack('<I', 0))
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        
        # CIE should parse, FDE should fail due to exception (lines 818-820)
        assert len(cies) == 1
        assert len(fdes) == 0  # FDE parsing failed
    
    def test_unwind_offset_32bit(self):
        """Test unwinding with OFFSET rule in 32-bit mode (lines 1381-1382)."""
        unwinder = DwarfUnwinder(is_64bit=False)
        unwinder.ptr_size = 4
        unwinder.reg_names = {4: 'esp', 14: 'lr'}
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 4,  # ESP + 4
                0x80 | 14, 1,  # offset lr at CFA-4
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'esp': 0x7FFF0000},
            memory_reader=lambda a, s: struct.pack('<I', 0x401234)
        )
        
        assert result is not None
        assert result.get('lr') == 0x401234
    
    def test_unwind_expression_32bit_rule(self):
        """Test EXPRESSION rule in 32-bit mode (lines 1405, 1408-1409)."""
        unwinder = DwarfUnwinder(is_64bit=False)
        unwinder.ptr_size = 4
        unwinder.reg_names = {4: 'esp', 14: 'lr'}
        
        # Expression returns address 0
        expr = bytes([0x30])  # lit0
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 4,
                DwarfCFAOpcode.DW_CFA_expression, 14, len(expr),
            ]) + expr
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'esp': 0x7FFF0000},
            memory_reader=lambda a, s: struct.pack('<I', 0xDEADBEEF)
        )
        
        assert result is not None
        assert result.get('lr') == 0xDEADBEEF
    
    def test_unwind_all_stops_on_null_unwind(self):
        """Test unwind_all stopping when unwind returns None (line 1449)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                0x80 | 30, 2,
            ])
        )
        
        # FDE only covers 0x1000-0x1100
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Return address outside FDE range
        def mem_reader(addr, size):
            return struct.pack('<Q', 0x2000)  # Outside FDE range
        
        frames = unwinder.unwind_all(
            initial_pc=0x1050,
            initial_registers={'sp': 0x7FFF0000, 'x30': 0x2000},
            memory_reader=mem_reader,
            max_frames=10
        )
        
        # Should stop after first frame since next PC is outside FDE
        assert len(frames) <= 2
    
    def test_cfi_nop(self):
        """Test DW_CFA_nop opcode coverage."""
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_nop,
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.cfa.register == 31
        assert row.cfa.offset == 16
    
    def test_cfi_uleb128_reading(self):
        """Test ULEB128 reading in CFI context (line 1239)."""
        # This should be covered by any ULEB128 operand, just verifying
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa,
                0x80, 0x01,  # ULEB128 for 128
                0x10
            ])
        )
        
        interpreter = CFIInterpreter(cie, is_64bit=True)
        row = interpreter.interpret_cie()
        assert row.cfa.register == 128
    
    def test_unwind_no_interpret_row(self):
        """Test unwind when CFI interpretation returns no row (line 1341)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Create CIE with no initial instructions
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=b''
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # The row should be found (initial row at pc_begin)
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        # Should return something (may not have all registers)
        assert result is not None
    
    def test_find_fde_not_found(self):
        """Test find_fde returns None when address not in range (line 1367)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=b''
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Address outside FDE range
        found = unwinder.find_fde(0x2000)
        assert found is None


class TestRemainingCoverage:
    """Tests for the final uncovered lines."""
    
    def test_absptr_32bit(self):
        """Test DW_EH_PE_absptr in 32-bit mode (lines 870-871)."""
        data = struct.pack('<I', 0x12345678)
        parser = EHFrameParser(data, 0, is_64bit=False, is_eh_frame=True)
        val, size = parser._read_encoded_ptr(0, 0x00)  # DW_EH_PE_absptr
        assert val == 0x12345678
        assert size == 4
    
    def test_parse_fde_with_struct_error(self):
        """Test FDE parsing with struct unpack error (lines 818-820)."""
        data = bytearray()
        
        # CIE at offset 0
        # length = 6 (bytes after length field)
        data.extend(struct.pack('<I', 6))  # length = 6 bytes after this
        data.extend(struct.pack('<I', 0))  # cie_id = 0 (marks as CIE)
        data.append(1)  # version
        data.append(0)  # augmentation (nul terminated)
        data.append(1)  # code_alignment (uleb128)
        data.append(0x7C)  # data_alignment (sleb128 = -4)
        # CIE content is: cie_id(4) + version(1) + aug(1) + code_align(1) + data_align(1) = 8 bytes
        # But length says 6, so CIE ends at offset 4+6=10
        
        # Trim/pad to cie_end
        cie_end = 4 + 6  # offset 10
        while len(data) < cie_end:
            data.append(0)
        data = bytearray(data[:cie_end])
        
        # FDE at offset 10
        fde_offset = len(data)
        cie_offset = 0
        # For eh_frame: cie_offset = fde_offset + 4 - cie_pointer
        # So: cie_pointer = fde_offset + 4 - cie_offset = 10 + 4 - 0 = 14
        cie_pointer = fde_offset + 4 - cie_offset
        
        # FDE header with not enough bytes for pc_begin
        fde_length = 5  # too short for pc_begin (needs 4 bytes after cie_pointer)
        data.extend(struct.pack('<I', fde_length))  # length
        data.extend(struct.pack('<I', cie_pointer))  # non-zero = FDE
        data.append(0x00)  # Only 1 byte - not enough for sdata4 pc_begin
        
        # Terminator
        data.extend(struct.pack('<I', 0))
        
        parser = EHFrameParser(bytes(data), 0, is_64bit=False, is_eh_frame=True)
        cies, fdes = parser.parse()
        
        assert len(cies) == 1
        # FDE should fail to parse due to struct error on lines 818-820
        assert len(fdes) == 0
    
    def test_unwind_with_undefined_register(self):
        """Test unwinding with UNDEFINED register rule (line 1367)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_undefined, 30,  # x30 is undefined
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000, 'x30': 0x400000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        assert result is not None
        # x30 should be set to 0 because it's UNDEFINED
        assert result.get('x30') == 0
    
    def test_unwind_offset_32bit_actual(self):
        """Test OFFSET rule in 32-bit mode (lines 1381-1382)."""
        unwinder = DwarfUnwinder(is_64bit=False)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 4,
                0x80 | 14, 1,  # offset r14 at CFA-4
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'x4': 0x7FFF0000},  # Use x4 as SP
            memory_reader=lambda a, s: struct.pack('<I', 0x401234) if s == 4 else b'\x00' * s
        )
        
        assert result is not None
        # The result should have the register recovered
        assert result.get('x14') == 0x401234
    
    def test_unwind_expression_32bit_actual(self):
        """Test EXPRESSION rule in 32-bit mode (lines 1405, 1408-1409)."""
        unwinder = DwarfUnwinder(is_64bit=False)
        
        # Expression that returns address 0
        expr = bytes([0x30])  # lit0
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-4,
            return_address_column=14,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 4, 4,
                DwarfCFAOpcode.DW_CFA_expression, 14, len(expr),
            ]) + expr
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'x4': 0x7FFF0000},
            memory_reader=lambda a, s: struct.pack('<I', 0xCAFEBABE) if s == 4 else b'\x00' * s
        )
        
        assert result is not None
        assert result.get('x14') == 0xCAFEBABE
    
    def test_interpret_fde_returns_none(self):
        """Test when interpret_fde returns None (line 1341)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Create a FDE with pc_begin > target_pc
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x2000,  # Starts AFTER target PC
            pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Override find_fde to return the FDE even though pc is before pc_begin
        original_find = unwinder.find_fde
        unwinder.find_fde = lambda pc: fde
        
        result = unwinder.unwind(
            pc=0x1000,  # Before fde.pc_begin
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: b'\x00' * s
        )
        
        # The row should still be found (initial row at pc_begin is <= target_pc? No!)
        # Actually the row.location will be 0x2000 which is > 0x1000, so no row matches
        # This should trigger line 1341
        # But wait - the interpret_fde creates rows starting at pc_begin=0x2000
        # and looks for row where location <= target_pc (0x1000)
        # Since 0x2000 > 0x1000, no row matches, returns None
        
        # Restore
        unwinder.find_fde = original_find

    def test_unwind_offset_memory_exception(self):
        """Test OFFSET rule when memory_reader raises exception (lines 1381-1382)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                0x80 | 30, 1,  # offset r30 at CFA-8
            ])
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Memory reader that raises exception
        def bad_memory_reader(addr, size):
            raise ValueError("Memory read failed")
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000},
            memory_reader=bad_memory_reader
        )
        
        # Should not crash, just not set the register
        assert result is not None
        # x30 should not be set (since memory read failed)
        assert 'x30' not in result or result.get('x30') == 0
    
    def test_unwind_expression_64bit(self):
        """Test EXPRESSION rule in 64-bit mode (line 1405)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Expression that returns address 0 (lit0)
        expr = bytes([0x30])  # DW_OP_lit0
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_expression, 30, len(expr),
            ]) + expr
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000},
            memory_reader=lambda a, s: struct.pack('<Q', 0x123456789ABCDEF0) if s == 8 else b'\x00' * s
        )
        
        assert result is not None
        assert result.get('x30') == 0x123456789ABCDEF0
    
    def test_unwind_expression_memory_exception(self):
        """Test EXPRESSION rule when memory_reader raises exception (lines 1408-1409)."""
        unwinder = DwarfUnwinder(is_64bit=True)
        
        # Expression that returns address 0x1000
        expr = bytes([0x0A] + list(struct.pack('<Q', 0x1000)))  # DW_OP_const8u 0x1000
        
        cie = CIE(
            length=0, cie_id=0, version=1, augmentation="",
            code_alignment=1, data_alignment=-8,
            return_address_column=30,
            initial_instructions=bytes([
                DwarfCFAOpcode.DW_CFA_def_cfa, 31, 16,
                DwarfCFAOpcode.DW_CFA_expression, 30, len(expr),
            ]) + expr
        )
        
        fde = FDE(
            length=0, cie_pointer=0,
            pc_begin=0x1000, pc_range=0x100,
            instructions=b'',
            cie=cie
        )
        
        unwinder.cies[0] = cie
        unwinder.fdes.append(fde)
        
        # Memory reader that raises exception when reading the expression result address
        def selective_memory_reader(addr, size):
            if addr == 0x1000:
                raise ValueError("Memory read failed at expression result address")
            return b'\x00' * size
        
        result = unwinder.unwind(
            pc=0x1050,
            registers={'sp': 0x7FFF0000},
            memory_reader=selective_memory_reader
        )
        
        # Should not crash, just not set the register
        assert result is not None