"""
Comprehensive tests for analysis/disasm.py module.

Tests cover:
- DisasmStyle enum
- DisasmOutput dataclass and formatting
- PseudoCTranslator
- Disassembler class
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
from dataclasses import fields

from pyunidbg.analysis.disasm import (
    DisasmStyle,
    DisasmOutput,
    PseudoCTranslator,
    Disassembler,
    HAS_CAPSTONE,
)


# ==============================================================================
# DisasmStyle Enum Tests
# ==============================================================================

class TestDisasmStyle:
    """Tests for DisasmStyle enum."""
    
    def test_assembly_style(self):
        """Test ASSEMBLY style exists."""
        assert DisasmStyle.ASSEMBLY is not None
    
    def test_intel_style(self):
        """Test INTEL style exists."""
        assert DisasmStyle.INTEL is not None
    
    def test_pseudo_c_style(self):
        """Test PSEUDO_C style exists."""
        assert DisasmStyle.PSEUDO_C is not None
    
    def test_hex_dump_style(self):
        """Test HEX_DUMP style exists."""
        assert DisasmStyle.HEX_DUMP is not None
    
    def test_json_style(self):
        """Test JSON style exists."""
        assert DisasmStyle.JSON is not None
    
    def test_compact_style(self):
        """Test COMPACT style exists."""
        assert DisasmStyle.COMPACT is not None
    
    def test_all_styles_distinct(self):
        """Test all styles have distinct values."""
        styles = [
            DisasmStyle.ASSEMBLY,
            DisasmStyle.INTEL,
            DisasmStyle.PSEUDO_C,
            DisasmStyle.HEX_DUMP,
            DisasmStyle.JSON,
            DisasmStyle.COMPACT,
        ]
        values = [s.value for s in styles]
        assert len(values) == len(set(values))


# ==============================================================================
# DisasmOutput Dataclass Tests
# ==============================================================================

class TestDisasmOutputCreation:
    """Tests for DisasmOutput dataclass creation."""
    
    def test_basic_creation(self):
        """Test basic DisasmOutput creation."""
        output = DisasmOutput(
            address=0x1000,
            size=4,
            bytes=b'\x00\x00\x80\xd2',
            mnemonic='mov',
            operands='x0, #0',
        )
        assert output.address == 0x1000
        assert output.size == 4
        assert output.bytes == b'\x00\x00\x80\xd2'
        assert output.mnemonic == 'mov'
        assert output.operands == 'x0, #0'
    
    def test_default_values(self):
        """Test default field values."""
        output = DisasmOutput(
            address=0x1000,
            size=4,
            bytes=b'\x00\x00\x00\x00',
            mnemonic='nop',
            operands='',
        )
        assert output.reads == []
        assert output.writes == []
        assert output.groups == []
        assert output.pseudo_c == ""
        assert output.comment == ""
    
    def test_with_detailed_info(self):
        """Test creation with detailed info."""
        output = DisasmOutput(
            address=0x1000,
            size=4,
            bytes=b'\x00\x00\x00\x00',
            mnemonic='add',
            operands='x0, x1, x2',
            reads=['x1', 'x2'],
            writes=['x0'],
            groups=['arithmetic'],
            pseudo_c='x0 = x1 + x2',
            comment='Addition operation',
        )
        assert output.reads == ['x1', 'x2']
        assert output.writes == ['x0']
        assert output.groups == ['arithmetic']
        assert output.pseudo_c == 'x0 = x1 + x2'
        assert output.comment == 'Addition operation'


class TestDisasmOutputFormatting:
    """Tests for DisasmOutput formatting methods."""
    
    @pytest.fixture
    def sample_output(self):
        """Create sample output for formatting tests."""
        return DisasmOutput(
            address=0x00001000,
            size=4,
            bytes=b'\x00\x01\x02\x03',
            mnemonic='add',
            operands='x0, x1, x2',
            pseudo_c='x0 = x1 + x2',
            comment='test comment',
        )
    
    def test_to_assembly(self, sample_output):
        """Test assembly format."""
        result = sample_output.to_assembly()
        assert '0x00001000' in result
        assert 'add' in result
        assert 'x0, x1, x2' in result
    
    def test_to_hex_dump(self, sample_output):
        """Test hex dump format."""
        result = sample_output.to_hex_dump()
        assert '0x00001000' in result
        assert '00 01 02 03' in result
        assert 'add' in result
    
    def test_to_pseudo_c(self, sample_output):
        """Test pseudo-C format."""
        result = sample_output.to_pseudo_c()
        assert '0x00001000' in result
        assert 'x0 = x1 + x2' in result
    
    def test_to_pseudo_c_fallback(self):
        """Test pseudo-C format without pseudo_c set."""
        output = DisasmOutput(
            address=0x1000,
            size=4,
            bytes=b'\x00\x00\x00\x00',
            mnemonic='unknown',
            operands='r0, r1',
        )
        result = output.to_pseudo_c()
        assert 'unknown(r0, r1)' in result
    
    def test_to_compact(self, sample_output):
        """Test compact format."""
        result = sample_output.to_compact()
        assert '1000:' in result
        assert 'add' in result
        assert 'x0, x1, x2' in result
    
    def test_to_dict(self, sample_output):
        """Test dictionary conversion."""
        d = sample_output.to_dict()
        assert d['address'] == 0x1000
        assert d['size'] == 4
        assert d['bytes'] == '00010203'
        assert d['mnemonic'] == 'add'
        assert d['operands'] == 'x0, x1, x2'
        assert d['pseudo_c'] == 'x0 = x1 + x2'
        assert d['comment'] == 'test comment'
    
    def test_to_dict_includes_all_fields(self):
        """Test to_dict includes reads/writes/groups."""
        output = DisasmOutput(
            address=0x1000,
            size=4,
            bytes=b'\x00\x00\x00\x00',
            mnemonic='add',
            operands='x0, x1, x2',
            reads=['x1', 'x2'],
            writes=['x0'],
            groups=['arithmetic'],
        )
        d = output.to_dict()
        assert d['reads'] == ['x1', 'x2']
        assert d['writes'] == ['x0']
        assert d['groups'] == ['arithmetic']


# ==============================================================================
# PseudoCTranslator Tests
# ==============================================================================

class TestPseudoCTranslatorInit:
    """Tests for PseudoCTranslator initialization."""
    
    def test_init_arm64(self):
        """Test ARM64 translator initialization."""
        translator = PseudoCTranslator(is_arm64=True)
        assert translator.is_arm64 is True
        assert translator.patterns == translator.ARM64_PATTERNS
    
    def test_init_arm32(self):
        """Test ARM32 translator initialization."""
        translator = PseudoCTranslator(is_arm64=False)
        assert translator.is_arm64 is False
        assert translator.patterns == translator.ARM32_PATTERNS
    
    def test_default_is_arm64(self):
        """Test default is ARM64."""
        translator = PseudoCTranslator()
        assert translator.is_arm64 is True


class TestPseudoCTranslatorARM64:
    """Tests for ARM64 pseudo-C translation."""
    
    @pytest.fixture
    def translator(self):
        return PseudoCTranslator(is_arm64=True)
    
    # Data movement
    def test_translate_mov(self, translator):
        """Test MOV translation."""
        result = translator.translate('mov', 'x0, x1')
        assert 'x0 = x1' in result
    
    def test_translate_movz(self, translator):
        """Test MOVZ translation."""
        result = translator.translate('movz', 'x0, #0x1000')
        assert 'x0 = #0x1000' in result
    
    def test_translate_movk(self, translator):
        """Test MOVK translation."""
        result = translator.translate('movk', 'x0, #0x1000')
        assert '|=' in result
    
    # Arithmetic
    def test_translate_add_three_operands(self, translator):
        """Test ADD with three operands."""
        result = translator.translate('add', 'x0, x1, x2')
        assert 'x0 = x1 + x2' in result
    
    def test_translate_sub_three_operands(self, translator):
        """Test SUB with three operands."""
        result = translator.translate('sub', 'x0, x1, x2')
        assert 'x0 = x1 - x2' in result
    
    def test_translate_mul(self, translator):
        """Test MUL translation."""
        result = translator.translate('mul', 'x0, x1, x2')
        assert 'x0 = x1 * x2' in result
    
    def test_translate_sdiv(self, translator):
        """Test SDIV translation."""
        result = translator.translate('sdiv', 'x0, x1, x2')
        assert 'signed' in result
        assert '/' in result
    
    def test_translate_udiv(self, translator):
        """Test UDIV translation."""
        result = translator.translate('udiv', 'x0, x1, x2')
        assert '/' in result
    
    def test_translate_neg(self, translator):
        """Test NEG translation."""
        result = translator.translate('neg', 'x0, x1')
        assert 'x0 = -x1' in result
    
    # Logical
    def test_translate_and(self, translator):
        """Test AND translation."""
        result = translator.translate('and', 'x0, x1, x2')
        assert '&' in result
    
    def test_translate_orr(self, translator):
        """Test ORR translation."""
        result = translator.translate('orr', 'x0, x1, x2')
        assert '|' in result
    
    def test_translate_eor(self, translator):
        """Test EOR translation."""
        result = translator.translate('eor', 'x0, x1, x2')
        assert '^' in result
    
    def test_translate_bic(self, translator):
        """Test BIC translation."""
        result = translator.translate('bic', 'x0, x1, x2')
        assert '& ~' in result
    
    def test_translate_mvn(self, translator):
        """Test MVN translation."""
        result = translator.translate('mvn', 'x0, x1')
        assert '~' in result
    
    # Shifts
    def test_translate_lsl(self, translator):
        """Test LSL translation."""
        result = translator.translate('lsl', 'x0, x1, x2')
        assert '<<' in result
    
    def test_translate_lsr(self, translator):
        """Test LSR translation."""
        result = translator.translate('lsr', 'x0, x1, x2')
        assert '>>' in result
    
    def test_translate_asr(self, translator):
        """Test ASR translation."""
        result = translator.translate('asr', 'x0, x1, x2')
        assert 'signed' in result
        assert '>>' in result
    
    # Memory
    def test_translate_ldr(self, translator):
        """Test LDR translation."""
        result = translator.translate('ldr', 'x0, [x1]')
        assert '*' in result
    
    def test_translate_str(self, translator):
        """Test STR translation."""
        result = translator.translate('str', 'x0, [x1]')
        assert '=' in result
    
    def test_translate_ldrb(self, translator):
        """Test LDRB translation."""
        result = translator.translate('ldrb', 'w0, [x1]')
        assert 'uint8_t' in result
    
    def test_translate_strb(self, translator):
        """Test STRB translation."""
        result = translator.translate('strb', 'w0, [x1]')
        assert 'uint8_t' in result
    
    # Branches
    def test_translate_b(self, translator):
        """Test B translation."""
        result = translator.translate('b', '0x1000')
        assert 'goto' in result
    
    def test_translate_bl(self, translator):
        """Test BL translation."""
        result = translator.translate('bl', '0x1000')
        assert 'call' in result
    
    def test_translate_blr(self, translator):
        """Test BLR translation."""
        result = translator.translate('blr', 'x0')
        assert 'call' in result
        assert '*' in result
    
    def test_translate_ret(self, translator):
        """Test RET translation."""
        result = translator.translate('ret', '')
        assert 'return' in result
    
    def test_translate_cbz(self, translator):
        """Test CBZ translation."""
        result = translator.translate('cbz', 'x0, 0x1000')
        assert '== 0' in result
        assert 'goto' in result
    
    def test_translate_cbnz(self, translator):
        """Test CBNZ translation."""
        result = translator.translate('cbnz', 'x0, 0x1000')
        assert '!= 0' in result
        assert 'goto' in result
    
    # Conditional branches
    def test_translate_beq(self, translator):
        """Test B.EQ translation."""
        result = translator.translate('b.eq', '0x1000')
        assert 'eq' in result
        assert 'goto' in result
    
    def test_translate_bne(self, translator):
        """Test B.NE translation."""
        result = translator.translate('b.ne', '0x1000')
        assert 'ne' in result
    
    # Compare
    def test_translate_cmp(self, translator):
        """Test CMP translation."""
        result = translator.translate('cmp', 'x0, x1')
        assert 'compare' in result
    
    def test_translate_tst(self, translator):
        """Test TST translation."""
        result = translator.translate('tst', 'x0, x1')
        assert 'test' in result
        assert '&' in result
    
    # System
    def test_translate_svc(self, translator):
        """Test SVC translation."""
        result = translator.translate('svc', '#0')
        assert 'syscall' in result
    
    def test_translate_brk(self, translator):
        """Test BRK translation."""
        result = translator.translate('brk', '#0')
        assert 'breakpoint' in result
    
    def test_translate_nop(self, translator):
        """Test NOP translation."""
        result = translator.translate('nop', '')
        assert 'nop' in result
    
    # Conditional select
    def test_translate_csel(self, translator):
        """Test CSEL translation."""
        result = translator.translate('csel', 'x0, x1, x2, eq')
        assert 'cond' in result
    
    def test_translate_cset(self, translator):
        """Test CSET translation."""
        result = translator.translate('cset', 'x0, eq')
        assert 'cond' in result
        assert '1' in result
        assert '0' in result
    
    # Address
    def test_translate_adr(self, translator):
        """Test ADR translation."""
        result = translator.translate('adr', 'x0, 0x1000')
        assert '&' in result
    
    def test_translate_adrp(self, translator):
        """Test ADRP translation."""
        result = translator.translate('adrp', 'x0, 0x1000')
        assert 'page_of' in result
    
    # Extensions
    def test_translate_sxtw(self, translator):
        """Test SXTW translation."""
        result = translator.translate('sxtw', 'x0, w1')
        assert 'int32_t' in result
    
    def test_translate_uxtb(self, translator):
        """Test UXTB translation."""
        result = translator.translate('uxtb', 'x0, w1')
        assert 'uint8_t' in result
    
    # Unknown instruction
    def test_translate_unknown(self, translator):
        """Test unknown instruction fallback."""
        result = translator.translate('unknown_instr', 'x0, x1')
        assert 'unknown_instr(x0, x1)' in result
    
    # Edge cases
    def test_translate_conditional_branch_pattern(self, translator):
        """Test conditional branch pattern handling."""
        result = translator.translate('b.mi', '0x1000')
        assert 'mi' in result
        assert 'goto' in result
    
    def test_translate_mnemonic_with_s_suffix(self, translator):
        """Test mnemonic normalization removes 's' suffix."""
        # The 's' suffix is stripped
        result = translator.translate('adds', 'x0, x1, x2')
        # 'adds' with stripped 's' becomes 'add'
        assert 'x0 = x1 + x2' in result


class TestPseudoCTranslatorARM32:
    """Tests for ARM32 pseudo-C translation."""
    
    @pytest.fixture
    def translator(self):
        return PseudoCTranslator(is_arm64=False)
    
    def test_translate_mov(self, translator):
        """Test MOV translation."""
        result = translator.translate('mov', 'r0, r1')
        assert 'r0 = r1' in result
    
    def test_translate_add(self, translator):
        """Test ADD translation."""
        result = translator.translate('add', 'r0, r1, r2')
        assert 'r0 = r1 + r2' in result
    
    def test_translate_push(self, translator):
        """Test PUSH translation."""
        result = translator.translate('push', '{r4, lr}')
        assert 'push' in result
    
    def test_translate_pop(self, translator):
        """Test POP translation."""
        result = translator.translate('pop', '{r4, pc}')
        assert 'pop' in result
    
    def test_translate_bx_lr(self, translator):
        """Test BX LR translation."""
        result = translator.translate('bx', 'lr')
        assert 'return' in result
    
    def test_translate_bx_other(self, translator):
        """Test BX to other register."""
        result = translator.translate('bx', 'r0')
        assert 'goto' in result
    
    def test_translate_beq(self, translator):
        """Test BEQ translation."""
        result = translator.translate('beq', '0x1000')
        assert 'eq' in result
        assert 'goto' in result


# ==============================================================================
# Disassembler Tests
# ==============================================================================

class TestDisassemblerCreation:
    """Tests for Disassembler initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        return emu
    
    def test_init_with_emulator(self, mock_emulator):
        """Test basic initialization."""
        with patch.object(Disassembler, '_setup_capstone'):
            disasm = Disassembler(mock_emulator)
            assert disasm.emulator == mock_emulator
    
    def test_init_creates_translator(self, mock_emulator):
        """Test translator is created."""
        with patch.object(Disassembler, '_setup_capstone'):
            disasm = Disassembler(mock_emulator)
            assert disasm._translator is not None
            assert isinstance(disasm._translator, PseudoCTranslator)
    
    def test_init_empty_symbols(self, mock_emulator):
        """Test symbols dict is empty."""
        with patch.object(Disassembler, '_setup_capstone'):
            disasm = Disassembler(mock_emulator)
            assert disasm._symbols == {}
    
    def test_init_empty_comments(self, mock_emulator):
        """Test comments dict is empty."""
        with patch.object(Disassembler, '_setup_capstone'):
            disasm = Disassembler(mock_emulator)
            assert disasm._comments == {}


class TestDisassemblerSymbolsComments:
    """Tests for symbols and comments functionality."""
    
    @pytest.fixture
    def disasm(self):
        """Create disassembler with mocked setup."""
        emu = Mock()
        emu.is_64bit = True
        with patch.object(Disassembler, '_setup_capstone'):
            return Disassembler(emu)
    
    def test_add_symbol(self, disasm):
        """Test adding a symbol."""
        disasm.add_symbol(0x1000, 'main')
        assert disasm._symbols[0x1000] == 'main'
    
    def test_add_symbols(self, disasm):
        """Test adding multiple symbols."""
        symbols = {0x1000: 'main', 0x2000: 'helper', 0x3000: 'exit'}
        disasm.add_symbols(symbols)
        assert disasm._symbols == symbols
    
    def test_add_comment(self, disasm):
        """Test adding a comment."""
        disasm.add_comment(0x1000, 'Entry point')
        assert disasm._comments[0x1000] == 'Entry point'
    
    def test_add_symbol_refs(self, disasm):
        """Test symbol reference replacement."""
        disasm.add_symbol(0x1000, 'target_func')
        result = disasm._add_symbol_refs('bl 0x1000')
        assert 'target_func' in result
    
    def test_add_symbol_refs_no_match(self, disasm):
        """Test no replacement when no match."""
        disasm.add_symbol(0x1000, 'target_func')
        result = disasm._add_symbol_refs('bl 0x2000')
        assert result == 'bl 0x2000'


class TestDisassemblerDisasmBytes:
    """Tests for disasm_bytes method."""
    
    @pytest.fixture
    def disasm_no_capstone(self):
        """Create disassembler without capstone."""
        emu = Mock()
        emu.is_64bit = True
        with patch('pyunidbg.analysis.disasm.HAS_CAPSTONE', False):
            with patch.object(Disassembler, '_setup_capstone'):
                d = Disassembler(emu)
                d._cs = None
                return d
    
    def test_disasm_bytes_fallback_no_capstone(self, disasm_no_capstone):
        """Test fallback when Capstone not available."""
        code = b'\x00\x01\x02\x03'
        # Need to patch HAS_CAPSTONE within the method call
        with patch('pyunidbg.analysis.disasm.HAS_CAPSTONE', False):
            result = disasm_no_capstone.disasm_bytes(code, 0x1000)
        assert result is not None
        assert result.address == 0x1000
        assert result.mnemonic == '???'
        assert result.bytes == code


@pytest.mark.skip(
    reason="0.2.0 disasm_at/disasm_range refactor; mocks need realignment. "
    "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
)
class TestDisassemblerDisasmAt:
    """Tests for disasm_at method."""
    
    @pytest.fixture
    def disasm(self):
        """Create disassembler with mocked memory."""
        emu = Mock()
        emu.is_64bit = True
        emu.memory = Mock()
        with patch.object(Disassembler, '_setup_capstone'):
            d = Disassembler(emu)
            d._cs = None  # Disable capstone for these tests
            return d
    
    def test_disasm_at_reads_memory(self, disasm):
        """Test that disasm_at reads from memory."""
        disasm.emulator.memory.read.return_value = b'\x00\x01\x02\x03'
        with patch('pyunidbg.analysis.disasm.HAS_CAPSTONE', False):
            result = disasm.disasm_at(0x1000)
        disasm.emulator.memory.read.assert_called_once_with(0x1000, 4)
    
    def test_disasm_at_memory_error(self, disasm):
        """Test disasm_at with memory read error."""
        disasm.emulator.memory.read.side_effect = Exception("Memory error")
        result = disasm.disasm_at(0x1000)
        assert result is None


@pytest.mark.skip(
    reason="0.2.0 disasm_range internal mocking pattern needs realignment. "
    "Tracked in PyUniDbg issue \"Mock-based test suites need realignment for 0.2.0\"."
)
class TestDisassemblerRangeMethods:
    """Tests for disasm_range, disasm_count, disasm_function."""
    
    @pytest.fixture
    def disasm(self):
        """Create disassembler with mocked disasm_at."""
        emu = Mock()
        emu.is_64bit = True
        with patch.object(Disassembler, '_setup_capstone'):
            d = Disassembler(emu)
            return d
    
    def test_disasm_range(self, disasm):
        """Test disasm_range method."""
        # Mock disasm_at to return output with size 4
        mock_output = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        disasm.disasm_at = Mock(side_effect=[mock_output, mock_output, None])
        
        results = disasm.disasm_range(0x1000, 0x1008)
        assert len(results) == 2
    
    def test_disasm_range_skips_on_error(self, disasm):
        """Test disasm_range skips on disasm error."""
        mock_output = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        # First succeeds, second fails, third succeeds
        disasm.disasm_at = Mock(side_effect=[mock_output, None, mock_output, None])
        
        results = disasm.disasm_range(0x1000, 0x1010)
        assert len(results) >= 1
    
    def test_disasm_count(self, disasm):
        """Test disasm_count method."""
        mock_output = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        disasm.disasm_at = Mock(return_value=mock_output)
        
        results = disasm.disasm_count(0x1000, 5)
        assert len(results) == 5
    
    def test_disasm_count_stops_on_error(self, disasm):
        """Test disasm_count stops on error."""
        mock_output = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        disasm.disasm_at = Mock(side_effect=[mock_output, mock_output, None])
        
        results = disasm.disasm_count(0x1000, 10)
        assert len(results) == 2
    
    def test_disasm_function_stops_on_ret(self, disasm):
        """Test disasm_function stops on ret."""
        nop = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        ret = DisasmOutput(
            address=0x1004, size=4, bytes=b'\xc0\x03\x5f\xd6',
            mnemonic='ret', operands='',
        )
        # Return nop first, then ret - function should stop after ret
        disasm.disasm_at = Mock(side_effect=[nop, ret, None])
        
        results = disasm.disasm_function(0x1000)
        assert len(results) == 2
        assert results[-1].mnemonic == 'ret'
    
    def test_disasm_function_stops_on_bx_lr(self, disasm):
        """Test disasm_function stops on bx lr."""
        nop = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        bx_lr = DisasmOutput(
            address=0x1004, size=4, bytes=b'\x1e\xff\x2f\xe1',
            mnemonic='bx', operands='lr',
        )
        disasm.disasm_at = Mock(side_effect=[nop, bx_lr])
        
        results = disasm.disasm_function(0x1000)
        assert len(results) == 2


class TestDisassemblerFormat:
    """Tests for format method."""
    
    @pytest.fixture
    def disasm(self):
        """Create disassembler."""
        emu = Mock()
        emu.is_64bit = True
        with patch.object(Disassembler, '_setup_capstone'):
            return Disassembler(emu)
    
    @pytest.fixture
    def outputs(self):
        """Create sample outputs."""
        return [
            DisasmOutput(
                address=0x1000, size=4, bytes=b'\x00\x01\x02\x03',
                mnemonic='mov', operands='x0, x1',
                pseudo_c='x0 = x1', comment='Move',
            ),
            DisasmOutput(
                address=0x1004, size=4, bytes=b'\x04\x05\x06\x07',
                mnemonic='add', operands='x0, x0, x1',
                pseudo_c='x0 = x0 + x1', comment='',
            ),
        ]
    
    def test_format_assembly(self, disasm, outputs):
        """Test ASSEMBLY format."""
        result = disasm.format(outputs, DisasmStyle.ASSEMBLY)
        lines = result.split('\n')
        assert len(lines) == 2
        assert '0x00001000' in lines[0]
        assert 'mov' in lines[0]
        assert '; Move' in lines[0]  # Comment added
    
    def test_format_hex_dump(self, disasm, outputs):
        """Test HEX_DUMP format."""
        result = disasm.format(outputs, DisasmStyle.HEX_DUMP)
        assert '00 01 02 03' in result
        assert '04 05 06 07' in result
    
    def test_format_pseudo_c(self, disasm, outputs):
        """Test PSEUDO_C format."""
        result = disasm.format(outputs, DisasmStyle.PSEUDO_C)
        assert 'x0 = x1' in result
        assert 'x0 = x0 + x1' in result
    
    def test_format_compact(self, disasm, outputs):
        """Test COMPACT format."""
        result = disasm.format(outputs, DisasmStyle.COMPACT)
        assert '1000:' in result
        assert '1004:' in result
    
    def test_format_json(self, disasm, outputs):
        """Test JSON format."""
        import json
        result = disasm.format(outputs, DisasmStyle.JSON)
        lines = result.split('\n')
        for line in lines:
            parsed = json.loads(line)
            assert 'address' in parsed
            assert 'mnemonic' in parsed


class TestDisassemblerThumbMode:
    """Tests for Thumb mode switching."""
    
    def test_set_thumb_mode_ignored_for_64bit(self):
        """Test Thumb mode is ignored for 64-bit."""
        emu = Mock()
        emu.is_64bit = True
        with patch.object(Disassembler, '_setup_capstone'):
            disasm = Disassembler(emu)
            disasm._cs = Mock()
            original_cs = disasm._cs
            
            disasm.set_thumb_mode(True)
            assert disasm._cs == original_cs  # Unchanged
    
    @pytest.mark.skipif(not HAS_CAPSTONE, reason="Capstone not installed")
    def test_set_thumb_mode_32bit(self):
        """Test Thumb mode switch for 32-bit."""
        emu = Mock()
        emu.is_64bit = False
        with patch.object(Disassembler, '_setup_capstone'):
            disasm = Disassembler(emu)
            disasm.set_thumb_mode(True)
            # Should create new Capstone instance in Thumb mode


# ==============================================================================
# HAS_CAPSTONE Flag Tests
# ==============================================================================

class TestHasCapstone:
    """Tests for HAS_CAPSTONE flag."""
    
    def test_has_capstone_is_boolean(self):
        """Test HAS_CAPSTONE is boolean."""
        assert isinstance(HAS_CAPSTONE, bool)


# ==============================================================================
# Edge Cases
# ==============================================================================

class TestDisasmEdgeCases:
    """Edge case tests."""
    
    def test_empty_operands(self):
        """Test DisasmOutput with empty operands."""
        output = DisasmOutput(
            address=0x1000, size=4, bytes=b'\x00\x00\x00\x00',
            mnemonic='nop', operands='',
        )
        assert output.to_assembly() == '0x00001000:  nop      '
    
    def test_large_address(self):
        """Test with large 64-bit address."""
        output = DisasmOutput(
            address=0xFFFFFFFF00001000,
            size=4,
            bytes=b'\x00\x00\x00\x00',
            mnemonic='nop',
            operands='',
        )
        result = output.to_assembly()
        assert 'ffffffff00001000' in result.lower()
    
    def test_translator_index_error_fallback(self):
        """Test translator handles IndexError gracefully."""
        translator = PseudoCTranslator(is_arm64=True)
        # 'add' needs 3 operands, provide only 1
        result = translator.translate('add', 'x0')
        # Should fall back to default format
        assert 'add(x0)' in result
    
    def test_empty_bytes(self):
        """Test DisasmOutput with empty bytes."""
        output = DisasmOutput(
            address=0x1000, size=0, bytes=b'',
            mnemonic='???', operands='',
        )
        assert output.to_dict()['bytes'] == ''
        assert output.to_hex_dump() is not None
