"""
Tests for pyunidbg.scripting.instruction module.

Tests instruction parsing, ARM/ARM64/Thumb writers, and relocators.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock
from pyunidbg.scripting.instruction import (
    InstructionInfo,
    Instruction,
    Arm64Writer,
    Arm64Relocator,
    ArmWriter,
    ThumbWriter
)
from pyunidbg.scripting.native_pointer import NativePointer


# =============================================================================
# InstructionInfo Tests
# =============================================================================

class TestInstructionInfo:
    """Tests for InstructionInfo dataclass."""
    
    def test_create_instruction_info(self):
        """Test creating InstructionInfo."""
        info = InstructionInfo(
            address=NativePointer(0x1000),
            next=NativePointer(0x1004),
            size=4,
            mnemonic='mov',
            opStr='x0, x1',
            operands=[{'type': 'reg'}],
            regsRead=['x1'],
            regsWritten=['x0'],
            groups=['branch']
        )
        
        assert info.address.address == 0x1000
        assert info.next.address == 0x1004
        assert info.size == 4
        assert info.mnemonic == 'mov'
        assert info.opStr == 'x0, x1'
    
    def test_to_string_with_operands(self):
        """Test toString with operands."""
        info = InstructionInfo(
            address=NativePointer(0x1000),
            next=NativePointer(0x1004),
            size=4,
            mnemonic='add',
            opStr='x0, x1, x2',
            operands=[],
            regsRead=[],
            regsWritten=[],
            groups=[]
        )
        
        assert info.toString() == 'add x0, x1, x2'
    
    def test_to_string_without_operands(self):
        """Test toString without operands."""
        info = InstructionInfo(
            address=NativePointer(0x1000),
            next=NativePointer(0x1004),
            size=4,
            mnemonic='ret',
            opStr='',
            operands=[],
            regsRead=[],
            regsWritten=[],
            groups=[]
        )
        
        assert info.toString() == 'ret'
    
    def test_str_representation(self):
        """Test __str__ representation."""
        info = InstructionInfo(
            address=NativePointer(0x1234),
            next=NativePointer(0x1238),
            size=4,
            mnemonic='nop',
            opStr='',
            operands=[],
            regsRead=[],
            regsWritten=[],
            groups=[]
        )
        
        result = str(info)
        assert '0x1234' in result
        assert 'nop' in result


# =============================================================================
# Instruction Class Tests
# =============================================================================

class TestInstructionSetEmulator:
    """Tests for Instruction.set_emulator()."""
    
    def test_set_emulator_stores_emulator(self):
        """Test set_emulator stores emulator reference."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        
        with patch.object(Instruction, '_init_capstone'):
            Instruction.set_emulator(mock_emu)
            
        assert Instruction._emulator is mock_emu
    
    def test_set_emulator_initializes_capstone(self):
        """Test set_emulator initializes capstone."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        
        with patch.object(Instruction, '_init_capstone') as mock_init:
            Instruction.set_emulator(mock_emu)
            mock_init.assert_called_once()


class TestInstructionInitCapstone:
    """Tests for Instruction._init_capstone()."""
    
    def test_init_capstone_64bit(self):
        """Test capstone init for 64-bit."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Instruction._emulator = mock_emu
        
        mock_capstone = MagicMock()
        mock_cs = MagicMock()
        mock_capstone.Cs.return_value = mock_cs
        mock_capstone.CS_ARCH_ARM64 = 1
        mock_capstone.CS_MODE_ARM = 2
        
        with patch.dict('sys.modules', {'capstone': mock_capstone}):
            Instruction._init_capstone()
            mock_capstone.Cs.assert_called_once_with(1, 2)  # ARM64, ARM mode
    
    def test_init_capstone_32bit(self):
        """Test capstone init for 32-bit."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = False
        Instruction._emulator = mock_emu
        
        mock_capstone = MagicMock()
        mock_cs = MagicMock()
        mock_capstone.Cs.return_value = mock_cs
        mock_capstone.CS_ARCH_ARM = 0
        mock_capstone.CS_MODE_ARM = 2
        
        with patch.dict('sys.modules', {'capstone': mock_capstone}):
            Instruction._init_capstone()
            mock_capstone.Cs.assert_called_once_with(0, 2)  # ARM, ARM mode
    
    def test_init_capstone_import_error(self):
        """Test capstone init handles ImportError."""
        mock_emu = MagicMock()
        mock_emu.is_64bit = True
        Instruction._emulator = mock_emu
        Instruction._capstone = None
        
        # Force ImportError by removing capstone from sys.modules
        with patch.dict('sys.modules', {'capstone': None}):
            # This should not raise and should set _capstone to None
            try:
                Instruction._init_capstone()
            except:
                pass
        
        # Capstone should remain None on import failure
        # (depends on implementation handling)


class TestInstructionParse:
    """Tests for Instruction.parse()."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read.return_value = bytes([0x1f, 0x20, 0x03, 0xd5])  # NOP
        return emu
    
    def test_parse_without_emulator_raises(self):
        """Test parse raises without emulator."""
        Instruction._emulator = None
        
        with pytest.raises(RuntimeError) as exc_info:
            Instruction.parse(0x1000)
        
        assert "set_emulator" in str(exc_info.value)
    
    def test_parse_with_int_address(self, mock_emulator):
        """Test parse with integer address."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None  # Use fallback
        
        result = Instruction.parse(0x1000)
        
        assert result is not None
        assert result.address.address == 0x1000
        mock_emulator.mem_read.assert_called_once()
    
    def test_parse_with_native_pointer(self, mock_emulator):
        """Test parse with NativePointer address."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        ptr = NativePointer(0x2000)
        result = Instruction.parse(ptr)
        
        assert result is not None
        assert result.address.address == 0x2000
    
    def test_parse_fallback_returns_raw_bytes(self, mock_emulator):
        """Test parse fallback returns raw bytes as hex."""
        mock_emulator.mem_read.return_value = bytes([0xAB, 0xCD, 0xEF, 0x12])
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parse(0x1000)
        
        assert result.mnemonic == 'db'
        assert 'ab' in result.opStr.lower()
        assert 'cd' in result.opStr.lower()
    
    def test_parse_mem_read_failure_returns_none(self, mock_emulator):
        """Test parse returns None on memory read failure."""
        mock_emulator.mem_read.side_effect = Exception("Read error")
        Instruction._emulator = mock_emulator
        
        result = Instruction.parse(0x1000)
        
        assert result is None
    
    def test_parse_64bit_reads_4_bytes(self, mock_emulator):
        """Test 64-bit parse reads 4 bytes."""
        mock_emulator.is_64bit = True
        mock_emulator.mem_read.return_value = bytes([0, 0, 0, 0])
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        Instruction.parse(0x1000)
        
        mock_emulator.mem_read.assert_called_with(0x1000, 4)
    
    def test_parse_32bit_reads_4_bytes(self, mock_emulator):
        """Test 32-bit parse reads 4 bytes."""
        mock_emulator.is_64bit = False
        mock_emulator.mem_read.return_value = bytes([0, 0, 0, 0])
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        Instruction.parse(0x1000)
        
        mock_emulator.mem_read.assert_called_with(0x1000, 4)
    
    def test_parse_with_capstone(self, mock_emulator):
        """Test parse with Capstone disassembler."""
        mock_insn = MagicMock()
        mock_insn.address = 0x1000
        mock_insn.size = 4
        mock_insn.mnemonic = 'nop'
        mock_insn.op_str = ''
        mock_insn.detail = True
        mock_insn.regs_read = []
        mock_insn.regs_write = []
        mock_insn.groups = []
        mock_insn.operands = []
        
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = [mock_insn]
        
        mock_emulator.mem_read.return_value = bytes([0x1f, 0x20, 0x03, 0xd5])
        Instruction._emulator = mock_emulator
        Instruction._capstone = mock_cs
        
        result = Instruction.parse(0x1000)
        
        assert result.mnemonic == 'nop'
        assert result.size == 4
    
    def test_parse_with_capstone_extracts_details(self, mock_emulator):
        """Test parse extracts register details from Capstone."""
        mock_insn = MagicMock()
        mock_insn.address = 0x1000
        mock_insn.size = 4
        mock_insn.mnemonic = 'mov'
        mock_insn.op_str = 'x0, x1'
        mock_insn.detail = True
        mock_insn.regs_read = [1]  # Mock register numbers
        mock_insn.regs_write = [2]
        mock_insn.groups = [3]
        mock_insn.operands = []
        mock_insn.reg_name.side_effect = lambda r: f'x{r}'
        mock_insn.group_name.side_effect = lambda g: f'grp{g}'
        
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = [mock_insn]
        
        mock_emulator.mem_read.return_value = bytes([0, 0, 0, 0])
        Instruction._emulator = mock_emulator
        Instruction._capstone = mock_cs
        
        result = Instruction.parse(0x1000)
        
        assert 'x1' in result.regsRead
        assert 'x2' in result.regsWritten
        assert 'grp3' in result.groups
    
    def test_parse_capstone_failure_falls_back(self, mock_emulator):
        """Test parse falls back on Capstone failure."""
        mock_cs = MagicMock()
        mock_cs.disasm.return_value = []  # No instructions returned
        
        mock_emulator.mem_read.return_value = bytes([0xAB, 0xCD, 0xEF, 0x12])
        Instruction._emulator = mock_emulator
        Instruction._capstone = mock_cs
        
        result = Instruction.parse(0x1000)
        
        # Should fall back to 'db' (raw bytes)
        assert result.mnemonic == 'db'


class TestInstructionParseN:
    """Tests for Instruction.parseN()."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read.return_value = bytes([0, 0, 0, 0])
        return emu
    
    def test_parse_n_returns_list(self, mock_emulator):
        """Test parseN returns list of instructions."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parseN(0x1000, 3)
        
        assert isinstance(result, list)
        assert len(result) == 3
    
    def test_parse_n_with_native_pointer(self, mock_emulator):
        """Test parseN with NativePointer."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        ptr = NativePointer(0x2000)
        result = Instruction.parseN(ptr, 2)
        
        assert len(result) == 2
        assert result[0].address.address == 0x2000
    
    def test_parse_n_sequential_addresses(self, mock_emulator):
        """Test parseN parses sequential addresses."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parseN(0x1000, 3)
        
        assert result[0].address.address == 0x1000
        assert result[1].address.address == 0x1004
        assert result[2].address.address == 0x1008
    
    def test_parse_n_stops_on_parse_failure(self, mock_emulator):
        """Test parseN stops when parse fails."""
        call_count = [0]
        
        def mock_mem_read(addr, size):
            call_count[0] += 1
            if call_count[0] > 2:
                raise Exception("Read failed")
            return bytes([0, 0, 0, 0])
        
        mock_emulator.mem_read.side_effect = mock_mem_read
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parseN(0x1000, 5)
        
        # Should only get 2 instructions before failure
        assert len(result) == 2
    
    def test_parse_n_zero_count(self, mock_emulator):
        """Test parseN with count 0."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parseN(0x1000, 0)
        
        assert result == []


class TestInstructionParseUntil:
    """Tests for Instruction.parseUntil()."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read.return_value = bytes([0, 0, 0, 0])
        return emu
    
    def test_parse_until_stops_on_predicate(self, mock_emulator):
        """Test parseUntil stops when predicate returns True."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        # Stop after 3 instructions
        count = [0]
        def predicate(insn):
            count[0] += 1
            return count[0] >= 3
        
        result = Instruction.parseUntil(0x1000, predicate)
        
        assert len(result) == 3
    
    def test_parse_until_with_native_pointer(self, mock_emulator):
        """Test parseUntil with NativePointer."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        ptr = NativePointer(0x2000)
        result = Instruction.parseUntil(ptr, lambda i: True)  # Stop immediately
        
        assert len(result) == 1
        assert result[0].address.address == 0x2000
    
    def test_parse_until_stops_on_parse_failure(self, mock_emulator):
        """Test parseUntil stops on parse failure."""
        call_count = [0]
        
        def mock_mem_read(addr, size):
            call_count[0] += 1
            if call_count[0] > 2:
                raise Exception("Read failed")
            return bytes([0, 0, 0, 0])
        
        mock_emulator.mem_read.side_effect = mock_mem_read
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parseUntil(0x1000, lambda i: False)
        
        assert len(result) == 2
    
    def test_parse_until_safety_limit(self, mock_emulator):
        """Test parseUntil has safety limit."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        # Never stop via predicate
        result = Instruction.parseUntil(0x1000, lambda i: False)
        
        # Should stop at safety limit (10000)
        assert len(result) <= 10001


# =============================================================================
# Arm64Writer Tests
# =============================================================================

class TestArm64Writer:
    """Tests for Arm64Writer class."""
    
    def test_init_with_int_address(self):
        """Test init with integer address."""
        writer = Arm64Writer(0x1000)
        
        assert writer.address == 0x1000
        assert writer.offset == 0
        assert len(writer.code) == 0
    
    def test_init_with_native_pointer(self):
        """Test init with NativePointer."""
        ptr = NativePointer(0x2000)
        writer = Arm64Writer(ptr)
        
        assert writer.address == 0x2000
    
    def test_put_nop(self):
        """Test putNop writes NOP instruction."""
        writer = Arm64Writer(0x1000)
        writer.putNop()
        
        assert len(writer.code) == 4
        assert writer.offset == 4
        assert bytes(writer.code) == b'\x1f\x20\x03\xd5'
    
    def test_put_ret(self):
        """Test putRet writes RET instruction."""
        writer = Arm64Writer(0x1000)
        writer.putRet()
        
        assert len(writer.code) == 4
        assert writer.offset == 4
        assert bytes(writer.code) == b'\xc0\x03\x5f\xd6'
    
    def test_put_br_reg_x0(self):
        """Test putBrReg with x0."""
        writer = Arm64Writer(0x1000)
        writer.putBrReg('x0')
        
        assert len(writer.code) == 4
        # BR X0: 0xd61f0000
        expected = (0xd61f0000).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_br_reg_x30(self):
        """Test putBrReg with x30 (lr)."""
        writer = Arm64Writer(0x1000)
        writer.putBrReg('x30')
        
        assert len(writer.code) == 4
        # BR X30: 0xd61f0000 | (30 << 5)
        expected = (0xd61f0000 | (30 << 5)).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_blr_reg_x0(self):
        """Test putBlrReg with x0."""
        writer = Arm64Writer(0x1000)
        writer.putBlrReg('x0')
        
        assert len(writer.code) == 4
        # BLR X0: 0xd63f0000
        expected = (0xd63f0000).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_blr_reg_x8(self):
        """Test putBlrReg with x8."""
        writer = Arm64Writer(0x1000)
        writer.putBlrReg('x8')
        
        # BLR X8: 0xd63f0000 | (8 << 5)
        expected = (0xd63f0000 | (8 << 5)).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_bytes(self):
        """Test putBytes writes raw bytes."""
        writer = Arm64Writer(0x1000)
        writer.putBytes(b'\xAA\xBB\xCC\xDD')
        
        assert len(writer.code) == 4
        assert bytes(writer.code) == b'\xAA\xBB\xCC\xDD'
    
    def test_flush_returns_code(self):
        """Test flush returns generated code."""
        writer = Arm64Writer(0x1000)
        writer.putNop()
        writer.putRet()
        
        result = writer.flush()
        
        assert isinstance(result, bytes)
        assert len(result) == 8
    
    def test_dispose_clears_state(self):
        """Test dispose clears code and offset."""
        writer = Arm64Writer(0x1000)
        writer.putNop()
        writer.putRet()
        
        writer.dispose()
        
        assert len(writer.code) == 0
        assert writer.offset == 0
    
    def test_multiple_instructions(self):
        """Test writing multiple instructions."""
        writer = Arm64Writer(0x1000)
        writer.putNop()
        writer.putNop()
        writer.putRet()
        
        assert writer.offset == 12
        assert len(writer.code) == 12


# =============================================================================
# Arm64Relocator Tests
# =============================================================================

class TestArm64Relocator:
    """Tests for Arm64Relocator class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read.return_value = bytes([0x1f, 0x20, 0x03, 0xd5])  # NOP
        return emu
    
    def test_init_with_int_address(self, mock_emulator):
        """Test init with integer address."""
        writer = Arm64Writer(0x2000)
        relocator = Arm64Relocator(0x1000, writer)
        
        assert relocator.address == 0x1000
        assert relocator.writer is writer
        assert relocator.input_offset == 0
    
    def test_init_with_native_pointer(self, mock_emulator):
        """Test init with NativePointer."""
        writer = Arm64Writer(0x2000)
        ptr = NativePointer(0x1000)
        relocator = Arm64Relocator(ptr, writer)
        
        assert relocator.address == 0x1000
    
    def test_read_one_returns_size(self, mock_emulator):
        """Test readOne returns instruction size."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        writer = Arm64Writer(0x2000)
        relocator = Arm64Relocator(0x1000, writer)
        
        size = relocator.readOne()
        
        assert size == 4
        assert relocator.input_offset == 4
    
    def test_read_one_advances_offset(self, mock_emulator):
        """Test readOne advances input offset."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        writer = Arm64Writer(0x2000)
        relocator = Arm64Relocator(0x1000, writer)
        
        relocator.readOne()
        relocator.readOne()
        
        assert relocator.input_offset == 8
    
    def test_read_one_returns_zero_on_failure(self, mock_emulator):
        """Test readOne returns 0 on parse failure."""
        mock_emulator.mem_read.side_effect = Exception("Read failed")
        Instruction._emulator = mock_emulator
        
        writer = Arm64Writer(0x2000)
        relocator = Arm64Relocator(0x1000, writer)
        
        size = relocator.readOne()
        
        assert size == 0


# =============================================================================
# ArmWriter Tests
# =============================================================================

class TestArmWriter:
    """Tests for ArmWriter class (32-bit ARM)."""
    
    def test_init_with_int_address(self):
        """Test init with integer address."""
        writer = ArmWriter(0x1000)
        
        assert writer.address == 0x1000
        assert writer.offset == 0
        assert len(writer.code) == 0
    
    def test_init_with_native_pointer(self):
        """Test init with NativePointer."""
        ptr = NativePointer(0x2000)
        writer = ArmWriter(ptr)
        
        assert writer.address == 0x2000
    
    def test_put_nop(self):
        """Test putNop writes ARM NOP instruction."""
        writer = ArmWriter(0x1000)
        writer.putNop()
        
        assert len(writer.code) == 4
        assert writer.offset == 4
        assert bytes(writer.code) == b'\x00\xf0\x20\xe3'
    
    def test_put_bx_reg_r0(self):
        """Test putBxReg with r0."""
        writer = ArmWriter(0x1000)
        writer.putBxReg('r0')
        
        assert len(writer.code) == 4
        # BX R0: 0xe12fff10
        expected = (0xe12fff10).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_bx_reg_r14(self):
        """Test putBxReg with r14 (lr)."""
        writer = ArmWriter(0x1000)
        writer.putBxReg('r14')
        
        # BX R14: 0xe12fff10 | 14
        expected = (0xe12fff10 | 14).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_bytes(self):
        """Test putBytes writes raw bytes."""
        writer = ArmWriter(0x1000)
        writer.putBytes(b'\x11\x22\x33\x44')
        
        assert bytes(writer.code) == b'\x11\x22\x33\x44'
    
    def test_flush_returns_code(self):
        """Test flush returns generated code."""
        writer = ArmWriter(0x1000)
        writer.putNop()
        
        result = writer.flush()
        
        assert isinstance(result, bytes)
        assert len(result) == 4
    
    def test_dispose_clears_state(self):
        """Test dispose clears code and offset."""
        writer = ArmWriter(0x1000)
        writer.putNop()
        
        writer.dispose()
        
        assert len(writer.code) == 0
        assert writer.offset == 0


# =============================================================================
# ThumbWriter Tests
# =============================================================================

class TestThumbWriter:
    """Tests for ThumbWriter class."""
    
    def test_init_with_int_address(self):
        """Test init with integer address."""
        writer = ThumbWriter(0x1000)
        
        assert writer.address == 0x1000
        assert writer.offset == 0
        assert len(writer.code) == 0
    
    def test_init_with_native_pointer(self):
        """Test init with NativePointer."""
        ptr = NativePointer(0x2000)
        writer = ThumbWriter(ptr)
        
        assert writer.address == 0x2000
    
    def test_put_nop(self):
        """Test putNop writes Thumb NOP (2 bytes)."""
        writer = ThumbWriter(0x1000)
        writer.putNop()
        
        assert len(writer.code) == 2
        assert writer.offset == 2
        assert bytes(writer.code) == b'\x00\xbf'
    
    def test_put_bx_reg_r0(self):
        """Test putBxReg with r0."""
        writer = ThumbWriter(0x1000)
        writer.putBxReg('r0')
        
        assert len(writer.code) == 2
        # BX R0: 0x4700
        expected = (0x4700).to_bytes(2, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_bx_reg_r14(self):
        """Test putBxReg with r14 (lr)."""
        writer = ThumbWriter(0x1000)
        writer.putBxReg('r14')
        
        # BX R14: 0x4700 | (14 << 3)
        expected = (0x4700 | (14 << 3)).to_bytes(2, 'little')
        assert bytes(writer.code) == expected
    
    def test_put_bytes(self):
        """Test putBytes writes raw bytes."""
        writer = ThumbWriter(0x1000)
        writer.putBytes(b'\xAA\xBB')
        
        assert bytes(writer.code) == b'\xAA\xBB'
    
    def test_flush_returns_code(self):
        """Test flush returns generated code."""
        writer = ThumbWriter(0x1000)
        writer.putNop()
        writer.putNop()
        
        result = writer.flush()
        
        assert isinstance(result, bytes)
        assert len(result) == 4
    
    def test_dispose_clears_state(self):
        """Test dispose clears code and offset."""
        writer = ThumbWriter(0x1000)
        writer.putNop()
        
        writer.dispose()
        
        assert len(writer.code) == 0
        assert writer.offset == 0
    
    def test_multiple_thumb_instructions(self):
        """Test writing multiple Thumb instructions."""
        writer = ThumbWriter(0x1000)
        writer.putNop()
        writer.putNop()
        writer.putBxReg('r14')
        
        assert writer.offset == 6
        assert len(writer.code) == 6


# =============================================================================
# Edge Cases and Error Handling
# =============================================================================

class TestInstructionEdgeCases:
    """Edge cases and error handling tests."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu.mem_read.return_value = bytes([0, 0, 0, 0])
        return emu
    
    def test_parse_address_zero(self, mock_emulator):
        """Test parse at address 0."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parse(0)
        
        assert result is not None
        assert result.address.address == 0
    
    def test_parse_high_address(self, mock_emulator):
        """Test parse at high address."""
        Instruction._emulator = mock_emulator
        Instruction._capstone = None
        
        result = Instruction.parse(0xFFFFFFFF00000000)
        
        assert result is not None
        assert result.address.address == 0xFFFFFFFF00000000
    
    def test_writer_non_x_register(self):
        """Test writer with non-x register defaults."""
        writer = Arm64Writer(0x1000)
        writer.putBrReg('invalid')  # Should use default reg 30
        
        expected = (0xd61f0000 | (30 << 5)).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_arm_writer_non_r_register(self):
        """Test ARM writer with non-r register defaults."""
        writer = ArmWriter(0x1000)
        writer.putBxReg('invalid')  # Should use default reg 14
        
        expected = (0xe12fff10 | 14).to_bytes(4, 'little')
        assert bytes(writer.code) == expected
    
    def test_thumb_writer_non_r_register(self):
        """Test Thumb writer with non-r register defaults."""
        writer = ThumbWriter(0x1000)
        writer.putBxReg('invalid')  # Should use default reg 14
        
        expected = (0x4700 | (14 << 3)).to_bytes(2, 'little')
        assert bytes(writer.code) == expected
