"""Tests for RISC-V architecture support."""

import pytest
import struct

from pyunidbg.arch.riscv import (
    RISCVMode,
    RISCVExtension,
    RISCVPrivilegeLevel,
    RISCVCallingConvention,
    RISCVRegister,
    RISCVCSR,
    RISCVRegisters,
    RISCVStackFrame,
    RISCVStack,
    RISCVCallingConventionHandler,
    RISCVInstructionType,
    RISCVInstruction,
    RISCVInstructionDecoder,
    RISCVEmulator,
    create_riscv_emulator,
)


# =============================================================================
# RISCVMode Tests
# =============================================================================

class TestRISCVMode:
    """Tests for RISCVMode enum."""
    
    def test_rv32(self):
        """Test 32-bit mode."""
        mode = RISCVMode.RV32
        assert mode.name == "RV32"
    
    def test_rv64(self):
        """Test 64-bit mode."""
        mode = RISCVMode.RV64
        assert mode.name == "RV64"
    
    def test_rv128(self):
        """Test 128-bit mode."""
        mode = RISCVMode.RV128
        assert mode.name == "RV128"
    
    def test_modes_are_distinct(self):
        """Test that modes are distinct."""
        assert RISCVMode.RV32 != RISCVMode.RV64


# =============================================================================
# RISCVExtension Tests
# =============================================================================

class TestRISCVExtension:
    """Tests for extension enum."""
    
    def test_base_integer(self):
        """Test base integer extension."""
        assert RISCVExtension.I.name == "I"
    
    def test_multiply(self):
        """Test multiply extension."""
        assert RISCVExtension.M.name == "M"
    
    def test_atomic(self):
        """Test atomic extension."""
        assert RISCVExtension.A.name == "A"
    
    def test_floating_point(self):
        """Test floating point extensions."""
        assert RISCVExtension.F.name == "F"
        assert RISCVExtension.D.name == "D"
    
    def test_compressed(self):
        """Test compressed extension."""
        assert RISCVExtension.C.name == "C"
    
    def test_vector(self):
        """Test vector extension."""
        assert RISCVExtension.V.name == "V"


# =============================================================================
# RISCVPrivilegeLevel Tests
# =============================================================================

class TestRISCVPrivilegeLevel:
    """Tests for privilege levels."""
    
    def test_user_mode(self):
        """Test user mode."""
        assert RISCVPrivilegeLevel.USER.value == 0
    
    def test_supervisor_mode(self):
        """Test supervisor mode."""
        assert RISCVPrivilegeLevel.SUPERVISOR.value == 1
    
    def test_machine_mode(self):
        """Test machine mode."""
        assert RISCVPrivilegeLevel.MACHINE.value == 3


# =============================================================================
# RISCVCallingConvention Tests
# =============================================================================

class TestRISCVCallingConvention:
    """Tests for calling conventions."""
    
    def test_lp64(self):
        """Test LP64 convention."""
        assert RISCVCallingConvention.LP64.name == "LP64"
    
    def test_lp64d(self):
        """Test LP64D convention."""
        assert RISCVCallingConvention.LP64D.name == "LP64D"
    
    def test_ilp32(self):
        """Test ILP32 convention."""
        assert RISCVCallingConvention.ILP32.name == "ILP32"
    
    def test_ilp32d(self):
        """Test ILP32D convention."""
        assert RISCVCallingConvention.ILP32D.name == "ILP32D"


# =============================================================================
# RISCVRegister Tests
# =============================================================================

class TestRISCVRegister:
    """Tests for register enum."""
    
    def test_zero_register(self):
        """Test x0/zero register."""
        assert RISCVRegister.ZERO == 0
    
    def test_argument_registers(self):
        """Test argument registers."""
        assert RISCVRegister.A0 == 10
        assert RISCVRegister.A7 == 17
    
    def test_saved_registers(self):
        """Test saved registers."""
        assert RISCVRegister.S0 == 8
        assert RISCVRegister.S11 == 27
    
    def test_temporary_registers(self):
        """Test temporary registers."""
        assert RISCVRegister.T0 == 5
        assert RISCVRegister.T6 == 31
    
    def test_special_registers(self):
        """Test special registers."""
        assert RISCVRegister.SP == 2
        assert RISCVRegister.RA == 1
        assert RISCVRegister.GP == 3
        assert RISCVRegister.TP == 4
    
    def test_pc_register(self):
        """Test program counter."""
        assert RISCVRegister.PC == 32


# =============================================================================
# RISCVCSR Tests
# =============================================================================

class TestRISCVCSR:
    """Tests for CSR enum."""
    
    def test_mstatus(self):
        """Test MSTATUS CSR."""
        assert RISCVCSR.MSTATUS == 0x300
    
    def test_mepc(self):
        """Test MEPC CSR."""
        assert RISCVCSR.MEPC == 0x341
    
    def test_mcause(self):
        """Test MCAUSE CSR."""
        assert RISCVCSR.MCAUSE == 0x342
    
    def test_mhartid(self):
        """Test MHARTID CSR."""
        assert RISCVCSR.MHARTID == 0xF14
    
    def test_cycle_counter(self):
        """Test CYCLE counter."""
        assert RISCVCSR.CYCLE == 0xC00


# =============================================================================
# RISCVRegisters Tests
# =============================================================================

class TestRISCVRegisters:
    """Tests for register state."""
    
    def test_default_values(self):
        """Test default register values."""
        regs = RISCVRegisters()
        assert regs.zero == 0
        assert regs.sp == 0
        assert regs.pc == 0
    
    def test_set_values(self):
        """Test setting register values."""
        regs = RISCVRegisters()
        regs.a0 = 0x1234
        regs.sp = 0x7FFF0000
        assert regs.a0 == 0x1234
        assert regs.sp == 0x7FFF0000
    
    def test_get_by_enum(self):
        """Test getting register by enum."""
        regs = RISCVRegisters()
        regs.a0 = 0x5678
        assert regs.get(RISCVRegister.A0) == 0x5678
    
    def test_get_zero_always_zero(self):
        """Test x0 always returns 0."""
        regs = RISCVRegisters()
        regs.zero = 0x1234  # Try to set it
        assert regs.get(RISCVRegister.ZERO) == 0
    
    def test_set_by_enum(self):
        """Test setting register by enum."""
        regs = RISCVRegisters()
        regs.set(RISCVRegister.A0, 0xABCD)
        assert regs.a0 == 0xABCD
    
    def test_set_zero_ignored(self):
        """Test setting x0 is ignored."""
        regs = RISCVRegisters()
        regs.set(RISCVRegister.ZERO, 0x1234)
        assert regs.get(RISCVRegister.ZERO) == 0
    
    def test_get_by_number(self):
        """Test getting register by number."""
        regs = RISCVRegisters()
        regs.t0 = 0x100
        assert regs.get_by_number(5) == 0x100  # t0 is x5
        assert regs.get_by_number(0) == 0  # x0
    
    def test_set_by_number(self):
        """Test setting register by number."""
        regs = RISCVRegisters()
        regs.set_by_number(10, 0x200)  # a0 is x10
        assert regs.a0 == 0x200
    
    def test_set_by_number_zero_ignored(self):
        """Test setting x0 by number is ignored."""
        regs = RISCVRegisters()
        regs.set_by_number(0, 0x1234)
        assert regs.get_by_number(0) == 0
    
    def test_fp_alias(self):
        """Test fp alias for s0."""
        regs = RISCVRegisters()
        regs.fp = 0x7FFF0000
        assert regs.s0 == 0x7FFF0000
        assert regs.fp == 0x7FFF0000
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        regs = RISCVRegisters()
        regs.a0 = 0x1000
        regs.ra = 0x2000
        d = regs.to_dict()
        assert d['a0'] == 0x1000
        assert d['ra'] == 0x2000
        assert d['zero'] == 0
    
    def test_from_dict(self):
        """Test creating from dictionary."""
        data = {'a0': 0x100, 'ra': 0x200, 'sp': 0x7FFF0000}
        regs = RISCVRegisters.from_dict(data)
        assert regs.a0 == 0x100
        assert regs.ra == 0x200


# =============================================================================
# RISCVStackFrame Tests
# =============================================================================

class TestRISCVStackFrame:
    """Tests for stack frames."""
    
    def test_default_values(self):
        """Test default frame values."""
        frame = RISCVStackFrame()
        assert frame.return_address == 0
        assert frame.saved_fp == 0
    
    def test_set_values(self):
        """Test setting frame values."""
        frame = RISCVStackFrame(
            return_address=0x401000,
            saved_fp=0x7FFF0000,
            frame_base=0x7FFF0010,
            frame_size=0x100,
        )
        assert frame.return_address == 0x401000
        assert frame.saved_fp == 0x7FFF0000
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        frame = RISCVStackFrame(return_address=0x1000)
        d = frame.to_dict()
        assert d['return_address'] == '0x1000'


# =============================================================================
# RISCVStack Tests
# =============================================================================

class TestRISCVStack:
    """Tests for stack management."""
    
    def test_default_mode(self):
        """Test default mode."""
        stack = RISCVStack()
        assert stack.mode == RISCVMode.RV64
        assert stack.pointer_size == 8
    
    def test_32bit_mode(self):
        """Test 32-bit mode."""
        stack = RISCVStack(RISCVMode.RV32)
        assert stack.pointer_size == 4
    
    def test_push_frame(self):
        """Test pushing a frame."""
        stack = RISCVStack()
        frame = stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        assert frame.return_address == 0x401000
        assert len(stack.frames) == 1
    
    def test_pop_frame(self):
        """Test popping a frame."""
        stack = RISCVStack()
        stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        frame = stack.pop_frame()
        assert frame is not None
        assert frame.return_address == 0x401000
        assert len(stack.frames) == 0
    
    def test_pop_empty(self):
        """Test popping from empty stack."""
        stack = RISCVStack()
        assert stack.pop_frame() is None
    
    def test_current_frame(self):
        """Test getting current frame."""
        stack = RISCVStack()
        stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        frame = stack.current_frame()
        assert frame.return_address == 0x401000
    
    def test_current_frame_empty(self):
        """Test current frame on empty stack."""
        stack = RISCVStack()
        assert stack.current_frame() is None
    
    def test_frame_count(self):
        """Test frame count."""
        stack = RISCVStack()
        assert stack.get_frame_count() == 0
        stack.push_frame(0x1000, 0, 0)
        stack.push_frame(0x2000, 0, 0)
        assert stack.get_frame_count() == 2
    
    def test_unwind(self):
        """Test stack unwinding."""
        stack = RISCVStack()
        for i in range(5):
            stack.push_frame(i * 0x1000, 0, 0)
        frames = stack.unwind(3)
        assert len(frames) == 3


# =============================================================================
# RISCVCallingConventionHandler Tests
# =============================================================================

class TestRISCVCallingConventionHandler:
    """Tests for calling convention handler."""
    
    def test_argument_registers(self):
        """Test argument registers."""
        handler = RISCVCallingConventionHandler()
        regs = handler.get_argument_registers()
        assert regs == ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'a6', 'a7']
    
    def test_return_registers(self):
        """Test return value registers."""
        handler = RISCVCallingConventionHandler()
        regs = handler.get_return_registers()
        assert regs == ['a0', 'a1']
    
    def test_callee_saved_registers(self):
        """Test callee-saved registers."""
        handler = RISCVCallingConventionHandler()
        saved = handler.get_callee_saved_registers()
        assert 's0' in saved
        assert 's11' in saved
    
    def test_caller_saved_registers(self):
        """Test caller-saved registers."""
        handler = RISCVCallingConventionHandler()
        caller = handler.get_caller_saved_registers()
        assert 't0' in caller
        assert 'ra' in caller
        assert 'a0' in caller
    
    def test_stack_alignment(self):
        """Test stack alignment requirement."""
        handler = RISCVCallingConventionHandler()
        assert handler.get_stack_alignment() == 16
    
    def test_setup_call(self):
        """Test setting up a call."""
        handler = RISCVCallingConventionHandler()
        regs = RISCVRegisters()
        pushed = []
        
        handler.setup_call(regs, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], pushed.append)
        
        assert regs.a0 == 1
        assert regs.a1 == 2
        assert regs.a7 == 8
        assert pushed == [10, 9]  # Stack args reversed
    
    def test_extract_arguments(self):
        """Test extracting arguments."""
        handler = RISCVCallingConventionHandler()
        regs = RISCVRegisters()
        regs.a0 = 1
        regs.a1 = 2
        regs.a2 = 3
        
        args = handler.extract_arguments(regs, lambda a, s: b'\x00' * s, 3)
        assert args == [1, 2, 3]


# =============================================================================
# RISCVInstruction Tests
# =============================================================================

class TestRISCVInstruction:
    """Tests for instruction representation."""
    
    def test_default_instruction(self):
        """Test default instruction."""
        insn = RISCVInstruction()
        assert insn.address == 0
        assert insn.size == 4
        assert insn.mnemonic == ""
    
    def test_instruction_values(self):
        """Test instruction with values."""
        insn = RISCVInstruction(
            address=0x401000,
            size=4,
            mnemonic='addi',
            operands='sp, sp, -32',
            bytes=b'\x13\x01\x01\xfe',
        )
        assert insn.address == 0x401000
        assert insn.mnemonic == 'addi'
    
    def test_is_compressed(self):
        """Test compressed instruction detection."""
        assert RISCVInstruction(size=2).is_compressed is True
        assert RISCVInstruction(size=4).is_compressed is False
    
    def test_is_branch(self):
        """Test branch detection."""
        assert RISCVInstruction(mnemonic='beq').is_branch is True
        assert RISCVInstruction(mnemonic='bne').is_branch is True
        assert RISCVInstruction(mnemonic='addi').is_branch is False
    
    def test_is_jump(self):
        """Test jump detection."""
        assert RISCVInstruction(mnemonic='jal').is_jump is True
        assert RISCVInstruction(mnemonic='jalr').is_jump is True
        assert RISCVInstruction(mnemonic='beq').is_jump is False
    
    def test_is_call(self):
        """Test call detection."""
        assert RISCVInstruction(mnemonic='jal', operands='ra, 0x1000').is_call is True
        assert RISCVInstruction(mnemonic='jal', operands='zero, 0x1000').is_call is False
    
    def test_is_return(self):
        """Test return detection."""
        assert RISCVInstruction(mnemonic='ret').is_return is True
        assert RISCVInstruction(mnemonic='jr', operands='ra').is_return is True
        assert RISCVInstruction(mnemonic='jr', operands='t0').is_return is False
    
    def test_is_ecall(self):
        """Test ecall detection."""
        assert RISCVInstruction(mnemonic='ecall').is_ecall is True
        assert RISCVInstruction(mnemonic='addi').is_ecall is False
    
    def test_is_ebreak(self):
        """Test ebreak detection."""
        assert RISCVInstruction(mnemonic='ebreak').is_ebreak is True
        assert RISCVInstruction(mnemonic='addi').is_ebreak is False
    
    def test_is_nop(self):
        """Test NOP detection."""
        assert RISCVInstruction(mnemonic='nop').is_nop is True
        assert RISCVInstruction(mnemonic='addi', operands='x0, x0, 0').is_nop is True
    
    def test_is_load(self):
        """Test load instruction detection."""
        assert RISCVInstruction(mnemonic='lw').is_load is True
        assert RISCVInstruction(mnemonic='ld').is_load is True
        assert RISCVInstruction(mnemonic='sw').is_load is False
    
    def test_is_store(self):
        """Test store instruction detection."""
        assert RISCVInstruction(mnemonic='sw').is_store is True
        assert RISCVInstruction(mnemonic='sd').is_store is True
        assert RISCVInstruction(mnemonic='lw').is_store is False
    
    def test_is_atomic(self):
        """Test atomic instruction detection."""
        assert RISCVInstruction(mnemonic='amoadd').is_atomic is True
        assert RISCVInstruction(mnemonic='lr').is_atomic is True
        assert RISCVInstruction(mnemonic='sc').is_atomic is True
    
    def test_to_string(self):
        """Test string representation."""
        insn = RISCVInstruction(mnemonic='addi', operands='sp, sp, -32')
        assert insn.to_string() == 'addi sp, sp, -32'
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        insn = RISCVInstruction(
            address=0x1000, mnemonic='nop', size=4, bytes=b'\x13\x00\x00\x00'
        )
        d = insn.to_dict()
        assert d['address'] == '0x1000'
        assert d['compressed'] is False


# =============================================================================
# RISCVInstructionDecoder Tests
# =============================================================================

class TestRISCVInstructionDecoder:
    """Tests for instruction decoder."""
    
    def test_decode_nop(self):
        """Test decoding NOP."""
        decoder = RISCVInstructionDecoder()
        # NOP is addi x0, x0, 0 = 0x00000013
        insn = decoder.decode(b'\x13\x00\x00\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
        assert insn.size == 4
    
    def test_decode_ecall(self):
        """Test decoding ECALL."""
        decoder = RISCVInstructionDecoder()
        # ECALL = 0x00000073
        insn = decoder.decode(b'\x73\x00\x00\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'ecall'
    
    def test_decode_ebreak(self):
        """Test decoding EBREAK."""
        decoder = RISCVInstructionDecoder()
        # EBREAK = 0x00100073
        insn = decoder.decode(b'\x73\x00\x10\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'ebreak'
    
    def test_decode_ret(self):
        """Test decoding RET."""
        decoder = RISCVInstructionDecoder()
        # RET = jalr x0, x1, 0 = 0x00008067
        insn = decoder.decode(b'\x67\x80\x00\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'ret'
    
    def test_decode_too_short(self):
        """Test decoding too short data."""
        decoder = RISCVInstructionDecoder()
        assert decoder.decode(b'\x13', 0) is None
    
    def test_decode_compressed(self):
        """Test decoding compressed instruction."""
        decoder = RISCVInstructionDecoder()
        # c.nop = 0x0001
        insn = decoder.decode(b'\x01\x00', 0x1000)
        assert insn is not None
        assert insn.size == 2
    
    def test_decode_stream(self):
        """Test decoding instruction stream."""
        decoder = RISCVInstructionDecoder()
        # Three NOPs
        code = b'\x13\x00\x00\x00' * 3
        instructions = decoder.decode_stream(code, 0x1000)
        assert len(instructions) == 3
        for insn in instructions:
            assert insn.mnemonic == 'nop'
    
    def test_decode_stream_max(self):
        """Test stream with max limit."""
        decoder = RISCVInstructionDecoder()
        code = b'\x13\x00\x00\x00' * 100
        instructions = decoder.decode_stream(code, 0, max_instructions=5)
        assert len(instructions) == 5
    
    def test_reg_name(self):
        """Test register name conversion."""
        decoder = RISCVInstructionDecoder()
        assert decoder._reg_name(0) == 'zero'
        assert decoder._reg_name(10) == 'a0'
        assert decoder._reg_name(2) == 'sp'
        assert decoder._reg_name(1) == 'ra'


# =============================================================================
# RISCVEmulator Tests
# =============================================================================

class TestRISCVEmulator:
    """Tests for RISC-V emulator."""
    
    def test_default_mode(self):
        """Test default mode."""
        emu = RISCVEmulator()
        assert emu.mode == RISCVMode.RV64
        assert emu.pointer_size == 8
    
    def test_32bit_mode(self):
        """Test 32-bit mode."""
        emu = RISCVEmulator(RISCVMode.RV32)
        assert emu.mode == RISCVMode.RV32
        assert emu.pointer_size == 4
    
    def test_extensions(self):
        """Test extensions."""
        emu = RISCVEmulator(extensions={RISCVExtension.I, RISCVExtension.M})
        assert emu.has_extension(RISCVExtension.I) is True
        assert emu.has_extension(RISCVExtension.M) is True
        assert emu.has_extension(RISCVExtension.F) is False
    
    def test_reset(self):
        """Test reset."""
        emu = RISCVEmulator()
        emu.registers.a0 = 0x1234
        emu.reset()
        assert emu.registers.a0 == 0
    
    def test_map_memory(self):
        """Test mapping memory."""
        emu = RISCVEmulator()
        emu.map_memory(0x1000, 0x100)
        data = emu.read_memory(0x1000, 4)
        assert data == b'\x00\x00\x00\x00'
    
    def test_map_memory_with_data(self):
        """Test mapping memory with data."""
        emu = RISCVEmulator()
        emu.map_memory(0x1000, 0x100, b'ABCD')
        data = emu.read_memory(0x1000, 4)
        assert data == b'ABCD'
    
    def test_write_memory(self):
        """Test writing memory."""
        emu = RISCVEmulator()
        emu.map_memory(0x1000, 0x100)
        emu.write_memory(0x1000, b'TEST')
        data = emu.read_memory(0x1000, 4)
        assert data == b'TEST'
    
    def test_csr_read_write(self):
        """Test CSR read/write."""
        emu = RISCVEmulator()
        emu.write_csr(RISCVCSR.MSTATUS, 0x1234)
        assert emu.read_csr(RISCVCSR.MSTATUS) == 0x1234
    
    def test_push_pop_64(self):
        """Test push/pop in 64-bit mode."""
        emu = RISCVEmulator()
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.sp = 0x7FFF0000
        
        emu.push(0x1234567890ABCDEF)
        assert emu.registers.sp == 0x7FFF0000 - 8
        
        value = emu.pop()
        assert value == 0x1234567890ABCDEF
        assert emu.registers.sp == 0x7FFF0000
    
    def test_push_pop_32(self):
        """Test push/pop in 32-bit mode."""
        emu = RISCVEmulator(RISCVMode.RV32)
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.sp = 0x7FFF0000
        
        emu.push(0x12345678)
        assert emu.registers.sp == 0x7FFF0000 - 4
        
        value = emu.pop()
        assert value == 0x12345678
    
    def test_add_instruction_hook(self):
        """Test adding instruction hook."""
        emu = RISCVEmulator()
        hook = lambda: None
        emu.add_instruction_hook(hook)
        assert hook in emu._instruction_hooks
    
    def test_add_memory_hook(self):
        """Test adding memory hook."""
        emu = RISCVEmulator()
        hook = lambda: None
        emu.add_memory_hook(hook)
        assert hook in emu._memory_hooks
    
    def test_add_ecall_hook(self):
        """Test adding ecall hook."""
        emu = RISCVEmulator()
        hook = lambda: None
        emu.add_ecall_hook(hook)
        assert hook in emu._ecall_hooks
    
    def test_get_instruction_at(self):
        """Test getting instruction at address."""
        emu = RISCVEmulator()
        # NOP = 0x00000013
        emu.map_memory(0x1000, 0x100, b'\x13\x00\x00\x00')
        insn = emu.get_instruction_at(0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
    
    def test_setup_stack(self):
        """Test setting up stack."""
        emu = RISCVEmulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        assert emu.registers.sp == 0x7FFF0000
        assert emu.registers.s0 == 0x7FFF0000  # fp = s0
    
    def test_call_function(self):
        """Test setting up function call."""
        emu = RISCVEmulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        
        emu.call_function(0x401000, [1, 2, 3, 4, 5, 6, 7, 8])
        
        assert emu.registers.pc == 0x401000
        assert emu.registers.a0 == 1
        assert emu.registers.a7 == 8
        assert emu.registers.ra == 0xDEADBEEF
    
    def test_get_return_value(self):
        """Test getting return value."""
        emu = RISCVEmulator()
        emu.registers.a0 = 42
        assert emu.get_return_value() == 42
    
    def test_get_misa(self):
        """Test getting MISA CSR value."""
        emu = RISCVEmulator(
            mode=RISCVMode.RV64,
            extensions={RISCVExtension.I, RISCVExtension.M, RISCVExtension.A}
        )
        misa = emu.get_misa()
        # Check MXL is 2 (RV64)
        assert (misa >> 62) == 2
        # Check I bit is set
        assert (misa & (1 << 8)) != 0
        # Check M bit is set
        assert (misa & (1 << 12)) != 0
    
    def test_max_address_64(self):
        """Test max address in 64-bit mode."""
        emu = RISCVEmulator()
        assert emu.max_address == 0xFFFFFFFFFFFFFFFF
    
    def test_max_address_32(self):
        """Test max address in 32-bit mode."""
        emu = RISCVEmulator(RISCVMode.RV32)
        assert emu.max_address == 0xFFFFFFFF
    
    def test_repr(self):
        """Test string representation."""
        emu = RISCVEmulator()
        emu.registers.pc = 0x401000
        repr_str = repr(emu)
        assert "RISCVEmulator" in repr_str
        assert "RV64" in repr_str


# =============================================================================
# create_riscv_emulator Tests
# =============================================================================

class TestCreateRISCVEmulator:
    """Tests for emulator factory function."""
    
    def test_default(self):
        """Test default creation."""
        emu = create_riscv_emulator()
        assert emu.mode == RISCVMode.RV64
    
    def test_32bit_mode(self):
        """Test 32-bit mode creation."""
        emu = create_riscv_emulator(mode="32")
        assert emu.mode == RISCVMode.RV32
    
    def test_lp64_convention(self):
        """Test LP64 convention."""
        emu = create_riscv_emulator(convention="lp64")
        assert emu.calling_convention.convention == RISCVCallingConvention.LP64
    
    def test_ilp32_convention(self):
        """Test ILP32 convention."""
        emu = create_riscv_emulator(convention="ilp32")
        assert emu.calling_convention.convention == RISCVCallingConvention.ILP32
    
    def test_extensions_list(self):
        """Test extensions as list."""
        emu = create_riscv_emulator(extensions=['i', 'm', 'a', 'f', 'd'])
        assert emu.has_extension(RISCVExtension.I)
        assert emu.has_extension(RISCVExtension.M)
        assert emu.has_extension(RISCVExtension.F)
        assert emu.has_extension(RISCVExtension.D)
    
    def test_default_extensions(self):
        """Test default extensions (IMAC)."""
        emu = create_riscv_emulator()
        assert emu.has_extension(RISCVExtension.I)
        assert emu.has_extension(RISCVExtension.M)
        assert emu.has_extension(RISCVExtension.A)
        assert emu.has_extension(RISCVExtension.C)
    
    def test_unknown_convention(self):
        """Test unknown convention defaults to LP64."""
        emu = create_riscv_emulator(convention="unknown")
        assert emu.calling_convention.convention == RISCVCallingConvention.LP64


# =============================================================================
# Integration Tests
# =============================================================================

class TestRISCVIntegration:
    """Integration tests for RISC-V support."""
    
    def test_full_function_call(self):
        """Test complete function call setup."""
        emu = create_riscv_emulator()
        emu.setup_stack(0x7FFFFFFFE000, 0x10000)
        
        # Set up a function call with 10 arguments
        # First 8 in registers, last 2 on stack
        emu.call_function(0x401000, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 0xDEADBEEF)
        
        # Check register arguments
        assert emu.registers.a0 == 1
        assert emu.registers.a7 == 8
        
        # Check PC and RA
        assert emu.registers.pc == 0x401000
        assert emu.registers.ra == 0xDEADBEEF
        
        # Check stack frame was created
        assert emu.stack.get_frame_count() == 1
    
    def test_zero_register_immutable(self):
        """Test that x0 is always 0."""
        regs = RISCVRegisters()
        
        # Various ways to try to modify x0
        regs.zero = 0x1234
        regs.set(RISCVRegister.ZERO, 0x5678)
        regs.set_by_number(0, 0xABCD)
        
        # Should always be 0
        assert regs.get(RISCVRegister.ZERO) == 0
        assert regs.get_by_number(0) == 0
    
    def test_stack_frame_tracking(self):
        """Test stack frame tracking."""
        emu = create_riscv_emulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        
        # Simulate nested function calls
        emu.call_function(0x401000, [1], 0x400100)
        emu.call_function(0x402000, [2], 0x401050)
        emu.call_function(0x403000, [3], 0x402050)
        
        assert emu.stack.get_frame_count() == 3
        
        frames = emu.stack.unwind()
        assert frames[0].return_address == 0x400100
        assert frames[1].return_address == 0x401050
        assert frames[2].return_address == 0x402050
    
    def test_instruction_stream_decode(self):
        """Test decoding an instruction stream."""
        decoder = RISCVInstructionDecoder()
        
        # Stream of NOPs
        code = b'\x13\x00\x00\x00' * 5
        
        instructions = decoder.decode_stream(code, 0x401000)
        
        assert len(instructions) == 5
        for insn in instructions:
            assert insn.mnemonic == 'nop'
    
    def test_memory_operations(self):
        """Test memory read/write operations."""
        emu = create_riscv_emulator()
        
        # Map and write
        emu.map_memory(0x1000, 0x1000)
        emu.write_memory(0x1000, b'Hello World!')
        
        # Read back
        data = emu.read_memory(0x1000, 12)
        assert data == b'Hello World!'
        
        # Read partial
        data = emu.read_memory(0x1006, 5)
        assert data == b'World'
    
    def test_32bit_emulation(self):
        """Test 32-bit mode emulation."""
        emu = create_riscv_emulator(mode="32", convention="ilp32")
        emu.setup_stack(0x7FFF0000, 0x1000)
        
        # Should have 4-byte pointers
        assert emu.pointer_size == 4
    
    def test_register_serialization(self):
        """Test register state serialization."""
        regs = RISCVRegisters()
        regs.a0 = 0x1000
        regs.ra = 0x2000
        regs.sp = 0x7FFF0000
        regs.pc = 0x401000
        
        # Convert to dict
        d = regs.to_dict()
        
        # Create from dict
        regs2 = RISCVRegisters.from_dict(d)
        
        assert regs2.a0 == regs.a0
        assert regs2.ra == regs.ra
        assert regs2.sp == regs.sp
        assert regs2.pc == regs.pc
    
    def test_mixed_instruction_sizes(self):
        """Test decoding mixed 16-bit and 32-bit instructions."""
        decoder = RISCVInstructionDecoder()
        
        # c.nop (2 bytes) + nop (4 bytes)
        code = b'\x01\x00' + b'\x13\x00\x00\x00'
        
        instructions = decoder.decode_stream(code, 0x1000)
        
        assert len(instructions) == 2
        assert instructions[0].size == 2
        assert instructions[1].size == 4
