"""Tests for MIPS architecture support."""

import pytest
import struct

from pyunidbg.arch.mips import (
    MIPSMode,
    MIPSCallingConvention,
    MIPSRegister,
    MIPSCoprocessorRegister,
    MIPSRegisters,
    MIPSStackFrame,
    MIPSStack,
    MIPSCallingConventionHandler,
    MIPSInstruction,
    MIPSInstructionDecoder,
    MIPSEmulator,
    create_mips_emulator,
)


# =============================================================================
# MIPSMode Tests
# =============================================================================

class TestMIPSMode:
    """Tests for MIPSMode enum."""
    
    def test_mips32(self):
        """Test 32-bit mode."""
        mode = MIPSMode.MIPS32
        assert mode.name == "MIPS32"
    
    def test_mips64(self):
        """Test 64-bit mode."""
        mode = MIPSMode.MIPS64
        assert mode.name == "MIPS64"
    
    def test_mips32_be(self):
        """Test 32-bit big endian mode."""
        mode = MIPSMode.MIPS32_BE
        assert mode.name == "MIPS32_BE"
    
    def test_mips64_be(self):
        """Test 64-bit big endian mode."""
        mode = MIPSMode.MIPS64_BE
        assert mode.name == "MIPS64_BE"
    
    def test_modes_are_distinct(self):
        """Test that modes are distinct."""
        assert MIPSMode.MIPS32 != MIPSMode.MIPS64
        assert MIPSMode.MIPS32 != MIPSMode.MIPS32_BE


# =============================================================================
# MIPSCallingConvention Tests
# =============================================================================

class TestMIPSCallingConvention:
    """Tests for calling conventions."""
    
    def test_o32(self):
        """Test O32 convention."""
        assert MIPSCallingConvention.O32.name == "O32"
    
    def test_n32(self):
        """Test N32 convention."""
        assert MIPSCallingConvention.N32.name == "N32"
    
    def test_n64(self):
        """Test N64 convention."""
        assert MIPSCallingConvention.N64.name == "N64"
    
    def test_eabi(self):
        """Test EABI convention."""
        assert MIPSCallingConvention.EABI.name == "EABI"


# =============================================================================
# MIPSRegister Tests
# =============================================================================

class TestMIPSRegister:
    """Tests for register enum."""
    
    def test_zero_register(self):
        """Test $zero register."""
        assert MIPSRegister.ZERO == 0
    
    def test_argument_registers(self):
        """Test argument registers."""
        assert MIPSRegister.A0 == 4
        assert MIPSRegister.A1 == 5
        assert MIPSRegister.A2 == 6
        assert MIPSRegister.A3 == 7
    
    def test_return_registers(self):
        """Test return value registers."""
        assert MIPSRegister.V0 == 2
        assert MIPSRegister.V1 == 3
    
    def test_saved_registers(self):
        """Test saved registers."""
        assert MIPSRegister.S0 == 16
        assert MIPSRegister.S7 == 23
    
    def test_temporary_registers(self):
        """Test temporary registers."""
        assert MIPSRegister.T0 == 8
        assert MIPSRegister.T9 == 25
    
    def test_special_registers(self):
        """Test special registers."""
        assert MIPSRegister.SP == 29
        assert MIPSRegister.RA == 31
        assert MIPSRegister.GP == 28
        assert MIPSRegister.FP == 30
    
    def test_pc_and_hilo(self):
        """Test PC and HI/LO registers."""
        assert MIPSRegister.PC == 32
        assert MIPSRegister.HI == 33
        assert MIPSRegister.LO == 34


# =============================================================================
# MIPSCoprocessorRegister Tests
# =============================================================================

class TestMIPSCoprocessorRegister:
    """Tests for coprocessor register enum."""
    
    def test_status_register(self):
        """Test status register."""
        assert MIPSCoprocessorRegister.STATUS == 12
    
    def test_cause_register(self):
        """Test cause register."""
        assert MIPSCoprocessorRegister.CAUSE == 13
    
    def test_epc_register(self):
        """Test EPC register."""
        assert MIPSCoprocessorRegister.EPC == 14
    
    def test_config_register(self):
        """Test config register."""
        assert MIPSCoprocessorRegister.CONFIG == 16


# =============================================================================
# MIPSRegisters Tests
# =============================================================================

class TestMIPSRegisters:
    """Tests for register state."""
    
    def test_default_values(self):
        """Test default register values."""
        regs = MIPSRegisters()
        assert regs.zero == 0
        assert regs.sp == 0
        assert regs.pc == 0
    
    def test_set_values(self):
        """Test setting register values."""
        regs = MIPSRegisters()
        regs.a0 = 0x1234
        regs.sp = 0x7FFF0000
        assert regs.a0 == 0x1234
        assert regs.sp == 0x7FFF0000
    
    def test_get_by_enum(self):
        """Test getting register by enum."""
        regs = MIPSRegisters()
        regs.v0 = 0x5678
        assert regs.get(MIPSRegister.V0) == 0x5678
    
    def test_get_zero_always_zero(self):
        """Test $zero always returns 0."""
        regs = MIPSRegisters()
        regs.zero = 0x1234  # Try to set it
        assert regs.get(MIPSRegister.ZERO) == 0
    
    def test_set_by_enum(self):
        """Test setting register by enum."""
        regs = MIPSRegisters()
        regs.set(MIPSRegister.A0, 0xABCD)
        assert regs.a0 == 0xABCD
    
    def test_set_zero_ignored(self):
        """Test setting $zero is ignored."""
        regs = MIPSRegisters()
        regs.set(MIPSRegister.ZERO, 0x1234)
        assert regs.get(MIPSRegister.ZERO) == 0
    
    def test_get_by_number(self):
        """Test getting register by number."""
        regs = MIPSRegisters()
        regs.t0 = 0x100
        assert regs.get_by_number(8) == 0x100
        assert regs.get_by_number(0) == 0  # $zero
    
    def test_set_by_number(self):
        """Test setting register by number."""
        regs = MIPSRegisters()
        regs.set_by_number(4, 0x200)  # $a0
        assert regs.a0 == 0x200
    
    def test_set_by_number_zero_ignored(self):
        """Test setting $zero by number is ignored."""
        regs = MIPSRegisters()
        regs.set_by_number(0, 0x1234)
        assert regs.get_by_number(0) == 0
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        regs = MIPSRegisters()
        regs.a0 = 0x1000
        regs.v0 = 0x2000
        d = regs.to_dict()
        assert d['a0'] == 0x1000
        assert d['v0'] == 0x2000
        assert d['zero'] == 0
    
    def test_from_dict(self):
        """Test creating from dictionary."""
        data = {'a0': 0x100, 'v0': 0x200, 'sp': 0x7FFF0000}
        regs = MIPSRegisters.from_dict(data)
        assert regs.a0 == 0x100
        assert regs.v0 == 0x200


# =============================================================================
# MIPSStackFrame Tests
# =============================================================================

class TestMIPSStackFrame:
    """Tests for stack frames."""
    
    def test_default_values(self):
        """Test default frame values."""
        frame = MIPSStackFrame()
        assert frame.return_address == 0
        assert frame.saved_fp == 0
    
    def test_set_values(self):
        """Test setting frame values."""
        frame = MIPSStackFrame(
            return_address=0x401000,
            saved_fp=0x7FFF0000,
            frame_base=0x7FFF0010,
            frame_size=0x100,
        )
        assert frame.return_address == 0x401000
        assert frame.saved_fp == 0x7FFF0000
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        frame = MIPSStackFrame(return_address=0x1000)
        d = frame.to_dict()
        assert d['return_address'] == '0x1000'


# =============================================================================
# MIPSStack Tests
# =============================================================================

class TestMIPSStack:
    """Tests for stack management."""
    
    def test_default_mode(self):
        """Test default mode."""
        stack = MIPSStack()
        assert stack.mode == MIPSMode.MIPS32
        assert stack.pointer_size == 4
    
    def test_64bit_mode(self):
        """Test 64-bit mode."""
        stack = MIPSStack(MIPSMode.MIPS64)
        assert stack.pointer_size == 8
    
    def test_push_frame(self):
        """Test pushing a frame."""
        stack = MIPSStack()
        frame = stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        assert frame.return_address == 0x401000
        assert len(stack.frames) == 1
    
    def test_pop_frame(self):
        """Test popping a frame."""
        stack = MIPSStack()
        stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        frame = stack.pop_frame()
        assert frame is not None
        assert frame.return_address == 0x401000
        assert len(stack.frames) == 0
    
    def test_pop_empty(self):
        """Test popping from empty stack."""
        stack = MIPSStack()
        assert stack.pop_frame() is None
    
    def test_current_frame(self):
        """Test getting current frame."""
        stack = MIPSStack()
        stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        frame = stack.current_frame()
        assert frame.return_address == 0x401000
    
    def test_current_frame_empty(self):
        """Test current frame on empty stack."""
        stack = MIPSStack()
        assert stack.current_frame() is None
    
    def test_frame_count(self):
        """Test frame count."""
        stack = MIPSStack()
        assert stack.get_frame_count() == 0
        stack.push_frame(0x1000, 0, 0)
        stack.push_frame(0x2000, 0, 0)
        assert stack.get_frame_count() == 2
    
    def test_unwind(self):
        """Test stack unwinding."""
        stack = MIPSStack()
        for i in range(5):
            stack.push_frame(i * 0x1000, 0, 0)
        frames = stack.unwind(3)
        assert len(frames) == 3


# =============================================================================
# MIPSCallingConventionHandler Tests
# =============================================================================

class TestMIPSCallingConventionHandler:
    """Tests for calling convention handler."""
    
    def test_o32_arg_registers(self):
        """Test O32 argument registers."""
        handler = MIPSCallingConventionHandler(MIPSCallingConvention.O32)
        regs = handler.get_argument_registers()
        assert regs == ['a0', 'a1', 'a2', 'a3']
    
    def test_n64_arg_registers(self):
        """Test N64 argument registers."""
        handler = MIPSCallingConventionHandler(
            MIPSCallingConvention.N64, MIPSMode.MIPS64
        )
        regs = handler.get_argument_registers()
        assert 'a4' in regs or len(regs) == 8
    
    def test_return_registers(self):
        """Test return value registers."""
        handler = MIPSCallingConventionHandler()
        regs = handler.get_return_registers()
        assert regs == ['v0', 'v1']
    
    def test_callee_saved_registers(self):
        """Test callee-saved registers."""
        handler = MIPSCallingConventionHandler()
        saved = handler.get_callee_saved_registers()
        assert 's0' in saved
        assert 's7' in saved
        assert 'gp' in saved
    
    def test_caller_saved_registers(self):
        """Test caller-saved registers."""
        handler = MIPSCallingConventionHandler()
        caller = handler.get_caller_saved_registers()
        assert 't0' in caller
        assert 't9' in caller
    
    def test_setup_call(self):
        """Test setting up a call."""
        handler = MIPSCallingConventionHandler(MIPSCallingConvention.O32)
        regs = MIPSRegisters()
        pushed = []
        
        handler.setup_call(regs, [1, 2, 3, 4, 5, 6], pushed.append)
        
        assert regs.a0 == 1
        assert regs.a1 == 2
        assert regs.a2 == 3
        assert regs.a3 == 4
        assert pushed == [6, 5]  # Stack args reversed
    
    def test_extract_arguments(self):
        """Test extracting arguments."""
        handler = MIPSCallingConventionHandler()
        regs = MIPSRegisters()
        regs.a0 = 1
        regs.a1 = 2
        regs.a2 = 3
        
        args = handler.extract_arguments(regs, lambda a, s: b'\x00' * s, 3)
        assert args == [1, 2, 3]


# =============================================================================
# MIPSInstruction Tests
# =============================================================================

class TestMIPSInstruction:
    """Tests for instruction representation."""
    
    def test_default_instruction(self):
        """Test default instruction."""
        insn = MIPSInstruction()
        assert insn.address == 0
        assert insn.size == 4
        assert insn.mnemonic == ""
    
    def test_instruction_values(self):
        """Test instruction with values."""
        insn = MIPSInstruction(
            address=0x401000,
            size=4,
            mnemonic='addiu',
            operands='$sp, $sp, -32',
            bytes=b'\xe0\xff\xbd\x27',
        )
        assert insn.address == 0x401000
        assert insn.mnemonic == 'addiu'
    
    def test_is_branch(self):
        """Test branch detection."""
        assert MIPSInstruction(mnemonic='beq').is_branch is True
        assert MIPSInstruction(mnemonic='bne').is_branch is True
        assert MIPSInstruction(mnemonic='addiu').is_branch is False
    
    def test_is_jump(self):
        """Test jump detection."""
        assert MIPSInstruction(mnemonic='j').is_jump is True
        assert MIPSInstruction(mnemonic='jal').is_jump is True
        assert MIPSInstruction(mnemonic='beq').is_jump is False
    
    def test_is_call(self):
        """Test call detection."""
        assert MIPSInstruction(mnemonic='jal').is_call is True
        assert MIPSInstruction(mnemonic='jalr').is_call is True
        assert MIPSInstruction(mnemonic='j').is_call is False
    
    def test_is_return(self):
        """Test return detection."""
        assert MIPSInstruction(mnemonic='jr', operands='$ra').is_return is True
        assert MIPSInstruction(mnemonic='jr', operands='$t0').is_return is False
    
    def test_is_syscall(self):
        """Test syscall detection."""
        assert MIPSInstruction(mnemonic='syscall').is_syscall is True
        assert MIPSInstruction(mnemonic='addiu').is_syscall is False
    
    def test_is_nop(self):
        """Test NOP detection."""
        assert MIPSInstruction(mnemonic='nop').is_nop is True
        assert MIPSInstruction(bytes=b'\x00\x00\x00\x00').is_nop is True
        assert MIPSInstruction(mnemonic='addiu').is_nop is False
    
    def test_is_load(self):
        """Test load instruction detection."""
        assert MIPSInstruction(mnemonic='lw').is_load is True
        assert MIPSInstruction(mnemonic='lb').is_load is True
        assert MIPSInstruction(mnemonic='sw').is_load is False
    
    def test_is_store(self):
        """Test store instruction detection."""
        assert MIPSInstruction(mnemonic='sw').is_store is True
        assert MIPSInstruction(mnemonic='sb').is_store is True
        assert MIPSInstruction(mnemonic='lw').is_store is False
    
    def test_has_delay_slot(self):
        """Test delay slot detection."""
        assert MIPSInstruction(mnemonic='j').has_delay_slot is True
        assert MIPSInstruction(mnemonic='beq').has_delay_slot is True
        assert MIPSInstruction(mnemonic='addiu').has_delay_slot is False
    
    def test_to_string(self):
        """Test string representation."""
        insn = MIPSInstruction(mnemonic='addiu', operands='$sp, $sp, -32')
        assert insn.to_string() == 'addiu $sp, $sp, -32'
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        insn = MIPSInstruction(
            address=0x1000, mnemonic='nop', bytes=b'\x00\x00\x00\x00'
        )
        d = insn.to_dict()
        assert d['address'] == '0x1000'
        assert d['bytes'] == '00000000'


# =============================================================================
# MIPSInstructionDecoder Tests
# =============================================================================

class TestMIPSInstructionDecoder:
    """Tests for instruction decoder."""
    
    def test_decode_nop(self):
        """Test decoding NOP."""
        decoder = MIPSInstructionDecoder()
        insn = decoder.decode(b'\x00\x00\x00\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
        assert insn.size == 4
    
    def test_decode_syscall(self):
        """Test decoding SYSCALL."""
        decoder = MIPSInstructionDecoder()
        # syscall instruction: 0x0000000C
        insn = decoder.decode(b'\x0c\x00\x00\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'syscall'
    
    def test_decode_j_type(self):
        """Test decoding J-type instruction."""
        decoder = MIPSInstructionDecoder()
        # j 0x00400000 (opcode 2)
        # Encoded: 0x08100000
        insn = decoder.decode(b'\x00\x00\x10\x08', 0x0)
        assert insn is not None
        assert insn.mnemonic == 'j'
    
    def test_decode_too_short(self):
        """Test decoding too short data."""
        decoder = MIPSInstructionDecoder()
        assert decoder.decode(b'\x00\x00', 0) is None
    
    def test_decode_big_endian(self):
        """Test decoding in big endian mode."""
        decoder = MIPSInstructionDecoder(MIPSMode.MIPS32_BE)
        insn = decoder.decode(b'\x00\x00\x00\x00', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
    
    def test_decode_stream(self):
        """Test decoding instruction stream."""
        decoder = MIPSInstructionDecoder()
        # Three NOPs
        code = b'\x00\x00\x00\x00' * 3
        instructions = decoder.decode_stream(code, 0x1000)
        assert len(instructions) == 3
        for insn in instructions:
            assert insn.mnemonic == 'nop'
    
    def test_decode_stream_max(self):
        """Test stream with max limit."""
        decoder = MIPSInstructionDecoder()
        code = b'\x00\x00\x00\x00' * 100
        instructions = decoder.decode_stream(code, 0, max_instructions=5)
        assert len(instructions) == 5
    
    def test_reg_name(self):
        """Test register name conversion."""
        decoder = MIPSInstructionDecoder()
        assert decoder._reg_name(0) == '$zero'
        assert decoder._reg_name(4) == '$a0'
        assert decoder._reg_name(29) == '$sp'
        assert decoder._reg_name(31) == '$ra'


# =============================================================================
# MIPSEmulator Tests
# =============================================================================

class TestMIPSEmulator:
    """Tests for MIPS emulator."""
    
    def test_default_mode(self):
        """Test default mode."""
        emu = MIPSEmulator()
        assert emu.mode == MIPSMode.MIPS32
        assert emu.pointer_size == 4
    
    def test_64bit_mode(self):
        """Test 64-bit mode."""
        emu = MIPSEmulator(MIPSMode.MIPS64)
        assert emu.mode == MIPSMode.MIPS64
        assert emu.pointer_size == 8
    
    def test_big_endian_mode(self):
        """Test big endian mode."""
        emu = MIPSEmulator(MIPSMode.MIPS32_BE)
        assert emu.big_endian is True
    
    def test_reset(self):
        """Test reset."""
        emu = MIPSEmulator()
        emu.registers.a0 = 0x1234
        emu.reset()
        assert emu.registers.a0 == 0
    
    def test_map_memory(self):
        """Test mapping memory."""
        emu = MIPSEmulator()
        emu.map_memory(0x1000, 0x100)
        data = emu.read_memory(0x1000, 4)
        assert data == b'\x00\x00\x00\x00'
    
    def test_map_memory_with_data(self):
        """Test mapping memory with data."""
        emu = MIPSEmulator()
        emu.map_memory(0x1000, 0x100, b'ABCD')
        data = emu.read_memory(0x1000, 4)
        assert data == b'ABCD'
    
    def test_write_memory(self):
        """Test writing memory."""
        emu = MIPSEmulator()
        emu.map_memory(0x1000, 0x100)
        emu.write_memory(0x1000, b'TEST')
        data = emu.read_memory(0x1000, 4)
        assert data == b'TEST'
    
    def test_push_pop_32(self):
        """Test push/pop in 32-bit mode."""
        emu = MIPSEmulator()
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.sp = 0x7FFF0000
        
        emu.push(0x12345678)
        assert emu.registers.sp == 0x7FFF0000 - 4
        
        value = emu.pop()
        assert value == 0x12345678
        assert emu.registers.sp == 0x7FFF0000
    
    def test_push_pop_64(self):
        """Test push/pop in 64-bit mode."""
        emu = MIPSEmulator(MIPSMode.MIPS64)
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.sp = 0x7FFF0000
        
        emu.push(0x1234567890ABCDEF)
        assert emu.registers.sp == 0x7FFF0000 - 8
        
        value = emu.pop()
        assert value == 0x1234567890ABCDEF
    
    def test_push_pop_big_endian(self):
        """Test push/pop in big endian mode."""
        emu = MIPSEmulator(MIPSMode.MIPS32_BE)
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.sp = 0x7FFF0000
        
        emu.push(0x12345678)
        value = emu.pop()
        assert value == 0x12345678
    
    def test_add_instruction_hook(self):
        """Test adding instruction hook."""
        emu = MIPSEmulator()
        hook = lambda: None
        emu.add_instruction_hook(hook)
        assert hook in emu._instruction_hooks
    
    def test_add_memory_hook(self):
        """Test adding memory hook."""
        emu = MIPSEmulator()
        hook = lambda: None
        emu.add_memory_hook(hook)
        assert hook in emu._memory_hooks
    
    def test_add_syscall_hook(self):
        """Test adding syscall hook."""
        emu = MIPSEmulator()
        hook = lambda: None
        emu.add_syscall_hook(hook)
        assert hook in emu._syscall_hooks
    
    def test_get_instruction_at(self):
        """Test getting instruction at address."""
        emu = MIPSEmulator()
        emu.map_memory(0x1000, 0x100, b'\x00\x00\x00\x00')
        insn = emu.get_instruction_at(0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
    
    def test_setup_stack(self):
        """Test setting up stack."""
        emu = MIPSEmulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        assert emu.registers.sp == 0x7FFF0000
        assert emu.registers.fp == 0x7FFF0000
    
    def test_call_function(self):
        """Test setting up function call."""
        emu = MIPSEmulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        
        emu.call_function(0x401000, [1, 2, 3, 4])
        
        assert emu.registers.pc == 0x401000
        assert emu.registers.a0 == 1
        assert emu.registers.a1 == 2
        assert emu.registers.a2 == 3
        assert emu.registers.a3 == 4
        assert emu.registers.ra == 0xDEADBEEF
    
    def test_get_return_value(self):
        """Test getting return value."""
        emu = MIPSEmulator()
        emu.registers.v0 = 42
        assert emu.get_return_value() == 42
    
    def test_max_address_32(self):
        """Test max address in 32-bit mode."""
        emu = MIPSEmulator()
        assert emu.max_address == 0xFFFFFFFF
    
    def test_max_address_64(self):
        """Test max address in 64-bit mode."""
        emu = MIPSEmulator(MIPSMode.MIPS64)
        assert emu.max_address == 0xFFFFFFFFFFFFFFFF
    
    def test_repr(self):
        """Test string representation."""
        emu = MIPSEmulator()
        emu.registers.pc = 0x401000
        repr_str = repr(emu)
        assert "MIPSEmulator" in repr_str
        assert "MIPS32" in repr_str


# =============================================================================
# create_mips_emulator Tests
# =============================================================================

class TestCreateMIPSEmulator:
    """Tests for emulator factory function."""
    
    def test_default(self):
        """Test default creation."""
        emu = create_mips_emulator()
        assert emu.mode == MIPSMode.MIPS32
    
    def test_64bit_mode(self):
        """Test 64-bit mode creation."""
        emu = create_mips_emulator(mode="64")
        assert emu.mode == MIPSMode.MIPS64
    
    def test_big_endian(self):
        """Test big endian creation."""
        emu = create_mips_emulator(big_endian=True)
        assert emu.mode == MIPSMode.MIPS32_BE
        assert emu.big_endian is True
    
    def test_64bit_big_endian(self):
        """Test 64-bit big endian creation."""
        emu = create_mips_emulator(mode="64", big_endian=True)
        assert emu.mode == MIPSMode.MIPS64_BE
    
    def test_o32_convention(self):
        """Test O32 convention."""
        emu = create_mips_emulator(convention="o32")
        regs = emu.calling_convention.get_argument_registers()
        assert len(regs) == 4
    
    def test_n64_convention(self):
        """Test N64 convention."""
        emu = create_mips_emulator(convention="n64")
        regs = emu.calling_convention.get_argument_registers()
        assert len(regs) == 8
    
    def test_unknown_convention(self):
        """Test unknown convention defaults to O32."""
        emu = create_mips_emulator(convention="unknown")
        assert emu.calling_convention.convention == MIPSCallingConvention.O32


# =============================================================================
# Integration Tests
# =============================================================================

class TestMIPSIntegration:
    """Integration tests for MIPS support."""
    
    def test_full_function_call(self):
        """Test complete function call setup."""
        emu = create_mips_emulator()
        emu.setup_stack(0x7FFFFFFC, 0x10000)
        
        # Set up a function call with 6 arguments
        # First 4 in registers, last 2 on stack
        emu.call_function(0x401000, [1, 2, 3, 4, 5, 6], 0xDEADBEEF)
        
        # Check register arguments
        assert emu.registers.a0 == 1
        assert emu.registers.a1 == 2
        assert emu.registers.a2 == 3
        assert emu.registers.a3 == 4
        
        # Check PC and RA
        assert emu.registers.pc == 0x401000
        assert emu.registers.ra == 0xDEADBEEF
        
        # Check stack frame was created
        assert emu.stack.get_frame_count() == 1
    
    def test_zero_register_immutable(self):
        """Test that $zero is always 0."""
        regs = MIPSRegisters()
        
        # Various ways to try to modify $zero
        regs.zero = 0x1234
        regs.set(MIPSRegister.ZERO, 0x5678)
        regs.set_by_number(0, 0xABCD)
        
        # Should always be 0
        assert regs.get(MIPSRegister.ZERO) == 0
        assert regs.get_by_number(0) == 0
    
    def test_stack_frame_tracking(self):
        """Test stack frame tracking."""
        emu = create_mips_emulator()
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
        decoder = MIPSInstructionDecoder()
        
        # Stream of NOPs
        code = b'\x00\x00\x00\x00' * 5
        
        instructions = decoder.decode_stream(code, 0x401000)
        
        assert len(instructions) == 5
        for insn in instructions:
            assert insn.mnemonic == 'nop'
    
    def test_memory_operations(self):
        """Test memory read/write operations."""
        emu = create_mips_emulator()
        
        # Map and write
        emu.map_memory(0x1000, 0x1000)
        emu.write_memory(0x1000, b'Hello World!')
        
        # Read back
        data = emu.read_memory(0x1000, 12)
        assert data == b'Hello World!'
        
        # Read partial
        data = emu.read_memory(0x1006, 5)
        assert data == b'World'
    
    def test_64bit_emulation(self):
        """Test 64-bit mode emulation."""
        emu = create_mips_emulator(mode="64", convention="n64")
        emu.setup_stack(0x7FFFFFFFFFFF0000, 0x1000)
        
        # N64 has 8 argument registers
        arg_regs = emu.calling_convention.get_argument_registers()
        assert len(arg_regs) == 8
    
    def test_register_serialization(self):
        """Test register state serialization."""
        regs = MIPSRegisters()
        regs.a0 = 0x1000
        regs.v0 = 0x2000
        regs.sp = 0x7FFF0000
        regs.pc = 0x401000
        regs.ra = 0x400100
        
        # Convert to dict
        d = regs.to_dict()
        
        # Create from dict
        regs2 = MIPSRegisters.from_dict(d)
        
        assert regs2.a0 == regs.a0
        assert regs2.v0 == regs.v0
        assert regs2.sp == regs.sp
        assert regs2.pc == regs.pc
        assert regs2.ra == regs.ra
    
    def test_endianness_handling(self):
        """Test little vs big endian handling."""
        emu_le = create_mips_emulator(big_endian=False)
        emu_be = create_mips_emulator(big_endian=True)
        
        emu_le.map_memory(0x1000, 0x100)
        emu_be.map_memory(0x1000, 0x100)
        
        # Write same value, should be stored differently
        emu_le.registers.sp = 0x1100
        emu_be.registers.sp = 0x1100
        
        emu_le.push(0x12345678)
        emu_be.push(0x12345678)
        
        # Both should pop the same value
        assert emu_le.pop() == 0x12345678
        assert emu_be.pop() == 0x12345678
