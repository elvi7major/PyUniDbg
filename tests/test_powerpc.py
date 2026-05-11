"""
Tests for PowerPC architecture support.
"""

import pytest
from pyunidbg.arch.powerpc import (
    PPCMode,
    PPCCallingConvention,
    PPCRegister,
    PPCSPRRegister,
    PPCConditionRegisterField,
    PPCInstructionType,
    PPCRegisters,
    PPCStackFrame,
    PPCStack,
    PPCCallingConventionHandler,
    PPCInstruction,
    PPCInstructionDecoder,
    PPCEmulator,
    create_ppc_emulator,
)


class TestPPCMode:
    """Tests for PPCMode enum."""
    
    def test_ppc32(self):
        assert PPCMode.PPC32 is not None
        assert not PPCMode.PPC32.is_64bit
    
    def test_ppc64(self):
        assert PPCMode.PPC64 is not None
        assert PPCMode.PPC64.is_64bit
    
    def test_ppc32_be(self):
        assert PPCMode.PPC32_BE is not None
        assert PPCMode.PPC32_BE.is_big_endian
    
    def test_ppc64_le(self):
        assert PPCMode.PPC64_LE is not None
        assert not PPCMode.PPC64_LE.is_big_endian
    
    def test_pointer_size_32(self):
        assert PPCMode.PPC32.pointer_size == 4
        assert PPCMode.PPC32_BE.pointer_size == 4
        assert PPCMode.PPC32_LE.pointer_size == 4
    
    def test_pointer_size_64(self):
        assert PPCMode.PPC64.pointer_size == 8
        assert PPCMode.PPC64_BE.pointer_size == 8
        assert PPCMode.PPC64_LE.pointer_size == 8
    
    def test_modes_are_distinct(self):
        modes = [PPCMode.PPC32, PPCMode.PPC64, PPCMode.PPC32_BE, 
                 PPCMode.PPC64_BE, PPCMode.PPC32_LE, PPCMode.PPC64_LE]
        assert len(set(modes)) == len(modes)


class TestPPCCallingConvention:
    """Tests for PPCCallingConvention enum."""
    
    def test_svr4_32(self):
        assert PPCCallingConvention.SVR4_32 is not None
    
    def test_svr4_64(self):
        assert PPCCallingConvention.SVR4_64 is not None
    
    def test_elfv2(self):
        assert PPCCallingConvention.ELFV2 is not None
    
    def test_macos(self):
        assert PPCCallingConvention.MACOS is not None
    
    def test_aix(self):
        assert PPCCallingConvention.AIX is not None
    
    def test_eabi(self):
        assert PPCCallingConvention.EABI is not None


class TestPPCRegister:
    """Tests for PPCRegister enum."""
    
    def test_gpr_count(self):
        # r0-r31
        gprs = [getattr(PPCRegister, f'R{i}') for i in range(32)]
        assert len(gprs) == 32
    
    def test_sp_alias(self):
        assert PPCRegister.SP.value == PPCRegister.R1.value
    
    def test_toc_alias(self):
        assert PPCRegister.TOC.value == PPCRegister.R2.value
    
    def test_fp_alias(self):
        assert PPCRegister.FP.value == PPCRegister.R31.value
    
    def test_special_registers(self):
        assert PPCRegister.PC is not None
        assert PPCRegister.LR is not None
        assert PPCRegister.CTR is not None
        assert PPCRegister.XER is not None
        assert PPCRegister.CR is not None
        assert PPCRegister.MSR is not None


class TestPPCSPRRegister:
    """Tests for PPCSPRRegister enum."""
    
    def test_lr(self):
        assert PPCSPRRegister.LR.value == 8
    
    def test_ctr(self):
        assert PPCSPRRegister.CTR.value == 9
    
    def test_xer(self):
        assert PPCSPRRegister.XER.value == 1
    
    def test_pvr(self):
        assert PPCSPRRegister.PVR.value == 287
    
    def test_sprg_registers(self):
        assert PPCSPRRegister.SPRG0.value == 272
        assert PPCSPRRegister.SPRG1.value == 273
        assert PPCSPRRegister.SPRG2.value == 274
        assert PPCSPRRegister.SPRG3.value == 275


class TestPPCConditionRegisterField:
    """Tests for PPCConditionRegisterField enum."""
    
    def test_lt(self):
        assert PPCConditionRegisterField.LT.value == 0
    
    def test_gt(self):
        assert PPCConditionRegisterField.GT.value == 1
    
    def test_eq(self):
        assert PPCConditionRegisterField.EQ.value == 2
    
    def test_so(self):
        assert PPCConditionRegisterField.SO.value == 3


class TestPPCRegisters:
    """Tests for PPCRegisters dataclass."""
    
    def test_default_values(self):
        regs = PPCRegisters()
        assert regs.r0 == 0
        assert regs.r1 == 0
        assert regs.pc == 0
        assert regs.lr == 0
    
    def test_set_values(self):
        regs = PPCRegisters()
        regs.r3 = 0x1234
        assert regs.r3 == 0x1234
    
    def test_get_by_enum(self):
        regs = PPCRegisters()
        regs.r3 = 0x5678
        assert regs.get(PPCRegister.R3) == 0x5678
    
    def test_set_by_enum(self):
        regs = PPCRegisters()
        regs.set(PPCRegister.R4, 0xABCD)
        assert regs.r4 == 0xABCD
    
    def test_get_by_number(self):
        regs = PPCRegisters()
        regs.r5 = 0x9999
        assert regs.get_by_number(5) == 0x9999
    
    def test_set_by_number(self):
        regs = PPCRegisters()
        regs.set_by_number(6, 0x8888)
        assert regs.r6 == 0x8888
    
    def test_sp_alias(self):
        regs = PPCRegisters()
        regs.sp = 0x1000
        assert regs.r1 == 0x1000
        assert regs.sp == 0x1000
    
    def test_toc_alias(self):
        regs = PPCRegisters()
        regs.toc = 0x2000
        assert regs.r2 == 0x2000
    
    def test_fp_alias(self):
        regs = PPCRegisters()
        regs.fp = 0x3000
        assert regs.r31 == 0x3000
    
    def test_special_registers(self):
        regs = PPCRegisters()
        regs.set(PPCRegister.LR, 0x4000)
        regs.set(PPCRegister.CTR, 0x5000)
        regs.set(PPCRegister.XER, 0x6000)
        
        assert regs.get(PPCRegister.LR) == 0x4000
        assert regs.get(PPCRegister.CTR) == 0x5000
        assert regs.get(PPCRegister.XER) == 0x6000
    
    def test_cr_field_get(self):
        regs = PPCRegisters()
        regs.cr = 0x12345678
        assert regs.get_cr_field(0) == 0x1
        assert regs.get_cr_field(1) == 0x2
        assert regs.get_cr_field(7) == 0x8
    
    def test_cr_field_set(self):
        regs = PPCRegisters()
        regs.set_cr_field(0, 0xF)
        assert (regs.cr >> 28) & 0xF == 0xF
    
    def test_cr_bit_get(self):
        regs = PPCRegisters()
        regs.cr = 0x80000000  # Bit 0 set
        assert regs.get_cr_bit(0) is True
        assert regs.get_cr_bit(31) is False
    
    def test_cr_bit_set(self):
        regs = PPCRegisters()
        regs.set_cr_bit(0, True)
        assert regs.cr == 0x80000000
    
    def test_xer_so(self):
        regs = PPCRegisters()
        regs.xer = 0x80000000
        assert regs.get_xer_so() is True
    
    def test_xer_ov(self):
        regs = PPCRegisters()
        regs.xer = 0x40000000
        assert regs.get_xer_ov() is True
    
    def test_xer_ca(self):
        regs = PPCRegisters()
        regs.xer = 0x20000000
        assert regs.get_xer_ca() is True
    
    def test_64bit_mask(self):
        regs = PPCRegisters(mode=PPCMode.PPC64)
        regs.r3 = 0xFFFFFFFFFFFFFFFF
        assert regs.get(PPCRegister.R3) == 0xFFFFFFFFFFFFFFFF
    
    def test_32bit_mask(self):
        regs = PPCRegisters(mode=PPCMode.PPC32)
        regs.r3 = 0xFFFFFFFFFFFFFFFF
        assert regs.get(PPCRegister.R3) == 0xFFFFFFFF
    
    def test_to_dict(self):
        regs = PPCRegisters()
        regs.r3 = 100
        regs.lr = 200
        d = regs.to_dict()
        assert d['r3'] == 100
        assert d['lr'] == 200
    
    def test_from_dict(self):
        data = {'r3': 300, 'r4': 400}
        regs = PPCRegisters.from_dict(data)
        assert regs.r3 == 300
        assert regs.r4 == 400


class TestPPCStackFrame:
    """Tests for PPCStackFrame dataclass."""
    
    def test_default_values(self):
        frame = PPCStackFrame()
        assert frame.address == 0
        assert frame.return_address == 0
        assert frame.frame_size == 0
    
    def test_set_values(self):
        frame = PPCStackFrame(
            address=0x1000,
            return_address=0x2000,
            frame_size=64,
        )
        assert frame.address == 0x1000
        assert frame.return_address == 0x2000
        assert frame.frame_size == 64
    
    def test_back_chain(self):
        frame = PPCStackFrame(back_chain=0x3000)
        assert frame.back_chain == 0x3000
    
    def test_lr_save(self):
        frame = PPCStackFrame(lr_save=0x4000)
        assert frame.lr_save == 0x4000
    
    def test_to_dict(self):
        frame = PPCStackFrame(address=0x1000, frame_size=32)
        d = frame.to_dict()
        assert d['address'] == 0x1000
        assert d['frame_size'] == 32


class TestPPCStack:
    """Tests for PPCStack dataclass."""
    
    def test_default_mode(self):
        stack = PPCStack()
        assert stack.mode == PPCMode.PPC64
    
    def test_32bit_mode(self):
        stack = PPCStack(mode=PPCMode.PPC32)
        assert stack.pointer_size == 4
    
    def test_64bit_mode(self):
        stack = PPCStack(mode=PPCMode.PPC64)
        assert stack.pointer_size == 8
    
    def test_push_frame(self):
        stack = PPCStack()
        frame = PPCStackFrame(address=0x1000)
        stack.push_frame(frame)
        assert stack.frame_count() == 1
    
    def test_pop_frame(self):
        stack = PPCStack()
        frame = PPCStackFrame(address=0x1000)
        stack.push_frame(frame)
        popped = stack.pop_frame()
        assert popped.address == 0x1000
        assert stack.frame_count() == 0
    
    def test_pop_empty(self):
        stack = PPCStack()
        assert stack.pop_frame() is None
    
    def test_current_frame(self):
        stack = PPCStack()
        frame1 = PPCStackFrame(address=0x1000)
        frame2 = PPCStackFrame(address=0x2000)
        stack.push_frame(frame1)
        stack.push_frame(frame2)
        assert stack.current_frame().address == 0x2000
    
    def test_current_frame_empty(self):
        stack = PPCStack()
        assert stack.current_frame() is None
    
    def test_frame_count(self):
        stack = PPCStack()
        for i in range(5):
            stack.push_frame(PPCStackFrame(address=i * 0x100))
        assert stack.frame_count() == 5
    
    def test_unwind(self):
        stack = PPCStack()
        for i in range(3):
            stack.push_frame(PPCStackFrame(address=i * 0x100))
        unwound = stack.unwind()
        assert len(unwound) == 3
        assert unwound[0].address == 0x200


class TestPPCCallingConventionHandler:
    """Tests for PPCCallingConventionHandler."""
    
    def test_argument_registers_64(self):
        handler = PPCCallingConventionHandler(PPCCallingConvention.SVR4_64, PPCMode.PPC64)
        assert len(handler.argument_registers) == 8
        assert PPCRegister.R3 in handler.argument_registers
    
    def test_argument_registers_32(self):
        handler = PPCCallingConventionHandler(PPCCallingConvention.SVR4_32, PPCMode.PPC32)
        assert len(handler.argument_registers) == 8
    
    def test_return_registers(self):
        handler = PPCCallingConventionHandler()
        assert PPCRegister.R3 in handler.return_registers
        assert PPCRegister.R4 in handler.return_registers
    
    def test_callee_saved_registers(self):
        handler = PPCCallingConventionHandler()
        callee_saved = handler.callee_saved_registers
        assert PPCRegister.R14 in callee_saved
        assert PPCRegister.R31 in callee_saved
    
    def test_caller_saved_registers(self):
        handler = PPCCallingConventionHandler()
        caller_saved = handler.caller_saved_registers
        assert PPCRegister.R0 in caller_saved
        assert PPCRegister.R3 in caller_saved
    
    def test_stack_alignment(self):
        handler = PPCCallingConventionHandler(PPCCallingConvention.SVR4_64, PPCMode.PPC64)
        assert handler.stack_alignment == 16
    
    def test_setup_call(self):
        handler = PPCCallingConventionHandler()
        regs = PPCRegisters()
        stack_adj = handler.setup_call(regs, [1, 2, 3, 4])
        assert regs.r3 == 1
        assert regs.r4 == 2
        assert regs.r5 == 3
        assert regs.r6 == 4
        assert stack_adj == 0  # All args fit in registers
    
    def test_setup_call_overflow(self):
        handler = PPCCallingConventionHandler()
        regs = PPCRegisters()
        args = list(range(10))  # 10 arguments, 8 fit in registers
        stack_adj = handler.setup_call(regs, args)
        assert stack_adj > 0  # Some args on stack
    
    def test_extract_arguments(self):
        handler = PPCCallingConventionHandler()
        regs = PPCRegisters()
        regs.r3 = 100
        regs.r4 = 200
        regs.r5 = 300
        args = handler.extract_arguments(regs, 3)
        assert args == [100, 200, 300]


class TestPPCInstruction:
    """Tests for PPCInstruction dataclass."""
    
    def test_default_instruction(self):
        inst = PPCInstruction()
        assert inst.address == 0
        assert inst.size == 4
        assert inst.mnemonic == ''
    
    def test_instruction_values(self):
        inst = PPCInstruction(
            address=0x1000,
            mnemonic='add',
            operands='r3, r4, r5',
        )
        assert inst.address == 0x1000
        assert inst.mnemonic == 'add'
    
    def test_is_branch(self):
        assert PPCInstruction(mnemonic='b').is_branch is True
        assert PPCInstruction(mnemonic='beq').is_branch is True
        assert PPCInstruction(mnemonic='bl').is_branch is False  # bl is call
    
    def test_is_branch_link(self):
        assert PPCInstruction(mnemonic='bl').is_branch_link is True
        assert PPCInstruction(mnemonic='blr').is_branch_link is True
        assert PPCInstruction(mnemonic='b').is_branch_link is False
    
    def test_is_call(self):
        assert PPCInstruction(mnemonic='bl').is_call is True
        assert PPCInstruction(mnemonic='b').is_call is False
    
    def test_is_return(self):
        assert PPCInstruction(mnemonic='blr').is_return is True
        assert PPCInstruction(mnemonic='bl').is_return is False
    
    def test_is_syscall(self):
        assert PPCInstruction(mnemonic='sc').is_syscall is True
        assert PPCInstruction(mnemonic='add').is_syscall is False
    
    def test_is_trap(self):
        assert PPCInstruction(mnemonic='tw').is_trap is True
        assert PPCInstruction(mnemonic='td').is_trap is True
        assert PPCInstruction(mnemonic='add').is_trap is False
    
    def test_is_load(self):
        assert PPCInstruction(mnemonic='lwz').is_load is True
        assert PPCInstruction(mnemonic='lbz').is_load is True
        assert PPCInstruction(mnemonic='ld').is_load is True
        assert PPCInstruction(mnemonic='stw').is_load is False
    
    def test_is_store(self):
        assert PPCInstruction(mnemonic='stw').is_store is True
        assert PPCInstruction(mnemonic='stb').is_store is True
        assert PPCInstruction(mnemonic='std').is_store is True
        assert PPCInstruction(mnemonic='lwz').is_store is False
    
    def test_is_nop(self):
        assert PPCInstruction(mnemonic='nop').is_nop is True
        assert PPCInstruction(mnemonic='ori', operands='r0, r0, 0').is_nop is True
        assert PPCInstruction(mnemonic='add').is_nop is False
    
    def test_is_compare(self):
        assert PPCInstruction(mnemonic='cmp').is_compare is True
        assert PPCInstruction(mnemonic='cmpl').is_compare is True
        assert PPCInstruction(mnemonic='cmpw').is_compare is True
        assert PPCInstruction(mnemonic='add').is_compare is False
    
    def test_is_conditional(self):
        inst = PPCInstruction(inst_type=PPCInstructionType.B)
        assert inst.is_conditional is True
    
    def test_to_string(self):
        inst = PPCInstruction(mnemonic='add', operands='r3, r4, r5')
        assert str(inst) == 'add r3, r4, r5'
    
    def test_to_string_no_operands(self):
        inst = PPCInstruction(mnemonic='blr')
        assert str(inst) == 'blr'
    
    def test_to_dict(self):
        inst = PPCInstruction(address=0x1000, mnemonic='add', operands='r3, r4, r5')
        d = inst.to_dict()
        assert d['address'] == 0x1000
        assert d['mnemonic'] == 'add'


class TestPPCInstructionDecoder:
    """Tests for PPCInstructionDecoder."""
    
    def test_decode_nop(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # nop = ori r0, r0, 0 = 0x60000000
        data = bytes([0x60, 0x00, 0x00, 0x00])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'nop'
    
    def test_decode_syscall(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # sc = 0x44000002
        data = bytes([0x44, 0x00, 0x00, 0x02])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'sc'
    
    def test_decode_blr(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # blr = bclr 20,0 = 0x4e800020
        data = bytes([0x4e, 0x80, 0x00, 0x20])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'blr'
    
    def test_decode_branch(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # b +0x100 = 0x48000100
        data = bytes([0x48, 0x00, 0x01, 0x00])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'b'
    
    def test_decode_bl(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # bl +0x100 = 0x48000101
        data = bytes([0x48, 0x00, 0x01, 0x01])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'bl'
    
    def test_decode_too_short(self):
        decoder = PPCInstructionDecoder()
        inst = decoder.decode(b'\x00\x00', 0)
        assert inst is None
    
    def test_decode_li(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # li r3, 100 = addi r3, r0, 100 = 0x38600064
        data = bytes([0x38, 0x60, 0x00, 0x64])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'li'
    
    def test_decode_addi(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # addi r3, r4, 10 = 0x3864000A
        data = bytes([0x38, 0x64, 0x00, 0x0A])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'addi'
    
    def test_decode_lwz(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # lwz r3, 8(r1) = 0x80610008
        data = bytes([0x80, 0x61, 0x00, 0x08])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'lwz'
    
    def test_decode_stw(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # stw r3, 8(r1) = 0x90610008
        data = bytes([0x90, 0x61, 0x00, 0x08])
        inst = decoder.decode(data, 0x1000)
        assert inst is not None
        assert inst.mnemonic == 'stw'
    
    def test_decode_stream(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # Multiple instructions
        data = bytes([
            0x60, 0x00, 0x00, 0x00,  # nop
            0x60, 0x00, 0x00, 0x00,  # nop
            0x4e, 0x80, 0x00, 0x20,  # blr
        ])
        insts = decoder.decode_stream(data, 0x1000)
        assert len(insts) == 3
        assert insts[0].mnemonic == 'nop'
        assert insts[2].mnemonic == 'blr'
    
    def test_decode_stream_max(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        # 10 nops
        data = bytes([0x60, 0x00, 0x00, 0x00] * 10)
        insts = decoder.decode_stream(data, 0, max_instructions=3)
        assert len(insts) == 3
    
    def test_reg_name(self):
        assert PPCInstructionDecoder.reg_name(0) == 'r0'
        assert PPCInstructionDecoder.reg_name(31) == 'r31'
        assert 'unknown' in PPCInstructionDecoder.reg_name(100)
    
    def test_little_endian(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_LE)
        # nop in little endian = 0x00000060
        data = bytes([0x00, 0x00, 0x00, 0x60])
        inst = decoder.decode(data, 0)
        assert inst is not None
        assert inst.mnemonic == 'nop'


class TestPPCEmulator:
    """Tests for PPCEmulator."""
    
    def test_default_mode(self):
        emu = PPCEmulator()
        assert emu.mode == PPCMode.PPC64
    
    def test_32bit_mode(self):
        emu = PPCEmulator(mode=PPCMode.PPC32)
        assert emu.mode == PPCMode.PPC32
        assert emu.pointer_size == 4
    
    def test_64bit_mode(self):
        emu = PPCEmulator(mode=PPCMode.PPC64)
        assert emu.pointer_size == 8
    
    def test_reset(self):
        emu = PPCEmulator()
        emu.registers.r3 = 100
        emu.reset()
        assert emu.registers.r3 == 0
    
    def test_map_memory(self):
        emu = PPCEmulator()
        emu.map_memory(0x1000, 0x1000)
        data = emu.read_memory(0x1000, 4)
        assert data == b'\x00\x00\x00\x00'
    
    def test_map_memory_with_data(self):
        emu = PPCEmulator()
        emu.map_memory(0x1000, 0x100, data=b'\xAB' * 0x100)
        data = emu.read_memory(0x1000, 4)
        assert data == b'\xAB\xAB\xAB\xAB'
    
    def test_write_memory(self):
        emu = PPCEmulator()
        emu.map_memory(0x1000, 0x1000)
        emu.write_memory(0x1000, b'\x12\x34\x56\x78')
        data = emu.read_memory(0x1000, 4)
        assert data == b'\x12\x34\x56\x78'
    
    def test_spr_read_write(self):
        emu = PPCEmulator()
        emu.write_spr(PPCSPRRegister.LR, 0x1000)
        assert emu.read_spr(PPCSPRRegister.LR) == 0x1000
        assert emu.registers.lr == 0x1000
    
    def test_spr_ctr(self):
        emu = PPCEmulator()
        emu.write_spr(PPCSPRRegister.CTR, 0x2000)
        assert emu.read_spr(PPCSPRRegister.CTR) == 0x2000
    
    def test_spr_other(self):
        emu = PPCEmulator()
        emu.write_spr(PPCSPRRegister.DEC, 0x3000)
        assert emu.read_spr(PPCSPRRegister.DEC) == 0x3000
    
    def test_push_pop_64(self):
        emu = PPCEmulator(mode=PPCMode.PPC64_BE)
        emu.map_memory(0x10000, 0x1000)
        emu.registers.sp = 0x10800
        
        emu.push(0x1234567890ABCDEF)
        assert emu.registers.sp == 0x10800 - 8
        
        value = emu.pop()
        assert value == 0x1234567890ABCDEF
        assert emu.registers.sp == 0x10800
    
    def test_push_pop_32(self):
        emu = PPCEmulator(mode=PPCMode.PPC32_BE)
        emu.map_memory(0x10000, 0x1000)
        emu.registers.sp = 0x10800
        
        emu.push(0x12345678)
        assert emu.registers.sp == 0x10800 - 4
        
        value = emu.pop()
        assert value == 0x12345678
    
    def test_add_instruction_hook(self):
        emu = PPCEmulator()
        hook_called = []
        def hook(*args):
            hook_called.append(True)
        emu.add_instruction_hook(hook)
        assert len(emu._instruction_hooks) == 1
    
    def test_add_memory_hook(self):
        emu = PPCEmulator()
        def hook(*args):
            pass
        emu.add_memory_hook(hook)
        assert len(emu._memory_hooks) == 1
    
    def test_add_syscall_hook(self):
        emu = PPCEmulator()
        def hook(*args):
            pass
        emu.add_syscall_hook(hook)
        assert len(emu._syscall_hooks) == 1
    
    def test_get_instruction_at(self):
        emu = PPCEmulator(mode=PPCMode.PPC64_BE)
        emu.map_memory(0x1000, 0x100, data=bytes([0x60, 0x00, 0x00, 0x00] + [0] * 252))
        inst = emu.get_instruction_at(0x1000)
        assert inst is not None
        assert inst.mnemonic == 'nop'
    
    def test_setup_stack(self):
        emu = PPCEmulator()
        emu.setup_stack(0x100000)
        assert emu.registers.sp == 0x100000
    
    def test_call_function(self):
        emu = PPCEmulator()
        emu.call_function(0x2000, [1, 2, 3])
        assert emu.registers.pc == 0x2000
        assert emu.registers.r3 == 1
        assert emu.registers.r4 == 2
        assert emu.registers.r5 == 3
    
    def test_get_return_value(self):
        emu = PPCEmulator()
        emu.registers.r3 = 0xDEADBEEF
        assert emu.get_return_value() == 0xDEADBEEF
    
    def test_max_address_64(self):
        emu = PPCEmulator(mode=PPCMode.PPC64)
        assert emu.max_address == 0xFFFFFFFFFFFFFFFF
    
    def test_max_address_32(self):
        emu = PPCEmulator(mode=PPCMode.PPC32)
        assert emu.max_address == 0xFFFFFFFF
    
    def test_repr(self):
        emu = PPCEmulator()
        r = repr(emu)
        assert 'PPCEmulator' in r
        assert 'PPC64' in r


class TestCreatePPCEmulator:
    """Tests for create_ppc_emulator factory function."""
    
    def test_default(self):
        emu = create_ppc_emulator()
        assert emu.mode.is_64bit
        assert emu.mode.is_big_endian
    
    def test_32bit_mode(self):
        emu = create_ppc_emulator(mode='ppc32')
        assert not emu.mode.is_64bit
    
    def test_little_endian(self):
        emu = create_ppc_emulator(endian='little')
        assert not emu.mode.is_big_endian
    
    def test_svr4_32_convention(self):
        emu = create_ppc_emulator(mode='ppc32', convention='svr4_32')
        assert emu.convention == PPCCallingConvention.SVR4_32
    
    def test_elfv2_convention(self):
        emu = create_ppc_emulator(mode='ppc64', convention='elfv2')
        assert emu.convention == PPCCallingConvention.ELFV2
    
    def test_macos_convention(self):
        emu = create_ppc_emulator(convention='macos')
        assert emu.convention == PPCCallingConvention.MACOS
    
    def test_aix_convention(self):
        emu = create_ppc_emulator(convention='aix')
        assert emu.convention == PPCCallingConvention.AIX
    
    def test_eabi_convention(self):
        emu = create_ppc_emulator(convention='eabi')
        assert emu.convention == PPCCallingConvention.EABI
    
    def test_unknown_convention(self):
        with pytest.raises(ValueError):
            create_ppc_emulator(convention='unknown')


class TestPPCIntegration:
    """Integration tests for PowerPC support."""
    
    def test_full_function_call(self):
        emu = create_ppc_emulator(mode='ppc64', convention='svr4_64')
        
        # Set up stack
        emu.setup_stack(0x100000)
        
        # Map code region
        emu.map_memory(0x1000, 0x1000)
        
        # Set up function call
        emu.call_function(0x1000, [10, 20, 30, 40])
        
        # Check registers
        assert emu.registers.pc == 0x1000
        assert emu.registers.r3 == 10
        assert emu.registers.r4 == 20
        assert emu.registers.r5 == 30
        assert emu.registers.r6 == 40
    
    def test_stack_frame_tracking(self):
        stack = PPCStack(mode=PPCMode.PPC64)
        
        # Push some frames
        for i in range(5):
            frame = PPCStackFrame(
                address=0x100000 - (i * 0x100),
                return_address=0x1000 + (i * 0x10),
                frame_size=0x100,
            )
            stack.push_frame(frame)
        
        # Unwind
        frames = stack.unwind()
        assert len(frames) == 5
        assert frames[0].return_address == 0x1040  # Most recent
    
    def test_instruction_stream_decode(self):
        decoder = PPCInstructionDecoder(PPCMode.PPC64_BE)
        
        # Simple function prologue
        code = bytes([
            0x7C, 0x08, 0x02, 0xA6,  # mflr r0 (actually mfspr r0, LR)
            0x94, 0x21, 0xFF, 0xF0,  # stwu r1, -16(r1)
            0x93, 0xE1, 0x00, 0x0C,  # stw r31, 12(r1)
            0x60, 0x00, 0x00, 0x00,  # nop
            0x4E, 0x80, 0x00, 0x20,  # blr
        ])
        
        insts = decoder.decode_stream(code, 0x1000)
        assert len(insts) == 5
        assert insts[4].mnemonic == 'blr'
    
    def test_memory_operations(self):
        emu = PPCEmulator(mode=PPCMode.PPC64_BE)
        
        # Map memory
        emu.map_memory(0x1000, 0x1000)
        
        # Write and read
        emu.write_memory(0x1000, b'\x12\x34\x56\x78\x9A\xBC\xDE\xF0')
        data = emu.read_memory(0x1000, 8)
        assert data == b'\x12\x34\x56\x78\x9A\xBC\xDE\xF0'
    
    def test_32bit_emulation(self):
        emu = create_ppc_emulator(mode='ppc32', convention='svr4_32')
        
        assert emu.pointer_size == 4
        
        # Set up registers with 64-bit values, should be masked
        emu.registers.set(PPCRegister.R3, 0xFFFFFFFFAAAAAAAA)
        assert emu.registers.get(PPCRegister.R3) == 0xAAAAAAAA
    
    def test_register_serialization(self):
        regs = PPCRegisters(mode=PPCMode.PPC64)
        
        # Set some values
        regs.r3 = 100
        regs.r4 = 200
        regs.lr = 0x1000
        regs.ctr = 0x2000
        
        # Serialize
        data = regs.to_dict()
        
        # Deserialize
        new_regs = PPCRegisters.from_dict(data, PPCMode.PPC64)
        
        assert new_regs.r3 == 100
        assert new_regs.r4 == 200
        assert new_regs.lr == 0x1000
        assert new_regs.ctr == 0x2000
    
    def test_condition_register_operations(self):
        regs = PPCRegisters()
        
        # Set CR0 to all 1s
        regs.set_cr_field(0, 0xF)
        
        # Check individual bits
        assert regs.get_cr_bit(0) is True  # LT
        assert regs.get_cr_bit(1) is True  # GT
        assert regs.get_cr_bit(2) is True  # EQ
        assert regs.get_cr_bit(3) is True  # SO
        
        # Clear a bit
        regs.set_cr_bit(2, False)
        assert regs.get_cr_bit(2) is False
    
    def test_xer_operations(self):
        regs = PPCRegisters()
        
        # Set XER with SO, OV, CA
        regs.xer = 0xE0000000
        
        assert regs.get_xer_so() is True
        assert regs.get_xer_ov() is True
        assert regs.get_xer_ca() is True
        
        # Clear OV
        regs.xer = 0xA0000000
        assert regs.get_xer_so() is True
        assert regs.get_xer_ov() is False
        assert regs.get_xer_ca() is True
    
    def test_big_endian_memory(self):
        emu = PPCEmulator(mode=PPCMode.PPC64_BE)
        emu.map_memory(0x1000, 0x1000)
        emu.registers.sp = 0x1800
        
        # Push value in big endian
        emu.push(0x0102030405060708)
        
        # Read raw bytes
        data = emu.read_memory(emu.registers.sp, 8)
        assert data == b'\x01\x02\x03\x04\x05\x06\x07\x08'
    
    def test_little_endian_memory(self):
        emu = PPCEmulator(mode=PPCMode.PPC64_LE)
        emu.map_memory(0x1000, 0x1000)
        emu.registers.sp = 0x1800
        
        # Push value in little endian
        emu.push(0x0102030405060708)
        
        # Read raw bytes
        data = emu.read_memory(emu.registers.sp, 8)
        assert data == b'\x08\x07\x06\x05\x04\x03\x02\x01'
