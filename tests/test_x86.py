"""Tests for x86/x86-64 architecture support."""

import pytest
import struct

from pyunidbg.arch.x86 import (
    X86Mode,
    X86CallingConvention,
    X86Register,
    X86Flags,
    X86Registers,
    X86StackFrame,
    X86Stack,
    X86CallingConventionHandler,
    X86Instruction,
    X86InstructionDecoder,
    X86Emulator,
    create_x86_emulator,
)


# =============================================================================
# X86Mode Tests
# =============================================================================

class TestX86Mode:
    """Tests for X86Mode enum."""
    
    def test_mode_32(self):
        """Test 32-bit mode."""
        mode = X86Mode.MODE_32
        assert mode.name == "MODE_32"
    
    def test_mode_64(self):
        """Test 64-bit mode."""
        mode = X86Mode.MODE_64
        assert mode.name == "MODE_64"
    
    def test_modes_are_distinct(self):
        """Test that modes are distinct."""
        assert X86Mode.MODE_32 != X86Mode.MODE_64


# =============================================================================
# X86CallingConvention Tests
# =============================================================================

class TestX86CallingConvention:
    """Tests for calling conventions."""
    
    def test_cdecl(self):
        """Test CDECL convention."""
        assert X86CallingConvention.CDECL.name == "CDECL"
    
    def test_stdcall(self):
        """Test STDCALL convention."""
        assert X86CallingConvention.STDCALL.name == "STDCALL"
    
    def test_fastcall(self):
        """Test FASTCALL convention."""
        assert X86CallingConvention.FASTCALL.name == "FASTCALL"
    
    def test_thiscall(self):
        """Test THISCALL convention."""
        assert X86CallingConvention.THISCALL.name == "THISCALL"
    
    def test_sysv_amd64(self):
        """Test SYSV AMD64 convention."""
        assert X86CallingConvention.SYSV_AMD64.name == "SYSV_AMD64"
    
    def test_ms_x64(self):
        """Test MS x64 convention."""
        assert X86CallingConvention.MS_X64.name == "MS_X64"


# =============================================================================
# X86Register Tests
# =============================================================================

class TestX86Register:
    """Tests for register enum."""
    
    def test_general_purpose_registers(self):
        """Test general purpose registers."""
        assert X86Register.RAX == 0
        assert X86Register.RBX == 1
        assert X86Register.RCX == 2
        assert X86Register.RDX == 3
    
    def test_extended_registers(self):
        """Test extended registers."""
        assert X86Register.R8 == 8
        assert X86Register.R15 == 15
    
    def test_rip_register(self):
        """Test instruction pointer."""
        assert X86Register.RIP == 16
    
    def test_segment_registers(self):
        """Test segment registers."""
        assert X86Register.CS == 18
        assert X86Register.GS == 22


# =============================================================================
# X86Flags Tests
# =============================================================================

class TestX86Flags:
    """Tests for CPU flags."""
    
    def test_carry_flag(self):
        """Test carry flag bit."""
        assert X86Flags.CF == 1
    
    def test_zero_flag(self):
        """Test zero flag bit."""
        assert X86Flags.ZF == 64
    
    def test_sign_flag(self):
        """Test sign flag bit."""
        assert X86Flags.SF == 128
    
    def test_overflow_flag(self):
        """Test overflow flag bit."""
        assert X86Flags.OF == 2048
    
    def test_direction_flag(self):
        """Test direction flag bit."""
        assert X86Flags.DF == 1024


# =============================================================================
# X86Registers Tests
# =============================================================================

class TestX86Registers:
    """Tests for register state."""
    
    def test_default_values(self):
        """Test default register values."""
        regs = X86Registers()
        assert regs.rax == 0
        assert regs.rsp == 0
        assert regs.rip == 0
    
    def test_set_values(self):
        """Test setting register values."""
        regs = X86Registers()
        regs.rax = 0x1234
        regs.rsp = 0x7FFF0000
        assert regs.rax == 0x1234
        assert regs.rsp == 0x7FFF0000
    
    def test_get_by_enum(self):
        """Test getting register by enum."""
        regs = X86Registers()
        regs.rax = 0x5678
        assert regs.get(X86Register.RAX) == 0x5678
    
    def test_set_by_enum(self):
        """Test setting register by enum."""
        regs = X86Registers()
        regs.set(X86Register.RBX, 0xABCD)
        assert regs.rbx == 0xABCD
    
    def test_get_32bit(self):
        """Test getting 32-bit register."""
        regs = X86Registers()
        regs.rax = 0x123456789ABCDEF0
        assert regs.get_32bit('eax') == 0x9ABCDEF0
    
    def test_get_16bit(self):
        """Test getting 16-bit register."""
        regs = X86Registers()
        regs.rax = 0x123456789ABCDEF0
        assert regs.get_16bit('ax') == 0xDEF0
    
    def test_get_8bit_low(self):
        """Test getting low 8-bit register."""
        regs = X86Registers()
        regs.rax = 0x1234
        assert regs.get_8bit('al') == 0x34
    
    def test_get_8bit_high(self):
        """Test getting high 8-bit register."""
        regs = X86Registers()
        regs.rax = 0x1234
        assert regs.get_8bit('ah') == 0x12
    
    def test_get_flag(self):
        """Test getting a flag."""
        regs = X86Registers()
        regs.rflags = X86Flags.ZF
        assert regs.get_flag(X86Flags.ZF) is True
        assert regs.get_flag(X86Flags.CF) is False
    
    def test_set_flag(self):
        """Test setting a flag."""
        regs = X86Registers()
        regs.set_flag(X86Flags.CF, True)
        assert regs.get_flag(X86Flags.CF) is True
        regs.set_flag(X86Flags.CF, False)
        assert regs.get_flag(X86Flags.CF) is False
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        regs = X86Registers()
        regs.rax = 0x1000
        regs.rbx = 0x2000
        d = regs.to_dict()
        assert d['rax'] == 0x1000
        assert d['rbx'] == 0x2000
    
    def test_from_dict(self):
        """Test creating from dictionary."""
        data = {'rax': 0x100, 'rbx': 0x200}
        regs = X86Registers.from_dict(data)
        assert regs.rax == 0x100
        assert regs.rbx == 0x200


# =============================================================================
# X86StackFrame Tests
# =============================================================================

class TestX86StackFrame:
    """Tests for stack frames."""
    
    def test_default_values(self):
        """Test default frame values."""
        frame = X86StackFrame()
        assert frame.return_address == 0
        assert frame.saved_rbp == 0
    
    def test_set_values(self):
        """Test setting frame values."""
        frame = X86StackFrame(
            return_address=0x401000,
            saved_rbp=0x7FFF0000,
            frame_base=0x7FFF0010,
            frame_size=0x100,
        )
        assert frame.return_address == 0x401000
        assert frame.saved_rbp == 0x7FFF0000
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        frame = X86StackFrame(return_address=0x1000)
        d = frame.to_dict()
        assert d['return_address'] == '0x1000'


# =============================================================================
# X86Stack Tests
# =============================================================================

class TestX86Stack:
    """Tests for stack management."""
    
    def test_default_mode(self):
        """Test default mode."""
        stack = X86Stack()
        assert stack.mode == X86Mode.MODE_64
        assert stack.pointer_size == 8
    
    def test_32bit_mode(self):
        """Test 32-bit mode."""
        stack = X86Stack(X86Mode.MODE_32)
        assert stack.pointer_size == 4
    
    def test_push_frame(self):
        """Test pushing a frame."""
        stack = X86Stack()
        frame = stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        assert frame.return_address == 0x401000
        assert len(stack.frames) == 1
    
    def test_pop_frame(self):
        """Test popping a frame."""
        stack = X86Stack()
        stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        frame = stack.pop_frame()
        assert frame is not None
        assert frame.return_address == 0x401000
        assert len(stack.frames) == 0
    
    def test_pop_empty(self):
        """Test popping from empty stack."""
        stack = X86Stack()
        assert stack.pop_frame() is None
    
    def test_current_frame(self):
        """Test getting current frame."""
        stack = X86Stack()
        stack.push_frame(0x401000, 0x7FFF0000, 0x7FFF0010)
        frame = stack.current_frame()
        assert frame.return_address == 0x401000
    
    def test_current_frame_empty(self):
        """Test current frame on empty stack."""
        stack = X86Stack()
        assert stack.current_frame() is None
    
    def test_frame_count(self):
        """Test frame count."""
        stack = X86Stack()
        assert stack.get_frame_count() == 0
        stack.push_frame(0x1000, 0, 0)
        stack.push_frame(0x2000, 0, 0)
        assert stack.get_frame_count() == 2
    
    def test_unwind(self):
        """Test stack unwinding."""
        stack = X86Stack()
        for i in range(5):
            stack.push_frame(i * 0x1000, 0, 0)
        frames = stack.unwind(3)
        assert len(frames) == 3


# =============================================================================
# X86CallingConventionHandler Tests
# =============================================================================

class TestX86CallingConventionHandler:
    """Tests for calling convention handler."""
    
    def test_sysv_arg_registers(self):
        """Test SysV AMD64 argument registers."""
        handler = X86CallingConventionHandler(X86CallingConvention.SYSV_AMD64)
        regs = handler.get_argument_registers()
        assert regs == ['rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9']
    
    def test_ms_x64_arg_registers(self):
        """Test MS x64 argument registers."""
        handler = X86CallingConventionHandler(X86CallingConvention.MS_X64)
        regs = handler.get_argument_registers()
        assert regs == ['rcx', 'rdx', 'r8', 'r9']
    
    def test_fastcall_arg_registers(self):
        """Test fastcall argument registers."""
        handler = X86CallingConventionHandler(
            X86CallingConvention.FASTCALL, X86Mode.MODE_32
        )
        regs = handler.get_argument_registers()
        assert regs == ['ecx', 'edx']
    
    def test_return_register_64(self):
        """Test 64-bit return register."""
        handler = X86CallingConventionHandler()
        assert handler.get_return_register() == 'rax'
    
    def test_return_register_32(self):
        """Test 32-bit return register."""
        handler = X86CallingConventionHandler(
            X86CallingConvention.CDECL, X86Mode.MODE_32
        )
        assert handler.get_return_register() == 'eax'
    
    def test_sysv_callee_saved(self):
        """Test SysV callee-saved registers."""
        handler = X86CallingConventionHandler(X86CallingConvention.SYSV_AMD64)
        saved = handler.get_callee_saved_registers()
        assert 'rbx' in saved
        assert 'rbp' in saved
    
    def test_cdecl_caller_cleans(self):
        """Test CDECL caller cleans stack."""
        handler = X86CallingConventionHandler(
            X86CallingConvention.CDECL, X86Mode.MODE_32
        )
        assert handler.get_caller_cleans_stack() is True
    
    def test_stdcall_callee_cleans(self):
        """Test STDCALL callee cleans stack."""
        handler = X86CallingConventionHandler(
            X86CallingConvention.STDCALL, X86Mode.MODE_32
        )
        assert handler.get_caller_cleans_stack() is False
    
    def test_setup_call(self):
        """Test setting up a call."""
        handler = X86CallingConventionHandler(X86CallingConvention.SYSV_AMD64)
        regs = X86Registers()
        pushed = []
        
        handler.setup_call(regs, [1, 2, 3, 4, 5, 6, 7, 8], pushed.append)
        
        assert regs.rdi == 1
        assert regs.rsi == 2
        assert regs.rdx == 3
        assert regs.rcx == 4
        assert regs.r8 == 5
        assert regs.r9 == 6
        assert pushed == [8, 7]  # Right to left
    
    def test_extract_arguments(self):
        """Test extracting arguments."""
        handler = X86CallingConventionHandler(X86CallingConvention.SYSV_AMD64)
        regs = X86Registers()
        regs.rdi = 1
        regs.rsi = 2
        regs.rdx = 3
        
        args = handler.extract_arguments(regs, lambda a, s: b'\x00' * s, 3)
        assert args == [1, 2, 3]


# =============================================================================
# X86Instruction Tests
# =============================================================================

class TestX86Instruction:
    """Tests for instruction representation."""
    
    def test_default_instruction(self):
        """Test default instruction."""
        insn = X86Instruction()
        assert insn.address == 0
        assert insn.mnemonic == ""
    
    def test_instruction_values(self):
        """Test instruction with values."""
        insn = X86Instruction(
            address=0x401000,
            size=5,
            mnemonic='call',
            operands='0x402000',
            bytes=b'\xe8\x00\x10\x00\x00',
        )
        assert insn.address == 0x401000
        assert insn.size == 5
        assert insn.mnemonic == 'call'
    
    def test_is_branch(self):
        """Test branch detection."""
        assert X86Instruction(mnemonic='jmp').is_branch is True
        assert X86Instruction(mnemonic='je').is_branch is True
        assert X86Instruction(mnemonic='mov').is_branch is False
    
    def test_is_call(self):
        """Test call detection."""
        assert X86Instruction(mnemonic='call').is_call is True
        assert X86Instruction(mnemonic='jmp').is_call is False
    
    def test_is_return(self):
        """Test return detection."""
        assert X86Instruction(mnemonic='ret').is_return is True
        assert X86Instruction(mnemonic='retn').is_return is True
        assert X86Instruction(mnemonic='call').is_return is False
    
    def test_is_syscall(self):
        """Test syscall detection."""
        assert X86Instruction(mnemonic='syscall').is_syscall is True
        assert X86Instruction(mnemonic='sysenter').is_syscall is True
        assert X86Instruction(mnemonic='int').is_syscall is True
    
    def test_is_nop(self):
        """Test NOP detection."""
        assert X86Instruction(mnemonic='nop').is_nop is True
        assert X86Instruction(bytes=b'\x90').is_nop is True
        assert X86Instruction(mnemonic='mov').is_nop is False
    
    def test_is_privileged(self):
        """Test privileged instruction detection."""
        assert X86Instruction(mnemonic='cli').is_privileged is True
        assert X86Instruction(mnemonic='hlt').is_privileged is True
        assert X86Instruction(mnemonic='mov').is_privileged is False
    
    def test_to_string(self):
        """Test string representation."""
        insn = X86Instruction(mnemonic='mov', operands='rax, rbx')
        assert insn.to_string() == 'mov rax, rbx'
    
    def test_to_string_with_prefix(self):
        """Test string with prefix."""
        insn = X86Instruction(prefix='lock', mnemonic='xchg', operands='[rax], rbx')
        assert insn.to_string() == 'lock xchg [rax], rbx'
    
    def test_to_dict(self):
        """Test converting to dictionary."""
        insn = X86Instruction(address=0x1000, mnemonic='nop', bytes=b'\x90')
        d = insn.to_dict()
        assert d['address'] == '0x1000'
        assert d['bytes'] == '90'


# =============================================================================
# X86InstructionDecoder Tests
# =============================================================================

class TestX86InstructionDecoder:
    """Tests for instruction decoder."""
    
    def test_decode_nop(self):
        """Test decoding NOP."""
        decoder = X86InstructionDecoder()
        insn = decoder.decode(b'\x90', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
        assert insn.size == 1
    
    def test_decode_ret(self):
        """Test decoding RET."""
        decoder = X86InstructionDecoder()
        insn = decoder.decode(b'\xc3', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'ret'
    
    def test_decode_int3(self):
        """Test decoding INT3."""
        decoder = X86InstructionDecoder()
        insn = decoder.decode(b'\xcc', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'int3'
    
    def test_decode_leave(self):
        """Test decoding LEAVE."""
        decoder = X86InstructionDecoder()
        insn = decoder.decode(b'\xc9', 0x1000)
        assert insn is not None
        assert insn.mnemonic == 'leave'
    
    def test_decode_empty(self):
        """Test decoding empty bytes."""
        decoder = X86InstructionDecoder()
        assert decoder.decode(b'', 0) is None
    
    def test_decode_32bit_mode(self):
        """Test decoding in 32-bit mode."""
        decoder = X86InstructionDecoder(X86Mode.MODE_32)
        insn = decoder.decode(b'\x90', 0x1000)
        assert insn is not None
    
    def test_decode_stream(self):
        """Test decoding instruction stream."""
        decoder = X86InstructionDecoder()
        # NOP NOP RET
        instructions = decoder.decode_stream(b'\x90\x90\xc3', 0x1000)
        assert len(instructions) >= 1
    
    def test_decode_stream_max(self):
        """Test stream with max limit."""
        decoder = X86InstructionDecoder()
        instructions = decoder.decode_stream(b'\x90' * 100, 0, max_instructions=5)
        assert len(instructions) <= 5


# =============================================================================
# X86Emulator Tests
# =============================================================================

class TestX86Emulator:
    """Tests for x86 emulator."""
    
    def test_default_mode(self):
        """Test default mode."""
        emu = X86Emulator()
        assert emu.mode == X86Mode.MODE_64
        assert emu.pointer_size == 8
    
    def test_32bit_mode(self):
        """Test 32-bit mode."""
        emu = X86Emulator(X86Mode.MODE_32)
        assert emu.mode == X86Mode.MODE_32
        assert emu.pointer_size == 4
    
    def test_reset(self):
        """Test reset."""
        emu = X86Emulator()
        emu.registers.rax = 0x1234
        emu.reset()
        assert emu.registers.rax == 0
    
    def test_map_memory(self):
        """Test mapping memory."""
        emu = X86Emulator()
        emu.map_memory(0x1000, 0x100)
        data = emu.read_memory(0x1000, 4)
        assert data == b'\x00\x00\x00\x00'
    
    def test_map_memory_with_data(self):
        """Test mapping memory with data."""
        emu = X86Emulator()
        emu.map_memory(0x1000, 0x100, b'ABCD')
        data = emu.read_memory(0x1000, 4)
        assert data == b'ABCD'
    
    def test_write_memory(self):
        """Test writing memory."""
        emu = X86Emulator()
        emu.map_memory(0x1000, 0x100)
        emu.write_memory(0x1000, b'TEST')
        data = emu.read_memory(0x1000, 4)
        assert data == b'TEST'
    
    def test_push_pop_64(self):
        """Test push/pop in 64-bit mode."""
        emu = X86Emulator()
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.rsp = 0x7FFF0000
        
        emu.push(0x1234567890ABCDEF)
        assert emu.registers.rsp == 0x7FFF0000 - 8
        
        value = emu.pop()
        assert value == 0x1234567890ABCDEF
        assert emu.registers.rsp == 0x7FFF0000
    
    def test_push_pop_32(self):
        """Test push/pop in 32-bit mode."""
        emu = X86Emulator(X86Mode.MODE_32)
        emu.map_memory(0x7FFF0000 - 0x1000, 0x1000)
        emu.registers.rsp = 0x7FFF0000
        
        emu.push(0x12345678)
        assert emu.registers.rsp == 0x7FFF0000 - 4
        
        value = emu.pop()
        assert value == 0x12345678
    
    def test_add_instruction_hook(self):
        """Test adding instruction hook."""
        emu = X86Emulator()
        hook = lambda: None
        emu.add_instruction_hook(hook)
        assert hook in emu._instruction_hooks
    
    def test_add_memory_hook(self):
        """Test adding memory hook."""
        emu = X86Emulator()
        hook = lambda: None
        emu.add_memory_hook(hook)
        assert hook in emu._memory_hooks
    
    def test_add_syscall_hook(self):
        """Test adding syscall hook."""
        emu = X86Emulator()
        hook = lambda: None
        emu.add_syscall_hook(hook)
        assert hook in emu._syscall_hooks
    
    def test_get_instruction_at(self):
        """Test getting instruction at address."""
        emu = X86Emulator()
        emu.map_memory(0x1000, 0x100, b'\x90\x90\xc3')
        insn = emu.get_instruction_at(0x1000)
        assert insn is not None
        assert insn.mnemonic == 'nop'
    
    def test_setup_stack(self):
        """Test setting up stack."""
        emu = X86Emulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        assert emu.registers.rsp == 0x7FFF0000
        assert emu.registers.rbp == 0x7FFF0000
    
    def test_call_function(self):
        """Test setting up function call."""
        emu = X86Emulator()
        emu.setup_stack(0x7FFF0000, 0x1000)
        
        emu.call_function(0x401000, [1, 2, 3])
        
        assert emu.registers.rip == 0x401000
        assert emu.registers.rdi == 1
        assert emu.registers.rsi == 2
        assert emu.registers.rdx == 3
    
    def test_get_return_value(self):
        """Test getting return value."""
        emu = X86Emulator()
        emu.registers.rax = 42
        assert emu.get_return_value() == 42
    
    def test_max_address_64(self):
        """Test max address in 64-bit mode."""
        emu = X86Emulator()
        assert emu.max_address == 0xFFFFFFFFFFFFFFFF
    
    def test_max_address_32(self):
        """Test max address in 32-bit mode."""
        emu = X86Emulator(X86Mode.MODE_32)
        assert emu.max_address == 0xFFFFFFFF
    
    def test_repr(self):
        """Test string representation."""
        emu = X86Emulator()
        emu.registers.rip = 0x401000
        repr_str = repr(emu)
        assert "X86Emulator" in repr_str
        assert "MODE_64" in repr_str


# =============================================================================
# create_x86_emulator Tests
# =============================================================================

class TestCreateX86Emulator:
    """Tests for emulator factory function."""
    
    def test_default(self):
        """Test default creation."""
        emu = create_x86_emulator()
        assert emu.mode == X86Mode.MODE_64
    
    def test_32bit_mode(self):
        """Test 32-bit mode creation."""
        emu = create_x86_emulator(mode="32")
        assert emu.mode == X86Mode.MODE_32
    
    def test_sysv_convention(self):
        """Test SysV convention."""
        emu = create_x86_emulator(convention="sysv")
        regs = emu.calling_convention.get_argument_registers()
        assert 'rdi' in regs
    
    def test_ms_convention(self):
        """Test MS convention."""
        emu = create_x86_emulator(convention="ms")
        regs = emu.calling_convention.get_argument_registers()
        assert 'rcx' in regs
    
    def test_cdecl_convention(self):
        """Test CDECL convention."""
        emu = create_x86_emulator(mode="32", convention="cdecl")
        assert emu.calling_convention.get_caller_cleans_stack() is True
    
    def test_stdcall_convention(self):
        """Test STDCALL convention."""
        emu = create_x86_emulator(mode="32", convention="stdcall")
        assert emu.calling_convention.get_caller_cleans_stack() is False
    
    def test_fastcall_convention(self):
        """Test FASTCALL convention."""
        emu = create_x86_emulator(mode="32", convention="fastcall")
        regs = emu.calling_convention.get_argument_registers()
        assert 'ecx' in regs
    
    def test_thiscall_convention(self):
        """Test THISCALL convention."""
        emu = create_x86_emulator(mode="32", convention="thiscall")
        regs = emu.calling_convention.get_argument_registers()
        assert 'ecx' in regs
    
    def test_unknown_convention(self):
        """Test unknown convention defaults to SysV."""
        emu = create_x86_emulator(convention="unknown")
        assert emu.calling_convention.convention == X86CallingConvention.SYSV_AMD64


# =============================================================================
# Integration Tests
# =============================================================================

class TestX86Integration:
    """Integration tests for x86 support."""
    
    def test_full_function_call(self):
        """Test complete function call setup."""
        emu = create_x86_emulator()
        emu.setup_stack(0x7FFFFFFFE000, 0x10000)
        
        # Set up a function call with 8 arguments
        # First 6 in registers, last 2 on stack
        emu.call_function(0x401000, [1, 2, 3, 4, 5, 6, 7, 8], 0xDEADBEEF)
        
        # Check register arguments
        assert emu.registers.rdi == 1
        assert emu.registers.rsi == 2
        assert emu.registers.rdx == 3
        assert emu.registers.rcx == 4
        assert emu.registers.r8 == 5
        assert emu.registers.r9 == 6
        
        # Check instruction pointer
        assert emu.registers.rip == 0x401000
        
        # Check stack frame was created
        assert emu.stack.get_frame_count() == 1
    
    def test_register_sub_access(self):
        """Test accessing sub-registers."""
        regs = X86Registers()
        regs.rax = 0x1122334455667788
        
        assert regs.get_32bit('eax') == 0x55667788
        assert regs.get_16bit('ax') == 0x7788
        assert regs.get_8bit('al') == 0x88
        assert regs.get_8bit('ah') == 0x77
    
    def test_flags_operations(self):
        """Test flag operations."""
        regs = X86Registers()
        
        # Set multiple flags
        regs.set_flag(X86Flags.ZF, True)
        regs.set_flag(X86Flags.CF, True)
        regs.set_flag(X86Flags.SF, True)
        
        assert regs.get_flag(X86Flags.ZF) is True
        assert regs.get_flag(X86Flags.CF) is True
        assert regs.get_flag(X86Flags.SF) is True
        assert regs.get_flag(X86Flags.OF) is False
        
        # Clear a flag
        regs.set_flag(X86Flags.ZF, False)
        assert regs.get_flag(X86Flags.ZF) is False
    
    def test_stack_frame_tracking(self):
        """Test stack frame tracking."""
        emu = create_x86_emulator()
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
        decoder = X86InstructionDecoder()
        
        # Common function prologue: push rbp; mov rbp, rsp; sub rsp, 0x20
        # Simplified with NOPs for testing
        code = b'\x90\x90\x90\xc3'  # NOP NOP NOP RET
        
        instructions = decoder.decode_stream(code, 0x401000)
        
        # Should decode at least the known opcodes
        nop_count = sum(1 for i in instructions if i.mnemonic == 'nop')
        assert nop_count >= 1
    
    def test_memory_operations(self):
        """Test memory read/write operations."""
        emu = create_x86_emulator()
        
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
        emu = create_x86_emulator(mode="32", convention="cdecl")
        emu.setup_stack(0x7FFF0000, 0x1000)
        
        # In CDECL, all arguments go on stack
        pushed = []
        emu.calling_convention.setup_call(
            emu.registers, [1, 2, 3], pushed.append
        )
        
        assert pushed == [3, 2, 1]  # Right to left
    
    def test_register_serialization(self):
        """Test register state serialization."""
        regs = X86Registers()
        regs.rax = 0x1000
        regs.rbx = 0x2000
        regs.rsp = 0x7FFF0000
        regs.rip = 0x401000
        regs.rflags = X86Flags.ZF | X86Flags.CF
        
        # Convert to dict
        d = regs.to_dict()
        
        # Create from dict
        regs2 = X86Registers.from_dict(d)
        
        assert regs2.rax == regs.rax
        assert regs2.rbx == regs.rbx
        assert regs2.rsp == regs.rsp
        assert regs2.rip == regs.rip
        assert regs2.rflags == regs.rflags
