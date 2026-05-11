"""Tests for core module constants, hooks, exceptions, symbols, and CPU."""

import pytest
from unittest.mock import Mock, MagicMock
from dataclasses import dataclass

# Constants
from pyunidbg.core.constants import (
    Architecture, Endianness, MemoryProtection, MemoryAccess,
    MemoryLayout, ARMReg, ARM64Reg
)

# Hooks
from pyunidbg.core.hooks import HookAction, HookType, Hook

# Exceptions
from pyunidbg.core.exceptions import Signal, ExceptionType, SignalAction, ExceptionContext

# Symbols
from pyunidbg.core.symbols import SymbolType, SymbolVisibility, Symbol, JNIMethod, SymbolTable

# Memory
from pyunidbg.core.memory import MemoryRegion, MemoryProtection


# ==================== Architecture Tests ====================

class TestArchitecture:
    """Test Architecture enum."""
    
    def test_arm_value(self):
        """Test ARM architecture value."""
        assert Architecture.ARM.value == "arm"
        
    def test_arm64_value(self):
        """Test ARM64 architecture value."""
        assert Architecture.ARM64.value == "arm64"
        
    def test_x86_value(self):
        """Test x86 architecture value."""
        assert Architecture.X86.value == "x86"
        
    def test_x86_64_value(self):
        """Test x86_64 architecture value."""
        assert Architecture.X86_64.value == "x86_64"
        
    def test_architecture_is_str_enum(self):
        """Test Architecture is a str enum."""
        assert Architecture.ARM64.value == "arm64"


class TestEndianness:
    """Test Endianness enum."""
    
    def test_little_endian(self):
        """Test little endian value."""
        assert Endianness.LITTLE.value == "little"
        
    def test_big_endian(self):
        """Test big endian value."""
        assert Endianness.BIG.value == "big"


# ==================== Memory Protection Tests ====================

class TestMemoryProtection:
    """Test MemoryProtection enum."""
    
    def test_none_protection(self):
        """Test NONE protection value."""
        assert MemoryProtection.NONE == 0
        
    def test_read_protection(self):
        """Test READ protection value."""
        assert MemoryProtection.READ == 1
        
    def test_write_protection(self):
        """Test WRITE protection value."""
        assert MemoryProtection.WRITE == 2
        
    def test_exec_protection(self):
        """Test EXEC protection value."""
        assert MemoryProtection.EXEC == 4
        
    def test_read_write_protection(self):
        """Test READ_WRITE combined value."""
        assert MemoryProtection.READ_WRITE == 3  # 1 | 2
        
    def test_read_exec_protection(self):
        """Test READ_EXEC combined value."""
        assert MemoryProtection.READ_EXEC == 5  # 1 | 4
        
    def test_read_write_exec_protection(self):
        """Test READ_WRITE_EXEC combined value."""
        assert MemoryProtection.READ_WRITE_EXEC == 7  # 1 | 2 | 4
        
    def test_all_protection(self):
        """Test ALL protection value."""
        assert MemoryProtection.ALL == 7


class TestMemoryAccess:
    """Test MemoryAccess enum."""
    
    def test_read_access(self):
        """Test READ access is defined."""
        assert MemoryAccess.READ is not None
        
    def test_write_access(self):
        """Test WRITE access is defined."""
        assert MemoryAccess.WRITE is not None
        
    def test_fetch_access(self):
        """Test FETCH access is defined."""
        assert MemoryAccess.FETCH is not None
        
    def test_read_unmapped(self):
        """Test READ_UNMAPPED access is defined."""
        assert MemoryAccess.READ_UNMAPPED is not None
        
    def test_write_unmapped(self):
        """Test WRITE_UNMAPPED access is defined."""
        assert MemoryAccess.WRITE_UNMAPPED is not None


# ==================== Memory Layout Tests ====================

class TestMemoryLayout:
    """Test MemoryLayout class."""
    
    def test_stack_base(self):
        """Test STACK_BASE value."""
        assert MemoryLayout.STACK_BASE == 0xC0000000
        
    def test_stack_size(self):
        """Test STACK_SIZE value (1MB)."""
        assert MemoryLayout.STACK_SIZE == 0x00100000
        
    def test_heap_base(self):
        """Test HEAP_BASE value."""
        assert MemoryLayout.HEAP_BASE == 0x10000000
        
    def test_heap_size(self):
        """Test HEAP_SIZE value (256MB)."""
        assert MemoryLayout.HEAP_SIZE == 0x10000000
        
    def test_library_base(self):
        """Test LIBRARY_BASE value."""
        assert MemoryLayout.LIBRARY_BASE == 0x40000000
        
    def test_hook_base(self):
        """Test HOOK_BASE value."""
        assert MemoryLayout.HOOK_BASE == 0x90000000
        
    def test_page_size(self):
        """Test PAGE_SIZE value (4KB)."""
        assert MemoryLayout.PAGE_SIZE == 0x1000
        
    def test_align_up(self):
        """Test align_up method."""
        # Already aligned
        assert MemoryLayout.align_up(0x1000) == 0x1000
        
        # Needs alignment
        assert MemoryLayout.align_up(0x1001) == 0x2000
        assert MemoryLayout.align_up(0x1FFF) == 0x2000
        
    def test_align_up_custom(self):
        """Test align_up with custom alignment."""
        assert MemoryLayout.align_up(100, 64) == 128
        assert MemoryLayout.align_up(64, 64) == 64
        
    def test_align_down(self):
        """Test align_down method."""
        # Already aligned
        assert MemoryLayout.align_down(0x1000) == 0x1000
        
        # Needs alignment
        assert MemoryLayout.align_down(0x1001) == 0x1000
        assert MemoryLayout.align_down(0x1FFF) == 0x1000
        
    def test_align_down_custom(self):
        """Test align_down with custom alignment."""
        assert MemoryLayout.align_down(100, 64) == 64
        assert MemoryLayout.align_down(128, 64) == 128


# ==================== ARM Register Tests ====================

class TestARMReg:
    """Test ARMReg enum."""
    
    def test_r0_to_r12(self):
        """Test R0-R12 registers."""
        assert ARMReg.R0 == 0
        assert ARMReg.R12 == 12
        
    def test_special_registers(self):
        """Test special ARM registers."""
        assert ARMReg.SP == 13
        assert ARMReg.LR == 14
        assert ARMReg.PC == 15
        assert ARMReg.CPSR == 16
        
    def test_r11_is_fp(self):
        """Test R11 is frame pointer."""
        assert ARMReg.R11 == 11


class TestARM64Reg:
    """Test ARM64Reg enum."""
    
    def test_x0_to_x28(self):
        """Test X0-X28 registers."""
        assert ARM64Reg.X0 == 0
        assert ARM64Reg.X28 == 28
        
    def test_fp_and_lr(self):
        """Test FP (X29) and LR (X30)."""
        assert ARM64Reg.X29 == 29
        assert ARM64Reg.X30 == 30
        
    def test_special_registers(self):
        """Test special ARM64 registers."""
        assert ARM64Reg.SP == 31
        assert ARM64Reg.PC == 32
        assert ARM64Reg.NZCV == 33


# ==================== Hook Tests ====================

class TestHookAction:
    """Test HookAction enum."""
    
    def test_continue_action(self):
        """Test CONTINUE action is defined."""
        assert HookAction.CONTINUE is not None
        
    def test_skip_action(self):
        """Test SKIP action is defined."""
        assert HookAction.SKIP is not None
        
    def test_stop_action(self):
        """Test STOP action is defined."""
        assert HookAction.STOP is not None
        
    def test_retry_action(self):
        """Test RETRY action is defined."""
        assert HookAction.RETRY is not None


class TestHookType:
    """Test HookType enum."""
    
    def test_code_hook(self):
        """Test CODE hook type."""
        assert HookType.CODE is not None
        
    def test_block_hook(self):
        """Test BLOCK hook type."""
        assert HookType.BLOCK is not None
        
    def test_function_hook(self):
        """Test FUNCTION hook type."""
        assert HookType.FUNCTION is not None
        
    def test_address_hook(self):
        """Test ADDRESS hook type."""
        assert HookType.ADDRESS is not None
        
    def test_memory_hooks(self):
        """Test memory hook types."""
        assert HookType.MEMORY_READ is not None
        assert HookType.MEMORY_WRITE is not None
        assert HookType.MEMORY_ACCESS is not None
        
    def test_syscall_hook(self):
        """Test SYSCALL hook type."""
        assert HookType.SYSCALL is not None


class TestHook:
    """Test Hook dataclass."""
    
    def test_hook_creation(self):
        """Test creating a Hook."""
        callback = lambda emu, addr, size: None
        
        hook = Hook(
            hook_type=HookType.ADDRESS,
            callback=callback,
            address=0x1000
        )
        
        assert hook.hook_type == HookType.ADDRESS
        assert hook.address == 0x1000
        assert hook.enabled == True
        
    def test_hook_with_name(self):
        """Test Hook with name."""
        hook = Hook(
            hook_type=HookType.FUNCTION,
            callback=lambda: None,
            name="my_hook"
        )
        
        assert hook.name == "my_hook"
        
    def test_hook_priority(self):
        """Test Hook priority."""
        hook = Hook(
            hook_type=HookType.CODE,
            callback=lambda: None,
            priority=10
        )
        
        assert hook.priority == 10
        
    def test_hook_disabled(self):
        """Test disabled Hook."""
        hook = Hook(
            hook_type=HookType.CODE,
            callback=lambda: None,
            enabled=False
        )
        
        assert hook.enabled == False


# ==================== Exception Tests ====================

class TestSignal:
    """Test Signal enum."""
    
    def test_sighup(self):
        """Test SIGHUP value."""
        assert Signal.SIGHUP == 1
        
    def test_sigint(self):
        """Test SIGINT value."""
        assert Signal.SIGINT == 2
        
    def test_sigkill(self):
        """Test SIGKILL value."""
        assert Signal.SIGKILL == 9
        
    def test_sigsegv(self):
        """Test SIGSEGV value."""
        assert Signal.SIGSEGV == 11
        
    def test_sigterm(self):
        """Test SIGTERM value."""
        assert Signal.SIGTERM == 15
        
    def test_sigstop(self):
        """Test SIGSTOP value."""
        assert Signal.SIGSTOP == 19
        
    def test_sigtrap(self):
        """Test SIGTRAP value."""
        assert Signal.SIGTRAP == 5
        
    def test_sigbus(self):
        """Test SIGBUS value."""
        assert Signal.SIGBUS == 7


class TestExceptionType:
    """Test ExceptionType enum."""
    
    def test_reset(self):
        """Test RESET exception."""
        assert ExceptionType.RESET == 0
        
    def test_undefined(self):
        """Test UNDEFINED exception."""
        assert ExceptionType.UNDEFINED == 1
        
    def test_svc(self):
        """Test SVC (syscall) exception."""
        assert ExceptionType.SVC == 2
        
    def test_prefetch_abort(self):
        """Test PREFETCH_ABORT exception."""
        assert ExceptionType.PREFETCH_ABORT == 3
        
    def test_data_abort(self):
        """Test DATA_ABORT exception."""
        assert ExceptionType.DATA_ABORT == 4
        
    def test_irq(self):
        """Test IRQ exception."""
        assert ExceptionType.IRQ == 5
        
    def test_custom_breakpoint(self):
        """Test custom BREAKPOINT exception."""
        assert ExceptionType.BREAKPOINT == 100


class TestSignalAction:
    """Test SignalAction enum."""
    
    def test_default_action(self):
        """Test DEFAULT action."""
        assert SignalAction.DEFAULT == 0
        
    def test_ignore_action(self):
        """Test IGNORE action."""
        assert SignalAction.IGNORE == 1
        
    def test_handler_action(self):
        """Test HANDLER action."""
        assert SignalAction.HANDLER == 2


class TestExceptionContext:
    """Test ExceptionContext dataclass."""
    
    def test_exception_context_creation(self):
        """Test creating ExceptionContext."""
        ctx = ExceptionContext(
            pc=0x1000,
            sp=0x80000000,
            lr=0x2000
        )
        
        assert ctx.pc == 0x1000
        assert ctx.sp == 0x80000000
        assert ctx.lr == 0x2000
        
    def test_exception_context_regs(self):
        """Test ExceptionContext registers."""
        ctx = ExceptionContext(
            regs={"x0": 100, "x1": 200},
            pc=0x1000,
            sp=0x80000000,
            lr=0x2000
        )
        
        assert ctx.regs["x0"] == 100
        assert ctx.regs["x1"] == 200


# ==================== Symbol Tests ====================

class TestSymbolType:
    """Test SymbolType enum."""
    
    def test_unknown_type(self):
        """Test UNKNOWN type."""
        assert SymbolType.UNKNOWN is not None
        
    def test_function_type(self):
        """Test FUNCTION type."""
        assert SymbolType.FUNCTION is not None
        
    def test_object_type(self):
        """Test OBJECT type."""
        assert SymbolType.OBJECT is not None
        
    def test_jni_native_type(self):
        """Test JNI_NATIVE type."""
        assert SymbolType.JNI_NATIVE is not None


class TestSymbolVisibility:
    """Test SymbolVisibility enum."""
    
    def test_default_visibility(self):
        """Test DEFAULT visibility."""
        assert SymbolVisibility.DEFAULT is not None
        
    def test_hidden_visibility(self):
        """Test HIDDEN visibility."""
        assert SymbolVisibility.HIDDEN is not None
        
    def test_protected_visibility(self):
        """Test PROTECTED visibility."""
        assert SymbolVisibility.PROTECTED is not None


class TestSymbol:
    """Test Symbol dataclass."""
    
    def test_symbol_creation(self):
        """Test creating a Symbol."""
        sym = Symbol(
            name="malloc",
            address=0x40001000,
            size=0x100
        )
        
        assert sym.name == "malloc"
        assert sym.address == 0x40001000
        assert sym.size == 0x100
        
    def test_symbol_type(self):
        """Test Symbol with type."""
        sym = Symbol(
            name="printf",
            address=0x40002000,
            type=SymbolType.FUNCTION
        )
        
        assert sym.type == SymbolType.FUNCTION
        
    def test_symbol_library(self):
        """Test Symbol with library info."""
        sym = Symbol(
            name="open",
            address=0x40003000,
            library="libc.so"
        )
        
        assert sym.library == "libc.so"
        
    def test_symbol_display_name(self):
        """Test Symbol display_name property."""
        sym = Symbol(
            name="_Z6myFunci",
            address=0x40004000,
            demangled="myFunc(int)"
        )
        
        assert sym.display_name == "myFunc(int)"
        
        # Without demangled name
        sym2 = Symbol(name="plain_func", address=0x40005000)
        assert sym2.display_name == "plain_func"
        
    def test_symbol_is_jni(self):
        """Test Symbol is_jni property."""
        jni_sym = Symbol(
            name="Java_com_example_Test_native",
            address=0x40006000,
            type=SymbolType.JNI_NATIVE
        )
        
        assert jni_sym.is_jni == True
        
        regular_sym = Symbol(
            name="malloc",
            address=0x40007000,
            type=SymbolType.FUNCTION
        )
        
        assert regular_sym.is_jni == False


class TestJNIMethod:
    """Test JNIMethod dataclass."""
    
    def test_jni_method_creation(self):
        """Test creating JNIMethod."""
        method = JNIMethod(
            symbol_name="Java_com_example_MyClass_nativeInit",
            address=0x40010000,
            class_name="com.example.MyClass",
            method_name="nativeInit"
        )
        
        assert method.class_name == "com.example.MyClass"
        assert method.method_name == "nativeInit"
        assert method.address == 0x40010000
        
    def test_jni_method_full_name(self):
        """Test JNIMethod full_name property."""
        method = JNIMethod(
            symbol_name="Java_com_test_Foo_bar",
            address=0x40011000,
            class_name="com.test.Foo",
            method_name="bar"
        )
        
        assert method.full_name == "com.test.Foo.bar"
        
    def test_jni_method_jni_name(self):
        """Test JNIMethod jni_name property."""
        method = JNIMethod(
            symbol_name="Java_com_example_Test_doSomething",
            address=0x40012000,
            class_name="com.example.Test",
            method_name="doSomething"
        )
        
        assert method.jni_name == "Java_com_example_Test_doSomething"
        
    def test_jni_method_with_signature(self):
        """Test JNIMethod with signature."""
        method = JNIMethod(
            symbol_name="Java_Test_method",
            address=0x40013000,
            class_name="Test",
            method_name="method",
            signature="(Ljava/lang/String;)I"
        )
        
        assert method.signature == "(Ljava/lang/String;)I"


class TestSymbolTable:
    """Test SymbolTable class."""
    
    def test_symbol_table_creation(self):
        """Test creating SymbolTable."""
        table = SymbolTable()
        
        assert table is not None
        
    def test_symbol_table_add_and_find(self):
        """Test adding and finding symbols."""
        table = SymbolTable()
        
        sym = Symbol(
            name="test_func",
            address=0x50000000,
            type=SymbolType.FUNCTION
        )
        
        table.add_symbol(sym)
        
        found = table.find("test_func")
        assert found is not None
        assert found.address == 0x50000000
        
    def test_symbol_table_find_by_address(self):
        """Test finding symbol by address."""
        table = SymbolTable()
        
        sym = Symbol(name="my_sym", address=0x60000000)
        table.add_symbol(sym)
        
        found = table.find_at(0x60000000)
        assert found is not None
        assert found.name == "my_sym"
        
    def test_symbol_table_find_nonexistent(self):
        """Test finding non-existent symbol returns None."""
        table = SymbolTable()
        
        found = table.find("nonexistent")
        assert found is None


# ==================== Memory Region Tests ====================

class TestMemoryRegion:
    """Test MemoryRegion dataclass."""
    
    def test_memory_region_creation(self):
        """Test creating MemoryRegion."""
        region = MemoryRegion(
            start=0x40000000,
            size=0x10000,
            protection=MemoryProtection.READ_WRITE,
            name="test_region"
        )
        
        assert region.start == 0x40000000
        assert region.size == 0x10000
        assert region.name == "test_region"
        
    def test_memory_region_end(self):
        """Test MemoryRegion end property."""
        region = MemoryRegion(
            start=0x40000000,
            size=0x10000,
            protection=MemoryProtection.READ_WRITE
        )
        
        assert region.end == 0x40010000
        
    def test_memory_region_contains(self):
        """Test MemoryRegion contains method."""
        region = MemoryRegion(
            start=0x40000000,
            size=0x10000,
            protection=MemoryProtection.READ_WRITE
        )
        
        assert region.contains(0x40000000) == True
        assert region.contains(0x40005000) == True
        assert region.contains(0x4000FFFF) == True
        assert region.contains(0x40010000) == False
        assert region.contains(0x30000000) == False
        
    def test_memory_region_overlaps(self):
        """Test MemoryRegion overlaps method."""
        region = MemoryRegion(
            start=0x40000000,
            size=0x10000,
            protection=MemoryProtection.READ_WRITE
        )
        
        # Overlapping ranges
        assert region.overlaps(0x40005000, 0x10000) == True
        assert region.overlaps(0x3FFF0000, 0x20000) == True
        
        # Non-overlapping ranges
        assert region.overlaps(0x50000000, 0x10000) == False
        assert region.overlaps(0x30000000, 0x10000) == False
        
    def test_memory_region_repr(self):
        """Test MemoryRegion repr."""
        region = MemoryRegion(
            start=0x40000000,
            size=0x10000,
            protection=MemoryProtection.READ_WRITE_EXEC,
            name="code"
        )
        
        repr_str = repr(region)
        assert "0x40000000" in repr_str
        assert "rwx" in repr_str
        assert "code" in repr_str


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
