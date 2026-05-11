"""
Tests for the multi-architecture comparison module.
"""

import pytest
import struct
from pyunidbg.multi_arch_compare import (
    Architecture,
    Endianness,
    ComparisonType,
    MatchConfidence,
    DifferenceType,
    ArchInfo,
    RegisterMapping,
    InstructionMapping,
    MemoryLayoutDifference,
    FunctionSignature,
    FunctionMatch,
    ExecutionTrace,
    TraceComparison,
    ArchComparisonResult,
    RegisterEquivalenceTable,
    InstructionEquivalenceTable,
    FunctionComparator,
    TraceComparator,
    LayoutComparator,
    MultiArchComparator,
    BinaryComparator,
    CrossArchExecutor,
    ARCH_INFO,
    create_arch_comparator,
    create_binary_comparator,
    get_arch_info,
    compare_functions,
    compare_traces,
    quick_compare,
)


# =============================================================================
# Enum Tests
# =============================================================================

class TestArchitecture:
    """Tests for Architecture enum."""
    
    def test_architecture_values(self):
        """Test architecture values exist."""
        assert Architecture.X86.name == "X86"
        assert Architecture.X86_64.name == "X86_64"
        assert Architecture.ARM.name == "ARM"
        assert Architecture.ARM64.name == "ARM64"
        assert Architecture.MIPS.name == "MIPS"
        assert Architecture.RISCV64.name == "RISCV64"
    
    def test_architecture_count(self):
        """Test we have expected architectures."""
        assert len(Architecture) >= 10


class TestEndianness:
    """Tests for Endianness enum."""
    
    def test_endianness_values(self):
        """Test endianness values."""
        assert Endianness.LITTLE.name == "LITTLE"
        assert Endianness.BIG.name == "BIG"


class TestComparisonType:
    """Tests for ComparisonType enum."""
    
    def test_comparison_type_values(self):
        """Test comparison type values."""
        assert ComparisonType.EXACT.name == "EXACT"
        assert ComparisonType.SEMANTIC.name == "SEMANTIC"
        assert ComparisonType.BEHAVIORAL.name == "BEHAVIORAL"


class TestMatchConfidence:
    """Tests for MatchConfidence enum."""
    
    def test_confidence_ordering(self):
        """Test confidence ordering."""
        assert MatchConfidence.NONE < MatchConfidence.LOW
        assert MatchConfidence.LOW < MatchConfidence.MEDIUM
        assert MatchConfidence.MEDIUM < MatchConfidence.HIGH
        assert MatchConfidence.HIGH < MatchConfidence.EXACT


class TestDifferenceType:
    """Tests for DifferenceType enum."""
    
    def test_difference_type_values(self):
        """Test difference type values."""
        assert DifferenceType.INSTRUCTION.name == "INSTRUCTION"
        assert DifferenceType.REGISTER.name == "REGISTER"
        assert DifferenceType.MEMORY.name == "MEMORY"


# =============================================================================
# Data Class Tests
# =============================================================================

class TestArchInfo:
    """Tests for ArchInfo dataclass."""
    
    def test_create_arch_info(self):
        """Test creating architecture info."""
        info = ArchInfo(
            arch=Architecture.X86,
            endianness=Endianness.LITTLE,
            pointer_size=4,
            min_instruction_size=1,
            max_instruction_size=15,
            register_count=8,
        )
        assert info.pointer_size == 4
        assert info.is_64bit is False
    
    def test_64bit_detection(self):
        """Test 64-bit detection."""
        info = ArchInfo(
            arch=Architecture.X86_64,
            endianness=Endianness.LITTLE,
            pointer_size=8,
            min_instruction_size=1,
            max_instruction_size=15,
            register_count=16,
        )
        assert info.is_64bit is True
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        info = ARCH_INFO[Architecture.X86]
        d = info.to_dict()
        assert d['arch'] == 'X86'
        assert d['pointer_size'] == 4


class TestRegisterMapping:
    """Tests for RegisterMapping dataclass."""
    
    def test_create_mapping(self):
        """Test creating register mapping."""
        mapping = RegisterMapping(
            source_arch=Architecture.X86,
            target_arch=Architecture.X86_64,
        )
        assert mapping.source_arch == Architecture.X86
    
    def test_add_and_get_mapping(self):
        """Test adding and getting mappings."""
        mapping = RegisterMapping(
            source_arch=Architecture.X86,
            target_arch=Architecture.X86_64,
        )
        mapping.add_mapping('eax', 'rax')
        
        assert mapping.get_equivalent('eax') == 'rax'
        assert mapping.get_equivalent('EAX') == 'rax'  # Case insensitive
        assert mapping.get_equivalent('ebx') is None


class TestInstructionMapping:
    """Tests for InstructionMapping dataclass."""
    
    def test_create_mapping(self):
        """Test creating instruction mapping."""
        mapping = InstructionMapping(
            source_arch=Architecture.X86_64,
            target_arch=Architecture.ARM64,
            source_mnemonic='mov',
            target_mnemonic='mov',
            confidence=MatchConfidence.HIGH,
        )
        assert mapping.source_mnemonic == 'mov'
    
    def test_str_representation(self):
        """Test string representation."""
        mapping = InstructionMapping(
            source_arch=Architecture.X86_64,
            target_arch=Architecture.ARM64,
            source_mnemonic='jmp',
            target_mnemonic='b',
            confidence=MatchConfidence.HIGH,
        )
        s = str(mapping)
        assert 'jmp' in s
        assert 'HIGH' in s


class TestMemoryLayoutDifference:
    """Tests for MemoryLayoutDifference dataclass."""
    
    def test_create_difference(self):
        """Test creating layout difference."""
        diff = MemoryLayoutDifference(
            name='long',
            source_size=4,
            source_alignment=4,
            target_size=8,
            target_alignment=8,
        )
        assert diff.size_diff == 4
        assert diff.alignment_diff == 4
    
    def test_no_difference(self):
        """Test no difference case."""
        diff = MemoryLayoutDifference(
            name='int',
            source_size=4,
            source_alignment=4,
            target_size=4,
            target_alignment=4,
        )
        assert diff.size_diff == 0


class TestFunctionSignature:
    """Tests for FunctionSignature dataclass."""
    
    def test_create_signature(self):
        """Test creating function signature."""
        sig = FunctionSignature(
            name='main',
            address=0x401000,
            arch=Architecture.X86_64,
            num_args=2,
            return_size=4,
            calling_convention='cdecl',
        )
        assert sig.name == 'main'
        assert sig.num_args == 2
    
    def test_to_dict(self):
        """Test to_dict conversion."""
        sig = FunctionSignature(
            name='main',
            address=0x401000,
            arch=Architecture.X86_64,
            num_args=2,
            return_size=4,
            calling_convention='cdecl',
        )
        d = sig.to_dict()
        assert d['name'] == 'main'
        assert d['arch'] == 'X86_64'


class TestFunctionMatch:
    """Tests for FunctionMatch dataclass."""
    
    def test_create_match(self):
        """Test creating function match."""
        src = FunctionSignature(
            name='main', address=0x1000, arch=Architecture.X86_64,
            num_args=2, return_size=4, calling_convention='cdecl',
        )
        tgt = FunctionSignature(
            name='main', address=0x2000, arch=Architecture.ARM64,
            num_args=2, return_size=4, calling_convention='aapcs64',
        )
        match = FunctionMatch(
            source=src,
            target=tgt,
            confidence=MatchConfidence.HIGH,
            similarity=0.85,
        )
        assert match.similarity == 0.85
    
    def test_str_representation(self):
        """Test string representation."""
        src = FunctionSignature(
            name='func1', address=0x1000, arch=Architecture.X86_64,
            num_args=1, return_size=4, calling_convention='cdecl',
        )
        tgt = FunctionSignature(
            name='func2', address=0x2000, arch=Architecture.ARM64,
            num_args=1, return_size=4, calling_convention='aapcs64',
        )
        match = FunctionMatch(
            source=src,
            target=tgt,
            confidence=MatchConfidence.MEDIUM,
            similarity=0.75,
        )
        s = str(match)
        assert 'func1' in s
        assert 'MEDIUM' in s


class TestExecutionTrace:
    """Tests for ExecutionTrace dataclass."""
    
    def test_create_trace(self):
        """Test creating execution trace."""
        trace = ExecutionTrace(arch=Architecture.X86_64)
        assert trace.instruction_count == 0
    
    def test_add_entries(self):
        """Test adding trace entries."""
        trace = ExecutionTrace(arch=Architecture.X86_64)
        trace.add_entry(
            address=0x1000,
            instruction='mov rax, rbx',
            registers={'rax': 0, 'rbx': 1},
            memory_ops=[],
        )
        trace.add_entry(
            address=0x1003,
            instruction='add rax, 1',
            registers={'rax': 1},
            memory_ops=[],
        )
        assert trace.instruction_count == 2
    
    def test_get_instructions(self):
        """Test getting instructions."""
        trace = ExecutionTrace(arch=Architecture.X86_64)
        trace.add_entry(0x1000, 'nop', {}, [])
        trace.add_entry(0x1001, 'ret', {}, [])
        
        instructions = trace.get_instructions()
        assert instructions == ['nop', 'ret']


class TestTraceComparison:
    """Tests for TraceComparison dataclass."""
    
    def test_create_comparison(self):
        """Test creating trace comparison."""
        src = ExecutionTrace(arch=Architecture.X86_64)
        tgt = ExecutionTrace(arch=Architecture.ARM64)
        
        comparison = TraceComparison(
            source_trace=src,
            target_trace=tgt,
            matched_entries=8,
            unmatched_entries=2,
            divergence_points=[5],
            similarity=0.8,
        )
        assert comparison.matched_entries == 8
    
    def test_is_equivalent(self):
        """Test equivalence check."""
        src = ExecutionTrace(arch=Architecture.X86_64)
        tgt = ExecutionTrace(arch=Architecture.ARM64)
        
        # High similarity
        comp1 = TraceComparison(src, tgt, 95, 5, [], 0.95)
        assert comp1.is_equivalent is True
        
        # Low similarity
        comp2 = TraceComparison(src, tgt, 50, 50, [], 0.5)
        assert comp2.is_equivalent is False


class TestArchComparisonResult:
    """Tests for ArchComparisonResult dataclass."""
    
    def test_create_result(self):
        """Test creating comparison result."""
        result = ArchComparisonResult(
            source_arch=Architecture.X86_64,
            target_arch=Architecture.ARM64,
            comparison_type=ComparisonType.SEMANTIC,
            overall_similarity=0.75,
        )
        assert result.overall_similarity == 0.75
    
    def test_str_representation(self):
        """Test string representation."""
        result = ArchComparisonResult(
            source_arch=Architecture.X86_64,
            target_arch=Architecture.ARM64,
            comparison_type=ComparisonType.SEMANTIC,
            overall_similarity=0.8,
        )
        s = str(result)
        assert 'X86_64' in s
        assert 'ARM64' in s
        assert '80' in s  # 80%


# =============================================================================
# Register Table Tests
# =============================================================================

class TestRegisterEquivalenceTable:
    """Tests for RegisterEquivalenceTable class."""
    
    def test_create_table(self):
        """Test creating table."""
        table = RegisterEquivalenceTable()
        assert table is not None
    
    def test_default_mappings(self):
        """Test default mappings exist."""
        table = RegisterEquivalenceTable()
        
        # x86 to x86_64
        assert table.get_equivalent(Architecture.X86, Architecture.X86_64, 'eax') == 'rax'
        assert table.get_equivalent(Architecture.X86, Architecture.X86_64, 'esp') == 'rsp'
    
    def test_add_custom_mapping(self):
        """Test adding custom mapping."""
        table = RegisterEquivalenceTable()
        
        custom = RegisterMapping(
            source_arch=Architecture.MIPS,
            target_arch=Architecture.RISCV64,
        )
        custom.add_mapping('$a0', 'a0')
        table.add_mapping(custom)
        
        assert table.get_equivalent(Architecture.MIPS, Architecture.RISCV64, '$a0') == 'a0'
    
    def test_unknown_mapping(self):
        """Test unknown mapping."""
        table = RegisterEquivalenceTable()
        assert table.get_equivalent(Architecture.SPARC, Architecture.X86, 'g0') is None


# =============================================================================
# Instruction Table Tests
# =============================================================================

class TestInstructionEquivalenceTable:
    """Tests for InstructionEquivalenceTable class."""
    
    def test_create_table(self):
        """Test creating table."""
        table = InstructionEquivalenceTable()
        assert table is not None
    
    def test_default_mappings(self):
        """Test default mappings exist."""
        table = InstructionEquivalenceTable()
        
        mappings = table.get_mappings(Architecture.X86_64, Architecture.ARM64, 'mov')
        assert len(mappings) > 0
        assert mappings[0].target_mnemonic == 'mov'
    
    def test_best_mapping(self):
        """Test getting best mapping."""
        table = InstructionEquivalenceTable()
        
        mapping = table.get_best_mapping(Architecture.X86_64, Architecture.ARM64, 'jmp')
        assert mapping is not None
        assert mapping.target_mnemonic == 'b'
    
    def test_unknown_instruction(self):
        """Test unknown instruction."""
        table = InstructionEquivalenceTable()
        
        mappings = table.get_mappings(Architecture.X86_64, Architecture.ARM64, 'unknown_inst')
        assert len(mappings) == 0


# =============================================================================
# Function Comparator Tests
# =============================================================================

class TestFunctionComparator:
    """Tests for FunctionComparator class."""
    
    def test_create_comparator(self):
        """Test creating comparator."""
        comp = FunctionComparator()
        assert comp is not None
    
    def test_compare_identical(self):
        """Test comparing identical functions."""
        comp = FunctionComparator()
        
        src = FunctionSignature(
            name='main', address=0x1000, arch=Architecture.X86_64,
            num_args=2, return_size=4, calling_convention='cdecl',
            stack_usage=64,
        )
        tgt = FunctionSignature(
            name='main', address=0x2000, arch=Architecture.X86_64,
            num_args=2, return_size=4, calling_convention='cdecl',
            stack_usage=64,
        )
        
        match = comp.compare(src, tgt)
        assert match.confidence >= MatchConfidence.HIGH
        assert match.similarity >= 0.9
    
    def test_compare_different(self):
        """Test comparing different functions."""
        comp = FunctionComparator()
        
        src = FunctionSignature(
            name='func1', address=0x1000, arch=Architecture.X86_64,
            num_args=5, return_size=8, calling_convention='cdecl',
            stack_usage=128,
        )
        tgt = FunctionSignature(
            name='func2', address=0x2000, arch=Architecture.ARM64,
            num_args=1, return_size=4, calling_convention='aapcs64',
            stack_usage=16,
        )
        
        match = comp.compare(src, tgt)
        assert match.similarity < 0.9
    
    def test_find_matches(self):
        """Test finding matches between function sets."""
        comp = FunctionComparator()
        
        source = [
            FunctionSignature('main', 0x1000, Architecture.X86_64, 2, 4, 'cdecl'),
            FunctionSignature('helper', 0x2000, Architecture.X86_64, 1, 4, 'cdecl'),
        ]
        target = [
            FunctionSignature('main', 0x3000, Architecture.ARM64, 2, 4, 'aapcs64'),
            FunctionSignature('other', 0x4000, Architecture.ARM64, 3, 8, 'aapcs64'),
        ]
        
        matches = comp.find_matches(source, target, threshold=0.5)
        assert len(matches) >= 1


# =============================================================================
# Trace Comparator Tests
# =============================================================================

class TestTraceComparator:
    """Tests for TraceComparator class."""
    
    def test_create_comparator(self):
        """Test creating comparator."""
        comp = TraceComparator()
        assert comp is not None
    
    def test_compare_empty_traces(self):
        """Test comparing empty traces."""
        comp = TraceComparator()
        
        src = ExecutionTrace(arch=Architecture.X86_64)
        tgt = ExecutionTrace(arch=Architecture.ARM64)
        
        result = comp.compare(src, tgt)
        assert result.similarity == 1.0  # Both empty
    
    def test_compare_similar_traces(self):
        """Test comparing similar traces."""
        comp = TraceComparator()
        
        src = ExecutionTrace(arch=Architecture.X86_64)
        src.add_entry(0x1000, 'mov rax, rbx', {}, [])
        src.add_entry(0x1003, 'add rax, 1', {}, [])
        src.add_entry(0x1006, 'ret', {}, [])
        
        tgt = ExecutionTrace(arch=Architecture.ARM64)
        tgt.add_entry(0x2000, 'mov x0, x1', {}, [])
        tgt.add_entry(0x2004, 'add x0, x0, #1', {}, [])
        tgt.add_entry(0x2008, 'ret', {}, [])
        
        result = comp.compare(src, tgt)
        assert result.matched_entries > 0


# =============================================================================
# Layout Comparator Tests
# =============================================================================

class TestLayoutComparator:
    """Tests for LayoutComparator class."""
    
    def test_create_comparator(self):
        """Test creating comparator."""
        comp = LayoutComparator()
        assert comp is not None
    
    def test_compare_same_arch(self):
        """Test comparing same architecture."""
        comp = LayoutComparator()
        
        diffs = comp.compare_all_types(Architecture.X86_64, Architecture.X86_64)
        assert len(diffs) == 0  # No differences
    
    def test_compare_32_64(self):
        """Test comparing 32 vs 64 bit."""
        comp = LayoutComparator()
        
        diffs = comp.compare_all_types(Architecture.X86, Architecture.X86_64)
        
        # Should find differences in pointer and long sizes
        assert len(diffs) > 0
        
        type_names = [d.name for d in diffs]
        assert 'pointer' in type_names or 'long' in type_names
    
    def test_get_type_size(self):
        """Test getting type sizes."""
        comp = LayoutComparator()
        
        assert comp.get_type_size('int', Architecture.X86) == 4
        assert comp.get_type_size('pointer', Architecture.X86) == 4
        assert comp.get_type_size('pointer', Architecture.X86_64) == 8


# =============================================================================
# Multi-Arch Comparator Tests
# =============================================================================

class TestMultiArchComparator:
    """Tests for MultiArchComparator class."""
    
    def test_create_comparator(self):
        """Test creating comparator."""
        comp = MultiArchComparator()
        assert comp is not None
    
    def test_get_arch_info(self):
        """Test getting architecture info."""
        comp = MultiArchComparator()
        
        info = comp.get_arch_info(Architecture.X86_64)
        assert info is not None
        assert info.pointer_size == 8
    
    def test_get_supported_architectures(self):
        """Test getting supported architectures."""
        comp = MultiArchComparator()
        
        archs = comp.get_supported_architectures()
        assert len(archs) > 5
        assert Architecture.X86_64 in archs
        assert Architecture.ARM64 in archs
    
    def test_full_comparison(self):
        """Test full comparison."""
        comp = MultiArchComparator()
        
        result = comp.full_comparison(
            Architecture.X86_64,
            Architecture.ARM64,
        )
        
        assert result.source_arch == Architecture.X86_64
        assert result.target_arch == Architecture.ARM64
        assert result.summary != ""
    
    def test_full_comparison_with_functions(self):
        """Test full comparison with functions."""
        comp = MultiArchComparator()
        
        source_funcs = [
            FunctionSignature('main', 0x1000, Architecture.X86_64, 2, 4, 'cdecl'),
        ]
        target_funcs = [
            FunctionSignature('main', 0x2000, Architecture.ARM64, 2, 4, 'aapcs64'),
        ]
        
        result = comp.full_comparison(
            Architecture.X86_64,
            Architecture.ARM64,
            source_funcs=source_funcs,
            target_funcs=target_funcs,
        )
        
        assert len(result.function_matches) >= 1
    
    def test_get_register_equivalent(self):
        """Test getting register equivalent."""
        comp = MultiArchComparator()
        
        equiv = comp.get_register_equivalent(
            Architecture.X86, Architecture.X86_64, 'eax'
        )
        assert equiv == 'rax'
    
    def test_get_instruction_mapping(self):
        """Test getting instruction mapping."""
        comp = MultiArchComparator()
        
        mapping = comp.get_instruction_mapping(
            Architecture.X86_64, Architecture.ARM64, 'jmp'
        )
        assert mapping is not None
        assert mapping.target_mnemonic == 'b'


# =============================================================================
# Binary Comparator Tests
# =============================================================================

class TestBinaryComparator:
    """Tests for BinaryComparator class."""
    
    def test_create_comparator(self):
        """Test creating comparator."""
        comp = BinaryComparator()
        assert comp is not None
    
    def test_detect_elf_x86_64(self):
        """Test detecting ELF x86_64."""
        comp = BinaryComparator()
        
        # Minimal ELF header for x86_64
        elf_header = b'\x7fELF'  # Magic
        elf_header += b'\x02'    # 64-bit
        elf_header += b'\x01'    # Little endian
        elf_header += b'\x01'    # ELF version
        elf_header += b'\x00' * 9  # Padding
        elf_header += struct.pack('<H', 2)  # ET_EXEC
        elf_header += struct.pack('<H', 62)  # e_machine = EM_X86_64
        
        arch = comp.detect_architecture(elf_header)
        assert arch == Architecture.X86_64
    
    def test_detect_elf_arm64(self):
        """Test detecting ELF ARM64."""
        comp = BinaryComparator()
        
        elf_header = b'\x7fELF'
        elf_header += b'\x02'
        elf_header += b'\x01'
        elf_header += b'\x01'
        elf_header += b'\x00' * 9
        elf_header += struct.pack('<H', 2)
        elf_header += struct.pack('<H', 183)  # e_machine = EM_AARCH64
        
        arch = comp.detect_architecture(elf_header)
        assert arch == Architecture.ARM64
    
    def test_compare_binaries(self):
        """Test comparing binaries."""
        comp = BinaryComparator()
        
        # Create mock binaries
        src = b'\x7fELF' + b'\x02\x01\x01' + b'\x00' * 9 + struct.pack('<HH', 2, 62)
        src += b'\x00' * 100
        
        tgt = b'\x7fELF' + b'\x02\x01\x01' + b'\x00' * 9 + struct.pack('<HH', 2, 183)
        tgt += b'\x00' * 100
        
        result = comp.compare_binaries(src, tgt)
        assert result.source_arch == Architecture.X86_64
        assert result.target_arch == Architecture.ARM64


# =============================================================================
# Cross-Arch Executor Tests
# =============================================================================

class TestCrossArchExecutor:
    """Tests for CrossArchExecutor class."""
    
    def test_create_executor(self):
        """Test creating executor."""
        executor = CrossArchExecutor()
        assert executor is not None
    
    def test_record_and_get_traces(self):
        """Test recording and getting traces."""
        executor = CrossArchExecutor()
        
        trace = ExecutionTrace(arch=Architecture.X86_64)
        trace.add_entry(0x1000, 'nop', {}, [])
        
        executor.record_trace(Architecture.X86_64, trace)
        
        traces = executor.get_traces(Architecture.X86_64)
        assert len(traces) == 1
    
    def test_compare_executions(self):
        """Test comparing executions."""
        executor = CrossArchExecutor()
        
        src_trace = ExecutionTrace(arch=Architecture.X86_64)
        src_trace.add_entry(0x1000, 'nop', {}, [])
        executor.record_trace(Architecture.X86_64, src_trace)
        
        tgt_trace = ExecutionTrace(arch=Architecture.ARM64)
        tgt_trace.add_entry(0x2000, 'nop', {}, [])
        executor.record_trace(Architecture.ARM64, tgt_trace)
        
        comparison = executor.compare_executions(Architecture.X86_64, Architecture.ARM64)
        assert comparison is not None
    
    def test_clear_traces(self):
        """Test clearing traces."""
        executor = CrossArchExecutor()
        
        trace = ExecutionTrace(arch=Architecture.X86_64)
        executor.record_trace(Architecture.X86_64, trace)
        
        executor.clear_traces(Architecture.X86_64)
        
        traces = executor.get_traces(Architecture.X86_64)
        assert len(traces) == 0


# =============================================================================
# Constant Tests
# =============================================================================

class TestARCH_INFO:
    """Tests for ARCH_INFO constant."""
    
    def test_all_archs_have_info(self):
        """Test all expected architectures have info."""
        expected_archs = [
            Architecture.X86,
            Architecture.X86_64,
            Architecture.ARM,
            Architecture.ARM64,
            Architecture.MIPS,
            Architecture.RISCV64,
        ]
        
        for arch in expected_archs:
            assert arch in ARCH_INFO
    
    def test_info_consistency(self):
        """Test info is consistent."""
        for arch, info in ARCH_INFO.items():
            assert info.arch == arch
            assert info.pointer_size in [4, 8]
            assert info.register_count > 0


# =============================================================================
# Helper Function Tests
# =============================================================================

class TestHelperFunctions:
    """Tests for helper functions."""
    
    def test_create_arch_comparator(self):
        """Test create_arch_comparator."""
        comp = create_arch_comparator()
        assert isinstance(comp, MultiArchComparator)
    
    def test_create_binary_comparator(self):
        """Test create_binary_comparator."""
        comp = create_binary_comparator()
        assert isinstance(comp, BinaryComparator)
    
    def test_get_arch_info(self):
        """Test get_arch_info helper."""
        info = get_arch_info(Architecture.X86_64)
        assert info is not None
        assert info.is_64bit is True
    
    def test_compare_functions_helper(self):
        """Test compare_functions helper."""
        src = FunctionSignature('test', 0x1000, Architecture.X86_64, 1, 4, 'cdecl')
        tgt = FunctionSignature('test', 0x2000, Architecture.ARM64, 1, 4, 'aapcs64')
        
        match = compare_functions(src, tgt)
        assert match.similarity > 0
    
    def test_compare_traces_helper(self):
        """Test compare_traces helper."""
        src = ExecutionTrace(arch=Architecture.X86_64)
        tgt = ExecutionTrace(arch=Architecture.ARM64)
        
        result = compare_traces(src, tgt)
        assert result is not None
    
    def test_quick_compare(self):
        """Test quick_compare helper."""
        result = quick_compare(Architecture.X86_64, Architecture.ARM64)
        assert result.source_arch == Architecture.X86_64
        assert result.target_arch == Architecture.ARM64


# =============================================================================
# Integration Tests
# =============================================================================

class TestMultiArchIntegration:
    """Integration tests for multi-arch comparison."""
    
    def test_full_workflow(self):
        """Test full comparison workflow."""
        # Create comparator
        comp = create_arch_comparator()
        
        # Create source functions (x86_64)
        source_funcs = [
            FunctionSignature('main', 0x401000, Architecture.X86_64, 2, 4, 'cdecl', 32),
            FunctionSignature('init', 0x401100, Architecture.X86_64, 0, 4, 'cdecl', 16),
            FunctionSignature('cleanup', 0x401200, Architecture.X86_64, 1, 0, 'cdecl', 8),
        ]
        
        # Create target functions (ARM64)
        target_funcs = [
            FunctionSignature('main', 0x10000, Architecture.ARM64, 2, 4, 'aapcs64', 64),
            FunctionSignature('init', 0x10100, Architecture.ARM64, 0, 4, 'aapcs64', 32),
            FunctionSignature('exit', 0x10200, Architecture.ARM64, 0, 0, 'aapcs64', 0),
        ]
        
        # Create traces
        src_trace = ExecutionTrace(arch=Architecture.X86_64)
        src_trace.add_entry(0x401000, 'mov rax, rdi', {}, [])
        src_trace.add_entry(0x401003, 'add rax, rsi', {}, [])
        src_trace.add_entry(0x401006, 'ret', {}, [])
        
        tgt_trace = ExecutionTrace(arch=Architecture.ARM64)
        tgt_trace.add_entry(0x10000, 'mov x0, x0', {}, [])
        tgt_trace.add_entry(0x10004, 'add x0, x0, x1', {}, [])
        tgt_trace.add_entry(0x10008, 'ret', {}, [])
        
        # Full comparison
        result = comp.full_comparison(
            Architecture.X86_64,
            Architecture.ARM64,
            source_funcs=source_funcs,
            target_funcs=target_funcs,
            source_trace=src_trace,
            target_trace=tgt_trace,
        )
        
        # Verify results
        assert result.source_arch == Architecture.X86_64
        assert result.target_arch == Architecture.ARM64
        assert len(result.function_matches) >= 2
        # Note: x86_64 and ARM64 are both 64-bit, so layout differences may be 0
        assert result.overall_similarity > 0
        assert result.summary != ""
    
    def test_register_mapping_chain(self):
        """Test register mapping across architectures."""
        comp = create_arch_comparator()
        
        # x86 eax -> x86_64 rax
        equiv1 = comp.get_register_equivalent(Architecture.X86, Architecture.X86_64, 'eax')
        assert equiv1 == 'rax'
        
        # x86_64 rdi -> ARM64 x0 (argument registers)
        equiv2 = comp.get_register_equivalent(Architecture.X86_64, Architecture.ARM64, 'rdi')
        assert equiv2 == 'x0'
    
    def test_instruction_mapping_completeness(self):
        """Test instruction mappings are comprehensive."""
        comp = create_arch_comparator()
        
        # Common instructions should map
        common_instructions = ['mov', 'add', 'sub', 'jmp', 'ret', 'nop']
        
        for inst in common_instructions:
            mapping = comp.get_instruction_mapping(
                Architecture.X86_64, Architecture.ARM64, inst
            )
            assert mapping is not None, f"Missing mapping for {inst}"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
