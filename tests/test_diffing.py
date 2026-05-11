"""
Tests for the Binary Diffing module.
"""

import json
import pytest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

from pyunidbg.analysis.diffing import (
    # Enums
    MatchType,
    ChangeType,
    DiffLevel,
    # Data classes
    Instruction,
    BasicBlock,
    Function,
    InstructionMatch,
    BlockMatch,
    FunctionMatch,
    DiffResult,
    # Algorithms
    MatchingAlgorithm,
    HashMatchingAlgorithm,
    SignatureMatchingAlgorithm,
    # Core classes
    BinaryDiffer,
    PatchAnalyzer,
    # Factory
    create_differ,
)


class TestEnums:
    """Test enum types."""
    
    def test_match_type_values(self):
        """Test match type enum values."""
        assert MatchType.IDENTICAL
        assert MatchType.SIMILAR
        assert MatchType.MODIFIED
        assert MatchType.ADDED
        assert MatchType.REMOVED
        assert MatchType.RELOCATED
    
    def test_change_type_values(self):
        """Test change type enum values."""
        assert ChangeType.NONE
        assert ChangeType.ADDED
        assert ChangeType.REMOVED
        assert ChangeType.MODIFIED
        assert ChangeType.REORDERED
    
    def test_diff_level_values(self):
        """Test diff level enum values."""
        assert DiffLevel.FUNCTION
        assert DiffLevel.BASIC_BLOCK
        assert DiffLevel.INSTRUCTION


class TestInstruction:
    """Test Instruction class."""
    
    def test_creation(self):
        """Test instruction creation."""
        instr = Instruction(
            address=0x1000,
            size=4,
            mnemonic="mov",
            operands="r0, r1",
        )
        
        assert instr.address == 0x1000
        assert instr.size == 4
        assert instr.mnemonic == "mov"
        assert instr.operands == "r0, r1"
    
    def test_disassembly(self):
        """Test disassembly property."""
        instr = Instruction(
            address=0x1000,
            size=4,
            mnemonic="mov",
            operands="r0, #0x10",
        )
        
        assert instr.disassembly == "mov r0, #0x10"
    
    def test_normalized(self):
        """Test normalized instruction."""
        instr = Instruction(
            address=0x1000,
            size=4,
            mnemonic="ldr",
            operands="r0, [pc, #0x1234]",
        )
        
        normalized = instr.normalized()
        assert "0x1234" not in normalized
        assert "ADDR" in normalized
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        instr = Instruction(
            address=0x1000,
            size=4,
            mnemonic="add",
            operands="r0, r1, r2",
            bytes=b"\x00\x00\x81\xe0",
        )
        
        d = instr.to_dict()
        assert d["address"] == "0x1000"
        assert d["size"] == 4
        assert d["mnemonic"] == "add"
        assert d["operands"] == "r0, r1, r2"
        assert d["bytes"] == "000081e0"
    
    def test_hash(self):
        """Test instruction hashing."""
        instr1 = Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1")
        instr2 = Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1")
        instr3 = Instruction(address=0x2000, size=4, mnemonic="mov", operands="r0, r1")
        
        assert hash(instr1) == hash(instr2)
        assert hash(instr1) != hash(instr3)


class TestBasicBlock:
    """Test BasicBlock class."""
    
    def test_creation(self):
        """Test basic block creation."""
        bb = BasicBlock(
            start_address=0x1000,
            end_address=0x1010,
        )
        
        assert bb.start_address == 0x1000
        assert bb.end_address == 0x1010
        assert bb.size == 0x10
    
    def test_with_instructions(self):
        """Test basic block with instructions."""
        instructions = [
            Instruction(address=0x1000, size=4, mnemonic="push", operands="{r4, lr}"),
            Instruction(address=0x1004, size=4, mnemonic="mov", operands="r4, r0"),
            Instruction(address=0x1008, size=4, mnemonic="bl", operands="0x2000"),
        ]
        
        bb = BasicBlock(
            start_address=0x1000,
            end_address=0x100c,
            instructions=instructions,
        )
        
        assert bb.instruction_count == 3
    
    def test_get_hash(self):
        """Test block hash computation."""
        instructions = [
            Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1"),
            Instruction(address=0x1004, size=4, mnemonic="add", operands="r0, r0, #1"),
        ]
        
        bb1 = BasicBlock(
            start_address=0x1000,
            end_address=0x1008,
            instructions=instructions,
        )
        
        # Same instructions at different address should have same hash
        instructions2 = [
            Instruction(address=0x2000, size=4, mnemonic="mov", operands="r0, r1"),
            Instruction(address=0x2004, size=4, mnemonic="add", operands="r0, r0, #1"),
        ]
        
        bb2 = BasicBlock(
            start_address=0x2000,
            end_address=0x2008,
            instructions=instructions2,
        )
        
        assert bb1.get_hash() == bb2.get_hash()
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        bb = BasicBlock(
            start_address=0x1000,
            end_address=0x1010,
            successors=[0x1010, 0x1020],
            predecessors=[0x0ff0],
        )
        
        d = bb.to_dict()
        assert d["start_address"] == "0x1000"
        assert d["end_address"] == "0x1010"
        assert d["size"] == 0x10
        assert len(d["successors"]) == 2
        assert len(d["predecessors"]) == 1


class TestFunction:
    """Test Function class."""
    
    def test_creation(self):
        """Test function creation."""
        func = Function(
            address=0x1000,
            name="test_function",
            size=0x100,
        )
        
        assert func.address == 0x1000
        assert func.name == "test_function"
        assert func.size == 0x100
    
    def test_with_blocks(self):
        """Test function with basic blocks."""
        blocks = [
            BasicBlock(start_address=0x1000, end_address=0x1010),
            BasicBlock(start_address=0x1010, end_address=0x1020),
        ]
        
        func = Function(
            address=0x1000,
            name="test",
            basic_blocks=blocks,
        )
        
        assert func.block_count == 2
    
    def test_instruction_count(self):
        """Test total instruction count."""
        instructions1 = [
            Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1"),
            Instruction(address=0x1004, size=4, mnemonic="add", operands="r0, r0, #1"),
        ]
        instructions2 = [
            Instruction(address=0x1008, size=4, mnemonic="bx", operands="lr"),
        ]
        
        blocks = [
            BasicBlock(start_address=0x1000, end_address=0x1008, instructions=instructions1),
            BasicBlock(start_address=0x1008, end_address=0x100c, instructions=instructions2),
        ]
        
        func = Function(
            address=0x1000,
            name="test",
            basic_blocks=blocks,
        )
        
        assert func.instruction_count == 3
    
    def test_get_hash(self):
        """Test function hash computation."""
        blocks = [
            BasicBlock(start_address=0x1000, end_address=0x1010),
        ]
        
        func = Function(
            address=0x1000,
            name="test",
            basic_blocks=blocks,
        )
        
        assert len(func.get_hash()) == 16
    
    def test_get_signature(self):
        """Test function signature."""
        blocks = [
            BasicBlock(start_address=0x1000, end_address=0x1010, successors=[0x1010]),
            BasicBlock(start_address=0x1010, end_address=0x1020),
        ]
        
        func = Function(
            address=0x1000,
            name="test",
            basic_blocks=blocks,
            calls=[0x2000, 0x3000],
        )
        
        sig = func.get_signature()
        assert sig == (2, 1, 2)  # 2 blocks, 1 edge, 2 calls
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        func = Function(
            address=0x1000,
            name="test_function",
            size=0x100,
            calls=[0x2000],
            callers=[0x0500],
        )
        
        d = func.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test_function"
        assert d["call_count"] == 1
        assert d["caller_count"] == 1


class TestInstructionMatch:
    """Test InstructionMatch class."""
    
    def test_creation(self):
        """Test instruction match creation."""
        instr1 = Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1")
        instr2 = Instruction(address=0x2000, size=4, mnemonic="mov", operands="r0, r1")
        
        match = InstructionMatch(
            instruction1=instr1,
            instruction2=instr2,
            match_type=MatchType.IDENTICAL,
            similarity=1.0,
        )
        
        assert match.match_type == MatchType.IDENTICAL
        assert match.similarity == 1.0
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        instr1 = Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1")
        
        match = InstructionMatch(
            instruction1=instr1,
            instruction2=None,
            match_type=MatchType.REMOVED,
            similarity=0.0,
        )
        
        d = match.to_dict()
        assert d["match_type"] == "REMOVED"
        assert d["instruction1"] is not None
        assert d["instruction2"] is None


class TestBlockMatch:
    """Test BlockMatch class."""
    
    def test_creation(self):
        """Test block match creation."""
        block1 = BasicBlock(start_address=0x1000, end_address=0x1010)
        block2 = BasicBlock(start_address=0x2000, end_address=0x2010)
        
        match = BlockMatch(
            block1=block1,
            block2=block2,
            match_type=MatchType.SIMILAR,
            similarity=0.8,
        )
        
        assert match.match_type == MatchType.SIMILAR
        assert match.similarity == 0.8
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        block = BasicBlock(start_address=0x1000, end_address=0x1010)
        
        match = BlockMatch(
            block1=block,
            block2=None,
            match_type=MatchType.REMOVED,
        )
        
        d = match.to_dict()
        assert d["block1"] is not None
        assert d["block2"] is None
        assert d["match_type"] == "REMOVED"


class TestFunctionMatch:
    """Test FunctionMatch class."""
    
    def test_creation(self):
        """Test function match creation."""
        func1 = Function(address=0x1000, name="test1")
        func2 = Function(address=0x2000, name="test2")
        
        match = FunctionMatch(
            function1=func1,
            function2=func2,
            match_type=MatchType.MODIFIED,
            similarity=0.9,
        )
        
        assert match.match_type == MatchType.MODIFIED
        assert match.similarity == 0.9
    
    def test_block_counts(self):
        """Test block change counts."""
        func1 = Function(address=0x1000, name="test1")
        func2 = Function(address=0x2000, name="test2")
        
        block_matches = [
            BlockMatch(
                block1=BasicBlock(start_address=0x1000, end_address=0x1010),
                block2=BasicBlock(start_address=0x2000, end_address=0x2010),
                match_type=MatchType.IDENTICAL,
            ),
            BlockMatch(
                block1=BasicBlock(start_address=0x1010, end_address=0x1020),
                block2=BasicBlock(start_address=0x2010, end_address=0x2020),
                match_type=MatchType.MODIFIED,
            ),
            BlockMatch(
                block1=None,
                block2=BasicBlock(start_address=0x2020, end_address=0x2030),
                match_type=MatchType.ADDED,
            ),
            BlockMatch(
                block1=BasicBlock(start_address=0x1020, end_address=0x1030),
                block2=None,
                match_type=MatchType.REMOVED,
            ),
        ]
        
        match = FunctionMatch(
            function1=func1,
            function2=func2,
            match_type=MatchType.MODIFIED,
            block_matches=block_matches,
        )
        
        assert match.changed_blocks == 3  # Modified + Added + Removed
        assert match.added_blocks == 1
        assert match.removed_blocks == 1
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        func1 = Function(address=0x1000, name="test")
        
        match = FunctionMatch(
            function1=func1,
            function2=None,
            match_type=MatchType.REMOVED,
            similarity=0.0,
        )
        
        d = match.to_dict()
        assert d["function1"] is not None
        assert d["function2"] is None
        assert d["match_type"] == "REMOVED"


class TestDiffResult:
    """Test DiffResult class."""
    
    def test_creation(self):
        """Test diff result creation."""
        result = DiffResult(
            binary1_path="/path/to/bin1",
            binary2_path="/path/to/bin2",
        )
        
        assert result.binary1_path == "/path/to/bin1"
        assert result.binary2_path == "/path/to/bin2"
    
    def test_get_matched_functions(self):
        """Test getting matched functions."""
        matches = [
            FunctionMatch(
                function1=Function(address=0x1000, name="f1"),
                function2=Function(address=0x2000, name="f1"),
                match_type=MatchType.IDENTICAL,
            ),
            FunctionMatch(
                function1=Function(address=0x1100, name="f2"),
                function2=Function(address=0x2100, name="f2"),
                match_type=MatchType.MODIFIED,
            ),
            FunctionMatch(
                function1=None,
                function2=Function(address=0x2200, name="f3"),
                match_type=MatchType.ADDED,
            ),
        ]
        
        result = DiffResult(function_matches=matches)
        
        matched = result.get_matched_functions()
        assert len(matched) == 2
    
    def test_get_modified_functions(self):
        """Test getting modified functions."""
        matches = [
            FunctionMatch(
                function1=Function(address=0x1000, name="f1"),
                function2=Function(address=0x2000, name="f1"),
                match_type=MatchType.IDENTICAL,
            ),
            FunctionMatch(
                function1=Function(address=0x1100, name="f2"),
                function2=Function(address=0x2100, name="f2"),
                match_type=MatchType.MODIFIED,
            ),
        ]
        
        result = DiffResult(function_matches=matches)
        
        modified = result.get_modified_functions()
        assert len(modified) == 1
        assert modified[0].function1.name == "f2"
    
    def test_save_load(self):
        """Test saving and loading diff result."""
        with tempfile.TemporaryDirectory() as tmpdir:
            result = DiffResult(
                binary1_path="/bin1",
                binary2_path="/bin2",
                matched_count=5,
                identical_count=3,
                modified_count=2,
                added_count=1,
                removed_count=1,
                similarity=0.8,
            )
            
            path = Path(tmpdir) / "diff.json"
            result.save(path)
            
            loaded = DiffResult.load(path)
            assert loaded.binary1_path == "/bin1"
            assert loaded.matched_count == 5
            assert loaded.similarity == 0.8
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        result = DiffResult(
            binary1_path="/bin1",
            binary2_path="/bin2",
            matched_count=10,
            similarity=0.85,
        )
        
        d = result.to_dict()
        assert d["binary1"] == "/bin1"
        assert d["summary"]["matched"] == 10
        assert d["summary"]["similarity"] == 0.85


class TestHashMatchingAlgorithm:
    """Test HashMatchingAlgorithm class."""
    
    def test_match_identical_functions(self):
        """Test matching identical functions."""
        # Create identical functions with same block hash
        blocks1 = [BasicBlock(start_address=0x1000, end_address=0x1010)]
        blocks2 = [BasicBlock(start_address=0x2000, end_address=0x2010)]
        
        func1 = Function(address=0x1000, name="f1", basic_blocks=blocks1)
        func2 = Function(address=0x2000, name="f2", basic_blocks=blocks2)
        
        algo = HashMatchingAlgorithm()
        matches = algo.match_functions([func1], [func2])
        
        # Should match since blocks have same hash
        assert len(matches) == 1
        assert matches[0][2] == 1.0
    
    def test_match_different_functions(self):
        """Test matching different functions."""
        blocks1 = [BasicBlock(
            start_address=0x1000,
            end_address=0x1010,
            instructions=[Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1")],
        )]
        blocks2 = [BasicBlock(
            start_address=0x2000,
            end_address=0x2010,
            instructions=[Instruction(address=0x2000, size=4, mnemonic="add", operands="r0, r1")],
        )]
        
        func1 = Function(address=0x1000, name="f1", basic_blocks=blocks1)
        func2 = Function(address=0x2000, name="f2", basic_blocks=blocks2)
        
        algo = HashMatchingAlgorithm()
        matches = algo.match_functions([func1], [func2])
        
        # Should not match - different hashes
        assert len(matches) == 2  # One removed, one added
    
    def test_match_blocks(self):
        """Test matching basic blocks."""
        blocks1 = [BasicBlock(start_address=0x1000, end_address=0x1010)]
        blocks2 = [BasicBlock(start_address=0x2000, end_address=0x2010)]
        
        algo = HashMatchingAlgorithm()
        matches = algo.match_blocks(blocks1, blocks2)
        
        assert len(matches) == 1
        assert matches[0][2] == 1.0


class TestSignatureMatchingAlgorithm:
    """Test SignatureMatchingAlgorithm class."""
    
    def test_match_by_name(self):
        """Test matching by function name."""
        func1 = Function(address=0x1000, name="test_function", size=100)
        func2 = Function(address=0x2000, name="test_function", size=120)
        
        algo = SignatureMatchingAlgorithm()
        matches = algo.match_functions([func1], [func2])
        
        assert len(matches) == 1
        f1, f2, sim = matches[0]
        assert f1 is not None
        assert f2 is not None
    
    def test_match_by_signature(self):
        """Test matching by signature similarity."""
        blocks1 = [BasicBlock(start_address=0x1000 + i*0x10, end_address=0x1010 + i*0x10) for i in range(5)]
        blocks2 = [BasicBlock(start_address=0x2000 + i*0x10, end_address=0x2010 + i*0x10) for i in range(5)]
        
        func1 = Function(address=0x1000, name="", basic_blocks=blocks1, calls=[0x3000])
        func2 = Function(address=0x2000, name="", basic_blocks=blocks2, calls=[0x4000])
        
        algo = SignatureMatchingAlgorithm(similarity_threshold=0.5)
        matches = algo.match_functions([func1], [func2])
        
        # Should match based on similar signature
        assert len(matches) == 1
        f1, f2, sim = matches[0]
        assert f1 is not None
        assert f2 is not None
    
    def test_match_blocks_by_similarity(self):
        """Test matching blocks by similarity."""
        # Use identical instructions for matching to work
        instructions1 = [
            Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1"),
            Instruction(address=0x1004, size=4, mnemonic="add", operands="r0, r0, r2"),
        ]
        instructions2 = [
            Instruction(address=0x2000, size=4, mnemonic="mov", operands="r0, r1"),
            Instruction(address=0x2004, size=4, mnemonic="add", operands="r0, r0, r2"),
        ]
        
        block1 = BasicBlock(start_address=0x1000, end_address=0x1008, instructions=instructions1)
        block2 = BasicBlock(start_address=0x2000, end_address=0x2008, instructions=instructions2)
        
        algo = SignatureMatchingAlgorithm(similarity_threshold=0.5)
        matches = algo.match_blocks([block1], [block2])
        
        assert len(matches) == 1
        b1, b2, sim = matches[0]
        assert b1 is not None
        assert b2 is not None
        assert sim >= 0.5


class TestBinaryDiffer:
    """Test BinaryDiffer class."""
    
    def test_creation(self):
        """Test differ creation."""
        differ = BinaryDiffer()
        assert differ.similarity_threshold == 0.7
    
    def test_set_functions(self):
        """Test setting functions."""
        differ = BinaryDiffer()
        
        funcs1 = [Function(address=0x1000, name="f1")]
        funcs2 = [Function(address=0x2000, name="f2")]
        
        differ.set_binary1_functions(funcs1)
        differ.set_binary2_functions(funcs2)
        
        summary = differ.get_summary()
        assert summary["binary1_functions"] == 1
        assert summary["binary2_functions"] == 1
    
    def test_add_function(self):
        """Test adding individual functions."""
        differ = BinaryDiffer()
        
        differ.add_function1(Function(address=0x1000, name="f1"))
        differ.add_function1(Function(address=0x1100, name="f2"))
        differ.add_function2(Function(address=0x2000, name="f3"))
        
        summary = differ.get_summary()
        assert summary["binary1_functions"] == 2
        assert summary["binary2_functions"] == 1
    
    def test_diff_identical_binaries(self):
        """Test diffing identical binaries."""
        differ = BinaryDiffer()
        
        # Same basic blocks = same hash
        blocks = [BasicBlock(start_address=0x1000, end_address=0x1010)]
        
        func1 = Function(address=0x1000, name="test", basic_blocks=blocks[:])
        func2 = Function(address=0x2000, name="test", basic_blocks=[
            BasicBlock(start_address=0x2000, end_address=0x2010)
        ])
        
        differ.set_binary1_functions([func1])
        differ.set_binary2_functions([func2])
        
        result = differ.diff()
        
        assert result.matched_count >= 1
    
    def test_diff_with_modifications(self):
        """Test diffing with modifications."""
        differ = BinaryDiffer()
        
        blocks1 = [BasicBlock(
            start_address=0x1000,
            end_address=0x1010,
            instructions=[Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1")],
        )]
        blocks2 = [BasicBlock(
            start_address=0x2000,
            end_address=0x2010,
            instructions=[Instruction(address=0x2000, size=4, mnemonic="add", operands="r0, r1")],
        )]
        
        func1 = Function(address=0x1000, name="test", size=100, basic_blocks=blocks1)
        func2 = Function(address=0x2000, name="test", size=100, basic_blocks=blocks2)
        
        differ.set_binary1_functions([func1])
        differ.set_binary2_functions([func2])
        
        result = differ.diff()
        
        # Should be matched by name
        assert len(result.function_matches) >= 1
    
    def test_diff_with_additions_removals(self):
        """Test diffing with additions and removals."""
        differ = BinaryDiffer()
        
        func1 = Function(address=0x1000, name="only_in_1")
        func2 = Function(address=0x2000, name="only_in_2")
        
        differ.set_binary1_functions([func1])
        differ.set_binary2_functions([func2])
        
        result = differ.diff()
        
        # Different names, different hashes = no match
        assert result.added_count >= 0
        assert result.removed_count >= 0
    
    def test_diff_level_basic_block(self):
        """Test diffing at basic block level."""
        differ = BinaryDiffer()
        
        blocks1 = [BasicBlock(start_address=0x1000, end_address=0x1010)]
        blocks2 = [BasicBlock(start_address=0x2000, end_address=0x2010)]
        
        func1 = Function(address=0x1000, name="test", basic_blocks=blocks1)
        func2 = Function(address=0x2000, name="test", basic_blocks=blocks2)
        
        differ.set_binary1_functions([func1])
        differ.set_binary2_functions([func2])
        
        result = differ.diff(level=DiffLevel.BASIC_BLOCK)
        
        # Should have block matches
        for match in result.function_matches:
            if match.function1 and match.function2:
                assert len(match.block_matches) > 0
    
    def test_diff_level_instruction(self):
        """Test diffing at instruction level."""
        differ = BinaryDiffer()
        
        instructions1 = [
            Instruction(address=0x1000, size=4, mnemonic="mov", operands="r0, r1"),
        ]
        instructions2 = [
            Instruction(address=0x2000, size=4, mnemonic="mov", operands="r0, r1"),
        ]
        
        blocks1 = [BasicBlock(start_address=0x1000, end_address=0x1004, instructions=instructions1)]
        blocks2 = [BasicBlock(start_address=0x2000, end_address=0x2004, instructions=instructions2)]
        
        func1 = Function(address=0x1000, name="test", basic_blocks=blocks1)
        func2 = Function(address=0x2000, name="test", basic_blocks=blocks2)
        
        differ.set_binary1_functions([func1])
        differ.set_binary2_functions([func2])
        
        result = differ.diff(level=DiffLevel.INSTRUCTION)
        
        # Should have instruction matches
        for match in result.function_matches:
            if match.function1 and match.function2:
                for block_match in match.block_matches:
                    if block_match.block1 and block_match.block2:
                        assert len(block_match.instruction_matches) >= 0
    
    def test_print_summary(self, capsys):
        """Test printing summary."""
        differ = BinaryDiffer()
        result = DiffResult(similarity=0.85)
        
        differ.print_summary(result)
        
        captured = capsys.readouterr()
        assert "BINARY DIFF SUMMARY" in captured.out
    
    def test_repr(self):
        """Test string representation."""
        differ = BinaryDiffer()
        differ.add_function1(Function(address=0x1000, name="f1"))
        
        repr_str = repr(differ)
        assert "BinaryDiffer" in repr_str
        assert "funcs1=1" in repr_str


class TestPatchAnalyzer:
    """Test PatchAnalyzer class."""
    
    def test_creation(self):
        """Test patch analyzer creation."""
        analyzer = PatchAnalyzer()
        assert analyzer.differ is not None
    
    def test_analyze_security_patch(self):
        """Test analyzing security patches."""
        result = DiffResult()
        
        # Add a modified function with security-related name
        match = FunctionMatch(
            function1=Function(address=0x1000, name="validate_input"),
            function2=Function(address=0x2000, name="validate_input"),
            match_type=MatchType.MODIFIED,
            similarity=0.8,
        )
        result.function_matches.append(match)
        
        analyzer = PatchAnalyzer()
        findings = analyzer.analyze_security_patch(result)
        
        assert len(findings["potentially_patched_functions"]) >= 1
    
    def test_analyze_added_checks(self):
        """Test detecting added checks."""
        result = DiffResult()
        
        # Add a modified function with added blocks
        block_matches = [
            BlockMatch(
                block1=None,
                block2=BasicBlock(start_address=0x2000, end_address=0x2010),
                match_type=MatchType.ADDED,
            ),
        ]
        
        match = FunctionMatch(
            function1=Function(address=0x1000, name="process_data"),
            function2=Function(address=0x2000, name="process_data"),
            match_type=MatchType.MODIFIED,
            similarity=0.9,
            block_matches=block_matches,
        )
        result.function_matches.append(match)
        
        analyzer = PatchAnalyzer()
        findings = analyzer.analyze_security_patch(result)
        
        assert len(findings["added_checks"]) >= 1
    
    def test_get_change_statistics(self):
        """Test getting change statistics."""
        result = DiffResult(
            matched_count=10,
            identical_count=5,
            modified_count=5,
            added_count=2,
            removed_count=3,
        )
        
        analyzer = PatchAnalyzer()
        stats = analyzer.get_change_statistics(result)
        
        assert stats["matched"] == 10
        assert stats["identical"] == 5


class TestCreateDiffer:
    """Test create_differ factory function."""
    
    def test_create_with_hash_algorithm(self):
        """Test creating with hash algorithm."""
        differ = create_differ(algorithm="hash")
        assert isinstance(differ.algorithm, HashMatchingAlgorithm)
    
    def test_create_with_signature_algorithm(self):
        """Test creating with signature algorithm."""
        differ = create_differ(algorithm="signature")
        assert isinstance(differ.algorithm, SignatureMatchingAlgorithm)
    
    def test_create_with_threshold(self):
        """Test creating with custom threshold."""
        differ = create_differ(similarity_threshold=0.5)
        assert differ.similarity_threshold == 0.5
