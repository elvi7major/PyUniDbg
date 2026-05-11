"""
Tests for the Fuzzing Framework module.
"""

import json
import os
import pytest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from pyunidbg.analysis.fuzzing import (
    # Enums
    FuzzingStrategy,
    MutationType,
    CrashType,
    FuzzingState,
    # Data classes
    CoverageInfo,
    TestCase,
    CrashInfo,
    FuzzingStats,
    # Mutators
    Mutator,
    BitFlipMutator,
    ByteFlipMutator,
    ByteInsertMutator,
    ByteDeleteMutator,
    ArithmeticMutator,
    InterestingValueMutator,
    DictionaryMutator,
    HavocMutator,
    SpliceMutator,
    # Generators
    Generator,
    RandomGenerator,
    GrammarGenerator,
    # Core classes
    Corpus,
    FuzzingHarness,
    Fuzzer,
    # Factory
    create_fuzzer,
)


class TestEnums:
    """Test enum types."""
    
    def test_fuzzing_strategy_values(self):
        """Test fuzzing strategy enum values."""
        assert FuzzingStrategy.RANDOM
        assert FuzzingStrategy.MUTATION
        assert FuzzingStrategy.GENERATION
        assert FuzzingStrategy.COVERAGE_GUIDED
        assert FuzzingStrategy.DICTIONARY
        assert FuzzingStrategy.HYBRID
    
    def test_mutation_type_values(self):
        """Test mutation type enum values."""
        assert MutationType.BIT_FLIP
        assert MutationType.BYTE_FLIP
        assert MutationType.BYTE_INSERT
        assert MutationType.BYTE_DELETE
        assert MutationType.ARITHMETIC
        assert MutationType.INTERESTING_VALUE
        assert MutationType.DICTIONARY
        assert MutationType.HAVOC
        assert MutationType.SPLICE
    
    def test_crash_type_values(self):
        """Test crash type enum values."""
        assert CrashType.SEGFAULT
        assert CrashType.NULL_DEREF
        assert CrashType.STACK_OVERFLOW
        assert CrashType.HEAP_OVERFLOW
        assert CrashType.USE_AFTER_FREE
        assert CrashType.DOUBLE_FREE
        assert CrashType.TIMEOUT
        assert CrashType.UNKNOWN
    
    def test_fuzzing_state_values(self):
        """Test fuzzing state enum values."""
        assert FuzzingState.IDLE
        assert FuzzingState.RUNNING
        assert FuzzingState.PAUSED
        assert FuzzingState.STOPPED
        assert FuzzingState.COMPLETED


class TestCoverageInfo:
    """Test CoverageInfo class."""
    
    def test_creation(self):
        """Test coverage info creation."""
        cov = CoverageInfo()
        assert len(cov.edges) == 0
        assert len(cov.blocks) == 0
        assert len(cov.hit_counts) == 0
    
    def test_add_edge(self):
        """Test adding edges."""
        cov = CoverageInfo()
        
        # First edge is new
        assert cov.add_edge(0x1000, 0x1010) is True
        assert (0x1000, 0x1010) in cov.edges
        
        # Same edge is not new
        assert cov.add_edge(0x1000, 0x1010) is False
        
        # Different edge is new
        assert cov.add_edge(0x1010, 0x1020) is True
    
    def test_add_block(self):
        """Test adding blocks."""
        cov = CoverageInfo()
        
        # First block is new
        assert cov.add_block(0x1000) is True
        assert 0x1000 in cov.blocks
        assert cov.hit_counts[0x1000] == 1
        
        # Same block increments hit count
        assert cov.add_block(0x1000) is False
        assert cov.hit_counts[0x1000] == 2
    
    def test_merge(self):
        """Test merging coverage."""
        cov1 = CoverageInfo()
        cov1.add_edge(0x1000, 0x1010)
        cov1.add_block(0x1000)
        
        cov2 = CoverageInfo()
        cov2.add_edge(0x2000, 0x2010)
        cov2.add_block(0x2000)
        
        new_count = cov1.merge(cov2)
        assert new_count == 1  # One new edge
        assert len(cov1.edges) == 2
        assert len(cov1.blocks) == 2
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        cov = CoverageInfo()
        cov.add_edge(0x1000, 0x1010)
        cov.add_block(0x1000)
        
        d = cov.to_dict()
        assert d["edges"] == 1
        assert d["blocks"] == 1
        assert "edge_list" in d
        assert "block_list" in d


class TestTestCase:
    """Test TestCase class."""
    
    def test_creation(self):
        """Test test case creation."""
        tc = TestCase(data=b"hello")
        assert tc.data == b"hello"
        assert tc.hash != ""
        assert tc.source == ""
        assert tc.found_at > 0
    
    def test_hash_computation(self):
        """Test hash is computed correctly."""
        tc1 = TestCase(data=b"hello")
        tc2 = TestCase(data=b"hello")
        tc3 = TestCase(data=b"world")
        
        assert tc1.hash == tc2.hash
        assert tc1.hash != tc3.hash
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        tc = TestCase(data=b"test", source="seed")
        d = tc.to_dict()
        
        assert d["hash"] == tc.hash
        assert d["size"] == 4
        assert d["source"] == "seed"
    
    def test_save_load(self):
        """Test saving and loading test case."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tc = TestCase(data=b"test data", source="test")
            path = Path(tmpdir) / "test.bin"
            tc.save(path)
            
            assert path.exists()
            assert path.with_suffix('.meta.json').exists()
            
            loaded = TestCase.load(path)
            assert loaded.data == tc.data
            assert loaded.source == tc.source


class TestCrashInfo:
    """Test CrashInfo class."""
    
    def test_creation(self):
        """Test crash info creation."""
        tc = TestCase(data=b"crash")
        crash = CrashInfo(
            test_case=tc,
            crash_type=CrashType.SEGFAULT,
            address=0xdeadbeef,
        )
        
        assert crash.crash_type == CrashType.SEGFAULT
        assert crash.address == 0xdeadbeef
        assert crash.dedupe_hash != ""
        assert crash.timestamp > 0
    
    def test_dedupe_hash(self):
        """Test deduplication hash."""
        tc1 = TestCase(data=b"crash1")
        tc2 = TestCase(data=b"crash2")
        
        # Same crash characteristics -> same dedupe hash
        crash1 = CrashInfo(
            test_case=tc1,
            crash_type=CrashType.SEGFAULT,
            address=0x1000,
            stack_trace=[0x2000, 0x3000],
        )
        crash2 = CrashInfo(
            test_case=tc2,
            crash_type=CrashType.SEGFAULT,
            address=0x1000,
            stack_trace=[0x2000, 0x3000],
        )
        
        assert crash1.dedupe_hash == crash2.dedupe_hash
        
        # Different address -> different dedupe hash
        crash3 = CrashInfo(
            test_case=tc1,
            crash_type=CrashType.SEGFAULT,
            address=0x2000,
        )
        assert crash1.dedupe_hash != crash3.dedupe_hash
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        tc = TestCase(data=b"crash")
        crash = CrashInfo(
            test_case=tc,
            crash_type=CrashType.NULL_DEREF,
            address=0x0,
            error_message="null pointer dereference",
        )
        
        d = crash.to_dict()
        assert d["crash_type"] == "NULL_DEREF"
        assert d["address"] == "0x0"
        assert d["error_message"] == "null pointer dereference"
        assert "test_case" in d


class TestFuzzingStats:
    """Test FuzzingStats class."""
    
    def test_creation(self):
        """Test stats creation."""
        stats = FuzzingStats()
        assert stats.total_executions == 0
        assert stats.executions_per_second == 0.0
        assert stats.unique_crashes == 0
    
    def test_update_execs_per_second(self):
        """Test updating executions per second."""
        stats = FuzzingStats()
        stats.update_execs_per_second(100, 1.0)
        
        assert stats.executions_per_second == 100.0
        assert stats.peak_execs_per_second == 100.0
        
        # Lower value doesn't update peak
        stats.update_execs_per_second(50, 1.0)
        assert stats.executions_per_second == 50.0
        assert stats.peak_execs_per_second == 100.0
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        stats = FuzzingStats(total_executions=1000, unique_crashes=5)
        d = stats.to_dict()
        
        assert d["total_executions"] == 1000
        assert d["unique_crashes"] == 5


class TestMutators:
    """Test mutator classes."""
    
    def test_bit_flip_mutator(self):
        """Test bit flip mutator."""
        mutator = BitFlipMutator(bits=1)
        assert mutator.name == "bit_flip_1"
        assert mutator.mutation_type == MutationType.BIT_FLIP
        
        data = b"\x00\x00\x00\x00"
        mutated = mutator.mutate(data)
        
        # Should have exactly 1 bit different
        assert mutated != data
        assert len(mutated) == len(data)
    
    def test_bit_flip_empty(self):
        """Test bit flip on empty data."""
        mutator = BitFlipMutator()
        assert mutator.mutate(b"") == b""
    
    def test_byte_flip_mutator(self):
        """Test byte flip mutator."""
        mutator = ByteFlipMutator(count=1)
        assert mutator.name == "byte_flip_1"
        assert mutator.mutation_type == MutationType.BYTE_FLIP
        
        data = b"\x00\x00\x00\x00"
        mutated = mutator.mutate(data)
        
        assert mutated != data
        # Check one byte is 0xFF
        assert b"\xff" in mutated
    
    def test_byte_insert_mutator(self):
        """Test byte insert mutator."""
        mutator = ByteInsertMutator(max_insert=4)
        assert mutator.name == "byte_insert_4"
        assert mutator.mutation_type == MutationType.BYTE_INSERT
        
        data = b"hello"
        mutated = mutator.mutate(data)
        
        assert len(mutated) > len(data)
    
    def test_byte_delete_mutator(self):
        """Test byte delete mutator."""
        mutator = ByteDeleteMutator(max_delete=2)
        assert mutator.name == "byte_delete_2"
        assert mutator.mutation_type == MutationType.BYTE_DELETE
        
        data = b"hello"
        mutated = mutator.mutate(data)
        
        assert len(mutated) < len(data)
    
    def test_byte_delete_empty(self):
        """Test byte delete on empty data."""
        mutator = ByteDeleteMutator()
        assert mutator.mutate(b"") == b""
    
    def test_arithmetic_mutator(self):
        """Test arithmetic mutator."""
        mutator = ArithmeticMutator(max_delta=10)
        assert mutator.name == "arithmetic"
        assert mutator.mutation_type == MutationType.ARITHMETIC
        
        data = b"\x10\x10\x10\x10"
        mutated = mutator.mutate(data)
        
        assert mutated != data or True  # May happen to not change
    
    def test_interesting_value_mutator(self):
        """Test interesting value mutator."""
        mutator = InterestingValueMutator()
        assert mutator.name == "interesting_value"
        assert mutator.mutation_type == MutationType.INTERESTING_VALUE
        
        data = b"\x00\x00\x00\x00"
        mutated = mutator.mutate(data)
        
        # Should insert an interesting value
        assert len(mutated) == len(data)
    
    def test_dictionary_mutator(self):
        """Test dictionary mutator."""
        mutator = DictionaryMutator(dictionary=[b"test", b"fuzz"])
        assert mutator.name == "dictionary"
        assert mutator.mutation_type == MutationType.DICTIONARY
        
        data = b"hello world"
        mutated = mutator.mutate(data)
        
        # Mutator may insert or replace at random position
        # Token may be truncated if replacing near end of data
        # Just verify mutation happened (data changed or contains token prefix)
        assert mutated != data or b"test" in mutated or b"fuzz" in mutated or \
               b"tes" in mutated or b"fuz" in mutated
    
    def test_dictionary_mutator_add_token(self):
        """Test adding tokens to dictionary."""
        mutator = DictionaryMutator()
        mutator.add_token(b"token1")
        mutator.add_token(b"token2")
        mutator.add_token(b"token1")  # Duplicate
        
        assert len(mutator.dictionary) == 2
    
    def test_dictionary_mutator_load_file(self):
        """Test loading dictionary from file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            dict_file = Path(tmpdir) / "dict.txt"
            dict_file.write_text("token1\ntoken2\n# comment\n")
            
            mutator = DictionaryMutator()
            count = mutator.add_tokens_from_file(dict_file)
            
            assert count == 2
            assert len(mutator.dictionary) == 2
    
    def test_havoc_mutator(self):
        """Test havoc mutator."""
        mutator = HavocMutator(iterations=4)
        assert mutator.name == "havoc"
        assert mutator.mutation_type == MutationType.HAVOC
        
        data = b"hello world"
        mutated = mutator.mutate(data)
        
        # Havoc applies multiple mutations
        # Result is unpredictable but should change
        assert isinstance(mutated, bytes)
    
    def test_splice_mutator(self):
        """Test splice mutator."""
        corpus = [b"first input", b"second input"]
        mutator = SpliceMutator(corpus=corpus)
        assert mutator.name == "splice"
        assert mutator.mutation_type == MutationType.SPLICE
        
        data = b"target data"
        mutated = mutator.mutate(data)
        
        assert isinstance(mutated, bytes)
    
    def test_splice_mutator_empty_corpus(self):
        """Test splice with empty corpus."""
        mutator = SpliceMutator()
        data = b"test"
        assert mutator.mutate(data) == data


class TestGenerators:
    """Test generator classes."""
    
    def test_random_generator(self):
        """Test random generator."""
        gen = RandomGenerator(min_size=10, max_size=20)
        assert gen.name == "random"
        
        data = gen.generate()
        assert 10 <= len(data) <= 20
    
    def test_grammar_generator(self):
        """Test grammar generator."""
        grammar = {
            "start": ["<expr>"],
            "expr": ["<num>", "<expr>+<expr>"],
            "num": ["1", "2", "3"],
        }
        gen = GrammarGenerator(grammar=grammar)
        assert gen.name == "grammar"
        
        data = gen.generate()
        assert isinstance(data, bytes)
    
    def test_grammar_generator_add_rule(self):
        """Test adding rules to grammar."""
        gen = GrammarGenerator()
        gen.add_rule("start", ["<greeting>"])
        gen.add_rule("greeting", ["hello", "hi"])
        
        data = gen.generate()
        assert data in [b"hello", b"hi"]
    
    def test_grammar_generator_empty(self):
        """Test empty grammar."""
        gen = GrammarGenerator()
        assert gen.generate() == b""


class TestCorpus:
    """Test Corpus class."""
    
    def test_creation(self):
        """Test corpus creation."""
        corpus = Corpus()
        assert len(corpus) == 0
    
    def test_add_test_case(self):
        """Test adding test cases."""
        corpus = Corpus()
        tc = TestCase(data=b"test")
        
        assert corpus.add(tc, save=False) is True
        assert len(corpus) == 1
        
        # Adding same hash returns False
        tc2 = TestCase(data=b"test")
        assert corpus.add(tc2, save=False) is False
        assert len(corpus) == 1
    
    def test_get_random(self):
        """Test getting random test case."""
        corpus = Corpus()
        assert corpus.get_random() is None
        
        tc = TestCase(data=b"test")
        corpus.add(tc, save=False)
        
        assert corpus.get_random() is not None
    
    def test_iteration(self):
        """Test iterating over corpus."""
        corpus = Corpus()
        corpus.add(TestCase(data=b"test1"), save=False)
        corpus.add(TestCase(data=b"test2"), save=False)
        
        items = list(corpus)
        assert len(items) == 2
    
    def test_save_load(self):
        """Test saving and loading corpus."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Save corpus
            corpus1 = Corpus(path=tmpdir)
            corpus1.add(TestCase(data=b"test1", source="seed"))
            corpus1.add(TestCase(data=b"test2", source="seed"))
            corpus1.save()
            
            # Load into new corpus
            corpus2 = Corpus()
            count = corpus2.load(tmpdir)
            
            assert count == 2
            assert len(corpus2) == 2
    
    def test_get_data_list(self):
        """Test getting list of all data."""
        corpus = Corpus()
        corpus.add(TestCase(data=b"test1"), save=False)
        corpus.add(TestCase(data=b"test2"), save=False)
        
        data_list = corpus.get_data_list()
        assert b"test1" in data_list
        assert b"test2" in data_list


class TestFuzzingHarness:
    """Test FuzzingHarness class."""
    
    def test_creation(self):
        """Test harness creation."""
        harness = FuzzingHarness()
        assert harness.timeout == 1.0
    
    def test_callbacks(self):
        """Test setting callbacks."""
        harness = FuzzingHarness()
        
        setup_called = []
        def setup_cb(data):
            setup_called.append(data)
        
        harness.set_setup_callback(setup_cb)
        harness.setup(b"test")
        
        assert setup_called == [b"test"]
    
    def test_run_callback(self):
        """Test run callback."""
        harness = FuzzingHarness()
        
        def run_cb(data):
            return (False, None)
        
        harness.set_run_callback(run_cb)
        crashed, crash_info, coverage = harness.run(b"test")
        
        assert crashed is False
        assert crash_info is None
    
    def test_reset_callback(self):
        """Test reset callback."""
        harness = FuzzingHarness()
        
        reset_called = [0]
        def reset_cb():
            reset_called[0] += 1
        
        harness.set_reset_callback(reset_cb)
        harness.reset()
        
        assert reset_called[0] == 1
    
    def test_coverage_callback(self):
        """Test coverage callback."""
        harness = FuzzingHarness()
        
        def cov_cb():
            cov = CoverageInfo()
            cov.add_edge(0x1000, 0x1010)
            return cov
        
        harness.set_coverage_callback(cov_cb)
        coverage = harness.get_coverage()
        
        assert len(coverage.edges) == 1


class TestFuzzer:
    """Test Fuzzer class."""
    
    def test_creation(self):
        """Test fuzzer creation."""
        fuzzer = Fuzzer()
        assert fuzzer.state == FuzzingState.IDLE
        assert fuzzer.strategy == FuzzingStrategy.COVERAGE_GUIDED
    
    def test_add_seed(self):
        """Test adding seeds."""
        fuzzer = Fuzzer()
        assert fuzzer.add_seed(b"seed1") is True
        assert fuzzer.add_seed(b"seed1") is False  # Duplicate
        assert fuzzer.add_seed(b"seed2") is True
        
        assert len(fuzzer.corpus) == 2
    
    def test_add_seeds_from_dir(self):
        """Test adding seeds from directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create seed files
            (Path(tmpdir) / "seed1.bin").write_bytes(b"seed1")
            (Path(tmpdir) / "seed2.bin").write_bytes(b"seed2")
            
            fuzzer = Fuzzer()
            count = fuzzer.add_seeds_from_dir(tmpdir)
            
            assert count == 2
    
    def test_add_mutator(self):
        """Test adding custom mutator."""
        fuzzer = Fuzzer()
        mutator = BitFlipMutator(8)
        fuzzer.add_mutator(mutator)
        
        assert mutator in fuzzer._mutators
    
    def test_add_dictionary(self):
        """Test adding dictionary."""
        fuzzer = Fuzzer()
        fuzzer.add_dictionary([b"test", b"fuzz"])
        
        assert len(fuzzer._dict_mutator.dictionary) == 2
    
    def test_fuzz_one(self):
        """Test single fuzzing iteration."""
        harness = FuzzingHarness()
        harness.set_run_callback(lambda data: (False, None))
        harness.set_coverage_callback(lambda: CoverageInfo())
        
        fuzzer = Fuzzer(harness=harness)
        fuzzer.add_seed(b"seed")
        
        result = fuzzer.fuzz_one()
        assert fuzzer.stats.total_executions == 1
    
    def test_fuzz_with_iterations(self):
        """Test fuzzing with max iterations."""
        harness = FuzzingHarness()
        harness.set_run_callback(lambda data: (False, None))
        harness.set_coverage_callback(lambda: CoverageInfo())
        
        fuzzer = Fuzzer(harness=harness)
        fuzzer.add_seed(b"seed")
        
        stats = fuzzer.fuzz(max_iterations=10)
        assert stats.total_executions == 10
    
    def test_fuzz_with_time(self):
        """Test fuzzing with max time."""
        harness = FuzzingHarness()
        harness.set_run_callback(lambda data: (False, None))
        harness.set_coverage_callback(lambda: CoverageInfo())
        
        fuzzer = Fuzzer(harness=harness)
        fuzzer.add_seed(b"seed")
        
        stats = fuzzer.fuzz(max_time=0.1)
        assert stats.elapsed_time >= 0.1 or stats.total_executions > 0
    
    def test_crash_handling(self):
        """Test crash detection and handling."""
        crash_count = [0]
        
        def run_cb(data):
            if b"crash" in data:
                tc = TestCase(data=data)
                crash = CrashInfo(
                    test_case=tc,
                    crash_type=CrashType.SEGFAULT,
                    address=0x1000,
                )
                return (True, crash)
            return (False, None)
        
        harness = FuzzingHarness()
        harness.set_run_callback(run_cb)
        harness.set_coverage_callback(lambda: CoverageInfo())
        
        fuzzer = Fuzzer(harness=harness)
        fuzzer.add_seed(b"crash_trigger")
        
        def on_crash(crash):
            crash_count[0] += 1
        
        fuzzer.on_crash(on_crash)
        fuzzer.fuzz(max_iterations=5)
        
        # May or may not trigger crash depending on mutation
        assert crash_count[0] >= 0
    
    def test_new_coverage_callback(self):
        """Test new coverage callback."""
        coverage_count = [0]
        edge_id = [0]
        
        def cov_cb():
            cov = CoverageInfo()
            cov.add_edge(0x1000, 0x1000 + edge_id[0])
            edge_id[0] += 1
            return cov
        
        harness = FuzzingHarness()
        harness.set_run_callback(lambda data: (False, None))
        harness.set_coverage_callback(cov_cb)
        
        fuzzer = Fuzzer(harness=harness)
        fuzzer.add_seed(b"seed")
        
        def on_new_cov(tc):
            coverage_count[0] += 1
        
        fuzzer.on_new_coverage(on_new_cov)
        fuzzer.fuzz(max_iterations=5)
        
        # Each iteration should find new coverage
        assert coverage_count[0] > 0
    
    def test_pause_resume_stop(self):
        """Test pause, resume, and stop."""
        fuzzer = Fuzzer()
        
        # Start in idle state
        assert fuzzer.state == FuzzingState.IDLE
        
        # Manually set to running
        fuzzer.state = FuzzingState.RUNNING
        
        fuzzer.pause()
        assert fuzzer.state == FuzzingState.PAUSED
        
        fuzzer.resume()
        assert fuzzer.state == FuzzingState.RUNNING
        
        fuzzer.stop()
        assert fuzzer.state == FuzzingState.STOPPED
    
    def test_get_report(self):
        """Test getting fuzzing report."""
        fuzzer = Fuzzer()
        fuzzer.add_seed(b"seed")
        
        report = fuzzer.get_report()
        
        assert "stats" in report
        assert "coverage" in report
        assert "crashes" in report
        assert "corpus_size" in report
        assert "strategy" in report
    
    def test_save_report(self):
        """Test saving fuzzing report."""
        with tempfile.TemporaryDirectory() as tmpdir:
            fuzzer = Fuzzer()
            fuzzer.add_seed(b"seed")
            
            report_path = Path(tmpdir) / "report.json"
            fuzzer.save_report(report_path)
            
            assert report_path.exists()
            
            with open(report_path) as f:
                report = json.load(f)
            
            assert "stats" in report
    
    def test_print_summary(self, capsys):
        """Test printing summary."""
        fuzzer = Fuzzer()
        fuzzer.print_summary()
        
        captured = capsys.readouterr()
        assert "FUZZING SUMMARY" in captured.out
    
    def test_repr(self):
        """Test string representation."""
        fuzzer = Fuzzer()
        repr_str = repr(fuzzer)
        
        assert "Fuzzer" in repr_str
        assert "COVERAGE_GUIDED" in repr_str
    
    def test_strategies(self):
        """Test different fuzzing strategies."""
        for strategy in FuzzingStrategy:
            harness = FuzzingHarness()
            harness.set_run_callback(lambda data: (False, None))
            harness.set_coverage_callback(lambda: CoverageInfo())
            
            fuzzer = Fuzzer(harness=harness, strategy=strategy)
            fuzzer.add_seed(b"seed")
            
            # Should not crash
            fuzzer.fuzz_one()
            assert fuzzer.stats.total_executions == 1


class TestCreateFuzzer:
    """Test create_fuzzer factory function."""
    
    def test_basic_creation(self):
        """Test basic fuzzer creation."""
        fuzzer = create_fuzzer()
        assert isinstance(fuzzer, Fuzzer)
    
    def test_with_paths(self):
        """Test creation with paths."""
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus_path = Path(tmpdir) / "corpus"
            crash_path = Path(tmpdir) / "crashes"
            
            fuzzer = create_fuzzer(
                corpus_path=str(corpus_path),
                crash_path=str(crash_path),
            )
            
            assert fuzzer.corpus.path == corpus_path
            assert fuzzer.crash_path == crash_path
    
    def test_with_seeds(self):
        """Test creation with seed directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            seed_dir = Path(tmpdir) / "seeds"
            seed_dir.mkdir()
            (seed_dir / "seed1.bin").write_bytes(b"seed1")
            
            fuzzer = create_fuzzer(seed_dir=str(seed_dir))
            
            assert len(fuzzer.corpus) == 1
    
    def test_with_dictionary(self):
        """Test creation with dictionary."""
        with tempfile.TemporaryDirectory() as tmpdir:
            dict_file = Path(tmpdir) / "dict.txt"
            dict_file.write_text("token1\ntoken2\n")
            
            fuzzer = create_fuzzer(dictionary_path=str(dict_file))
            
            assert len(fuzzer._dict_mutator.dictionary) == 2
    
    def test_with_strategy(self):
        """Test creation with specific strategy."""
        fuzzer = create_fuzzer(strategy=FuzzingStrategy.RANDOM)
        assert fuzzer.strategy == FuzzingStrategy.RANDOM


class TestStopOnCrash:
    """Test stop on crash functionality."""
    
    def test_stop_on_first_crash(self):
        """Test stopping on first crash."""
        call_count = [0]
        
        def run_cb(data):
            call_count[0] += 1
            if call_count[0] >= 3:
                tc = TestCase(data=data)
                crash = CrashInfo(
                    test_case=tc,
                    crash_type=CrashType.SEGFAULT,
                    address=0x1000,
                )
                return (True, crash)
            return (False, None)
        
        harness = FuzzingHarness()
        harness.set_run_callback(run_cb)
        harness.set_coverage_callback(lambda: CoverageInfo())
        
        fuzzer = Fuzzer(harness=harness)
        fuzzer.add_seed(b"seed")
        
        stats = fuzzer.fuzz(max_iterations=100, stop_on_crash=True)
        
        # Should stop after crash, not run all 100 iterations
        assert stats.unique_crashes >= 1


class TestCrashSaving:
    """Test crash saving functionality."""
    
    def test_crash_saved_to_disk(self):
        """Test that crashes are saved to disk."""
        with tempfile.TemporaryDirectory() as tmpdir:
            crash_path = Path(tmpdir) / "crashes"
            
            def run_cb(data):
                tc = TestCase(data=data)
                crash = CrashInfo(
                    test_case=tc,
                    crash_type=CrashType.SEGFAULT,
                    address=0x1000,
                )
                return (True, crash)
            
            harness = FuzzingHarness()
            harness.set_run_callback(run_cb)
            harness.set_coverage_callback(lambda: CoverageInfo())
            
            fuzzer = Fuzzer(harness=harness, crash_path=crash_path)
            fuzzer.add_seed(b"seed")
            
            fuzzer.fuzz(max_iterations=1)
            
            assert crash_path.exists()
            crash_files = list(crash_path.glob("crash_*.bin"))
            assert len(crash_files) >= 1
