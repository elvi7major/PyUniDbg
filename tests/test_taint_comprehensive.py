"""
Comprehensive tests for Taint Analysis Engine.

Tests for data flow tracking through execution.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import time


# ============================================================
# TaintColor Flag Tests
# ============================================================

class TestTaintColor:
    """Test TaintColor Flag enum."""
    
    def test_none_value(self):
        """Should have NONE with value 0."""
        from pyunidbg.analysis.taint import TaintColor
        assert TaintColor.NONE.value == 0
    
    def test_input_defined(self):
        """Should have INPUT color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'INPUT')
        assert TaintColor.INPUT != TaintColor.NONE
    
    def test_network_defined(self):
        """Should have NETWORK color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'NETWORK')
    
    def test_file_defined(self):
        """Should have FILE color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'FILE')
    
    def test_env_defined(self):
        """Should have ENV color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'ENV')
    
    def test_heap_defined(self):
        """Should have HEAP color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'HEAP')
    
    def test_crypto_defined(self):
        """Should have CRYPTO color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'CRYPTO')
    
    def test_sensitive_defined(self):
        """Should have SENSITIVE color."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'SENSITIVE')
    
    def test_custom_colors_defined(self):
        """Should have CUSTOM colors."""
        from pyunidbg.analysis.taint import TaintColor
        assert hasattr(TaintColor, 'CUSTOM1')
        assert hasattr(TaintColor, 'CUSTOM2')
        assert hasattr(TaintColor, 'CUSTOM3')
        assert hasattr(TaintColor, 'CUSTOM4')
    
    def test_colors_are_combinable(self):
        """Should be combinable using OR."""
        from pyunidbg.analysis.taint import TaintColor
        combined = TaintColor.INPUT | TaintColor.NETWORK
        assert TaintColor.INPUT in combined
        assert TaintColor.NETWORK in combined
    
    def test_colors_intersection(self):
        """Should support AND operation."""
        from pyunidbg.analysis.taint import TaintColor
        combined = TaintColor.INPUT | TaintColor.NETWORK
        assert combined & TaintColor.INPUT == TaintColor.INPUT


# ============================================================
# TaintSource Dataclass Tests
# ============================================================

class TestTaintSource:
    """Test TaintSource dataclass."""
    
    def test_create_source(self):
        """Should create source with name and color."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="input", color=TaintColor.INPUT)
        assert source.name == "input"
        assert source.color == TaintColor.INPUT
    
    def test_source_with_address(self):
        """Should support address-based source."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="mem", color=TaintColor.INPUT, address=0x1000)
        assert source.address == 0x1000
    
    def test_source_with_register(self):
        """Should support register-based source."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="reg", color=TaintColor.INPUT, register="x0")
        assert source.register == "x0"
    
    def test_source_with_memory_range(self):
        """Should support memory range source."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(
            name="buffer",
            color=TaintColor.INPUT,
            memory_range=(0x1000, 0x2000)
        )
        assert source.memory_range == (0x1000, 0x2000)
    
    def test_source_with_function(self):
        """Should support function-based source."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(
            name="func",
            color=TaintColor.INPUT,
            function="read"
        )
        assert source.function == "read"
    
    def test_matches_address(self):
        """Should match by address."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="test", color=TaintColor.INPUT, address=0x1000)
        assert source.matches(addr=0x1000) is True
        assert source.matches(addr=0x2000) is False
    
    def test_matches_register(self):
        """Should match by register."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="test", color=TaintColor.INPUT, register="x0")
        assert source.matches(reg="x0") is True
        assert source.matches(reg="x1") is False
    
    def test_matches_memory_range(self):
        """Should match by memory range."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(
            name="test",
            color=TaintColor.INPUT,
            memory_range=(0x1000, 0x2000)
        )
        assert source.matches(addr=0x1500) is True
        assert source.matches(addr=0x0500) is False
        assert source.matches(addr=0x2000) is False  # End is exclusive


# ============================================================
# TaintSink Dataclass Tests
# ============================================================

class TestTaintSink:
    """Test TaintSink dataclass."""
    
    def test_create_sink(self):
        """Should create sink with name."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="dangerous")
        assert sink.name == "dangerous"
    
    def test_sink_with_address(self):
        """Should support address-based sink."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="test", address=0x1000)
        assert sink.address == 0x1000
    
    def test_sink_with_function(self):
        """Should support function-based sink."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="test", function="system")
        assert sink.function == "system"
    
    def test_sink_default_alert_colors(self):
        """Should have default alert colors."""
        from pyunidbg.analysis.taint import TaintSink, TaintColor
        sink = TaintSink(name="test")
        assert TaintColor.INPUT in sink.alert_colors
        assert TaintColor.NETWORK in sink.alert_colors
    
    def test_sink_default_severity(self):
        """Should have default severity."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="test")
        assert sink.severity == "high"
    
    def test_matches_address(self):
        """Should match by address."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="test", address=0x1000)
        assert sink.matches(addr=0x1000) is True
        assert sink.matches(addr=0x2000) is False


# ============================================================
# TaintAlert Dataclass Tests
# ============================================================

class TestTaintAlert:
    """Test TaintAlert dataclass."""
    
    def test_create_alert(self):
        """Should create alert."""
        from pyunidbg.analysis.taint import TaintAlert, TaintSource, TaintSink, TaintColor
        source = TaintSource(name="input", color=TaintColor.INPUT)
        sink = TaintSink(name="system")
        alert = TaintAlert(
            source=source,
            sink=sink,
            color=TaintColor.INPUT,
            address=0x1000,
            timestamp=time.time()
        )
        assert alert.source == source
        assert alert.sink == sink
        assert alert.address == 0x1000
    
    def test_alert_str(self):
        """Should have string representation."""
        from pyunidbg.analysis.taint import TaintAlert, TaintSource, TaintSink, TaintColor
        source = TaintSource(name="user_input", color=TaintColor.INPUT)
        sink = TaintSink(name="exec")
        alert = TaintAlert(
            source=source,
            sink=sink,
            color=TaintColor.INPUT,
            address=0x1234,
            timestamp=time.time()
        )
        s = str(alert)
        assert "TAINT ALERT" in s
        assert "user_input" in s
        assert "exec" in s
        assert "0x1234" in s


# ============================================================
# TaintPolicy Tests
# ============================================================

class TestTaintPolicy:
    """Test TaintPolicy class."""
    
    def test_create_policy(self):
        """Should create policy with defaults."""
        from pyunidbg.analysis.taint import TaintPolicy
        policy = TaintPolicy()
        assert policy is not None
    
    def test_propagation_defaults(self):
        """Should have propagation defaults enabled."""
        from pyunidbg.analysis.taint import TaintPolicy
        policy = TaintPolicy()
        assert policy.propagate_through_arithmetic is True
        assert policy.propagate_through_logic is True
        assert policy.propagate_through_memory is True
        assert policy.propagate_through_calls is True
    
    def test_combine_taints_default(self):
        """Should combine taints by default."""
        from pyunidbg.analysis.taint import TaintPolicy
        policy = TaintPolicy()
        assert policy.combine_taints is True
    
    def test_clear_conditions_defaults(self):
        """Should have clear conditions defaults."""
        from pyunidbg.analysis.taint import TaintPolicy
        policy = TaintPolicy()
        assert policy.clear_on_constant is True
        assert policy.clear_on_xor_self is True
    
    def test_alert_conditions_defaults(self):
        """Should have alert conditions defaults."""
        from pyunidbg.analysis.taint import TaintPolicy
        policy = TaintPolicy()
        assert policy.alert_on_branch is True
        assert policy.alert_on_call is True
        assert policy.alert_on_memory is True
    
    def test_dangerous_functions(self):
        """Should have dangerous functions set."""
        from pyunidbg.analysis.taint import TaintPolicy
        policy = TaintPolicy()
        assert 'system' in policy.dangerous_functions
        assert 'exec' in policy.dangerous_functions
        assert 'strcpy' in policy.dangerous_functions


# ============================================================
# TaintState Dataclass Tests
# ============================================================

class TestTaintState:
    """Test TaintState dataclass."""
    
    def test_create_state(self):
        """Should create state with defaults."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        state = TaintState()
        assert state.color == TaintColor.NONE
        assert len(state.sources) == 0
    
    def test_state_with_color(self):
        """Should store color."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        state = TaintState(color=TaintColor.INPUT)
        assert state.color == TaintColor.INPUT
    
    def test_state_with_sources(self):
        """Should store sources."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        state = TaintState(color=TaintColor.INPUT, sources={"input1", "input2"})
        assert "input1" in state.sources
        assert "input2" in state.sources
    
    def test_state_pcs(self):
        """Should track PCs."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        state = TaintState(
            color=TaintColor.INPUT,
            first_tainted_pc=0x1000,
            last_modified_pc=0x2000
        )
        assert state.first_tainted_pc == 0x1000
        assert state.last_modified_pc == 0x2000


# ============================================================
# TaintMap Tests
# ============================================================

class TestTaintMap:
    """Test TaintMap class."""
    
    def test_create_map(self):
        """Should create taint map."""
        from pyunidbg.analysis.taint import TaintMap
        tmap = TaintMap()
        assert tmap is not None
    
    def test_custom_page_size(self):
        """Should accept custom page size."""
        from pyunidbg.analysis.taint import TaintMap
        tmap = TaintMap(page_size=8192)
        assert tmap.page_size == 8192
    
    def test_set_and_get_taint(self):
        """Should set and get taint."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        tmap = TaintMap()
        state = TaintState(color=TaintColor.INPUT)
        
        tmap.set_taint(0x1000, 4, state)
        retrieved = tmap.get_taint(0x1000)
        
        assert retrieved.color == TaintColor.INPUT
    
    def test_get_untainted_address(self):
        """Should return NONE for untainted address."""
        from pyunidbg.analysis.taint import TaintMap, TaintColor
        tmap = TaintMap()
        state = tmap.get_taint(0x9999)
        assert state.color == TaintColor.NONE
    
    def test_get_taint_range(self):
        """Should get combined taint for range."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        tmap = TaintMap()
        
        state1 = TaintState(color=TaintColor.INPUT)
        state2 = TaintState(color=TaintColor.NETWORK)
        
        tmap.set_taint(0x1000, 1, state1)
        tmap.set_taint(0x1001, 1, state2)
        
        combined = tmap.get_taint_range(0x1000, 2)
        assert TaintColor.INPUT in combined
        assert TaintColor.NETWORK in combined
    
    def test_clear_taint(self):
        """Should clear taint."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        tmap = TaintMap()
        state = TaintState(color=TaintColor.INPUT)
        
        tmap.set_taint(0x1000, 4, state)
        tmap.clear_taint(0x1000, 4)
        
        assert tmap.is_tainted(0x1000, 4) is False
    
    def test_is_tainted(self):
        """Should check if tainted."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        tmap = TaintMap()
        
        assert tmap.is_tainted(0x1000) is False
        
        state = TaintState(color=TaintColor.INPUT)
        tmap.set_taint(0x1000, 1, state)
        
        assert tmap.is_tainted(0x1000) is True
    
    def test_tainted_count(self):
        """Should track tainted byte count."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        tmap = TaintMap()
        
        assert tmap.tainted_count == 0
        
        state = TaintState(color=TaintColor.INPUT)
        tmap.set_taint(0x1000, 4, state)
        
        assert tmap.tainted_count == 4
    
    def test_get_tainted_ranges(self):
        """Should get tainted ranges."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        tmap = TaintMap()
        
        state = TaintState(color=TaintColor.INPUT)
        tmap.set_taint(0x1000, 4, state)
        
        ranges = tmap.get_tainted_ranges()
        assert len(ranges) >= 1


# ============================================================
# TaintEngine Initialization Tests
# ============================================================

class TestTaintEngineInit:
    """Test TaintEngine initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.arch = "arm64"
        emu._uc = Mock()
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        emu.uc.hook_del = Mock()
        return emu
    
    def test_create_engine(self, mock_emulator):
        """Should create engine."""
        from pyunidbg.analysis.taint import TaintEngine
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            assert engine is not None
    
    def test_stores_emulator(self, mock_emulator):
        """Should store emulator reference."""
        from pyunidbg.analysis.taint import TaintEngine
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            assert engine.emulator is mock_emulator
    
    def test_creates_taint_map(self, mock_emulator):
        """Should create taint map."""
        from pyunidbg.analysis.taint import TaintEngine, TaintMap
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            assert isinstance(engine._memory_taint, TaintMap)
    
    def test_creates_policy(self, mock_emulator):
        """Should create policy."""
        from pyunidbg.analysis.taint import TaintEngine, TaintPolicy
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            assert isinstance(engine.policy, TaintPolicy)
    
    def test_not_active_initially(self, mock_emulator):
        """Should not be active initially."""
        from pyunidbg.analysis.taint import TaintEngine
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            assert engine._active is False
    
    def test_empty_alerts(self, mock_emulator):
        """Should have empty alerts list."""
        from pyunidbg.analysis.taint import TaintEngine
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            assert engine.alerts == []
    
    def test_stats_initialized(self, mock_emulator):
        """Should initialize stats."""
        from pyunidbg.analysis.taint import TaintEngine
        with patch('pyunidbg.analysis.taint.Disassembler'):
            engine = TaintEngine(mock_emulator)
            stats = engine.stats
            assert stats['instructions_analyzed'] == 0
            assert stats['taints_propagated'] == 0
            assert stats['alerts_generated'] == 0


# ============================================================
# TaintEngine Source Management Tests
# ============================================================

class TestTaintEngineSources:
    """Test TaintEngine source management."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_add_source(self, engine):
        """Should add source."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="input", color=TaintColor.INPUT)
        engine.add_source(source)
        assert len(engine._sources) == 1
    
    def test_add_source_with_address(self, engine):
        """Should taint memory when source has address."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="input", color=TaintColor.INPUT, address=0x1000)
        engine.add_source(source)
        assert engine.is_memory_tainted(0x1000)
    
    def test_add_source_with_register(self, engine):
        """Should taint register when source has register."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="input", color=TaintColor.INPUT, register="x0")
        engine.add_source(source)
        assert engine.is_register_tainted("x0")
    
    def test_add_source_with_memory_range(self, engine):
        """Should taint memory range."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(
            name="buffer",
            color=TaintColor.INPUT,
            memory_range=(0x1000, 0x1010)
        )
        engine.add_source(source)
        assert engine.is_memory_tainted(0x1000)
        assert engine.is_memory_tainted(0x100f)
    
    def test_remove_source(self, engine):
        """Should remove source by name."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        source = TaintSource(name="input", color=TaintColor.INPUT)
        engine.add_source(source)
        result = engine.remove_source("input")
        assert result is True
        assert len(engine._sources) == 0
    
    def test_remove_nonexistent_source(self, engine):
        """Should return False for nonexistent source."""
        result = engine.remove_source("nonexistent")
        assert result is False


# ============================================================
# TaintEngine Sink Management Tests
# ============================================================

class TestTaintEngineSinks:
    """Test TaintEngine sink management."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_add_sink(self, engine):
        """Should add sink."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="dangerous")
        engine.add_sink(sink)
        assert len(engine._sinks) == 1
    
    def test_remove_sink(self, engine):
        """Should remove sink by name."""
        from pyunidbg.analysis.taint import TaintSink
        sink = TaintSink(name="dangerous")
        engine.add_sink(sink)
        result = engine.remove_sink("dangerous")
        assert result is True
        assert len(engine._sinks) == 0
    
    def test_remove_nonexistent_sink(self, engine):
        """Should return False for nonexistent sink."""
        result = engine.remove_sink("nonexistent")
        assert result is False


# ============================================================
# TaintEngine Convenience Methods Tests
# ============================================================

class TestTaintEngineConvenience:
    """Test TaintEngine convenience methods."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_taint_input(self, engine):
        """Should create input taint source."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_input(0x1000, 16)
        assert len(engine._sources) == 1
        assert engine._sources[0].color == TaintColor.INPUT
    
    def test_taint_network(self, engine):
        """Should create network taint source."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_network(0x2000, 32)
        assert len(engine._sources) == 1
        assert engine._sources[0].color == TaintColor.NETWORK
    
    def test_taint_register(self, engine):
        """Should create register taint source."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_register("x0")
        assert engine.is_register_tainted("x0")
    
    def test_taint_function_return(self, engine):
        """Should create function taint source."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_function_return("read")
        assert len(engine._sources) == 1
        assert engine._sources[0].function == "read"
    
    def test_add_dangerous_function(self, engine):
        """Should add dangerous function as sink."""
        engine.add_dangerous_function("system")
        assert len(engine._sinks) == 1
        assert engine._sinks[0].function == "system"
    
    def test_add_control_flow_sink(self, engine):
        """Should add control flow sink."""
        engine.add_control_flow_sink(0x1234)
        assert len(engine._sinks) == 1
        assert engine._sinks[0].address == 0x1234


# ============================================================
# TaintEngine Control Tests
# ============================================================

class TestTaintEngineControl:
    """Test TaintEngine start/stop/reset."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        emu.uc.hook_del = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_start(self, engine):
        """Should start tracking."""
        engine.start()
        assert engine._active is True
    
    def test_start_installs_hooks(self, engine):
        """Should install hooks on start."""
        engine.start()
        engine.emulator.uc.hook_add.assert_called()
    
    def test_start_twice(self, engine):
        """Should not re-start if already active."""
        engine.start()
        call_count = engine.emulator.uc.hook_add.call_count
        engine.start()
        assert engine.emulator.uc.hook_add.call_count == call_count
    
    def test_stop(self, engine):
        """Should stop tracking."""
        engine.start()
        engine.stop()
        assert engine._active is False
    
    def test_stop_removes_hooks(self, engine):
        """Should remove hooks on stop."""
        engine.start()
        engine.stop()
        engine.emulator.uc.hook_del.assert_called()
    
    def test_stop_not_started(self, engine):
        """Should handle stop when not started."""
        engine.stop()  # Should not raise
        assert engine._active is False
    
    def test_reset(self, engine):
        """Should reset state."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_register("x0")
        engine.reset()
        assert not engine.is_register_tainted("x0")
        assert len(engine._alerts) == 0


# ============================================================
# TaintEngine Query Methods Tests
# ============================================================

class TestTaintEngineQuery:
    """Test TaintEngine query methods."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_is_register_tainted(self, engine):
        """Should check register taint."""
        engine.taint_register("x0")
        assert engine.is_register_tainted("x0") is True
        assert engine.is_register_tainted("x1") is False
    
    def test_is_memory_tainted(self, engine):
        """Should check memory taint."""
        engine.taint_input(0x1000, 4)
        assert engine.is_memory_tainted(0x1000) is True
        assert engine.is_memory_tainted(0x9999) is False
    
    def test_get_taint_color_memory(self, engine):
        """Should get memory taint color."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_input(0x1000, 4)
        color = engine.get_taint_color(address=0x1000)
        assert color == TaintColor.INPUT
    
    def test_get_taint_color_register(self, engine):
        """Should get register taint color."""
        from pyunidbg.analysis.taint import TaintColor
        engine.taint_register("x0", color=TaintColor.NETWORK)
        color = engine.get_taint_color(reg="x0")
        assert color == TaintColor.NETWORK
    
    def test_get_taint_sources(self, engine):
        """Should get taint sources."""
        engine.taint_input(0x1000, 4, name="user_buffer")
        sources = engine.get_taint_sources(address=0x1000)
        assert "user_buffer" in sources


# ============================================================
# TaintEngine Callback Tests
# ============================================================

class TestTaintEngineCallbacks:
    """Test TaintEngine callback management."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_add_alert_callback(self, engine):
        """Should add alert callback."""
        callback = Mock()
        engine.add_alert_callback(callback)
        assert callback in engine._alert_callbacks
    
    def test_remove_alert_callback(self, engine):
        """Should remove alert callback."""
        callback = Mock()
        engine.add_alert_callback(callback)
        engine.remove_alert_callback(callback)
        assert callback not in engine._alert_callbacks


# ============================================================
# TaintEngine Reporting Tests
# ============================================================

class TestTaintEngineReporting:
    """Test TaintEngine reporting methods."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_print_summary(self, engine, capsys):
        """Should print summary."""
        engine.print_summary()
        captured = capsys.readouterr()
        assert "Taint Analysis Summary" in captured.out
    
    def test_print_tainted_registers(self, engine, capsys):
        """Should print tainted registers."""
        engine.taint_register("x0")
        engine.print_tainted_registers()
        captured = capsys.readouterr()
        assert "Tainted Registers" in captured.out
    
    def test_print_tainted_memory(self, engine, capsys):
        """Should print tainted memory."""
        engine.taint_input(0x1000, 4)
        engine.print_tainted_memory()
        captured = capsys.readouterr()
        assert "Tainted Memory" in captured.out
    
    def test_export_alerts(self, engine):
        """Should export alerts as dicts."""
        exports = engine.export_alerts()
        assert isinstance(exports, list)


# ============================================================
# TaintEngine Internal Methods Tests
# ============================================================

class TestTaintEngineInternal:
    """Test TaintEngine internal methods."""
    
    @pytest.fixture
    def engine(self):
        """Create engine with mock emulator."""
        from pyunidbg.analysis.taint import TaintEngine
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        emu.get_register = Mock(return_value=0x1000)
        
        with patch('pyunidbg.analysis.taint.Disassembler'):
            return TaintEngine(emu)
    
    def test_should_clear_taint_mov_const(self, engine):
        """Should clear taint on mov with constant."""
        result = engine._should_clear_taint('mov', ['x0', '#5'])
        assert result is True
    
    def test_should_clear_taint_movz(self, engine):
        """Should clear taint on movz with constant."""
        result = engine._should_clear_taint('movz', ['x0', '#0'])
        assert result is True
    
    def test_should_clear_taint_eor_self(self, engine):
        """Should clear taint on xor self."""
        result = engine._should_clear_taint('eor', ['x0', 'x0', 'x0'])
        assert result is True
    
    def test_should_not_clear_normal_instruction(self, engine):
        """Should not clear taint on normal instruction."""
        result = engine._should_clear_taint('add', ['x0', 'x1', '#5'])
        assert result is False
    
    def test_extract_memory_address_simple(self, engine):
        """Should extract memory address from [x0]."""
        addr = engine._extract_memory_address('[x0]')
        assert addr == 0x1000  # From mocked get_register
    
    def test_extract_memory_address_with_offset(self, engine):
        """Should extract memory address with offset."""
        addr = engine._extract_memory_address('[x0, #0x10]')
        assert addr == 0x1010
    
    def test_combine_taints(self, engine):
        """Should combine multiple taint states."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        state1 = TaintState(color=TaintColor.INPUT, sources={"s1"})
        state2 = TaintState(color=TaintColor.NETWORK, sources={"s2"})
        
        combined = engine._combine_taints(state1, state2)
        
        assert TaintColor.INPUT in combined.color
        assert TaintColor.NETWORK in combined.color
        assert "s1" in combined.sources
        assert "s2" in combined.sources
