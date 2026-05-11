"""
Comprehensive tests for pyunidbg/analysis/taint.py
Target: 100% coverage
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import time


class TestTaintColorEnum:
    """Tests for TaintColor enum."""
    
    def test_taint_color_values(self):
        """Test TaintColor enum values."""
        from pyunidbg.analysis.taint import TaintColor
        
        assert TaintColor.NONE.value == 0
        assert TaintColor.INPUT.value != 0
        assert TaintColor.NETWORK.value != 0
        assert TaintColor.FILE.value != 0
        assert TaintColor.ENV.value != 0
        assert TaintColor.HEAP.value != 0
        assert TaintColor.CRYPTO.value != 0
        assert TaintColor.SENSITIVE.value != 0
        assert TaintColor.CUSTOM1.value != 0
        assert TaintColor.CUSTOM2.value != 0
        assert TaintColor.CUSTOM3.value != 0
        assert TaintColor.CUSTOM4.value != 0
    
    def test_taint_color_combine(self):
        """Test combining taint colors."""
        from pyunidbg.analysis.taint import TaintColor
        
        combined = TaintColor.INPUT | TaintColor.NETWORK
        
        assert TaintColor.INPUT in combined
        assert TaintColor.NETWORK in combined
        assert TaintColor.FILE not in combined


class TestTaintSourceDataclass:
    """Tests for TaintSource dataclass."""
    
    def test_taint_source_minimal(self):
        """Test TaintSource with minimal fields."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        
        source = TaintSource(name="test", color=TaintColor.INPUT)
        
        assert source.name == "test"
        assert source.color == TaintColor.INPUT
        assert source.address is None
        assert source.register is None
        assert source.function is None
        assert source.memory_range is None
        assert source.description == ""
    
    def test_taint_source_all_fields(self):
        """Test TaintSource with all fields."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        
        source = TaintSource(
            name="input_data",
            color=TaintColor.NETWORK,
            address=0x1000,
            register="x0",
            function="read",
            memory_range=(0x2000, 0x3000),
            description="Network input"
        )
        
        assert source.name == "input_data"
        assert source.address == 0x1000
        assert source.register == "x0"
        assert source.function == "read"
        assert source.memory_range == (0x2000, 0x3000)
        assert source.description == "Network input"
    
    def test_taint_source_matches_address(self):
        """Test TaintSource matches with address."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        
        source = TaintSource(name="test", color=TaintColor.INPUT, address=0x1000)
        
        assert source.matches(addr=0x1000) is True
        assert source.matches(addr=0x2000) is False
    
    def test_taint_source_matches_register(self):
        """Test TaintSource matches with register."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        
        source = TaintSource(name="test", color=TaintColor.INPUT, register="x0")
        
        assert source.matches(reg="x0") is True
        assert source.matches(reg="x1") is False
    
    def test_taint_source_matches_memory_range(self):
        """Test TaintSource matches with memory range."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        
        source = TaintSource(name="test", color=TaintColor.INPUT, memory_range=(0x1000, 0x2000))
        
        assert source.matches(addr=0x1000) is True
        assert source.matches(addr=0x1500) is True
        assert source.matches(addr=0x1fff) is True
        assert source.matches(addr=0x2000) is False  # Exclusive end
        assert source.matches(addr=0x500) is False
    
    def test_taint_source_matches_none(self):
        """Test TaintSource matches returns False for no match."""
        from pyunidbg.analysis.taint import TaintSource, TaintColor
        
        source = TaintSource(name="test", color=TaintColor.INPUT)
        
        assert source.matches() is False
        assert source.matches(addr=0x1000) is False


class TestTaintSinkDataclass:
    """Tests for TaintSink dataclass."""
    
    def test_taint_sink_minimal(self):
        """Test TaintSink with minimal fields."""
        from pyunidbg.analysis.taint import TaintSink, TaintColor
        
        sink = TaintSink(name="dangerous_func")
        
        assert sink.name == "dangerous_func"
        assert sink.address is None
        assert sink.register is None
        assert sink.function is None
        assert sink.severity == "high"
    
    def test_taint_sink_all_fields(self):
        """Test TaintSink with all fields."""
        from pyunidbg.analysis.taint import TaintSink, TaintColor
        
        sink = TaintSink(
            name="system_call",
            address=0x5000,
            register="x0",
            function="system",
            memory_range=(0x6000, 0x7000),
            alert_colors=TaintColor.NETWORK | TaintColor.INPUT,
            severity="critical",
            description="Dangerous system call"
        )
        
        assert sink.name == "system_call"
        assert sink.address == 0x5000
        assert sink.function == "system"
        assert sink.severity == "critical"
    
    def test_taint_sink_matches_address(self):
        """Test TaintSink matches with address."""
        from pyunidbg.analysis.taint import TaintSink
        
        sink = TaintSink(name="test", address=0x5000)
        
        assert sink.matches(addr=0x5000) is True
        assert sink.matches(addr=0x6000) is False
    
    def test_taint_sink_matches_register(self):
        """Test TaintSink matches with register."""
        from pyunidbg.analysis.taint import TaintSink
        
        sink = TaintSink(name="test", register="x0")
        
        assert sink.matches(reg="x0") is True
        assert sink.matches(reg="x1") is False
    
    def test_taint_sink_matches_memory_range(self):
        """Test TaintSink matches with memory range."""
        from pyunidbg.analysis.taint import TaintSink
        
        sink = TaintSink(name="test", memory_range=(0x5000, 0x6000))
        
        assert sink.matches(addr=0x5000) is True
        assert sink.matches(addr=0x5fff) is True
        assert sink.matches(addr=0x6000) is False


class TestTaintAlertDataclass:
    """Tests for TaintAlert dataclass."""
    
    def test_taint_alert_creation(self):
        """Test TaintAlert creation."""
        from pyunidbg.analysis.taint import TaintAlert, TaintSource, TaintSink, TaintColor
        
        source = TaintSource(name="input", color=TaintColor.INPUT)
        sink = TaintSink(name="system")
        
        alert = TaintAlert(
            source=source,
            sink=sink,
            color=TaintColor.INPUT,
            address=0x1234,
            timestamp=12345.0
        )
        
        assert alert.source == source
        assert alert.sink == sink
        assert alert.color == TaintColor.INPUT
        assert alert.address == 0x1234
        assert alert.flow_path == []
    
    def test_taint_alert_str(self):
        """Test TaintAlert string representation."""
        from pyunidbg.analysis.taint import TaintAlert, TaintSource, TaintSink, TaintColor
        
        source = TaintSource(name="user_input", color=TaintColor.INPUT)
        sink = TaintSink(name="dangerous_exec")
        
        alert = TaintAlert(
            source=source,
            sink=sink,
            color=TaintColor.INPUT,
            address=0xabc,
            timestamp=0.0
        )
        
        s = str(alert)
        assert "TAINT ALERT" in s
        assert "user_input" in s
        assert "dangerous_exec" in s
        assert "0xabc" in s


class TestTaintPolicyClass:
    """Tests for TaintPolicy class."""
    
    def test_taint_policy_defaults(self):
        """Test TaintPolicy default values."""
        from pyunidbg.analysis.taint import TaintPolicy
        
        policy = TaintPolicy()
        
        assert policy.propagate_through_arithmetic is True
        assert policy.propagate_through_logic is True
        assert policy.propagate_through_memory is True
        assert policy.propagate_through_calls is True
        assert policy.combine_taints is True
        assert policy.clear_on_constant is True
        assert policy.clear_on_xor_self is True
        assert policy.alert_on_branch is True
        assert policy.alert_on_call is True
        assert policy.alert_on_memory is True
    
    def test_taint_policy_dangerous_functions(self):
        """Test TaintPolicy dangerous functions set."""
        from pyunidbg.analysis.taint import TaintPolicy
        
        policy = TaintPolicy()
        
        assert 'system' in policy.dangerous_functions
        assert 'exec' in policy.dangerous_functions
        assert 'strcpy' in policy.dangerous_functions
        assert 'gets' in policy.dangerous_functions


class TestTaintStateDataclass:
    """Tests for TaintState dataclass."""
    
    def test_taint_state_defaults(self):
        """Test TaintState default values."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        
        state = TaintState()
        
        assert state.color == TaintColor.NONE
        assert state.sources == set()
        assert state.first_tainted_pc == 0
        assert state.last_modified_pc == 0
        assert state.propagation_count == 0
    
    def test_taint_state_custom(self):
        """Test TaintState with custom values."""
        from pyunidbg.analysis.taint import TaintState, TaintColor
        
        state = TaintState(
            color=TaintColor.NETWORK,
            sources={"net_input"},
            first_tainted_pc=0x1000,
            last_modified_pc=0x2000,
            propagation_count=5
        )
        
        assert state.color == TaintColor.NETWORK
        assert "net_input" in state.sources


class TestTaintMapClass:
    """Tests for TaintMap class."""
    
    def test_taint_map_creation(self):
        """Test TaintMap creation."""
        from pyunidbg.analysis.taint import TaintMap
        
        tm = TaintMap()
        
        assert tm.page_size == 4096
        assert tm.tainted_count == 0
    
    def test_taint_map_custom_page_size(self):
        """Test TaintMap with custom page size."""
        from pyunidbg.analysis.taint import TaintMap
        
        tm = TaintMap(page_size=8192)
        
        assert tm.page_size == 8192
    
    def test_taint_map_set_and_get(self):
        """Test setting and getting taint."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        
        tm = TaintMap()
        state = TaintState(color=TaintColor.INPUT)
        
        tm.set_taint(0x1000, 4, state)
        
        retrieved = tm.get_taint(0x1000)
        assert retrieved.color == TaintColor.INPUT
    
    def test_taint_map_tainted_count(self):
        """Test tainted count is accurate."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        
        tm = TaintMap()
        state = TaintState(color=TaintColor.INPUT)
        
        tm.set_taint(0x1000, 10, state)
        
        assert tm.tainted_count == 10
    
    def test_taint_map_get_taint_range(self):
        """Test getting combined taint for range."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        
        tm = TaintMap()
        
        tm.set_taint(0x1000, 2, TaintState(color=TaintColor.INPUT))
        tm.set_taint(0x1002, 2, TaintState(color=TaintColor.NETWORK))
        
        combined = tm.get_taint_range(0x1000, 4)
        
        assert TaintColor.INPUT in combined
        assert TaintColor.NETWORK in combined
    
    def test_taint_map_clear_taint(self):
        """Test clearing taint."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        
        tm = TaintMap()
        tm.set_taint(0x1000, 4, TaintState(color=TaintColor.INPUT))
        
        assert tm.tainted_count == 4
        
        tm.clear_taint(0x1000, 2)
        
        assert tm.tainted_count == 2
        assert tm.get_taint(0x1000).color == TaintColor.NONE
        assert tm.get_taint(0x1002).color == TaintColor.INPUT
    
    def test_taint_map_is_tainted(self):
        """Test is_tainted check."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        
        tm = TaintMap()
        tm.set_taint(0x1000, 4, TaintState(color=TaintColor.INPUT))
        
        assert tm.is_tainted(0x1000) is True
        assert tm.is_tainted(0x1000, 4) is True
        assert tm.is_tainted(0x2000) is False
    
    def test_taint_map_get_tainted_ranges(self):
        """Test getting tainted ranges."""
        from pyunidbg.analysis.taint import TaintMap, TaintState, TaintColor
        
        tm = TaintMap()
        tm.set_taint(0x1000, 4, TaintState(color=TaintColor.INPUT))
        tm.set_taint(0x2000, 2, TaintState(color=TaintColor.NETWORK))
        
        ranges = tm.get_tainted_ranges()
        
        assert len(ranges) >= 2
    
    def test_taint_map_get_untainted(self):
        """Test getting untainted address."""
        from pyunidbg.analysis.taint import TaintMap, TaintColor
        
        tm = TaintMap()
        
        state = tm.get_taint(0x9999)
        assert state.color == TaintColor.NONE


class TestTaintEngineInit:
    """Tests for TaintEngine initialization."""
    
    def test_engine_creation(self):
        """Test TaintEngine creation."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        assert engine.emulator is emu
        assert engine._active is False
        assert len(engine._alerts) == 0
    
    def test_engine_properties(self):
        """Test TaintEngine properties."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        alerts = engine.alerts
        assert alerts == []
        
        stats = engine.stats
        assert 'instructions_analyzed' in stats


class TestTaintEngineSourceSinkManagement:
    """Tests for source/sink management."""
    
    def test_add_source(self):
        """Test adding taint source."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSource, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        source = TaintSource(name="test", color=TaintColor.INPUT)
        
        engine.add_source(source)
        
        assert len(engine._sources) == 1
    
    def test_add_source_with_address(self):
        """Test adding source with address taints memory."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSource, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        source = TaintSource(name="test", color=TaintColor.INPUT, address=0x1000)
        
        engine.add_source(source)
        
        assert engine._memory_taint.is_tainted(0x1000)
    
    def test_add_source_with_register(self):
        """Test adding source with register."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSource, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        source = TaintSource(name="test", color=TaintColor.INPUT, register="x0")
        
        engine.add_source(source)
        
        assert engine.is_register_tainted("x0")
    
    def test_add_source_with_memory_range(self):
        """Test adding source with memory range."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSource, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        source = TaintSource(name="test", color=TaintColor.INPUT, memory_range=(0x1000, 0x1010))
        
        engine.add_source(source)
        
        assert engine.is_memory_tainted(0x1000)
        assert engine.is_memory_tainted(0x100f)
    
    def test_add_sink(self):
        """Test adding taint sink."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSink
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        sink = TaintSink(name="dangerous")
        
        engine.add_sink(sink)
        
        assert len(engine._sinks) == 1
    
    def test_remove_source(self):
        """Test removing source by name."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSource, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.add_source(TaintSource(name="src1", color=TaintColor.INPUT))
        engine.add_source(TaintSource(name="src2", color=TaintColor.NETWORK))
        
        result = engine.remove_source("src1")
        
        assert result is True
        assert len(engine._sources) == 1
    
    def test_remove_source_not_found(self):
        """Test removing non-existent source."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        result = engine.remove_source("nonexistent")
        
        assert result is False
    
    def test_remove_sink(self):
        """Test removing sink by name."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSink
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.add_sink(TaintSink(name="sink1"))
        engine.add_sink(TaintSink(name="sink2"))
        
        result = engine.remove_sink("sink1")
        
        assert result is True
        assert len(engine._sinks) == 1
    
    def test_remove_sink_not_found(self):
        """Test removing non-existent sink."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        result = engine.remove_sink("nonexistent")
        
        assert result is False


class TestTaintEngineConvenienceMethods:
    """Tests for convenience taint methods."""
    
    def test_taint_input(self):
        """Test taint_input convenience method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.taint_input(0x1000, 16)
        
        assert len(engine._sources) == 1
        assert engine.is_memory_tainted(0x1000, 16)
    
    def test_taint_network(self):
        """Test taint_network convenience method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.taint_network(0x2000, 32, name="packet")
        
        assert len(engine._sources) == 1
        src = engine._sources[0]
        assert src.color == TaintColor.NETWORK
    
    def test_taint_register(self):
        """Test taint_register convenience method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.taint_register("x5", color=TaintColor.NETWORK)
        
        assert engine.is_register_tainted("x5")
    
    def test_taint_function_return(self):
        """Test taint_function_return convenience method."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.taint_function_return("read")
        
        assert len(engine._sources) == 1
        assert engine._sources[0].function == "read"
    
    def test_add_dangerous_function(self):
        """Test add_dangerous_function convenience method."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.add_dangerous_function("custom_exec", severity="critical")
        
        assert len(engine._sinks) == 1
        assert engine._sinks[0].function == "custom_exec"
        assert engine._sinks[0].severity == "critical"
    
    def test_add_control_flow_sink(self):
        """Test add_control_flow_sink convenience method."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine.add_control_flow_sink(0x5000, name="jump_target")
        
        assert len(engine._sinks) == 1
        assert engine._sinks[0].address == 0x5000


class TestTaintEngineControl:
    """Tests for engine control methods."""
    
    def test_start(self):
        """Test starting taint tracking."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        emu.uc.hook_add = Mock(return_value=1)
        
        engine = TaintEngine(emu)
        engine.start()
        
        assert engine._active is True
        assert emu.uc.hook_add.call_count == 3  # code, mem_read, mem_write
    
    def test_start_already_active(self):
        """Test starting when already active."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._active = True
        
        engine.start()  # Should return early
        
        assert engine._active is True
    
    def test_stop(self):
        """Test stopping taint tracking."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        emu.uc = Mock()
        
        engine = TaintEngine(emu)
        engine._active = True
        engine._code_hook = 1
        engine._mem_read_hook = 2
        engine._mem_write_hook = 3
        
        engine.stop()
        
        assert engine._active is False
        assert emu.uc.hook_del.call_count == 3
    
    def test_stop_not_active(self):
        """Test stopping when not active."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        engine.stop()  # Should return early
        
        assert engine._active is False
    
    def test_reset(self):
        """Test resetting taint state."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor, TaintState
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        # Add some state
        engine._memory_taint.set_taint(0x1000, 4, TaintState(color=TaintColor.INPUT))
        engine._register_taint['x0'] = TaintState(color=TaintColor.INPUT)
        engine._stats['instructions_analyzed'] = 100
        
        engine.reset()
        
        assert engine._memory_taint.tainted_count == 0
        assert len(engine._register_taint) == 0
        assert engine._stats['instructions_analyzed'] == 0


class TestTaintEngineTaintOperations:
    """Tests for internal taint operations."""
    
    def test_taint_memory(self):
        """Test _taint_memory method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._taint_memory(0x1000, 8, TaintColor.INPUT, "test_source", pc=0x500)
        
        assert engine._memory_taint.is_tainted(0x1000, 8)
    
    def test_taint_register(self):
        """Test _taint_register method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._taint_register("X0", TaintColor.NETWORK, "net_source")
        
        # Should be lowercased
        state = engine._register_taint.get("x0")
        assert state is not None
        assert state.color == TaintColor.NETWORK
    
    def test_get_reg_taint(self):
        """Test _get_reg_taint method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor, TaintState
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._register_taint['x5'] = TaintState(color=TaintColor.FILE)
        
        state = engine._get_reg_taint("X5")  # Test case insensitivity
        assert state.color == TaintColor.FILE
        
        # Non-existent register
        state2 = engine._get_reg_taint("x9")
        assert state2.color == TaintColor.NONE
    
    def test_clear_reg_taint(self):
        """Test _clear_reg_taint method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._register_taint['x0'] = TaintState(color=TaintColor.INPUT)
        
        engine._clear_reg_taint("X0")
        
        assert 'x0' not in engine._register_taint
    
    def test_clear_reg_taint_not_present(self):
        """Test clearing taint from register that's not tainted."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        # Should not raise
        engine._clear_reg_taint("x5")
    
    def test_combine_taints(self):
        """Test _combine_taints method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        state1 = TaintState(color=TaintColor.INPUT, sources={"src1"}, propagation_count=2)
        state2 = TaintState(color=TaintColor.NETWORK, sources={"src2"}, propagation_count=5)
        
        combined = engine._combine_taints(state1, state2)
        
        assert TaintColor.INPUT in combined.color
        assert TaintColor.NETWORK in combined.color
        assert "src1" in combined.sources
        assert "src2" in combined.sources
        assert combined.propagation_count == 6


class TestTaintEngineInstructionAnalysis:
    """Tests for instruction analysis."""
    
    def test_on_instruction_not_active(self):
        """Test _on_instruction when not active."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._active = False
        
        # Should return early
        engine._on_instruction(None, 0x1000, 4, None)
        
        assert engine._stats['instructions_analyzed'] == 0
    
    def test_should_clear_taint_mov_const(self):
        """Test _should_clear_taint for mov reg, #const."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        assert engine._should_clear_taint("mov", ["x0", "#0x10"]) is True
        assert engine._should_clear_taint("movz", ["x1", "#100"]) is True
        assert engine._should_clear_taint("mov", ["x0", "x1"]) is False
    
    def test_should_clear_taint_xor_self(self):
        """Test _should_clear_taint for eor reg, reg, reg."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        assert engine._should_clear_taint("eor", ["x0", "x1", "x1"]) is True
        assert engine._should_clear_taint("eor", ["x0", "x1", "x2"]) is False
    
    def test_extract_memory_address(self):
        """Test _extract_memory_address method."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        emu.get_register = Mock(return_value=0x1000)
        
        engine = TaintEngine(emu)
        
        addr = engine._extract_memory_address("[x0, #0x10]")
        assert addr == 0x1010
        
        addr2 = engine._extract_memory_address("[x1]")
        assert addr2 == 0x1000
    
    def test_extract_memory_address_no_match(self):
        """Test _extract_memory_address with no bracket."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        addr = engine._extract_memory_address("x0")
        assert addr is None
    
    def test_extract_memory_address_exception(self):
        """Test _extract_memory_address with register exception."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        emu.get_register = Mock(side_effect=Exception("Unknown register"))
        
        engine = TaintEngine(emu)
        
        addr = engine._extract_memory_address("[x0]")
        assert addr is None


class TestTaintEngineAlerts:
    """Tests for alert generation."""
    
    def test_generate_alert(self):
        """Test _generate_alert method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSource, TaintSink, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._sources.append(TaintSource(name="test_src", color=TaintColor.INPUT))
        
        sink = TaintSink(name="test_sink")
        
        engine._generate_alert(0x1000, TaintColor.INPUT, {"test_src"}, sink)
        
        assert len(engine._alerts) == 1
        assert engine._stats['alerts_generated'] == 1
    
    def test_generate_alert_unknown_source(self):
        """Test _generate_alert with unknown source."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSink, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        sink = TaintSink(name="test_sink")
        
        engine._generate_alert(0x1000, TaintColor.INPUT, {"unknown"}, sink)
        
        assert len(engine._alerts) == 1
    
    def test_generate_alert_empty_sources(self):
        """Test _generate_alert with empty sources."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSink, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        sink = TaintSink(name="test_sink")
        
        engine._generate_alert(0x1000, TaintColor.INPUT, set(), sink)
        
        assert len(engine._alerts) == 1
    
    def test_alert_callback(self):
        """Test alert callback is called."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSink, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        callback_called = []
        def callback(alert):
            callback_called.append(alert)
        
        engine.add_alert_callback(callback)
        
        sink = TaintSink(name="test_sink")
        engine._generate_alert(0x1000, TaintColor.INPUT, {"src"}, sink)
        
        assert len(callback_called) == 1
    
    def test_alert_callback_exception(self):
        """Test alert callback exception is handled."""
        from pyunidbg.analysis.taint import TaintEngine, TaintSink, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        def bad_callback(alert):
            raise RuntimeError("Callback error")
        
        engine.add_alert_callback(bad_callback)
        
        sink = TaintSink(name="test_sink")
        # Should not raise
        engine._generate_alert(0x1000, TaintColor.INPUT, {"src"}, sink)


class TestTaintEngineMemoryHooks:
    """Tests for memory hooks."""
    
    def test_on_mem_read_not_active(self):
        """Test _on_mem_read when not active."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._active = False
        
        # Should return early
        engine._on_mem_read(None, 0, 0x1000, 4, 0, None)
    
    def test_on_mem_write_not_active(self):
        """Test _on_mem_write when not active."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._active = False
        
        # Should return early
        engine._on_mem_write(None, 0, 0x1000, 4, 0, None)


class TestTaintEngineCallbackManagement:
    """Tests for callback management."""
    
    def test_add_alert_callback(self):
        """Test adding alert callback."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        def callback(alert): pass
        
        engine.add_alert_callback(callback)
        
        assert callback in engine._alert_callbacks
    
    def test_remove_alert_callback(self):
        """Test removing alert callback."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        def callback(alert): pass
        
        engine.add_alert_callback(callback)
        engine.remove_alert_callback(callback)
        
        assert callback not in engine._alert_callbacks
    
    def test_remove_alert_callback_not_present(self):
        """Test removing callback that's not present."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        def callback(alert): pass
        
        # Should not raise
        engine.remove_alert_callback(callback)


class TestTaintEngineQueryMethods:
    """Tests for query methods."""
    
    def test_is_register_tainted(self):
        """Test is_register_tainted method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._register_taint['x0'] = TaintState(color=TaintColor.INPUT)
        
        assert engine.is_register_tainted("x0") is True
        assert engine.is_register_tainted("x1") is False
    
    def test_is_memory_tainted(self):
        """Test is_memory_tainted method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._memory_taint.set_taint(0x1000, 4, TaintState(color=TaintColor.INPUT))
        
        assert engine.is_memory_tainted(0x1000) is True
        assert engine.is_memory_tainted(0x2000) is False
    
    def test_get_taint_color_address(self):
        """Test get_taint_color for address."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._memory_taint.set_taint(0x1000, 4, TaintState(color=TaintColor.NETWORK))
        
        color = engine.get_taint_color(address=0x1000)
        assert color == TaintColor.NETWORK
    
    def test_get_taint_color_register(self):
        """Test get_taint_color for register."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._register_taint['x0'] = TaintState(color=TaintColor.FILE)
        
        color = engine.get_taint_color(reg="x0")
        assert color == TaintColor.FILE
    
    def test_get_taint_color_none(self):
        """Test get_taint_color with no args."""
        from pyunidbg.analysis.taint import TaintEngine, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        color = engine.get_taint_color()
        assert color == TaintColor.NONE
    
    def test_get_taint_sources_address(self):
        """Test get_taint_sources for address."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._memory_taint.set_taint(0x1000, 1, TaintState(color=TaintColor.INPUT, sources={"src1"}))
        
        sources = engine.get_taint_sources(address=0x1000)
        assert "src1" in sources
    
    def test_get_taint_sources_register(self):
        """Test get_taint_sources for register."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._register_taint['x0'] = TaintState(color=TaintColor.INPUT, sources={"src2"})
        
        sources = engine.get_taint_sources(reg="x0")
        assert "src2" in sources
    
    def test_get_taint_sources_none(self):
        """Test get_taint_sources with no args."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        sources = engine.get_taint_sources()
        assert sources == set()


class TestTaintEngineReporting:
    """Tests for reporting methods."""
    
    def test_print_summary(self, capsys):
        """Test print_summary method."""
        from pyunidbg.analysis.taint import TaintEngine
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._stats['instructions_analyzed'] = 100
        
        engine.print_summary()
        
        captured = capsys.readouterr()
        assert "Taint Analysis Summary" in captured.out
        assert "100" in captured.out
    
    def test_print_tainted_registers(self, capsys):
        """Test print_tainted_registers method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._register_taint['x0'] = TaintState(color=TaintColor.INPUT, sources={"test"})
        
        engine.print_tainted_registers()
        
        captured = capsys.readouterr()
        assert "Tainted Registers" in captured.out
        assert "x0" in captured.out
    
    def test_print_tainted_memory(self, capsys):
        """Test print_tainted_memory method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintState, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        engine._memory_taint.set_taint(0x1000, 4, TaintState(color=TaintColor.INPUT))
        
        engine.print_tainted_memory()
        
        captured = capsys.readouterr()
        assert "Tainted Memory" in captured.out
    
    def test_export_alerts(self):
        """Test export_alerts method."""
        from pyunidbg.analysis.taint import TaintEngine, TaintAlert, TaintSource, TaintSink, TaintColor
        
        emu = Mock()
        emu.arch = "arm64"
        
        engine = TaintEngine(emu)
        
        alert = TaintAlert(
            source=TaintSource(name="src", color=TaintColor.INPUT),
            sink=TaintSink(name="sink"),
            color=TaintColor.INPUT,
            address=0x1000,
            timestamp=12345.0
        )
        engine._alerts.append(alert)
        
        exported = engine.export_alerts()
        
        assert len(exported) == 1
        assert exported[0]['source'] == 'src'
        assert exported[0]['sink'] == 'sink'
        assert exported[0]['address'] == 0x1000
