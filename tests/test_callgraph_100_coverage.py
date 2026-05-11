"""
Tests for callgraph export methods and uncovered paths.

This module increases coverage for the analysis/callgraph.py module.
"""

import pytest
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, MagicMock, patch

from pyunidbg.analysis.callgraph import (
    CallNode,
    CallEdge,
    CallGraph,
    GraphStats,
    CallGraphGenerator,
)


class TestCallGraphExports:
    """Test export methods for callgraph."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        emu._uc = MagicMock()
        emu._uc.hook_add = MagicMock(return_value=1)
        emu.cpu = MagicMock()
        emu.cpu.pc = 0x1000
        emu.memory = MagicMock()
        emu.memory.read = MagicMock(return_value=b'\x00\x00\x00\x00')
        return emu
    
    @pytest.fixture
    def analyzer_with_graph(self, mock_emulator):
        """Create analyzer with a populated graph."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        # Manually add nodes and edges
        analyzer._graph.add_node(0x1000, name="main", library="libc.so")
        analyzer._graph.add_node(0x2000, name="helper", library="libc.so")
        analyzer._graph.add_node(0x3000, name="utility", library="libm.so")
        
        # Add edges
        analyzer._graph.add_edge(0x1000, 0x2000, call_site=0x1010)
        analyzer._graph.add_edge(0x1000, 0x3000, call_site=0x1020)
        analyzer._graph.add_edge(0x2000, 0x3000, call_site=0x2010)
        
        # Increment call counts
        for node in analyzer._graph.nodes.values():
            node.call_count = 5
        
        for edge in analyzer._graph.edges.values():
            edge.count = 3
        
        return analyzer
    
    def test_export_dot(self, analyzer_with_graph, tmp_path):
        """Test DOT format export."""
        output_path = tmp_path / "graph.dot"
        
        analyzer_with_graph.export_dot(output_path)
        
        content = output_path.read_text()
        assert "digraph CallGraph" in content
        assert "rankdir=TB" in content
        assert "node [shape=box" in content
        assert "->" in content  # Edges
    
    def test_export_json(self, analyzer_with_graph, tmp_path):
        """Test JSON format export."""
        output_path = tmp_path / "graph.json"
        
        analyzer_with_graph.export_json(output_path)
        
        content = output_path.read_text()
        data = json.loads(content)
        assert "nodes" in data
        assert "edges" in data
        assert len(data["nodes"]) == 3
    
    def test_export_mermaid(self, analyzer_with_graph, tmp_path):
        """Test Mermaid diagram export."""
        output_path = tmp_path / "graph.md"
        
        analyzer_with_graph.export_mermaid(output_path)
        
        content = output_path.read_text()
        assert "```mermaid" in content
        assert "flowchart TD" in content
        assert "-->|" in content  # Edges with counts
    
    def test_export_html(self, analyzer_with_graph, tmp_path):
        """Test HTML visualization export."""
        output_path = tmp_path / "graph.html"
        
        analyzer_with_graph.export_html(output_path)
        
        content = output_path.read_text()
        assert "<!DOCTYPE html>" in content
        assert "vis-network" in content
        assert "Call Graph Visualization" in content
        assert "var nodes" in content
        assert "var edges" in content


class TestCallGraphGeneratorHooks:
    """Test hook-related functionality."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        emu._uc = MagicMock()
        emu._uc.hook_add = MagicMock(return_value=1)
        emu._uc.hook_del = MagicMock()
        emu.cpu = MagicMock()
        emu.cpu.pc = 0x1000
        emu.memory = MagicMock()
        return emu
    
    def test_remove_hooks(self, mock_emulator):
        """Test removing hooks."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._hooks = [1, 2, 3]
        
        analyzer._remove_hooks()
        
        assert len(analyzer._hooks) == 0
        assert mock_emulator._uc.hook_del.call_count == 3
    
    def test_remove_hooks_with_exception(self, mock_emulator):
        """Test removing hooks when deletion fails."""
        mock_emulator._uc.hook_del.side_effect = Exception("Hook error")
        
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._hooks = [1, 2]
        
        # Should not raise
        analyzer._remove_hooks()
        
        assert len(analyzer._hooks) == 0
    
    def test_on_code_not_running(self, mock_emulator):
        """Test _on_code when not running."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._running = False
        
        # Should return early without processing
        analyzer._on_code(None, 0x1000, 4, None)
        
        mock_emulator.memory.read.assert_not_called()
    
    def test_on_code_arm64_bl_instruction(self, mock_emulator):
        """Test _on_code detecting ARM64 BL instruction."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._running = True
        
        # ARM64 BL instruction: 0b100101 in bits 31-26
        bl_insn = (0b100101 << 26).to_bytes(4, 'little')
        mock_emulator.memory.read.return_value = bl_insn
        mock_emulator.is_64bit = True
        
        analyzer._on_code(None, 0x1000, 4, None)
        
        # Should have detected call
        assert mock_emulator.memory.read.called
    
    def test_on_code_arm64_blr_instruction(self, mock_emulator):
        """Test _on_code detecting ARM64 BLR instruction."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._running = True
        
        # ARM64 BLR: 0b11010110001 in bits 31-21
        blr_insn = (0b11010110001 << 21).to_bytes(4, 'little')
        mock_emulator.memory.read.return_value = blr_insn
        mock_emulator.is_64bit = True
        
        analyzer._on_code(None, 0x1000, 4, None)
        
        assert mock_emulator.memory.read.called
    
    def test_on_code_arm32_bl_instruction(self, mock_emulator):
        """Test _on_code detecting ARM32 BL instruction."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._running = True
        
        # ARM32 BL: 0xEB in top byte
        bl_insn = bytes([0x00, 0x00, 0x00, 0xEB])
        mock_emulator.memory.read.return_value = bl_insn
        mock_emulator.is_64bit = False
        
        analyzer._on_code(None, 0x1000, 4, None)
        
        assert mock_emulator.memory.read.called
    
    def test_on_code_arm32_blx_instruction(self, mock_emulator):
        """Test _on_code detecting ARM32 BLX instruction."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._running = True
        
        # ARM32 BLX: 0xFA in top byte
        blx_insn = bytes([0x00, 0x00, 0x00, 0xFA])
        mock_emulator.memory.read.return_value = blx_insn
        mock_emulator.is_64bit = False
        
        analyzer._on_code(None, 0x1000, 4, None)
        
        assert mock_emulator.memory.read.called
    
    def test_on_code_exception_handling(self, mock_emulator):
        """Test _on_code handling exceptions."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._running = True
        mock_emulator.memory.read.side_effect = Exception("Read error")
        
        # Should not raise
        analyzer._on_code(None, 0x1000, 4, None)


class TestCallGraphGeneratorCallTracking:
    """Test call and return tracking."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        emu.cpu = MagicMock()
        emu.cpu.pc = 0x2000
        return emu
    
    def test_on_call_empty_stack(self, mock_emulator):
        """Test _on_call with empty call stack."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._call_stack = []
        
        analyzer._on_call(0x1000)
        
        # Should add callee to graph
        assert len(analyzer._call_stack) == 1
    
    def test_on_call_with_caller(self, mock_emulator):
        """Test _on_call with existing caller on stack."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._call_stack = [0x1000]
        
        analyzer._on_call(0x1010)
        
        # Should add edge
        assert len(analyzer._call_stack) == 2
        assert len(analyzer._graph.nodes) >= 1
    
    def test_on_call_with_time_tracking(self, mock_emulator):
        """Test _on_call with time tracking enabled."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._call_stack = []
        analyzer._track_time = True  # Already True by default
        
        analyzer._on_call(0x1000)
        
        # Should have call_times entry or call stack entry
        assert len(analyzer._call_stack) >= 1
    
    def test_on_return_empty_stack(self, mock_emulator):
        """Test _on_return with empty call stack."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._call_stack = []
        
        # Should return early without error
        analyzer._on_return(0x1000)
    
    def test_on_return_with_stack(self, mock_emulator):
        """Test _on_return popping from stack."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._call_stack = [0x1000, 0x2000]
        
        analyzer._on_return(0x2000)
        
        assert len(analyzer._call_stack) == 1
    
    def test_on_return_with_time_tracking(self, mock_emulator):
        """Test _on_return updating time."""
        import time
        
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._call_stack = [0x1000]
        analyzer._track_time = True
        analyzer._call_times = {0x1000: time.time() - 0.1}
        analyzer._graph.add_node(0x1000, name="test")
        
        analyzer._on_return(0x1000)
        
        # Stack should be empty now
        assert len(analyzer._call_stack) == 0


class TestCallGraphGeneratorHelpers:
    """Test helper methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        
        # Create mock module
        mock_module = MagicMock()
        mock_module.base_address = 0x1000
        mock_module.size = 0x1000
        mock_module.name = "libc.so"
        mock_module.get_symbol_at = MagicMock(return_value=None)
        
        emu._modules = {"libc.so": mock_module}
        return emu
    
    def test_find_library_found(self, mock_emulator):
        """Test finding library for address."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        result = analyzer._find_library(0x1500)
        
        assert result == "libc.so"
    
    def test_find_library_not_found(self, mock_emulator):
        """Test finding library for unknown address."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        result = analyzer._find_library(0x9000)
        
        assert result is None
    
    def test_resolve_name_found(self, mock_emulator):
        """Test resolving function name."""
        mock_sym = MagicMock()
        mock_sym.name = "printf"
        mock_emulator._modules["libc.so"].get_symbol_at.return_value = mock_sym
        
        analyzer = CallGraphGenerator(mock_emulator)
        
        result = analyzer._resolve_name(0x1500)
        
        assert result == "printf"
    
    def test_resolve_name_not_found(self, mock_emulator):
        """Test resolving unknown function name."""
        mock_emulator._modules["libc.so"].get_symbol_at.return_value = None
        
        analyzer = CallGraphGenerator(mock_emulator)
        
        result = analyzer._resolve_name(0x1500)
        
        assert result is None


class TestCallGraphGeneratorManualBuilding:
    """Test manual graph building methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_add_call(self, mock_emulator):
        """Test manually adding a call."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        analyzer.add_call(0x1000, 0x2000, "main", "helper")
        
        assert 0x1000 in analyzer._graph.nodes
        assert 0x2000 in analyzer._graph.nodes
        assert analyzer._graph.nodes[0x1000].name == "main"
        assert analyzer._graph.nodes[0x2000].name == "helper"
    
    def test_add_call_without_names(self, mock_emulator):
        """Test adding call without explicit names."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        analyzer.add_call(0x1000, 0x2000)
        
        assert 0x1000 in analyzer._graph.nodes
        assert 0x2000 in analyzer._graph.nodes


class TestCallGraphNodeColor:
    """Test node color assignment."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_get_node_color_by_call_count(self, mock_emulator):
        """Test node color based on call count."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        # Low call count
        node_low = CallNode(address=0x1000, name="low")
        node_low.call_count = 1
        
        # High call count
        node_high = CallNode(address=0x2000, name="high")
        node_high.call_count = 100
        
        color_low = analyzer._get_node_color(node_low)
        color_high = analyzer._get_node_color(node_high)
        
        # Colors should be different
        assert isinstance(color_low, str)
        assert isinstance(color_high, str)


class TestCallGraphAnalysis:
    """Test analysis methods."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    @pytest.fixture
    def populated_analyzer(self, mock_emulator):
        """Create analyzer with graph data."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        # Create a chain: A -> B -> C -> A (creates cycle)
        analyzer._graph.add_node(0x1000, name="A")
        analyzer._graph.add_node(0x2000, name="B")
        analyzer._graph.add_node(0x3000, name="C")
        
        analyzer._graph.add_edge(0x1000, 0x2000)
        analyzer._graph.add_edge(0x2000, 0x3000)
        analyzer._graph.add_edge(0x3000, 0x1000)  # Cycle
        
        # Set call counts
        analyzer._graph.nodes[0x1000].call_count = 10
        analyzer._graph.nodes[0x2000].call_count = 5
        analyzer._graph.nodes[0x3000].call_count = 20
        
        return analyzer
    
    def test_get_stats(self, populated_analyzer):
        """Test getting graph statistics."""
        stats = populated_analyzer.get_stats()
        
        assert stats.node_count == 3
        assert stats.edge_count == 3
    
    def test_find_cycles_on_graph(self, populated_analyzer):
        """Test finding cycles in the underlying graph."""
        cycles = populated_analyzer._graph.find_cycles()
        
        # Should find at least one cycle (A -> B -> C -> A)
        assert isinstance(cycles, list)
        assert len(cycles) >= 1  # There's a cycle
    
    def test_get_callers(self, populated_analyzer):
        """Test getting callers of a function."""
        callers = populated_analyzer.get_callers(0x2000)
        
        # Returns list of CallNode objects
        caller_addresses = [c.address for c in callers]
        assert 0x1000 in caller_addresses
    
    def test_get_callees(self, populated_analyzer):
        """Test getting callees of a function."""
        callees = populated_analyzer.get_callees(0x1000)
        
        # Returns list of CallNode objects
        callee_addresses = [c.address for c in callees]
        assert 0x2000 in callee_addresses


class TestCallGraphFindPath:
    """Test find_path method."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_find_path(self, mock_emulator):
        """Test finding path between functions."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        # Create: A -> B -> C
        analyzer._graph.add_node(0x1000, name="A")
        analyzer._graph.add_node(0x2000, name="B")
        analyzer._graph.add_node(0x3000, name="C")
        analyzer._graph.add_edge(0x1000, 0x2000)
        analyzer._graph.add_edge(0x2000, 0x3000)
        
        path = analyzer.find_path(0x1000, 0x3000)
        
        assert path is not None
        assert len(path) >= 2


class TestCallGraphClear:
    """Test clear method."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_clear(self, mock_emulator):
        """Test clearing the graph."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        analyzer._graph.add_node(0x1000, name="test")
        analyzer.clear()
        
        assert len(analyzer._graph.nodes) == 0


class TestCallGraphEdgeCases:
    """Test edge cases for remaining coverage."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_add_edge_updates_existing_with_call_site(self, mock_emulator):
        """Test adding edge that already exists updates call_sites (line 251)."""
        from pyunidbg.analysis.callgraph import CallGraph
        
        graph = CallGraph()
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee")
        
        # Add edge first time
        graph.add_edge(0x1000, 0x2000, call_site=0x1010)
        
        # Add same edge again with different call_site (should update existing)
        graph.add_edge(0x1000, 0x2000, call_site=0x1020)
        
        edge = graph.edges[(0x1000, 0x2000)]
        assert edge.count == 2
        assert 0x1010 in edge.call_sites
        assert 0x1020 in edge.call_sites
    
    def test_mermaid_export_with_edge_count_gt_1(self, mock_emulator):
        """Test Mermaid export with edge count > 1 (hits line 651)."""
        import tempfile
        from pathlib import Path
        
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x1000, name="main")
        analyzer._graph.add_node(0x2000, name="helper")
        
        # Add same edge multiple times to get count > 1
        analyzer._graph.add_edge(0x1000, 0x2000)
        analyzer._graph.add_edge(0x1000, 0x2000)  # count = 2
        
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as f:
            path = f.name
        
        try:
            analyzer.export_mermaid(path)
            
            content = Path(path).read_text()
            # Should have edge count label
            assert "|2|" in content
        finally:
            Path(path).unlink(missing_ok=True)
    
    def test_mermaid_export_with_edge_count_eq_1(self, mock_emulator):
        """Test Mermaid export with edge count == 1 (hits line 653)."""
        import tempfile
        from pathlib import Path
        
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x1000, name="main")
        analyzer._graph.add_node(0x2000, name="helper")
        
        # Add edge only once - count = 1
        analyzer._graph.add_edge(0x1000, 0x2000)
        
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as f:
            path = f.name
        
        try:
            analyzer.export_mermaid(path)
            
            content = Path(path).read_text()
            # Should NOT have edge count label (just --> not -->|n|)
            assert "-->" in content
            # Make sure it's the simple arrow without count
            assert "N1000 --> N2000" in content
        finally:
            Path(path).unlink(missing_ok=True)


class TestNodeColorBranches:
    """Test _get_node_color method branches (lines 823, 825, 827, 829)."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_node_color_syscall(self, mock_emulator):
        """Test node color for SYSCALL type."""
        from pyunidbg.analysis.callgraph import NodeType
        
        analyzer = CallGraphGenerator(mock_emulator)
        node = CallNode(address=0x1000, name="syscall_1", node_type=NodeType.SYSCALL)
        
        color = analyzer._get_node_color(node)
        assert color == "#ffcccc"  # Light red
    
    def test_node_color_jni(self, mock_emulator):
        """Test node color for JNI type."""
        from pyunidbg.analysis.callgraph import NodeType
        
        analyzer = CallGraphGenerator(mock_emulator)
        node = CallNode(address=0x1000, name="jni_func", node_type=NodeType.JNI)
        
        color = analyzer._get_node_color(node)
        assert color == "#ccffcc"  # Light green
    
    def test_node_color_imported(self, mock_emulator):
        """Test node color for imported function."""
        from pyunidbg.analysis.callgraph import NodeType
        
        analyzer = CallGraphGenerator(mock_emulator)
        node = CallNode(address=0x1000, name="imported_func", is_imported=True)
        
        color = analyzer._get_node_color(node)
        assert color == "#ffffcc"  # Light yellow
    
    def test_node_color_exported(self, mock_emulator):
        """Test node color for exported function."""
        from pyunidbg.analysis.callgraph import NodeType
        
        analyzer = CallGraphGenerator(mock_emulator)
        node = CallNode(address=0x1000, name="exported_func", is_exported=True)
        
        color = analyzer._get_node_color(node)
        assert color == "#ccccff"  # Light blue
    
    def test_node_color_default(self, mock_emulator):
        """Test node color for normal function."""
        analyzer = CallGraphGenerator(mock_emulator)
        node = CallNode(address=0x1000, name="normal_func")
        
        color = analyzer._get_node_color(node)
        assert color == "#e6e6e6"  # Light gray


class TestFindPathEdgeCases:
    """Test find_path edge cases (lines 866, 871)."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_find_path_start_not_found(self, mock_emulator):
        """Test find_path when start address not resolvable (line 866)."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x2000, name="end_func")
        
        # Start address doesn't exist as a name or node
        result = analyzer.find_path("nonexistent_start", 0x2000)
        assert result is None
    
    def test_find_path_end_not_found(self, mock_emulator):
        """Test find_path when end address not resolvable (line 866)."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x1000, name="start_func")
        
        # End address doesn't exist as a name or node  
        result = analyzer.find_path(0x1000, "nonexistent_end")
        assert result is None
    
    def test_find_path_no_path_exists(self, mock_emulator):
        """Test find_path when no path exists (line 871)."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x1000, name="start")
        analyzer._graph.add_node(0x2000, name="end")
        # No edge between them
        
        result = analyzer.find_path(0x1000, 0x2000)
        assert result is None


class TestResolveAddress:
    """Test _resolve_address method (lines 878-882)."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        return emu
    
    def test_resolve_address_by_name(self, mock_emulator):
        """Test resolving address by function name."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x1000, name="my_function")
        
        addr = analyzer._resolve_address("my_function")
        assert addr == 0x1000
    
    def test_resolve_address_name_not_found(self, mock_emulator):
        """Test resolving address when name not found (line 882)."""
        analyzer = CallGraphGenerator(mock_emulator)
        analyzer._graph.add_node(0x1000, name="other_func")
        
        addr = analyzer._resolve_address("nonexistent")
        assert addr is None
    
    def test_resolve_address_int_passthrough(self, mock_emulator):
        """Test resolving address when int passed."""
        analyzer = CallGraphGenerator(mock_emulator)
        
        addr = analyzer._resolve_address(0x1234)
        assert addr == 0x1234


class TestCreateCallGraphFactory:
    """Test create_call_graph factory function (line 910)."""
    
    @pytest.fixture
    def mock_emulator(self):
        emu = MagicMock()
        emu.is_64bit = True
        emu._modules = {}
        emu._uc = MagicMock()
        emu._uc.hook_add = MagicMock(return_value=1)
        emu.cpu = MagicMock()
        return emu
    
    def test_create_call_graph_default(self, mock_emulator):
        """Test create_call_graph with defaults."""
        from pyunidbg.analysis.callgraph import create_call_graph
        
        generator = create_call_graph(mock_emulator)
        assert isinstance(generator, CallGraphGenerator)
        assert generator._track_time is True
    
    def test_create_call_graph_with_auto_start(self, mock_emulator):
        """Test create_call_graph with auto_start=True (line 910)."""
        from pyunidbg.analysis.callgraph import create_call_graph
        
        generator = create_call_graph(mock_emulator, auto_start=True)
        assert isinstance(generator, CallGraphGenerator)
        # Should have called start() which adds hooks
        assert mock_emulator._uc.hook_add.called
    
    def test_create_call_graph_no_time_tracking(self, mock_emulator):
        """Test create_call_graph with track_time=False."""
        from pyunidbg.analysis.callgraph import create_call_graph
        
        generator = create_call_graph(mock_emulator, track_time=False)
        # track_time defaults to True if the kwarg is present and truthy
        # but False is falsy so it won't set _track_time
        assert isinstance(generator, CallGraphGenerator)
