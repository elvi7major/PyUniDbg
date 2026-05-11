"""Comprehensive tests for analysis/callgraph.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock
from pathlib import Path


class TestGraphLayout:
    """Tests for GraphLayout enum."""
    
    def test_layout_values(self):
        """Test GraphLayout enum values."""
        from pyunidbg.analysis.callgraph import GraphLayout
        assert GraphLayout.HIERARCHICAL.value == "hierarchical"
        assert GraphLayout.FORCE_DIRECTED.value == "force"
        assert GraphLayout.CIRCULAR.value == "circular"
        assert GraphLayout.TREE.value == "tree"
    
    def test_layout_members(self):
        """Test all layout members exist."""
        from pyunidbg.analysis.callgraph import GraphLayout
        assert len(GraphLayout) == 4


class TestNodeType:
    """Tests for NodeType enum."""
    
    def test_node_type_values(self):
        """Test NodeType enum values."""
        from pyunidbg.analysis.callgraph import NodeType
        assert NodeType.FUNCTION.value == "function"
        assert NodeType.LIBRARY.value == "library"
        assert NodeType.SYSCALL.value == "syscall"
        assert NodeType.JNI.value == "jni"
        assert NodeType.UNKNOWN.value == "unknown"


class TestCallNode:
    """Tests for CallNode dataclass."""
    
    def test_call_node_creation(self):
        """Test CallNode creation."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        node = CallNode(address=0x1000, name="test_func")
        assert node.address == 0x1000
        assert node.name == "test_func"
        assert node.node_type == NodeType.FUNCTION
        assert node.library is None
    
    def test_call_node_with_library(self):
        """Test CallNode with library."""
        from pyunidbg.analysis.callgraph import CallNode
        node = CallNode(address=0x2000, name="printf", library="libc.so")
        assert node.library == "libc.so"
    
    def test_call_node_syscall_type(self):
        """Test CallNode with syscall type."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        node = CallNode(address=0x3000, name="sys_read", node_type=NodeType.SYSCALL)
        assert node.node_type == NodeType.SYSCALL
    
    def test_call_node_jni_type(self):
        """Test CallNode with JNI type."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        node = CallNode(address=0x4000, name="JNI_OnLoad", node_type=NodeType.JNI)
        assert node.node_type == NodeType.JNI


class TestCallEdge:
    """Tests for CallEdge dataclass."""
    
    def test_call_edge_creation(self):
        """Test CallEdge creation."""
        from pyunidbg.analysis.callgraph import CallEdge
        edge = CallEdge(caller=0x1000, callee=0x2000)
        assert edge.caller == 0x1000
        assert edge.callee == 0x2000
    
    def test_call_edge_with_count(self):
        """Test CallEdge with call count."""
        from pyunidbg.analysis.callgraph import CallEdge
        edge = CallEdge(caller=0x1000, callee=0x2000, count=5)
        assert edge.count == 5


class TestCallGraph:
    """Tests for CallGraph class."""
    
    def test_call_graph_creation(self):
        """Test CallGraph creation."""
        from pyunidbg.analysis.callgraph import CallGraph
        graph = CallGraph()
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0
    
    def test_add_node(self):
        """Test adding a node."""
        from pyunidbg.analysis.callgraph import CallGraph
        graph = CallGraph()
        node = graph.add_node(0x1000, name="func1")
        assert 0x1000 in graph.nodes
        assert node.name == "func1"
    
    def test_add_node_default_name(self):
        """Test adding a node with default name."""
        from pyunidbg.analysis.callgraph import CallGraph
        graph = CallGraph()
        node = graph.add_node(0x2000)
        assert node.name == "sub_2000"
    
    def test_add_edge(self):
        """Test adding an edge."""
        from pyunidbg.analysis.callgraph import CallGraph
        graph = CallGraph()
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee")
        edge = graph.add_edge(0x1000, 0x2000)
        assert (0x1000, 0x2000) in graph.edges
        assert edge.count == 1
    
    def test_add_edge_increments_count(self):
        """Test adding same edge increments count."""
        from pyunidbg.analysis.callgraph import CallGraph
        graph = CallGraph()
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee")
        graph.add_edge(0x1000, 0x2000)
        edge = graph.add_edge(0x1000, 0x2000)
        assert edge.count == 2


class TestGraphStats:
    """Tests for GraphStats dataclass."""
    
    def test_graph_stats_creation(self):
        """Test GraphStats creation."""
        from pyunidbg.analysis.callgraph import GraphStats
        stats = GraphStats(node_count=10, edge_count=15)
        assert stats.node_count == 10
        assert stats.edge_count == 15


class TestCallGraphGenerator:
    """Tests for CallGraphGenerator class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu._uc = Mock()
        emu._uc.hook_add = Mock(return_value=1)
        emu._uc.hook_del = Mock()
        emu.memory = Mock()
        return emu
    
    def test_generator_creation(self, mock_emulator):
        """Test CallGraphGenerator creation."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        gen = CallGraphGenerator(mock_emulator)
        assert gen._emulator == mock_emulator
    
    def test_start_tracking(self, mock_emulator):
        """Test start tracking."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        gen = CallGraphGenerator(mock_emulator)
        gen.start()
        assert gen._running == True
    
    def test_start_idempotent(self, mock_emulator):
        """Test start is idempotent."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        gen = CallGraphGenerator(mock_emulator)
        gen.start()
        gen.start()  # Should not add more hooks
        assert gen._running == True
    
    def test_stop_tracking(self, mock_emulator):
        """Test stop tracking."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        gen = CallGraphGenerator(mock_emulator)
        gen.start()
        gen.stop()
        assert gen._running == False
    
    def test_stop_idempotent(self, mock_emulator):
        """Test stop is idempotent."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        gen = CallGraphGenerator(mock_emulator)
        gen.stop()
        assert gen._running == False
    
    def test_graph_property(self, mock_emulator):
        """Test getting the call graph."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator, CallGraph
        gen = CallGraphGenerator(mock_emulator)
        graph = gen.graph
        assert isinstance(graph, CallGraph)


class TestExports:
    """Tests for export functions."""
    
    def test_create_call_graph_function(self):
        """Test create_call_graph convenience function."""
        from pyunidbg.analysis.callgraph import create_call_graph
        emu = Mock()
        emu._uc = Mock()
        gen = create_call_graph(emu)
        assert gen is not None
