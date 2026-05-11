"""
Comprehensive tests for pyunidbg.analysis.callgraph module to increase coverage.
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import json
from pathlib import Path


class TestGraphLayoutEnum:
    """Tests for GraphLayout enum."""
    
    def test_graph_layout_values(self):
        """Test GraphLayout enum values."""
        from pyunidbg.analysis.callgraph import GraphLayout
        
        assert GraphLayout.HIERARCHICAL.value == "hierarchical"
        assert GraphLayout.FORCE_DIRECTED.value == "force"
        assert GraphLayout.CIRCULAR.value == "circular"
        assert GraphLayout.TREE.value == "tree"


class TestNodeTypeEnum:
    """Tests for NodeType enum."""
    
    def test_node_type_values(self):
        """Test NodeType enum values."""
        from pyunidbg.analysis.callgraph import NodeType
        
        assert NodeType.FUNCTION.value == "function"
        assert NodeType.LIBRARY.value == "library"
        assert NodeType.SYSCALL.value == "syscall"
        assert NodeType.JNI.value == "jni"
        assert NodeType.UNKNOWN.value == "unknown"


class TestCallNodeDataclass:
    """Tests for CallNode dataclass."""
    
    def test_call_node_creation(self):
        """Test creating CallNode."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        
        node = CallNode(address=0x1000, name="main")
        
        assert node.address == 0x1000
        assert node.name == "main"
        assert node.node_type == NodeType.FUNCTION
        assert node.library is None
        assert node.call_count == 0
        assert node.total_time == 0.0
        assert node.size == 0
        assert node.is_exported is False
        assert node.is_imported is False
        assert node.in_degree == 0
        assert node.out_degree == 0
    
    def test_call_node_with_all_fields(self):
        """Test CallNode with all fields."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        
        node = CallNode(
            address=0x2000,
            name="libc_func",
            node_type=NodeType.LIBRARY,
            library="libc.so",
            call_count=100,
            total_time=5.5,
            size=128,
            is_exported=True,
            is_imported=True,
            in_degree=5,
            out_degree=3
        )
        
        assert node.node_type == NodeType.LIBRARY
        assert node.library == "libc.so"
        assert node.call_count == 100
        assert node.is_exported is True
        assert node.in_degree == 5
    
    def test_call_node_to_dict(self):
        """Test CallNode to_dict method."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        
        node = CallNode(
            address=0x1000,
            name="main",
            node_type=NodeType.FUNCTION,
            call_count=10,
            in_degree=1,
            out_degree=5
        )
        
        d = node.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["name"] == "main"
        assert d["type"] == "function"
        assert d["call_count"] == 10
        assert d["in_degree"] == 1
        assert d["out_degree"] == 5
    
    def test_call_node_id_property(self):
        """Test CallNode id property."""
        from pyunidbg.analysis.callgraph import CallNode
        
        node = CallNode(address=0x1234, name="test")
        
        assert node.id == "node_1234"
    
    def test_call_node_hash(self):
        """Test CallNode hash."""
        from pyunidbg.analysis.callgraph import CallNode
        
        node1 = CallNode(address=0x1000, name="a")
        node2 = CallNode(address=0x1000, name="b")
        node3 = CallNode(address=0x2000, name="a")
        
        assert hash(node1) == hash(node2)
        assert hash(node1) != hash(node3)
    
    def test_call_node_eq(self):
        """Test CallNode equality."""
        from pyunidbg.analysis.callgraph import CallNode
        
        node1 = CallNode(address=0x1000, name="a")
        node2 = CallNode(address=0x1000, name="b")
        node3 = CallNode(address=0x2000, name="a")
        
        assert node1 == node2
        assert node1 != node3
        assert node1 != "not a node"


class TestCallEdgeDataclass:
    """Tests for CallEdge dataclass."""
    
    def test_call_edge_creation(self):
        """Test creating CallEdge."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(caller=0x1000, callee=0x2000)
        
        assert edge.caller == 0x1000
        assert edge.callee == 0x2000
        assert edge.count == 0
        assert edge.total_time == 0.0
        assert edge.call_sites == set()
    
    def test_call_edge_with_call_sites(self):
        """Test CallEdge with call sites."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(
            caller=0x1000,
            callee=0x2000,
            count=5,
            call_sites={0x1010, 0x1020}
        )
        
        assert edge.count == 5
        assert len(edge.call_sites) == 2
    
    def test_call_edge_to_dict(self):
        """Test CallEdge to_dict method."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(
            caller=0x1000,
            callee=0x2000,
            count=3,
            call_sites={0x1010}
        )
        
        d = edge.to_dict()
        
        assert d["caller"] == "0x1000"
        assert d["callee"] == "0x2000"
        assert d["count"] == 3
        assert "0x1010" in d["call_sites"]
    
    def test_call_edge_id_property(self):
        """Test CallEdge id property."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(caller=0x1234, callee=0x5678)
        
        assert edge.id == "edge_1234_5678"
    
    def test_call_edge_hash(self):
        """Test CallEdge hash."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge1 = CallEdge(caller=0x1000, callee=0x2000)
        edge2 = CallEdge(caller=0x1000, callee=0x2000)
        edge3 = CallEdge(caller=0x1000, callee=0x3000)
        
        assert hash(edge1) == hash(edge2)
        assert hash(edge1) != hash(edge3)
    
    def test_call_edge_eq(self):
        """Test CallEdge equality."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge1 = CallEdge(caller=0x1000, callee=0x2000)
        edge2 = CallEdge(caller=0x1000, callee=0x2000)
        edge3 = CallEdge(caller=0x1000, callee=0x3000)
        
        assert edge1 == edge2
        assert edge1 != edge3
        assert edge1 != "not an edge"


class TestGraphStatsDataclass:
    """Tests for GraphStats dataclass."""
    
    def test_graph_stats_creation(self):
        """Test creating GraphStats."""
        from pyunidbg.analysis.callgraph import GraphStats
        
        stats = GraphStats()
        
        assert stats.node_count == 0
        assert stats.edge_count == 0
        assert stats.total_calls == 0
        assert stats.max_depth == 0
        assert stats.has_cycles is False
        assert stats.cycle_count == 0
        assert stats.entry_points == []
        assert stats.leaf_functions == []
        assert stats.most_called == []
    
    def test_graph_stats_with_values(self):
        """Test GraphStats with values."""
        from pyunidbg.analysis.callgraph import GraphStats
        
        stats = GraphStats(
            node_count=10,
            edge_count=15,
            total_calls=100,
            max_depth=5,
            has_cycles=True,
            cycle_count=2,
            entry_points=[0x1000],
            leaf_functions=[0x2000, 0x3000],
            most_called=[("func1", 50), ("func2", 30)]
        )
        
        assert stats.node_count == 10
        assert stats.has_cycles is True
        assert len(stats.most_called) == 2
    
    def test_graph_stats_to_dict(self):
        """Test GraphStats to_dict method."""
        from pyunidbg.analysis.callgraph import GraphStats
        
        stats = GraphStats(
            node_count=5,
            edge_count=8,
            entry_points=[0x1000],
            leaf_functions=[0x2000],
            most_called=[("a", 10), ("b", 5)]
        )
        
        d = stats.to_dict()
        
        assert d["node_count"] == 5
        assert d["edge_count"] == 8
        assert "0x1000" in d["entry_points"]
        assert "0x2000" in d["leaf_functions"]


class TestCallGraph:
    """Tests for CallGraph class."""
    
    @pytest.fixture
    def graph(self):
        """Create a CallGraph."""
        from pyunidbg.analysis.callgraph import CallGraph
        return CallGraph()
    
    def test_call_graph_creation(self, graph):
        """Test creating CallGraph."""
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0
    
    def test_add_node(self, graph):
        """Test adding a node."""
        node = graph.add_node(0x1000, name="main")
        
        assert node.address == 0x1000
        assert node.name == "main"
        assert 0x1000 in graph.nodes
    
    def test_add_node_auto_name(self, graph):
        """Test adding node without name gets auto name."""
        node = graph.add_node(0x1234)
        
        assert node.name == "sub_1234"
    
    def test_add_node_existing_updates(self, graph):
        """Test adding existing node updates it."""
        node1 = graph.add_node(0x1000)
        assert node1.name == "sub_1000"
        
        node2 = graph.add_node(0x1000, name="main")
        
        assert node2 is node1
        assert node1.name == "main"
    
    def test_add_edge(self, graph):
        """Test adding an edge."""
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee")
        
        edge = graph.add_edge(0x1000, 0x2000)
        
        assert edge.caller == 0x1000
        assert edge.callee == 0x2000
        assert edge.count == 1
    
    def test_add_edge_with_call_site(self, graph):
        """Test adding edge with call site."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        
        edge = graph.add_edge(0x1000, 0x2000, call_site=0x1010)
        
        assert 0x1010 in edge.call_sites
    
    def test_add_edge_updates_count(self, graph):
        """Test adding same edge increments count."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x2000)
        
        edge = graph.edges[(0x1000, 0x2000)]
        assert edge.count == 3
    
    def test_get_callers(self, graph):
        """Test getting callers."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        graph.add_node(0x3000)
        graph.add_edge(0x1000, 0x3000)
        graph.add_edge(0x2000, 0x3000)
        
        callers = graph.get_callers(0x3000)
        
        assert 0x1000 in callers
        assert 0x2000 in callers
    
    def test_get_callers_empty(self, graph):
        """Test getting callers for node with no callers."""
        graph.add_node(0x1000)
        
        callers = graph.get_callers(0x1000)
        
        assert callers == []
    
    def test_get_callees(self, graph):
        """Test getting callees."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        graph.add_node(0x3000)
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x3000)
        
        callees = graph.get_callees(0x1000)
        
        assert 0x2000 in callees
        assert 0x3000 in callees
    
    def test_get_entry_points(self, graph):
        """Test getting entry points."""
        graph.add_node(0x1000)  # Entry
        graph.add_node(0x2000)  # Called by 0x1000
        graph.add_edge(0x1000, 0x2000)
        
        entries = graph.get_entry_points()
        
        assert 0x1000 in entries
        assert 0x2000 not in entries
    
    def test_get_leaf_functions(self, graph):
        """Test getting leaf functions."""
        graph.add_node(0x1000)  # Caller
        graph.add_node(0x2000)  # Leaf
        graph.add_edge(0x1000, 0x2000)
        
        leaves = graph.get_leaf_functions()
        
        assert 0x2000 in leaves
        assert 0x1000 not in leaves
    
    def test_find_cycles_no_cycle(self, graph):
        """Test finding cycles when none exist."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        graph.add_edge(0x1000, 0x2000)
        
        cycles = graph.find_cycles()
        
        assert len(cycles) == 0
    
    def test_find_cycles_with_cycle(self, graph):
        """Test finding cycles."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        graph.add_node(0x3000)
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        graph.add_edge(0x3000, 0x1000)
        
        cycles = graph.find_cycles()
        
        assert len(cycles) > 0
    
    def test_find_path(self, graph):
        """Test finding path between nodes."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        graph.add_node(0x3000)
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        path = graph.find_path(0x1000, 0x3000)
        
        assert path == [0x1000, 0x2000, 0x3000]
    
    def test_find_path_same_node(self, graph):
        """Test finding path when start equals end."""
        graph.add_node(0x1000)
        
        path = graph.find_path(0x1000, 0x1000)
        
        assert path == [0x1000]
    
    def test_find_path_not_found(self, graph):
        """Test finding path when none exists."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)  # Disconnected
        
        path = graph.find_path(0x1000, 0x2000)
        
        assert path is None
    
    def test_get_subgraph(self, graph):
        """Test extracting subgraph."""
        graph.add_node(0x1000)
        graph.add_node(0x2000)
        graph.add_node(0x3000)
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        subgraph = graph.get_subgraph(0x1000, max_depth=1)
        
        assert 0x1000 in subgraph.nodes
        assert 0x2000 in subgraph.nodes


class TestCallGraphGeneratorInit:
    """Tests for CallGraphGenerator initialization."""
    
    def test_generator_creation(self):
        """Test creating CallGraphGenerator."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        
        emu = Mock()
        gen = CallGraphGenerator(emu)
        
        assert gen._emulator is emu
        assert gen._graph is not None
        assert gen._running is False


class TestCreateCallGraphFunction:
    """Tests for create_call_graph convenience function."""
    
    def test_create_call_graph(self):
        """Test create_call_graph function."""
        from pyunidbg.analysis.callgraph import create_call_graph, CallGraphGenerator
        
        emu = Mock()
        gen = create_call_graph(emu)
        
        assert isinstance(gen, CallGraphGenerator)
