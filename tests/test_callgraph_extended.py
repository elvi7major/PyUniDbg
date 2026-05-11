"""
Extended tests for analysis/callgraph.py to improve coverage.
"""

import pytest
from unittest.mock import MagicMock, patch


class TestGraphLayoutEnum:
    """Tests for GraphLayout enum."""
    
    def test_layout_values(self):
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


class TestCallNode:
    """Tests for CallNode dataclass."""
    
    def test_create_call_node(self):
        """Test creating a CallNode."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        
        node = CallNode(address=0x1000, name="test_func")
        assert node.address == 0x1000
        assert node.name == "test_func"
        assert node.node_type == NodeType.FUNCTION
        assert node.call_count == 0
    
    def test_call_node_to_dict(self):
        """Test CallNode.to_dict()."""
        from pyunidbg.analysis.callgraph import CallNode, NodeType
        
        node = CallNode(
            address=0x1000,
            name="test_func",
            node_type=NodeType.LIBRARY,
            library="libc.so",
            call_count=5
        )
        d = node.to_dict()
        assert d["address"] == "0x1000"
        assert d["name"] == "test_func"
        assert d["type"] == "library"
        assert d["library"] == "libc.so"
        assert d["call_count"] == 5
    
    def test_call_node_id(self):
        """Test CallNode.id property."""
        from pyunidbg.analysis.callgraph import CallNode
        
        node = CallNode(address=0x1000, name="test")
        assert node.id == "node_1000"
    
    def test_call_node_hash(self):
        """Test CallNode hash."""
        from pyunidbg.analysis.callgraph import CallNode
        
        node1 = CallNode(address=0x1000, name="test1")
        node2 = CallNode(address=0x1000, name="test2")
        node3 = CallNode(address=0x2000, name="test1")
        
        assert hash(node1) == hash(node2)
        assert hash(node1) != hash(node3)
    
    def test_call_node_equality(self):
        """Test CallNode equality."""
        from pyunidbg.analysis.callgraph import CallNode
        
        node1 = CallNode(address=0x1000, name="test1")
        node2 = CallNode(address=0x1000, name="test2")
        node3 = CallNode(address=0x2000, name="test1")
        
        assert node1 == node2
        assert node1 != node3
        assert node1 != "not a node"


class TestCallEdge:
    """Tests for CallEdge dataclass."""
    
    def test_create_call_edge(self):
        """Test creating a CallEdge."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(caller=0x1000, callee=0x2000)
        assert edge.caller == 0x1000
        assert edge.callee == 0x2000
        assert edge.count == 0
    
    def test_call_edge_to_dict(self):
        """Test CallEdge.to_dict()."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(caller=0x1000, callee=0x2000, count=5)
        edge.call_sites.add(0x1050)
        d = edge.to_dict()
        assert d["caller"] == "0x1000"
        assert d["callee"] == "0x2000"
        assert d["count"] == 5
        assert "0x1050" in d["call_sites"]
    
    def test_call_edge_id(self):
        """Test CallEdge.id property."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge = CallEdge(caller=0x1000, callee=0x2000)
        assert edge.id == "edge_1000_2000"
    
    def test_call_edge_hash(self):
        """Test CallEdge hash."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge1 = CallEdge(caller=0x1000, callee=0x2000)
        edge2 = CallEdge(caller=0x1000, callee=0x2000, count=10)
        edge3 = CallEdge(caller=0x1000, callee=0x3000)
        
        assert hash(edge1) == hash(edge2)
        assert hash(edge1) != hash(edge3)
    
    def test_call_edge_equality(self):
        """Test CallEdge equality."""
        from pyunidbg.analysis.callgraph import CallEdge
        
        edge1 = CallEdge(caller=0x1000, callee=0x2000)
        edge2 = CallEdge(caller=0x1000, callee=0x2000, count=10)
        edge3 = CallEdge(caller=0x1000, callee=0x3000)
        
        assert edge1 == edge2
        assert edge1 != edge3
        assert edge1 != "not an edge"


class TestGraphStats:
    """Tests for GraphStats dataclass."""
    
    def test_create_graph_stats(self):
        """Test creating GraphStats."""
        from pyunidbg.analysis.callgraph import GraphStats
        
        stats = GraphStats()
        assert stats.node_count == 0
        assert stats.edge_count == 0
        assert stats.has_cycles == False
    
    def test_graph_stats_to_dict(self):
        """Test GraphStats.to_dict()."""
        from pyunidbg.analysis.callgraph import GraphStats
        
        stats = GraphStats(
            node_count=10,
            edge_count=15,
            total_calls=50,
            has_cycles=True,
            entry_points=[0x1000],
            leaf_functions=[0x5000]
        )
        d = stats.to_dict()
        assert d["node_count"] == 10
        assert d["edge_count"] == 15
        assert d["has_cycles"] == True
        assert "0x1000" in d["entry_points"]


class TestCallGraph:
    """Tests for CallGraph class."""
    
    @pytest.fixture
    def graph(self):
        from pyunidbg.analysis.callgraph import CallGraph
        return CallGraph()
    
    def test_init(self, graph):
        """Test CallGraph initialization."""
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0
    
    def test_add_node(self, graph):
        """Test adding a node."""
        node = graph.add_node(0x1000, "test_func")
        assert 0x1000 in graph.nodes
        assert node.name == "test_func"
    
    def test_add_node_default_name(self, graph):
        """Test adding a node with default name."""
        node = graph.add_node(0x1000)
        assert node.name == "sub_1000"
    
    def test_add_node_existing(self, graph):
        """Test adding an existing node updates it."""
        node1 = graph.add_node(0x1000)
        assert node1.name == "sub_1000"
        
        node2 = graph.add_node(0x1000, "real_name")
        assert node2.name == "real_name"
        assert node1 is node2
    
    def test_add_edge(self, graph):
        """Test adding an edge."""
        graph.add_node(0x1000, "caller")
        graph.add_node(0x2000, "callee")
        
        edge = graph.add_edge(0x1000, 0x2000)
        assert (0x1000, 0x2000) in graph.edges
        assert edge.count == 1
    
    def test_add_edge_with_call_site(self, graph):
        """Test adding an edge with call site."""
        graph.add_node(0x1000, "caller")
        graph.add_node(0x2000, "callee")
        
        edge = graph.add_edge(0x1000, 0x2000, call_site=0x1050)
        assert 0x1050 in edge.call_sites
    
    def test_add_edge_increments_count(self, graph):
        """Test adding same edge increments count."""
        graph.add_node(0x1000, "caller")
        graph.add_node(0x2000, "callee")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x2000)
        
        edge = graph.edges[(0x1000, 0x2000)]
        assert edge.count == 2
    
    def test_get_callers(self, graph):
        """Test get_callers."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        graph.add_node(0x3000, "c")
        
        graph.add_edge(0x1000, 0x3000)
        graph.add_edge(0x2000, 0x3000)
        
        callers = graph.get_callers(0x3000)
        assert 0x1000 in callers
        assert 0x2000 in callers
    
    def test_get_callees(self, graph):
        """Test get_callees."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        graph.add_node(0x3000, "c")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x3000)
        
        callees = graph.get_callees(0x1000)
        assert 0x2000 in callees
        assert 0x3000 in callees
    
    def test_get_entry_points(self, graph):
        """Test get_entry_points."""
        graph.add_node(0x1000, "main")
        graph.add_node(0x2000, "helper")
        
        graph.add_edge(0x1000, 0x2000)
        
        entries = graph.get_entry_points()
        assert 0x1000 in entries
        assert 0x2000 not in entries
    
    def test_get_leaf_functions(self, graph):
        """Test get_leaf_functions."""
        graph.add_node(0x1000, "main")
        graph.add_node(0x2000, "leaf")
        
        graph.add_edge(0x1000, 0x2000)
        
        leaves = graph.get_leaf_functions()
        assert 0x2000 in leaves
        assert 0x1000 not in leaves
    
    def test_find_cycles_no_cycle(self, graph):
        """Test find_cycles with no cycles."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        graph.add_node(0x3000, "c")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        cycles = graph.find_cycles()
        assert len(cycles) == 0
    
    def test_find_cycles_with_cycle(self, graph):
        """Test find_cycles with a cycle."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        graph.add_node(0x3000, "c")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        graph.add_edge(0x3000, 0x1000)
        
        cycles = graph.find_cycles()
        assert len(cycles) > 0
    
    def test_find_path(self, graph):
        """Test find_path."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        graph.add_node(0x3000, "c")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        path = graph.find_path(0x1000, 0x3000)
        assert path == [0x1000, 0x2000, 0x3000]
    
    def test_find_path_same_node(self, graph):
        """Test find_path to same node."""
        graph.add_node(0x1000, "a")
        
        path = graph.find_path(0x1000, 0x1000)
        assert path == [0x1000]
    
    def test_find_path_no_path(self, graph):
        """Test find_path when no path exists."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        
        path = graph.find_path(0x1000, 0x2000)
        assert path is None
    
    def test_get_subgraph(self, graph):
        """Test get_subgraph."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        graph.add_node(0x3000, "c")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        subgraph = graph.get_subgraph(0x1000, max_depth=1)
        assert 0x1000 in subgraph.nodes
        assert 0x2000 in subgraph.nodes
        # With depth 1, we should include nodes at depth 0 and 1
    
    def test_get_stats(self, graph):
        """Test get_stats."""
        graph.add_node(0x1000, "a")
        graph.add_node(0x2000, "b")
        
        graph.add_edge(0x1000, 0x2000)
        
        stats = graph.get_stats()
        assert stats.node_count == 2
        assert stats.edge_count == 1
        assert stats.has_cycles == False


class TestCallGraphGenerator:
    """Tests for CallGraphGenerator class."""
    
    def test_init(self):
        """Test CallGraphGenerator initialization."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        
        emulator = MagicMock()
        cg = CallGraphGenerator(emulator)
        assert cg._emulator is emulator
        assert cg.graph is not None
    
    def test_start_stop(self):
        """Test start and stop tracking."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        
        emulator = MagicMock()
        cg = CallGraphGenerator(emulator)
        
        cg.start()
        assert cg._running == True
        
        cg.stop()
        assert cg._running == False
    
    def test_graph_property(self):
        """Test graph property access."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator, CallGraph
        
        emulator = MagicMock()
        cg = CallGraphGenerator(emulator)
        
        assert isinstance(cg.graph, CallGraph)
    
    def test_get_stats(self):
        """Test get_stats through graph."""
        from pyunidbg.analysis.callgraph import CallGraphGenerator
        
        emulator = MagicMock()
        cg = CallGraphGenerator(emulator)
        
        # Add some data to the graph directly
        cg.graph.add_node(0x1000, "a")
        cg.graph.add_node(0x2000, "b")
        cg.graph.add_edge(0x1000, 0x2000)
        
        stats = cg.graph.get_stats()
        assert stats.node_count == 2
        assert stats.edge_count == 1


class TestCreateCallGraph:
    """Tests for create_call_graph helper function."""
    
    def test_create_call_graph(self):
        """Test create_call_graph function."""
        from pyunidbg.analysis.callgraph import create_call_graph
        
        emulator = MagicMock()
        cg = create_call_graph(emulator)
        
        assert cg is not None
        assert cg._emulator is emulator
