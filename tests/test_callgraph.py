"""Tests for Call Graph module."""

import pytest
import json
import tempfile
import os
from pathlib import Path
from unittest.mock import patch, MagicMock, Mock

from pyunidbg.analysis.callgraph import (
    CallGraphGenerator,
    CallNode,
    CallEdge,
    CallGraph,
    GraphStats,
    GraphLayout,
    create_call_graph,
)


# ==================== GraphLayout Tests ====================

class TestGraphLayout:
    """Test GraphLayout enum."""
    
    def test_layout_hierarchical(self):
        """Test HIERARCHICAL layout."""
        assert GraphLayout.HIERARCHICAL.value == "hierarchical"
    
    def test_layout_force_directed(self):
        """Test FORCE_DIRECTED layout."""
        assert GraphLayout.FORCE_DIRECTED.value == "force"
    
    def test_layout_circular(self):
        """Test CIRCULAR layout."""
        assert GraphLayout.CIRCULAR.value == "circular"
    
    def test_layout_tree(self):
        """Test TREE layout."""
        assert GraphLayout.TREE.value == "tree"


# ==================== CallNode Tests ====================

class TestCallNode:
    """Test CallNode class."""
    
    def test_node_creation(self):
        """Test creating a node."""
        node = CallNode(
            address=0x1000,
            name="function_a"
        )
        assert node.address == 0x1000
        assert node.name == "function_a"
    
    def test_node_with_library(self):
        """Test node with library."""
        node = CallNode(
            address=0x1000,
            name="open",
            library="libc.so"
        )
        assert node.library == "libc.so"
    
    def test_node_call_count(self):
        """Test node call count."""
        node = CallNode(address=0x1000, name="test")
        assert node.call_count == 0
        node.call_count = 5
        assert node.call_count == 5
    
    def test_node_id(self):
        """Test node ID generation."""
        node = CallNode(address=0x1000, name="test")
        node_id = node.id
        assert node_id is not None
        assert isinstance(node_id, str)
        assert "1000" in node_id
    
    def test_node_equality(self):
        """Test node equality."""
        node1 = CallNode(address=0x1000, name="test")
        node2 = CallNode(address=0x1000, name="test")
        node3 = CallNode(address=0x2000, name="test")
        
        assert node1 == node2
        assert node1 != node3
    
    def test_node_hash(self):
        """Test node hash."""
        node1 = CallNode(address=0x1000, name="test")
        node2 = CallNode(address=0x1000, name="test")
        
        assert hash(node1) == hash(node2)
    
    def test_node_to_dict(self):
        """Test node serialization."""
        node = CallNode(
            address=0x1000,
            name="test",
            library="test.so",
            call_count=5
        )
        data = node.to_dict()
        assert data["address"] == "0x1000"
        assert data["name"] == "test"
        assert data["library"] == "test.so"
        assert data["call_count"] == 5
    
    def test_node_degrees(self):
        """Test node in/out degrees."""
        node = CallNode(address=0x1000, name="test")
        assert node.in_degree == 0
        assert node.out_degree == 0
        
        node.in_degree = 3
        node.out_degree = 5
        assert node.in_degree == 3
        assert node.out_degree == 5


# ==================== CallEdge Tests ====================

class TestCallEdge:
    """Test CallEdge class."""
    
    def test_edge_creation(self):
        """Test creating an edge."""
        edge = CallEdge(
            caller=0x1000,
            callee=0x2000
        )
        assert edge.caller == 0x1000
        assert edge.callee == 0x2000
    
    def test_edge_with_count(self):
        """Test edge with call count."""
        edge = CallEdge(
            caller=0x1000,
            callee=0x2000,
            count=10
        )
        assert edge.count == 10
    
    def test_edge_id(self):
        """Test edge ID generation."""
        edge = CallEdge(caller=0x1000, callee=0x2000)
        edge_id = edge.id
        assert edge_id is not None
        assert isinstance(edge_id, str)
    
    def test_edge_equality(self):
        """Test edge equality."""
        edge1 = CallEdge(caller=0x1000, callee=0x2000)
        edge2 = CallEdge(caller=0x1000, callee=0x2000)
        edge3 = CallEdge(caller=0x1000, callee=0x3000)
        
        assert edge1 == edge2
        assert edge1 != edge3
    
    def test_edge_to_dict(self):
        """Test edge serialization."""
        edge = CallEdge(
            caller=0x1000,
            callee=0x2000,
            count=5
        )
        data = edge.to_dict()
        assert data["caller"] == "0x1000"
        assert data["callee"] == "0x2000"
        assert data["count"] == 5
    
    def test_edge_hash(self):
        """Test edge hash."""
        edge1 = CallEdge(caller=0x1000, callee=0x2000)
        edge2 = CallEdge(caller=0x1000, callee=0x2000)
        
        assert hash(edge1) == hash(edge2)


# ==================== CallGraph Tests ====================

class TestCallGraph:
    """Test CallGraph class."""
    
    def test_graph_creation(self):
        """Test creating a call graph."""
        graph = CallGraph()
        assert graph is not None
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0
    
    def test_add_node(self):
        """Test adding a node."""
        graph = CallGraph()
        node = graph.add_node(0x1000, name="test")
        assert len(graph.nodes) == 1
        assert 0x1000 in graph.nodes
        assert node.name == "test"
    
    def test_add_node_auto_name(self):
        """Test adding node with auto-generated name."""
        graph = CallGraph()
        node = graph.add_node(0x2000)
        assert "2000" in node.name.lower()  # sub_2000 or similar
    
    def test_add_duplicate_node(self):
        """Test adding duplicate node returns existing."""
        graph = CallGraph()
        node1 = graph.add_node(0x1000, name="test1")
        node2 = graph.add_node(0x1000, name="test2")
        
        # Should return same node
        assert len(graph.nodes) == 1
    
    def test_add_edge(self):
        """Test adding an edge."""
        graph = CallGraph()
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee")
        
        edge = graph.add_edge(0x1000, 0x2000)
        
        assert len(graph.edges) == 1
        assert edge.count == 1
    
    def test_add_edge_increments_count(self):
        """Test adding same edge increments count."""
        graph = CallGraph()
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x2000)
        
        assert len(graph.edges) == 1
        edge = list(graph.edges.values())[0]
        assert edge.count == 2
    
    def test_get_callers(self):
        """Test getting callers of a function."""
        graph = CallGraph()
        graph.add_node(0x1000, name="caller1")
        graph.add_node(0x2000, name="caller2")
        graph.add_node(0x3000, name="target")
        
        graph.add_edge(0x1000, 0x3000)
        graph.add_edge(0x2000, 0x3000)
        
        callers = graph.get_callers(0x3000)
        assert len(callers) == 2
        assert 0x1000 in callers
        assert 0x2000 in callers
    
    def test_get_callees(self):
        """Test getting callees of a function."""
        graph = CallGraph()
        graph.add_node(0x1000, name="caller")
        graph.add_node(0x2000, name="callee1")
        graph.add_node(0x3000, name="callee2")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x3000)
        
        callees = graph.get_callees(0x1000)
        assert len(callees) == 2
        assert 0x2000 in callees
        assert 0x3000 in callees
    
    def test_get_entry_points(self):
        """Test finding entry points (no callers)."""
        graph = CallGraph()
        graph.add_node(0x1000, name="entry")
        graph.add_node(0x2000, name="middle")
        graph.add_node(0x3000, name="leaf")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        entries = graph.get_entry_points()
        assert len(entries) == 1
        assert 0x1000 in entries
    
    def test_get_leaf_functions(self):
        """Test finding leaf functions (no callees)."""
        graph = CallGraph()
        graph.add_node(0x1000, name="entry")
        graph.add_node(0x2000, name="middle")
        graph.add_node(0x3000, name="leaf")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        leaves = graph.get_leaf_functions()
        assert len(leaves) == 1
        assert 0x3000 in leaves
    
    def test_find_cycles(self):
        """Test detecting cycles."""
        graph = CallGraph()
        graph.add_node(0x1000, name="a")
        graph.add_node(0x2000, name="b")
        graph.add_node(0x3000, name="c")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        graph.add_edge(0x3000, 0x1000)  # Cycle!
        
        cycles = graph.find_cycles()
        assert len(cycles) > 0
    
    def test_find_path(self):
        """Test finding path between nodes."""
        graph = CallGraph()
        graph.add_node(0x1000, name="start")
        graph.add_node(0x2000, name="middle")
        graph.add_node(0x3000, name="end")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x2000, 0x3000)
        
        path = graph.find_path(0x1000, 0x3000)
        assert path is not None
        assert len(path) == 3
        assert path[0] == 0x1000
        assert path[-1] == 0x3000
    
    def test_find_path_not_found(self):
        """Test path not found."""
        graph = CallGraph()
        graph.add_node(0x1000, name="a")
        graph.add_node(0x2000, name="b")
        # No edge between them
        
        path = graph.find_path(0x1000, 0x2000)
        assert path is None
    
    def test_get_subgraph(self):
        """Test getting subgraph."""
        graph = CallGraph()
        graph.add_node(0x1000, name="root")
        graph.add_node(0x2000, name="child1")
        graph.add_node(0x3000, name="child2")
        graph.add_node(0x4000, name="isolated")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x1000, 0x3000)
        
        subgraph = graph.get_subgraph(0x1000, max_depth=2)
        assert 0x1000 in subgraph.nodes
        assert 0x2000 in subgraph.nodes
        assert 0x3000 in subgraph.nodes
        assert 0x4000 not in subgraph.nodes


# ==================== GraphStats Tests ====================

class TestGraphStats:
    """Test GraphStats class."""
    
    def test_stats_creation(self):
        """Test creating statistics."""
        stats = GraphStats()
        assert stats.node_count == 0
        assert stats.edge_count == 0
    
    def test_stats_to_dict(self):
        """Test stats serialization."""
        stats = GraphStats(
            node_count=10,
            edge_count=15,
            total_calls=100,
            max_depth=5
        )
        data = stats.to_dict()
        assert data["node_count"] == 10
        assert data["edge_count"] == 15
        assert data["total_calls"] == 100


# ==================== Factory Function Tests ====================

class TestCreateCallGraph:
    """Test create_call_graph factory function."""
    
    def test_create_empty(self):
        """Test creating call graph with mock emulator."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu.arch.name = "arm64"
        mock_emu.hook_manager = MagicMock()
        
        gen = create_call_graph(mock_emu)
        assert gen is not None


# ==================== CallGraphGenerator Tests ====================

class TestCallGraphGenerator:
    """Test CallGraphGenerator class."""
    
    def test_generator_creation(self):
        """Test creating a generator."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu.arch.name = "arm64"
        mock_emu.hook_manager = MagicMock()
        
        gen = CallGraphGenerator(mock_emu)
        assert gen is not None
        assert gen._emulator == mock_emu
    
    def test_generator_has_graph(self):
        """Test generator has a graph."""
        mock_emu = MagicMock()
        mock_emu.arch = MagicMock()
        mock_emu.arch.name = "arm64"
        mock_emu.hook_manager = MagicMock()
        
        gen = CallGraphGenerator(mock_emu)
        assert gen.graph is not None
        assert isinstance(gen.graph, CallGraph)


# ==================== Edge Cases ====================

class TestEdgeCases:
    """Test edge cases."""
    
    def test_empty_graph(self):
        """Test operations on empty graph."""
        graph = CallGraph()
        
        assert len(graph.nodes) == 0
        assert len(graph.edges) == 0
        assert graph.get_entry_points() == []
        assert graph.get_leaf_functions() == []
    
    def test_single_node(self):
        """Test graph with single node."""
        graph = CallGraph()
        graph.add_node(0x1000, name="lonely")
        
        entries = graph.get_entry_points()
        leaves = graph.get_leaf_functions()
        
        assert len(entries) == 1
        assert len(leaves) == 1
    
    def test_disconnected_components(self):
        """Test graph with disconnected components."""
        graph = CallGraph()
        graph.add_node(0x1000, name="a1")
        graph.add_node(0x2000, name="a2")
        graph.add_node(0x3000, name="b1")
        graph.add_node(0x4000, name="b2")
        
        graph.add_edge(0x1000, 0x2000)
        graph.add_edge(0x3000, 0x4000)
        
        entries = graph.get_entry_points()
        assert len(entries) == 2
    
    def test_large_graph(self):
        """Test with large graph."""
        graph = CallGraph()
        
        # Create 100 nodes with edges
        for i in range(99):
            graph.add_node(0x1000 + i * 0x100)
            graph.add_node(0x1000 + (i + 1) * 0x100)
            graph.add_edge(
                0x1000 + i * 0x100,
                0x1000 + (i + 1) * 0x100
            )
        
        assert len(graph.nodes) == 100
        assert len(graph.edges) == 99
    
    def test_self_loop(self):
        """Test self-referencing edge (recursion)."""
        graph = CallGraph()
        graph.add_node(0x1000, name="recursive")
        graph.add_edge(0x1000, 0x1000)
        
        assert len(graph.edges) == 1
        
        # Should detect cycle
        cycles = graph.find_cycles()
        assert len(cycles) > 0
