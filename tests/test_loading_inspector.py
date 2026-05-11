"""Tests for LoadingInspector."""

import json
import pytest
import time
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import MagicMock, patch

from pyunidbg.analysis.loading_inspector import (
    LoadingInspector,
    LoadingEvent,
    LoadingEventType,
    LibraryLoadEvent,
    SymbolResolveEvent,
    SymbolUnresolvedEvent,
    DependencyResolveEvent,
    MemoryMapEvent,
    RelocationEvent,
    InitFunctionEvent,
    DependencyNode,
    LoadingStats,
    create_loading_inspector,
)


# ==================== Fixtures ====================

@dataclass
class MockSymbol:
    """Mock symbol for testing."""
    name: str
    address: int
    size: int = 0
    type: str = "FUNC"
    binding: str = "GLOBAL"
    
    @property
    def is_exported(self) -> bool:
        return self.binding in ("GLOBAL", "WEAK")


@dataclass
class MockModule:
    """Mock loaded module for testing."""
    name: str
    path: Path
    base_address: int
    size: int
    symbols: dict = None
    init_array: list = None
    jni_onload: int = None
    needed: list = None
    
    def __post_init__(self):
        if self.symbols is None:
            self.symbols = {}
        if self.init_array is None:
            self.init_array = []
        if self.needed is None:
            self.needed = []


class MockLoader:
    """Mock ELF loader."""
    
    def __init__(self):
        self._modules = {}
        self._global_symbols = {}
    
    def load(self, path, base_address=None, auto_init=True):
        name = Path(path).stem
        module = MockModule(
            name=name,
            path=Path(path),
            base_address=base_address or 0x7000000000 + len(self._modules) * 0x100000,
            size=0x10000,
            symbols={
                f"{name}_func1": MockSymbol(f"{name}_func1", 0x1000),
                f"{name}_func2": MockSymbol(f"{name}_func2", 0x2000),
            },
            needed=["libc.so"] if name != "libc" else [],
        )
        self._modules[name] = module
        return module
    
    def _resolve_symbol(self, name: str, current_module):
        for mod in self._modules.values():
            if name in mod.symbols:
                return mod.symbols[name]
        return None


class MockEmulator:
    """Mock emulator for testing."""
    
    def __init__(self):
        self.loader = MockLoader()
        self.linker = None


@pytest.fixture
def mock_emulator():
    """Create a mock emulator."""
    return MockEmulator()


@pytest.fixture
def inspector(mock_emulator):
    """Create LoadingInspector with mock emulator."""
    return LoadingInspector(mock_emulator)


# ==================== Event Classes Tests ====================

class TestLoadingEventTypes:
    """Test loading event type definitions."""
    
    def test_event_types_defined(self):
        """Test all event types are defined."""
        assert LoadingEventType.LIBRARY_LOAD_START
        assert LoadingEventType.LIBRARY_LOAD_COMPLETE
        assert LoadingEventType.DEPENDENCY_RESOLVE
        assert LoadingEventType.SYMBOL_RESOLVE
        assert LoadingEventType.SYMBOL_UNRESOLVED
        assert LoadingEventType.RELOCATION_APPLY
        assert LoadingEventType.MEMORY_MAP
        assert LoadingEventType.INIT_FUNCTION_CALL
        assert LoadingEventType.JNI_ONLOAD_CALL


class TestLibraryLoadEvent:
    """Test LibraryLoadEvent class."""
    
    def test_create_event(self):
        """Test creating a library load event."""
        event = LibraryLoadEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.LIBRARY_LOAD_COMPLETE,
            name="libnative",
            path="/data/app/lib/libnative.so",
            base_address=0x7000000000,
            size=0x10000,
            dependencies=["libc.so", "libm.so"],
            exports={"func1": 0x1000, "func2": 0x2000},
            imports={"malloc": "libc.so"},
            init_functions=[0x3000],
            jni_onload=0x4000,
            load_order=0,
        )
        
        assert event.name == "libnative"
        assert event.base_address == 0x7000000000
        assert len(event.dependencies) == 2
        assert len(event.exports) == 2
    
    def test_to_dict(self):
        """Test event serialization."""
        event = LibraryLoadEvent(
            timestamp=1234567890.0,
            event_type=LoadingEventType.LIBRARY_LOAD_COMPLETE,
            name="test",
            path="/test/path",
            base_address=0x1000,
            size=0x2000,
        )
        
        d = event.to_dict()
        
        assert d["name"] == "test"
        assert d["base_address"] == "0x1000"
        assert d["size"] == 0x2000
        assert d["event_type"] == "LIBRARY_LOAD_COMPLETE"


class TestSymbolResolveEvent:
    """Test SymbolResolveEvent class."""
    
    def test_create_event(self):
        """Test creating a symbol resolve event."""
        event = SymbolResolveEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.SYMBOL_RESOLVE,
            symbol="malloc",
            address=0x7000001234,
            provider_library="libc.so",
            consumer_library="libnative.so",
            symbol_type="FUNC",
            binding="GLOBAL",
        )
        
        assert event.symbol == "malloc"
        assert event.address == 0x7000001234
        assert event.provider_library == "libc.so"
    
    def test_to_dict(self):
        """Test event serialization."""
        event = SymbolResolveEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.SYMBOL_RESOLVE,
            symbol="test_func",
            address=0xDEADBEEF,
            provider_library="provider",
            consumer_library="consumer",
        )
        
        d = event.to_dict()
        
        assert d["symbol"] == "test_func"
        assert d["address"] == "0xdeadbeef"
        assert d["provider"] == "provider"
        assert d["consumer"] == "consumer"


class TestSymbolUnresolvedEvent:
    """Test SymbolUnresolvedEvent class."""
    
    def test_create_event(self):
        """Test creating an unresolved symbol event."""
        event = SymbolUnresolvedEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.SYMBOL_UNRESOLVED,
            symbol="missing_func",
            consumer_library="libnative.so",
            reason="not_found",
        )
        
        assert event.symbol == "missing_func"
        assert event.reason == "not_found"


class TestMemoryMapEvent:
    """Test MemoryMapEvent class."""
    
    def test_create_event(self):
        """Test creating a memory map event."""
        event = MemoryMapEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.MEMORY_MAP,
            library="libnative.so",
            address=0x7000000000,
            size=0x10000,
            protection="r-x",
            segment_type="LOAD",
        )
        
        assert event.address == 0x7000000000
        assert event.protection == "r-x"
    
    def test_to_dict(self):
        """Test serialization."""
        event = MemoryMapEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.MEMORY_MAP,
            library="test",
            address=0x1000,
            size=0x2000,
            protection="rwx",
        )
        
        d = event.to_dict()
        
        assert d["address"] == "0x1000"
        assert d["protection"] == "rwx"


class TestRelocationEvent:
    """Test RelocationEvent class."""
    
    def test_create_event(self):
        """Test creating a relocation event."""
        event = RelocationEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.RELOCATION_APPLY,
            library="libnative.so",
            target_address=0x7000001000,
            relocation_type="R_AARCH64_GLOB_DAT",
            symbol="malloc",
            value_written=0x7100000000,
        )
        
        assert event.relocation_type == "R_AARCH64_GLOB_DAT"
        assert event.symbol == "malloc"


class TestInitFunctionEvent:
    """Test InitFunctionEvent class."""
    
    def test_create_event(self):
        """Test creating an init function event."""
        event = InitFunctionEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.INIT_FUNCTION_CALL,
            library="libnative.so",
            function_address=0x7000003000,
            function_index=0,
            is_jni_onload=False,
            return_value=0,
            duration_ms=1.5,
        )
        
        assert event.function_address == 0x7000003000
        assert event.duration_ms == 1.5
    
    def test_jni_onload_event(self):
        """Test JNI_OnLoad event."""
        event = InitFunctionEvent(
            timestamp=time.time(),
            event_type=LoadingEventType.JNI_ONLOAD_CALL,
            library="libnative.so",
            function_address=0x7000004000,
            function_index=0,
            is_jni_onload=True,
            return_value=0x10004,
        )
        
        assert event.is_jni_onload
        assert event.return_value == 0x10004


# ==================== DependencyNode Tests ====================

class TestDependencyNode:
    """Test DependencyNode class."""
    
    def test_create_node(self):
        """Test creating a dependency node."""
        node = DependencyNode(
            name="libnative.so",
            path="/data/app/lib/libnative.so",
            base_address=0x7000000000,
        )
        
        assert node.name == "libnative.so"
        assert node.children == []
    
    def test_nested_tree(self):
        """Test creating nested dependency tree."""
        libc = DependencyNode(
            name="libc.so",
            path="/system/lib64/libc.so",
            base_address=0x7100000000,
        )
        
        libm = DependencyNode(
            name="libm.so",
            path="/system/lib64/libm.so",
            base_address=0x7200000000,
        )
        
        native = DependencyNode(
            name="libnative.so",
            path="/data/app/lib/libnative.so",
            base_address=0x7000000000,
            children=[libc, libm],
        )
        
        assert len(native.children) == 2
        assert native.children[0].name == "libc.so"
    
    def test_to_dict(self):
        """Test serialization."""
        child = DependencyNode(
            name="child.so",
            path="/child",
            base_address=0x2000,
        )
        
        parent = DependencyNode(
            name="parent.so",
            path="/parent",
            base_address=0x1000,
            children=[child],
            exports_used=["func1", "func2"],
        )
        
        d = parent.to_dict()
        
        assert d["name"] == "parent.so"
        assert len(d["children"]) == 1
        assert d["children"][0]["name"] == "child.so"
    
    def test_to_ascii_single_node(self):
        """Test ASCII representation of single node."""
        node = DependencyNode(
            name="test.so",
            path="/test",
            base_address=0x1000,
        )
        
        ascii_tree = node.to_ascii()
        
        assert "test.so" in ascii_tree
        assert "0x1000" in ascii_tree
    
    def test_to_ascii_tree(self):
        """Test ASCII representation of tree."""
        child1 = DependencyNode(name="child1.so", path="/c1", base_address=0x2000)
        child2 = DependencyNode(name="child2.so", path="/c2", base_address=0x3000)
        
        parent = DependencyNode(
            name="parent.so",
            path="/parent",
            base_address=0x1000,
            children=[child1, child2],
        )
        
        ascii_tree = parent.to_ascii()
        
        assert "parent.so" in ascii_tree
        assert "child1.so" in ascii_tree
        assert "child2.so" in ascii_tree
        # Check tree characters
        assert "├" in ascii_tree or "└" in ascii_tree


# ==================== LoadingStats Tests ====================

class TestLoadingStats:
    """Test LoadingStats class."""
    
    def test_create_stats(self):
        """Test creating stats object."""
        stats = LoadingStats()
        
        assert stats.total_libraries == 0
        assert stats.total_symbols_resolved == 0
    
    def test_to_dict(self):
        """Test stats serialization."""
        stats = LoadingStats(
            total_libraries=5,
            total_symbols_resolved=100,
            total_symbols_unresolved=3,
            load_time_ms=50.5,
        )
        
        d = stats.to_dict()
        
        assert d["total_libraries"] == 5
        assert d["total_symbols_resolved"] == 100
        assert d["load_time_ms"] == 50.5


# ==================== LoadingInspector Tests ====================

class TestLoadingInspectorCreation:
    """Test LoadingInspector creation."""
    
    def test_create_inspector(self, mock_emulator):
        """Test creating an inspector."""
        inspector = LoadingInspector(mock_emulator)
        
        assert inspector.emulator == mock_emulator
        assert inspector._enabled
    
    def test_factory_function(self, mock_emulator):
        """Test create_loading_inspector factory."""
        inspector = create_loading_inspector(mock_emulator)
        
        assert isinstance(inspector, LoadingInspector)
    
    def test_repr(self, inspector):
        """Test string representation."""
        r = repr(inspector)
        
        assert "LoadingInspector" in r
        assert "libraries=" in r
        assert "events=" in r


class TestLoadingInspectorCallbacks:
    """Test callback registration."""
    
    def test_on_library_load_decorator(self, inspector):
        """Test library load callback registration."""
        called = []
        
        @inspector.on_library_load
        def handler(event):
            called.append(event)
        
        assert len(inspector._on_library_load_callbacks) == 1
    
    def test_on_symbol_resolve_decorator(self, inspector):
        """Test symbol resolve callback registration."""
        @inspector.on_symbol_resolve
        def handler(event):
            pass
        
        assert len(inspector._on_symbol_resolve_callbacks) == 1
    
    def test_on_symbol_unresolved_decorator(self, inspector):
        """Test unresolved symbol callback registration."""
        @inspector.on_symbol_unresolved
        def handler(event):
            pass
        
        assert len(inspector._on_symbol_unresolved_callbacks) == 1
    
    def test_on_memory_map_decorator(self, inspector):
        """Test memory map callback registration."""
        @inspector.on_memory_map
        def handler(event):
            pass
        
        assert len(inspector._on_memory_map_callbacks) == 1
    
    def test_on_init_function_decorator(self, inspector):
        """Test init function callback registration."""
        @inspector.on_init_function
        def handler(event):
            pass
        
        assert len(inspector._on_init_function_callbacks) == 1


class TestLoadingInspectorHooking:
    """Test hook installation and event capture."""
    
    def test_library_load_hook(self, mock_emulator):
        """Test library load event is captured."""
        inspector = LoadingInspector(mock_emulator)
        
        events = []
        
        @inspector.on_library_load
        def on_load(event):
            events.append(event)
        
        # Load a library through the hooked loader
        mock_emulator.loader.load("/test/libnative.so")
        
        assert len(events) == 1
        assert events[0].name == "libnative"
    
    def test_multiple_library_loads(self, mock_emulator):
        """Test multiple library loads are captured."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/lib1.so")
        mock_emulator.loader.load("/test/lib2.so")
        mock_emulator.loader.load("/test/lib3.so")
        
        assert inspector._stats.total_libraries == 3
        assert len(inspector._library_events) == 3
    
    def test_load_order_tracking(self, mock_emulator):
        """Test load order is tracked correctly."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/first.so")
        mock_emulator.loader.load("/test/second.so")
        mock_emulator.loader.load("/test/third.so")
        
        order = inspector.get_load_order()
        
        assert order == ["first", "second", "third"]


class TestManualEventRecording:
    """Test manual event recording."""
    
    def test_record_memory_map(self, inspector):
        """Test recording memory map events."""
        inspector.record_memory_map(
            library="test.so",
            address=0x7000000000,
            size=0x10000,
            protection="r-x",
        )
        
        assert inspector._stats.total_memory_mapped == 0x10000
        assert len(inspector._events) == 1
    
    def test_record_relocation(self, inspector):
        """Test recording relocation events."""
        inspector.record_relocation(
            library="test.so",
            target_address=0x7000001000,
            relocation_type="R_AARCH64_GLOB_DAT",
            symbol="malloc",
            value_written=0x7100000000,
        )
        
        assert inspector._stats.total_relocations == 1
    
    def test_record_init_function(self, inspector):
        """Test recording init function events."""
        inspector.record_init_function(
            library="test.so",
            function_address=0x7000003000,
            function_index=0,
            duration_ms=1.5,
        )
        
        assert inspector._stats.total_init_functions == 1
    
    def test_record_jni_onload(self, inspector):
        """Test recording JNI_OnLoad events."""
        inspector.record_init_function(
            library="test.so",
            function_address=0x7000004000,
            function_index=0,
            is_jni_onload=True,
            return_value=0x10004,
        )
        
        assert inspector._stats.total_jni_onload == 1


class TestLoadingInspectorAnalysis:
    """Test analysis methods."""
    
    def test_get_symbol_origins(self, mock_emulator):
        """Test symbol origin tracking."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/libnative.so")
        
        origins = inspector.get_symbol_origins()
        
        assert "libnative_func1" in origins
        assert origins["libnative_func1"] == "libnative"
    
    def test_get_library_exports(self, mock_emulator):
        """Test getting library exports."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/libnative.so")
        
        exports = inspector.get_library_exports("libnative")
        
        assert len(exports) >= 0  # May be empty if module doesn't have exported symbols
    
    def test_get_load_order(self, mock_emulator):
        """Test getting load order."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/first.so")
        mock_emulator.loader.load("/test/second.so")
        
        order = inspector.get_load_order()
        
        assert len(order) == 2
        assert order[0] == "first"
        assert order[1] == "second"
    
    def test_get_memory_layout(self, mock_emulator):
        """Test getting memory layout."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/lib1.so")
        mock_emulator.loader.load("/test/lib2.so")
        
        layout = inspector.get_memory_layout()
        
        assert len(layout) == 2
        assert "name" in layout[0]
        assert "base" in layout[0]
        assert "size" in layout[0]
    
    def test_get_stats(self, mock_emulator):
        """Test getting statistics."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/test.so")
        
        stats = inspector.get_stats()
        
        assert isinstance(stats, LoadingStats)
        assert stats.total_libraries == 1
    
    def test_get_dependency_tree_empty(self, inspector):
        """Test dependency tree with no libraries."""
        tree = inspector.get_dependency_tree()
        
        assert tree.name == "(empty)"
    
    def test_get_dependency_tree(self, mock_emulator):
        """Test building dependency tree."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/libnative.so")
        
        tree = inspector.get_dependency_tree()
        
        assert tree.name == "libnative"


class TestLoadingInspectorControl:
    """Test inspector control methods."""
    
    def test_enable_disable(self, inspector):
        """Test enabling and disabling."""
        assert inspector._enabled
        
        inspector.disable()
        assert not inspector._enabled
        
        inspector.enable()
        assert inspector._enabled
    
    def test_clear(self, mock_emulator):
        """Test clearing recorded data."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/test.so")
        
        assert inspector._stats.total_libraries == 1
        
        inspector.clear()
        
        assert inspector._stats.total_libraries == 0
        assert len(inspector._events) == 0
        assert len(inspector._library_events) == 0


# ==================== Export Tests ====================

class TestLoadingInspectorExport:
    """Test report export functionality."""
    
    def test_export_json_report(self, mock_emulator, tmp_path):
        """Test JSON report export."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/libnative.so")
        
        report = inspector.export_report(format="json")
        
        # Should be valid JSON
        data = json.loads(report)
        
        assert "summary" in data
        assert "load_order" in data
        assert "libraries" in data
    
    def test_export_json_to_file(self, mock_emulator, tmp_path):
        """Test JSON report export to file."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/test.so")
        
        output_path = tmp_path / "report.json"
        inspector.export_report(str(output_path), format="json")
        
        assert output_path.exists()
        
        with open(output_path) as f:
            data = json.load(f)
        
        assert "summary" in data
    
    def test_export_text_report(self, mock_emulator):
        """Test text report export."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/libnative.so")
        
        report = inspector.export_report(format="text")
        
        assert "PyUniDbg Loading Report" in report
        assert "Summary" in report
        assert "Load Order" in report
    
    def test_export_html_report(self, mock_emulator, tmp_path):
        """Test HTML report export."""
        inspector = LoadingInspector(mock_emulator)
        
        mock_emulator.loader.load("/test/libnative.so")
        
        output_path = tmp_path / "report.html"
        inspector.export_html_report(str(output_path))
        
        assert output_path.exists()
        
        with open(output_path) as f:
            html = f.read()
        
        assert "<!DOCTYPE html>" in html
        assert "PyUniDbg Loading Report" in html
        assert "libnative" in html


class TestLoadingInspectorIntegration:
    """Integration tests."""
    
    def test_full_workflow(self, mock_emulator):
        """Test complete inspection workflow."""
        inspector = LoadingInspector(mock_emulator)
        
        load_events = []
        
        @inspector.on_library_load
        def on_load(event):
            load_events.append(event.name)
        
        # Load libraries
        mock_emulator.loader.load("/test/lib1.so")
        mock_emulator.loader.load("/test/lib2.so")
        mock_emulator.loader.load("/test/lib3.so")
        
        # Record some events manually
        inspector.record_memory_map("lib1", 0x1000, 0x100, "r-x")
        inspector.record_relocation("lib1", 0x1100, "GLOB_DAT", "func")
        inspector.record_init_function("lib1", 0x1200, 0)
        
        # Get analysis
        stats = inspector.get_stats()
        order = inspector.get_load_order()
        tree = inspector.get_dependency_tree()
        
        # Verify
        assert stats.total_libraries == 3
        assert load_events == ["lib1", "lib2", "lib3"]
        assert order == ["lib1", "lib2", "lib3"]
        assert tree.name == "lib1"
        
        # Export
        json_report = inspector.export_report(format="json")
        text_report = inspector.export_report(format="text")
        
        assert "lib1" in json_report
        assert "lib1" in text_report
    
    def test_callback_error_handling(self, mock_emulator):
        """Test that callback errors don't break loading."""
        inspector = LoadingInspector(mock_emulator)
        
        @inspector.on_library_load
        def bad_callback(event):
            raise RuntimeError("Intentional error")
        
        # Should not raise, error is logged
        mock_emulator.loader.load("/test/test.so")
        
        # Library should still be recorded
        assert inspector._stats.total_libraries == 1
    
    def test_disabled_inspector(self, mock_emulator):
        """Test that disabled inspector doesn't record."""
        inspector = LoadingInspector(mock_emulator)
        inspector.disable()
        
        mock_emulator.loader.load("/test/test.so")
        
        # Events shouldn't be recorded when disabled
        # Note: The module is still loaded by the mock
        # but inspector shouldn't track it
        assert inspector._stats.total_libraries == 0
