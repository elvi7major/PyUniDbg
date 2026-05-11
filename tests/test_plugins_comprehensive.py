"""
Comprehensive tests for the Plugin System module.
Additional tests for edge cases and complete coverage.
"""

import json
import pytest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch, Mock

from pyunidbg.core.plugins import (
    # Enums
    PluginType,
    PluginState,
    HookPriority,
    # Data classes
    PluginInfo,
    PluginEntry,
    # Base classes
    Plugin,
    AnalyzerPlugin,
    HookPlugin,
    LoaderPlugin,
    ExporterPlugin,
    # Registry and Manager
    PluginRegistry,
    PluginLoader,
    PluginManager,
    # Factory
    create_plugin_manager,
)


# =============================================================================
# Sample Plugins for Testing
# =============================================================================

class BasicPlugin(Plugin):
    """Basic plugin for testing."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="basic_plugin",
            version="1.0.0",
            description="Basic test plugin",
        )


class PluginWithCommands(Plugin):
    """Plugin with custom commands."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="plugin_with_commands",
            version="1.0.0",
            description="Plugin with commands",
        )
    
    def get_commands(self):
        return {
            "cmd1": self.cmd1_handler,
            "cmd2": self.cmd2_handler,
        }
    
    def cmd1_handler(self, arg):
        return f"cmd1: {arg}"
    
    def cmd2_handler(self, *args):
        return f"cmd2: {args}"
    
    def get_config_schema(self):
        return {"type": "object", "properties": {"setting": {"type": "string"}}}


class PluginWithHooks(HookPlugin):
    """Hook plugin with commands for testing."""
    
    def __init__(self, priority=HookPriority.NORMAL):
        super().__init__(priority=priority)
        self.call_log = []
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="plugin_with_hooks",
            version="1.0.0",
            plugin_type=PluginType.HOOK,
        )
    
    def load(self, emulator):
        super().load(emulator)
        self.register_hook("event1", self.on_event1)
        self.register_hook("event2", self.on_event2)
    
    def on_event1(self, data):
        self.call_log.append(("event1", data))
        return data * 2
    
    def on_event2(self, data):
        self.call_log.append(("event2", data))
        return data + 1
    
    def get_commands(self):
        return {"hook_cmd": lambda: "hook command"}


class HighPriorityHookPlugin(HookPlugin):
    """High priority hook plugin."""
    
    def __init__(self):
        super().__init__(priority=HookPriority.HIGH)
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="high_priority_hook",
            version="1.0.0",
            plugin_type=PluginType.HOOK,
        )
    
    def load(self, emulator):
        super().load(emulator)
        self.register_hook("event1", lambda x: x * 10)


class LowPriorityHookPlugin(HookPlugin):
    """Low priority hook plugin."""
    
    def __init__(self):
        super().__init__(priority=HookPriority.LOW)
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="low_priority_hook",
            version="1.0.0",
            plugin_type=PluginType.HOOK,
        )
    
    def load(self, emulator):
        super().load(emulator)
        self.register_hook("event1", lambda x: x + 100)


class AnalyzerWithReset(AnalyzerPlugin):
    """Analyzer plugin with reset capability."""
    
    def __init__(self):
        super().__init__()
        self._data = []
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="analyzer_with_reset",
            version="1.0.0",
            plugin_type=PluginType.ANALYZER,
        )
    
    def analyze(self, data):
        self._data.append(data)
        return len(self._data)
    
    def get_results(self):
        return self._data.copy()
    
    def reset(self):
        self._data.clear()


class LoaderWithExtensions(LoaderPlugin):
    """Loader plugin with extension support."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="loader_with_extensions",
            version="1.0.0",
            plugin_type=PluginType.LOADER,
        )
    
    def can_load(self, path):
        ext = Path(path).suffix
        return ext in ['.custom', '.data']
    
    def load_file(self, path):
        return {"file": str(path), "type": Path(path).suffix}
    
    def get_supported_extensions(self):
        return ['.custom', '.data']


class ExporterWithFormats(ExporterPlugin):
    """Exporter plugin with format support."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="exporter_with_formats",
            version="1.0.0",
            plugin_type=PluginType.EXPORTER,
        )
    
    def export(self, data, path):
        with open(path, 'w') as f:
            json.dump(data, f)
    
    def get_supported_formats(self):
        return ['json', 'xml', 'csv']


# =============================================================================
# PluginType Enum Tests
# =============================================================================

class TestPluginTypeEnum:
    """Additional tests for PluginType enum."""
    
    def test_all_types_unique(self):
        """Test all plugin types have unique values."""
        values = [t.value for t in PluginType]
        assert len(values) == len(set(values))
    
    def test_type_auto_increment(self):
        """Test auto() increments properly."""
        # Just verify they all have different values
        types = list(PluginType)
        for i, t in enumerate(types[1:], 1):
            assert t.value > types[0].value


# =============================================================================
# PluginState Enum Tests
# =============================================================================

class TestPluginStateEnum:
    """Additional tests for PluginState enum."""
    
    def test_all_states_unique(self):
        """Test all plugin states have unique values."""
        values = [s.value for s in PluginState]
        assert len(values) == len(set(values))
    
    def test_error_state_exists(self):
        """Test ERROR state exists for error handling."""
        assert PluginState.ERROR
        assert PluginState.ERROR != PluginState.UNLOADED


# =============================================================================
# HookPriority Enum Tests
# =============================================================================

class TestHookPriorityEnum:
    """Additional tests for HookPriority enum."""
    
    def test_priority_ordering(self):
        """Test priorities are ordered correctly."""
        assert HookPriority.HIGHEST.value < HookPriority.HIGH.value
        assert HookPriority.HIGH.value < HookPriority.NORMAL.value
        assert HookPriority.NORMAL.value < HookPriority.LOW.value
        assert HookPriority.LOW.value < HookPriority.LOWEST.value
    
    def test_all_priorities_unique(self):
        """Test all priorities have unique values."""
        values = [p.value for p in HookPriority]
        assert len(values) == len(set(values))


# =============================================================================
# PluginInfo Tests
# =============================================================================

class TestPluginInfoComprehensive:
    """Comprehensive tests for PluginInfo."""
    
    def test_defaults(self):
        """Test default values."""
        info = PluginInfo(name="test", version="1.0")
        
        assert info.author == ""
        assert info.description == ""
        assert info.plugin_type == PluginType.UTILITY
        assert info.dependencies == []
        assert info.website == ""
        assert info.license == ""
        assert info.min_version == ""
        assert info.max_version == ""
    
    def test_full_initialization(self):
        """Test full initialization with all fields."""
        info = PluginInfo(
            name="full_plugin",
            version="2.0.0",
            author="Test Author",
            description="Full description",
            plugin_type=PluginType.ANALYZER,
            dependencies=["dep1", "dep2"],
            website="https://example.com",
            license="MIT",
            min_version="1.0.0",
            max_version="3.0.0",
        )
        
        assert info.name == "full_plugin"
        assert info.version == "2.0.0"
        assert info.author == "Test Author"
        assert len(info.dependencies) == 2
    
    def test_to_dict_complete(self):
        """Test to_dict with all fields."""
        info = PluginInfo(
            name="dict_test",
            version="1.0",
            author="Author",
            description="Desc",
            plugin_type=PluginType.HOOK,
            dependencies=["dep"],
            website="http://test.com",
            license="Apache-2.0",
            min_version="0.5",
            max_version="2.0",
        )
        
        d = info.to_dict()
        
        assert d["name"] == "dict_test"
        assert d["type"] == "HOOK"
        assert d["dependencies"] == ["dep"]
        assert d["website"] == "http://test.com"
        assert d["license"] == "Apache-2.0"
        assert d["min_version"] == "0.5"
        assert d["max_version"] == "2.0"
    
    def test_from_dict_defaults(self):
        """Test from_dict with minimal data."""
        data = {}
        info = PluginInfo.from_dict(data)
        
        assert info.name == ""
        assert info.version == ""
        assert info.plugin_type == PluginType.UTILITY
    
    def test_from_dict_roundtrip(self):
        """Test dict roundtrip preserves data."""
        original = PluginInfo(
            name="roundtrip",
            version="3.0",
            plugin_type=PluginType.EXPORTER,
        )
        
        data = original.to_dict()
        restored = PluginInfo.from_dict(data)
        
        assert restored.name == original.name
        assert restored.version == original.version
        assert restored.plugin_type == original.plugin_type


# =============================================================================
# Plugin Base Class Tests
# =============================================================================

class TestPluginBase:
    """Comprehensive tests for Plugin base class."""
    
    def test_initial_state(self):
        """Test initial state is UNLOADED."""
        plugin = BasicPlugin()
        assert plugin.state == PluginState.UNLOADED
    
    def test_emulator_none_initially(self):
        """Test emulator is None initially."""
        plugin = BasicPlugin()
        assert plugin.emulator is None
    
    def test_config_empty_initially(self):
        """Test config is empty dict initially."""
        plugin = BasicPlugin()
        assert plugin.config == {}
    
    def test_load_sets_state(self):
        """Test load sets state to LOADED."""
        plugin = BasicPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        
        assert plugin.state == PluginState.LOADED
        assert plugin.emulator is emulator
    
    def test_unload_resets_state(self):
        """Test unload resets state."""
        plugin = BasicPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        plugin.unload()
        
        assert plugin.state == PluginState.UNLOADED
        assert plugin.emulator is None
    
    def test_enable_from_loaded(self):
        """Test enable from LOADED state."""
        plugin = BasicPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        plugin.enable()
        
        assert plugin.state == PluginState.ENABLED
    
    def test_enable_from_disabled(self):
        """Test enable from DISABLED state."""
        plugin = BasicPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        plugin.enable()
        plugin.disable()
        plugin.enable()
        
        assert plugin.state == PluginState.ENABLED
    
    def test_disable_from_enabled(self):
        """Test disable from ENABLED state."""
        plugin = BasicPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        plugin.enable()
        plugin.disable()
        
        assert plugin.state == PluginState.DISABLED
    
    def test_disable_not_enabled_no_change(self):
        """Test disable when not enabled."""
        plugin = BasicPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        original_state = plugin.state
        plugin.disable()
        
        # Should stay in LOADED (not change to DISABLED)
        assert plugin.state == original_state
    
    def test_configure_merges(self):
        """Test configure merges config."""
        plugin = BasicPlugin()
        
        plugin.configure({"key1": "value1"})
        plugin.configure({"key2": "value2"})
        
        assert plugin.config["key1"] == "value1"
        assert plugin.config["key2"] == "value2"
    
    def test_get_config_schema_default(self):
        """Test default config schema is empty."""
        plugin = BasicPlugin()
        assert plugin.get_config_schema() == {}
    
    def test_get_commands_default(self):
        """Test default commands is empty."""
        plugin = BasicPlugin()
        assert plugin.get_commands() == {}
    
    def test_repr_format(self):
        """Test repr format."""
        plugin = BasicPlugin()
        
        result = repr(plugin)
        
        assert "BasicPlugin" in result
        assert "basic_plugin" in result
        assert "UNLOADED" in result


# =============================================================================
# PluginEntry Tests
# =============================================================================

class TestPluginEntryComprehensive:
    """Comprehensive tests for PluginEntry."""
    
    def test_default_values(self):
        """Test default values."""
        plugin = BasicPlugin()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.path is None
        assert entry.load_time == 0.0
        assert entry.error is None
    
    def test_is_enabled_false_when_unloaded(self):
        """Test is_enabled is False when unloaded."""
        plugin = BasicPlugin()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.is_enabled is False
    
    def test_is_enabled_true_when_enabled(self):
        """Test is_enabled is True when enabled."""
        plugin = BasicPlugin()
        plugin.load(MagicMock())
        plugin.enable()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.is_enabled is True
    
    def test_is_loaded_unloaded(self):
        """Test is_loaded when unloaded."""
        plugin = BasicPlugin()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.is_loaded is False
    
    def test_is_loaded_loaded(self):
        """Test is_loaded when loaded."""
        plugin = BasicPlugin()
        plugin.load(MagicMock())
        entry = PluginEntry(plugin=plugin)
        
        assert entry.is_loaded is True
    
    def test_is_loaded_enabled(self):
        """Test is_loaded when enabled."""
        plugin = BasicPlugin()
        plugin.load(MagicMock())
        plugin.enable()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.is_loaded is True
    
    def test_is_loaded_disabled(self):
        """Test is_loaded when disabled."""
        plugin = BasicPlugin()
        plugin.load(MagicMock())
        plugin.enable()
        plugin.disable()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.is_loaded is True
    
    def test_to_dict_complete(self):
        """Test to_dict with all fields."""
        plugin = BasicPlugin()
        entry = PluginEntry(
            plugin=plugin,
            path="/path/to/plugin.py",
            load_time=12345.678,
            error="Some error",
        )
        
        d = entry.to_dict()
        
        assert "info" in d
        assert d["state"] == "UNLOADED"
        assert d["path"] == "/path/to/plugin.py"
        assert d["load_time"] == 12345.678
        assert d["error"] == "Some error"


# =============================================================================
# PluginRegistry Tests
# =============================================================================

class TestPluginRegistryComprehensive:
    """Comprehensive tests for PluginRegistry."""
    
    def test_empty_registry(self):
        """Test empty registry."""
        registry = PluginRegistry()
        
        assert len(registry) == 0
        assert list(registry) == []
    
    def test_register_returns_true(self):
        """Test register returns True on success."""
        registry = PluginRegistry()
        plugin = BasicPlugin()
        
        result = registry.register(plugin)
        
        assert result is True
    
    def test_register_duplicate_returns_false(self):
        """Test register duplicate returns False."""
        registry = PluginRegistry()
        plugin1 = BasicPlugin()
        plugin2 = BasicPlugin()  # Same name
        
        registry.register(plugin1)
        result = registry.register(plugin2)
        
        assert result is False
    
    def test_unregister_unloads_plugin(self):
        """Test unregister unloads plugin first."""
        registry = PluginRegistry()
        plugin = BasicPlugin()
        plugin.load(MagicMock())
        
        registry.register(plugin)
        registry.unregister("basic_plugin")
        
        assert plugin.state == PluginState.UNLOADED
    
    def test_unregister_nonexistent(self):
        """Test unregister nonexistent returns False."""
        registry = PluginRegistry()
        
        result = registry.unregister("nonexistent")
        
        assert result is False
    
    def test_get_nonexistent(self):
        """Test get nonexistent returns None."""
        registry = PluginRegistry()
        
        result = registry.get("nonexistent")
        
        assert result is None
    
    def test_get_entry_nonexistent(self):
        """Test get_entry nonexistent returns None."""
        registry = PluginRegistry()
        
        result = registry.get_entry("nonexistent")
        
        assert result is None
    
    def test_get_all_multiple(self):
        """Test get_all with multiple plugins."""
        registry = PluginRegistry()
        
        p1 = BasicPlugin()
        p1._name = "p1"
        
        # Create plugins with different names
        class Plugin2(Plugin):
            @property
            def info(self):
                return PluginInfo(name="plugin2", version="1.0")
        
        class Plugin3(Plugin):
            @property
            def info(self):
                return PluginInfo(name="plugin3", version="1.0")
        
        registry.register(p1)
        registry.register(Plugin2())
        registry.register(Plugin3())
        
        all_plugins = registry.get_all()
        
        assert len(all_plugins) == 3
    
    def test_get_by_type_empty(self):
        """Test get_by_type with empty type."""
        registry = PluginRegistry()
        registry.register(BasicPlugin())
        
        result = registry.get_by_type(PluginType.ANALYZER)
        
        assert result == []
    
    def test_get_enabled_empty(self):
        """Test get_enabled with no enabled plugins."""
        registry = PluginRegistry()
        registry.register(BasicPlugin())
        
        result = registry.get_enabled()
        
        assert result == []
    
    def test_list_names(self):
        """Test list_names returns all names."""
        registry = PluginRegistry()
        registry.register(BasicPlugin())
        
        names = registry.list_names()
        
        assert "basic_plugin" in names
    
    def test_contains(self):
        """Test __contains__."""
        registry = PluginRegistry()
        registry.register(BasicPlugin())
        
        assert "basic_plugin" in registry
        assert "nonexistent" not in registry
    
    def test_len(self):
        """Test __len__."""
        registry = PluginRegistry()
        registry.register(BasicPlugin())
        
        assert len(registry) == 1


# =============================================================================
# PluginLoader Tests
# =============================================================================

class TestPluginLoaderComprehensive:
    """Comprehensive tests for PluginLoader."""
    
    def test_add_nonexistent_path(self):
        """Test add_plugin_path with nonexistent path."""
        loader = PluginLoader()
        
        loader.add_plugin_path("/nonexistent/path")
        
        assert Path("/nonexistent/path") not in loader._plugin_paths
    
    def test_add_duplicate_path(self):
        """Test add_plugin_path with duplicate path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            loader = PluginLoader()
            
            loader.add_plugin_path(tmpdir)
            loader.add_plugin_path(tmpdir)
            
            assert loader._plugin_paths.count(Path(tmpdir)) == 1
    
    def test_load_nonpy_file(self):
        """Test load_plugin_file with non-.py file."""
        with tempfile.NamedTemporaryFile(suffix=".txt") as f:
            loader = PluginLoader()
            
            result = loader.load_plugin_file(f.name)
            
            assert result is None
    
    def test_load_nonexistent_file(self):
        """Test load_plugin_file with nonexistent file."""
        loader = PluginLoader()
        
        result = loader.load_plugin_file("/nonexistent/plugin.py")
        
        assert result is None
    
    def test_load_directory_nonexistent(self):
        """Test load_plugin_directory with nonexistent directory."""
        loader = PluginLoader()
        
        result = loader.load_plugin_directory("/nonexistent/dir")
        
        assert result == []
    
    def test_load_directory_skips_underscore(self):
        """Test load_plugin_directory skips _files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a file starting with _
            (Path(tmpdir) / "_private.py").write_text("x = 1")
            
            loader = PluginLoader()
            result = loader.load_plugin_directory(tmpdir)
            
            # Should not load the _private.py file
            assert len(result) == 0
    
    def test_load_builtin_plugins(self):
        """Test load_builtin_plugins returns empty list."""
        loader = PluginLoader()
        
        result = loader.load_builtin_plugins()
        
        assert result == []
    
    def test_discover_plugins_empty(self):
        """Test discover_plugins with no paths."""
        loader = PluginLoader()
        
        result = loader.discover_plugins()
        
        assert result == []
    
    def test_load_plugin_file_bad_module(self):
        """Test load_plugin_file with invalid Python."""
        with tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode='w') as f:
            f.write("this is not valid python {{{{")
            f.flush()
            
            loader = PluginLoader()
            result = loader.load_plugin_file(f.name)
            
            assert result is None


# =============================================================================
# PluginManager Tests
# =============================================================================

class TestPluginManagerComprehensive:
    """Comprehensive tests for PluginManager."""
    
    def test_set_emulator(self):
        """Test set_emulator."""
        manager = PluginManager()
        emulator = MagicMock()
        
        manager.set_emulator(emulator)
        
        assert manager.emulator is emulator
    
    def test_add_plugin_path(self):
        """Test add_plugin_path."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = PluginManager()
            
            manager.add_plugin_path(tmpdir)
            
            assert Path(tmpdir) in manager.loader._plugin_paths
    
    def test_unload_nonexistent(self):
        """Test unload_plugin nonexistent."""
        manager = PluginManager()
        
        result = manager.unload_plugin("nonexistent")
        
        assert result is False
    
    def test_enable_nonexistent(self):
        """Test enable_plugin nonexistent."""
        manager = PluginManager()
        
        result = manager.enable_plugin("nonexistent")
        
        assert result is False
    
    def test_disable_nonexistent(self):
        """Test disable_plugin nonexistent."""
        manager = PluginManager()
        
        result = manager.disable_plugin("nonexistent")
        
        assert result is False
    
    def test_get_plugin_nonexistent(self):
        """Test get_plugin nonexistent."""
        manager = PluginManager()
        
        result = manager.get_plugin("nonexistent")
        
        assert result is None
    
    def test_execute_command_unknown(self):
        """Test execute_command with unknown command."""
        manager = PluginManager()
        
        with pytest.raises(ValueError, match="Unknown command"):
            manager.execute_command("unknown_cmd")
    
    def test_execute_command_disabled_plugin(self):
        """Test execute_command with disabled plugin."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = PluginWithCommands()
        manager.register_plugin(plugin)
        # Don't enable
        
        with pytest.raises(RuntimeError, match="not enabled"):
            manager.execute_command("cmd1", "arg")
    
    def test_execute_command_success(self):
        """Test execute_command success."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = PluginWithCommands()
        manager.register_plugin(plugin)
        manager.enable_plugin("plugin_with_commands")
        
        result = manager.execute_command("cmd1", "test")
        
        assert result == "cmd1: test"
    
    def test_dispatch_event_to_enabled(self):
        """Test dispatch_event only to enabled plugins."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = PluginWithHooks()
        manager.register_plugin(plugin)
        # Not enabled - should not receive events
        
        results = manager.dispatch_event("event1", 5)
        
        assert results == []
    
    def test_dispatch_event_handler_error(self):
        """Test dispatch_event handles handler errors."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        class ErrorHookPlugin(HookPlugin):
            @property
            def info(self):
                return PluginInfo(name="error_hook", version="1.0", plugin_type=PluginType.HOOK)
            
            def load(self, emu):
                super().load(emu)
                self.register_hook("test", lambda x: 1/0)  # Will raise
        
        plugin = ErrorHookPlugin()
        manager.register_plugin(plugin)
        manager.enable_plugin("error_hook")
        
        # Should not raise, just log error
        results = manager.dispatch_event("test", 5)
        
        assert results == []  # No results because handler errored
    
    def test_get_commands(self):
        """Test get_commands returns all commands."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = PluginWithCommands()
        manager.register_plugin(plugin)
        
        commands = manager.get_commands()
        
        assert "cmd1" in commands
        assert "cmd2" in commands
        assert commands["cmd1"] == "plugin_with_commands"
    
    def test_get_analyzers(self):
        """Test get_analyzers."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        analyzer = AnalyzerWithReset()
        manager.register_plugin(analyzer)
        
        result = manager.get_analyzers()
        
        assert analyzer in result
    
    def test_get_loaders(self):
        """Test get_loaders."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        loader = LoaderWithExtensions()
        manager.register_plugin(loader)
        
        result = manager.get_loaders()
        
        assert loader in result
    
    def test_get_exporters(self):
        """Test get_exporters."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        exporter = ExporterWithFormats()
        manager.register_plugin(exporter)
        
        result = manager.get_exporters()
        
        assert exporter in result
    
    def test_find_loader_no_match(self):
        """Test find_loader with no matching loader."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        loader = LoaderWithExtensions()
        manager.register_plugin(loader)
        manager.enable_plugin("loader_with_extensions")
        
        result = manager.find_loader("/path/to/file.unknown")
        
        assert result is None
    
    def test_find_loader_match(self):
        """Test find_loader with matching loader."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        loader = LoaderWithExtensions()
        manager.register_plugin(loader)
        manager.enable_plugin("loader_with_extensions")
        
        result = manager.find_loader("/path/to/file.custom")
        
        assert result is loader
    
    def test_configure_plugin_success(self):
        """Test configure_plugin success."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = BasicPlugin()
        manager.register_plugin(plugin)
        
        result = manager.configure_plugin("basic_plugin", {"key": "value"})
        
        assert result is True
        assert plugin.config["key"] == "value"
    
    def test_configure_plugin_nonexistent(self):
        """Test configure_plugin nonexistent."""
        manager = PluginManager()
        
        result = manager.configure_plugin("nonexistent", {})
        
        assert result is False
    
    def test_list_plugins(self):
        """Test list_plugins."""
        manager = PluginManager()
        manager.register_plugin(BasicPlugin())
        
        result = manager.list_plugins()
        
        assert len(result) == 1
        assert result[0]["info"]["name"] == "basic_plugin"
    
    def test_discover_plugins(self):
        """Test discover_plugins sets up plugins."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        # Discover returns empty for default paths
        result = manager.discover_plugins()
        
        assert result == []
    
    def test_save_load_state(self):
        """Test save_state and load_state."""
        with tempfile.TemporaryDirectory() as tmpdir:
            state_file = Path(tmpdir) / "state.json"
            
            manager = PluginManager()
            emulator = MagicMock()
            manager.set_emulator(emulator)
            
            plugin = BasicPlugin()
            manager.register_plugin(plugin)
            manager.enable_plugin("basic_plugin")
            manager.configure_plugin("basic_plugin", {"setting": "value"})
            
            manager.save_state(state_file)
            
            # Create new manager and load state
            manager2 = PluginManager()
            manager2.set_emulator(MagicMock())
            
            plugin2 = BasicPlugin()
            manager2.register_plugin(plugin2)
            
            manager2.load_state(state_file)
            
            assert plugin2.state == PluginState.ENABLED
            assert plugin2.config["setting"] == "value"
    
    def test_load_state_nonexistent(self):
        """Test load_state with nonexistent file."""
        manager = PluginManager()
        
        # Should not raise
        manager.load_state("/nonexistent/state.json")
    
    def test_repr(self):
        """Test __repr__."""
        manager = PluginManager()
        manager.register_plugin(BasicPlugin())
        
        result = repr(manager)
        
        assert "PluginManager" in result
        assert "plugins=1" in result


# =============================================================================
# Hook Priority Tests
# =============================================================================

class TestHookPriorityExecution:
    """Test hook execution order based on priority."""
    
    def test_hooks_execute_in_priority_order(self):
        """Test hooks execute in priority order."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        high = HighPriorityHookPlugin()
        low = LowPriorityHookPlugin()
        
        manager.register_plugin(high)
        manager.register_plugin(low)
        manager.enable_plugin("high_priority_hook")
        manager.enable_plugin("low_priority_hook")
        
        # Both registered for "event1"
        results = manager.dispatch_event("event1", 5)
        
        # High priority runs first (5 * 10 = 50), then low (5 + 100 = 105)
        assert results == [50, 105]


# =============================================================================
# create_plugin_manager Tests
# =============================================================================

class TestCreatePluginManagerComprehensive:
    """Comprehensive tests for create_plugin_manager factory."""
    
    def test_default_creation(self):
        """Test default creation."""
        manager = create_plugin_manager()
        
        assert manager.emulator is None
        assert len(manager.registry) == 0
    
    def test_with_auto_discover(self):
        """Test with auto_discover."""
        manager = create_plugin_manager(auto_discover=True)
        
        # Should not fail even with no plugins
        assert isinstance(manager, PluginManager)
    
    def test_with_all_options(self):
        """Test with all options."""
        with tempfile.TemporaryDirectory() as tmpdir:
            emulator = MagicMock()
            
            manager = create_plugin_manager(
                emulator=emulator,
                plugin_paths=[tmpdir],
                auto_discover=False,
            )
            
            assert manager.emulator is emulator
            assert Path(tmpdir) in manager.loader._plugin_paths


# =============================================================================
# Integration Tests
# =============================================================================

class TestPluginIntegration:
    """Integration tests for the plugin system."""
    
    def test_full_lifecycle(self):
        """Test full plugin lifecycle."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = BasicPlugin()
        
        # Register
        assert manager.register_plugin(plugin) is True
        assert plugin.state == PluginState.LOADED
        
        # Enable
        assert manager.enable_plugin("basic_plugin") is True
        assert plugin.state == PluginState.ENABLED
        
        # Configure
        assert manager.configure_plugin("basic_plugin", {"x": 1}) is True
        
        # Disable
        assert manager.disable_plugin("basic_plugin") is True
        assert plugin.state == PluginState.DISABLED
        
        # Re-enable
        assert manager.enable_plugin("basic_plugin") is True
        assert plugin.state == PluginState.ENABLED
        
        # Unload
        assert manager.unload_plugin("basic_plugin") is True
        assert plugin.state == PluginState.UNLOADED
    
    def test_hook_plugin_lifecycle(self):
        """Test hook plugin lifecycle."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = PluginWithHooks()
        manager.register_plugin(plugin)
        manager.enable_plugin("plugin_with_hooks")
        
        # Dispatch events
        results = manager.dispatch_event("event1", 10)
        assert results == [20]  # 10 * 2
        
        results = manager.dispatch_event("event2", 5)
        assert results == [6]  # 5 + 1
        
        # Check call log
        assert len(plugin.call_log) == 2
        
        # Unload clears hooks
        manager.unload_plugin("plugin_with_hooks")
        results = manager.dispatch_event("event1", 10)
        assert results == []
    
    def test_analyzer_plugin_workflow(self):
        """Test analyzer plugin workflow."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        analyzer = AnalyzerWithReset()
        manager.register_plugin(analyzer)
        
        # Analyze some data
        analyzer.analyze("data1")
        analyzer.analyze("data2")
        
        # Get results
        results = analyzer.get_results()
        assert len(results) == 2
        
        # Reset
        analyzer.reset()
        assert analyzer.get_results() == []
    
    def test_multiple_plugins_same_event(self):
        """Test multiple plugins handling same event."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin1 = PluginWithHooks()
        
        class SecondHookPlugin(HookPlugin):
            @property
            def info(self):
                return PluginInfo(name="second_hook", version="1.0", plugin_type=PluginType.HOOK)
            
            def load(self, emu):
                super().load(emu)
                self.register_hook("event1", lambda x: x + 1000)
        
        plugin2 = SecondHookPlugin()
        
        manager.register_plugin(plugin1)
        manager.register_plugin(plugin2)
        manager.enable_plugin("plugin_with_hooks")
        manager.enable_plugin("second_hook")
        
        results = manager.dispatch_event("event1", 5)
        
        # Both handlers should run
        assert len(results) == 2
        assert 10 in results  # 5 * 2
        assert 1005 in results  # 5 + 1000
