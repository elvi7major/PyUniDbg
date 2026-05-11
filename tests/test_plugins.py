"""
Tests for the Plugin System module.
"""

import json
import pytest
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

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


class TestEnums:
    """Test enum types."""
    
    def test_plugin_type_values(self):
        """Test plugin type enum values."""
        assert PluginType.ANALYZER
        assert PluginType.HOOK
        assert PluginType.LOADER
        assert PluginType.EXPORTER
        assert PluginType.UI
        assert PluginType.INTEGRATION
        assert PluginType.UTILITY
    
    def test_plugin_state_values(self):
        """Test plugin state enum values."""
        assert PluginState.UNLOADED
        assert PluginState.LOADED
        assert PluginState.ENABLED
        assert PluginState.DISABLED
        assert PluginState.ERROR
    
    def test_hook_priority_values(self):
        """Test hook priority enum values."""
        assert HookPriority.HIGHEST.value == 0
        assert HookPriority.HIGH.value == 25
        assert HookPriority.NORMAL.value == 50
        assert HookPriority.LOW.value == 75
        assert HookPriority.LOWEST.value == 100


class TestPluginInfo:
    """Test PluginInfo class."""
    
    def test_creation(self):
        """Test plugin info creation."""
        info = PluginInfo(
            name="test_plugin",
            version="1.0.0",
            author="Test Author",
            description="A test plugin",
        )
        
        assert info.name == "test_plugin"
        assert info.version == "1.0.0"
        assert info.author == "Test Author"
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        info = PluginInfo(
            name="test",
            version="1.0",
            plugin_type=PluginType.ANALYZER,
            dependencies=["dep1", "dep2"],
        )
        
        d = info.to_dict()
        assert d["name"] == "test"
        assert d["type"] == "ANALYZER"
        assert len(d["dependencies"]) == 2
    
    def test_from_dict(self):
        """Test creation from dictionary."""
        data = {
            "name": "test",
            "version": "1.0",
            "type": "HOOK",
            "author": "Author",
        }
        
        info = PluginInfo.from_dict(data)
        assert info.name == "test"
        assert info.plugin_type == PluginType.HOOK
        assert info.author == "Author"


class SamplePlugin(Plugin):
    """Sample plugin for testing."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="sample_plugin",
            version="1.0.0",
            description="Sample test plugin",
        )


class SampleAnalyzerPlugin(AnalyzerPlugin):
    """Sample analyzer plugin for testing."""
    
    def __init__(self):
        super().__init__()
        self._results = []
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="sample_analyzer",
            version="1.0.0",
            plugin_type=PluginType.ANALYZER,
        )
    
    def analyze(self, data):
        self._results.append(data)
        return len(self._results)
    
    def get_results(self):
        return self._results
    
    def reset(self):
        self._results.clear()


class SampleHookPlugin(HookPlugin):
    """Sample hook plugin for testing."""
    
    def __init__(self):
        super().__init__(priority=HookPriority.NORMAL)
        self.hook_calls = []
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="sample_hook",
            version="1.0.0",
            plugin_type=PluginType.HOOK,
        )
    
    def load(self, emulator):
        super().load(emulator)
        self.register_hook("test_event", self.on_test_event)
    
    def on_test_event(self, data):
        self.hook_calls.append(data)
        return data


class SampleLoaderPlugin(LoaderPlugin):
    """Sample loader plugin for testing."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="sample_loader",
            version="1.0.0",
            plugin_type=PluginType.LOADER,
        )
    
    def can_load(self, path):
        return str(path).endswith('.test')
    
    def load_file(self, path):
        return {"loaded": str(path)}
    
    def get_supported_extensions(self):
        return ['.test']


class SampleExporterPlugin(ExporterPlugin):
    """Sample exporter plugin for testing."""
    
    @property
    def info(self) -> PluginInfo:
        return PluginInfo(
            name="sample_exporter",
            version="1.0.0",
            plugin_type=PluginType.EXPORTER,
        )
    
    def export(self, data, path):
        Path(path).write_text(json.dumps(data))
    
    def get_supported_formats(self):
        return ['json']


class TestPlugin:
    """Test Plugin base class."""
    
    def test_creation(self):
        """Test plugin creation."""
        plugin = SamplePlugin()
        assert plugin.state == PluginState.UNLOADED
        assert plugin.emulator is None
    
    def test_load_unload(self):
        """Test load and unload."""
        plugin = SamplePlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        assert plugin.state == PluginState.LOADED
        assert plugin.emulator is emulator
        
        plugin.unload()
        assert plugin.state == PluginState.UNLOADED
        assert plugin.emulator is None
    
    def test_enable_disable(self):
        """Test enable and disable."""
        plugin = SamplePlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        
        plugin.enable()
        assert plugin.state == PluginState.ENABLED
        
        plugin.disable()
        assert plugin.state == PluginState.DISABLED
    
    def test_configure(self):
        """Test configuration."""
        plugin = SamplePlugin()
        plugin.configure({"option1": "value1"})
        
        assert plugin.config["option1"] == "value1"
    
    def test_repr(self):
        """Test string representation."""
        plugin = SamplePlugin()
        repr_str = repr(plugin)
        
        assert "SamplePlugin" in repr_str
        assert "sample_plugin" in repr_str


class TestAnalyzerPlugin:
    """Test AnalyzerPlugin class."""
    
    def test_analyze(self):
        """Test analyze method."""
        plugin = SampleAnalyzerPlugin()
        
        result = plugin.analyze("data1")
        assert result == 1
        
        result = plugin.analyze("data2")
        assert result == 2
    
    def test_get_results(self):
        """Test getting results."""
        plugin = SampleAnalyzerPlugin()
        plugin.analyze("test")
        
        results = plugin.get_results()
        assert results == ["test"]
    
    def test_reset(self):
        """Test reset."""
        plugin = SampleAnalyzerPlugin()
        plugin.analyze("test")
        plugin.reset()
        
        assert plugin.get_results() == []


class TestHookPlugin:
    """Test HookPlugin class."""
    
    def test_register_hook(self):
        """Test hook registration."""
        plugin = SampleHookPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        
        hooks = plugin.get_hooks()
        assert len(hooks) == 1
        assert hooks[0][0] == "test_event"
    
    def test_priority(self):
        """Test hook priority."""
        plugin = SampleHookPlugin()
        assert plugin.priority == HookPriority.NORMAL
    
    def test_unload_clears_hooks(self):
        """Test that unload clears hooks."""
        plugin = SampleHookPlugin()
        emulator = MagicMock()
        
        plugin.load(emulator)
        assert len(plugin.get_hooks()) == 1
        
        plugin.unload()
        assert len(plugin.get_hooks()) == 0


class TestLoaderPlugin:
    """Test LoaderPlugin class."""
    
    def test_can_load(self):
        """Test can_load check."""
        plugin = SampleLoaderPlugin()
        
        assert plugin.can_load("file.test") is True
        assert plugin.can_load("file.other") is False
    
    def test_load_file(self):
        """Test loading file."""
        plugin = SampleLoaderPlugin()
        result = plugin.load_file("/path/to/file.test")
        
        assert result["loaded"] == "/path/to/file.test"
    
    def test_get_extensions(self):
        """Test getting supported extensions."""
        plugin = SampleLoaderPlugin()
        exts = plugin.get_supported_extensions()
        
        assert ".test" in exts


class TestExporterPlugin:
    """Test ExporterPlugin class."""
    
    def test_export(self):
        """Test export method."""
        with tempfile.TemporaryDirectory() as tmpdir:
            plugin = SampleExporterPlugin()
            path = Path(tmpdir) / "output.json"
            
            plugin.export({"key": "value"}, path)
            
            assert path.exists()
            with open(path) as f:
                data = json.load(f)
            assert data["key"] == "value"
    
    def test_get_formats(self):
        """Test getting supported formats."""
        plugin = SampleExporterPlugin()
        formats = plugin.get_supported_formats()
        
        assert "json" in formats


class TestPluginEntry:
    """Test PluginEntry class."""
    
    def test_creation(self):
        """Test entry creation."""
        plugin = SamplePlugin()
        entry = PluginEntry(plugin=plugin)
        
        assert entry.plugin is plugin
        assert entry.is_loaded is False
    
    def test_is_enabled(self):
        """Test is_enabled property."""
        plugin = SamplePlugin()
        emulator = MagicMock()
        plugin.load(emulator)
        plugin.enable()
        
        entry = PluginEntry(plugin=plugin)
        assert entry.is_enabled is True
    
    def test_to_dict(self):
        """Test conversion to dictionary."""
        plugin = SamplePlugin()
        entry = PluginEntry(plugin=plugin, path="/path/to/plugin.py")
        
        d = entry.to_dict()
        assert d["path"] == "/path/to/plugin.py"
        assert "info" in d
        assert "state" in d


class TestPluginRegistry:
    """Test PluginRegistry class."""
    
    def test_creation(self):
        """Test registry creation."""
        registry = PluginRegistry()
        assert len(registry) == 0
    
    def test_register(self):
        """Test registering plugins."""
        registry = PluginRegistry()
        plugin = SamplePlugin()
        
        assert registry.register(plugin) is True
        assert len(registry) == 1
    
    def test_register_duplicate(self):
        """Test registering duplicate plugin."""
        registry = PluginRegistry()
        plugin = SamplePlugin()
        
        registry.register(plugin)
        assert registry.register(plugin) is False
    
    def test_unregister(self):
        """Test unregistering plugins."""
        registry = PluginRegistry()
        plugin = SamplePlugin()
        
        registry.register(plugin)
        assert registry.unregister("sample_plugin") is True
        assert len(registry) == 0
    
    def test_get(self):
        """Test getting plugin by name."""
        registry = PluginRegistry()
        plugin = SamplePlugin()
        registry.register(plugin)
        
        retrieved = registry.get("sample_plugin")
        assert retrieved is plugin
        
        assert registry.get("nonexistent") is None
    
    def test_get_by_type(self):
        """Test getting plugins by type."""
        registry = PluginRegistry()
        registry.register(SampleAnalyzerPlugin())
        registry.register(SampleHookPlugin())
        
        analyzers = registry.get_by_type(PluginType.ANALYZER)
        assert len(analyzers) == 1
        
        hooks = registry.get_by_type(PluginType.HOOK)
        assert len(hooks) == 1
    
    def test_get_enabled(self):
        """Test getting enabled plugins."""
        registry = PluginRegistry()
        
        plugin1 = SamplePlugin()
        
        emulator = MagicMock()
        plugin1.load(emulator)
        plugin1.enable()
        
        registry.register(plugin1)
        
        enabled = registry.get_enabled()
        assert len(enabled) == 1
    
    def test_iteration(self):
        """Test iterating over registry."""
        registry = PluginRegistry()
        registry.register(SamplePlugin())
        registry.register(SampleAnalyzerPlugin())
        
        plugins = list(registry)
        assert len(plugins) == 2
    
    def test_contains(self):
        """Test contains check."""
        registry = PluginRegistry()
        plugin = SamplePlugin()
        registry.register(plugin)
        
        assert "sample_plugin" in registry
        assert "nonexistent" not in registry


class TestPluginLoader:
    """Test PluginLoader class."""
    
    def test_creation(self):
        """Test loader creation."""
        loader = PluginLoader()
        assert loader.registry is not None
    
    def test_add_plugin_path(self):
        """Test adding plugin paths."""
        with tempfile.TemporaryDirectory() as tmpdir:
            loader = PluginLoader()
            loader.add_plugin_path(tmpdir)
            
            assert Path(tmpdir) in loader._plugin_paths
    
    def test_load_plugin_file(self):
        """Test loading plugin from file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create a simple plugin file
            plugin_code = '''
from pyunidbg.core.plugins import Plugin, PluginInfo

class TestFilePlugin(Plugin):
    @property
    def info(self):
        return PluginInfo(name="test_file_plugin", version="1.0")
'''
            plugin_path = Path(tmpdir) / "test_plugin.py"
            plugin_path.write_text(plugin_code)
            
            loader = PluginLoader()
            plugin = loader.load_plugin_file(plugin_path)
            
            assert plugin is not None
            assert plugin.info.name == "test_file_plugin"
    
    def test_load_nonexistent_file(self):
        """Test loading nonexistent file."""
        loader = PluginLoader()
        plugin = loader.load_plugin_file("/nonexistent/path.py")
        
        assert plugin is None
    
    def test_load_plugin_directory(self):
        """Test loading plugins from directory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # Create plugin files
            for i in range(2):
                plugin_code = f'''
from pyunidbg.core.plugins import Plugin, PluginInfo

class DirPlugin{i}(Plugin):
    @property
    def info(self):
        return PluginInfo(name="dir_plugin_{i}", version="1.0")
'''
                (Path(tmpdir) / f"plugin{i}.py").write_text(plugin_code)
            
            loader = PluginLoader()
            plugins = loader.load_plugin_directory(tmpdir)
            
            assert len(plugins) == 2


class TestPluginManager:
    """Test PluginManager class."""
    
    def test_creation(self):
        """Test manager creation."""
        manager = PluginManager()
        assert manager.registry is not None
        assert manager.loader is not None
    
    def test_register_plugin(self):
        """Test registering plugin."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = SamplePlugin()
        assert manager.register_plugin(plugin) is True
        
        assert manager.get_plugin("sample_plugin") is plugin
    
    def test_unload_plugin(self):
        """Test unloading plugin."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = SamplePlugin()
        manager.register_plugin(plugin)
        
        assert manager.unload_plugin("sample_plugin") is True
        assert manager.get_plugin("sample_plugin") is None
    
    def test_enable_disable_plugin(self):
        """Test enabling and disabling plugins."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = SamplePlugin()
        manager.register_plugin(plugin)
        
        assert manager.enable_plugin("sample_plugin") is True
        assert plugin.state == PluginState.ENABLED
        
        assert manager.disable_plugin("sample_plugin") is True
        assert plugin.state == PluginState.DISABLED
    
    def test_dispatch_event(self):
        """Test event dispatching."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = SampleHookPlugin()
        manager.register_plugin(plugin)
        manager.enable_plugin("sample_hook")
        
        results = manager.dispatch_event("test_event", "test_data")
        
        assert len(results) == 1
        assert results[0] == "test_data"
        assert plugin.hook_calls == ["test_data"]
    
    def test_execute_command(self):
        """Test command execution."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        # Create plugin with command
        class CommandPlugin(Plugin):
            @property
            def info(self):
                return PluginInfo(name="cmd_plugin", version="1.0")
            
            def get_commands(self):
                return {"test_cmd": lambda x: x * 2}
        
        plugin = CommandPlugin()
        manager.register_plugin(plugin)
        manager.enable_plugin("cmd_plugin")
        
        result = manager.execute_command("test_cmd", 5)
        assert result == 10
    
    def test_get_commands(self):
        """Test getting all commands."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        class CommandPlugin(Plugin):
            @property
            def info(self):
                return PluginInfo(name="cmd_plugin", version="1.0")
            
            def get_commands(self):
                return {"cmd1": lambda: None, "cmd2": lambda: None}
        
        plugin = CommandPlugin()
        manager.register_plugin(plugin)
        
        commands = manager.get_commands()
        assert "cmd1" in commands
        assert "cmd2" in commands
    
    def test_get_analyzers(self):
        """Test getting analyzer plugins."""
        manager = PluginManager()
        manager.register_plugin(SampleAnalyzerPlugin())
        manager.register_plugin(SamplePlugin())
        
        analyzers = manager.get_analyzers()
        assert len(analyzers) == 1
    
    def test_get_loaders(self):
        """Test getting loader plugins."""
        manager = PluginManager()
        manager.register_plugin(SampleLoaderPlugin())
        
        loaders = manager.get_loaders()
        assert len(loaders) == 1
    
    def test_get_exporters(self):
        """Test getting exporter plugins."""
        manager = PluginManager()
        manager.register_plugin(SampleExporterPlugin())
        
        exporters = manager.get_exporters()
        assert len(exporters) == 1
    
    def test_find_loader(self):
        """Test finding loader for file."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        plugin = SampleLoaderPlugin()
        manager.register_plugin(plugin)
        manager.enable_plugin("sample_loader")
        
        loader = manager.find_loader("file.test")
        assert loader is plugin
        
        loader = manager.find_loader("file.other")
        assert loader is None
    
    def test_configure_plugin(self):
        """Test configuring plugin."""
        manager = PluginManager()
        plugin = SamplePlugin()
        manager.register_plugin(plugin)
        
        assert manager.configure_plugin("sample_plugin", {"key": "value"}) is True
        assert plugin.config["key"] == "value"
    
    def test_list_plugins(self):
        """Test listing plugins."""
        manager = PluginManager()
        manager.register_plugin(SamplePlugin())
        manager.register_plugin(SampleAnalyzerPlugin())
        
        plugins = manager.list_plugins()
        assert len(plugins) == 2
    
    def test_save_load_state(self):
        """Test saving and loading state."""
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "state.json"
            
            # Create and configure manager
            manager1 = PluginManager()
            emulator = MagicMock()
            manager1.set_emulator(emulator)
            
            plugin = SamplePlugin()
            manager1.register_plugin(plugin)
            manager1.configure_plugin("sample_plugin", {"opt": "val"})
            manager1.enable_plugin("sample_plugin")
            manager1.save_state(state_path)
            
            # Load into new manager
            manager2 = PluginManager()
            manager2.set_emulator(emulator)
            plugin2 = SamplePlugin()
            manager2.register_plugin(plugin2)
            manager2.load_state(state_path)
            
            assert plugin2.config["opt"] == "val"
            assert plugin2.state == PluginState.ENABLED
    
    def test_print_summary(self, capsys):
        """Test printing summary."""
        manager = PluginManager()
        manager.register_plugin(SamplePlugin())
        
        manager.print_summary()
        
        captured = capsys.readouterr()
        assert "PLUGIN MANAGER SUMMARY" in captured.out
    
    def test_repr(self):
        """Test string representation."""
        manager = PluginManager()
        manager.register_plugin(SamplePlugin())
        
        repr_str = repr(manager)
        assert "PluginManager" in repr_str
        assert "plugins=1" in repr_str


class TestCreatePluginManager:
    """Test create_plugin_manager factory function."""
    
    def test_basic_creation(self):
        """Test basic creation."""
        manager = create_plugin_manager()
        assert isinstance(manager, PluginManager)
    
    def test_with_emulator(self):
        """Test creation with emulator."""
        emulator = MagicMock()
        manager = create_plugin_manager(emulator=emulator)
        
        assert manager.emulator is emulator
    
    def test_with_plugin_paths(self):
        """Test creation with plugin paths."""
        with tempfile.TemporaryDirectory() as tmpdir:
            manager = create_plugin_manager(plugin_paths=[tmpdir])
            
            assert Path(tmpdir) in manager.loader._plugin_paths


class TestDependencies:
    """Test plugin dependency handling."""
    
    def test_enable_with_dependencies(self):
        """Test enabling plugin with dependencies."""
        manager = PluginManager()
        emulator = MagicMock()
        manager.set_emulator(emulator)
        
        # Create plugins with dependency
        class BasePlugin(Plugin):
            @property
            def info(self):
                return PluginInfo(name="base_plugin", version="1.0")
        
        class DependentPlugin(Plugin):
            @property
            def info(self):
                return PluginInfo(
                    name="dependent_plugin",
                    version="1.0",
                    dependencies=["base_plugin"],
                )
        
        base = BasePlugin()
        dependent = DependentPlugin()
        
        manager.register_plugin(base)
        manager.register_plugin(dependent)
        
        # Cannot enable dependent without base enabled
        assert manager.enable_plugin("dependent_plugin") is False
        
        # Enable base first
        manager.enable_plugin("base_plugin")
        assert manager.enable_plugin("dependent_plugin") is True
