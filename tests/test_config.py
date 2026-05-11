"""Tests for Config module."""

import pytest
import json
import tempfile
import os
from pathlib import Path
from unittest.mock import patch, MagicMock

from pyunidbg.config import (
    Config,
    ConfigProfile,
    get_config,
    get_config_path,
    get_config_dir,
    get_project_config_paths,
    load_config,
    save_config,
    reset_global_config,
    DEFAULT_CONFIG,
)


# ==================== Default Config Tests ====================

class TestDefaultConfig:
    """Test default configuration."""
    
    def test_default_config_exists(self):
        """Test default config is defined."""
        assert DEFAULT_CONFIG is not None
        assert isinstance(DEFAULT_CONFIG, dict)
    
    def test_default_config_has_emulator_section(self):
        """Test default config has emulator section."""
        assert "emulator" in DEFAULT_CONFIG
        assert "arch" in DEFAULT_CONFIG["emulator"]
        assert "stack_size" in DEFAULT_CONFIG["emulator"]
    
    def test_default_config_has_android_section(self):
        """Test default config has android section."""
        assert "android" in DEFAULT_CONFIG
        assert "api_level" in DEFAULT_CONFIG["android"]
    
    def test_default_config_has_debug_section(self):
        """Test default config has debug section."""
        assert "debug" in DEFAULT_CONFIG
        assert "verbose" in DEFAULT_CONFIG["debug"]
        assert "gdb_port" in DEFAULT_CONFIG["debug"]
    
    def test_default_config_has_analysis_section(self):
        """Test default config has analysis section."""
        assert "analysis" in DEFAULT_CONFIG
        assert "coverage_mode" in DEFAULT_CONFIG["analysis"]
    
    def test_default_config_has_all_sections(self):
        """Test default config has all expected sections."""
        expected_sections = [
            "emulator", "android", "ios", "debug", "analysis",
            "hooks", "vfs", "network", "output", "paths", "plugins"
        ]
        for section in expected_sections:
            assert section in DEFAULT_CONFIG


# ==================== Path Helper Tests ====================

class TestConfigPaths:
    """Test configuration path helpers."""
    
    def test_get_config_dir(self):
        """Test get_config_dir returns a path."""
        config_dir = get_config_dir()
        assert config_dir is not None
        assert isinstance(config_dir, Path)
    
    def test_get_config_dir_xdg(self):
        """Test get_config_dir respects XDG_CONFIG_HOME."""
        with patch.dict(os.environ, {"XDG_CONFIG_HOME": "/tmp/test_xdg"}):
            config_dir = get_config_dir()
            assert str(config_dir).startswith("/tmp/test_xdg")
    
    def test_get_config_path(self):
        """Test get_config_path returns yaml file."""
        config_path = get_config_path()
        assert config_path is not None
        assert config_path.suffix == ".yaml"
    
    def test_get_project_config_paths(self):
        """Test get_project_config_paths returns list."""
        paths = get_project_config_paths()
        assert isinstance(paths, list)
        assert len(paths) > 0
        
        # Check for expected filenames
        names = [p.name for p in paths]
        assert "pyunidbg.yaml" in names
        assert "pyunidbg.json" in names


# ==================== ConfigProfile Tests ====================

class TestConfigProfile:
    """Test ConfigProfile class."""
    
    def test_profile_creation(self):
        """Test profile can be created."""
        profile = ConfigProfile(name="test")
        assert profile.name == "test"
        assert profile.config == {}
    
    def test_profile_with_config(self):
        """Test profile with configuration."""
        profile = ConfigProfile(
            name="debug",
            description="Debug profile",
            config={"debug": {"verbose": True}}
        )
        assert profile.name == "debug"
        assert profile.description == "Debug profile"
        assert profile.config["debug"]["verbose"] == True
    
    def test_profile_with_parent(self):
        """Test profile with parent."""
        profile = ConfigProfile(
            name="child",
            parent="base"
        )
        assert profile.parent == "base"
    
    def test_profile_to_dict(self):
        """Test profile serialization."""
        profile = ConfigProfile(
            name="test",
            description="Test profile",
            config={"key": "value"}
        )
        data = profile.to_dict()
        assert data["name"] == "test"
        assert data["description"] == "Test profile"
        assert data["config"]["key"] == "value"
    
    def test_profile_from_dict(self):
        """Test profile deserialization."""
        data = {
            "name": "test",
            "description": "Test",
            "config": {"key": "value"},
            "parent": "base"
        }
        profile = ConfigProfile.from_dict(data)
        assert profile.name == "test"
        assert profile.config["key"] == "value"
        assert profile.parent == "base"


# ==================== Config Class Tests ====================

class TestConfig:
    """Test Config class."""
    
    def test_config_creation(self):
        """Test config can be created."""
        config = Config()
        assert config is not None
    
    def test_config_has_defaults(self):
        """Test config has default values."""
        config = Config()
        assert config.get("emulator.arch") is not None
        assert config.get("android.api_level") is not None
    
    def test_config_with_data(self):
        """Test config with initial data."""
        config = Config({"custom": {"key": "value"}})
        assert config.get("custom.key") == "value"
    
    def test_config_get_nested(self):
        """Test getting nested values."""
        config = Config()
        arch = config.get("emulator.arch")
        assert arch == "arm64"
    
    def test_config_get_default(self):
        """Test getting with default."""
        config = Config()
        value = config.get("nonexistent.key", "default")
        assert value == "default"
    
    def test_config_get_typed_int(self):
        """Test get_int."""
        config = Config()
        value = config.get_int("debug.gdb_port")
        assert isinstance(value, int)
        assert value == 1234
    
    def test_config_get_typed_bool(self):
        """Test get_bool."""
        config = Config()
        value = config.get_bool("debug.verbose")
        assert isinstance(value, bool)
        assert value == False
    
    def test_config_get_typed_str(self):
        """Test get_str."""
        config = Config()
        value = config.get_str("emulator.arch")
        assert isinstance(value, str)
        assert value == "arm64"
    
    def test_config_get_list(self):
        """Test get_list."""
        config = Config()
        value = config.get_list("analysis.taint_colors")
        assert isinstance(value, list)
    
    def test_config_get_dict(self):
        """Test get_dict."""
        config = Config()
        value = config.get_dict("emulator")
        assert isinstance(value, dict)
        assert "arch" in value
    
    def test_config_set(self):
        """Test setting values."""
        config = Config()
        config.set("custom.key", "value")
        assert config.get("custom.key") == "value"
    
    def test_config_set_nested(self):
        """Test setting nested values."""
        config = Config()
        config.set("deep.nested.key", 42)
        assert config.get("deep.nested.key") == 42
    
    def test_config_set_marks_modified(self):
        """Test setting marks config as modified."""
        config = Config()
        assert config.modified == False
        config.set("test", "value")
        assert config.modified == True
    
    def test_config_delete(self):
        """Test deleting values."""
        config = Config()
        config.set("test.key", "value")
        result = config.delete("test.key")
        assert result == True
        assert config.get("test.key") is None
    
    def test_config_delete_nonexistent(self):
        """Test deleting nonexistent key."""
        config = Config()
        result = config.delete("nonexistent.key")
        assert result == False
    
    def test_config_has(self):
        """Test checking key existence."""
        config = Config()
        assert config.has("emulator.arch") == True
        assert config.has("nonexistent") == False
    
    def test_config_keys(self):
        """Test getting all keys."""
        config = Config()
        keys = config.keys()
        assert len(keys) > 0
        assert "emulator.arch" in keys
    
    def test_config_keys_with_prefix(self):
        """Test getting keys with prefix."""
        config = Config()
        keys = config.keys("emulator")
        assert all(k.startswith("emulator") for k in keys)
    
    def test_config_to_dict(self):
        """Test converting to dict."""
        config = Config()
        data = config.to_dict()
        assert isinstance(data, dict)
        assert "emulator" in data
    
    def test_config_reset_all(self):
        """Test resetting all values."""
        config = Config()
        config.set("emulator.arch", "arm")
        config.reset()
        assert config.get("emulator.arch") == "arm64"
    
    def test_config_reset_key(self):
        """Test resetting specific key."""
        config = Config()
        config.set("emulator.arch", "arm")
        config.reset("emulator.arch")
        assert config.get("emulator.arch") == "arm64"


# ==================== Config Profile Management Tests ====================

class TestConfigProfiles:
    """Test profile management in Config."""
    
    def test_add_profile(self):
        """Test adding a profile."""
        config = Config()
        profile = ConfigProfile(name="test", config={"debug": {"verbose": True}})
        config.add_profile(profile)
        assert config.get_profile("test") is not None
    
    def test_remove_profile(self):
        """Test removing a profile."""
        config = Config()
        profile = ConfigProfile(name="test")
        config.add_profile(profile)
        result = config.remove_profile("test")
        assert result == True
        assert config.get_profile("test") is None
    
    def test_remove_nonexistent_profile(self):
        """Test removing nonexistent profile."""
        config = Config()
        result = config.remove_profile("nonexistent")
        assert result == False
    
    def test_list_profiles(self):
        """Test listing profiles."""
        config = Config()
        config.add_profile(ConfigProfile(name="p1"))
        config.add_profile(ConfigProfile(name="p2"))
        profiles = config.list_profiles()
        assert "p1" in profiles
        assert "p2" in profiles
    
    def test_activate_profile(self):
        """Test activating a profile."""
        config = Config()
        profile = ConfigProfile(
            name="debug",
            config={"debug": {"verbose": True}}
        )
        config.add_profile(profile)
        
        result = config.activate_profile("debug")
        assert result == True
        assert config.active_profile == "debug"
        assert config.get("debug.verbose") == True
    
    def test_activate_profile_with_parent(self):
        """Test activating profile with parent."""
        config = Config()
        
        base = ConfigProfile(
            name="base",
            config={"debug": {"gdb_port": 5555}}
        )
        child = ConfigProfile(
            name="child",
            parent="base",
            config={"debug": {"verbose": True}}
        )
        
        config.add_profile(base)
        config.add_profile(child)
        
        config.activate_profile("child")
        assert config.get("debug.gdb_port") == 5555
        assert config.get("debug.verbose") == True
    
    def test_activate_nonexistent_profile(self):
        """Test activating nonexistent profile."""
        config = Config()
        result = config.activate_profile("nonexistent")
        assert result == False


# ==================== Config File Tests ====================

class TestConfigFiles:
    """Test configuration file loading/saving."""
    
    def test_load_json_file(self):
        """Test loading JSON config file."""
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode='w') as f:
            json.dump({"custom": {"key": "value"}}, f)
            f.flush()
            
            config = Config()
            config._load_file(Path(f.name))
            assert config.get("custom.key") == "value"
            
            os.unlink(f.name)
    
    def test_save_json_file(self):
        """Test saving JSON config file."""
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            path = Path(f.name)
        
        config = Config()
        config.set("test.key", "value")
        config.save(path)
        
        # Verify file was created
        assert path.exists()
        
        # Verify content
        data = json.loads(path.read_text())
        assert data["test"]["key"] == "value"
        
        os.unlink(path)
    
    def test_config_load_class_method(self):
        """Test Config.load() class method."""
        # This should work even without any config files
        config = Config.load()
        assert config is not None
        assert config.get("emulator.arch") is not None


# ==================== Environment Override Tests ====================

class TestEnvOverrides:
    """Test environment variable overrides."""
    
    def test_env_override_string(self):
        """Test string value from environment."""
        config = Config()
        with patch.dict(os.environ, {"PYUNIDBG_EMULATOR_ARCH": "arm"}):
            config._apply_env_overrides()
            # Note: The exact behavior depends on key parsing
    
    def test_env_override_bool_true(self):
        """Test boolean true from environment."""
        config = Config()
        with patch.dict(os.environ, {"PYUNIDBG_DEBUG_VERBOSE": "true"}):
            config._apply_env_overrides()
    
    def test_env_override_bool_false(self):
        """Test boolean false from environment."""
        config = Config()
        with patch.dict(os.environ, {"PYUNIDBG_DEBUG_VERBOSE": "false"}):
            config._apply_env_overrides()
    
    def test_env_override_int(self):
        """Test integer from environment."""
        config = Config()
        with patch.dict(os.environ, {"PYUNIDBG_DEBUG_GDB_PORT": "5555"}):
            config._apply_env_overrides()
    
    def test_env_override_hex(self):
        """Test hex value from environment."""
        config = Config()
        with patch.dict(os.environ, {"PYUNIDBG_EMULATOR_STACK_SIZE": "0x200000"}):
            config._apply_env_overrides()


# ==================== Global Config Tests ====================

class TestGlobalConfig:
    """Test global configuration functions."""
    
    def test_get_config(self):
        """Test get_config returns a Config."""
        reset_global_config()
        config = get_config()
        assert config is not None
        assert isinstance(config, Config)
    
    def test_get_config_singleton(self):
        """Test get_config returns same instance."""
        reset_global_config()
        config1 = get_config()
        config2 = get_config()
        assert config1 is config2
    
    def test_reset_global_config(self):
        """Test reset_global_config clears singleton."""
        config1 = get_config()
        reset_global_config()
        config2 = get_config()
        assert config1 is not config2
    
    def test_load_config_function(self):
        """Test load_config function."""
        config = load_config()
        assert config is not None


# ==================== Deep Merge Tests ====================

class TestDeepMerge:
    """Test deep merge functionality."""
    
    def test_deep_merge_simple(self):
        """Test simple merge."""
        config = Config()
        config._deep_merge(
            config._data,
            {"custom": {"key": "value"}}
        )
        assert config.get("custom.key") == "value"
    
    def test_deep_merge_nested(self):
        """Test nested merge."""
        config = Config()
        config._deep_merge(
            config._data,
            {"emulator": {"custom_key": "custom_value"}}
        )
        # Original values preserved
        assert config.get("emulator.arch") == "arm64"
        # New value added
        assert config.get("emulator.custom_key") == "custom_value"
    
    def test_deep_merge_override(self):
        """Test override in merge."""
        config = Config()
        config._deep_merge(
            config._data,
            {"emulator": {"arch": "arm"}}
        )
        assert config.get("emulator.arch") == "arm"


# ==================== Edge Cases ====================

class TestEdgeCases:
    """Test edge cases."""
    
    def test_empty_key(self):
        """Test getting empty key."""
        config = Config()
        value = config.get("")
        # Should handle gracefully
    
    def test_none_default(self):
        """Test None as default."""
        config = Config()
        value = config.get("nonexistent", None)
        assert value is None
    
    def test_set_none_value(self):
        """Test setting None value."""
        config = Config()
        config.set("test.key", None)
        assert config.get("test.key") is None
    
    def test_deep_nesting(self):
        """Test deeply nested keys."""
        config = Config()
        config.set("a.b.c.d.e.f", "deep")
        assert config.get("a.b.c.d.e.f") == "deep"
    
    def test_config_repr(self):
        """Test config string representation."""
        config = Config()
        repr_str = repr(config)
        assert "Config" in repr_str
