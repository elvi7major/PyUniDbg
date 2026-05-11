"""
Comprehensive tests for pyunidbg.android.antidebug.java_debug module.
"""

import pytest
from unittest.mock import MagicMock


class TestConstants:
    """Tests for module-level constants."""
    
    def test_debug_properties_ro_debuggable(self):
        """Test ro.debuggable is 0."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.debuggable'] == '0'
    
    def test_debug_properties_ro_secure(self):
        """Test ro.secure is 1."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.secure'] == '1'
    
    def test_debug_properties_ro_build_type(self):
        """Test ro.build.type is user."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.build.type'] == 'user'
    
    def test_debug_properties_ro_build_tags(self):
        """Test ro.build.tags is release-keys."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.build.tags'] == 'release-keys'
    
    def test_dangerous_commands_has_su(self):
        """Test dangerous commands includes su."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'su' in DANGEROUS_COMMANDS
    
    def test_dangerous_commands_has_magisk(self):
        """Test dangerous commands includes magisk."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'magisk' in DANGEROUS_COMMANDS
    
    def test_dangerous_commands_has_frida_check(self):
        """Test dangerous commands includes frida check."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'ps | grep frida' in DANGEROUS_COMMANDS
    
    def test_dangerous_commands_has_proc_check(self):
        """Test dangerous commands includes /proc check."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'cat /proc/' in DANGEROUS_COMMANDS


class TestJavaDebugState:
    """Tests for JavaDebugState dataclass."""
    
    def test_default_counters_zero(self):
        """Test default counters are zero."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState
        state = JavaDebugState()
        assert state.is_debugger_connected_calls == 0
        assert state.waiting_for_debugger_calls == 0
        assert state.property_reads == 0
    
    def test_default_blocked_commands_empty(self):
        """Test blocked commands is empty."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState
        state = JavaDebugState()
        assert state.blocked_commands == []
    
    def test_default_properties_from_debug_properties(self):
        """Test default properties from DEBUG_PROPERTIES."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState, DEBUG_PROPERTIES
        state = JavaDebugState()
        assert state.properties == DEBUG_PROPERTIES
    
    def test_default_dangerous_patterns_from_dangerous_commands(self):
        """Test dangerous patterns from DANGEROUS_COMMANDS."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState, DANGEROUS_COMMANDS
        state = JavaDebugState()
        assert state.dangerous_patterns == DANGEROUS_COMMANDS
    
    def test_properties_mutable(self):
        """Test properties dict is mutable."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState
        state = JavaDebugState()
        state.properties['custom.property'] = 'value'
        assert state.properties['custom.property'] == 'value'
    
    def test_dangerous_patterns_mutable(self):
        """Test dangerous patterns set is mutable."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState
        state = JavaDebugState()
        state.dangerous_patterns.add('custom_command')
        assert 'custom_command' in state.dangerous_patterns


class TestJavaDebugBypassInit:
    """Tests for JavaDebugBypass initialization."""
    
    def test_init_sets_emulator(self):
        """Test emulator is set."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        bypass = JavaDebugBypass(emulator)
        assert bypass.emulator is emulator
    
    def test_init_creates_state(self):
        """Test state is created."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass, JavaDebugState
        emulator = MagicMock()
        bypass = JavaDebugBypass(emulator)
        assert isinstance(bypass.state, JavaDebugState)
    
    def test_init_disabled_by_default(self):
        """Test bypass is disabled by default."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        bypass = JavaDebugBypass(emulator)
        assert bypass._enabled is False


class TestJavaDebugBypassEnableDisable:
    """Tests for enable/disable methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_enable_sets_enabled(self, bypass):
        """Test enable sets _enabled flag."""
        bypass.enable()
        assert bypass._enabled is True
    
    def test_enable_resets_state(self, bypass):
        """Test enable resets state."""
        bypass.state.is_debugger_connected_calls = 100
        bypass.enable()
        assert bypass.state.is_debugger_connected_calls == 0
    
    def test_enable_twice_no_error(self, bypass):
        """Test enable can be called twice."""
        bypass.enable()
        bypass.enable()
        assert bypass._enabled is True
    
    def test_disable_sets_disabled(self, bypass):
        """Test disable clears _enabled flag."""
        bypass.enable()
        bypass.disable()
        assert bypass._enabled is False
    
    def test_disable_when_not_enabled(self, bypass):
        """Test disable when already disabled."""
        bypass.disable()
        assert bypass._enabled is False
    
    def test_enable_with_jni_env(self):
        """Test enable hooks JNI methods."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        emulator.jni_env = MagicMock()
        emulator.jni_env.register_native_methods = MagicMock()
        del emulator.system_properties
        bypass = JavaDebugBypass(emulator)
        bypass.enable()
        # Should attempt to register methods
        assert bypass._enabled is True
    
    def test_enable_with_system_properties(self):
        """Test enable sets system properties."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        emulator.system_properties = {}
        del emulator.jni_env
        bypass = JavaDebugBypass(emulator)
        bypass.enable()
        assert 'ro.debuggable' in emulator.system_properties


class TestJavaDebugBypassConfiguration:
    """Tests for configuration methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_set_property(self, bypass):
        """Test set_property sets property."""
        bypass.set_property('custom.prop', 'value')
        assert bypass.state.properties['custom.prop'] == 'value'
    
    def test_set_property_overrides(self, bypass):
        """Test set_property overrides existing."""
        bypass.set_property('ro.debuggable', '1')
        assert bypass.state.properties['ro.debuggable'] == '1'
    
    def test_add_dangerous_command(self, bypass):
        """Test add_dangerous_command adds pattern."""
        bypass.add_dangerous_command('my_danger_cmd')
        assert 'my_danger_cmd' in bypass.state.dangerous_patterns


class TestJniMethods:
    """Tests for JNI method handlers."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_is_debugger_connected_returns_false(self, bypass):
        """Test isDebuggerConnected returns 0 (false)."""
        result = bypass._jni_is_debugger_connected(MagicMock(), MagicMock())
        assert result == 0
    
    def test_is_debugger_connected_increments_counter(self, bypass):
        """Test isDebuggerConnected increments counter."""
        bypass._jni_is_debugger_connected(MagicMock(), MagicMock())
        assert bypass.state.is_debugger_connected_calls == 1
        bypass._jni_is_debugger_connected(MagicMock(), MagicMock())
        assert bypass.state.is_debugger_connected_calls == 2
    
    def test_waiting_for_debugger_returns_false(self, bypass):
        """Test waitingForDebugger returns 0 (false)."""
        result = bypass._jni_waiting_for_debugger(MagicMock(), MagicMock())
        assert result == 0
    
    def test_waiting_for_debugger_increments_counter(self, bypass):
        """Test waitingForDebugger increments counter."""
        bypass._jni_waiting_for_debugger(MagicMock(), MagicMock())
        assert bypass.state.waiting_for_debugger_calls == 1
    
    def test_is_debug_enabled_returns_false(self, bypass):
        """Test isDebugEnabled returns 0 (false)."""
        result = bypass._jni_is_debug_enabled(MagicMock(), MagicMock())
        assert result == 0


class TestRuntimeExec:
    """Tests for Runtime.exec handling."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        bypass = JavaDebugBypass(emulator)
        return bypass
    
    def test_runtime_exec_blocks_su(self, bypass):
        """Test Runtime.exec blocks su command."""
        env = MagicMock()
        env.get_string_utf.return_value = 'su'
        result = bypass._jni_runtime_exec(env, MagicMock(), 1)
        assert result == 0
        assert 'su' in bypass.state.blocked_commands
    
    def test_runtime_exec_blocks_magisk(self, bypass):
        """Test Runtime.exec blocks magisk command."""
        env = MagicMock()
        env.get_string_utf.return_value = 'magisk'
        bypass._jni_runtime_exec(env, MagicMock(), 1)
        assert 'magisk' in bypass.state.blocked_commands
    
    def test_runtime_exec_allows_safe_command(self, bypass):
        """Test Runtime.exec allows safe commands."""
        env = MagicMock()
        env.get_string_utf.return_value = 'ls'
        bypass._jni_runtime_exec(env, MagicMock(), 1)
        assert 'ls' not in bypass.state.blocked_commands
    
    def test_runtime_exec_array_blocks_dangerous(self, bypass):
        """Test Runtime.exec(String[]) blocks dangerous commands."""
        env = MagicMock()
        env.get_array_length.return_value = 2
        env.get_object_array_element.side_effect = [1, 2]
        env.get_string_utf.side_effect = ['ps', '| grep frida']
        
        bypass._jni_runtime_exec_array(env, MagicMock(), 1)
        assert any('frida' in cmd for cmd in bypass.state.blocked_commands)


class TestSystemProperties:
    """Tests for SystemProperties handling."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_system_properties_get(self, bypass):
        """Test SystemProperties.get returns property."""
        env = MagicMock()
        env.get_string_utf.return_value = 'ro.debuggable'
        env.new_string_utf.return_value = 123
        
        result = bypass._jni_system_properties_get(env, MagicMock(), 1)
        assert result == 123
        env.new_string_utf.assert_called_with('0')
    
    def test_system_properties_get_increments_counter(self, bypass):
        """Test SystemProperties.get increments counter."""
        env = MagicMock()
        env.get_string_utf.return_value = 'ro.debuggable'
        bypass._jni_system_properties_get(env, MagicMock(), 1)
        assert bypass.state.property_reads == 1
    
    def test_system_properties_get_default_uses_default(self, bypass):
        """Test SystemProperties.get with default uses default for unknown."""
        env = MagicMock()
        env.get_string_utf.side_effect = ['unknown.property', 'default_value']
        env.new_string_utf.return_value = 123
        
        bypass._jni_system_properties_get_default(env, MagicMock(), 1, 2)
        env.new_string_utf.assert_called_with('default_value')
    
    def test_system_properties_get_boolean_true(self, bypass):
        """Test SystemProperties.getBoolean with true value."""
        env = MagicMock()
        env.get_string_utf.return_value = 'ro.secure'
        # ro.secure is '1' which is true
        
        result = bypass._jni_system_properties_get_boolean(env, MagicMock(), 1, 0)
        assert result == 1
    
    def test_system_properties_get_boolean_false(self, bypass):
        """Test SystemProperties.getBoolean with false value."""
        env = MagicMock()
        env.get_string_utf.return_value = 'ro.debuggable'
        # ro.debuggable is '0' which is false
        
        result = bypass._jni_system_properties_get_boolean(env, MagicMock(), 1, 1)
        assert result == 0
    
    def test_system_properties_get_boolean_default(self, bypass):
        """Test SystemProperties.getBoolean uses default for unknown."""
        env = MagicMock()
        env.get_string_utf.return_value = 'unknown.property'
        
        result = bypass._jni_system_properties_get_boolean(env, MagicMock(), 1, 1)
        assert result == 1
    
    def test_system_properties_get_int(self, bypass):
        """Test SystemProperties.getInt parses integer."""
        env = MagicMock()
        env.get_string_utf.return_value = 'ro.debuggable'
        # ro.debuggable is '0'
        
        result = bypass._jni_system_properties_get_int(env, MagicMock(), 1, 999)
        assert result == 0
    
    def test_system_properties_get_int_default(self, bypass):
        """Test SystemProperties.getInt uses default for unknown."""
        env = MagicMock()
        env.get_string_utf.return_value = 'unknown.property'
        
        result = bypass._jni_system_properties_get_int(env, MagicMock(), 1, 42)
        assert result == 42


class TestSettingsSecure:
    """Tests for Settings.Secure handling."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_settings_get_string_adb_enabled(self, bypass):
        """Test Settings.Secure.getString for adb_enabled."""
        env = MagicMock()
        env.get_string_utf.return_value = 'adb_enabled'
        env.new_string_utf.return_value = 123
        
        bypass._jni_settings_get_string(env, MagicMock(), MagicMock(), 1)
        env.new_string_utf.assert_called_with('0')
    
    def test_settings_get_string_development_settings(self, bypass):
        """Test Settings.Secure.getString for development_settings_enabled."""
        env = MagicMock()
        env.get_string_utf.return_value = 'development_settings_enabled'
        env.new_string_utf.return_value = 123
        
        bypass._jni_settings_get_string(env, MagicMock(), MagicMock(), 1)
        env.new_string_utf.assert_called_with('0')
    
    def test_settings_get_string_android_id(self, bypass):
        """Test Settings.Secure.getString for android_id."""
        env = MagicMock()
        env.get_string_utf.return_value = 'android_id'
        env.new_string_utf.return_value = 123
        
        bypass._jni_settings_get_string(env, MagicMock(), MagicMock(), 1)
        env.new_string_utf.assert_called_with('a1b2c3d4e5f67890')


class TestIsDangerousCommand:
    """Tests for _is_dangerous_command method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_detects_su(self, bypass):
        """Test detects su command."""
        assert bypass._is_dangerous_command('su') is True
    
    def test_detects_su_in_path(self, bypass):
        """Test detects which su."""
        assert bypass._is_dangerous_command('which su') is True
    
    def test_detects_magisk(self, bypass):
        """Test detects magisk."""
        assert bypass._is_dangerous_command('magisk --denylist') is True
    
    def test_detects_frida_check(self, bypass):
        """Test detects frida check."""
        assert bypass._is_dangerous_command('ps -A | grep frida') is True
    
    def test_case_insensitive(self, bypass):
        """Test detection is case insensitive."""
        assert bypass._is_dangerous_command('SU') is True
        assert bypass._is_dangerous_command('MAGISK') is True
    
    def test_safe_command_allowed(self, bypass):
        """Test safe commands are allowed."""
        assert bypass._is_dangerous_command('ls -la') is False
        assert bypass._is_dangerous_command('echo hello') is False


class TestHelperMethods:
    """Tests for helper methods."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_get_jstring_null(self, bypass):
        """Test _get_jstring with null returns empty string."""
        result = bypass._get_jstring(MagicMock(), 0)
        assert result == ''
    
    def test_get_jstring_with_env_method(self, bypass):
        """Test _get_jstring uses env.get_string_utf."""
        env = MagicMock()
        env.get_string_utf.return_value = 'test_string'
        result = bypass._get_jstring(env, 123)
        assert result == 'test_string'
    
    def test_get_jstring_fallback(self, bypass):
        """Test _get_jstring fallback returns empty string."""
        env = MagicMock()
        del env.get_string_utf
        result = bypass._get_jstring(env, 123)
        assert result == ''
    
    def test_get_jstring_array_null(self, bypass):
        """Test _get_jstring_array with null returns empty list."""
        result = bypass._get_jstring_array(MagicMock(), 0)
        assert result == []
    
    def test_create_jstring_with_env_method(self, bypass):
        """Test _create_jstring uses env.new_string_utf."""
        env = MagicMock()
        env.new_string_utf.return_value = 456
        result = bypass._create_jstring(env, 'value')
        assert result == 456
    
    def test_create_jstring_fallback(self, bypass):
        """Test _create_jstring fallback returns 0."""
        env = MagicMock()
        del env.new_string_utf
        result = bypass._create_jstring(env, 'value')
        assert result == 0


class TestGetStats:
    """Tests for get_stats method."""
    
    @pytest.fixture
    def bypass(self):
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        emulator = MagicMock()
        del emulator.jni_env
        del emulator.system_properties
        return JavaDebugBypass(emulator)
    
    def test_get_stats_returns_dict(self, bypass):
        """Test get_stats returns dictionary."""
        result = bypass.get_stats()
        assert isinstance(result, dict)
    
    def test_get_stats_contains_enabled(self, bypass):
        """Test stats contains enabled field."""
        result = bypass.get_stats()
        assert 'enabled' in result
        assert result['enabled'] is False
    
    def test_get_stats_contains_counters(self, bypass):
        """Test stats contains call counters."""
        result = bypass.get_stats()
        assert 'is_debugger_connected_calls' in result
        assert 'waiting_for_debugger_calls' in result
        assert 'property_reads' in result
    
    def test_get_stats_contains_blocked_commands(self, bypass):
        """Test stats contains blocked commands."""
        result = bypass.get_stats()
        assert 'blocked_commands' in result
    
    def test_get_stats_contains_properties(self, bypass):
        """Test stats contains properties."""
        result = bypass.get_stats()
        assert 'properties' in result
        assert 'ro.debuggable' in result['properties']
    
    def test_get_stats_reflects_state(self, bypass):
        """Test stats reflects actual state."""
        bypass.enable()
        bypass._jni_is_debugger_connected(MagicMock(), MagicMock())
        bypass._jni_is_debugger_connected(MagicMock(), MagicMock())
        result = bypass.get_stats()
        assert result['enabled'] is True
        assert result['is_debugger_connected_calls'] == 2
    
    def test_get_stats_blocked_commands_limited(self, bypass):
        """Test blocked commands is limited to last 10."""
        bypass.state.blocked_commands = ['cmd' + str(i) for i in range(20)]
        result = bypass.get_stats()
        assert len(result['blocked_commands']) == 10
