"""Comprehensive tests for android/antidebug/java_debug.py to achieve 100% coverage."""

import pytest
from unittest.mock import Mock, MagicMock


class TestDebugConstants:
    """Tests for debug-related constants."""
    
    def test_debug_properties_exist(self):
        """Test DEBUG_PROPERTIES dict exists."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert 'ro.debuggable' in DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.debuggable'] == '0'
        assert 'ro.secure' in DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.secure'] == '1'
    
    def test_dangerous_commands_exist(self):
        """Test DANGEROUS_COMMANDS set exists."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'su' in DANGEROUS_COMMANDS
        assert 'busybox' in DANGEROUS_COMMANDS
        assert 'magisk' in DANGEROUS_COMMANDS


class TestJavaDebugState:
    """Tests for JavaDebugState dataclass."""
    
    def test_state_defaults(self):
        """Test JavaDebugState default values."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState
        state = JavaDebugState()
        assert state.is_debugger_connected_calls == 0
        assert state.waiting_for_debugger_calls == 0
        assert state.property_reads == 0
        assert state.blocked_commands == []
    
    def test_state_properties_initialized(self):
        """Test properties dict is initialized with DEBUG_PROPERTIES."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState, DEBUG_PROPERTIES
        state = JavaDebugState()
        assert 'ro.debuggable' in state.properties
        assert state.properties == DEBUG_PROPERTIES
    
    def test_state_dangerous_patterns_initialized(self):
        """Test dangerous patterns are initialized."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState, DANGEROUS_COMMANDS
        state = JavaDebugState()
        assert 'su' in state.dangerous_patterns
    
    def test_state_mutable(self):
        """Test state is mutable."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugState
        state = JavaDebugState()
        state.is_debugger_connected_calls = 5
        state.blocked_commands.append("su")
        assert state.is_debugger_connected_calls == 5
        assert "su" in state.blocked_commands


class TestJavaDebugBypass:
    """Tests for JavaDebugBypass class."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create mock emulator."""
        emu = Mock()
        emu.memory = Mock()
        emu.properties = {}  # Make it a real dict
        return emu
    
    def test_creation(self, mock_emulator):
        """Test JavaDebugBypass creation."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass
        bypass = JavaDebugBypass(mock_emulator)
        assert bypass.emulator == mock_emulator
        assert bypass._enabled == False
    
    def test_state_initialized(self, mock_emulator):
        """Test state is initialized."""
        from pyunidbg.android.antidebug.java_debug import JavaDebugBypass, JavaDebugState
        bypass = JavaDebugBypass(mock_emulator)
        assert isinstance(bypass.state, JavaDebugState)


class TestDebugPropertyValues:
    """Tests for debug property values."""
    
    def test_ro_debuggable(self):
        """Test ro.debuggable is '0'."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.debuggable'] == '0'
    
    def test_ro_secure(self):
        """Test ro.secure is '1'."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.secure'] == '1'
    
    def test_ro_build_type(self):
        """Test ro.build.type is 'user'."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.build.type'] == 'user'
    
    def test_ro_build_tags(self):
        """Test ro.build.tags is 'release-keys'."""
        from pyunidbg.android.antidebug.java_debug import DEBUG_PROPERTIES
        assert DEBUG_PROPERTIES['ro.build.tags'] == 'release-keys'


class TestDangerousCommandPatterns:
    """Tests for dangerous command patterns."""
    
    def test_su_command(self):
        """Test 'su' is in dangerous commands."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'su' in DANGEROUS_COMMANDS
    
    def test_which_su_command(self):
        """Test 'which su' is in dangerous commands."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'which su' in DANGEROUS_COMMANDS
    
    def test_frida_detection(self):
        """Test frida detection command is blocked."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'ps | grep frida' in DANGEROUS_COMMANDS
    
    def test_gdb_detection(self):
        """Test gdb detection command is blocked."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'ps | grep gdb' in DANGEROUS_COMMANDS
    
    def test_magisk_command(self):
        """Test magisk is in dangerous commands."""
        from pyunidbg.android.antidebug.java_debug import DANGEROUS_COMMANDS
        assert 'magisk' in DANGEROUS_COMMANDS
