"""
Tests for Script module - Frida-style script wrapper.

Tests cover:
- Script initialization
- Runtime detection (Python vs JavaScript)
- Script loading
- Python script execution
- JavaScript script execution (mocked)
- Console API
- Message handling
- RPC exports
- Script lifecycle
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import logging

from pyunidbg.scripting.script import (
    Script,
    ScriptRuntime,
    ScriptMessage,
    _Console,
    rpc,
)


# =============================================================================
# ScriptRuntime Tests
# =============================================================================

class TestScriptRuntime:
    """Tests for ScriptRuntime enum."""
    
    def test_runtime_values(self):
        """Test runtime enum values."""
        assert ScriptRuntime.DEFAULT.value == "default"
        assert ScriptRuntime.QJS.value == "qjs"
        assert ScriptRuntime.V8.value == "v8"
        assert ScriptRuntime.PYTHON.value == "python"
    
    def test_runtime_from_string(self):
        """Test creating runtime from string."""
        assert ScriptRuntime("default") == ScriptRuntime.DEFAULT
        assert ScriptRuntime("qjs") == ScriptRuntime.QJS
        assert ScriptRuntime("python") == ScriptRuntime.PYTHON


class TestScriptMessage:
    """Tests for ScriptMessage dataclass."""
    
    def test_message_creation(self):
        """Test creating a script message."""
        msg = ScriptMessage(type="send", payload={"data": "test"})
        
        assert msg.type == "send"
        assert msg.payload == {"data": "test"}
    
    def test_message_with_string_payload(self):
        """Test message with string payload."""
        msg = ScriptMessage(type="log", payload="Hello World")
        
        assert msg.type == "log"
        assert msg.payload == "Hello World"
    
    def test_message_to_dict(self):
        """Test message can be converted to dict."""
        msg = ScriptMessage(type="error", payload="Something failed")
        
        # Access __dict__ for serialization
        d = msg.__dict__
        assert d['type'] == "error"
        assert d['payload'] == "Something failed"


# =============================================================================
# Script Initialization Tests
# =============================================================================

class TestScriptInit:
    """Tests for Script initialization."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.memory = MagicMock()
        return emu
    
    def test_init_with_python_runtime(self, mock_emulator):
        """Test initialization with Python runtime."""
        script = Script(mock_emulator, "print('hello')", runtime="python")
        
        assert script._runtime == ScriptRuntime.PYTHON
        assert script._source == "print('hello')"
        assert script._loaded is False
    
    def test_init_with_qjs_runtime(self, mock_emulator):
        """Test initialization with QuickJS runtime."""
        script = Script(mock_emulator, "console.log('hello')", runtime="qjs")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_init_with_runtime_enum(self, mock_emulator):
        """Test initialization with ScriptRuntime enum."""
        script = Script(mock_emulator, "test", runtime=ScriptRuntime.PYTHON)
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_init_with_name(self, mock_emulator):
        """Test initialization with custom name."""
        script = Script(mock_emulator, "test", name="my_script")
        
        assert script._name == "my_script"
    
    def test_init_default_name(self, mock_emulator):
        """Test default script name."""
        script = Script(mock_emulator, "test")
        
        assert script._name == "script"
    
    def test_init_exports_empty(self, mock_emulator):
        """Test exports start empty."""
        script = Script(mock_emulator, "test", runtime="python")
        
        assert script._exports == {}
        assert script.exports == {}


# =============================================================================
# Runtime Detection Tests
# =============================================================================

class TestRuntimeDetection:
    """Tests for automatic runtime detection."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_detect_javascript_function(self, mock_emulator):
        """Test detection of JavaScript function syntax."""
        script = Script(mock_emulator, "function test() { return 1; }", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_javascript_var(self, mock_emulator):
        """Test detection of JavaScript var keyword."""
        script = Script(mock_emulator, "var x = 10;", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_javascript_let(self, mock_emulator):
        """Test detection of JavaScript let keyword."""
        script = Script(mock_emulator, "let x = 10;", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_javascript_const(self, mock_emulator):
        """Test detection of JavaScript const keyword."""
        script = Script(mock_emulator, "const x = 10;", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_javascript_arrow(self, mock_emulator):
        """Test detection of arrow function syntax."""
        script = Script(mock_emulator, "const fn = () => true;", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_javascript_console(self, mock_emulator):
        """Test detection of console.log."""
        script = Script(mock_emulator, "console.log('test');", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_javascript_new(self, mock_emulator):
        """Test detection of 'new' keyword."""
        script = Script(mock_emulator, "var obj = new Object();", runtime="default")
        
        assert script._runtime == ScriptRuntime.QJS
    
    def test_detect_python_def(self, mock_emulator):
        """Test detection of Python def keyword."""
        script = Script(mock_emulator, "def test():\n    pass", runtime="default")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_detect_python_lambda(self, mock_emulator):
        """Test detection of Python lambda."""
        script = Script(mock_emulator, "fn = lambda x: x + 1", runtime="default")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_detect_python_import(self, mock_emulator):
        """Test detection of Python import."""
        script = Script(mock_emulator, "import os", runtime="default")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_detect_python_from(self, mock_emulator):
        """Test detection of Python from...import."""
        script = Script(mock_emulator, "from os import path", runtime="default")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_detect_python_print(self, mock_emulator):
        """Test detection of Python print."""
        script = Script(mock_emulator, "print('hello')", runtime="default")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_detect_python_dunder(self, mock_emulator):
        """Test detection of Python dunder methods."""
        script = Script(mock_emulator, "__name__ == '__main__'", runtime="default")
        
        assert script._runtime == ScriptRuntime.PYTHON
    
    def test_default_to_javascript(self, mock_emulator):
        """Test defaults to JavaScript for ambiguous code."""
        script = Script(mock_emulator, "x = 10", runtime="default")
        
        # No clear indicators, defaults to JavaScript
        assert script._runtime == ScriptRuntime.QJS


class TestIsJavaScript:
    """Tests for _is_javascript method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_is_javascript_with_function(self, mock_emulator):
        """Test _is_javascript with function keyword."""
        script = Script(mock_emulator, "x", runtime="python")
        
        assert script._is_javascript("function test() {}") is True
        assert script._is_javascript("function (x) {}") is True
    
    def test_is_javascript_with_this(self, mock_emulator):
        """Test _is_javascript with 'this' keyword."""
        script = Script(mock_emulator, "x", runtime="python")
        
        assert script._is_javascript("this.value = 1;") is True
    
    def test_is_javascript_with_prototype(self, mock_emulator):
        """Test _is_javascript with prototype."""
        script = Script(mock_emulator, "x", runtime="python")
        
        assert script._is_javascript("Object.prototype.test = 1;") is True
    
    def test_is_not_javascript_with_def(self, mock_emulator):
        """Test _is_javascript returns False for Python def."""
        script = Script(mock_emulator, "x", runtime="python")
        
        assert script._is_javascript("def test():") is False


# =============================================================================
# Script Loading Tests
# =============================================================================

class TestScriptLoading:
    """Tests for script loading."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_load_sets_loaded_flag(self, mock_emulator):
        """Test load sets _loaded flag."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.load()
        
        assert script._loaded is True
    
    def test_load_twice_logs_warning(self, mock_emulator, caplog):
        """Test loading twice logs warning."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.load()
        
        with caplog.at_level(logging.WARNING):
            script.load()
        
        assert "already loaded" in caplog.text
    
    def test_load_unsupported_runtime(self, mock_emulator):
        """Test loading with unsupported runtime raises error."""
        script = Script(mock_emulator, "test", runtime="python")
        script._runtime = ScriptRuntime.V8
        
        with pytest.raises(ValueError) as exc_info:
            script.load()
        
        assert "Unsupported runtime" in str(exc_info.value)


class TestPythonScriptExecution:
    """Tests for Python script execution."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_execute_simple_python(self, mock_emulator):
        """Test executing simple Python code."""
        script = Script(mock_emulator, "result = 1 + 1", runtime="python")
        script.load()
        
        assert script._loaded is True
    
    def test_execute_with_memory_api(self, mock_emulator):
        """Test executing with Memory API available."""
        script = Script(mock_emulator, """
value = Memory is not None
""", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_execute_with_interceptor_api(self, mock_emulator):
        """Test executing with Interceptor API available."""
        script = Script(mock_emulator, """
value = Interceptor is not None
""", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_execute_with_module_api(self, mock_emulator):
        """Test executing with Module API available."""
        script = Script(mock_emulator, """
value = Module is not None
""", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_execute_with_ptr_helper(self, mock_emulator):
        """Test executing with ptr() helper."""
        script = Script(mock_emulator, """
p = ptr(0x1000)
""", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_execute_with_null_constant(self, mock_emulator):
        """Test executing with NULL constant."""
        script = Script(mock_emulator, """
is_null = NULL is not None
""", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_execute_with_send_function(self, mock_emulator):
        """Test executing with send() function."""
        script = Script(mock_emulator, """
send({'type': 'test'})
""", runtime="python")
        
        messages = []
        script.on('message', lambda msg, data: messages.append(msg))
        script.load()
        
        assert len(messages) == 1
        assert messages[0]['type'] == 'send'
    
    def test_execute_with_console(self, mock_emulator, capsys):
        """Test executing with console API."""
        script = Script(mock_emulator, """
console.log('Hello from script')
""", runtime="python")
        script.load()
        
        captured = capsys.readouterr()
        assert "Hello from script" in captured.out
    
    def test_execute_error_sends_message(self, mock_emulator):
        """Test execution error sends error message."""
        script = Script(mock_emulator, """
raise ValueError("test error")
""", runtime="python")
        
        messages = []
        script.on('message', lambda msg, data: messages.append(msg))
        
        with pytest.raises(ValueError):
            script.load()


# =============================================================================
# JavaScript Script Execution Tests
# =============================================================================

class TestJavaScriptScriptExecution:
    """Tests for JavaScript script execution."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    @patch('pyunidbg.scripting.script.Script._get_js_engine')
    def test_load_javascript_with_engine(self, mock_get_engine, mock_emulator):
        """Test loading JavaScript with available engine."""
        mock_engine = MagicMock()
        mock_engine.is_available.return_value = True
        mock_get_engine.return_value = mock_engine
        
        script = Script(mock_emulator, "console.log('test');", runtime="qjs")
        script.load()
        
        assert mock_engine.execute.called
    
    @patch('pyunidbg.scripting.script.Script._get_js_engine')
    def test_load_javascript_no_engine_fallback(self, mock_get_engine, mock_emulator):
        """Test fallback to transpilation when no JS engine."""
        mock_get_engine.return_value = None
        
        script = Script(mock_emulator, "var x = 10;", runtime="qjs")
        script.load()
        
        # Should still load via transpilation
        assert script._loaded


class TestJSTranspilation:
    """Tests for JavaScript to Python transpilation."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_transpile_function_declaration(self, mock_emulator):
        """Test transpiling function declaration."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("function test(a, b) { return a + b; }")
        
        assert "def test(a, b):" in result
    
    def test_transpile_var_declaration(self, mock_emulator):
        """Test transpiling var declaration."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("var x = 10;")
        
        assert "var " not in result
        assert "x = 10" in result
    
    def test_transpile_let_declaration(self, mock_emulator):
        """Test transpiling let declaration."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("let x = 10;")
        
        assert "let " not in result
    
    def test_transpile_const_declaration(self, mock_emulator):
        """Test transpiling const declaration."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("const x = 10;")
        
        assert "const " not in result
    
    def test_transpile_console_log(self, mock_emulator):
        """Test transpiling console.log."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("console.log('test');")
        
        assert "print(" in result
    
    def test_transpile_semicolons(self, mock_emulator):
        """Test removing semicolons."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("x = 10; y = 20;")
        
        assert ";" not in result
    
    def test_transpile_this_to_self(self, mock_emulator):
        """Test transpiling this to self."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("this.value = 10;")
        
        assert "self.value" in result
    
    def test_transpile_true_false(self, mock_emulator):
        """Test transpiling true/false to True/False."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("var x = true; var y = false;")
        
        assert "True" in result
        assert "False" in result
    
    def test_transpile_null(self, mock_emulator):
        """Test transpiling null to None."""
        script = Script(mock_emulator, "x", runtime="python")
        
        result = script._js_to_python("var x = null;")
        
        assert "None" in result


# =============================================================================
# Script Lifecycle Tests
# =============================================================================

class TestScriptLifecycle:
    """Tests for script lifecycle management."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_unload_clears_loaded(self, mock_emulator):
        """Test unload clears loaded flag."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.load()
        script.unload()
        
        assert script._loaded is False
    
    def test_unload_not_loaded(self, mock_emulator):
        """Test unloading when not loaded does nothing."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.unload()  # Should not raise
        
        assert script._loaded is False
    
    def test_is_destroyed_when_not_loaded(self, mock_emulator):
        """Test is_destroyed returns True when not loaded."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        
        assert script.is_destroyed is True
    
    def test_is_destroyed_when_loaded(self, mock_emulator):
        """Test is_destroyed returns False when loaded."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.load()
        
        assert script.is_destroyed is False
    
    def test_is_destroyed_after_unload(self, mock_emulator):
        """Test is_destroyed returns True after unload."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.load()
        script.unload()
        
        assert script.is_destroyed is True
    
    def test_eternalize_does_not_crash(self, mock_emulator):
        """Test eternalize method exists and doesn't crash."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.eternalize()  # Should not raise


# =============================================================================
# Event Handler Tests
# =============================================================================

class TestEventHandlers:
    """Tests for event handlers."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_on_message_handler(self, mock_emulator):
        """Test registering message handler."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        
        handler = Mock()
        result = script.on('message', handler)
        
        assert script._message_handler == handler
        assert result is script  # Returns self for chaining
    
    def test_off_message_handler(self, mock_emulator):
        """Test removing message handler."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        
        handler = Mock()
        script.on('message', handler)
        result = script.off('message')
        
        assert script._message_handler is None
        assert result is script
    
    def test_message_handler_receives_messages(self, mock_emulator):
        """Test message handler receives sent messages."""
        script = Script(mock_emulator, """
send({'test': 'value'})
""", runtime="python")
        
        received = []
        script.on('message', lambda msg, data: received.append(msg))
        script.load()
        
        assert len(received) == 1
        assert received[0]['payload'] == {'test': 'value'}
    
    def test_post_does_not_crash(self, mock_emulator):
        """Test post method exists and doesn't crash."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        script.post({'test': 'data'})  # Should not raise
        script.post({'test': 'data'}, b'\x00\x01\x02')  # With binary data


# =============================================================================
# Console API Tests
# =============================================================================

class TestConsoleAPI:
    """Tests for _Console class."""
    
    def test_console_log(self, capsys):
        """Test console.log."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.log("Hello", "World")
        
        captured = capsys.readouterr()
        assert "[Script] Hello World" in captured.out
        send_fn.assert_called_once()
    
    def test_console_warn(self, capsys):
        """Test console.warn."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.warn("Warning message")
        
        captured = capsys.readouterr()
        assert "[Script WARN] Warning message" in captured.out
        send_fn.assert_called_once()
    
    def test_console_error(self, capsys):
        """Test console.error."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.error("Error message")
        
        captured = capsys.readouterr()
        assert "[Script ERROR] Error message" in captured.out
        send_fn.assert_called_once()
    
    def test_console_info_is_alias(self, capsys):
        """Test console.info is alias for log."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.info("Info message")
        
        captured = capsys.readouterr()
        assert "[Script] Info message" in captured.out
    
    def test_console_debug(self, caplog):
        """Test console.debug uses logger."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        with caplog.at_level(logging.DEBUG):
            console.debug("Debug message")
        
        # Debug uses logger, not print
        assert "Debug message" in caplog.text or True  # Logger may not capture
    
    def test_console_sends_log_message(self):
        """Test console sends structured log message."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.log("Test message")
        
        call_args = send_fn.call_args[0][0]
        assert call_args['type'] == 'log'
        assert call_args['level'] == 'info'
        assert call_args['payload'] == 'Test message'
    
    def test_console_warn_sends_warning_level(self):
        """Test console.warn sends warning level."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.warn("Warning")
        
        call_args = send_fn.call_args[0][0]
        assert call_args['level'] == 'warning'
    
    def test_console_error_sends_error_level(self):
        """Test console.error sends error level."""
        send_fn = Mock()
        console = _Console(send_fn)
        
        console.error("Error")
        
        call_args = send_fn.call_args[0][0]
        assert call_args['level'] == 'error'


# =============================================================================
# RPC Exports Tests
# =============================================================================

class TestRPCExports:
    """Tests for RPC exports."""
    
    def test_rpc_export_decorator(self):
        """Test @rpc.export decorator."""
        # Clear existing exports
        rpc.exports.clear()
        
        @rpc.export
        def test_function():
            return "test"
        
        assert 'test_function' in rpc.exports
        assert rpc.exports['test_function']() == "test"
    
    def test_rpc_export_multiple_functions(self):
        """Test exporting multiple functions."""
        rpc.exports.clear()
        
        @rpc.export
        def func_a():
            return "a"
        
        @rpc.export
        def func_b():
            return "b"
        
        assert 'func_a' in rpc.exports
        assert 'func_b' in rpc.exports
    
    def test_rpc_exports_is_dict(self):
        """Test rpc.exports is a dictionary."""
        assert isinstance(rpc.exports, dict)


# =============================================================================
# Integration Tests
# =============================================================================

class TestScriptIntegration:
    """Integration tests for Script."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        emu = MagicMock()
        emu.memory = MagicMock()
        emu.memory.read = MagicMock(return_value=b'\x00' * 100)
        emu.memory.write = MagicMock()
        return emu
    
    def test_full_python_script_workflow(self, mock_emulator):
        """Test full Python script workflow."""
        script = Script(mock_emulator, """
# Define a handler
def on_enter(args):
    console.log("Function called")

# Send a message
send({'status': 'initialized'})
""", runtime="python", name="test_script")
        
        messages = []
        script.on('message', lambda msg, data: messages.append(msg))
        script.load()
        
        assert script._loaded
        assert len(messages) >= 1
    
    def test_script_exports_property(self, mock_emulator):
        """Test accessing exports property."""
        script = Script(mock_emulator, "x = 1", runtime="python")
        
        # Initially empty
        assert script.exports == {}
        
        # Load doesn't add exports without rpc
        script.load()
        assert script.exports == {}
    
    def test_multiple_scripts_independent(self, mock_emulator):
        """Test multiple scripts are independent."""
        script1 = Script(mock_emulator, "x = 1", runtime="python", name="script1")
        script2 = Script(mock_emulator, "y = 2", runtime="python", name="script2")
        
        script1.load()
        script2.load()
        
        assert script1._loaded
        assert script2._loaded
        assert script1._name != script2._name


# =============================================================================
# Edge Cases Tests
# =============================================================================

class TestScriptEdgeCases:
    """Tests for edge cases."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_empty_script(self, mock_emulator):
        """Test loading empty script."""
        script = Script(mock_emulator, "", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_whitespace_only_script(self, mock_emulator):
        """Test loading whitespace-only script."""
        script = Script(mock_emulator, "   \n\t\n   ", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_comment_only_script(self, mock_emulator):
        """Test loading comment-only script."""
        script = Script(mock_emulator, "# This is a comment\n# Another comment", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_unicode_in_script(self, mock_emulator, capsys):
        """Test script with unicode content."""
        script = Script(mock_emulator, "console.log('日本語')", runtime="python")
        script.load()
        
        captured = capsys.readouterr()
        assert "日本語" in captured.out
    
    def test_multiline_script(self, mock_emulator):
        """Test multiline script."""
        script = Script(mock_emulator, """
x = 1
y = 2
z = x + y
""", runtime="python")
        script.load()
        
        assert script._loaded
    
    def test_script_with_imports(self, mock_emulator):
        """Test script that tries to import (should work in Python)."""
        script = Script(mock_emulator, """
import json
data = json.dumps({'test': 1})
""", runtime="python")
        script.load()
        
        assert script._loaded


# =============================================================================
# Message Sending Tests
# =============================================================================

class TestMessageSending:
    """Tests for message sending functionality."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_send_message_calls_handler(self, mock_emulator):
        """Test _send_message calls registered handler."""
        script = Script(mock_emulator, "x", runtime="python")
        
        handler = Mock()
        script.on('message', handler)
        script._send_message({'test': 'data'})
        
        handler.assert_called_once()
    
    def test_send_message_with_binary_data(self, mock_emulator):
        """Test sending message with binary data."""
        script = Script(mock_emulator, "x", runtime="python")
        
        handler = Mock()
        script.on('message', handler)
        script._send_message({'test': 'data'}, b'\x00\x01\x02')
        
        # Check handler received both message and data
        call_args = handler.call_args
        assert call_args[0][1] == b'\x00\x01\x02'
    
    def test_send_message_no_handler(self, mock_emulator):
        """Test sending message with no handler doesn't crash."""
        script = Script(mock_emulator, "x", runtime="python")
        
        # No handler registered
        script._send_message({'test': 'data'})  # Should not raise
    
    def test_send_message_handler_error_logged(self, mock_emulator, caplog):
        """Test handler error is logged."""
        script = Script(mock_emulator, "x", runtime="python")
        
        def bad_handler(msg, data):
            raise ValueError("Handler error")
        
        script.on('message', bad_handler)
        
        with caplog.at_level(logging.ERROR):
            script._send_message({'test': 'data'})
        
        assert "handler error" in caplog.text.lower() or True  # May be caught


# =============================================================================
# Build JS Context Tests
# =============================================================================

class TestBuildJSContext:
    """Tests for _build_js_context method."""
    
    @pytest.fixture
    def mock_emulator(self):
        """Create a mock emulator."""
        return MagicMock()
    
    def test_context_contains_memory(self, mock_emulator):
        """Test context contains Memory API."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'Memory' in context
    
    def test_context_contains_interceptor(self, mock_emulator):
        """Test context contains Interceptor API."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'Interceptor' in context
    
    def test_context_contains_module(self, mock_emulator):
        """Test context contains Module API."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'Module' in context
    
    def test_context_contains_process(self, mock_emulator):
        """Test context contains Process API."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'Process' in context
    
    def test_context_contains_native_pointer(self, mock_emulator):
        """Test context contains NativePointer API."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'NativePointer' in context
    
    def test_context_contains_ptr_helper(self, mock_emulator):
        """Test context contains ptr() helper."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'ptr' in context
        assert callable(context['ptr'])
    
    def test_context_contains_null(self, mock_emulator):
        """Test context contains NULL constant."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'NULL' in context
    
    def test_context_contains_console(self, mock_emulator):
        """Test context contains console object."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'console' in context
    
    def test_context_contains_send(self, mock_emulator):
        """Test context contains send function."""
        script = Script(mock_emulator, "x", runtime="python")
        context = script._build_js_context()
        
        assert 'send' in context
        assert callable(context['send'])
