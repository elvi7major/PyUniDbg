"""
Tests for JavaScript engine wrappers.

Tests cover:
- Base JSEngine interface
- DukpyEngine implementation
- QuickJSEngine implementation
- MiniRacerEngine implementation
- Engine availability detection
- Script execution
- Function calls
- Global variable handling
- Error handling
- Python/JS interop
"""

import pytest
from unittest.mock import Mock, MagicMock, patch
import json

from pyunidbg.scripting.js_engines import (
    JSEngine,
    DukpyEngine,
    QuickJSEngine,
    MiniRacerEngine,
)
from pyunidbg.scripting.js_engines.base import JSEngineError


# =============================================================================
# Base JSEngine Tests
# =============================================================================

class TestJSEngineBase:
    """Tests for base JSEngine interface."""
    
    def test_base_is_abstract(self):
        """Test that JSEngine is abstract."""
        # Can't instantiate directly due to abstract methods
        with pytest.raises(TypeError):
            JSEngine()
    
    def test_base_default_is_available(self):
        """Test default is_available returns False."""
        # Create a minimal concrete implementation
        class MinimalEngine(JSEngine):
            def execute(self, source, context):
                pass
            def call(self, func_name, *args):
                pass
            def set_global(self, name, value):
                pass
            def get_global(self, name):
                pass
        
        engine = MinimalEngine()
        assert engine.is_available() is False
    
    def test_base_evaluate_calls_execute(self):
        """Test evaluate() is convenience wrapper for execute()."""
        class TrackingEngine(JSEngine):
            def __init__(self):
                self.execute_called = False
                self.execute_source = None
                self.execute_context = None
            
            def execute(self, source, context):
                self.execute_called = True
                self.execute_source = source
                self.execute_context = context
                return 42
            
            def call(self, func_name, *args):
                pass
            def set_global(self, name, value):
                pass
            def get_global(self, name):
                pass
        
        engine = TrackingEngine()
        result = engine.evaluate("1 + 1")
        
        assert engine.execute_called
        assert engine.execute_source == "1 + 1"
        assert engine.execute_context == {}
        assert result == 42


class TestJSEngineError:
    """Tests for JSEngineError exception."""
    
    def test_error_creation(self):
        """Test error can be created with message."""
        error = JSEngineError("test error")
        assert str(error) == "test error"
    
    def test_error_is_exception(self):
        """Test error is an Exception."""
        assert issubclass(JSEngineError, Exception)
    
    def test_error_can_be_raised(self):
        """Test error can be raised and caught."""
        with pytest.raises(JSEngineError) as exc_info:
            raise JSEngineError("Something went wrong")
        assert "Something went wrong" in str(exc_info.value)


# =============================================================================
# DukpyEngine Tests
# =============================================================================

class TestDukpyEngineInit:
    """Tests for DukpyEngine initialization."""
    
    def test_init_creates_instance(self):
        """Test engine can be instantiated."""
        engine = DukpyEngine()
        assert engine is not None
    
    def test_init_sets_globals_dict(self):
        """Test engine initializes globals dictionary."""
        engine = DukpyEngine()
        assert hasattr(engine, '_globals')
        assert isinstance(engine._globals, dict)
    
    def test_is_available_reflects_import(self):
        """Test is_available matches dukpy availability."""
        engine = DukpyEngine()
        # Either True (dukpy installed) or False (not installed)
        assert isinstance(engine.is_available(), bool)


class TestDukpyEngineExecution:
    """Tests for DukpyEngine code execution."""
    
    @pytest.fixture
    def mock_dukpy_engine(self):
        """Create engine with mocked dukpy."""
        engine = DukpyEngine()
        
        # Mock the interpreter
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value=42)
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        
        # Mock is_available to return True
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_execute_simple_expression(self, mock_dukpy_engine):
        """Test executing simple expression."""
        result = mock_dukpy_engine.execute("1 + 1", {})
        assert mock_dukpy_engine._interpreter.evaljs.called
    
    def test_execute_with_context(self, mock_dukpy_engine):
        """Test execution with context objects."""
        context = {'value': 10}
        mock_dukpy_engine.execute("value", context)
        
        assert 'value' in mock_dukpy_engine._globals
    
    def test_execute_error_handling(self, mock_dukpy_engine):
        """Test error handling during execution."""
        mock_dukpy_engine._interpreter.evaljs.side_effect = Exception("JS Error")
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_dukpy_engine.execute("invalid code", {})
        
        assert "JavaScript error" in str(exc_info.value)
    
    def test_check_available_raises_when_not_available(self):
        """Test _check_available raises when engine not available."""
        engine = DukpyEngine()
        engine._interpreter = None
        
        with pytest.raises(JSEngineError) as exc_info:
            engine._check_available()
        
        assert "Dukpy not installed" in str(exc_info.value)


class TestDukpyEngineFunctions:
    """Tests for DukpyEngine function calls."""
    
    @pytest.fixture
    def mock_dukpy_engine(self):
        """Create engine with mocked dukpy."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value="result")
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        return engine
    
    def test_call_function(self, mock_dukpy_engine):
        """Test calling a JavaScript function."""
        result = mock_dukpy_engine.call("testFunc", 1, 2, 3)
        
        assert mock_dukpy_engine._interpreter.evaljs.called
        call_arg = mock_dukpy_engine._interpreter.evaljs.call_args[0][0]
        assert "testFunc.apply" in call_arg
    
    def test_call_with_no_args(self, mock_dukpy_engine):
        """Test calling function with no arguments."""
        mock_dukpy_engine.call("noArgsFunc")
        
        call_arg = mock_dukpy_engine._interpreter.evaljs.call_args[0][0]
        assert "noArgsFunc.apply" in call_arg
        assert "[]" in call_arg
    
    def test_call_error_handling(self, mock_dukpy_engine):
        """Test error handling during function call."""
        mock_dukpy_engine._interpreter.evaljs.side_effect = Exception("Call failed")
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_dukpy_engine.call("someFunc")
        
        assert "Call error" in str(exc_info.value)


class TestDukpyEngineGlobals:
    """Tests for DukpyEngine global variable handling."""
    
    @pytest.fixture
    def mock_dukpy_engine(self):
        """Create engine with mocked dukpy."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value=None)
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        return engine
    
    def test_set_global_string(self, mock_dukpy_engine):
        """Test setting string global."""
        mock_dukpy_engine.set_global("name", "value")
        
        assert 'name' in mock_dukpy_engine._globals
        assert mock_dukpy_engine._interpreter.evaljs.called
    
    def test_set_global_number(self, mock_dukpy_engine):
        """Test setting number global."""
        mock_dukpy_engine.set_global("count", 42)
        
        assert mock_dukpy_engine._globals['count'] == 42
    
    def test_set_global_boolean(self, mock_dukpy_engine):
        """Test setting boolean global."""
        mock_dukpy_engine.set_global("flag", True)
        
        assert mock_dukpy_engine._globals['flag'] is True
    
    def test_set_global_null(self, mock_dukpy_engine):
        """Test setting null global."""
        mock_dukpy_engine.set_global("empty", None)
        
        assert mock_dukpy_engine._globals['empty'] is None
    
    def test_get_global_from_cache(self, mock_dukpy_engine):
        """Test getting global from internal cache."""
        mock_dukpy_engine._globals['cached'] = "cached_value"
        
        result = mock_dukpy_engine.get_global("cached")
        assert result == "cached_value"
    
    def test_get_global_from_js(self, mock_dukpy_engine):
        """Test getting global from JavaScript context."""
        mock_dukpy_engine._interpreter.evaljs.return_value = "js_value"
        
        result = mock_dukpy_engine.get_global("js_var")
        assert result == "js_value"
    
    def test_get_global_returns_none_on_error(self, mock_dukpy_engine):
        """Test get_global returns None on error."""
        mock_dukpy_engine._interpreter.evaljs.side_effect = Exception("Not found")
        
        result = mock_dukpy_engine.get_global("nonexistent")
        assert result is None


class TestDukpyEnginePythonCalls:
    """Tests for DukpyEngine Python callback handling."""
    
    def test_handle_python_call_function(self):
        """Test handling direct function calls."""
        engine = DukpyEngine()
        engine._globals = {}
        
        test_func = Mock(return_value="func_result")
        engine._globals['testFunc'] = test_func
        
        result = engine._handle_python_call('testFunc', [1, 2])
        
        test_func.assert_called_once_with(1, 2)
        assert result == "func_result"
    
    def test_handle_python_call_method(self):
        """Test handling object method calls."""
        engine = DukpyEngine()
        engine._globals = {}
        
        mock_obj = Mock()
        mock_obj.doSomething = Mock(return_value="method_result")
        engine._globals['obj'] = mock_obj
        
        result = engine._handle_python_call('obj.doSomething', ['arg1'])
        
        mock_obj.doSomething.assert_called_once_with('arg1')
        assert result == "method_result"
    
    def test_handle_console_log(self, capsys):
        """Test console.log handling."""
        engine = DukpyEngine()
        engine._globals = {}
        
        engine._handle_python_call('console_log', ['Hello World'])
        
        captured = capsys.readouterr()
        assert "[JS] Hello World" in captured.out
    
    def test_handle_console_warn(self, capsys):
        """Test console.warn handling."""
        engine = DukpyEngine()
        engine._globals = {}
        
        engine._handle_python_call('console_warn', ['Warning!'])
        
        captured = capsys.readouterr()
        assert "[JS WARN] Warning!" in captured.out
    
    def test_handle_console_error(self, capsys):
        """Test console.error handling."""
        engine = DukpyEngine()
        engine._globals = {}
        
        engine._handle_python_call('console_error', ['Error!'])
        
        captured = capsys.readouterr()
        assert "[JS ERROR] Error!" in captured.out
    
    def test_handle_unknown_function(self):
        """Test error on unknown function."""
        engine = DukpyEngine()
        engine._globals = {}
        
        with pytest.raises(JSEngineError) as exc_info:
            engine._handle_python_call('unknownFunc', [])
        
        assert "Unknown function" in str(exc_info.value)


class TestDukpyEngineWrappers:
    """Tests for DukpyEngine API wrapper generation."""
    
    def test_generate_object_wrapper(self):
        """Test generating wrapper for object with methods."""
        engine = DukpyEngine()
        
        class TestClass:
            def public_method(self):
                pass
        
        context = {'obj': TestClass()}
        wrapper = engine._generate_api_wrappers(context)
        
        assert 'var obj' in wrapper
        assert 'public_method' in wrapper
    
    def test_generate_wrapper_with_multiple_methods(self):
        """Test generating wrapper for object with multiple methods."""
        engine = DukpyEngine()
        
        class TestClass:
            def method_one(self):
                pass
            def method_two(self):
                pass
        
        context = {'obj': TestClass()}
        wrapper = engine._generate_api_wrappers(context)
        
        assert 'var obj' in wrapper
        assert 'method_one' in wrapper
        assert 'method_two' in wrapper
    
    def test_skip_private_names(self):
        """Test private names in context are skipped."""
        engine = DukpyEngine()
        
        class PublicClass:
            def method(self):
                pass
        
        context = {'_private': PublicClass(), 'public': PublicClass()}
        wrapper = engine._generate_api_wrappers(context)
        
        assert '_private' not in wrapper
        # 'public' should be included with its method
        assert 'var public' in wrapper


# =============================================================================
# QuickJSEngine Tests
# =============================================================================

class TestQuickJSEngineInit:
    """Tests for QuickJSEngine initialization."""
    
    def test_init_creates_instance(self):
        """Test engine can be instantiated."""
        engine = QuickJSEngine()
        assert engine is not None
    
    def test_is_available_reflects_import(self):
        """Test is_available matches quickjs availability."""
        engine = QuickJSEngine()
        assert isinstance(engine.is_available(), bool)


class TestQuickJSEngineExecution:
    """Tests for QuickJSEngine code execution."""
    
    @pytest.fixture
    def mock_quickjs_engine(self):
        """Create engine with mocked quickjs."""
        engine = QuickJSEngine()
        
        mock_context = MagicMock()
        mock_context.eval = MagicMock(return_value=42)
        mock_context.set = MagicMock()
        mock_context.get = MagicMock(return_value=None)
        engine._context = mock_context
        engine._quickjs = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_execute_simple_expression(self, mock_quickjs_engine):
        """Test executing simple expression."""
        result = mock_quickjs_engine.execute("1 + 1", {})
        
        assert mock_quickjs_engine._context.eval.called
    
    def test_execute_with_callable_context(self, mock_quickjs_engine):
        """Test execution with callable in context."""
        def my_func():
            pass
        
        mock_quickjs_engine.execute("test", {'myFunc': my_func})
        
        # Should have called set for the function
        assert mock_quickjs_engine._context.set.called
    
    def test_execute_error_handling(self, mock_quickjs_engine):
        """Test error handling during execution."""
        mock_quickjs_engine._context.eval.side_effect = Exception("QuickJS Error")
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_quickjs_engine.execute("bad code", {})
        
        assert "JavaScript error" in str(exc_info.value)
    
    def test_check_available_raises_when_not_available(self):
        """Test _check_available raises when engine not available."""
        engine = QuickJSEngine()
        engine._context = None
        
        with pytest.raises(JSEngineError) as exc_info:
            engine._check_available()
        
        assert "QuickJS not installed" in str(exc_info.value)


class TestQuickJSEngineFunctions:
    """Tests for QuickJSEngine function calls."""
    
    @pytest.fixture
    def mock_quickjs_engine(self):
        """Create engine with mocked quickjs."""
        engine = QuickJSEngine()
        
        mock_func = MagicMock(return_value="result")
        mock_context = MagicMock()
        mock_context.get = MagicMock(return_value=mock_func)
        engine._context = mock_context
        engine._quickjs = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_call_function(self, mock_quickjs_engine):
        """Test calling a JavaScript function."""
        result = mock_quickjs_engine.call("testFunc", 1, 2, 3)
        
        mock_quickjs_engine._context.get.assert_called_with("testFunc")
    
    def test_call_function_not_found(self, mock_quickjs_engine):
        """Test error when function not found."""
        mock_quickjs_engine._context.get.return_value = None
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_quickjs_engine.call("nonExistent")
        
        assert "Function not found" in str(exc_info.value)
    
    def test_call_error_handling(self, mock_quickjs_engine):
        """Test error handling during function call."""
        mock_quickjs_engine._context.get.side_effect = Exception("Get failed")
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_quickjs_engine.call("someFunc")
        
        assert "Call error" in str(exc_info.value)


class TestQuickJSEngineGlobals:
    """Tests for QuickJSEngine global variable handling."""
    
    @pytest.fixture
    def mock_quickjs_engine(self):
        """Create engine with mocked quickjs."""
        engine = QuickJSEngine()
        
        mock_context = MagicMock()
        mock_context.set = MagicMock()
        mock_context.get = MagicMock(return_value="value")
        engine._context = mock_context
        engine._quickjs = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_set_global(self, mock_quickjs_engine):
        """Test setting global variable."""
        mock_quickjs_engine.set_global("name", "value")
        
        mock_quickjs_engine._context.set.assert_called_with("name", "value")
    
    def test_get_global(self, mock_quickjs_engine):
        """Test getting global variable."""
        result = mock_quickjs_engine.get_global("name")
        
        mock_quickjs_engine._context.get.assert_called_with("name")
        assert result == "value"


class TestQuickJSEngineClassWrapping:
    """Tests for QuickJSEngine class wrapping."""
    
    @pytest.fixture
    def mock_quickjs_engine(self):
        """Create engine with mocked quickjs."""
        engine = QuickJSEngine()
        
        mock_context = MagicMock()
        mock_context.set = MagicMock()
        mock_context.eval = MagicMock()
        engine._context = mock_context
        engine._quickjs = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_wrap_class_with_methods(self, mock_quickjs_engine):
        """Test wrapping a class with methods."""
        class TestClass:
            def method_a(self):
                pass
            def method_b(self):
                pass
        
        mock_quickjs_engine._wrap_class("test", TestClass())
        
        # Should have registered methods
        assert mock_quickjs_engine._context.set.called
        assert mock_quickjs_engine._context.eval.called


# =============================================================================
# MiniRacerEngine Tests
# =============================================================================

class TestMiniRacerEngineInit:
    """Tests for MiniRacerEngine initialization."""
    
    def test_init_creates_instance(self):
        """Test engine can be instantiated."""
        engine = MiniRacerEngine()
        assert engine is not None
    
    def test_init_sets_callbacks_dict(self):
        """Test engine initializes callbacks dictionary."""
        engine = MiniRacerEngine()
        assert hasattr(engine, '_callbacks')
        assert isinstance(engine._callbacks, dict)
    
    def test_is_available_reflects_import(self):
        """Test is_available matches py_mini_racer availability."""
        engine = MiniRacerEngine()
        assert isinstance(engine.is_available(), bool)


class TestMiniRacerEngineExecution:
    """Tests for MiniRacerEngine code execution."""
    
    @pytest.fixture
    def mock_miniracer_engine(self):
        """Create engine with mocked py_mini_racer."""
        engine = MiniRacerEngine()
        
        mock_ctx = MagicMock()
        mock_ctx.eval = MagicMock(return_value=42)
        mock_ctx.call = MagicMock(return_value="result")
        engine._ctx = mock_ctx
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_execute_simple_expression(self, mock_miniracer_engine):
        """Test executing simple expression."""
        result = mock_miniracer_engine.execute("1 + 1", {})
        
        assert mock_miniracer_engine._ctx.eval.called
    
    def test_execute_with_context(self, mock_miniracer_engine):
        """Test execution with context objects."""
        context = {'value': 10}
        mock_miniracer_engine.execute("value", context)
        
        assert 'value' in mock_miniracer_engine._callbacks
    
    def test_execute_error_handling(self, mock_miniracer_engine):
        """Test error handling during execution."""
        mock_miniracer_engine._ctx.eval.side_effect = Exception("MiniRacer Error")
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_miniracer_engine.execute("bad code", {})
        
        assert "JavaScript error" in str(exc_info.value)
    
    def test_check_available_raises_when_not_available(self):
        """Test _check_available raises when engine not available."""
        engine = MiniRacerEngine()
        engine._ctx = None
        
        with pytest.raises(JSEngineError) as exc_info:
            engine._check_available()
        
        assert "py_mini_racer not installed" in str(exc_info.value)


class TestMiniRacerEngineFunctions:
    """Tests for MiniRacerEngine function calls."""
    
    @pytest.fixture
    def mock_miniracer_engine(self):
        """Create engine with mocked py_mini_racer."""
        engine = MiniRacerEngine()
        
        mock_ctx = MagicMock()
        mock_ctx.call = MagicMock(return_value="result")
        engine._ctx = mock_ctx
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_call_function(self, mock_miniracer_engine):
        """Test calling a JavaScript function."""
        result = mock_miniracer_engine.call("testFunc", 1, 2, 3)
        
        mock_miniracer_engine._ctx.call.assert_called_with("testFunc", 1, 2, 3)
        assert result == "result"
    
    def test_call_error_handling(self, mock_miniracer_engine):
        """Test error handling during function call."""
        mock_miniracer_engine._ctx.call.side_effect = Exception("Call failed")
        
        with pytest.raises(JSEngineError) as exc_info:
            mock_miniracer_engine.call("someFunc")
        
        assert "Call error" in str(exc_info.value)


class TestMiniRacerEngineGlobals:
    """Tests for MiniRacerEngine global variable handling."""
    
    @pytest.fixture
    def mock_miniracer_engine(self):
        """Create engine with mocked py_mini_racer."""
        engine = MiniRacerEngine()
        
        mock_ctx = MagicMock()
        mock_ctx.eval = MagicMock(return_value="value")
        engine._ctx = mock_ctx
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_set_global_primitive(self, mock_miniracer_engine):
        """Test setting primitive global."""
        mock_miniracer_engine.set_global("name", "value")
        
        # Should eval JavaScript to set the var
        assert mock_miniracer_engine._ctx.eval.called
        call_arg = mock_miniracer_engine._ctx.eval.call_args[0][0]
        assert "var name" in call_arg
    
    def test_set_global_number(self, mock_miniracer_engine):
        """Test setting number global."""
        mock_miniracer_engine.set_global("count", 42)
        
        call_arg = mock_miniracer_engine._ctx.eval.call_args[0][0]
        assert "42" in call_arg
    
    def test_set_global_list(self, mock_miniracer_engine):
        """Test setting list global."""
        mock_miniracer_engine.set_global("items", [1, 2, 3])
        
        call_arg = mock_miniracer_engine._ctx.eval.call_args[0][0]
        assert "[1, 2, 3]" in call_arg
    
    def test_set_global_dict(self, mock_miniracer_engine):
        """Test setting dict global."""
        mock_miniracer_engine.set_global("obj", {"key": "value"})
        
        call_arg = mock_miniracer_engine._ctx.eval.call_args[0][0]
        assert "key" in call_arg
    
    def test_set_global_complex_object(self, mock_miniracer_engine):
        """Test setting complex object stores in callbacks."""
        class ComplexObj:
            pass
        
        obj = ComplexObj()
        mock_miniracer_engine.set_global("complex", obj)
        
        assert mock_miniracer_engine._callbacks['complex'] is obj
    
    def test_get_global(self, mock_miniracer_engine):
        """Test getting global variable."""
        result = mock_miniracer_engine.get_global("name")
        
        mock_miniracer_engine._ctx.eval.assert_called_with("name")
        assert result == "value"
    
    def test_get_global_returns_none_on_error(self, mock_miniracer_engine):
        """Test get_global returns None on error."""
        mock_miniracer_engine._ctx.eval.side_effect = Exception("Not found")
        
        result = mock_miniracer_engine.get_global("nonexistent")
        assert result is None


class TestMiniRacerEngineWrappers:
    """Tests for MiniRacerEngine wrapper generation."""
    
    def test_generate_wrappers_for_object(self):
        """Test generating wrappers for objects."""
        engine = MiniRacerEngine()
        engine._ctx = MagicMock()
        engine._callbacks = {}
        
        class TestClass:
            def method_a(self):
                pass
        
        context = {'obj': TestClass()}
        wrappers = engine._generate_wrappers(context)
        
        assert 'var obj' in wrappers
        assert 'method_a' in wrappers
    
    def test_generate_wrappers_for_object_with_methods(self):
        """Test generating wrappers for objects with multiple methods."""
        engine = MiniRacerEngine()
        engine._ctx = MagicMock()
        engine._callbacks = {}
        
        class TestClass:
            def method_a(self):
                pass
            def method_b(self):
                pass
        
        context = {'obj': TestClass()}
        wrappers = engine._generate_wrappers(context)
        
        assert 'var obj' in wrappers
        assert 'method_a' in wrappers
        assert 'method_b' in wrappers
    
    def test_skip_private_names(self):
        """Test private names in context are skipped."""
        engine = MiniRacerEngine()
        engine._ctx = MagicMock()
        engine._callbacks = {}
        
        class PublicClass:
            def method(self):
                pass
        
        context = {'_private': PublicClass(), 'public': PublicClass()}
        wrappers = engine._generate_wrappers(context)
        
        assert '_private' not in wrappers
        assert 'var public' in wrappers
    
    def test_create_object_wrapper_with_methods(self):
        """Test creating object wrapper with methods."""
        engine = MiniRacerEngine()
        
        class TestClass:
            def public_method(self):
                pass
            def _private_method(self):
                pass
        
        wrapper = engine._create_object_wrapper("test", TestClass())
        
        assert 'public_method' in wrapper
        assert '_private_method' not in wrapper
    
    def test_create_object_wrapper_empty(self):
        """Test creating wrapper for object with no public methods."""
        engine = MiniRacerEngine()
        
        class EmptyClass:
            pass
        
        wrapper = engine._create_object_wrapper("empty", EmptyClass())
        
        # Should return empty string since no public methods
        assert wrapper == ""


# =============================================================================
# Engine Selection and Factory Tests
# =============================================================================

class TestEngineSelection:
    """Tests for engine selection logic."""
    
    def test_all_engines_have_same_interface(self):
        """Test all engines implement the same interface."""
        engines = [DukpyEngine(), QuickJSEngine(), MiniRacerEngine()]
        
        for engine in engines:
            assert hasattr(engine, 'is_available')
            assert hasattr(engine, 'execute')
            assert hasattr(engine, 'call')
            assert hasattr(engine, 'set_global')
            assert hasattr(engine, 'get_global')
            assert hasattr(engine, 'evaluate')
    
    def test_engines_can_be_used_interchangeably(self):
        """Test engines can be swapped without code changes."""
        def use_engine(engine: JSEngine):
            # This should work with any engine
            if engine.is_available():
                return True
            return False
        
        engines = [DukpyEngine(), QuickJSEngine(), MiniRacerEngine()]
        
        for engine in engines:
            result = use_engine(engine)
            assert isinstance(result, bool)


# =============================================================================
# Integration Tests (with mocks)
# =============================================================================

class TestEngineIntegration:
    """Integration tests for JS engines."""
    
    @pytest.fixture
    def mock_dukpy_engine(self):
        """Create functional mock Dukpy engine."""
        engine = DukpyEngine()
        
        # Create a simple eval mock that handles basic cases
        eval_results = {}
        
        def mock_evaljs(code):
            # Track what was executed
            eval_results['last_code'] = code
            
            # Simple mock responses
            if 'var ' in code:
                return None
            if code.strip().startswith('{') or code.strip().startswith('var'):
                return None
            return 42
        
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = mock_evaljs
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine._eval_results = eval_results
        engine.is_available = MagicMock(return_value=True)
        
        return engine
    
    def test_full_workflow(self, mock_dukpy_engine):
        """Test complete workflow: set globals, execute, call."""
        # Set up
        mock_dukpy_engine.set_global("x", 10)
        mock_dukpy_engine.set_global("y", 20)
        
        # Execute
        result = mock_dukpy_engine.execute("x + y", {})
        
        assert result is not None
    
    def test_context_objects_available(self, mock_dukpy_engine):
        """Test context objects are available during execution."""
        class API:
            def get_data(self):
                return [1, 2, 3]
        
        mock_dukpy_engine.execute("api.get_data()", {'api': API()})
        
        assert 'api' in mock_dukpy_engine._globals


class TestEngineErrorScenarios:
    """Tests for various error scenarios."""
    
    def test_unavailable_engine_execute_fails(self):
        """Test executing on unavailable engine fails."""
        engine = DukpyEngine()
        engine._interpreter = None
        
        with pytest.raises(JSEngineError):
            engine.execute("1 + 1", {})
    
    def test_unavailable_engine_call_fails(self):
        """Test calling function on unavailable engine fails."""
        engine = QuickJSEngine()
        engine._context = None
        
        with pytest.raises(JSEngineError):
            engine.call("someFunc")
    
    def test_unavailable_engine_set_global_fails(self):
        """Test setting global on unavailable engine fails."""
        engine = MiniRacerEngine()
        engine._ctx = None
        
        with pytest.raises(JSEngineError):
            engine.set_global("x", 1)
    
    def test_unavailable_engine_get_global_fails(self):
        """Test getting global on unavailable engine fails."""
        engine = DukpyEngine()
        engine._interpreter = None
        
        with pytest.raises(JSEngineError):
            engine.get_global("x")


# =============================================================================
# Edge Cases and Special Scenarios
# =============================================================================

class TestEdgeCases:
    """Tests for edge cases and special scenarios."""
    
    def test_empty_source_code(self):
        """Test executing empty source code."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value=None)
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        result = engine.execute("", {})
        # Should not raise, just return None
        assert result is None or mock_interpreter.evaljs.called
    
    def test_unicode_in_code(self):
        """Test executing code with unicode."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value="日本語")
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        result = engine.execute("'日本語'", {})
        assert result == "日本語"
    
    def test_special_characters_in_global_name(self):
        """Test global with special characters in value."""
        engine = MiniRacerEngine()
        mock_ctx = MagicMock()
        mock_ctx.eval = MagicMock()
        engine._ctx = mock_ctx
        engine._callbacks = {}
        engine.is_available = MagicMock(return_value=True)
        
        engine.set_global("msg", "Hello\nWorld\t!")
        
        assert mock_ctx.eval.called
    
    def test_large_number(self):
        """Test handling large numbers."""
        engine = QuickJSEngine()
        mock_context = MagicMock()
        mock_context.eval = MagicMock(return_value=9007199254740991)
        engine._context = mock_context
        engine._quickjs = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        result = engine.execute("Number.MAX_SAFE_INTEGER", {})
        assert result == 9007199254740991
    
    def test_nested_object_context(self):
        """Test deeply nested object in context."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value=None)
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        class Inner:
            def inner_method(self):
                return "inner"
        
        class Outer:
            def __init__(self):
                self.inner = Inner()
            
            def outer_method(self):
                return "outer"
        
        engine.execute("outer.outer_method()", {'outer': Outer()})
        
        assert 'outer' in engine._globals
    
    def test_multiple_engines_independent(self):
        """Test multiple engine instances are independent."""
        engine1 = DukpyEngine()
        engine2 = DukpyEngine()
        
        engine1._globals['unique'] = 'engine1'
        engine2._globals['unique'] = 'engine2'
        
        assert engine1._globals['unique'] != engine2._globals['unique']
    
    def test_context_with_none_value(self):
        """Test context with None value."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value=None)
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        # Should not crash
        engine.execute("null", {'nullValue': None})
    
    def test_context_with_empty_dict(self):
        """Test execution with empty context dict."""
        engine = DukpyEngine()
        mock_interpreter = MagicMock()
        mock_interpreter.evaljs = MagicMock(return_value=42)
        engine._interpreter = mock_interpreter
        engine._dukpy = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        
        result = engine.execute("1 + 1", {})
        assert mock_interpreter.evaljs.called


# =============================================================================
# Type Conversion Tests
# =============================================================================

class TestTypeConversions:
    """Tests for type conversions between Python and JavaScript."""
    
    @pytest.fixture
    def mock_quickjs_engine(self):
        """Create engine with mock for testing conversions."""
        engine = QuickJSEngine()
        mock_context = MagicMock()
        engine._context = mock_context
        engine._quickjs = MagicMock()
        engine.is_available = MagicMock(return_value=True)
        return engine
    
    def test_convert_result_passthrough(self, mock_quickjs_engine):
        """Test result conversion passes through values."""
        test_values = [42, "string", True, None, [1, 2, 3], {"key": "value"}]
        
        for value in test_values:
            result = mock_quickjs_engine._convert_result(value)
            assert result == value
    
    def test_json_serializable_global(self):
        """Test JSON-serializable values as globals."""
        engine = MiniRacerEngine()
        mock_ctx = MagicMock()
        mock_ctx.eval = MagicMock()
        engine._ctx = mock_ctx
        engine._callbacks = {}
        engine.is_available = MagicMock(return_value=True)
        
        test_values = [
            ("num", 42),
            ("flt", 3.14),
            ("str", "hello"),
            ("bool_t", True),
            ("bool_f", False),
            ("null", None),
            ("arr", [1, 2, 3]),
            ("obj", {"a": 1, "b": 2}),
        ]
        
        for name, value in test_values:
            engine.set_global(name, value)
            assert mock_ctx.eval.called


# =============================================================================
# Concurrency Safety Tests
# =============================================================================

class TestConcurrencySafety:
    """Tests for thread/concurrency safety considerations."""
    
    def test_engine_not_shared_state(self):
        """Test engines don't share global state."""
        engine1 = DukpyEngine()
        engine2 = DukpyEngine()
        
        # Each should have its own globals
        assert engine1._globals is not engine2._globals
    
    def test_callbacks_isolated(self):
        """Test callback dictionaries are isolated."""
        engine1 = MiniRacerEngine()
        engine2 = MiniRacerEngine()
        
        engine1._callbacks['test'] = 'value1'
        engine2._callbacks['test'] = 'value2'
        
        assert engine1._callbacks['test'] != engine2._callbacks['test']
