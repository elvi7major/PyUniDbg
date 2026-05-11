"""
Tests for java_bridge module - Frida-style Java/Android bridge.
"""
import pytest
from unittest.mock import MagicMock, patch

from pyunidbg.scripting.java_bridge import (
    JavaClass,
    JavaMethod,
    JavaObject,
    JavaChooser,
    Java,
    Dalvik,
    ART,
)


class TestJavaClass:
    """Tests for JavaClass dataclass."""
    
    def test_creation(self):
        """Test JavaClass creation."""
        jc = JavaClass(name="com.example.MyClass")
        assert jc.name == "com.example.MyClass"
        assert jc._handle == 0
        assert jc._methods == {}
        assert jc._fields == {}
        assert jc._jni is None
    
    def test_creation_with_handle(self):
        """Test JavaClass with handle."""
        jc = JavaClass(name="com.example.MyClass", _handle=12345)
        assert jc._handle == 12345
    
    def test_getattr_method(self):
        """Test getting method via attribute."""
        jc = JavaClass(name="com.example.MyClass")
        method = jc.someMethod
        assert isinstance(method, JavaMethod)
        assert method.name == "someMethod"
        assert method._class == jc
    
    def test_getattr_cached_method(self):
        """Test getting cached method."""
        jc = JavaClass(name="com.example.MyClass")
        jc._methods['testMethod'] = lambda: "test"
        
        result = jc.testMethod
        assert callable(result)
        assert result() == "test"
    
    def test_getattr_cached_field(self):
        """Test getting cached field."""
        jc = JavaClass(name="com.example.MyClass")
        jc._fields['testField'] = "field_value"
        
        result = jc.testField
        assert result == "field_value"
    
    def test_getattr_dollar_new(self):
        """Test $new special method."""
        jc = JavaClass(name="com.example.MyClass")
        # Access via internal _new since $new would be syntax error
        new_fn = getattr(jc, '$new')
        obj = new_fn()
        assert isinstance(obj, JavaObject)
        assert obj._class == jc
    
    def test_getattr_dollar_init(self):
        """Test $init special method."""
        jc = JavaClass(name="com.example.MyClass")
        init_fn = getattr(jc, '$init')
        result = init_fn()
        assert result == jc
    
    def test_getattr_private_raises(self):
        """Test getting private attribute raises."""
        jc = JavaClass(name="com.example.MyClass")
        with pytest.raises(AttributeError):
            _ = jc._private
    
    def test_new_method(self):
        """Test _new creates JavaObject."""
        jc = JavaClass(name="com.example.MyClass")
        obj = jc._new()
        assert isinstance(obj, JavaObject)
        assert obj._class == jc
    
    def test_new_with_args(self):
        """Test _new with constructor arguments."""
        jc = JavaClass(name="com.example.MyClass")
        obj = jc._new("arg1", "arg2")
        assert isinstance(obj, JavaObject)
    
    def test_init_method(self):
        """Test _init returns self."""
        jc = JavaClass(name="com.example.MyClass")
        result = jc._init()
        assert result == jc


class TestJavaMethod:
    """Tests for JavaMethod dataclass."""
    
    def test_creation(self):
        """Test JavaMethod creation."""
        jc = JavaClass(name="com.example.MyClass")
        method = JavaMethod(_class=jc, name="testMethod")
        assert method._class == jc
        assert method.name == "testMethod"
        assert method._overloads == []
    
    def test_call(self):
        """Test calling method."""
        jc = JavaClass(name="com.example.MyClass")
        method = JavaMethod(_class=jc, name="testMethod")
        result = method("arg1", "arg2")
        assert result is None  # Default implementation returns None
    
    def test_call_no_args(self):
        """Test calling method without arguments."""
        jc = JavaClass(name="com.example.MyClass")
        method = JavaMethod(_class=jc, name="testMethod")
        result = method()
        assert result is None
    
    def test_overload(self):
        """Test selecting overload."""
        jc = JavaClass(name="com.example.MyClass")
        method = JavaMethod(_class=jc, name="testMethod")
        result = method.overload("java.lang.String", "int")
        assert result == method  # Returns self for chaining
    
    def test_implementation_getter(self):
        """Test getting implementation."""
        jc = JavaClass(name="com.example.MyClass")
        method = JavaMethod(_class=jc, name="testMethod")
        assert method.implementation is None
    
    def test_implementation_setter(self):
        """Test setting implementation."""
        jc = JavaClass(name="com.example.MyClass")
        method = JavaMethod(_class=jc, name="testMethod")
        method.implementation = lambda: "hooked"
        # Setter just logs, doesn't store (current implementation)


class TestJavaObject:
    """Tests for JavaObject dataclass."""
    
    def test_creation(self):
        """Test JavaObject creation."""
        jc = JavaClass(name="com.example.MyClass")
        obj = JavaObject(_class=jc, _handle=12345)
        assert obj._class == jc
        assert obj._handle == 12345
    
    def test_creation_no_handle(self):
        """Test JavaObject with no handle."""
        jc = JavaClass(name="com.example.MyClass")
        obj = JavaObject(_class=jc, _handle=None)
        assert obj._handle is None
    
    def test_getattr_method(self):
        """Test getting method via attribute."""
        jc = JavaClass(name="com.example.MyClass")
        obj = JavaObject(_class=jc, _handle=None)
        method = obj.someMethod
        assert isinstance(method, JavaMethod)
        assert method.name == "someMethod"
    
    def test_getattr_dollar_classname(self):
        """Test $className special method."""
        jc = JavaClass(name="com.example.MyClass")
        obj = JavaObject(_class=jc, _handle=None)
        classname_fn = getattr(obj, '$className')
        assert classname_fn() == "com.example.MyClass"
    
    def test_getattr_private_raises(self):
        """Test getting private attribute raises."""
        jc = JavaClass(name="com.example.MyClass")
        obj = JavaObject(_class=jc, _handle=None)
        with pytest.raises(AttributeError):
            _ = obj._private
    
    def test_get_classname(self):
        """Test get_className method."""
        jc = JavaClass(name="com.example.MyClass")
        obj = JavaObject(_class=jc, _handle=None)
        assert obj.get_className() == "com.example.MyClass"


class TestJavaChooser:
    """Tests for JavaChooser class."""
    
    def test_creation(self):
        """Test JavaChooser creation."""
        chooser = JavaChooser("com.example.MyClass")
        assert chooser.class_name == "com.example.MyClass"
        assert chooser._instances == []
    
    def test_iteration_empty(self):
        """Test iterating empty chooser."""
        chooser = JavaChooser("com.example.MyClass")
        result = list(chooser)
        assert result == []
    
    def test_iteration_with_instances(self):
        """Test iterating with instances."""
        chooser = JavaChooser("com.example.MyClass")
        jc = JavaClass(name="com.example.MyClass")
        obj1 = JavaObject(_class=jc, _handle=1)
        obj2 = JavaObject(_class=jc, _handle=2)
        chooser._instances = [obj1, obj2]
        
        result = list(chooser)
        assert len(result) == 2
        assert result[0] == obj1
        assert result[1] == obj2


class TestJavaClass_:
    """Tests for Java class."""
    
    def setup_method(self):
        """Reset Java state before each test."""
        Java._emulator = None
        Java._jni_env = None
        Java._classes = {}
        Java._available = False
        Java._class_factory = None
    
    def test_set_emulator(self):
        """Test set_emulator."""
        mock_emu = MagicMock()
        mock_emu.jni_env = MagicMock()
        Java.set_emulator(mock_emu)
        
        assert Java._emulator == mock_emu
        assert Java._jni_env == mock_emu.jni_env
        assert Java._available is True
    
    def test_set_emulator_without_jni(self):
        """Test set_emulator without JNI."""
        mock_emu = MagicMock(spec=[])  # No jni_env attribute
        Java.set_emulator(mock_emu)
        
        assert Java._emulator == mock_emu
        assert Java._available is False
    
    def test_get_available(self):
        """Test get_available."""
        assert Java.get_available() is False
        Java._available = True
        assert Java.get_available() is True
    
    def test_get_android_version(self):
        """Test get_androidVersion."""
        assert Java.get_androidVersion() == "11"
    
    def test_get_vm_no_emulator(self):
        """Test get_vm without emulator."""
        assert Java.get_vm() is None
    
    def test_get_vm_with_java_vm(self):
        """Test get_vm with java_vm."""
        mock_emu = MagicMock()
        mock_emu.java_vm = MagicMock()
        Java._emulator = mock_emu
        
        assert Java.get_vm() == mock_emu.java_vm
    
    def test_get_class_factory(self):
        """Test get_classFactory."""
        Java._class_factory = "factory"
        assert Java.get_classFactory() == "factory"


class TestJavaPerform:
    """Tests for Java.perform methods."""
    
    def setup_method(self):
        """Reset Java state."""
        Java._emulator = None
        Java._jni_env = None
        Java._classes = {}
        Java._available = False
    
    def test_perform_not_available(self):
        """Test perform when Java not available."""
        called = []
        Java.perform(lambda: called.append(1))
        assert called == []  # Not called when unavailable
    
    def test_perform_available(self):
        """Test perform when Java available."""
        Java._available = True
        called = []
        Java.perform(lambda: called.append(1))
        assert called == [1]
    
    def test_perform_with_error(self):
        """Test perform handles errors."""
        Java._available = True
        
        def bad_fn():
            raise ValueError("Test error")
        
        Java.perform(bad_fn)  # Should not raise
    
    def test_perform_now_not_available(self):
        """Test performNow when Java not available."""
        result = Java.performNow(lambda: "result")
        assert result is None
    
    def test_perform_now_available(self):
        """Test performNow when Java available."""
        Java._available = True
        result = Java.performNow(lambda: "result")
        assert result == "result"
    
    def test_perform_now_with_error(self):
        """Test performNow handles errors."""
        Java._available = True
        
        def bad_fn():
            raise ValueError("Test error")
        
        result = Java.performNow(bad_fn)
        assert result is None


class TestJavaUse:
    """Tests for Java.use method."""
    
    def setup_method(self):
        """Reset Java state."""
        Java._emulator = None
        Java._jni_env = None
        Java._classes = {}
        Java._available = False
    
    def test_use_creates_class(self):
        """Test use creates JavaClass."""
        result = Java.use("com.example.MyClass")
        assert isinstance(result, JavaClass)
        assert result.name == "com.example.MyClass"
    
    def test_use_caches_class(self):
        """Test use caches class."""
        result1 = Java.use("com.example.MyClass")
        result2 = Java.use("com.example.MyClass")
        assert result1 is result2
    
    def test_use_with_jni(self):
        """Test use with JNI environment."""
        mock_jni = MagicMock()
        mock_jni.find_class.return_value = 12345
        Java._jni_env = mock_jni
        
        result = Java.use("com.example.MyClass")
        
        mock_jni.find_class.assert_called_with("com/example/MyClass")
        assert result._handle == 12345
    
    def test_use_with_jni_error(self):
        """Test use with JNI error."""
        mock_jni = MagicMock()
        mock_jni.find_class.side_effect = Exception("Not found")
        Java._jni_env = mock_jni
        
        result = Java.use("com.example.MyClass")
        assert result._handle == 0  # Default handle


class TestJavaChoose:
    """Tests for Java.choose method."""
    
    def test_choose_returns_chooser(self):
        """Test choose returns JavaChooser."""
        result = Java.choose("com.example.MyClass")
        assert isinstance(result, JavaChooser)
        assert result.class_name == "com.example.MyClass"


class TestJavaSchedule:
    """Tests for Java scheduling methods."""
    
    def setup_method(self):
        """Reset Java state."""
        Java._available = True
    
    def test_schedule_on_main_thread(self):
        """Test scheduleOnMainThread."""
        called = []
        Java.scheduleOnMainThread(lambda: called.append(1))
        assert called == [1]
    
    def test_is_main_thread(self):
        """Test isMainThread."""
        assert Java.isMainThread() is True


class TestJavaRegisterClass:
    """Tests for Java.registerClass method."""
    
    def setup_method(self):
        """Reset Java state."""
        Java._classes = {}
    
    def test_register_class_basic(self):
        """Test registering a basic class."""
        spec = {'name': 'com.custom.MyClass'}
        result = Java.registerClass(spec)
        
        assert isinstance(result, JavaClass)
        assert result.name == 'com.custom.MyClass'
        assert 'com.custom.MyClass' in Java._classes
    
    def test_register_class_with_methods(self):
        """Test registering class with methods."""
        spec = {
            'name': 'com.custom.MyClass',
            'methods': {
                'test': lambda: 'test_result',
                'other': lambda x: x * 2
            }
        }
        result = Java.registerClass(spec)
        
        assert 'test' in result._methods
        assert result._methods['test']() == 'test_result'
    
    def test_register_class_default_name(self):
        """Test registering class with default name."""
        spec = {}
        result = Java.registerClass(spec)
        assert result.name == 'CustomClass'


class TestJavaDeoptimize:
    """Tests for Java deoptimization methods."""
    
    def test_deoptimize_everything(self):
        """Test deoptimizeEverything."""
        Java.deoptimizeEverything()  # Should not raise
    
    def test_deoptimize_boot_image(self):
        """Test deoptimizeBootImage."""
        Java.deoptimizeBootImage()  # Should not raise


class TestJavaEnumerate:
    """Tests for Java enumeration methods."""
    
    def setup_method(self):
        """Reset Java state."""
        Java._classes = {
            'com.example.Class1': JavaClass(name='com.example.Class1'),
            'com.example.Class2': JavaClass(name='com.example.Class2')
        }
    
    def test_enumerate_loaded_classes(self):
        """Test enumerateLoadedClasses."""
        matches = []
        completed = []
        
        callbacks = {
            'onMatch': lambda x: matches.append(x),
            'onComplete': lambda: completed.append(True)
        }
        
        Java.enumerateLoadedClasses(callbacks)
        
        assert len(matches) == 2
        assert 'com.example.Class1' in matches
        assert 'com.example.Class2' in matches
        assert completed == [True]
    
    def test_enumerate_loaded_classes_sync(self):
        """Test enumerateLoadedClassesSync."""
        result = Java.enumerateLoadedClassesSync()
        
        assert len(result) == 2
        assert 'com.example.Class1' in result
        assert 'com.example.Class2' in result
    
    def test_enumerate_class_loaders(self):
        """Test enumerateClassLoaders."""
        matches = []
        completed = []
        
        callbacks = {
            'onMatch': lambda x: matches.append(x),
            'onComplete': lambda: completed.append(True)
        }
        
        Java.enumerateClassLoaders(callbacks)
        
        assert matches == []
        assert completed == [True]
    
    def test_enumerate_class_loaders_sync(self):
        """Test enumerateClassLoadersSync."""
        result = Java.enumerateClassLoadersSync()
        assert result == []


class TestJavaCast:
    """Tests for Java.cast method."""
    
    def test_cast(self):
        """Test casting object."""
        class1 = JavaClass(name='com.example.Base')
        class2 = JavaClass(name='com.example.Derived')
        obj = JavaObject(_class=class1, _handle=12345)
        
        result = Java.cast(obj, class2)
        
        assert isinstance(result, JavaObject)
        assert result._class == class2
        assert result._handle == 12345


class TestJavaArray:
    """Tests for Java.array method."""
    
    def test_array(self):
        """Test creating array."""
        elements = [1, 2, 3]
        result = Java.array("int", elements)
        assert result == elements


class TestJavaRetain:
    """Tests for Java.retain method."""
    
    def test_retain(self):
        """Test retaining object."""
        jc = JavaClass(name='com.example.MyClass')
        obj = JavaObject(_class=jc, _handle=12345)
        
        result = Java.retain(obj)
        assert result == obj


class TestDalvik:
    """Tests for Dalvik class."""
    
    def test_get_available(self):
        """Test Dalvik availability."""
        assert Dalvik.get_available() is False
    
    def test_perform(self):
        """Test Dalvik perform."""
        called = []
        Dalvik.perform(lambda: called.append(1))
        assert called == [1]


class TestART:
    """Tests for ART class."""
    
    def setup_method(self):
        """Reset Java state."""
        Java._available = False
    
    def test_get_available_false(self):
        """Test ART availability when Java not available."""
        assert ART.get_available() is False
    
    def test_get_available_true(self):
        """Test ART availability when Java available."""
        Java._available = True
        assert ART.get_available() is True
    
    def test_perform(self):
        """Test ART perform delegates to Java."""
        Java._available = True
        called = []
        ART.perform(lambda: called.append(1))
        assert called == [1]
