"""
Comprehensive tests for the Android JNI module.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock

from pyunidbg.android.jni import (
    # Constants
    JNI_VERSION_1_1,
    JNI_VERSION_1_2,
    JNI_VERSION_1_4,
    JNI_VERSION_1_6,
    JNI_VERSION_1_8,
    JNI_OK,
    JNI_ERR,
    JNI_EDETACHED,
    JNI_EVERSION,
    JNI_ENOMEM,
    JNI_EEXIST,
    JNI_EINVAL,
    JNI_FALSE,
    JNI_TRUE,
    # Classes
    JObject,
    JString,
    JClass,
    JNIEnv,
    JavaVM,
)
from pyunidbg.core.constants import Architecture


# =============================================================================
# JNI Constants Tests
# =============================================================================

class TestJNIVersionConstants:
    """Tests for JNI version constants."""
    
    def test_jni_version_1_1(self):
        """Test JNI_VERSION_1_1 value."""
        assert JNI_VERSION_1_1 == 0x00010001
    
    def test_jni_version_1_2(self):
        """Test JNI_VERSION_1_2 value."""
        assert JNI_VERSION_1_2 == 0x00010002
    
    def test_jni_version_1_4(self):
        """Test JNI_VERSION_1_4 value."""
        assert JNI_VERSION_1_4 == 0x00010004
    
    def test_jni_version_1_6(self):
        """Test JNI_VERSION_1_6 value."""
        assert JNI_VERSION_1_6 == 0x00010006
    
    def test_jni_version_1_8(self):
        """Test JNI_VERSION_1_8 value."""
        assert JNI_VERSION_1_8 == 0x00010008
    
    def test_versions_are_ordered(self):
        """Test version ordering."""
        assert JNI_VERSION_1_1 < JNI_VERSION_1_2
        assert JNI_VERSION_1_2 < JNI_VERSION_1_4
        assert JNI_VERSION_1_4 < JNI_VERSION_1_6
        assert JNI_VERSION_1_6 < JNI_VERSION_1_8


class TestJNIReturnConstants:
    """Tests for JNI return value constants."""
    
    def test_jni_ok(self):
        """Test JNI_OK value."""
        assert JNI_OK == 0
    
    def test_jni_err(self):
        """Test JNI_ERR value."""
        assert JNI_ERR == -1
    
    def test_jni_edetached(self):
        """Test JNI_EDETACHED value."""
        assert JNI_EDETACHED == -2
    
    def test_jni_eversion(self):
        """Test JNI_EVERSION value."""
        assert JNI_EVERSION == -3
    
    def test_jni_enomem(self):
        """Test JNI_ENOMEM value."""
        assert JNI_ENOMEM == -4
    
    def test_jni_eexist(self):
        """Test JNI_EEXIST value."""
        assert JNI_EEXIST == -5
    
    def test_jni_einval(self):
        """Test JNI_EINVAL value."""
        assert JNI_EINVAL == -6
    
    def test_all_errors_negative(self):
        """Test all error codes are negative."""
        assert JNI_ERR < 0
        assert JNI_EDETACHED < 0
        assert JNI_EVERSION < 0
        assert JNI_ENOMEM < 0
        assert JNI_EEXIST < 0
        assert JNI_EINVAL < 0


class TestJNIBooleanConstants:
    """Tests for JNI boolean constants."""
    
    def test_jni_false(self):
        """Test JNI_FALSE value."""
        assert JNI_FALSE == 0
    
    def test_jni_true(self):
        """Test JNI_TRUE value."""
        assert JNI_TRUE == 1
    
    def test_boolean_truthiness(self):
        """Test boolean truthiness."""
        assert not JNI_FALSE
        assert JNI_TRUE


# =============================================================================
# JObject Tests
# =============================================================================

class TestJObject:
    """Tests for JObject dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        obj = JObject(handle=0x1000, class_name="java/lang/Object")
        
        assert obj.handle == 0x1000
        assert obj.class_name == "java/lang/Object"
        assert obj.fields == {}
    
    def test_creation_with_fields(self):
        """Test creation with fields."""
        obj = JObject(
            handle=0x1000,
            class_name="java/lang/Object",
            fields={"value": 42}
        )
        
        assert obj.fields["value"] == 42
    
    def test_hash(self):
        """Test __hash__ returns handle."""
        obj = JObject(handle=0x1234, class_name="Test")
        
        assert hash(obj) == 0x1234
    
    def test_hash_consistency(self):
        """Test hash is consistent."""
        obj1 = JObject(handle=0x1000, class_name="Test")
        obj2 = JObject(handle=0x1000, class_name="Different")
        
        assert hash(obj1) == hash(obj2)
    
    def test_hashable(self):
        """Test JObject can be used in sets/dicts."""
        obj1 = JObject(handle=0x1000, class_name="Test")
        obj2 = JObject(handle=0x2000, class_name="Test")
        
        obj_set = {obj1, obj2}
        
        assert len(obj_set) == 2


# =============================================================================
# JString Tests
# =============================================================================

class TestJString:
    """Tests for JString dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        jstr = JString(handle=0x1000, class_name="", value="Hello")
        
        assert jstr.handle == 0x1000
        assert jstr.value == "Hello"
    
    def test_post_init_sets_class_name(self):
        """Test __post_init__ sets correct class name."""
        jstr = JString(handle=0x1000, class_name="", value="Test")
        
        assert jstr.class_name == "java/lang/String"
    
    def test_default_value(self):
        """Test default value is empty string."""
        jstr = JString(handle=0x1000, class_name="")
        
        assert jstr.value == ""
    
    def test_inherits_from_jobject(self):
        """Test JString inherits from JObject."""
        jstr = JString(handle=0x1000, class_name="", value="Test")
        
        assert isinstance(jstr, JObject)
        # Note: JString may not be hashable due to dataclass inheritance


# =============================================================================
# JClass Tests
# =============================================================================

class TestJClass:
    """Tests for JClass dataclass."""
    
    def test_creation(self):
        """Test basic creation."""
        jclass = JClass(handle=0x1000, class_name="java/lang/Class")
        
        assert jclass.handle == 0x1000
        assert jclass.class_name == "java/lang/Class"
        assert jclass.methods == {}
        assert jclass.static_fields == {}
    
    def test_creation_with_methods(self):
        """Test creation with methods."""
        jclass = JClass(
            handle=0x1000,
            class_name="Test",
            methods={"getName()Ljava/lang/String;": 0x2000}
        )
        
        assert "getName()Ljava/lang/String;" in jclass.methods
    
    def test_creation_with_static_fields(self):
        """Test creation with static fields."""
        jclass = JClass(
            handle=0x1000,
            class_name="Test",
            static_fields={"CONSTANT": 42}
        )
        
        assert jclass.static_fields["CONSTANT"] == 42
    
    def test_inherits_from_jobject(self):
        """Test JClass inherits from JObject."""
        jclass = JClass(handle=0x1000, class_name="Test")
        
        assert isinstance(jclass, JObject)


# =============================================================================
# JNIEnv Tests
# =============================================================================

def create_mock_emulator(arch=Architecture.ARM64, ptr_size=8):
    """Create a mock emulator for JNIEnv tests."""
    emu = MagicMock()
    emu.arch = arch
    emu.pointer_size = ptr_size
    
    # Mock memory manager
    emu.memory = MagicMock()
    emu.memory.allocate.return_value = 0x10000
    emu.memory.map.return_value = None
    emu.memory.write.return_value = None
    emu.memory.write_ptr.return_value = None
    emu.memory.alloc_string.return_value = 0x20000
    
    return emu


class TestJNIEnvCreation:
    """Tests for JNIEnv creation."""
    
    def test_creation_arm64(self):
        """Test creation with ARM64."""
        emu = create_mock_emulator(Architecture.ARM64, 8)
        
        env = JNIEnv(emu)
        
        assert env._emulator is emu
        assert env._ptr_size == 8
    
    def test_creation_arm32(self):
        """Test creation with ARM32."""
        emu = create_mock_emulator(Architecture.ARM, 4)
        
        env = JNIEnv(emu)
        
        assert env._ptr_size == 4
    
    def test_initial_state(self):
        """Test initial state."""
        emu = create_mock_emulator()
        
        env = JNIEnv(emu)
        
        # Objects and classes are pre-populated with built-in types
        assert len(env._objects) > 0  # Has built-in classes
        assert len(env._classes) > 0  # Has built-in classes like java/lang/Object
        assert len(env._local_frames) >= 1  # At least one frame
        assert env._global_refs == set()
    
    def test_get_pointer(self):
        """Test get_pointer returns env pointer."""
        emu = create_mock_emulator()
        
        env = JNIEnv(emu)
        ptr = env.get_pointer()
        
        assert ptr is not None


class TestJNIEnvStringOperations:
    """Tests for JNIEnv string operations."""
    
    def test_new_string_utf(self):
        """Test new_string_utf creates jstring."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Hello World")
        
        assert handle > 0
        assert handle in env._objects
        assert env._strings[handle] == "Hello World"
    
    def test_new_string_utf_creates_jstring_object(self):
        """Test new_string_utf creates proper JString."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Test")
        obj = env._objects[handle]
        
        assert isinstance(obj, JString)
        assert obj.value == "Test"
        assert obj.class_name == "java/lang/String"
    
    def test_get_string_utf(self):
        """Test get_string_utf returns string value."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Hello")
        result = env.get_string_utf(handle)
        
        assert result == "Hello"
    
    def test_get_string_utf_nonexistent(self):
        """Test get_string_utf with nonexistent handle."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        result = env.get_string_utf(0x9999)
        
        assert result == ""
    
    def test_get_string_utf_chars(self):
        """Test GetStringUTFChars returns pointer."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Hello")
        ptr = env.GetStringUTFChars(handle, 0)  # isCopy parameter
        
        assert ptr > 0
        emu.memory.alloc_string.assert_called()
    
    def test_release_string_utf_chars(self):
        """Test ReleaseStringUTFChars (no-op)."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Hello")
        
        # Should not raise
        env.ReleaseStringUTFChars(handle, 0x20000)
    
    def test_get_string_utf_length(self):
        """Test GetStringUTFLength returns byte length."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Hello")
        length = env.GetStringUTFLength(handle)
        
        assert length == 5
    
    def test_get_string_utf_length_unicode(self):
        """Test GetStringUTFLength with unicode."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("日本語")  # 3 chars, 9 bytes
        length = env.GetStringUTFLength(handle)
        
        assert length == 9


class TestJNIEnvClassOperations:
    """Tests for JNIEnv class operations."""
    
    def test_find_class(self):
        """Test find_class creates class."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.find_class("java/lang/String")
        
        assert handle > 0
        assert "java/lang/String" in env._classes
    
    def test_find_class_returns_cached(self):
        """Test find_class returns cached class."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle1 = env.find_class("java/lang/String")
        handle2 = env.find_class("java/lang/String")
        
        assert handle1 == handle2
    
    def test_find_class_creates_jclass(self):
        """Test find_class creates proper JClass."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.find_class("com/example/Test")
        jclass = env._classes["com/example/Test"]
        
        assert isinstance(jclass, JClass)
        assert jclass.class_name == "com/example/Test"
    
    def test_get_object_class(self):
        """Test GetObjectClass returns class of object."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        str_handle = env.new_string_utf("Test")
        class_handle = env.GetObjectClass(str_handle)
        
        assert class_handle > 0
    
    def test_get_object_class_nonexistent(self):
        """Test GetObjectClass with nonexistent object."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        result = env.GetObjectClass(0x9999)
        
        assert result == 0


class TestJNIEnvMethodOperations:
    """Tests for JNIEnv method operations."""
    
    def test_get_method_id(self):
        """Test get_method_id returns ID."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        class_handle = env.find_class("java/lang/String")
        method_id = env.get_method_id(class_handle, "length", "()I")
        
        assert method_id > 0
    
    def test_get_method_id_cached(self):
        """Test get_method_id returns cached ID."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        class_handle = env.find_class("java/lang/String")
        id1 = env.get_method_id(class_handle, "length", "()I")
        id2 = env.get_method_id(class_handle, "length", "()I")
        
        assert id1 == id2
    
    def test_get_method_id_invalid_class(self):
        """Test get_method_id with invalid class."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        result = env.get_method_id(0x9999, "method", "()V")
        
        assert result == 0
    
    def test_get_static_method_id(self):
        """Test GetStaticMethodID returns ID."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        class_handle = env.find_class("java/lang/System")
        method_id = env.GetStaticMethodID(class_handle, "currentTimeMillis", "()J")
        
        assert method_id > 0
    
    def test_get_field_id(self):
        """Test GetFieldID returns ID."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        class_handle = env.find_class("java/lang/String")
        field_id = env.GetFieldID(class_handle, "value", "[C")
        
        assert field_id > 0
    
    def test_get_field_id_invalid_class(self):
        """Test GetFieldID with invalid class."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        result = env.GetFieldID(0x9999, "field", "I")
        
        assert result == 0


class TestJNIEnvReferenceManagement:
    """Tests for JNIEnv reference management."""
    
    def test_new_global_ref(self):
        """Test new_global_ref adds to global refs."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Test")
        result = env.new_global_ref(handle)
        
        assert result == handle
        assert handle in env._global_refs
    
    def test_delete_global_ref(self):
        """Test delete_global_ref removes from global refs."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Test")
        env.new_global_ref(handle)
        env.delete_global_ref(handle)
        
        assert handle not in env._global_refs
    
    def test_new_local_ref(self):
        """Test new_local_ref adds to local refs."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Test")
        result = env.new_local_ref(handle)
        
        assert result == handle
        assert handle in env._local_frames[-1]
    
    def test_delete_local_ref(self):
        """Test delete_local_ref removes from local refs."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("Test")
        env.delete_local_ref(handle)
        
        assert handle not in env._local_frames[-1]
    
    def test_push_local_frame(self):
        """Test push_local_frame adds new frame."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        initial_frames = len(env._local_frames)
        result = env.push_local_frame(16)
        
        assert result == JNI_OK
        assert len(env._local_frames) == initial_frames + 1
    
    def test_pop_local_frame(self):
        """Test pop_local_frame removes frame."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        env.push_local_frame(16)
        initial_frames = len(env._local_frames)
        
        result = env.pop_local_frame(0x1234)
        
        assert result == 0x1234
        assert len(env._local_frames) == initial_frames - 1
    
    def test_pop_local_frame_preserves_base(self):
        """Test pop_local_frame doesn't remove base frame."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        # Pop without push - should keep base frame
        env.pop_local_frame(0)
        
        assert len(env._local_frames) >= 1


class TestJNIEnvMiscOperations:
    """Tests for JNIEnv misc operations."""
    
    def test_get_version(self):
        """Test get_version returns correct version."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        version = env.get_version()
        
        assert version == JNI_VERSION_1_6
    
    def test_exception_check(self):
        """Test exception_check returns False."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        result = env.exception_check()
        
        assert result is False
    
    def test_exception_clear(self):
        """Test exception_clear (no-op)."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        # Should not raise
        env.exception_clear()


class TestJNIEnvFunctionTable:
    """Tests for JNIEnv function table configuration."""
    
    def test_has_function_index_constants(self):
        """Test JNIFunctionIndex has expected constants."""
        from pyunidbg.android.jni.constants import JNIFunctionIndex
        
        # Check some key function indices exist
        assert JNIFunctionIndex.GET_VERSION == 4
        assert JNIFunctionIndex.FIND_CLASS == 6
    
    def test_function_setup_creates_env_pointer(self):
        """Test function table setup creates valid pointer."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        assert env._env_ptr > 0
    
    def test_num_functions_constant_exists(self):
        """Test NUM_FUNCTIONS constant on JavaVM."""
        assert hasattr(JavaVM, 'NUM_FUNCTIONS')
        assert JavaVM.NUM_FUNCTIONS == 8


# =============================================================================
# JavaVM Tests
# =============================================================================

class TestJavaVMCreation:
    """Tests for JavaVM creation."""
    
    def test_creation(self):
        """Test basic creation."""
        emu = create_mock_emulator()
        emu.jni = JNIEnv(emu)
        
        vm = JavaVM(emu)
        
        assert vm._emulator is emu
        assert vm.jni_env is emu.jni  # jni_env is a property
    
    def test_get_pointer(self):
        """Test get_pointer returns VM pointer."""
        emu = create_mock_emulator()
        emu.jni = JNIEnv(emu)
        
        vm = JavaVM(emu)
        ptr = vm.get_pointer()
        
        assert ptr is not None


class TestJavaVMOperations:
    """Tests for JavaVM operations."""
    
    def test_get_env_success(self):
        """Test get_env returns success for valid version."""
        emu = create_mock_emulator()
        emu.jni = JNIEnv(emu)
        
        vm = JavaVM(emu)
        result, env_ptr = vm.get_env(JNI_VERSION_1_6)
        
        assert result == JNI_OK
        assert env_ptr > 0
    
    def test_get_env_version_error(self):
        """Test get_env returns error for unsupported version."""
        emu = create_mock_emulator()
        emu.jni = JNIEnv(emu)
        
        vm = JavaVM(emu)
        result, env_ptr = vm.get_env(JNI_VERSION_1_8 + 1)
        
        assert result == JNI_EVERSION
        assert env_ptr == 0
    
    def test_attach_current_thread(self):
        """Test attach_current_thread returns success."""
        emu = create_mock_emulator()
        emu.jni = JNIEnv(emu)
        
        vm = JavaVM(emu)
        result, env_ptr = vm.attach_current_thread()
        
        assert result == JNI_OK
        assert env_ptr > 0
    
    def test_detach_current_thread(self):
        """Test detach_current_thread returns success."""
        emu = create_mock_emulator()
        emu.jni = JNIEnv(emu)
        
        vm = JavaVM(emu)
        result = vm.detach_current_thread()
        
        assert result == JNI_OK


class TestJavaVMFunctionTable:
    """Tests for JavaVM function table configuration."""
    
    def test_num_functions_exists(self):
        """Test NUM_FUNCTIONS constant exists."""
        assert hasattr(JavaVM, 'NUM_FUNCTIONS')
        assert JavaVM.NUM_FUNCTIONS == 8
    
    def test_function_index_constants(self):
        """Test function index constants exist."""
        assert JavaVM.DESTROY_JAVA_VM == 3
        assert JavaVM.ATTACH_CURRENT_THREAD == 4
        assert JavaVM.DETACH_CURRENT_THREAD == 5
        assert JavaVM.GET_ENV == 6
        assert JavaVM.ATTACH_CURRENT_THREAD_AS_DAEMON == 7


# =============================================================================
# Integration Tests
# =============================================================================

class TestJNIIntegration:
    """Integration tests for JNI module."""
    
    def test_string_roundtrip(self):
        """Test string creation and retrieval."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        original = "Hello, JNI!"
        handle = env.new_string_utf(original)
        retrieved = env.get_string_utf(handle)
        
        assert retrieved == original
    
    def test_class_method_workflow(self):
        """Test class and method workflow."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        # Find class
        class_handle = env.find_class("java/lang/String")
        assert class_handle > 0
        
        # Get methods
        length_id = env.get_method_id(class_handle, "length", "()I")
        assert length_id > 0
        
        # Method info should be stored
        assert length_id in env._methods
    
    def test_reference_frame_workflow(self):
        """Test reference frame workflow."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        # Create string in base frame
        handle1 = env.new_string_utf("String 1")
        
        # Push new frame
        env.push_local_frame(16)
        handle2 = env.new_string_utf("String 2")
        
        # Both handles should be valid
        assert env.get_string_utf(handle1) == "String 1"
        assert env.get_string_utf(handle2) == "String 2"
        
        # Pop frame
        env.pop_local_frame(0)
        
        # Handles still in objects dict (cleanup is separate)
        assert handle1 in env._objects
        assert handle2 in env._objects
    
    def test_multiple_strings(self):
        """Test creating multiple strings."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handles = []
        for i in range(10):
            h = env.new_string_utf(f"String {i}")
            handles.append(h)
        
        # All handles should be unique
        assert len(set(handles)) == 10
        
        # All strings should be retrievable
        for i, h in enumerate(handles):
            assert env.get_string_utf(h) == f"String {i}"
    
    def test_multiple_classes(self):
        """Test finding multiple classes."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        classes = [
            "java/lang/String",
            "java/lang/Object",
            "java/util/List",
            "java/util/Map",
        ]
        
        handles = []
        for cls in classes:
            h = env.find_class(cls)
            handles.append(h)
        
        # All handles should be unique
        assert len(set(handles)) == 4


# =============================================================================
# Edge Case Tests
# =============================================================================

class TestJNIEdgeCases:
    """Edge case tests."""
    
    def test_empty_string(self):
        """Test empty string handling."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.new_string_utf("")
        
        assert env.get_string_utf(handle) == ""
        assert env.GetStringUTFLength(handle) == 0
    
    def test_unicode_string(self):
        """Test unicode string handling."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        test_string = "こんにちは世界 🌍"
        handle = env.new_string_utf(test_string)
        
        assert env.get_string_utf(handle) == test_string
    
    def test_class_with_inner_class(self):
        """Test class with inner class notation."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        handle = env.find_class("java/util/Map$Entry")
        
        assert handle > 0
        assert "java/util/Map$Entry" in env._classes
    
    def test_method_with_complex_signature(self):
        """Test method with complex signature."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        class_handle = env.find_class("java/lang/String")
        sig = "(Ljava/lang/String;[BIILjava/nio/charset/Charset;)V"
        method_id = env.get_method_id(class_handle, "<init>", sig)
        
        assert method_id > 0
    
    def test_global_ref_for_nonexistent_object(self):
        """Test global ref for nonexistent object."""
        emu = create_mock_emulator()
        env = JNIEnv(emu)
        
        # Should not crash, just return the handle
        result = env.new_global_ref(0x9999)
        
        assert result == 0x9999
        assert 0x9999 not in env._global_refs  # Not added because not in objects
