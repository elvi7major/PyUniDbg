"""
Comprehensive tests for pyunidbg.android.jni module.
Tests JNI implementation classes.
"""

import pytest
from unittest.mock import MagicMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock Android emulator."""
    emulator = MagicMock()
    emulator.pointer_size = 8
    emulator.arch = "arm64"
    emulator.memory = MagicMock()
    emulator.memory.allocate = MagicMock(return_value=0x70000000)
    emulator.memory.write_ptr = MagicMock()
    emulator.memory.write = MagicMock()
    emulator.memory.map = MagicMock()
    emulator.memory.alloc_string = MagicMock(return_value=0x80000000)
    return emulator


# ==================== Constants Tests ====================

class TestJNIConstants:
    def test_version_constants(self):
        from pyunidbg.android.jni import (
            JNI_VERSION_1_1, JNI_VERSION_1_2, JNI_VERSION_1_4,
            JNI_VERSION_1_6, JNI_VERSION_1_8
        )
        assert JNI_VERSION_1_1 == 0x00010001
        assert JNI_VERSION_1_2 == 0x00010002
        assert JNI_VERSION_1_4 == 0x00010004
        assert JNI_VERSION_1_6 == 0x00010006
        assert JNI_VERSION_1_8 == 0x00010008

    def test_return_constants(self):
        from pyunidbg.android.jni import (
            JNI_OK, JNI_ERR, JNI_EDETACHED, JNI_EVERSION,
            JNI_ENOMEM, JNI_EEXIST, JNI_EINVAL
        )
        assert JNI_OK == 0
        assert JNI_ERR == -1
        assert JNI_EDETACHED == -2
        assert JNI_EVERSION == -3
        assert JNI_ENOMEM == -4
        assert JNI_EEXIST == -5
        assert JNI_EINVAL == -6

    def test_boolean_constants(self):
        from pyunidbg.android.jni import JNI_FALSE, JNI_TRUE
        assert JNI_FALSE == 0
        assert JNI_TRUE == 1


# ==================== JObject Tests ====================

class TestJObject:
    def test_jobject_creation(self):
        from pyunidbg.android.jni import JObject
        obj = JObject(handle=0x1000, class_name="java/lang/Object")
        assert obj.handle == 0x1000
        assert obj.class_name == "java/lang/Object"
        assert obj.fields == {}

    def test_jobject_hash(self):
        from pyunidbg.android.jni import JObject
        obj1 = JObject(handle=0x1000, class_name="Test")
        obj2 = JObject(handle=0x1000, class_name="Test")
        assert hash(obj1) == hash(obj2)

    def test_jobject_with_fields(self):
        from pyunidbg.android.jni import JObject
        obj = JObject(handle=0x1000, class_name="Test", fields={"x": 10})
        assert obj.fields["x"] == 10


# ==================== JString Tests ====================

class TestJString:
    def test_jstring_creation(self):
        from pyunidbg.android.jni import JString
        jstr = JString(handle=0x2000, class_name="java/lang/String")
        assert jstr.handle == 0x2000
        assert jstr.class_name == "java/lang/String"
        assert jstr.value == ""

    def test_jstring_with_value(self):
        from pyunidbg.android.jni import JString
        jstr = JString(handle=0x2000, class_name="java/lang/String", value="hello")
        assert jstr.value == "hello"


# ==================== JClass Tests ====================

class TestJClass:
    def test_jclass_creation(self):
        from pyunidbg.android.jni import JClass
        jclass = JClass(handle=0x3000, class_name="com/example/Test")
        assert jclass.handle == 0x3000
        assert jclass.class_name == "com/example/Test"
        assert jclass.methods == {}
        assert jclass.static_fields == {}

    def test_jclass_with_methods(self):
        from pyunidbg.android.jni import JClass
        jclass = JClass(
            handle=0x3000,
            class_name="Test",
            methods={"getName": 0x4000}
        )
        assert jclass.methods["getName"] == 0x4000


# ==================== JNIEnv Creation Tests ====================

class TestJNIEnvCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        assert env._emulator == mock_emulator
        assert env._ptr_size == 8

    def test_initial_objects_include_builtins(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        # JNIEnv pre-initializes builtin classes
        assert len(env._objects) > 0

    def test_get_pointer(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        ptr = env.get_pointer()
        assert ptr != 0


# ==================== Global/Local Reference Tests ====================

class TestReferences:
    def test_new_global_ref(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv, JObject
        env = JNIEnv(mock_emulator)
        env._objects[0x1000] = JObject(handle=0x1000, class_name="Test")
        result = env.new_global_ref(0x1000)
        assert result == 0x1000
        assert 0x1000 in env._global_refs

    def test_delete_global_ref(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        env._global_refs.add(0x1000)
        env.delete_global_ref(0x1000)
        assert 0x1000 not in env._global_refs

    def test_new_local_ref(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv, JObject
        env = JNIEnv(mock_emulator)
        env._objects[0x1000] = JObject(handle=0x1000, class_name="Test")
        result = env.new_local_ref(0x1000)
        assert result == 0x1000

    def test_delete_local_ref(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        # Just test it doesn't crash
        env.delete_local_ref(0x1000)

    def test_push_local_frame(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        result = env.push_local_frame(10)
        assert result == 0  # JNI_OK

    def test_pop_local_frame(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        env.push_local_frame(10)
        result = env.pop_local_frame(0x1000)
        assert result == 0x1000


# ==================== String Operations Tests ====================

class TestStringOperations:
    def test_new_string_utf(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        handle = env.new_string_utf("hello")
        assert handle != 0
        assert handle in env._objects

    def test_get_string_utf(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        handle = env.new_string_utf("world")
        result = env.get_string_utf(handle)
        assert result == "world"

    def test_get_string_utf_unknown(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        result = env.get_string_utf(0x9999)
        assert result == ""


# ==================== Handle Allocation Tests ====================

class TestHandleAllocation:
    def test_alloc_handle(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        h1 = env._alloc_handle()
        h2 = env._alloc_handle()
        assert h1 != h2

    def test_alloc_method_id(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        m1 = env._alloc_method_id()
        m2 = env._alloc_method_id()
        assert m1 != m2


# ==================== Method Tests ====================

class TestMethods:
    def test_get_version(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        version = env.get_version()
        assert version > 0

    def test_find_class(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        jclass = env.find_class("java/lang/String")
        assert jclass != 0

    def test_exception_check(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        result = env.exception_check()
        assert result is False

    def test_exception_clear(self, mock_emulator):
        from pyunidbg.android.jni import JNIEnv
        env = JNIEnv(mock_emulator)
        env.exception_clear()  # Should not crash
