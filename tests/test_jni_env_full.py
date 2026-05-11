"""
Comprehensive tests for pyunidbg.android.jni.env module.
Tests JNIEnv implementation with JNI function table.
"""

import pytest
from unittest.mock import MagicMock, patch, PropertyMock


# ==================== Fixtures ====================

@pytest.fixture
def mock_emulator():
    """Create mock Android emulator."""
    from pyunidbg.core.constants import Architecture
    
    emulator = MagicMock()
    emulator.pointer_size = 8
    emulator.arch = Architecture.ARM64
    
    # Mock memory
    mock_memory = MagicMock()
    mock_memory.allocate = MagicMock(side_effect=lambda size, **kwargs: 0x100000 + size)
    mock_memory.map = MagicMock()
    mock_memory.write_ptr = MagicMock()
    mock_memory.write = MagicMock()
    
    emulator.memory = mock_memory
    return emulator


# ==================== JNI Constants Tests ====================

class TestJNIConstants:
    def test_jni_version(self):
        from pyunidbg.android.jni.constants import JNI_VERSION_1_6
        assert JNI_VERSION_1_6 > 0

    def test_jni_result_codes(self):
        from pyunidbg.android.jni.constants import JNI_OK, JNI_ERR, JNI_EDETACHED, JNI_EVERSION, JNI_ENOMEM
        assert JNI_OK == 0
        assert JNI_ERR < 0
        assert JNI_EDETACHED < 0
        assert JNI_EVERSION < 0
        assert JNI_ENOMEM < 0

    def test_jni_boolean_values(self):
        from pyunidbg.android.jni.constants import JNI_FALSE, JNI_TRUE
        assert JNI_FALSE == 0
        assert JNI_TRUE == 1

    def test_jni_commit_abort(self):
        from pyunidbg.android.jni.constants import JNI_COMMIT, JNI_ABORT
        assert isinstance(JNI_COMMIT, int)
        assert isinstance(JNI_ABORT, int)


class TestJNIFunctionIndex:
    def test_function_indices(self):
        from pyunidbg.android.jni.constants import JNIFunctionIndex
        # Check a few key function indices
        assert hasattr(JNIFunctionIndex, "NUM_FUNCTIONS")
        assert JNIFunctionIndex.NUM_FUNCTIONS > 0


class TestJNIRefTypes:
    def test_ref_types_exist(self):
        from pyunidbg.android.jni.constants import (
            JNILocalRefType, JNIGlobalRefType, JNIWeakGlobalRefType, JNIInvalidRefType
        )
        assert isinstance(JNILocalRefType, int)
        assert isinstance(JNIGlobalRefType, int)
        assert isinstance(JNIWeakGlobalRefType, int)
        assert isinstance(JNIInvalidRefType, int)


# ==================== JNI Types Tests ====================

class TestJObject:
    def test_creation(self):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="java/lang/Object")
        assert obj.handle == 0x1000
        assert obj.class_name == "java/lang/Object"

    def test_with_fields(self):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x2000, class_name="java/lang/Object", fields={"x": 1})
        assert obj.handle == 0x2000
        assert obj.fields["x"] == 1


class TestJString:
    def test_creation(self):
        from pyunidbg.android.jni.types import JString
        s = JString(handle=0x1000, class_name="java/lang/String", value="hello")
        assert s.handle == 0x1000
        assert s.value == "hello"

    def test_length(self):
        from pyunidbg.android.jni.types import JString
        s = JString(handle=0x1000, class_name="java/lang/String", value="hello")
        assert s.length() == 5

    def test_utf_length(self):
        from pyunidbg.android.jni.types import JString
        s = JString(handle=0x1000, class_name="java/lang/String", value="hello")
        assert s.utf_length() == 5


class TestJClass:
    def test_creation(self):
        from pyunidbg.android.jni.types import JClass
        c = JClass(handle=0x1000, class_name="java/lang/String")
        assert c.handle == 0x1000
        assert c.class_name == "java/lang/String"


class TestJThrowable:
    def test_creation(self):
        from pyunidbg.android.jni.types import JThrowable
        t = JThrowable(handle=0x1000, class_name="java/lang/Exception", message="test error")
        assert t.handle == 0x1000
        assert t.class_name == "java/lang/Exception"
        assert t.message == "test error"


class TestJArray:
    def test_creation(self):
        from pyunidbg.android.jni.types import JArray
        arr = JArray(handle=0x1000, class_name="[I", element_type="int", length=10)
        assert arr.handle == 0x1000
        assert arr.element_type == "int"
        assert arr.length == 10

    def test_get_set_data(self):
        from pyunidbg.android.jni.types import JArray
        arr = JArray(handle=0x1000, class_name="[I", element_type="int", length=4)
        arr.set_data(b"\x01\x02\x03\x04")
        assert arr.get_data() == b"\x01\x02\x03\x04"


class TestJMethodID:
    def test_creation(self):
        from pyunidbg.android.jni.types import JMethodID
        mid = JMethodID(id=0x1000, class_name="Test", name="foo", signature="()V")
        assert mid.id == 0x1000
        assert mid.class_name == "Test"
        assert mid.name == "foo"
        assert mid.signature == "()V"


class TestJFieldID:
    def test_creation(self):
        from pyunidbg.android.jni.types import JFieldID
        fid = JFieldID(id=0x1000, class_name="Test", name="field", signature="I")
        assert fid.id == 0x1000
        assert fid.class_name == "Test"
        assert fid.name == "field"
        assert fid.signature == "I"


class TestArrayTypes:
    def test_boolean_array(self):
        from pyunidbg.android.jni.types import JBooleanArray
        arr = JBooleanArray(handle=0x1000, class_name="[Z", element_type="boolean", length=5)
        assert arr.length == 5

    def test_byte_array(self):
        from pyunidbg.android.jni.types import JByteArray
        arr = JByteArray(handle=0x1000, class_name="[B", element_type="byte", length=10)
        assert arr.length == 10

    def test_char_array(self):
        from pyunidbg.android.jni.types import JCharArray
        arr = JCharArray(handle=0x1000, class_name="[C", element_type="char", length=20)
        assert arr.length == 20

    def test_short_array(self):
        from pyunidbg.android.jni.types import JShortArray
        arr = JShortArray(handle=0x1000, class_name="[S", element_type="short", length=15)
        assert arr.length == 15

    def test_int_array(self):
        from pyunidbg.android.jni.types import JIntArray
        arr = JIntArray(handle=0x1000, class_name="[I", element_type="int", length=8)
        assert arr.length == 8

    def test_long_array(self):
        from pyunidbg.android.jni.types import JLongArray
        arr = JLongArray(handle=0x1000, class_name="[J", element_type="long", length=4)
        assert arr.length == 4

    def test_float_array(self):
        from pyunidbg.android.jni.types import JFloatArray
        arr = JFloatArray(handle=0x1000, class_name="[F", element_type="float", length=6)
        assert arr.length == 6

    def test_double_array(self):
        from pyunidbg.android.jni.types import JDoubleArray
        arr = JDoubleArray(handle=0x1000, class_name="[D", element_type="double", length=3)
        assert arr.length == 3

    def test_object_array(self):
        from pyunidbg.android.jni.types import JObjectArray
        arr = JObjectArray(handle=0x1000, class_name="[Ljava/lang/String;", element_type="java/lang/String", length=5)
        # JObjectArray sets default element_type to Ljava/lang/Object;
        assert arr.length == 5


class TestJWeak:
    def test_creation(self):
        from pyunidbg.android.jni.types import JWeak
        weak = JWeak(handle=0x1000, target=0x2000)
        assert weak.handle == 0x1000
        assert weak.target == 0x2000


class TestJDirectBuffer:
    def test_creation(self):
        from pyunidbg.android.jni.types import JDirectBuffer
        buf = JDirectBuffer(handle=0x1000, class_name="java/nio/DirectByteBuffer", address=0x5000, capacity=1024)
        assert buf.handle == 0x1000
        assert buf.address == 0x5000
        assert buf.capacity == 1024


# ==================== JNIEnv Tests ====================

class TestJNIEnvCreation:
    def test_creation(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        assert env._emulator == mock_emulator
        assert env._ptr_size == 8

    def test_initial_state(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        assert env._pending_exception is None
        assert len(env._local_frames) >= 1
        assert isinstance(env._objects, dict)
        assert isinstance(env._classes, dict)

    def test_get_pointer(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        ptr = env.get_pointer()
        assert ptr > 0


class TestJNIEnvVersion:
    def test_get_version(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        from pyunidbg.android.jni.constants import JNI_VERSION_1_6
        env = JNIEnv(mock_emulator)
        version = env.GetVersion()
        assert version == JNI_VERSION_1_6


class TestJNIEnvClassOperations:
    def test_find_class(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        handle = env.FindClass("java/lang/String")
        assert handle > 0
        assert handle in env._objects

    def test_find_class_same_twice(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        h1 = env.FindClass("java/lang/Integer")
        h2 = env.FindClass("java/lang/Integer")
        assert h1 == h2

    def test_get_superclass(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        child = env.FindClass("java/lang/String")
        parent = env.GetSuperclass(child)
        # String's superclass is Object
        assert parent > 0

    def test_get_superclass_of_object(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj_class = env.FindClass("java/lang/Object")
        parent = env.GetSuperclass(obj_class)
        assert parent == 0

    def test_is_assignable_from_same(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        c = env.FindClass("java/lang/String")
        assert env.IsAssignableFrom(c, c) == True

    def test_is_assignable_from_object(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        c = env.FindClass("java/lang/String")
        obj = env.FindClass("java/lang/Object")
        assert env.IsAssignableFrom(c, obj) == True

    def test_define_class(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        handle = env.DefineClass("com/test/MyClass", 0, 0, 0)
        assert handle > 0


class TestJNIEnvExceptions:
    def test_throw(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        from pyunidbg.android.jni.constants import JNI_OK
        env = JNIEnv(mock_emulator)
        result = env.Throw(0x5000)
        assert result == JNI_OK
        assert env._pending_exception == 0x5000

    def test_throw_new(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        from pyunidbg.android.jni.constants import JNI_OK
        env = JNIEnv(mock_emulator)
        exc_class = env.FindClass("java/lang/RuntimeException")
        result = env.ThrowNew(exc_class, "test error")
        assert result == JNI_OK
        assert env._pending_exception is not None

    def test_exception_occurred(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        assert env.ExceptionOccurred() == 0
        
        env.Throw(0x1000)
        assert env.ExceptionOccurred() == 0x1000

    def test_exception_check(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        assert env.ExceptionCheck() == False
        
        env.Throw(0x1000)
        assert env.ExceptionCheck() == True

    def test_exception_clear(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        env.Throw(0x1000)
        assert env.ExceptionCheck() == True
        
        env.ExceptionClear()
        assert env.ExceptionCheck() == False

    def test_exception_describe(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        exc_class = env.FindClass("java/lang/Exception")
        env.ThrowNew(exc_class, "test message")
        # Should not raise
        env.ExceptionDescribe()

    def test_fatal_error(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        with pytest.raises(RuntimeError, match="FatalError"):
            env.FatalError("test fatal")


class TestJNIEnvReferences:
    def test_new_global_ref(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj = env.FindClass("java/lang/String")
        gref = env.NewGlobalRef(obj)
        assert gref == obj
        assert obj in env._global_refs

    def test_delete_global_ref(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj = env.FindClass("java/lang/String")
        env.NewGlobalRef(obj)
        assert obj in env._global_refs
        
        env.DeleteGlobalRef(obj)
        assert obj not in env._global_refs

    def test_delete_local_ref(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj = env.FindClass("java/lang/String")
        # obj is added to local frame
        env.DeleteLocalRef(obj)

    def test_new_local_ref(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj = env.FindClass("java/lang/String")
        lref = env.NewLocalRef(obj)
        assert lref == obj

    def test_is_same_object(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj1 = env.FindClass("java/lang/String")
        obj2 = env.FindClass("java/lang/String")
        assert env.IsSameObject(obj1, obj2) == True
        
        obj3 = env.FindClass("java/lang/Integer")
        assert env.IsSameObject(obj1, obj3) == False

    def test_push_pop_local_frame(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        from pyunidbg.android.jni.constants import JNI_OK
        env = JNIEnv(mock_emulator)
        
        initial_frames = len(env._local_frames)
        result = env.PushLocalFrame(10)
        assert result == JNI_OK
        assert len(env._local_frames) == initial_frames + 1
        
        env.PopLocalFrame(0)
        assert len(env._local_frames) == initial_frames

    def test_ensure_local_capacity(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        from pyunidbg.android.jni.constants import JNI_OK
        env = JNIEnv(mock_emulator)
        result = env.EnsureLocalCapacity(100)
        assert result == JNI_OK

    def test_new_weak_global_ref(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj = env.FindClass("java/lang/String")
        wref = env.NewWeakGlobalRef(obj)
        assert wref > 0
        assert wref in env._weak_refs

    def test_delete_weak_global_ref(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        obj = env.FindClass("java/lang/String")
        wref = env.NewWeakGlobalRef(obj)
        assert wref in env._weak_refs
        
        env.DeleteWeakGlobalRef(wref)
        assert wref not in env._weak_refs


class TestJNIEnvHandleAllocation:
    def test_alloc_handle(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        h1 = env._alloc_handle()
        h2 = env._alloc_handle()
        assert h1 != h2
        assert h2 > h1

    def test_alloc_method_id(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        m1 = env._alloc_method_id()
        m2 = env._alloc_method_id()
        assert m1 != m2
        assert m2 > m1

    def test_alloc_field_id(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        f1 = env._alloc_field_id()
        f2 = env._alloc_field_id()
        assert f1 != f2
        assert f2 > f1


class TestJNIEnvBuiltinClasses:
    def test_builtin_classes_initialized(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        
        builtin = ["java/lang/Object", "java/lang/Class", "java/lang/String"]
        for name in builtin:
            assert name in env._classes

    def test_get_or_create_class_existing(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        
        c1 = env._get_or_create_class("java/lang/Object")
        c2 = env._get_or_create_class("java/lang/Object")
        assert c1 is c2

    def test_get_or_create_class_new(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        
        c = env._get_or_create_class("com/test/NewClass")
        assert c.class_name == "com/test/NewClass"
        assert c.handle in env._objects


# ==================== Edge Cases ====================

class TestJNIEnvEdgeCases:
    def test_is_assignable_from_invalid(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        # Invalid handles
        assert env.IsAssignableFrom(0, 0) == False

    def test_get_superclass_invalid(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        result = env.GetSuperclass(0x9999)
        assert result == 0

    def test_new_global_ref_invalid(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        result = env.NewGlobalRef(0x9999)
        assert result == 0x9999
        assert 0x9999 not in env._global_refs

    def test_new_local_ref_invalid(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        result = env.NewLocalRef(0x9999)
        assert result == 0x9999

    def test_exception_describe_no_exception(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        # Should not raise
        env.ExceptionDescribe()

    def test_pop_local_frame_single_frame(self, mock_emulator):
        from pyunidbg.android.jni.env import JNIEnv
        env = JNIEnv(mock_emulator)
        # Only one frame, shouldn't crash
        initial = len(env._local_frames)
        env.PopLocalFrame(0)
        # Still have at least one frame
        assert len(env._local_frames) >= 1
