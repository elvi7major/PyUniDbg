"""
Extended tests for pyunidbg.android.jni.env module.
Tests all JNI methods to achieve comprehensive coverage.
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
    
    # Mock memory with proper methods
    mock_memory = MagicMock()
    mock_memory.allocate = MagicMock(side_effect=lambda size, **kwargs: 0x100000 + size)
    mock_memory.alloc_string = MagicMock(side_effect=lambda s: 0x200000 + len(s))
    mock_memory.map = MagicMock()
    mock_memory.write_ptr = MagicMock()
    mock_memory.write = MagicMock()
    mock_memory.write_u8 = MagicMock()
    mock_memory.write_u16 = MagicMock()
    mock_memory.write_u32 = MagicMock()
    mock_memory.read = MagicMock(return_value=b'\x00' * 32)
    
    emulator.memory = mock_memory
    return emulator


@pytest.fixture
def jni_env(mock_emulator):
    """Create JNIEnv instance."""
    from pyunidbg.android.jni.env import JNIEnv
    return JNIEnv(mock_emulator)


# ==================== Call Method Tests ====================

class TestCallMethodVariants:
    """Tests for all Call*Method variants."""
    
    def test_call_object_method(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "testMethod", "()Ljava/lang/Object;")
        
        result = jni_env.CallObjectMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_object_method_v(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "testMethod", "()Ljava/lang/Object;")
        
        result = jni_env.CallObjectMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_object_method_a(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "testMethod", "()Ljava/lang/Object;")
        
        result = jni_env.CallObjectMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_boolean_method(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getBool", "()Z")
        
        result = jni_env.CallBooleanMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_boolean_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getBool", "()Z")
        result = jni_env.CallBooleanMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_boolean_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getBool", "()Z")
        result = jni_env.CallBooleanMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_byte_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getByte", "()B")
        result = jni_env.CallByteMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_byte_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getByte", "()B")
        result = jni_env.CallByteMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_byte_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getByte", "()B")
        result = jni_env.CallByteMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_char_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getChar", "()C")
        result = jni_env.CallCharMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_char_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getChar", "()C")
        result = jni_env.CallCharMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_char_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getChar", "()C")
        result = jni_env.CallCharMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_short_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getShort", "()S")
        result = jni_env.CallShortMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_short_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getShort", "()S")
        result = jni_env.CallShortMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_short_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getShort", "()S")
        result = jni_env.CallShortMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_int_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getInt", "()I")
        result = jni_env.CallIntMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_int_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getInt", "()I")
        result = jni_env.CallIntMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_int_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getInt", "()I")
        result = jni_env.CallIntMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_long_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getLong", "()J")
        result = jni_env.CallLongMethod(0x1000, method_id)
        assert result == 0
    
    def test_call_long_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getLong", "()J")
        result = jni_env.CallLongMethodV(0x1000, method_id, ())
        assert result == 0
    
    def test_call_long_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getLong", "()J")
        result = jni_env.CallLongMethodA(0x1000, method_id, ())
        assert result == 0
    
    def test_call_float_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getFloat", "()F")
        result = jni_env.CallFloatMethod(0x1000, method_id)
        assert result == 0.0
    
    def test_call_float_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getFloat", "()F")
        result = jni_env.CallFloatMethodV(0x1000, method_id, ())
        assert result == 0.0
    
    def test_call_float_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getFloat", "()F")
        result = jni_env.CallFloatMethodA(0x1000, method_id, ())
        assert result == 0.0
    
    def test_call_double_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getDouble", "()D")
        result = jni_env.CallDoubleMethod(0x1000, method_id)
        assert result == 0.0
    
    def test_call_double_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getDouble", "()D")
        result = jni_env.CallDoubleMethodV(0x1000, method_id, ())
        assert result == 0.0
    
    def test_call_double_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getDouble", "()D")
        result = jni_env.CallDoubleMethodA(0x1000, method_id, ())
        assert result == 0.0
    
    def test_call_void_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "doVoid", "()V")
        result = jni_env.CallVoidMethod(0x1000, method_id)
        assert result is None
    
    def test_call_void_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "doVoid", "()V")
        result = jni_env.CallVoidMethodV(0x1000, method_id, ())
        assert result is None
    
    def test_call_void_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "doVoid", "()V")
        result = jni_env.CallVoidMethodA(0x1000, method_id, ())
        assert result is None


class TestCallNonvirtualMethodVariants:
    """Tests for CallNonvirtual*Method variants."""
    
    def test_call_nonvirtual_object_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "testMethod", "()Ljava/lang/Object;")
        result = jni_env.CallNonvirtualObjectMethod(0x1000, clazz_handle, method_id)
        assert result == 0
    
    def test_call_nonvirtual_object_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "testMethod", "()Ljava/lang/Object;")
        result = jni_env.CallNonvirtualObjectMethodV(0x1000, clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_nonvirtual_object_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "testMethod", "()Ljava/lang/Object;")
        result = jni_env.CallNonvirtualObjectMethodA(0x1000, clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_nonvirtual_boolean_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getBool", "()Z")
        result = jni_env.CallNonvirtualBooleanMethod(0x1000, clazz_handle, method_id)
        assert result == 0
    
    def test_call_nonvirtual_boolean_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getBool", "()Z")
        result = jni_env.CallNonvirtualBooleanMethodV(0x1000, clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_nonvirtual_boolean_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getBool", "()Z")
        result = jni_env.CallNonvirtualBooleanMethodA(0x1000, clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_nonvirtual_byte_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getByte", "()B")
        result = jni_env.CallNonvirtualByteMethod(0x1000, clazz_handle, method_id)
        assert result == 0
    
    def test_call_nonvirtual_int_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getInt", "()I")
        result = jni_env.CallNonvirtualIntMethod(0x1000, clazz_handle, method_id)
        assert result == 0
    
    def test_call_nonvirtual_long_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "getLong", "()J")
        result = jni_env.CallNonvirtualLongMethod(0x1000, clazz_handle, method_id)
        assert result == 0
    
    def test_call_nonvirtual_void_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz_handle, "doVoid", "()V")
        result = jni_env.CallNonvirtualVoidMethod(0x1000, clazz_handle, method_id)
        assert result is None


class TestCallStaticMethodVariants:
    """Tests for CallStatic*Method variants."""
    
    def test_call_static_object_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticTest", "()Ljava/lang/Object;")
        result = jni_env.CallStaticObjectMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_object_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticTest", "()Ljava/lang/Object;")
        result = jni_env.CallStaticObjectMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_object_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticTest", "()Ljava/lang/Object;")
        result = jni_env.CallStaticObjectMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_boolean_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticBool", "()Z")
        result = jni_env.CallStaticBooleanMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_boolean_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticBool", "()Z")
        result = jni_env.CallStaticBooleanMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_boolean_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticBool", "()Z")
        result = jni_env.CallStaticBooleanMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_byte_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticByte", "()B")
        result = jni_env.CallStaticByteMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_byte_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticByte", "()B")
        result = jni_env.CallStaticByteMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_byte_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticByte", "()B")
        result = jni_env.CallStaticByteMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_char_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticChar", "()C")
        result = jni_env.CallStaticCharMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_char_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticChar", "()C")
        result = jni_env.CallStaticCharMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_char_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticChar", "()C")
        result = jni_env.CallStaticCharMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_short_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticShort", "()S")
        result = jni_env.CallStaticShortMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_short_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticShort", "()S")
        result = jni_env.CallStaticShortMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_short_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticShort", "()S")
        result = jni_env.CallStaticShortMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_int_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticInt", "()I")
        result = jni_env.CallStaticIntMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_int_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticInt", "()I")
        result = jni_env.CallStaticIntMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_int_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticInt", "()I")
        result = jni_env.CallStaticIntMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_long_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticLong", "()J")
        result = jni_env.CallStaticLongMethod(clazz_handle, method_id)
        assert result == 0
    
    def test_call_static_long_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticLong", "()J")
        result = jni_env.CallStaticLongMethodV(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_long_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticLong", "()J")
        result = jni_env.CallStaticLongMethodA(clazz_handle, method_id, ())
        assert result == 0
    
    def test_call_static_float_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticFloat", "()F")
        result = jni_env.CallStaticFloatMethod(clazz_handle, method_id)
        assert result == 0.0
    
    def test_call_static_float_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticFloat", "()F")
        result = jni_env.CallStaticFloatMethodV(clazz_handle, method_id, ())
        assert result == 0.0
    
    def test_call_static_float_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticFloat", "()F")
        result = jni_env.CallStaticFloatMethodA(clazz_handle, method_id, ())
        assert result == 0.0
    
    def test_call_static_double_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticDouble", "()D")
        result = jni_env.CallStaticDoubleMethod(clazz_handle, method_id)
        assert result == 0.0
    
    def test_call_static_double_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticDouble", "()D")
        result = jni_env.CallStaticDoubleMethodV(clazz_handle, method_id, ())
        assert result == 0.0
    
    def test_call_static_double_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticDouble", "()D")
        result = jni_env.CallStaticDoubleMethodA(clazz_handle, method_id, ())
        assert result == 0.0
    
    def test_call_static_void_method(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticVoid", "()V")
        result = jni_env.CallStaticVoidMethod(clazz_handle, method_id)
        assert result is None
    
    def test_call_static_void_method_v(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticVoid", "()V")
        result = jni_env.CallStaticVoidMethodV(clazz_handle, method_id, ())
        assert result is None
    
    def test_call_static_void_method_a(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        method_id = jni_env.GetStaticMethodID(clazz_handle, "staticVoid", "()V")
        result = jni_env.CallStaticVoidMethodA(clazz_handle, method_id, ())
        assert result is None


# ==================== Field Tests ====================

class TestInstanceFieldOperations:
    """Tests for instance field operations."""
    
    def test_get_field_id(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "myField", "I")
        assert field_id > 0
    
    def test_get_field_id_reuses_same(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        field_id1 = jni_env.GetFieldID(clazz_handle, "myField", "I")
        field_id2 = jni_env.GetFieldID(clazz_handle, "myField", "I")
        assert field_id1 == field_id2
    
    def test_get_field_id_invalid_class(self, jni_env):
        field_id = jni_env.GetFieldID(0x9999, "myField", "I")
        assert field_id == 0
    
    def test_get_object_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"ref": 0x2000})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "ref", "Ljava/lang/Object;")
        
        result = jni_env.GetObjectField(0x1000, field_id)
        assert result == 0x2000
    
    def test_get_boolean_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"flag": 1})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "flag", "Z")
        
        result = jni_env.GetBooleanField(0x1000, field_id)
        assert result == True
    
    def test_get_byte_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"b": 42})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "b", "B")
        
        result = jni_env.GetByteField(0x1000, field_id)
        assert result == 42
    
    def test_get_char_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"c": 65})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "c", "C")
        
        result = jni_env.GetCharField(0x1000, field_id)
        assert result == 65
    
    def test_get_short_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"s": 1234})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "s", "S")
        
        result = jni_env.GetShortField(0x1000, field_id)
        assert result == 1234
    
    def test_get_int_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"i": 12345})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "i", "I")
        
        result = jni_env.GetIntField(0x1000, field_id)
        assert result == 12345
    
    def test_get_long_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"l": 123456789})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "l", "J")
        
        result = jni_env.GetLongField(0x1000, field_id)
        assert result == 123456789
    
    def test_get_float_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"f": 3.14})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "f", "F")
        
        result = jni_env.GetFloatField(0x1000, field_id)
        assert result == 3.14
    
    def test_get_double_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={"d": 3.14159})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "d", "D")
        
        result = jni_env.GetDoubleField(0x1000, field_id)
        assert result == 3.14159
    
    def test_set_object_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "ref", "Ljava/lang/Object;")
        
        jni_env.SetObjectField(0x1000, field_id, 0x3000)
        assert obj.fields["ref"] == 0x3000
    
    def test_set_boolean_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "flag", "Z")
        
        jni_env.SetBooleanField(0x1000, field_id, True)
        assert obj.fields["flag"] == 1
    
    def test_set_byte_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "b", "B")
        
        jni_env.SetByteField(0x1000, field_id, 255)
        assert obj.fields["b"] == 255
    
    def test_set_char_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "c", "C")
        
        jni_env.SetCharField(0x1000, field_id, 65)
        assert obj.fields["c"] == 65
    
    def test_set_short_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "s", "S")
        
        jni_env.SetShortField(0x1000, field_id, 1234)
        assert obj.fields["s"] == 1234
    
    def test_set_int_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "i", "I")
        
        jni_env.SetIntField(0x1000, field_id, 12345)
        assert obj.fields["i"] == 12345
    
    def test_set_long_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "l", "J")
        
        jni_env.SetLongField(0x1000, field_id, 123456789)
        assert obj.fields["l"] == 123456789
    
    def test_set_float_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "f", "F")
        
        jni_env.SetFloatField(0x1000, field_id, 3.14)
        assert obj.fields["f"] == 3.14
    
    def test_set_double_field(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class", fields={})
        jni_env._objects[0x1000] = obj
        
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetFieldID(clazz_handle, "d", "D")
        
        jni_env.SetDoubleField(0x1000, field_id, 3.14159)
        assert obj.fields["d"] == 3.14159


class TestStaticFieldOperations:
    """Tests for static field operations."""
    
    def test_get_static_field_id(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        field_id = jni_env.GetStaticFieldID(clazz_handle, "staticField", "I")
        assert field_id > 0
    
    def test_get_static_field_id_reuses_same(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        field_id1 = jni_env.GetStaticFieldID(clazz_handle, "staticField", "I")
        field_id2 = jni_env.GetStaticFieldID(clazz_handle, "staticField", "I")
        assert field_id1 == field_id2
    
    def test_get_static_field_id_invalid_class(self, jni_env):
        field_id = jni_env.GetStaticFieldID(0x9999, "staticField", "I")
        assert field_id == 0
    
    def test_get_static_object_field(self, jni_env):
        from pyunidbg.android.jni.types import JClass
        clazz_handle = jni_env.FindClass("test/Class")
        jclass = jni_env._objects.get(clazz_handle)
        jclass.static_fields["sref"] = 0x4000
        
        field_id = jni_env.GetStaticFieldID(clazz_handle, "sref", "Ljava/lang/Object;")
        result = jni_env.GetStaticObjectField(clazz_handle, field_id)
        assert result == 0x4000
    
    def test_get_static_int_field(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        jclass = jni_env._objects.get(clazz_handle)
        jclass.static_fields["count"] = 42
        
        field_id = jni_env.GetStaticFieldID(clazz_handle, "count", "I")
        result = jni_env.GetStaticIntField(clazz_handle, field_id)
        assert result == 42
    
    def test_set_static_object_field(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        jclass = jni_env._objects.get(clazz_handle)
        
        field_id = jni_env.GetStaticFieldID(clazz_handle, "sref", "Ljava/lang/Object;")
        jni_env.SetStaticObjectField(clazz_handle, field_id, 0x5000)
        
        assert jclass.static_fields["sref"] == 0x5000
    
    def test_set_static_int_field(self, jni_env):
        clazz_handle = jni_env.FindClass("test/Class")
        jclass = jni_env._objects.get(clazz_handle)
        
        field_id = jni_env.GetStaticFieldID(clazz_handle, "count", "I")
        jni_env.SetStaticIntField(clazz_handle, field_id, 99)
        
        assert jclass.static_fields["count"] == 99


# ==================== String Tests ====================

class TestStringOperations:
    """Tests for string operations."""
    
    def test_new_string_utf(self, jni_env):
        handle = jni_env.NewStringUTF("hello")
        assert handle > 0
    
    def test_get_string_utf_length(self, jni_env):
        handle = jni_env.NewStringUTF("hello")
        length = jni_env.GetStringUTFLength(handle)
        assert length == 5
    
    def test_get_string_utf_chars(self, jni_env):
        handle = jni_env.NewStringUTF("hello")
        ptr = jni_env.GetStringUTFChars(handle, 0)
        assert ptr > 0
    
    def test_release_string_utf_chars(self, jni_env):
        handle = jni_env.NewStringUTF("hello")
        ptr = jni_env.GetStringUTFChars(handle, 0)
        # Should not raise
        jni_env.ReleaseStringUTFChars(handle, ptr)
    
    def test_new_string_from_memory(self, jni_env):
        # NewString takes unicodeChars pointer and length
        handle = jni_env.NewString(0x1000, 5)
        assert handle > 0
    
    def test_get_string_length_from_jstring(self, jni_env):
        from pyunidbg.android.jni.types import JString
        jstr = JString(handle=0x1000, class_name="java/lang/String", value="hello")
        jni_env._objects[0x1000] = jstr
        length = jni_env.GetStringLength(0x1000)
        assert length == 5


# ==================== Array Tests ====================

class TestArrayOperations:
    """Tests for array operations using JNI types with proper initialization."""
    
    def test_get_array_length_object_array(self, jni_env):
        from pyunidbg.android.jni.types import JObjectArray
        arr = JObjectArray(handle=0x1000, class_name="[Ljava/lang/Object;", length=10, component_class="java/lang/Object")
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        length = jni_env.GetArrayLength(0x1000)
        assert length == 10
    
    def test_get_object_array_element_direct(self, jni_env):
        from pyunidbg.android.jni.types import JObjectArray
        arr = JObjectArray(handle=0x1000, class_name="[Ljava/lang/Object;", length=10, 
                          component_class="java/lang/Object", elements=[0x2000] * 10)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        result = jni_env.GetObjectArrayElement(0x1000, 0)
        assert result == 0x2000
    
    def test_set_object_array_element_direct(self, jni_env):
        from pyunidbg.android.jni.types import JObjectArray
        arr = JObjectArray(handle=0x1000, class_name="[Ljava/lang/Object;", length=10, 
                          component_class="java/lang/Object")
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        jni_env.SetObjectArrayElement(0x1000, 0, 0x3000)
        result = jni_env.GetObjectArrayElement(0x1000, 0)
        assert result == 0x3000
    
    def test_get_boolean_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JBooleanArray
        arr = JBooleanArray(handle=0x1000, class_name="[Z", length=8)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetBooleanArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_byte_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JByteArray
        arr = JByteArray(handle=0x1000, class_name="[B", length=16)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetByteArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_char_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JCharArray
        arr = JCharArray(handle=0x1000, class_name="[C", length=32)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetCharArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_short_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JShortArray
        arr = JShortArray(handle=0x1000, class_name="[S", length=64)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetShortArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_int_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JIntArray
        arr = JIntArray(handle=0x1000, class_name="[I", length=128)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetIntArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_long_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JLongArray
        arr = JLongArray(handle=0x1000, class_name="[J", length=256)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetLongArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_float_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JFloatArray
        arr = JFloatArray(handle=0x1000, class_name="[F", length=512)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetFloatArrayElements(0x1000, 0)
        assert ptr > 0
    
    def test_get_double_array_elements_direct(self, jni_env):
        from pyunidbg.android.jni.types import JDoubleArray
        arr = JDoubleArray(handle=0x1000, class_name="[D", length=1024)
        jni_env._objects[0x1000] = arr
        jni_env._arrays[0x1000] = arr
        
        ptr = jni_env.GetDoubleArrayElements(0x1000, 0)
        assert ptr > 0


# ==================== Reference Tests ====================

class TestReferenceOperations:
    """Tests for reference operations."""
    
    def test_new_global_ref(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        ref = jni_env.NewGlobalRef(0x1000)
        assert ref > 0
        assert ref in jni_env._global_refs
    
    def test_delete_global_ref(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        ref = jni_env.NewGlobalRef(0x1000)
        jni_env.DeleteGlobalRef(ref)
        assert ref not in jni_env._global_refs
    
    def test_new_local_ref(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        ref = jni_env.NewLocalRef(0x1000)
        assert ref == 0x1000
    
    def test_delete_local_ref(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        jni_env._add_local_ref(0x1000)
        
        jni_env.DeleteLocalRef(0x1000)
        # Ref should be removed from current frame
        assert 0x1000 not in jni_env._local_frames[-1]
    
    def test_new_weak_global_ref(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        ref = jni_env.NewWeakGlobalRef(0x1000)
        assert ref > 0
    
    def test_delete_weak_global_ref(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        ref = jni_env.NewWeakGlobalRef(0x1000)
        jni_env.DeleteWeakGlobalRef(ref)
    
    def test_push_local_frame(self, jni_env):
        initial_frames = len(jni_env._local_frames)
        result = jni_env.PushLocalFrame(16)
        from pyunidbg.android.jni.constants import JNI_OK
        assert result == JNI_OK
        assert len(jni_env._local_frames) == initial_frames + 1
    
    def test_pop_local_frame(self, jni_env):
        jni_env.PushLocalFrame(16)
        initial_frames = len(jni_env._local_frames)
        result = jni_env.PopLocalFrame(0)
        assert len(jni_env._local_frames) == initial_frames - 1
    
    def test_is_same_object_true(self, jni_env):
        assert jni_env.IsSameObject(0x1000, 0x1000) == True
    
    def test_is_same_object_false(self, jni_env):
        assert jni_env.IsSameObject(0x1000, 0x2000) == False
    
    def test_ensure_local_capacity(self, jni_env):
        from pyunidbg.android.jni.constants import JNI_OK
        result = jni_env.EnsureLocalCapacity(32)
        assert result == JNI_OK


# ==================== Exception Tests ====================

class TestExceptionOperations:
    """Tests for exception operations."""
    
    def test_throw(self, jni_env):
        from pyunidbg.android.jni.types import JThrowable
        exc = JThrowable(handle=0x1000, class_name="java/lang/Exception", message="test")
        jni_env._objects[0x1000] = exc
        
        from pyunidbg.android.jni.constants import JNI_OK
        result = jni_env.Throw(0x1000)
        assert result == JNI_OK
        assert jni_env._pending_exception == 0x1000
    
    def test_throw_new(self, jni_env):
        clazz = jni_env.FindClass("java/lang/RuntimeException")
        
        from pyunidbg.android.jni.constants import JNI_OK
        result = jni_env.ThrowNew(clazz, "Test error message")
        assert result == JNI_OK
        assert jni_env._pending_exception is not None
    
    def test_exception_occurred_none(self, jni_env):
        assert jni_env.ExceptionOccurred() == 0
    
    def test_exception_occurred_pending(self, jni_env):
        clazz = jni_env.FindClass("java/lang/Exception")
        jni_env.ThrowNew(clazz, "test")
        assert jni_env.ExceptionOccurred() != 0
    
    def test_exception_describe(self, jni_env):
        clazz = jni_env.FindClass("java/lang/Exception")
        jni_env.ThrowNew(clazz, "test")
        # Should not raise
        jni_env.ExceptionDescribe()
    
    def test_exception_clear(self, jni_env):
        clazz = jni_env.FindClass("java/lang/Exception")
        jni_env.ThrowNew(clazz, "test")
        jni_env.ExceptionClear()
        assert jni_env._pending_exception is None
    
    def test_exception_check_false(self, jni_env):
        assert jni_env.ExceptionCheck() == False
    
    def test_exception_check_true(self, jni_env):
        clazz = jni_env.FindClass("java/lang/Exception")
        jni_env.ThrowNew(clazz, "test")
        assert jni_env.ExceptionCheck() == True
    
    def test_fatal_error(self, jni_env):
        with pytest.raises(RuntimeError, match="JNI FatalError"):
            jni_env.FatalError("Critical error")


# ==================== Class/Object Tests ====================

class TestClassObjectOperations:
    """Tests for class and object operations."""
    
    def test_define_class(self, jni_env):
        handle = jni_env.DefineClass("custom/Class", 0, 0, 0)
        assert handle > 0
    
    def test_get_superclass(self, jni_env):
        clazz = jni_env.FindClass("test/Child")
        superclass = jni_env.GetSuperclass(clazz)
        # Should return java/lang/Object as default superclass
        assert superclass > 0
    
    def test_get_superclass_of_object(self, jni_env):
        clazz = jni_env.FindClass("java/lang/Object")
        superclass = jni_env.GetSuperclass(clazz)
        # Object has no superclass
        assert superclass == 0
    
    def test_is_assignable_from_same(self, jni_env):
        clazz1 = jni_env.FindClass("test/Class")
        clazz2 = jni_env.FindClass("test/Class")
        assert jni_env.IsAssignableFrom(clazz1, clazz2) == True
    
    def test_is_assignable_from_object(self, jni_env):
        clazz1 = jni_env.FindClass("test/Class")
        clazz2 = jni_env.FindClass("java/lang/Object")
        assert jni_env.IsAssignableFrom(clazz1, clazz2) == True
    
    def test_alloc_object(self, jni_env):
        clazz = jni_env.FindClass("test/Class")
        obj = jni_env.AllocObject(clazz)
        assert obj > 0
    
    def test_new_object(self, jni_env):
        clazz = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz, "<init>", "()V")
        obj = jni_env.NewObject(clazz, method_id)
        assert obj > 0
    
    def test_new_object_v(self, jni_env):
        clazz = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz, "<init>", "()V")
        obj = jni_env.NewObjectV(clazz, method_id, ())
        assert obj > 0
    
    def test_new_object_a(self, jni_env):
        clazz = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz, "<init>", "()V")
        obj = jni_env.NewObjectA(clazz, method_id, ())
        assert obj > 0
    
    def test_get_object_class(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        obj = JObject(handle=0x1000, class_name="test/MyClass")
        jni_env._objects[0x1000] = obj
        
        clazz = jni_env.GetObjectClass(0x1000)
        assert clazz > 0
    
    def test_is_instance_of_true(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        clazz_handle = jni_env.FindClass("test/Class")
        
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        assert jni_env.IsInstanceOf(0x1000, clazz_handle) == True
    
    def test_is_instance_of_false(self, jni_env):
        from pyunidbg.android.jni.types import JObject
        clazz_handle = jni_env.FindClass("other/Class")
        
        obj = JObject(handle=0x1000, class_name="test/Class")
        jni_env._objects[0x1000] = obj
        
        assert jni_env.IsInstanceOf(0x1000, clazz_handle) == False


# ==================== Method Handler Tests ====================

class TestMethodHandlers:
    """Tests for custom method handlers."""
    
    def test_register_method_handler(self, jni_env):
        clazz = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz, "testMethod", "()I")
        
        def handler(obj, *args):
            return 42
        
        jni_env._method_handlers[method_id] = handler
        
        result = jni_env.CallIntMethod(0x1000, method_id)
        assert result == 42
    
    def test_method_handler_with_args(self, jni_env):
        clazz = jni_env.FindClass("test/Class")
        method_id = jni_env.GetMethodID(clazz, "add", "(II)I")
        
        def handler(obj, a, b):
            return a + b
        
        jni_env._method_handlers[method_id] = handler
        
        result = jni_env.CallIntMethod(0x1000, method_id, 10, 20)
        assert result == 30


# ==================== Version Tests ====================

class TestVersionOperations:
    """Tests for version operations."""
    
    def test_get_version(self, jni_env):
        from pyunidbg.android.jni.constants import JNI_VERSION_1_6
        version = jni_env.GetVersion()
        assert version == JNI_VERSION_1_6
    
    def test_get_pointer(self, jni_env):
        ptr = jni_env.get_pointer()
        assert ptr > 0
