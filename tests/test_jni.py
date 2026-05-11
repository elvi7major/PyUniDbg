"""
Tests for pyunidbg/android/jni - JNI (Java Native Interface) implementation.
"""

import pytest
from unittest.mock import Mock, MagicMock

from pyunidbg.android.jni import (
    # Constants
    JNI_VERSION_1_1,
    JNI_VERSION_1_2,
    JNI_VERSION_1_4,
    JNI_VERSION_1_6,
    JNI_VERSION_1_8,
    JNI_VERSION_9,
    JNI_VERSION_10,
    JNI_OK,
    JNI_ERR,
    JNI_EDETACHED,
    JNI_EVERSION,
    JNI_ENOMEM,
    JNI_EEXIST,
    JNI_EINVAL,
    JNI_FALSE,
    JNI_TRUE,
    JNI_COMMIT,
    JNI_ABORT,
    # Types
    JObject,
    JString,
    JClass,
    JArray,
    JBooleanArray,
    JByteArray,
    JCharArray,
    JShortArray,
    JIntArray,
    JLongArray,
    JFloatArray,
    JDoubleArray,
    JObjectArray,
    JThrowable,
    JWeak,
)

from pyunidbg.android.jni.constants import JavaType, JNINativeMethod, JNIFunctionIndex


# ============================================================================
# Tests for JNI Version Constants
# ============================================================================

class TestJNIVersionConstants:
    """Tests for JNI version constants."""
    
    def test_jni_version_1_1(self):
        """Test JNI_VERSION_1_1."""
        assert JNI_VERSION_1_1 == 0x00010001
    
    def test_jni_version_1_2(self):
        """Test JNI_VERSION_1_2."""
        assert JNI_VERSION_1_2 == 0x00010002
    
    def test_jni_version_1_4(self):
        """Test JNI_VERSION_1_4."""
        assert JNI_VERSION_1_4 == 0x00010004
    
    def test_jni_version_1_6(self):
        """Test JNI_VERSION_1_6."""
        assert JNI_VERSION_1_6 == 0x00010006
    
    def test_jni_version_1_8(self):
        """Test JNI_VERSION_1_8."""
        assert JNI_VERSION_1_8 == 0x00010008
    
    def test_jni_version_9(self):
        """Test JNI_VERSION_9."""
        assert JNI_VERSION_9 == 0x00090000
    
    def test_jni_version_10(self):
        """Test JNI_VERSION_10."""
        assert JNI_VERSION_10 == 0x000A0000


class TestJNIReturnValues:
    """Tests for JNI return value constants."""
    
    def test_jni_ok(self):
        """Test JNI_OK."""
        assert JNI_OK == 0
    
    def test_jni_err(self):
        """Test JNI_ERR."""
        assert JNI_ERR == -1
    
    def test_jni_edetached(self):
        """Test JNI_EDETACHED."""
        assert JNI_EDETACHED == -2
    
    def test_jni_eversion(self):
        """Test JNI_EVERSION."""
        assert JNI_EVERSION == -3
    
    def test_jni_enomem(self):
        """Test JNI_ENOMEM."""
        assert JNI_ENOMEM == -4
    
    def test_jni_eexist(self):
        """Test JNI_EEXIST."""
        assert JNI_EEXIST == -5
    
    def test_jni_einval(self):
        """Test JNI_EINVAL."""
        assert JNI_EINVAL == -6


class TestJNIBooleanConstants:
    """Tests for JNI boolean constants."""
    
    def test_jni_false(self):
        """Test JNI_FALSE."""
        assert JNI_FALSE == 0
    
    def test_jni_true(self):
        """Test JNI_TRUE."""
        assert JNI_TRUE == 1


class TestJNIReleaseModeConstants:
    """Tests for JNI release mode constants."""
    
    def test_jni_commit(self):
        """Test JNI_COMMIT."""
        assert JNI_COMMIT == 1
    
    def test_jni_abort(self):
        """Test JNI_ABORT."""
        assert JNI_ABORT == 2


# ============================================================================
# Tests for JavaType Constants
# ============================================================================

class TestJavaType:
    """Tests for JavaType constants."""
    
    def test_boolean_type(self):
        """Test BOOLEAN type signature."""
        assert JavaType.BOOLEAN == 'Z'
    
    def test_byte_type(self):
        """Test BYTE type signature."""
        assert JavaType.BYTE == 'B'
    
    def test_char_type(self):
        """Test CHAR type signature."""
        assert JavaType.CHAR == 'C'
    
    def test_short_type(self):
        """Test SHORT type signature."""
        assert JavaType.SHORT == 'S'
    
    def test_int_type(self):
        """Test INT type signature."""
        assert JavaType.INT == 'I'
    
    def test_long_type(self):
        """Test LONG type signature."""
        assert JavaType.LONG == 'J'
    
    def test_float_type(self):
        """Test FLOAT type signature."""
        assert JavaType.FLOAT == 'F'
    
    def test_double_type(self):
        """Test DOUBLE type signature."""
        assert JavaType.DOUBLE == 'D'
    
    def test_void_type(self):
        """Test VOID type signature."""
        assert JavaType.VOID == 'V'
    
    def test_object_type(self):
        """Test OBJECT type prefix."""
        assert JavaType.OBJECT == 'L'
    
    def test_array_type(self):
        """Test ARRAY type prefix."""
        assert JavaType.ARRAY == '['
    
    def test_string_signature(self):
        """Test STRING class signature."""
        assert JavaType.STRING == 'Ljava/lang/String;'
    
    def test_class_signature(self):
        """Test CLASS class signature."""
        assert JavaType.CLASS == 'Ljava/lang/Class;'
    
    def test_object_class_signature(self):
        """Test OBJECT_CLASS signature."""
        assert JavaType.OBJECT_CLASS == 'Ljava/lang/Object;'


# ============================================================================
# Tests for JNINativeMethod
# ============================================================================

class TestJNINativeMethod:
    """Tests for JNINativeMethod class."""
    
    def test_native_method_creation(self):
        """Test creating JNINativeMethod."""
        method = JNINativeMethod("nativeFunc", "(I)V", 0x1000)
        assert method.name == "nativeFunc"
        assert method.signature == "(I)V"
        assert method.fn_ptr == 0x1000
    
    def test_native_method_complex_signature(self):
        """Test JNINativeMethod with complex signature."""
        method = JNINativeMethod(
            "process",
            "(Ljava/lang/String;[BZ)Ljava/lang/Object;",
            0x2000
        )
        assert method.name == "process"
        assert method.signature == "(Ljava/lang/String;[BZ)Ljava/lang/Object;"


# ============================================================================
# Tests for JNIFunctionIndex
# ============================================================================

class TestJNIFunctionIndex:
    """Tests for JNIFunctionIndex constants."""
    
    def test_reserved_slots(self):
        """Test reserved slot indices."""
        assert JNIFunctionIndex.RESERVED_0 == 0
        assert JNIFunctionIndex.RESERVED_1 == 1
        assert JNIFunctionIndex.RESERVED_2 == 2
        assert JNIFunctionIndex.RESERVED_3 == 3
    
    def test_get_version(self):
        """Test GetVersion index."""
        assert JNIFunctionIndex.GET_VERSION == 4
    
    def test_find_class(self):
        """Test FindClass index."""
        assert JNIFunctionIndex.FIND_CLASS == 6
    
    def test_get_superclass(self):
        """Test GetSuperclass index."""
        assert JNIFunctionIndex.GET_SUPERCLASS == 10


# ============================================================================
# Tests for JObject
# ============================================================================

class TestJObject:
    """Tests for JObject dataclass."""
    
    def test_jobject_creation(self):
        """Test creating JObject."""
        obj = JObject(handle=0x1000, class_name="java/lang/Object")
        assert obj.handle == 0x1000
        assert obj.class_name == "java/lang/Object"
    
    def test_jobject_default_fields(self):
        """Test JObject default fields."""
        obj = JObject(handle=0x1000, class_name="TestClass")
        assert isinstance(obj.fields, dict)
        assert len(obj.fields) == 0
    
    def test_jobject_with_fields(self):
        """Test JObject with fields."""
        obj = JObject(
            handle=0x1000,
            class_name="TestClass",
            fields={"name": "test", "value": 42}
        )
        assert obj.fields["name"] == "test"
        assert obj.fields["value"] == 42
    
    def test_jobject_hash(self):
        """Test JObject hash is based on handle."""
        obj1 = JObject(handle=0x1000, class_name="A")
        obj2 = JObject(handle=0x1000, class_name="B")
        obj3 = JObject(handle=0x2000, class_name="A")
        
        assert hash(obj1) == hash(obj2)
        assert hash(obj1) != hash(obj3)
    
    def test_jobject_equality(self):
        """Test JObject equality based on handle."""
        obj1 = JObject(handle=0x1000, class_name="A")
        obj2 = JObject(handle=0x1000, class_name="B")
        obj3 = JObject(handle=0x2000, class_name="A")
        
        assert obj1 == obj2
        assert obj1 != obj3
    
    def test_jobject_not_equal_to_other_types(self):
        """Test JObject not equal to non-JObject."""
        obj = JObject(handle=0x1000, class_name="A")
        assert obj != 0x1000
        assert obj != "test"


# ============================================================================
# Tests for JString
# ============================================================================

class TestJString:
    """Tests for JString dataclass."""
    
    def test_jstring_creation(self):
        """Test creating JString."""
        jstr = JString(handle=0x1000, class_name="", value="Hello")
        assert jstr.handle == 0x1000
        assert jstr.value == "Hello"
    
    def test_jstring_class_name_set_in_post_init(self):
        """Test JString class_name is set to java/lang/String."""
        jstr = JString(handle=0x1000, class_name="")
        assert jstr.class_name == "java/lang/String"
    
    def test_jstring_default_value(self):
        """Test JString default value is empty string."""
        jstr = JString(handle=0x1000, class_name="")
        assert jstr.value == ""
    
    def test_jstring_is_jobject(self):
        """Test JString is a subclass of JObject."""
        jstr = JString(handle=0x1000, class_name="")
        assert isinstance(jstr, JObject)
    
    def test_jstring_length(self):
        """Test JString length method."""
        jstr = JString(handle=0x1000, class_name="", value="Hello")
        assert jstr.length() == 5
    
    def test_jstring_utf_length(self):
        """Test JString utf_length method."""
        jstr = JString(handle=0x1000, class_name="", value="Hello")
        assert jstr.utf_length() == 5
    
    def test_jstring_utf_length_unicode(self):
        """Test JString utf_length with unicode."""
        # "日本" is 2 chars but 6 UTF-8 bytes
        jstr = JString(handle=0x1000, class_name="", value="日本")
        assert jstr.length() == 2
        assert jstr.utf_length() == 6


# ============================================================================
# Tests for JClass
# ============================================================================

class TestJClass:
    """Tests for JClass dataclass."""
    
    def test_jclass_creation(self):
        """Test creating JClass."""
        jclass = JClass(handle=0x1000, class_name="java/lang/Object")
        assert jclass.handle == 0x1000
        assert jclass.class_name == "java/lang/Object"
    
    def test_jclass_default_methods(self):
        """Test JClass default methods dict."""
        jclass = JClass(handle=0x1000, class_name="TestClass")
        assert isinstance(jclass.methods, dict)
        assert len(jclass.methods) == 0
    
    def test_jclass_default_static_methods(self):
        """Test JClass default static_methods dict."""
        jclass = JClass(handle=0x1000, class_name="TestClass")
        assert isinstance(jclass.static_methods, dict)
        assert len(jclass.static_methods) == 0
    
    def test_jclass_with_methods(self):
        """Test JClass with methods."""
        jclass = JClass(
            handle=0x1000,
            class_name="TestClass",
            methods={"init()V": 0x2000, "getValue()I": 0x2001}
        )
        assert jclass.methods["init()V"] == 0x2000
        assert jclass.methods["getValue()I"] == 0x2001
    
    def test_jclass_is_jobject(self):
        """Test JClass is a subclass of JObject."""
        jclass = JClass(handle=0x1000, class_name="TestClass")
        assert isinstance(jclass, JObject)
    
    def test_jclass_superclass(self):
        """Test JClass with superclass."""
        jclass = JClass(
            handle=0x1000,
            class_name="MyClass",
            superclass="java/lang/Object"
        )
        assert jclass.superclass == "java/lang/Object"
    
    def test_jclass_interfaces(self):
        """Test JClass with interfaces."""
        jclass = JClass(
            handle=0x1000,
            class_name="MyClass",
            interfaces=["java/io/Serializable", "java/lang/Comparable"]
        )
        assert len(jclass.interfaces) == 2
        assert "java/io/Serializable" in jclass.interfaces
    
    def test_jclass_native_methods(self):
        """Test JClass native_methods dict."""
        jclass = JClass(
            handle=0x1000,
            class_name="MyClass",
            native_methods={"nativeFunc(I)V": 0x3000}
        )
        assert jclass.native_methods["nativeFunc(I)V"] == 0x3000


# ============================================================================
# Tests for JThrowable
# ============================================================================

class TestJThrowable:
    """Tests for JThrowable dataclass."""
    
    def test_jthrowable_creation(self):
        """Test creating JThrowable."""
        exc = JThrowable(
            handle=0x1000,
            class_name="java/lang/Exception",
            message="Test error"
        )
        assert exc.handle == 0x1000
        assert exc.message == "Test error"
    
    def test_jthrowable_default_class_name(self):
        """Test JThrowable default class_name."""
        exc = JThrowable(handle=0x1000, class_name="")
        assert exc.class_name == "java/lang/Throwable"
    
    def test_jthrowable_is_jobject(self):
        """Test JThrowable is subclass of JObject."""
        exc = JThrowable(handle=0x1000, class_name="")
        assert isinstance(exc, JObject)
    
    def test_jthrowable_with_cause(self):
        """Test JThrowable with cause."""
        exc = JThrowable(
            handle=0x1000,
            class_name="",
            message="Outer",
            cause=0x900
        )
        assert exc.cause == 0x900
    
    def test_jthrowable_with_stack_trace(self):
        """Test JThrowable with stack trace."""
        exc = JThrowable(
            handle=0x1000,
            class_name="",
            message="Error",
            stack_trace=["at Method1", "at Method2"]
        )
        assert len(exc.stack_trace) == 2


# ============================================================================
# Tests for JArray Base Class
# ============================================================================

class TestJArray:
    """Tests for JArray base class."""
    
    def test_jarray_creation(self):
        """Test creating JArray."""
        arr = JArray(handle=0x1000, class_name="", length=10, element_type="I")
        assert arr.handle == 0x1000
        assert arr.length == 10
        assert arr.element_type == "I"
    
    def test_jarray_default_class_name(self):
        """Test JArray sets class_name from element_type."""
        arr = JArray(handle=0x1000, class_name="", length=5, element_type="B")
        assert arr.class_name == "[B"
    
    def test_jarray_is_jobject(self):
        """Test JArray is subclass of JObject."""
        arr = JArray(handle=0x1000, class_name="", length=5)
        assert isinstance(arr, JObject)
    
    def test_jarray_get_data(self):
        """Test JArray get_data method."""
        arr = JArray(handle=0x1000, class_name="", length=5, _data=b"\x01\x02\x03")
        assert arr.get_data() == b"\x01\x02\x03"
    
    def test_jarray_set_data(self):
        """Test JArray set_data method."""
        arr = JArray(handle=0x1000, class_name="", length=5)
        arr.set_data(b"\x04\x05\x06")
        assert arr.get_data() == b"\x04\x05\x06"


# ============================================================================
# Tests for JBooleanArray
# ============================================================================

class TestJBooleanArray:
    """Tests for JBooleanArray."""
    
    def test_boolean_array_creation(self):
        """Test creating JBooleanArray."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=5)
        assert arr.length == 5
        assert arr.element_type == "Z"
        assert arr.class_name == "[Z"
    
    def test_boolean_array_default_data(self):
        """Test JBooleanArray initializes with zeros."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=3)
        assert arr.get_data() == b"\x00\x00\x00"
    
    def test_boolean_array_get(self):
        """Test JBooleanArray get method."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=3, _data=b"\x00\x01\x00")
        assert arr.get(0) is False
        assert arr.get(1) is True
        assert arr.get(2) is False
    
    def test_boolean_array_get_out_of_bounds(self):
        """Test JBooleanArray get raises IndexError."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=2)
        with pytest.raises(IndexError):
            arr.get(5)
    
    def test_boolean_array_set(self):
        """Test JBooleanArray set method."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=3)
        arr.set(0, True)
        arr.set(2, True)
        assert arr.get(0) is True
        assert arr.get(1) is False
        assert arr.get(2) is True
    
    def test_boolean_array_set_out_of_bounds(self):
        """Test JBooleanArray set raises IndexError."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=2)
        with pytest.raises(IndexError):
            arr.set(5, True)
    
    def test_boolean_array_to_list(self):
        """Test JBooleanArray to_list method."""
        arr = JBooleanArray(handle=0x1000, class_name="", length=3, _data=b"\x01\x00\x01")
        result = arr.to_list()
        assert result == [True, False, True]


# ============================================================================
# Tests for JByteArray
# ============================================================================

class TestJByteArray:
    """Tests for JByteArray."""
    
    def test_byte_array_creation(self):
        """Test creating JByteArray."""
        arr = JByteArray(handle=0x1000, class_name="", length=5)
        assert arr.length == 5
        assert arr.element_type == "B"
        assert arr.class_name == "[B"
    
    def test_byte_array_get(self):
        """Test JByteArray get method (signed)."""
        arr = JByteArray(handle=0x1000, class_name="", length=3, _data=b"\x7f\x80\xff")
        assert arr.get(0) == 127   # 0x7f = 127 (positive)
        assert arr.get(1) == -128  # 0x80 = -128 (signed)
        assert arr.get(2) == -1    # 0xff = -1 (signed)
    
    def test_byte_array_set(self):
        """Test JByteArray set method."""
        arr = JByteArray(handle=0x1000, class_name="", length=2)
        arr.set(0, 42)
        arr.set(1, -10)
        assert arr.get(0) == 42
        assert arr.get(1) == -10


# ============================================================================
# Tests for JWeak
# ============================================================================

class TestJWeak:
    """Tests for JWeak type."""
    
    def test_jweak_creation(self):
        """Test creating JWeak."""
        weak = JWeak(handle=0x1000, target=0x2000)
        assert weak.handle == 0x1000
        assert weak.target == 0x2000
        assert weak.is_valid is True
    
    def test_jweak_get_valid(self):
        """Test JWeak get() when valid."""
        weak = JWeak(handle=0x1000, target=0x2000, is_valid=True)
        assert weak.get() == 0x2000
    
    def test_jweak_get_invalid(self):
        """Test JWeak get() returns 0 when invalid."""
        weak = JWeak(handle=0x1000, target=0x2000, is_valid=False)
        assert weak.get() == 0
    
    def test_jweak_clear(self):
        """Test JWeak clear() method."""
        weak = JWeak(handle=0x1000, target=0x2000, is_valid=True)
        weak.clear()
        assert weak.is_valid is False
        assert weak.target == 0
        assert weak.get() == 0


# ============================================================================
# Tests for Array Type Exports
# ============================================================================

class TestArrayTypeExports:
    """Tests for exported array types."""
    
    def test_char_array_exported(self):
        """Test JCharArray is exported."""
        arr = JCharArray(handle=0x1000, class_name="", length=5)
        assert arr.element_type == "C"
    
    def test_short_array_exported(self):
        """Test JShortArray is exported."""
        arr = JShortArray(handle=0x1000, class_name="", length=5)
        assert arr.element_type == "S"
    
    def test_int_array_exported(self):
        """Test JIntArray is exported."""
        arr = JIntArray(handle=0x1000, class_name="", length=5)
        assert arr.element_type == "I"
    
    def test_long_array_exported(self):
        """Test JLongArray is exported."""
        arr = JLongArray(handle=0x1000, class_name="", length=5)
        assert arr.element_type == "J"
    
    def test_float_array_exported(self):
        """Test JFloatArray is exported."""
        arr = JFloatArray(handle=0x1000, class_name="", length=5)
        assert arr.element_type == "F"
    
    def test_double_array_exported(self):
        """Test JDoubleArray is exported."""
        arr = JDoubleArray(handle=0x1000, class_name="", length=5)
        assert arr.element_type == "D"
    
    def test_object_array_exported(self):
        """Test JObjectArray is exported."""
        arr = JObjectArray(handle=0x1000, class_name="", length=5)
        assert arr.length == 5
