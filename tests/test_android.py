"""Tests for Android-specific functionality."""

import pytest
from unittest.mock import Mock, MagicMock
from dataclasses import dataclass, field
from typing import Dict, Any

from pyunidbg.android import AndroidEmulator
from pyunidbg.android.jni import JNI_VERSION_1_6

# JNI types
from pyunidbg.android.jni.types import (
    JObject, JString, JClass, JThrowable, JArray,
    JBooleanArray, JByteArray, JCharArray, JShortArray,
    JIntArray, JLongArray, JFloatArray, JDoubleArray, JObjectArray,
    JMethodID, JFieldID, JWeak, JDirectBuffer
)

# JNI constants
from pyunidbg.android.jni.constants import (
    JNI_VERSION_1_1, JNI_VERSION_1_2, JNI_VERSION_1_4, JNI_VERSION_1_6,
    JNI_VERSION_1_8, JNI_VERSION_9, JNI_VERSION_10,
    JNI_OK, JNI_ERR, JNI_EDETACHED, JNI_EVERSION, JNI_ENOMEM, JNI_EEXIST, JNI_EINVAL,
    JNI_FALSE, JNI_TRUE, JNI_COMMIT, JNI_ABORT,
    JNIInvalidRefType, JNILocalRefType, JNIGlobalRefType, JNIWeakGlobalRefType,
    JavaType, JNINativeMethod, JNIFunctionIndex
)

# JavaVM
from pyunidbg.android.jni.vm import JavaVM

# Anti-debug
from pyunidbg.android.antidebug.ptrace import PtraceRequest, PrctlOption, PtraceState
from pyunidbg.android.antidebug.bypass import BypassProfile, PROFILE_FULL, PROFILE_MINIMAL, PROFILE_FRIDA


# ==================== JNI Version Constants Tests ====================

class TestJNIVersionConstants:
    """Test JNI version constants."""
    
    def test_jni_version_1_1(self):
        """Test JNI 1.1 version value."""
        assert JNI_VERSION_1_1 == 0x00010001
        
    def test_jni_version_1_2(self):
        """Test JNI 1.2 version value."""
        assert JNI_VERSION_1_2 == 0x00010002
        
    def test_jni_version_1_4(self):
        """Test JNI 1.4 version value."""
        assert JNI_VERSION_1_4 == 0x00010004
        
    def test_jni_version_1_6(self):
        """Test JNI 1.6 version value."""
        assert JNI_VERSION_1_6 == 0x00010006
        
    def test_jni_version_1_8(self):
        """Test JNI 1.8 version value."""
        assert JNI_VERSION_1_8 == 0x00010008
        
    def test_jni_version_9(self):
        """Test JNI 9 version value."""
        assert JNI_VERSION_9 == 0x00090000
        
    def test_jni_version_10(self):
        """Test JNI 10 version value."""
        assert JNI_VERSION_10 == 0x000A0000


class TestJNIReturnValues:
    """Test JNI return value constants."""
    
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


class TestJNIBooleanAndModes:
    """Test JNI boolean and array mode constants."""
    
    def test_jni_false(self):
        """Test JNI_FALSE value."""
        assert JNI_FALSE == 0
        
    def test_jni_true(self):
        """Test JNI_TRUE value."""
        assert JNI_TRUE == 1
        
    def test_jni_commit(self):
        """Test JNI_COMMIT value."""
        assert JNI_COMMIT == 1
        
    def test_jni_abort(self):
        """Test JNI_ABORT value."""
        assert JNI_ABORT == 2


class TestJNIRefTypes:
    """Test JNI reference type constants."""
    
    def test_invalid_ref_type(self):
        """Test JNIInvalidRefType value."""
        assert JNIInvalidRefType == 0
        
    def test_local_ref_type(self):
        """Test JNILocalRefType value."""
        assert JNILocalRefType == 1
        
    def test_global_ref_type(self):
        """Test JNIGlobalRefType value."""
        assert JNIGlobalRefType == 2
        
    def test_weak_global_ref_type(self):
        """Test JNIWeakGlobalRefType value."""
        assert JNIWeakGlobalRefType == 3


class TestJavaType:
    """Test JavaType signature constants."""
    
    def test_boolean_type(self):
        """Test Boolean type signature."""
        assert JavaType.BOOLEAN == 'Z'
        
    def test_byte_type(self):
        """Test Byte type signature."""
        assert JavaType.BYTE == 'B'
        
    def test_char_type(self):
        """Test Char type signature."""
        assert JavaType.CHAR == 'C'
        
    def test_short_type(self):
        """Test Short type signature."""
        assert JavaType.SHORT == 'S'
        
    def test_int_type(self):
        """Test Int type signature."""
        assert JavaType.INT == 'I'
        
    def test_long_type(self):
        """Test Long type signature."""
        assert JavaType.LONG == 'J'
        
    def test_float_type(self):
        """Test Float type signature."""
        assert JavaType.FLOAT == 'F'
        
    def test_double_type(self):
        """Test Double type signature."""
        assert JavaType.DOUBLE == 'D'
        
    def test_void_type(self):
        """Test Void type signature."""
        assert JavaType.VOID == 'V'
        
    def test_object_type(self):
        """Test Object type prefix."""
        assert JavaType.OBJECT == 'L'
        
    def test_array_type(self):
        """Test Array type prefix."""
        assert JavaType.ARRAY == '['
        
    def test_string_signature(self):
        """Test String class signature."""
        assert JavaType.STRING == 'Ljava/lang/String;'
        
    def test_class_signature(self):
        """Test Class class signature."""
        assert JavaType.CLASS == 'Ljava/lang/Class;'


class TestJNIFunctionIndex:
    """Test JNI function indices."""
    
    def test_get_version_index(self):
        """Test GetVersion index."""
        assert JNIFunctionIndex.GET_VERSION == 4
        
    def test_find_class_index(self):
        """Test FindClass index."""
        assert JNIFunctionIndex.FIND_CLASS == 6
        
    def test_throw_index(self):
        """Test Throw index."""
        assert JNIFunctionIndex.THROW == 13
        
    def test_exception_clear_index(self):
        """Test ExceptionClear index."""
        assert JNIFunctionIndex.EXCEPTION_CLEAR == 17
        
    def test_push_local_frame_index(self):
        """Test PushLocalFrame index."""
        assert JNIFunctionIndex.PUSH_LOCAL_FRAME == 19
        
    def test_new_global_ref_index(self):
        """Test NewGlobalRef index."""
        assert JNIFunctionIndex.NEW_GLOBAL_REF == 21


class TestJNINativeMethod:
    """Test JNINativeMethod class."""
    
    def test_native_method_creation(self):
        """Test creating JNINativeMethod."""
        method = JNINativeMethod(
            name="nativeMethod",
            signature="(II)I",
            fn_ptr=0x100001000
        )
        
        assert method.name == "nativeMethod"
        assert method.signature == "(II)I"
        assert method.fn_ptr == 0x100001000


# ==================== JNI Types Tests ====================

class TestJObject:
    """Test JObject dataclass."""
    
    def test_jobject_creation(self):
        """Test creating JObject."""
        obj = JObject(
            handle=0x1000,
            class_name="java/lang/Object"
        )
        
        assert obj.handle == 0x1000
        assert obj.class_name == "java/lang/Object"
        assert obj.fields == {}
        
    def test_jobject_with_fields(self):
        """Test JObject with fields."""
        obj = JObject(
            handle=0x1001,
            class_name="com/example/MyClass",
            fields={"value": 42, "name": "test"}
        )
        
        assert obj.fields["value"] == 42
        assert obj.fields["name"] == "test"
        
    def test_jobject_hash(self):
        """Test JObject hash is based on handle."""
        obj1 = JObject(handle=0x1000, class_name="java/lang/Object")
        obj2 = JObject(handle=0x1000, class_name="java/lang/String")
        
        assert hash(obj1) == hash(obj2)
        
    def test_jobject_equality(self):
        """Test JObject equality."""
        obj1 = JObject(handle=0x1000, class_name="java/lang/Object")
        obj2 = JObject(handle=0x1000, class_name="java/lang/Object")
        obj3 = JObject(handle=0x1001, class_name="java/lang/Object")
        
        assert obj1 == obj2
        assert obj1 != obj3


class TestJString:
    """Test JString dataclass."""
    
    def test_jstring_creation(self):
        """Test creating JString."""
        jstr = JString(
            handle=0x2000,
            class_name="java/lang/String",
            value="Hello, World!"
        )
        
        assert jstr.handle == 0x2000
        assert jstr.value == "Hello, World!"
        
    def test_jstring_auto_classname(self):
        """Test JString sets class_name automatically."""
        jstr = JString(handle=0x2001, class_name="", value="test")
        jstr.__post_init__()
        
        assert jstr.class_name == "java/lang/String"
        
    def test_jstring_length(self):
        """Test JString length method."""
        jstr = JString(handle=0x2002, class_name="java/lang/String", value="Hello")
        
        assert jstr.length() == 5
        
    def test_jstring_utf_length(self):
        """Test JString UTF length method."""
        jstr = JString(handle=0x2003, class_name="java/lang/String", value="héllo")
        
        # 'é' takes 2 bytes in UTF-8
        assert jstr.utf_length() == 6


class TestJClass:
    """Test JClass dataclass."""
    
    def test_jclass_creation(self):
        """Test creating JClass."""
        jclass = JClass(
            handle=0x3000,
            class_name="java/lang/Class"
        )
        
        assert jclass.handle == 0x3000
        assert jclass.methods == {}
        assert jclass.static_fields == {}
        
    def test_jclass_with_methods(self):
        """Test JClass with methods."""
        jclass = JClass(
            handle=0x3001,
            class_name="java/lang/String",
            methods={"length()I": 0x100, "charAt(I)C": 0x101}
        )
        
        assert "length()I" in jclass.methods
        assert jclass.methods["length()I"] == 0x100
        
    def test_jclass_with_superclass(self):
        """Test JClass with superclass."""
        jclass = JClass(
            handle=0x3002,
            class_name="java/lang/String",
            superclass="java/lang/Object"
        )
        
        assert jclass.superclass == "java/lang/Object"


class TestJThrowable:
    """Test JThrowable dataclass."""
    
    def test_jthrowable_creation(self):
        """Test creating JThrowable."""
        exc = JThrowable(
            handle=0x4000,
            class_name="java/lang/Exception",
            message="Test exception"
        )
        
        assert exc.handle == 0x4000
        assert exc.message == "Test exception"
        
    def test_jthrowable_with_cause(self):
        """Test JThrowable with cause."""
        cause = JThrowable(
            handle=0x4001,
            class_name="java/lang/NullPointerException",
            message="null"
        )
        
        exc = JThrowable(
            handle=0x4002,
            class_name="java/lang/Exception",
            message="Wrapper",
            cause=cause.handle
        )
        
        assert exc.cause == 0x4001


class TestJArray:
    """Test JArray dataclass."""
    
    def test_jarray_creation(self):
        """Test creating JArray."""
        arr = JArray(
            handle=0x5000,
            class_name="[I",
            length=10,
            element_type="I"
        )
        
        assert arr.handle == 0x5000
        assert arr.length == 10
        assert arr.element_type == "I"
        
    def test_jarray_data(self):
        """Test JArray data access."""
        arr = JArray(
            handle=0x5001,
            class_name="[B",
            length=5,
            element_type="B"
        )
        
        arr.set_data(b"\x01\x02\x03\x04\x05")
        assert arr.get_data() == b"\x01\x02\x03\x04\x05"


class TestJPrimitiveArrays:
    """Test primitive array types."""
    
    def test_boolean_array(self):
        """Test JBooleanArray."""
        arr = JBooleanArray(
            handle=0x6000,
            class_name="[Z",
            length=5,
            element_type="Z"
        )
        
        assert arr.element_type == "Z"
        
    def test_byte_array(self):
        """Test JByteArray."""
        arr = JByteArray(
            handle=0x6001,
            class_name="[B",
            length=10,
            element_type="B"
        )
        
        assert arr.element_type == "B"
        
    def test_int_array(self):
        """Test JIntArray."""
        arr = JIntArray(
            handle=0x6002,
            class_name="[I",
            length=5,
            element_type="I"
        )
        
        assert arr.element_type == "I"
        
    def test_long_array(self):
        """Test JLongArray."""
        arr = JLongArray(
            handle=0x6003,
            class_name="[J",
            length=5,
            element_type="J"
        )
        
        assert arr.element_type == "J"


class TestJMethodIDAndJFieldID:
    """Test JMethodID and JFieldID."""
    
    def test_method_id_creation(self):
        """Test creating JMethodID."""
        method = JMethodID(
            id=0x2000,
            class_name="java/lang/String",
            name="length",
            signature="()I",
            is_static=False
        )
        
        assert method.id == 0x2000
        assert method.name == "length"
        assert method.is_static == False
        
    def test_field_id_creation(self):
        """Test creating JFieldID."""
        field = JFieldID(
            id=0x3000,
            class_name="java/lang/String",
            name="value",
            signature="[C",
            is_static=False
        )
        
        assert field.id == 0x3000
        assert field.name == "value"


# ==================== Anti-debug Tests ====================

class TestPtraceRequest:
    """Test PtraceRequest enum."""
    
    def test_ptrace_traceme(self):
        """Test PTRACE_TRACEME value."""
        assert PtraceRequest.PTRACE_TRACEME == 0
        
    def test_ptrace_peektext(self):
        """Test PTRACE_PEEKTEXT value."""
        assert PtraceRequest.PTRACE_PEEKTEXT == 1
        
    def test_ptrace_attach(self):
        """Test PTRACE_ATTACH value."""
        assert PtraceRequest.PTRACE_ATTACH == 16
        
    def test_ptrace_detach(self):
        """Test PTRACE_DETACH value."""
        assert PtraceRequest.PTRACE_DETACH == 17
        
    def test_ptrace_syscall(self):
        """Test PTRACE_SYSCALL value."""
        assert PtraceRequest.PTRACE_SYSCALL == 24
        
    def test_ptrace_seize(self):
        """Test PTRACE_SEIZE value."""
        assert PtraceRequest.PTRACE_SEIZE == 0x4206


class TestPrctlOption:
    """Test PrctlOption enum."""
    
    def test_pr_set_pdeathsig(self):
        """Test PR_SET_PDEATHSIG value."""
        assert PrctlOption.PR_SET_PDEATHSIG == 1
        
    def test_pr_get_dumpable(self):
        """Test PR_GET_DUMPABLE value."""
        assert PrctlOption.PR_GET_DUMPABLE == 3
        
    def test_pr_set_dumpable(self):
        """Test PR_SET_DUMPABLE value."""
        assert PrctlOption.PR_SET_DUMPABLE == 4
        
    def test_pr_set_name(self):
        """Test PR_SET_NAME value."""
        assert PrctlOption.PR_SET_NAME == 15
        
    def test_pr_get_name(self):
        """Test PR_GET_NAME value."""
        assert PrctlOption.PR_GET_NAME == 16
        
    def test_pr_set_seccomp(self):
        """Test PR_SET_SECCOMP value."""
        assert PrctlOption.PR_SET_SECCOMP == 22
        
    def test_pr_set_ptracer(self):
        """Test PR_SET_PTRACER value."""
        assert PrctlOption.PR_SET_PTRACER == 0x59616d61  # "Yama"


class TestPtraceState:
    """Test PtraceState dataclass."""
    
    def test_ptrace_state_creation(self):
        """Test creating PtraceState."""
        state = PtraceState()
        
        assert hasattr(state, 'fake_traced')
        assert hasattr(state, 'tracer_pid')
        assert state.tracer_pid == 0
        assert state.dumpable == 1


class TestBypassProfile:
    """Test BypassProfile dataclass."""
    
    def test_bypass_profile_creation(self):
        """Test creating BypassProfile."""
        profile = BypassProfile(
            name="test",
            timing=True,
            ptrace=True,
            proc=False,
            signals=False,
            java=False
        )
        
        assert profile.name == "test"
        assert profile.timing == True
        assert profile.ptrace == True
        assert profile.proc == False
        
    def test_bypass_profile_defaults(self):
        """Test BypassProfile default values."""
        profile = BypassProfile(name="default")
        
        assert profile.timing == True
        assert profile.ptrace == True
        assert profile.proc == True
        assert profile.signals == True
        assert profile.java == True
        assert profile.time_acceleration == 1.0
        assert profile.time_frozen == False


class TestPresetProfiles:
    """Test preset bypass profiles."""
    
    def test_profile_full(self):
        """Test PROFILE_FULL."""
        assert PROFILE_FULL.name == "full"
        assert PROFILE_FULL.timing == True
        assert PROFILE_FULL.ptrace == True
        assert PROFILE_FULL.proc == True
        assert PROFILE_FULL.signals == True
        assert PROFILE_FULL.java == True
        
    def test_profile_minimal(self):
        """Test PROFILE_MINIMAL."""
        assert PROFILE_MINIMAL.name == "minimal"
        assert PROFILE_MINIMAL.timing == True
        assert PROFILE_MINIMAL.ptrace == True
        assert PROFILE_MINIMAL.proc == False
        assert PROFILE_MINIMAL.signals == False
        assert PROFILE_MINIMAL.java == False
        
    def test_profile_frida(self):
        """Test PROFILE_FRIDA."""
        assert PROFILE_FRIDA.name == "frida"
        assert 'frida' in PROFILE_FRIDA.extra_hidden_libraries
        assert 27042 in PROFILE_FRIDA.extra_hidden_ports


# ==================== Android Emulator Tests ====================

class TestAndroidEmulator:
    """Test AndroidEmulator class."""
    
    def test_create_android_emulator(self):
        """Test creating an Android emulator."""
        emu = AndroidEmulator(arch="arm64", api_level=29)
        
        assert emu.arch.value == "arm64"
        assert emu.api_level == 29
    
    def test_android_emulator_string_arch(self):
        """Test creating with string architecture."""
        emu = AndroidEmulator(arch="arm")
        assert emu.arch.value == "arm"
        
        emu = AndroidEmulator(arch="arm64")
        assert emu.arch.value == "arm64"
    
    def test_jni_env(self):
        """Test JNI environment."""
        emu = AndroidEmulator()
        
        env_ptr = emu.jni.get_pointer()
        assert env_ptr > 0
    
    def test_java_vm(self):
        """Test JavaVM."""
        emu = AndroidEmulator()
        
        vm_ptr = emu.java_vm.get_pointer()
        assert vm_ptr > 0
        
        result, env = emu.java_vm.get_env()
        assert result == 0  # JNI_OK
        assert env == emu.jni.get_pointer()
    
    def test_virtual_filesystem(self):
        """Test virtual filesystem."""
        emu = AndroidEmulator()
        
        content = b"Test file content"
        emu.add_virtual_file("/test/file.txt", content)
        
        result = emu.get_virtual_file("/test/file.txt")
        assert result == content
    
    def test_list_libraries(self):
        """Test listing loaded libraries."""
        emu = AndroidEmulator()
        
        libs = emu.list_libraries()
        assert isinstance(libs, list)


class TestJNIEnv:
    """Test JNIEnv functionality."""
    
    def test_get_version(self):
        """Test GetVersion."""
        emu = AndroidEmulator()
        version = emu.jni.get_version()
        assert version == JNI_VERSION_1_6
    
    def test_new_string_utf(self):
        """Test NewStringUTF."""
        emu = AndroidEmulator()
        
        test_string = "Hello, JNI!"
        jstr = emu.jni.new_string_utf(test_string)
        
        assert jstr > 0
    
    def test_get_string_utf(self):
        """Test GetStringUTFChars."""
        emu = AndroidEmulator()
        
        test_string = "Test String"
        jstr = emu.jni.new_string_utf(test_string)
        result = emu.jni.get_string_utf(jstr)
        
        assert result == test_string
    
    def test_find_class(self):
        """Test FindClass."""
        emu = AndroidEmulator()
        
        clazz = emu.jni.find_class("java/lang/String")
        assert clazz > 0
        
        # Same class should return same handle
        clazz2 = emu.jni.find_class("java/lang/String")
        assert clazz == clazz2
    
    def test_get_method_id(self):
        """Test GetMethodID."""
        emu = AndroidEmulator()
        
        clazz = emu.jni.find_class("java/lang/String")
        method_id = emu.jni.get_method_id(clazz, "length", "()I")
        
        assert method_id > 0
    
    def test_local_refs(self):
        """Test local reference management."""
        emu = AndroidEmulator()
        
        emu.jni.push_local_frame(10)
        
        jstr = emu.jni.new_string_utf("Test")
        assert jstr > 0
        
        result = emu.jni.pop_local_frame(jstr)
        assert result == jstr
    
    def test_global_refs(self):
        """Test global reference management."""
        emu = AndroidEmulator()
        
        jstr = emu.jni.new_string_utf("Test")
        global_ref = emu.jni.new_global_ref(jstr)
        
        assert global_ref == jstr
        
        emu.jni.delete_global_ref(global_ref)


class TestSyscallHandler:
    """Test syscall handling."""
    
    def test_syscall_handler_exists(self):
        """Test that syscall handler is initialized."""
        emu = AndroidEmulator()
        assert emu.syscall is not None
    
    def test_virtual_files_in_syscall(self):
        """Test virtual filesystem through syscall handler."""
        emu = AndroidEmulator()
        
        # Add a virtual file
        emu.syscall.add_virtual_file("/test/file", b"content")
        
        # Should be accessible through syscall
        content = emu.syscall._vfs.get("/test/file")
        assert content == b"content"
    
    def test_default_virtual_files(self):
        """Test default virtual files."""
        emu = AndroidEmulator()
        
        # Should have some default files
        assert "/proc/self/cmdline" in emu.syscall._vfs
        assert "/system/build.prop" in emu.syscall._vfs


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
