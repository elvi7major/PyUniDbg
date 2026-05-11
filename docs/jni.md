# JNI Reference

This document covers the complete JNI layer in PyUniDbg: the `JNIEnv` object, `JavaVM`, Java type system, reference management, and how to register custom Java class implementations.

---

## Table of Contents

1. [Overview](#overview)
2. [JNIEnv](#jnienv)
3. [Class Operations](#class-operations)
4. [Object Operations](#object-operations)
5. [Method IDs and Invocation](#method-ids-and-invocation)
6. [Field IDs and Access](#field-ids-and-access)
7. [String Operations](#string-operations)
8. [Array Operations](#array-operations)
9. [Exception Handling](#exception-handling)
10. [Reference Management](#reference-management)
11. [Direct Buffers](#direct-buffers)
12. [Native Method Registration](#native-method-registration)
13. [JavaVM](#javavm)
14. [JNI Type System](#jni-type-system)
15. [Intercepting Java Method Calls](#intercepting-java-method-calls)
16. [Built-in Java Classes](#built-in-java-classes)

---

## Overview

When an Android native library calls back into the Java layer it does so through the `JNIEnv*` pointer that is passed as its first argument. PyUniDbg provides a full in-memory `JNINativeInterface` function table, so native code can call any of the ~230 JNI functions without modification.

```
Native code
  │
  │  calls env->FindClass("com/example/Foo")
  ▼
JNINativeInterface table   (in emulated memory at ~0x90010000)
  │
  │  trampoline at offset FindClass*8
  ▼
PyUniDbg JNI hook dispatcher
  │
  ▼
JNIEnv.FindClass("com/example/Foo")  ← Python implementation
```

Access `JNIEnv` via:

```python
env = emu.jni          # on AndroidEmulator
env = emu._jni_env     # same object
```

---

## JNIEnv

```python
from pyunidbg.android.jni import JNIEnv
```

The `JNIEnv` Python object is the authoritative store of all Java objects, classes, strings, arrays, method IDs, and field IDs. All values are integer handles — they are valid only within the same emulator session.

### Pointer access

```python
env_ptr = env.get_pointer()   # int — address of JNIEnv* in emulated memory
```

Pass `env_ptr` as `args[0]` when calling JNI functions directly:

```python
result = emu.call(func_addr, args=[env.get_pointer(), 0, ...])
```

---

## Class Operations

### `FindClass(name) → jclass`

Find or create a class by its JNI descriptor (slash-separated).

```python
clazz = env.FindClass("java/lang/String")
clazz = env.FindClass("com/example/MyClass")
```

### `GetSuperclass(clazz) → jclass`

```python
super_cls = env.GetSuperclass(clazz)
```

### `IsAssignableFrom(clazz1, clazz2) → bool`

```python
if env.IsAssignableFrom(child_cls, parent_cls):
    print("child extends parent")
```

### `GetObjectClass(obj) → jclass`

```python
cls = env.GetObjectClass(some_object)
```

### `IsInstanceOf(obj, clazz) → bool`

```python
if env.IsInstanceOf(obj, string_class):
    print("obj is a String")
```

### Registering a custom class

If native code calls `FindClass("com/example/MyClass")`, PyUniDbg creates a stub class automatically. To control what methods and fields it exposes, register it before loading the library:

```python
env.register_class(
    "com/example/MyClass",
    methods={
        "getToken": "(Ljava/lang/String;)Ljava/lang/String;",
        "getVersion": "()I",
    },
    fields={
        "TAG": "Ljava/lang/String;",
        "DEBUG": "Z",
    },
    superclass="java/lang/Object",
)
```

---

## Object Operations

### `AllocObject(clazz) → jobject`

Allocate an object without calling a constructor.

```python
obj = env.AllocObject(clazz)
```

### `NewObject(clazz, methodID, *args) → jobject`

Allocate and construct.

```python
string_cls = env.FindClass("java/lang/String")
init_mid   = env.GetMethodID(string_cls, "<init>", "([B)V")
byte_arr   = env.NewByteArray(5)
obj        = env.NewObject(string_cls, init_mid, byte_arr)
```

### `IsSameObject(obj1, obj2) → bool`

```python
if env.IsSameObject(a, b):
    print("same object")
```

---

## Method IDs and Invocation

### Getting method IDs

```python
# Instance method
mid = env.GetMethodID(clazz, "methodName", "(I)Ljava/lang/String;")

# Static method
mid = env.GetStaticMethodID(clazz, "staticMethod", "()V")
```

Method IDs are integers that are stable within a session. They are created lazily on first access.

### Calling instance methods

| Method | Return type |
|--------|-------------|
| `CallObjectMethod(obj, mid, *args)` | `jobject` |
| `CallBooleanMethod(obj, mid, *args)` | `bool` |
| `CallByteMethod(obj, mid, *args)` | `int` (byte) |
| `CallCharMethod(obj, mid, *args)` | `int` (char) |
| `CallShortMethod(obj, mid, *args)` | `int` |
| `CallIntMethod(obj, mid, *args)` | `int` |
| `CallLongMethod(obj, mid, *args)` | `int` |
| `CallFloatMethod(obj, mid, *args)` | `float` |
| `CallDoubleMethod(obj, mid, *args)` | `float` |
| `CallVoidMethod(obj, mid, *args)` | `None` |

```python
result = env.CallObjectMethod(obj, mid, arg0, arg1)
n = env.CallIntMethod(obj, mid)
```

### Calling static methods

```python
result = env.CallStaticObjectMethod(clazz, mid, arg0)
n      = env.CallStaticIntMethod(clazz, mid)
env.CallStaticVoidMethod(clazz, mid)
```

### Setting method return values

When native code calls a Java method through JNI, PyUniDbg's default handler returns `0` / `null`. To return a meaningful value, register a handler:

```python
# Register a handler for MyClass.getVersion()
mid = env.GetStaticMethodID(cls, "getVersion", "()I")
env.register_method_handler(mid, lambda *args: 42)
```

---

## Field IDs and Access

### Getting field IDs

```python
fid  = env.GetFieldID(clazz, "name", "Ljava/lang/String;")
sfid = env.GetStaticFieldID(clazz, "TAG", "Ljava/lang/String;")
```

### Reading instance fields

| Method | Type |
|--------|------|
| `GetObjectField(obj, fid)` | `jobject` |
| `GetBooleanField(obj, fid)` | `int` |
| `GetByteField(obj, fid)` | `int` |
| `GetIntField(obj, fid)` | `int` |
| `GetLongField(obj, fid)` | `int` |
| `GetFloatField(obj, fid)` | `float` |
| `GetDoubleField(obj, fid)` | `float` |

### Writing instance fields

```python
env.SetIntField(obj, fid, 99)
env.SetObjectField(obj, fid, new_string)
```

### Static fields

```python
val = env.GetStaticObjectField(clazz, sfid)
env.SetStaticIntField(clazz, sfid, 1)
```

---

## String Operations

### Creating strings

```python
# From Python str (UTF-8)
jstr = env.NewStringUTF("Hello World")

# The handle is an integer — pass it as a JNI argument
result = emu.call(func_addr, args=[env.get_pointer(), 0, jstr])
```

### Reading strings

```python
# Get Python str from a jstring handle
value = env.get_string_utf(jstr)            # convenience method
value = env.GetStringUTFChars(jstr, 0)     # returns pointer to UTF-8 in memory
length = env.GetStringUTFLength(jstr)       # byte length
chars  = env.GetStringLength(jstr)          # char count (UTF-16)
```

`get_string_utf(handle)` is a PyUniDbg helper that returns the Python string directly.

### `get_string_value(handle) → str | None`

Tries to interpret a JNI handle as a string; returns `None` if it is not a string.

```python
s = env.get_string_value(result)
if s:
    print(s)
```

---

## Array Operations

### Creating arrays

```python
byte_arr   = env.NewByteArray(16)
int_arr    = env.NewIntArray(4)
obj_arr    = env.NewObjectArray(3, string_cls, 0)
bool_arr   = env.NewBooleanArray(8)
```

### Reading / writing byte arrays

```python
# Set contents
env.SetByteArrayRegion(byte_arr, 0, len(data), data_ptr)

# Get raw bytes
ptr = env.GetByteArrayElements(byte_arr, 0)
data = emu.memory.read(ptr, env.GetArrayLength(byte_arr))

# Get region directly
buf = emu.memory.allocate(16)
env.GetByteArrayRegion(byte_arr, 0, 16, buf)
raw = emu.memory.read(buf, 16)
```

### Object arrays

```python
elem = env.GetObjectArrayElement(obj_arr, 0)
env.SetObjectArrayElement(obj_arr, 1, some_obj)
```

### Array length

```python
n = env.GetArrayLength(arr)
```

### Supported array types

`Boolean`, `Byte`, `Char`, `Short`, `Int`, `Long`, `Float`, `Double`, `Object`

Each has `New*Array`, `Get*ArrayElements`, `Release*ArrayElements`, `Get*ArrayRegion`, `Set*ArrayRegion`.

---

## Exception Handling

```python
# Check if an exception is pending
ex = env.ExceptionOccurred()   # returns jthrowable or 0

if ex:
    env.ExceptionDescribe()    # prints to log
    env.ExceptionClear()       # clear the pending exception

# Throw an exception
env.ThrowNew(
    env.FindClass("java/lang/IllegalArgumentException"),
    "bad argument",
)

# Check pending (boolean shortcut)
if env.ExceptionCheck():
    env.ExceptionClear()
```

---

## Reference Management

JNI distinguishes three reference types:

| Type | Scope | Created by |
|------|-------|-----------|
| Local | Current JNI frame | Most `New*`, `Find*`, `Get*` calls |
| Global | Permanent until deleted | `NewGlobalRef` |
| Weak global | Permanent but can be GC'd | `NewWeakGlobalRef` |

```python
# Promote local to global (survives across calls)
gref = env.NewGlobalRef(local_ref)

# Release when done
env.DeleteGlobalRef(gref)

# Weak references
wref = env.NewWeakGlobalRef(local_ref)
env.DeleteWeakGlobalRef(wref)

# Manually release a local reference
env.DeleteLocalRef(local_ref)

# Push/pop local reference frames
env.PushLocalFrame(16)
# ... create many local refs ...
env.PopLocalFrame(0)   # all locals in this frame are freed
```

---

## Direct Buffers

```python
# Expose a native memory buffer as a Java DirectByteBuffer
ptr = emu.memory.allocate(0x1000)
buf = env.NewDirectByteBuffer(ptr, 0x1000)

# Get back the address and capacity
addr = env.GetDirectBufferAddress(buf)
cap  = env.GetDirectBufferCapacity(buf)
```

---

## Native Method Registration

`RegisterNatives` is called by `JNI_OnLoad` to bind Java native method declarations to function pointers in the loaded library.

PyUniDbg handles `RegisterNatives` automatically. You can inspect registered methods:

```python
# After JNI_OnLoad
for (cls, name, sig), ptr in env._native_methods.items():
    print(f"{cls}.{name}{sig} → {ptr:#x}")
```

To manually register a Python function as a native method (useful for mocking):

```python
def fake_isRoot(env_ptr, jclass_ptr) -> int:
    return 0   # not rooted

cls = env.FindClass("com/example/Security")
mid = env.GetStaticMethodID(cls, "isRoot", "()Z")
env.register_method_handler(mid, fake_isRoot)
```

---

## JavaVM

```python
vm = emu.java_vm
vm_ptr = vm.get_pointer()   # address of JavaVM* in emulated memory
```

`JavaVM` is passed to `JNI_OnLoad(JavaVM*, void*)`. The emulator calls it automatically when loading a library with `call_jni_onload=True`.

```python
# Manual JNI_OnLoad call
result = emu.call(lib.jni_onload, args=[vm.get_pointer(), 0])
```

`JavaVM` provides `GetEnv(interface_ptr, version)` which fills in the `JNIEnv*` pointer — this is used by libraries that cache the env pointer during `JNI_OnLoad`.

---

## JNI Type System

### Java type descriptors

| Java type | JNI descriptor |
|-----------|---------------|
| `boolean` | `Z` |
| `byte` | `B` |
| `char` | `C` |
| `short` | `S` |
| `int` | `I` |
| `long` | `J` |
| `float` | `F` |
| `double` | `D` |
| `void` | `V` |
| `String` | `Ljava/lang/String;` |
| `Object` | `Ljava/lang/Object;` |
| `int[]` | `[I` |
| `String[]` | `[Ljava/lang/String;` |

Method signature format: `(param_types)return_type`

```
(I)Ljava/lang/String;   → String methodName(int)
(Ljava/lang/String;I)Z  → boolean methodName(String, int)
()V                      → void methodName()
```

PyUniDbg constants:

```python
from pyunidbg.android.jni.constants import JavaType

JavaType.BOOLEAN    # 'Z'
JavaType.INT        # 'I'
JavaType.STRING     # 'Ljava/lang/String;'
JavaType.VOID       # 'V'
```

### JNI return codes

```python
from pyunidbg.android.jni.constants import JNI_OK, JNI_ERR, JNI_VERSION_1_6

JNI_OK          # 0
JNI_ERR         # -1
JNI_EDETACHED   # -2
JNI_EVERSION    # -3
JNI_FALSE       # 0
JNI_TRUE        # 1
JNI_COMMIT      # 1  (copy back but keep buffer)
JNI_ABORT       # 2  (discard changes, free buffer)
JNI_VERSION_1_6 # 0x00010006
```

---

## Intercepting Java Method Calls

When native code calls `env->CallStaticObjectMethod(cls, mid, ...)` or any other `Call*Method` variant, PyUniDbg's default behaviour is to return `0` / null. To provide real return values, use method handlers:

```python
# Register before loading the library
cls = env.FindClass("android/content/pm/PackageManager")
mid = env.GetMethodID(cls, "getPackageInfo",
                      "(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;")

def fake_get_package_info(jclass_ptr, name_jstr, flags):
    pkg_name = env.get_string_utf(name_jstr)
    print(f"getPackageInfo({pkg_name!r}, {flags})")
    # Return a fake PackageInfo object
    info_cls = env.FindClass("android/content/pm/PackageInfo")
    return env.AllocObject(info_cls)

env.register_method_handler(mid, fake_get_package_info)
```

For the ART-level event hooks (class load, method enter/exit) see [Fake ART Runtime](android.md#fake-art-runtime-libart).

---

## Built-in Java Classes

PyUniDbg registers stub implementations for many commonly-used Java classes. They respond to `FindClass`, `GetMethodID`, and `Call*Method` without crashing.

| Class | Stubs provided |
|-------|---------------|
| `java/lang/String` | `length`, `charAt`, `substring`, `equals`, `toString`, `getBytes` |
| `java/lang/Object` | `hashCode`, `toString`, `getClass`, `equals` |
| `java/lang/Class` | `getName`, `getSimpleName`, `forName` |
| `java/lang/StringBuilder` | `append`, `toString`, `length` |
| `java/lang/Integer` | `valueOf`, `intValue`, `toString`, `parseInt` |
| `java/lang/Boolean` | `valueOf`, `booleanValue`, `TRUE`, `FALSE` |
| `java/lang/System` | `currentTimeMillis`, `nanoTime`, `getProperty`, `arraycopy` |
| `java/io/File` | `exists`, `getAbsolutePath`, `length` |
| `android/util/Log` | `d`, `i`, `w`, `e`, `v` (print to Python log) |
| `android/content/Context` | `getPackageName`, `getFilesDir`, `getCacheDir` |
| `android/content/pm/PackageManager` | `getPackageInfo` (stub) |
| `android/os/Build` | `MANUFACTURER`, `MODEL`, `VERSION.SDK_INT` fields |
