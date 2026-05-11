/*
 * Minimal JNI declarations sufficient for libdemo.c.
 * This avoids needing the Android NDK headers - only the function-table
 * slots actually used by this demo are declared, but the offsets follow
 * the standard JNI ABI so PyUniDbg's JNIEnv emulation resolves them.
 *
 * Layout reference: https://docs.oracle.com/javase/8/docs/technotes/guides/jni/spec/functions.html
 */
#ifndef JNI_MIN_H
#define JNI_MIN_H

/* Freestanding type aliases (avoids stdint.h which pulls in glibc headers). */
typedef signed char         int8_t;
typedef unsigned char       uint8_t;
typedef short               int16_t;
typedef unsigned short      uint16_t;
typedef int                 int32_t;
typedef unsigned int        uint32_t;
typedef long long           int64_t;
typedef unsigned long long  uint64_t;

typedef int32_t   jint;
typedef int64_t   jlong;
typedef int8_t    jbyte;
typedef uint8_t   jboolean;
typedef void*     jobject;
typedef jobject   jstring;
typedef jobject   jclass;
typedef jobject   jbyteArray;

#define JNI_VERSION_1_6 0x00010006
#define JNI_OK          0
#define JNI_FALSE       0
#define JNI_TRUE        1

#define JNICALL
#define JNIEXPORT __attribute__((visibility("default")))

/* Forward declarations */
struct JNINativeInterface_;
struct JNIInvokeInterface_;
typedef const struct JNINativeInterface_* JNIEnv;
typedef const struct JNIInvokeInterface_* JavaVM;

/*
 * The JNI function table contains 233 slots. We only declare the ones we use,
 * each at its standard ABI offset, by padding with `void* reserved_NN` slots.
 *
 * Slot indices used (from the JNI spec):
 *   GetVersion              = 4
 *   FindClass               = 6
 *   NewStringUTF            = 167
 *   GetStringUTFLength      = 168
 *   GetStringUTFChars       = 169
 *   ReleaseStringUTFChars   = 170
 *   GetArrayLength          = 171
 *   NewByteArray            = 176
 *   GetByteArrayElements    = 184
 *   ReleaseByteArrayElements= 192
 *   ExceptionClear          = 17
 */
struct JNINativeInterface_ {
    void* slot[233];
};

/* Helper macros to call slots by index */
#define JNI_CALL(env, idx, ret_t, ...) \
    ((ret_t (*)(JNIEnv*, ##__VA_ARGS__))((*(env))->slot[idx]))

static inline jint        env_GetVersion(JNIEnv* env) {
    return JNI_CALL(env, 4, jint)(env);
}
static inline jstring     env_NewStringUTF(JNIEnv* env, const char* s) {
    return JNI_CALL(env, 167, jstring, const char*)(env, s);
}
static inline const char* env_GetStringUTFChars(JNIEnv* env, jstring s, jboolean* isCopy) {
    return JNI_CALL(env, 169, const char*, jstring, jboolean*)(env, s, isCopy);
}
static inline void        env_ReleaseStringUTFChars(JNIEnv* env, jstring s, const char* utf) {
    JNI_CALL(env, 170, void, jstring, const char*)(env, s, utf);
}
static inline jint        env_GetStringUTFLength(JNIEnv* env, jstring s) {
    return JNI_CALL(env, 168, jint, jstring)(env, s);
}

#endif /* JNI_MIN_H */
