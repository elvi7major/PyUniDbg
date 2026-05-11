/*
 * libdemo.so - a minimal but realistic Android-style native library.
 *
 * Patterns covered (intentionally mirroring what real apps do):
 *   1. __attribute__((constructor))    -> exercises .init_array
 *   2. JNI_OnLoad                      -> APK signature check via strncmp
 *   3. computeSign(jstring)            -> custom hash + hex encoding
 *   4. decryptString(jstring)          -> XOR-cipher decryption of hex blob
 *   5. isDebuggerAttached()            -> /proc/self/status TracerPid scan
 *   6. addNumbers(a, b)                -> trivial JNI int arithmetic
 *   7. xor_encrypt(buf,len,key)        -> non-JNI exported helper
 *   8. compute_checksum(buf,len)       -> DJB2 hash, returns uint32_t
 *   9. SECRET_KEY[16]                  -> exported global byte array
 *
 * Built freestanding (-nostdlib): all libc / log / file calls are declared
 * here as externs, so the resulting .so has the right .dynsym imports
 * for PyUniDbg's emulator/loader to resolve them.
 */

#include "jni_min.h"

/* ── External declarations (resolved at runtime by PyUniDbg) ──────────── */

typedef unsigned long size_t;
typedef long          ssize_t;

extern size_t  strlen(const char* s);
extern int     strncmp(const char* a, const char* b, size_t n);
extern void*   memcpy(void* d, const void* s, size_t n);
extern void*   memset(void* p, int c, size_t n);
extern void*   malloc(size_t n);
extern void    free(void* p);
extern int     open(const char* path, int flags);
extern ssize_t read(int fd, void* buf, size_t n);
extern int     close(int fd);
extern int     __android_log_print(int prio, const char* tag, const char* fmt, ...);

#define LOGI(...) __android_log_print(4, "libdemo", __VA_ARGS__)

#define O_RDONLY 0

/* ── Exported globals ─────────────────────────────────────────────────── */

JNIEXPORT uint8_t SECRET_KEY[16] = {
    0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF,
    0x13, 0x37, 0x42, 0x42, 0xAB, 0xCD, 0xEF, 0x01,
};

/* The "expected APK signature" (32-byte fingerprint in hex form). */
static const char EXPECTED_SIG[] =
    "9F86D081884C7D659A2FEAA0C55AD015";

/* Mutable state initialized by the constructor. */
static uint8_t  g_xor_key   = 0;
static uint32_t g_init_seed = 0;
static int      g_loaded    = 0;

/* ── Pure helpers ─────────────────────────────────────────────────────── */

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void byte_to_hex(uint8_t b, char* out) {
    static const char H[] = "0123456789abcdef";
    out[0] = H[(b >> 4) & 0xF];
    out[1] = H[b & 0xF];
}

/* ── Exported plain-C helpers (callable without JNI) ──────────────────── */

JNIEXPORT void xor_encrypt(uint8_t* buf, int len, uint8_t key) {
    for (int i = 0; i < len; i++) {
        buf[i] ^= (uint8_t)(key + (uint8_t)i);
    }
}

JNIEXPORT uint32_t compute_checksum(const uint8_t* buf, int len) {
    /* DJB2 */
    uint32_t h = 5381;
    for (int i = 0; i < len; i++) {
        h = ((h << 5) + h) ^ buf[i];
    }
    return h;
}

/* ── Constructor (runs from .init_array on dlopen) ────────────────────── */

__attribute__((constructor))
static void init_libdemo(void) {
    g_xor_key   = SECRET_KEY[0] ^ SECRET_KEY[7];   /* 0xCA ^ 0xEF = 0x25 */
    g_init_seed = compute_checksum(SECRET_KEY, sizeof SECRET_KEY);
    LOGI("constructor: xor_key=0x%02x seed=0x%08x", g_xor_key, g_init_seed);
}

/* ── JNI_OnLoad: APK signature check + log + read fake config file ────── */

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    LOGI("JNI_OnLoad: vm=%p reserved=%p", vm, reserved);

    /* Attempt to read /data/local/config.bin (provided via VFS). */
    char cfg[64];
    memset(cfg, 0, sizeof cfg);
    int fd = open("/data/local/config.bin", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, cfg, sizeof cfg - 1);
        close(fd);
        LOGI("JNI_OnLoad: read %ld bytes of config", (long)n);
    } else {
        LOGI("JNI_OnLoad: no config file");
    }

    /*
     * Fake APK signature verification - a real app would compute the SHA
     * of the APK's RSA cert and compare it. We just compare a string.
     * The auto-bypass in PyUniDbg patches strncmp() to always return 0.
     */
    const char* claimed = cfg[0] ? cfg : "00000000000000000000000000000000";
    if (strncmp(claimed, EXPECTED_SIG, 32) != 0) {
        LOGI("JNI_OnLoad: signature mismatch -> aborting");
        return -1;
    }

    g_loaded = 1;
    LOGI("JNI_OnLoad: signature OK, returning JNI_VERSION_1_6");
    return JNI_VERSION_1_6;
}

/* ── JNI exports (com.example.demo.NativeBridge) ──────────────────────── */

/*
 * computeSign(String input) -> String
 *
 * For each input byte, mix with SECRET_KEY (rotating index) using
 *     out_byte = ((in ^ key) + (i*31)) & 0xFF
 * then return the lowercase hex string.
 */
JNIEXPORT jstring JNICALL
Java_com_example_demo_NativeBridge_computeSign(JNIEnv* env, jobject thiz, jstring input) {
    const char* s = env_GetStringUTFChars(env, input, 0);
    if (!s) return env_NewStringUTF(env, "");

    int n = (int)strlen(s);
    uint8_t* tmp = (uint8_t*)malloc(n);
    for (int i = 0; i < n; i++) {
        uint8_t k = SECRET_KEY[i & 0xF];
        tmp[i] = (uint8_t)(((uint8_t)s[i] ^ k) + (uint8_t)(i * 31));
    }

    char* hex = (char*)malloc(n * 2 + 1);
    for (int i = 0; i < n; i++) byte_to_hex(tmp[i], &hex[i * 2]);
    hex[n * 2] = 0;

    LOGI("computeSign: input='%s' -> '%s'", s, hex);
    jstring out = env_NewStringUTF(env, hex);

    env_ReleaseStringUTFChars(env, input, s);
    free(tmp);
    free(hex);
    return out;
}

/*
 * decryptString(String hexCipher) -> String
 *
 * Decode hex, XOR each byte with g_xor_key (set by constructor),
 * return the resulting plaintext.
 */
JNIEXPORT jstring JNICALL
Java_com_example_demo_NativeBridge_decryptString(JNIEnv* env, jobject thiz, jstring hexCipher) {
    const char* hex = env_GetStringUTFChars(env, hexCipher, 0);
    if (!hex) return env_NewStringUTF(env, "");

    int hlen = (int)strlen(hex);
    int blen = hlen / 2;
    char* out = (char*)malloc(blen + 1);

    for (int i = 0; i < blen; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) { out[i] = '?'; continue; }
        uint8_t b = (uint8_t)((hi << 4) | lo);
        out[i] = (char)(b ^ g_xor_key);
    }
    out[blen] = 0;

    LOGI("decryptString: %d hex chars -> '%s'", hlen, out);
    jstring jout = env_NewStringUTF(env, out);

    env_ReleaseStringUTFChars(env, hexCipher, hex);
    free(out);
    return jout;
}

/*
 * isDebuggerAttached() -> int
 *
 * Naive ptrace detection: read /proc/self/status and look for "TracerPid:".
 * Returns 1 if a non-zero TracerPid is found, 0 otherwise.
 */
JNIEXPORT jint JNICALL
Java_com_example_demo_NativeBridge_isDebuggerAttached(JNIEnv* env, jobject thiz) {
    char buf[1024];
    memset(buf, 0, sizeof buf);

    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) {
        LOGI("isDebuggerAttached: cannot open /proc/self/status");
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;

    /* Find "TracerPid:" */
    const char needle[] = "TracerPid:";
    int detected = 0;
    for (ssize_t i = 0; i + (ssize_t)sizeof(needle) - 1 < n; i++) {
        int match = 1;
        for (size_t k = 0; k < sizeof(needle) - 1; k++) {
            if (buf[i + k] != needle[k]) { match = 0; break; }
        }
        if (match) {
            ssize_t j = i + sizeof(needle) - 1;
            while (j < n && (buf[j] == ' ' || buf[j] == '\t')) j++;
            if (j < n && buf[j] >= '1' && buf[j] <= '9') detected = 1;
            break;
        }
    }

    LOGI("isDebuggerAttached: %d", detected);
    return detected;
}

JNIEXPORT jint JNICALL
Java_com_example_demo_NativeBridge_addNumbers(JNIEnv* env, jobject thiz, jint a, jint b) {
    jint r = a + b + (jint)g_init_seed;   /* mix in seed so it's not boring */
    LOGI("addNumbers(%d, %d) -> %d", a, b, r);
    return r;
}
