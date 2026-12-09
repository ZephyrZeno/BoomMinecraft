/* Test-only JNI bridge into the exact local JDK's exported JNU functions.
 * No Java VM creation, DNS or Java/game implementation in this DLL. */
#include <windows.h>
#include <jni.h>

typedef void (*init_fn)(JNIEnv *, const char *);
typedef const char *(*chars_fn)(JNIEnv *, jstring, jboolean *);
typedef void (*release_fn)(JNIEnv *, jstring, const char *);
typedef void (*error_fn)(JNIEnv *, const char *, const char *);

static FARPROC symbol(JNIEnv *env, const char *name) {
    HMODULE module = GetModuleHandleW(L"java.dll");
    FARPROC result = module ? GetProcAddress(module, name) : 0;
    if (!result) {
        jclass failure = (*env)->FindClass(env, "java/lang/UnsupportedOperationException");
        if (failure) (*env)->ThrowNew(env, failure, name);
    }
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_InetResolverJnuFixture_encode
  (JNIEnv *env, jclass unused, jstring value, jstring encoding) {
    init_fn init = (init_fn)symbol(env, "InitializeEncoding");
    chars_fn get = (chars_fn)symbol(env, "JNU_GetStringPlatformCharsStrict");
    release_fn release = (release_fn)symbol(env, "JNU_ReleaseStringPlatformChars");
    const char *name;
    const char *bytes;
    jbyteArray result;
    jsize length = 0;
    (void)unused;
    if (!init || !get || !release) return 0;
    name = (*env)->GetStringUTFChars(env, encoding, 0);
    if (!name) return 0;
    init(env, name);
    (*env)->ReleaseStringUTFChars(env, encoding, name);
    if ((*env)->ExceptionCheck(env)) return 0;
    bytes = get(env, value, 0);
    if (!bytes) return 0;
    while (bytes[length] != 0) length++;
    result = (*env)->NewByteArray(env, length);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, length, (const jbyte *)bytes);
    release(env, value, bytes);
    return result;
}

static char *copy_bytes(JNIEnv *env, jbyteArray bytes) {
    jsize size = (*env)->GetArrayLength(env, bytes);
    char *result = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)size + 4);
    if (!result) {
        jclass failure = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
        if (failure) (*env)->ThrowNew(env, failure, "reference scratch allocation");
        return 0;
    }
    (*env)->GetByteArrayRegion(env, bytes, 0, size, (jbyte *)result);
    return result;
}

JNIEXPORT jstring JNICALL Java_InetResolverJnuFixture_jniString
  (JNIEnv *env, jclass unused, jbyteArray bytes) {
    char *copy = copy_bytes(env, bytes);
    jstring result;
    (void)unused;
    if (!copy) return 0;
    result = (*env)->NewStringUTF(env, copy);
    HeapFree(GetProcessHeap(), 0, copy);
    return result;
}

JNIEXPORT void JNICALL Java_InetResolverJnuFixture_errorMessage
  (JNIEnv *env, jclass unused, jint status, jbyteArray hostname) {
    error_fn error = (error_fn)symbol(env, "JNU_ThrowByNameWithMessageAndLastError");
    char *copy;
    (void)unused;
    if (!error) return;
    copy = copy_bytes(env, hostname);
    if (!copy) return;
    SetLastError((DWORD)status);
    error(env, "java/net/UnknownHostException", copy);
    HeapFree(GetProcessHeap(), 0, copy);
}
