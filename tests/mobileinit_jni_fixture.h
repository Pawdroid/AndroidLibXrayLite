// A host-only JNI function table. No real VM or invalid memory access is used.
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { FAIL_NONE, FAIL_OCCURRED, FAIL_CLASS, FAIL_METHOD, FAIL_CALL, FAIL_CHARS, FAIL_ALLOC };
static struct {
    int failure, secondary, nonnull, pending, already_attached;
    int checks, clears, class_calls, method_calls, call_calls, chars_calls;
    int live[3], created, deleted, acquired, released, allocations, frees;
    int attaches, owner_set;
    atomic_int detaches;
    pthread_t owner;
    const char *text;
    void *copy;
} fixture;
static unsigned char fixture_objects[4];
static JNIEnv fixture_env;

static void fixture_thread(void) {
    assert(fixture.owner_set && pthread_equal(fixture.owner, pthread_self()));
}

static int fixture_fails(int step) {
    fixture_thread();
    if (fixture.failure != step) return 0;
    if (fixture.secondary) fixture.pending = 1;
    return 1;
}

static jobject fixture_ref(int index) {
    assert(!fixture.live[index]);
    fixture.live[index] = 1;
    fixture.created++;
    return (jobject)&fixture_objects[index];
}

static jboolean JNICALL fixture_exception_check(JNIEnv *env) {
    assert(env == &fixture_env);
    fixture_thread();
    fixture.checks++;
    return fixture.pending ? JNI_TRUE : JNI_FALSE;
}

static jthrowable JNICALL fixture_exception_occurred(JNIEnv *env) {
    assert(env == &fixture_env);
    fixture_thread();
    assert(fixture.pending);
    if (fixture_fails(FAIL_OCCURRED)) return NULL;
    return (jthrowable)fixture_ref(0);
}

static void JNICALL fixture_exception_clear(JNIEnv *env) {
    assert(env == &fixture_env);
    fixture_thread();
    fixture.pending = 0;
    fixture.clears++;
}

static jclass JNICALL fixture_find_class(JNIEnv *env, const char *name) {
    assert(env == &fixture_env);
    fixture_thread();
    assert(!fixture.pending && fixture.live[0]);
    assert(strcmp(name, "java/lang/Throwable") == 0);
    fixture.class_calls++;
    if (fixture_fails(FAIL_CLASS) && !fixture.nonnull) return NULL;
    return (jclass)fixture_ref(1);
}

static jmethodID JNICALL fixture_get_method(JNIEnv *env, jclass cls,
                                           const char *name, const char *signature) {
    assert(env == &fixture_env);
    fixture_thread();
    assert(!fixture.pending && cls == (jclass)&fixture_objects[1]);
    assert(fixture.live[1] && strcmp(name, "toString") == 0);
    assert(strcmp(signature, "()Ljava/lang/String;") == 0);
    fixture.method_calls++;
    if (fixture_fails(FAIL_METHOD) && !fixture.nonnull) return NULL;
    return (jmethodID)&fixture_objects[3];
}

static jobject JNICALL fixture_call_object(JNIEnv *env, jobject obj, jmethodID method, ...) {
    assert(env == &fixture_env);
    fixture_thread();
    assert(!fixture.pending && obj == (jobject)&fixture_objects[0]);
    assert(fixture.live[0] && method == (jmethodID)&fixture_objects[3]);
    fixture.call_calls++;
    if (fixture_fails(FAIL_CALL) && !fixture.nonnull) return NULL;
    return fixture_ref(2);
}

static const char *JNICALL fixture_get_chars(JNIEnv *env, jstring str, jboolean *copy) {
    assert(env == &fixture_env);
    (void)copy;
    fixture_thread();
    assert(!fixture.pending && str == (jstring)&fixture_objects[2] && fixture.live[2]);
    fixture.chars_calls++;
    if (fixture_fails(FAIL_CHARS) && !fixture.nonnull) return NULL;
    fixture.acquired++;
    return fixture.text;
}

static void JNICALL fixture_release_chars(JNIEnv *env, jstring str, const char *chars) {
    assert(env == &fixture_env);
    fixture_thread();
    assert(!fixture.pending && str == (jstring)&fixture_objects[2] && fixture.live[2]);
    assert(chars == fixture.text && fixture.acquired == 1 && fixture.released == 0);
    fixture.released++;
}

static void JNICALL fixture_delete_local(JNIEnv *env, jobject ref) {
    assert(env == &fixture_env);
    fixture_thread();
    assert(!fixture.pending);
    int index;
    for (index = 0; index < 3; index++) {
        if (ref == (jobject)&fixture_objects[index]) break;
    }
    assert(index < 3 && fixture.live[index]);
    if (index == 2) assert(fixture.acquired == fixture.released);
    fixture.live[index] = 0;
    fixture.deleted++;
}

static const struct JNINativeInterface_ fixture_jni_table = {
    .ExceptionCheck = fixture_exception_check,
    .ExceptionOccurred = fixture_exception_occurred,
    .ExceptionClear = fixture_exception_clear,
    .FindClass = fixture_find_class,
    .GetMethodID = fixture_get_method,
    .CallObjectMethod = fixture_call_object,
    .GetStringUTFChars = fixture_get_chars,
    .ReleaseStringUTFChars = fixture_release_chars,
    .DeleteLocalRef = fixture_delete_local,
};
static JNIEnv fixture_env = &fixture_jni_table;

static jint JNICALL fixture_get_env(JavaVM *vm, void **env, jint version) {
    (void)vm;
    assert(version == JNI_VERSION_1_6 && !fixture.owner_set);
    fixture.owner = pthread_self();
    fixture.owner_set = 1;
    *env = &fixture_env;
    return fixture.already_attached ? JNI_OK : JNI_EDETACHED;
}

static jint JNICALL fixture_attach(JavaVM *vm, void **env, void *args) {
    (void)vm;
    (void)args;
    fixture_thread();
    assert(!fixture.already_attached);
    fixture.attaches++;
    *env = &fixture_env;
    return JNI_OK;
}

static jint JNICALL fixture_detach(JavaVM *vm) {
    (void)vm;
    fixture_thread();
    assert(!fixture.already_attached && fixture.attaches == 1);
    assert(fixture.created == fixture.deleted && fixture.acquired == fixture.released);
    assert(fixture.allocations == fixture.frees && !fixture.pending);
    atomic_fetch_add(&fixture.detaches, 1);
    return JNI_OK;
}

static const struct JNIInvokeInterface_ fixture_vm_table = {
    .GetEnv = fixture_get_env,
    .AttachCurrentThread = fixture_attach,
    .DetachCurrentThread = fixture_detach,
};
static JavaVM fixture_java_vm = &fixture_vm_table;

static void *fixture_vm(void) { return &fixture_java_vm; }

static void fixture_reset(int failure, int secondary, int nonnull, int pending,
                          int text_kind, int already_attached) {
    memset(&fixture, 0, sizeof(fixture));
    atomic_init(&fixture.detaches, 0);
    fixture.failure = failure;
    fixture.secondary = secondary;
    fixture.nonnull = nonnull;
    fixture.pending = pending;
    fixture.already_attached = already_attached;
    fixture.text = text_kind == 1 ? "" : text_kind == 2 ? "资源错误" : "ordinary Java failure";
}

static void *fixture_malloc(size_t size) {
    fixture_thread();
    assert(!fixture.pending && fixture.acquired == 1 && !fixture.copy);
    if (fixture.failure == FAIL_ALLOC) return NULL;
    assert(size == strlen(fixture.text) + 1);
    fixture.copy = malloc(size);
    assert(fixture.copy != NULL);
    fixture.allocations++;
    return fixture.copy;
}

static void fixture_free(void *ptr) {
    fixture_thread();
    assert(ptr != NULL && ptr == fixture.copy && ptr != fixture.text);
    assert(fixture.created == fixture.deleted && fixture.acquired == fixture.released);
    assert(fixture.frees == 0 && fixture.allocations == 1);
    free(ptr);
    fixture.copy = NULL;
    fixture.frees++;
}

// Called immediately after RunOnJVM returns. JNI and copy cleanup must already
// be complete; the existing deferred detach is allowed to finish just after it.
static void fixture_check_complete(int had_exception) {
    assert(fixture.checks >= 1 && !fixture.pending);
    assert(fixture.created == fixture.deleted && fixture.acquired == fixture.released);
    assert(fixture.allocations == fixture.frees && fixture.copy == NULL);
    assert(!fixture.live[0] && !fixture.live[1] && !fixture.live[2]);
    if (!had_exception) {
        assert(fixture.checks == 1 && !fixture.class_calls && !fixture.created && !fixture.clears);
    }
}

static int fixture_detached(void) { return atomic_load(&fixture.detaches); }

// Override only this generated host translation unit. Production uses libc.
#define malloc fixture_malloc
#define free fixture_free
