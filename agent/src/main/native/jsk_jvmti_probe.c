/*
 * JavaShellKiller JVMTI Read-Only Probe (pure C99, zero C++ STL dependencies).
 *
 * Provides zero-retransform live method bytecode & constant-pool inspection via
 * JVMTI GetClassMethods + GetBytecodes + GetConstantPool, bounded tag-clean
 * instance enumeration via IterateOverInstancesOfClass, and read-only JNI field
 * access (for JDK 17+/21+ encapsulated InstrumentationImpl / TransformerManager).
 */

#include <jni.h>
#include <jvmti.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define JSK_EXPORT __declspec(dllexport)
#else
#define JSK_EXPORT __attribute__((visibility("default")))
#endif

#define JSK_TAG_NAMESPACE ((jlong)0x4A534B0000000000LL)
#define JSK_MAX_INSTANCE_LIMIT 256

static jvmtiEnv *g_jvmti = NULL;
static int g_can_read_bytecodes = 0;
static int g_can_tag_objects = 0;
static jlong g_tag_seq = 0;

typedef struct {
    jlong tag;
    jint count;
    jint limit;
} InstanceSearchCtx;

static jint init_jvmti(JavaVM *vm) {
    jint rc;
    jvmtiCapabilities caps;
    jvmtiError err;

    if (g_jvmti != NULL) {
        return JNI_OK;
    }

    rc = (*vm)->GetEnv(vm, (void **)&g_jvmti, JVMTI_VERSION_1_2);
    if (rc != JNI_OK || g_jvmti == NULL) {
        g_jvmti = NULL;
        return rc;
    }

    memset(&caps, 0, sizeof(caps));
    caps.can_get_bytecodes = 1;
    caps.can_get_constant_pool = 1;
    caps.can_tag_objects = 1;
    err = (*g_jvmti)->AddCapabilities(g_jvmti, &caps);
    if (err == JVMTI_ERROR_NONE) {
        g_can_read_bytecodes = 1;
        g_can_tag_objects = 1;
        return JNI_OK;
    }

    /* Fallback: request bytecode + constant-pool capabilities without heap tagging. */
    memset(&caps, 0, sizeof(caps));
    caps.can_get_bytecodes = 1;
    caps.can_get_constant_pool = 1;
    err = (*g_jvmti)->AddCapabilities(g_jvmti, &caps);
    if (err == JVMTI_ERROR_NONE) {
        g_can_read_bytecodes = 1;
        g_can_tag_objects = 0;
        return JNI_OK;
    }

    (*g_jvmti)->DisposeEnvironment(g_jvmti);
    g_jvmti = NULL;
    g_can_read_bytecodes = 0;
    g_can_tag_objects = 0;
    return JNI_ERR;
}

JSK_EXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    init_jvmti(vm);
    return JNI_VERSION_1_6;
}

JSK_EXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void)vm;
    (void)reserved;
    if (g_jvmti != NULL) {
        (*g_jvmti)->DisposeEnvironment(g_jvmti);
        g_jvmti = NULL;
    }
    g_can_read_bytecodes = 0;
    g_can_tag_objects = 0;
}

JSK_EXPORT jboolean JNICALL
Java_com_rynez_javashellkiller_arthas_agent_JvmtiNativeBridge_isBytecodeProbeReady0(
        JNIEnv *env, jclass self) {
    (void)env;
    (void)self;
    return (g_jvmti != NULL && g_can_read_bytecodes) ? JNI_TRUE : JNI_FALSE;
}

JSK_EXPORT jboolean JNICALL
Java_com_rynez_javashellkiller_arthas_agent_JvmtiNativeBridge_isInstanceProbeReady0(
        JNIEnv *env, jclass self) {
    (void)env;
    (void)self;
    return (g_jvmti != NULL && g_can_tag_objects) ? JNI_TRUE : JNI_FALSE;
}

JSK_EXPORT jobjectArray JNICALL
Java_com_rynez_javashellkiller_arthas_agent_JvmtiNativeBridge_readClassMethods0(
        JNIEnv *env, jclass self, jclass targetClass) {
    jint methodCount = 0;
    jmethodID *methods = NULL;
    jvmtiError err;
    jclass objectClass;
    jclass integerClass;
    jmethodID integerValueOf;
    jobjectArray result;
    jint i;

    (void)self;
    if (g_jvmti == NULL || !g_can_read_bytecodes || targetClass == NULL) {
        return NULL;
    }

    err = (*g_jvmti)->GetClassMethods(g_jvmti, targetClass, &methodCount, &methods);
    if (err != JVMTI_ERROR_NONE) {
        return NULL;
    }

    objectClass = (*env)->FindClass(env, "java/lang/Object");
    integerClass = (*env)->FindClass(env, "java/lang/Integer");
    if (objectClass == NULL || integerClass == NULL) {
        if (methods != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)methods);
        }
        return NULL;
    }
    integerValueOf = (*env)->GetStaticMethodID(env, integerClass, "valueOf", "(I)Ljava/lang/Integer;");
    if (integerValueOf == NULL) {
        if (methods != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)methods);
        }
        return NULL;
    }

    result = (*env)->NewObjectArray(env, methodCount * 4, objectClass, NULL);
    if (result == NULL) {
        if (methods != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)methods);
        }
        return NULL;
    }

    for (i = 0; i < methodCount; i++) {
        char *name = NULL;
        char *sig = NULL;
        jint modifiers = 0;
        jint bcCount = 0;
        unsigned char *bcBytes = NULL;
        jstring jName = NULL;
        jstring jSig = NULL;
        jobject jMods = NULL;
        jbyteArray jCode = NULL;

        if ((*g_jvmti)->GetMethodName(g_jvmti, methods[i], &name, &sig, NULL) != JVMTI_ERROR_NONE) {
            continue;
        }
        (*g_jvmti)->GetMethodModifiers(g_jvmti, methods[i], &modifiers);

        /* Skip ACC_NATIVE (0x0100) and ACC_ABSTRACT (0x0400). */
        if ((modifiers & 0x0500) == 0) {
            if ((*g_jvmti)->GetBytecodes(g_jvmti, methods[i], &bcCount, &bcBytes) == JVMTI_ERROR_NONE
                    && bcBytes != NULL && bcCount > 0) {
                jCode = (*env)->NewByteArray(env, bcCount);
                if (jCode != NULL) {
                    (*env)->SetByteArrayRegion(env, jCode, 0, bcCount, (const jbyte *)bcBytes);
                }
            }
            if (bcBytes != NULL) {
                (*g_jvmti)->Deallocate(g_jvmti, bcBytes);
            }
        }

        jName = (*env)->NewStringUTF(env, name != NULL ? name : "");
        jSig = (*env)->NewStringUTF(env, sig != NULL ? sig : "");
        jMods = (*env)->CallStaticObjectMethod(env, integerClass, integerValueOf, modifiers);

        if (jName != NULL) {
            (*env)->SetObjectArrayElement(env, result, i * 4, jName);
            (*env)->DeleteLocalRef(env, jName);
        }
        if (jSig != NULL) {
            (*env)->SetObjectArrayElement(env, result, i * 4 + 1, jSig);
            (*env)->DeleteLocalRef(env, jSig);
        }
        if (jMods != NULL) {
            (*env)->SetObjectArrayElement(env, result, i * 4 + 2, jMods);
            (*env)->DeleteLocalRef(env, jMods);
        }
        if (jCode != NULL) {
            (*env)->SetObjectArrayElement(env, result, i * 4 + 3, jCode);
            (*env)->DeleteLocalRef(env, jCode);
        }

        if (name != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)name);
        }
        if (sig != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)sig);
        }
    }

    if (methods != NULL) {
        (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)methods);
    }
    return result;
}

JSK_EXPORT jobjectArray JNICALL
Java_com_rynez_javashellkiller_arthas_agent_JvmtiNativeBridge_readConstantPool0(
        JNIEnv *env, jclass self, jclass targetClass) {
    jint cpCount = 0;
    jint cpByteCount = 0;
    unsigned char *cpBytes = NULL;
    jvmtiError err;
    jclass objectClass;
    jclass integerClass;
    jmethodID integerValueOf;
    jobjectArray result;
    jobject jCount;
    jbyteArray jBytes;

    (void)self;
    if (g_jvmti == NULL || !g_can_read_bytecodes || targetClass == NULL) {
        return NULL;
    }

    err = (*g_jvmti)->GetConstantPool(g_jvmti, targetClass, &cpCount, &cpByteCount, &cpBytes);
    if (err != JVMTI_ERROR_NONE) {
        return NULL;
    }

    objectClass = (*env)->FindClass(env, "java/lang/Object");
    integerClass = (*env)->FindClass(env, "java/lang/Integer");
    if (objectClass == NULL || integerClass == NULL) {
        if (cpBytes != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, cpBytes);
        }
        return NULL;
    }
    integerValueOf = (*env)->GetStaticMethodID(env, integerClass, "valueOf", "(I)Ljava/lang/Integer;");
    if (integerValueOf == NULL) {
        if (cpBytes != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, cpBytes);
        }
        return NULL;
    }

    result = (*env)->NewObjectArray(env, 2, objectClass, NULL);
    if (result == NULL) {
        if (cpBytes != NULL) {
            (*g_jvmti)->Deallocate(g_jvmti, cpBytes);
        }
        return NULL;
    }

    jCount = (*env)->CallStaticObjectMethod(env, integerClass, integerValueOf, cpCount);
    jBytes = (*env)->NewByteArray(env, cpByteCount > 0 ? cpByteCount : 0);
    if (jBytes != NULL && cpBytes != NULL && cpByteCount > 0) {
        (*env)->SetByteArrayRegion(env, jBytes, 0, cpByteCount, (const jbyte *)cpBytes);
    }
    if (cpBytes != NULL) {
        (*g_jvmti)->Deallocate(g_jvmti, cpBytes);
    }

    if (jCount != NULL) {
        (*env)->SetObjectArrayElement(env, result, 0, jCount);
        (*env)->DeleteLocalRef(env, jCount);
    }
    if (jBytes != NULL) {
        (*env)->SetObjectArrayElement(env, result, 1, jBytes);
        (*env)->DeleteLocalRef(env, jBytes);
    }
    return result;
}

static jvmtiIterationControl JNICALL
jsk_instance_callback(jlong class_tag, jlong size, jlong *tag_ptr, void *user_data) {
    InstanceSearchCtx *ctx = (InstanceSearchCtx *)user_data;
    (void)class_tag;
    (void)size;
    if (ctx == NULL || ctx->count >= ctx->limit) {
        return JVMTI_ITERATION_ABORT;
    }
    *tag_ptr = ctx->tag;
    ctx->count++;
    if (ctx->count >= ctx->limit) {
        return JVMTI_ITERATION_ABORT;
    }
    return JVMTI_ITERATION_CONTINUE;
}

/*
 * Thread-safe (caller synchronized in Java) bounded instance search.
 * Unlike Arthas vmtool, uses stack-local state and clears all assigned JVMTI
 * tags immediately after retrieval so zero stale tags remain on the heap.
 */
JSK_EXPORT jobjectArray JNICALL
Java_com_rynez_javashellkiller_arthas_agent_JvmtiNativeBridge_getInstancesSafe0(
        JNIEnv *env, jclass self, jclass targetClass, jint limit) {
    InstanceSearchCtx ctx;
    jvmtiError err;
    jint foundCount = 0;
    jobject *instances = NULL;
    jobjectArray result = NULL;
    jint i;

    (void)self;
    if (g_jvmti == NULL || !g_can_tag_objects || targetClass == NULL || limit <= 0) {
        return NULL;
    }
    if (limit > JSK_MAX_INSTANCE_LIMIT) {
        limit = JSK_MAX_INSTANCE_LIMIT;
    }

    g_tag_seq++;
    ctx.tag = JSK_TAG_NAMESPACE | (g_tag_seq & 0x0000FFFFFFFFFFFFLL);
    ctx.count = 0;
    ctx.limit = limit;

    err = (*g_jvmti)->IterateOverInstancesOfClass(
            g_jvmti, targetClass, JVMTI_HEAP_OBJECT_EITHER, jsk_instance_callback, &ctx);
    if (err != JVMTI_ERROR_NONE) {
        return NULL;
    }

    err = (*g_jvmti)->GetObjectsWithTags(g_jvmti, 1, &ctx.tag, &foundCount, &instances, NULL);
    if (err != JVMTI_ERROR_NONE) {
        return NULL;
    }

    result = (*env)->NewObjectArray(env, foundCount, targetClass, NULL);
    for (i = 0; i < foundCount; i++) {
        (*g_jvmti)->SetTag(g_jvmti, instances[i], 0);
        if (result != NULL) {
            (*env)->SetObjectArrayElement(env, result, i, instances[i]);
        }
        (*env)->DeleteLocalRef(env, instances[i]);
    }
    if (instances != NULL) {
        (*g_jvmti)->Deallocate(g_jvmti, (unsigned char *)instances);
    }
    return result;
}

/*
 * Read-only JNI field lookup across the superclass hierarchy.
 * Allows reading encapsulated JDK internal fields (such as InstrumentationImpl
 * and TransformerManager) on JDK 17/21+ without mutating module open graphs.
 */
JSK_EXPORT jobject JNICALL
Java_com_rynez_javashellkiller_arthas_agent_JvmtiNativeBridge_getObjectField0(
        JNIEnv *env, jclass self, jobject target, jstring fieldName, jstring fieldSig) {
    const char *nameUtf = NULL;
    const char *sigUtf = NULL;
    jclass cls = NULL;
    jfieldID fid = NULL;
    jobject value = NULL;

    (void)self;
    if (target == NULL || fieldName == NULL || fieldSig == NULL) {
        return NULL;
    }
    nameUtf = (*env)->GetStringUTFChars(env, fieldName, NULL);
    sigUtf = (*env)->GetStringUTFChars(env, fieldSig, NULL);
    if (nameUtf == NULL || sigUtf == NULL) {
        if (nameUtf != NULL) (*env)->ReleaseStringUTFChars(env, fieldName, nameUtf);
        if (sigUtf != NULL) (*env)->ReleaseStringUTFChars(env, fieldSig, sigUtf);
        return NULL;
    }

    cls = (*env)->GetObjectClass(env, target);
    while (cls != NULL && fid == NULL) {
        fid = (*env)->GetFieldID(env, cls, nameUtf, sigUtf);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            fid = NULL;
        }
        if (fid == NULL) {
            jclass superCls = (*env)->GetSuperclass(env, cls);
            (*env)->DeleteLocalRef(env, cls);
            cls = superCls;
        }
    }
    if (cls != NULL) {
        (*env)->DeleteLocalRef(env, cls);
    }
    if (fid != NULL) {
        value = (*env)->GetObjectField(env, target, fid);
    }

    (*env)->ReleaseStringUTFChars(env, fieldName, nameUtf);
    (*env)->ReleaseStringUTFChars(env, fieldSig, sigUtf);
    return value;
}
