// JNI_OnLoad registration for native bridge methods.

#include <jni.h>
#include <android/log.h>

#define LOG_TAG "BridgeInit"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

extern "C" jboolean Java_icu_nullptr_applistdetector_AbnormalEnvironment_detectXposed(JNIEnv*, jobject);
extern "C" jboolean Java_icu_nullptr_applistdetector_FileDetection_nativeDetect(JNIEnv*, jobject, jstring);
extern "C" jboolean Java_icu_nullptr_NTRZygotePreload_NTRZygotePreload_1check(JNIEnv*, jobject);
extern "C" jobject   Java_by_sheerboy_femboydetector_nativebridge_NativeDetect_Z_a(JNIEnv*, jobject);
extern "C" jobject   Java_by_sheerboy_femboydetector_nativebridge_NativeDetect_Z_b(JNIEnv*, jobject, jstring);

static const JNINativeMethod gMethods[] = {
    {
        "detectXposed",         "()Z",
        reinterpret_cast<void*>(Java_icu_nullptr_applistdetector_AbnormalEnvironment_detectXposed)
    },
    {
        "nativeDetect",         "(Ljava/lang/String;)Z",
        reinterpret_cast<void*>(Java_icu_nullptr_applistdetector_FileDetection_nativeDetect)
    },
    {
        "NTRZygotePreload_check", "()Z",
        reinterpret_cast<void*>(Java_icu_nullptr_NTRZygotePreload_NTRZygotePreload_1check)
    },
    {
        "Z_a",                  "()Ljava/lang/Object;",
        reinterpret_cast<void*>(Java_by_sheerboy_femboydetector_nativebridge_NativeDetect_Z_a)
    },
    {
        "Z_b",                  "(Ljava/lang/String;)Ljava/lang/Object;",
        reinterpret_cast<void*>(Java_by_sheerboy_femboydetector_nativebridge_NativeDetect_Z_b)
    },
};

extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM* vm, void* reserved) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return JNI_ERR;
    }

    struct ClassReg { const char* name; int start; int count; };
    static const ClassReg kRegs[] = {
        { "icu/nullptr/applistdetector/AbnormalEnvironment", 0, 1 },
        { "icu/nullptr/applistdetector/FileDetection",       1, 1 },
        { "icu/nullptr/NTRZygotePreload",                    2, 1 },
        { "by/sheerboy/femboydetector/nativebridge/NativeDetect",    3, 2 },
    };

    for (const auto& reg : kRegs) {
        jclass cls = env->FindClass(reg.name);
        if (!cls) {
            LOGE("RegisterNatives failed: FindClass(%s) returned null", reg.name);
            continue;
        }
        jint ret = env->RegisterNatives(cls, gMethods + reg.start, reg.count);
        if (ret != JNI_OK) {
            LOGE("RegisterNatives failed for %s (ret=%d)", reg.name, ret);
        } else {
            LOGI("Registered %d native method(s) for %s", reg.count, reg.name);
        }
        env->DeleteLocalRef(cls);
    }

    return JNI_VERSION_1_6;
}
