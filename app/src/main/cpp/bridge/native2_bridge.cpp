// Bridge stubs for native method group 2 (Z_a, Z_b).

#include <jni.h>
#include <android/log.h>

#define LOG_TAG "Native2Bridge"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

extern "C" JNIEXPORT jobject JNICALL
Java_by_sheerboy_femboydetector_nativebridge_NativeDetect_Z_a(
        JNIEnv* env, jobject thiz) {
    LOGI("Z_a() called — stub returning null");
    return nullptr;
}

extern "C" JNIEXPORT jobject JNICALL
Java_by_sheerboy_femboydetector_nativebridge_NativeDetect_Z_b(
        JNIEnv* env, jobject thiz, jstring path) {
    const char* pathStr = env->GetStringUTFChars(path, nullptr);
    LOGI("Z_b(%s) called — stub returning null", pathStr);
    env->ReleaseStringUTFChars(path, pathStr);
    return nullptr;
}
