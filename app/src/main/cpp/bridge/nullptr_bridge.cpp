// Bridge stub for NTRZygotePreload native check.

#include <jni.h>
#include <android/log.h>

#define LOG_TAG "NullptrBridge"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

extern "C" JNIEXPORT jboolean JNICALL
Java_icu_nullptr_NTRZygotePreload_NTRZygotePreload_1check(
        JNIEnv* env, jobject thiz) {
    LOGI("NTRZygotePreload_check() called — stub returning false");
    return JNI_FALSE;
}
