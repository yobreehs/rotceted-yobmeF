// Bridge stubs for applist detector native methods.

#include <jni.h>
#include <android/log.h>

#define LOG_TAG "ApplistBridge"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)

extern "C" JNIEXPORT jboolean JNICALL
Java_icu_nullptr_applistdetector_AbnormalEnvironment_detectXposed(
        JNIEnv* env, jobject thiz) {
    LOGI("detectXposed() called — stub returning false");
    return JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_icu_nullptr_applistdetector_FileDetection_nativeDetect(
        JNIEnv* env, jobject thiz, jstring path) {
    const char* pathStr = env->GetStringUTFChars(path, nullptr);
    LOGI("nativeDetect(%s) called — stub returning false", pathStr);
    env->ReleaseStringUTFChars(path, pathStr);
    return JNI_FALSE;
}
