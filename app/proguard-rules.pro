# Keep data classes for Gson/Reflection
-keep class by.sheerboy.femboydetector.** { *; }

# JNI_OnLoad in bridge_init.cpp resolves these by name (FindClass/RegisterNatives).
# The native-method rule below keeps the symbol names, but an explicit keep also
# protects the class/package names under R8 full mode.
-keep class icu.nullptr.** { *; }

# Keep Kotlin coroutines
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}

# Keep native methods
-keepclasseswithmembernames class * {
    native <methods>;
}
