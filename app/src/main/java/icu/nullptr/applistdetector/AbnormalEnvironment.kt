// JNI bridge for native Xposed environment detection.

package icu.nullptr.applistdetector

import by.sheerboy.femboydetector.model.CheckResult

object AbnormalEnvironment {

    @JvmStatic
    external fun detectXposed(): Boolean

    suspend fun check(): CheckResult {
        return try {
            val detected = detectXposed()
            if (detected)
                CheckResult("applist_xposed", "WARN",
                    "Xposed framework indicators detected")
            else
                CheckResult("applist_xposed", "PASS",
                    "No Xposed framework detected")
        } catch (e: UnsatisfiedLinkError) {
            CheckResult("applist_xposed", "SKIP",
                "native library not loaded: ${e.message}")
        }
    }
}
