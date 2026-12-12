// JNI bridge for NTRZygotePreload native environment check.

package icu.nullptr

import by.sheerboy.femboydetector.model.CheckResult

object NTRZygotePreload {

    @JvmStatic
    external fun NTRZygotePreload_check(): Boolean

    suspend fun check(): CheckResult {
        return try {
            val detected = NTRZygotePreload_check()
            if (detected)
                CheckResult("nullptr_zygote", "WARN",
                    "Zygote environment anomaly detected")
            else
                CheckResult("nullptr_zygote", "PASS",
                    "Zygote environment appears normal")
        } catch (e: UnsatisfiedLinkError) {
            CheckResult("nullptr_zygote", "SKIP",
                "native library not loaded: ${e.message}")
        }
    }
}
