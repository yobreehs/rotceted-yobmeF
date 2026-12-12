// JNI bridge for native file detection.

package icu.nullptr.applistdetector

import by.sheerboy.femboydetector.model.CheckResult

object FileDetection {

    @JvmStatic
    external fun nativeDetect(path: String): Boolean

    suspend fun checkPath(path: String): CheckResult {
        return try {
            val detected = nativeDetect(path)
            if (detected)
                CheckResult("applist_file", "WARN",
                    "Suspicious file: $path")
            else
                CheckResult("applist_file", "PASS", "")
        } catch (e: UnsatisfiedLinkError) {
            CheckResult("applist_file", "SKIP",
                "native library not loaded: ${e.message}")
        }
    }

    suspend fun checkAll(suspiciousPaths: List<String> = DEFAULT_PATHS): CheckResult {
        val found = mutableListOf<String>()
        for (path in suspiciousPaths) {
            try {
                if (nativeDetect(path)) found.add(path)
            } catch (_: Exception) { }
        }
        return when {
            found.isNotEmpty() -> CheckResult("applist_file", "WARN",
                "Found ${found.size} suspicious file(s)", found)
            else -> CheckResult("applist_file", "PASS",
                "No suspicious files detected")
        }
    }

    val DEFAULT_PATHS = listOf(
            "/data/local/tmp",
            "/data/local/tmp/.frida",
            "/data/local/tmp/frida-server",
            "/data/local/tmp/linenoise",
            "/data/local/tmp/re.frida.server",
        )
}
