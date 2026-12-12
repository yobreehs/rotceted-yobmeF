// Native library check wrappers.

package by.sheerboy.femboydetector

import android.os.Build
import by.sheerboy.femboydetector.model.CheckResult
import icu.nullptr.NTRZygotePreload
import icu.nullptr.applistdetector.AbnormalEnvironment
import icu.nullptr.applistdetector.FileDetection
import by.sheerboy.femboydetector.nativebridge.NativeDetect
import kotlinx.coroutines.runBlocking

object NewLibChecks {

    private fun getProp(name: String): String {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("getprop", name))
            p.inputStream.bufferedReader().readText().trim().also { p.waitFor() }
        } catch (_: Exception) { "" }
    }

    fun checkPropertyContexts(): CheckResult {
        return try {
            val enforce = runCatching {
                java.io.File("/sys/fs/selinux/enforce").readText().trim()
            }.getOrNull()
            val bootMode = getProp("ro.boot.selinux")

            when {
                enforce == "1" || bootMode == "enforcing" ->
                    CheckResult("property_contexts", "PASS", "SELinux enforcing")
                enforce == "0" || bootMode == "permissive" ->
                    CheckResult("property_contexts", "WARN",
                        "SELinux permissive (enforce=${enforce ?: "?"}, " +
                        "ro.boot.selinux=${bootMode.ifEmpty { "?" }})")
                enforce != null ->
                    CheckResult("property_contexts", "WARN",
                        "Unexpected SELinux enforce value: $enforce")
                else ->
                    CheckResult("property_contexts", "SKIP", "Cannot read SELinux state")
            }
        } catch (e: Exception) {
            CheckResult("property_contexts", "SKIP", e.message ?: "error")
        }
    }

    fun checkSystemIntegrity(): CheckResult {
        return try {
            val criticalPaths = listOf(
                "/system/bin/su",
                "/system/xbin/su",
                "/sbin/su",
                "/data/adb/magisk",
                "/data/adb/ksu",
                "/data/adb/apatch"
            )

            val suspicious = mutableListOf<String>()

            for (path in criticalPaths) {
                try {
                    val f = java.io.File(path)
                    if (!f.exists()) continue

                    val lastMod = f.lastModified()
                    val now = System.currentTimeMillis()
                    val ageDays = (now - lastMod) / (86400000L)
                    if (ageDays < 1 && ageDays >= 0) {
                        suspicious.add("$path recently modified (<24h ago)")
                    }
                } catch (_: Exception) {}
            }

            when {
                suspicious.isNotEmpty() -> CheckResult("system_integrity", "WARN",
                    suspicious.joinToString("; "))
                else -> CheckResult("system_integrity", "PASS", "System files intact")
            }
        } catch (e: Exception) {
            CheckResult("system_integrity", "SKIP", e.message ?: "error")
        }
    }

    fun checkApplistXposed(): CheckResult = runBlocking {
        AbnormalEnvironment.check()
    }

    fun checkApplistFile(): CheckResult = runBlocking {
        FileDetection.checkAll()
    }

    fun checkNullptrZygote(): CheckResult = runBlocking {
        NTRZygotePreload.check()
    }

    fun checkNativeScan(): CheckResult {
        val findings = mutableListOf<String>()
        var skipped: String? = null
        try {
            NativeDetect.Z_a()?.let { findings.add("Z_a: $it") }
        } catch (e: UnsatisfiedLinkError) {
            skipped = e.message
        }
        try {
            NativeDetect.Z_b("/")?.let { findings.add("Z_b: $it") }
        } catch (e: UnsatisfiedLinkError) {
            skipped = e.message
        }
        return when {
            findings.isNotEmpty() -> CheckResult("native_scan", "WARN", findings.joinToString("; "), findings)
            skipped != null -> CheckResult("native_scan", "SKIP", "native library not loaded: $skipped")
            else -> CheckResult("native_scan", "PASS", "Native probes clean")
        }
    }
}
