// SELinux AVC denial scan.

package by.sheerboy.femboydetector

import by.sheerboy.femboydetector.model.CheckResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

object AvcLogcat {

    private val FRAMEWORK_MARKERS = listOf(
        "ksu", "kernelsu", "sukisu",
        "magisk", "apatch",
        "zygisk", "lsposed", "riru",
        "shamiko", "tricky"
    )

    private val ROOT_PATHS = listOf(
        "/data/adb/",
        "/data/adb/magisk", "/data/adb/ksu",
        "/data/adb/ap", "/data/adb/apatch",
        "/data/adb/modules", "/data/adb/lspd", "/data/adb/riru",
        "/sbin/", "/sbin/su", "/sbin/.magisk",
        "/debug_ramdisk/",
        "/dev/magisk", "/dev/ksu", "/dev/apatch",
        "/system/bin/su", "/system/xbin/su"
    )

    private val ROOT_DAEMONS = listOf(
        "magiskd", "ksud", "apatchd", "su",
        "magiskpolicy", "resetprop"
    )

    private val ROOT_CONTEXTS = listOf(
        "u:r:su:", "u:r:magisk:", "u:r:ksu:",
        "u:object_r:magisk_file:", "u:object_r:ksu_file:",
        "u:object_r:apatch_file:",
        "u:object_r:lsposed_file:", "u:object_r:lsposed_service:"
    )

    suspend fun check(): CheckResult = withContext(Dispatchers.IO) {
        withTimeoutOrNull(5000) {
            runCheck()
        } ?: CheckResult("avc_logcat", "SKIP", "logcat timed out")
    }

    private data class AvcMatch(val reason: String, val matchedField: String)

    private fun matchAvcLine(line: String): AvcMatch? {
        val lower = line.lowercase()

        val pathMatch = ROOT_PATHS.firstOrNull { rootPath ->
            lower.contains("path=$rootPath") ||
            lower.contains("path=\"$rootPath")
        }
        if (pathMatch != null) return AvcMatch("path $pathMatch", "path")

        val daemonMatch = ROOT_DAEMONS.firstOrNull { daemon ->
            lower.contains("comm=\"$daemon\"") ||
            lower.contains("comm=$daemon ")
        }
        if (daemonMatch != null) return AvcMatch("daemon $daemonMatch", "comm")

        val contextMatch = ROOT_CONTEXTS.firstOrNull { ctx ->
            lower.contains(ctx)
        }
        if (contextMatch != null) return AvcMatch("context $contextMatch", "context")

        val keywordMatch = FRAMEWORK_MARKERS.firstOrNull { marker ->
            lower.contains(marker)
        }
        if (keywordMatch != null) return AvcMatch("keyword $keywordMatch", "keyword")

        return null
    }

    private fun runCheck(): CheckResult {
        return try {
            val proc = Runtime.getRuntime().exec(arrayOf(
                "logcat", "-d",
                "-b", "main", "-b", "system", "-b", "events", "-b", "kernel",
                "-t", "500"
            ))

            val output = proc.inputStream.bufferedReader().readText()
            proc.destroy()

            val allAvcLines = output.lines().filter { line ->
                line.contains("avc: denied") || line.contains("avc:  denied")
            }

            if (allAvcLines.isEmpty()) {
                return CheckResult("avc_logcat", "PASS", "No AVC denials found")
            }

            val pathMatches = mutableListOf<String>()
            val daemonMatches = mutableListOf<String>()
            val contextMatches = mutableListOf<String>()
            val keywordMatches = mutableListOf<String>()

            for (line in allAvcLines) {
                val match = matchAvcLine(line) ?: continue
                val sample = line.substringAfter("avc:").take(120).trim()
                when (match.matchedField) {
                    "path"    -> pathMatches.add(sample)
                    "comm"    -> daemonMatches.add(sample)
                    "context" -> contextMatches.add(sample)
                    "keyword" -> keywordMatches.add(sample)
                }
            }

            val allSuspicious = pathMatches + daemonMatches + contextMatches + keywordMatches

            if (allSuspicious.isEmpty()) {
                return CheckResult("avc_logcat", "PASS",
                    "${allAvcLines.size} AVC denials (no root markers)")
            }

            val isCritical = pathMatches.isNotEmpty() || daemonMatches.isNotEmpty()
            val sample = allSuspicious.first()
            val extras = if (allSuspicious.size > 1)
                " (+${allSuspicious.size - 1} more)" else ""

            return CheckResult("avc_logcat",
                if (isCritical) "FAIL" else "WARN",
                "Root-related AVC denial: avc:$sample$extras")

        } catch (e: Exception) {
            CheckResult("avc_logcat", "SKIP", e.message ?: "logcat unavailable")
        }
    }
}
