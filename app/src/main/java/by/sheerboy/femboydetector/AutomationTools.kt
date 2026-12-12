// Automation and macro tool inventory.

package by.sheerboy.femboydetector

import android.content.Context
import android.content.pm.PackageManager
import by.sheerboy.femboydetector.model.CheckResult

object AutomationTools {

    private val PACKAGES = listOf(
        "org.autojs.autojspro",
        "org.autojs.autojs",
        "com.lmiot.autotool",
        "com.bly.dkplat",
        "com.cyjh.mobileanjian",
        "com.touchspriteent.android",
        "com.touchsprite.android",
        "com.touchelf.app",
        "com.variable.apkhook"
    )

    private val BYPASS_SUFFIXES = listOf(
        "\u200b",
        "\u200c",
        "\u200d",
        "\u00ad",
        "\u2060",
        "\uFEFF",
        "\u180e",
        "\u034f",
    )

    data class AppScanResult(
        val found: List<String>,
        val hmaHidden: List<String>,
        val bypassMethod: Map<String, String>
    )

    private fun isPackageInstalled(pm: PackageManager, pkg: String): Boolean {
        return try {
            @Suppress("DEPRECATION")
            pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)
            true
        } catch (_: PackageManager.NameNotFoundException) { false }
        catch (_: Exception) { false }
    }

    private fun scanInstalled(pm: PackageManager): Set<String> {
        return try {
            @Suppress("DEPRECATION")
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .map { it.packageName }
                .toSet()
        } catch (_: Exception) { emptySet() }
    }

    fun scan(context: Context): AppScanResult {
        val pm = context.packageManager

        val directFound = mutableListOf<String>()
        val hmaHidden   = mutableListOf<String>()
        val bypassMethod = mutableMapOf<String, String>()

        val installedSet = scanInstalled(pm)

        for (pkg in PACKAGES) {
            val directVisible = isPackageInstalled(pm, pkg)
            val inInstalled   = installedSet.contains(pkg)

            var bypassFound = false
            var usedSuffix = ""

            for (suffix in BYPASS_SUFFIXES) {
                val bypassed = try {
                    @Suppress("DEPRECATION")
                    pm.getApplicationInfo(pkg + suffix, PackageManager.GET_META_DATA)
                    true
                } catch (_: Exception) { false }

                if (bypassed) {
                    bypassFound = true
                    usedSuffix = suffix.map { "U+%04X".format(it.code) }.joinToString("")
                    break
                }
            }

            when {
                bypassFound && !directVisible -> {
                    hmaHidden.add(pkg)
                    bypassMethod[pkg] = usedSuffix
                }
                directVisible || inInstalled -> {
                    directFound.add(pkg)
                }
            }
        }

        return AppScanResult(directFound, hmaHidden, bypassMethod)
    }

    fun check(context: Context): CheckResult {
        return try {
            val r = scan(context)
            when {
                r.hmaHidden.isNotEmpty() -> {
                    val details = r.hmaHidden.map { pkg ->
                        "$pkg [bypass: ${r.bypassMethod[pkg]}]"
                    }.joinToString(", ")
                    CheckResult("automation_tools", "FAIL",
                        "HMA mismatch — hidden from PM but found via ZWC probe: $details")
                }
                r.found.isNotEmpty() -> CheckResult("automation_tools", "FAIL",
                    "Found automation/macro tools (${r.found.size}): ${r.found.joinToString(", ")}")
                else -> CheckResult("automation_tools", "PASS", "")
            }
        } catch (e: Exception) {
            CheckResult("automation_tools", "SKIP", e.message ?: "error")
        }
    }
}
