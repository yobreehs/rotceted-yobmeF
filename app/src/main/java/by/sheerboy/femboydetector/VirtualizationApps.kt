// Virtualization app inventory.

package by.sheerboy.femboydetector

import android.content.Context
import android.content.pm.PackageManager
import by.sheerboy.femboydetector.model.CheckResult

object VirtualizationApps {

    private val PACKAGES = listOf(
        "com.lody.virtual",
        "com.qihoo.magic",
        "com.qihoo.magic.xposed",
        "com.vmos.app",
        "com.xunrui.duokai_box",
        "com.duokaiqi.virtual",
        "com.hy.clone",
        "cn.chuci.and.wkfenshen",
        "com.x8zs.sandbox",
        "com.yiqiang.xmaster",
        "com.deniu.multi",
        "com.lbe.parallel",
        "com.excelliance.dualaid",
        "io.virtualapp"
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
                    CheckResult("virtualization_apps", "FAIL",
                        "HMA mismatch — hidden from PM but found via ZWC probe: $details")
                }
                r.found.isNotEmpty() -> CheckResult("virtualization_apps", "FAIL",
                    "Found virtualization/multi-instance apps (${r.found.size}): ${r.found.joinToString(", ")}")
                else -> CheckResult("virtualization_apps", "PASS", "")
            }
        } catch (e: Exception) {
            CheckResult("virtualization_apps", "SKIP", e.message ?: "error")
        }
    }
}
