// Mock-location app inventory.

package by.sheerboy.femboydetector

import android.content.Context
import android.content.pm.PackageManager
import by.sheerboy.femboydetector.model.CheckResult

object MockLocationApps {

    private val PACKAGES = listOf(
        "com.mockgps.outside.ui",
        "com.tim.apps.mockgps",
        "com.huichongzi.locationmocke",
        "com.huichongzi.locationmocker",
        "com.lxzs",
        "com.gsxz.location",
        "net.anylocation",
        "top.a1024bytes.mockloc.ca.pro",
        "com.deniu.daniu",
        "com.lerist.fakelocation",
        "com.evezzon.fakegps"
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
                    CheckResult("mock_location_apps", "FAIL",
                        "HMA mismatch — hidden from PM but found via ZWC probe: $details")
                }
                r.found.isNotEmpty() -> CheckResult("mock_location_apps", "FAIL",
                    "Found mock location apps (${r.found.size}): ${r.found.joinToString(", ")}")
                else -> CheckResult("mock_location_apps", "PASS", "")
            }
        } catch (e: Exception) {
            CheckResult("mock_location_apps", "SKIP", e.message ?: "error")
        }
    }
}
