// Dangerous app inventory and hiding detection.

package by.sheerboy.femboydetector

import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import by.sheerboy.femboydetector.model.CheckResult
import java.io.File
import java.util.concurrent.TimeUnit

object DangerousApps {

    private const val TAG = "DangerousApps"

    val PACKAGES = listOf(
        "com.topjohnwu.magisk",
        "io.github.huskydg.magisk",
        "io.github.huskygd.magisk",
        "io.github.vvb2060.magisk",
        "io.github.vvb2060.magisk.lite",
        "com.sukisu.ultra",
        "me.weishu.kernelsu",
        "me.weishu.exp",
        "io.github.a13e300.ksuwebui",
        "com.rifsxd.ksunext",
        "com.twj.wksu",
        "me.bmax.apatch",
        "org.lsposed.manager",
        "org.lsposed.lspatch",
        "org.meowcat.edxposed.manager",
        "de.robv.android.xposed.installer",
        "com.tsng.hidemyapplist",
        "org.frknkrc44.hma_oss",
        "com.google.android.hmal",
        "me.shingle.fridaserver",
        "com.kingo.root",
        "com.kingroot.kinguser",
        "com.koushikdutta.superuser",
        "com.noshufou.android.su",
        "com.noshufou.android.su.elite",
        "com.alephzain.framaroot",
        "com.thirdparty.superuser",
        "com.yellowes.su",
        "com.zhiqupk.root.global",
        "eu.chainfire.supersu",
        "com.mwr.dz",
        "com.ttxapps.wifiadb",
        "com.devadvance.rootcloak",
        "com.devadvance.rootcloakplus",
        "com.formyhm.hideroot",
        "com.amphoras.hidemyroot",
        "com.zachspong.temprootremovejb",
        "com.ramdroid.appquarantine",
        "com.smedialink.oneclickroot",
        "com.droidspaces.app",
        "com.rve.rvkernelmanager",
        "flar2.exkernelmanager",
        "gr.nikolasspyr.integritycheck",
        "io.github.vvb2060.keyattestation",
        "io.github.a13e300.fusefixer",
        "io.github.muntashirakon.AppManager",
        "com.coderstory.toolkit",
        "io.github.chsbuffer.revancedxposed",
        "com.saurik.substrate",
        "io.va.exposed",
        "io.va.exposed64",
        "com.virtualprotect.exposed",
        "com.sollyu.xposed.hook.model",
        "xposed.qihao.magicwx",
        "com.soft.apk008v",
        "com.soft.apk008Tool",
        "bin.mt.plus",
        "com.android1500.androidfaker",
        "com.sanfengandroid.datafilter",
        "com.android.fcamera"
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
        val bypassMethod: Map<String, String>,
        val fsHidden: List<String>,
        val fsZwcHidden: List<String>,
        val fsCodepointHidden: List<String>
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

    private const val ZERO_WIDTH_SPACE = "\u200B"
    private const val PROCESS_TIMEOUT_SECONDS = 5L

    private val IGNORABLE_CODE_POINTS = listOf(
        "\u00AD",
        "\uFE02",
        "\uFE0F",
        "\uFEFF",
        "\uFFA0",
    )

    private fun safeExists(path: String): Boolean {
        return try {
            File(path).exists()
        } catch (_: SecurityException) { false }
        catch (_: Exception) { false }
    }

    private fun execDirectoryListing(
        vararg command: String,
        timeoutSeconds: Long = PROCESS_TIMEOUT_SECONDS,
    ): Set<String> {
        var process: Process? = null
        return try {
            val running = ProcessBuilder(command.toList())
                .redirectErrorStream(true)
                .start()
            process = running
            val result = java.util.Collections.synchronizedSet(linkedSetOf<String>())
            val reader = kotlin.concurrent.thread(
                start = true, isDaemon = true, name = "dir-listing"
            ) {
                runCatching {
                    running.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            val dirName = line.trim()
                            if (dirName.isNotEmpty() && dirName != "." && dirName != "..") {
                                result += dirName
                            }
                        }
                    }
                }
            }
            if (!running.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                running.destroyForcibly()
                running.waitFor(2, TimeUnit.SECONDS)
                reader.join(1000)
                return emptySet()
            }
            reader.join(2000)
            synchronized(result) { result.toSet() }
        } catch (_: Exception) {
            emptySet()
        } finally {
            process?.destroy()
        }
    }

    private fun enumerateAndroidDirsByZeroWidthBypass(): Set<String> {
        val basePath = "/sdcard/Android/data/"
        val bypassPath = basePath.dropLast(1) + ZERO_WIDTH_SPACE + basePath.last()
        return execDirectoryListing("ls", bypassPath)
    }

    private fun enumerateAndroidDirsByIgnorableCodePoints(): Set<String> {
        val dirs = linkedSetOf<String>()
        val targetDirs = listOf("/sdcard/Android/data", "/sdcard/Android/obb")

        targetDirs.forEach { targetPath ->
            for (bypassChar in IGNORABLE_CODE_POINTS) {
                if (dirs.size > 50) break
                val bypassPaths = listOf(
                    "$targetPath$bypassChar/",
                    "/sdcard/${bypassChar}Android/${targetPath.substringAfterLast("/")}",
                    "/sdcard$bypassChar/Android/${targetPath.substringAfterLast("/")}",
                )
                bypassPaths.forEach { bypassPath ->
                    dirs += execDirectoryListing("ls", bypassPath, timeoutSeconds = 1L)
                    if (dirs.isNotEmpty()) return@forEach
                }
                if (dirs.isNotEmpty()) break
            }
        }

        return dirs
    }

    private fun checkFsPresence(pkg: String): Boolean {
        val paths = listOf(
            "/storage/emulated/0/Android/data/$pkg",
            "/data/user/0/$pkg"
        )
        if (paths.any { safeExists(it) }) return true

        val appDir = File("/data/app")
        val appDirExists = try {
            appDir.exists() && appDir.isDirectory
        } catch (_: SecurityException) { false }

        if (appDirExists) {
            val match = try {
                appDir.list()?.any { it.startsWith(pkg) } ?: false
            } catch (_: SecurityException) { false }
            if (match) return true
        }

        return false
    }

    fun scan(context: Context): AppScanResult {
        val pm = context.packageManager

        val directFound = mutableListOf<String>()
        val hmaHidden   = mutableListOf<String>()
        val bypassMethod = mutableMapOf<String, String>()
        val fsHidden    = mutableListOf<String>()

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

                if (bypassFound) break
                if (bypassed) {
                    bypassFound = true
                    usedSuffix = suffix.map { "U+%04X".format(it.code) }.joinToString("")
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
                else -> {
                    val fsPresent = checkFsPresence(pkg)
                    if (fsPresent) {
                        fsHidden.add(pkg)
                    }
                }
            }
        }

        val packagesSet = PACKAGES.toSet()

        val zwcFsHiddenRaw = enumerateAndroidDirsByZeroWidthBypass()
        Log.d(TAG, "ZWC bypass raw results: ${zwcFsHiddenRaw.size} entries: $zwcFsHiddenRaw")
        val zwcFsHidden = zwcFsHiddenRaw
            .filter { it in packagesSet && it !in directFound && it !in hmaHidden }
            .also { pkgs ->
                for (pkg in pkgs) {
                    if (pkg !in fsHidden) fsHidden.add(pkg)
                }
            }

        val codepointFsHiddenRaw = enumerateAndroidDirsByIgnorableCodePoints()
        Log.d(TAG, "CodePoint bypass raw results: ${codepointFsHiddenRaw.size} entries: $codepointFsHiddenRaw")
        val codepointFsHidden = codepointFsHiddenRaw
            .filter { it in packagesSet && it !in directFound && it !in hmaHidden && it !in zwcFsHidden }
            .also { pkgs ->
                for (pkg in pkgs) {
                    if (pkg !in fsHidden) fsHidden.add(pkg)
                }
            }

        return AppScanResult(directFound, hmaHidden, bypassMethod, fsHidden, zwcFsHidden, codepointFsHidden)
    }

    fun check(context: Context): CheckResult {
        return try {
            val r = scan(context)
            when {
                r.hmaHidden.isNotEmpty() -> {
                    val details = r.hmaHidden.map { pkg ->
                        "$pkg [bypass: ${r.bypassMethod[pkg]}]"
                    }.joinToString(", ")
                    CheckResult("dangerous_apps", "FAIL",
                        "HMA mismatch — hidden from PM but found via ZWC probe: $details")
                }
                r.found.isNotEmpty() -> CheckResult("dangerous_apps", "FAIL",
                    "Found (${r.found.size}): ${r.found.joinToString(", ")}")
                r.fsZwcHidden.isNotEmpty() || r.fsCodepointHidden.isNotEmpty() -> {
                    val allFsHidden = r.fsZwcHidden + r.fsCodepointHidden
                    val method = when {
                        r.fsZwcHidden.isNotEmpty() && r.fsCodepointHidden.isNotEmpty() -> "ZWC + CodePoint"
                        r.fsZwcHidden.isNotEmpty() -> "ZWC"
                        else -> "CodePoint"
                    }
                    CheckResult("dangerous_apps", "WARN",
                        "FS/PM mismatch — hidden from PackageManager but found on filesystem via $method (${allFsHidden.size}): ${allFsHidden.joinToString(", ")}")
                }
                r.fsHidden.isNotEmpty() -> {
                    val details = r.fsHidden.joinToString(", ")
                    CheckResult("dangerous_apps", "WARN",
                        "FS/PM mismatch — hidden from PackageManager but present on filesystem (${r.fsHidden.size}): $details")
                }
                else -> CheckResult("dangerous_apps", "PASS", "")
            }
        } catch (e: Exception) {
            CheckResult("dangerous_apps", "SKIP", e.message ?: "error")
        }
    }
}
