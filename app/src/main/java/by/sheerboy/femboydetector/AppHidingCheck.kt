// Package hiding detection (HMA / SUSFS hide_uid / Shamiko).

package by.sheerboy.femboydetector

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import by.sheerboy.femboydetector.model.CheckResult
import java.io.File
import java.util.concurrent.TimeUnit

object AppHidingCheck {

    private val HMA_PACKAGES = listOf(
        "com.tsng.hidemyapplist",
        "org.frknkrc44.hma_oss",
    )

    private val ROOT_TOOLS = listOf(
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "me.bmax.apatch",
        "org.lsposed.manager",
        "org.lsposed.lspatch",
        "de.robv.android.xposed.installer",
    )

    private val SETTINGS_PKG_KEYS = listOf(
        "default_input_method",
        "enabled_input_methods",
        "enabled_accessibility_services",
        "accessibility_service",
        "enabled_notification_listeners",
        "voice_interaction_service",
        "assistant",
        "credential_service",
        "autofill_service",
        "tts_default_synth",
    )

    private val PKG_NAME_RE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    private fun statAppUid(path: String): Int? = try {
        Os.stat(path).st_uid
    } catch (_: ErrnoException) {
        null
    }

    fun checkSettingsReferencedPackages(context: Context): CheckResult {
        val id = "settings_pkg_visibility"
        val pm = context.packageManager

        val canSeeAll = pm.checkPermission(
            "android.permission.QUERY_ALL_PACKAGES", context.packageName
        ) == PackageManager.PERMISSION_GRANTED
        if (!canSeeAll) {
            return CheckResult(
                id, "SKIP",
                "QUERY_ALL_PACKAGES not granted; package-visibility filter would false-positive"
            )
        }

        val refs = LinkedHashMap<String, MutableSet<String>>()
        for (key in SETTINGS_PKG_KEYS) {
            val raw = try {
                Settings.Secure.getString(context.contentResolver, key)
            } catch (_: Throwable) {
                null
            } ?: continue

            for (token in raw.split(':', ';', ',')) {
                val pkg = token.trim().substringBefore('/').substringBefore(' ')
                if (pkg.isEmpty() || pkg == "android" || pkg == context.packageName)
                    continue
                if (!PKG_NAME_RE.matches(pkg)) continue
                refs.getOrPut(pkg) { mutableSetOf() }.add(key)
            }
        }

        if (refs.isEmpty()) {
            return CheckResult(id, "PASS", "No package references in secure settings")
        }

        val userDataBase = File(context.applicationInfo.dataDir).parentFile
            ?: return CheckResult(id, "SKIP", "data dir base unavailable")

        val hidden = mutableListOf<String>()
        for ((pkg, sources) in refs) {
            val visible = try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
            if (visible) continue

            val uid = statAppUid(File(userDataBase, pkg).absolutePath)
                ?: statAppUid("/data/data/$pkg")
                ?: continue
            if (uid % 100000 !in 10000..19999) continue

            hidden.add("$pkg (uid $uid, ${sources.joinToString(",")})")
        }

        if (hidden.isEmpty()) {
            return CheckResult(
                id, "PASS",
                "All Settings.Secure packages are PackageManager-visible"
            )
        }

        return CheckResult(
            id, "WARN",
            "Package(s) referenced by Settings.Secure but invisible to PackageManager " +
                "while their data dir exists: ${hidden.size}",
            hidden.take(8)
        )
    }

    private fun runPm(vararg args: String): String? {
        var proc: Process? = null
        return try {
            val process = ProcessBuilder("/system/bin/pm", *args)
                .redirectErrorStream(true).start()
            proc = process
            val out = java.util.concurrent.atomic.AtomicReference<String?>(null)
            val reader = kotlin.concurrent.thread(
                start = true, isDaemon = true, name = "pm-reader"
            ) {
                out.set(runCatching {
                    process.inputStream.bufferedReader().use { it.readText() }
                }.getOrNull())
            }
            val finished = process.waitFor(6, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                process.waitFor(2, TimeUnit.SECONDS)
                reader.join(1000)
                null
            } else {
                reader.join(2000)
                out.get()
            }
        } catch (_: Exception) {
            proc?.destroyForcibly()
            null
        }
    }

    private val UID_RE = Regex("""package:(\S+)\s+uid:(\d+)""")

    private const val KNOWN_FLAGS = PackageManager.MATCH_UNINSTALLED_PACKAGES or
        PackageManager.MATCH_DISABLED_COMPONENTS or
        PackageManager.MATCH_DISABLED_UNTIL_USED_COMPONENTS

    private fun runPmListU(): Map<String, Int>? = try {
        val out = runPm("list", "packages", "-U") ?: return null
        val map = HashMap<String, Int>()
        out.lineSequence().forEach { line ->
            UID_RE.find(line.trim())?.let { m ->
                map[m.groupValues[1]] = m.groupValues[2].toIntOrNull() ?: -1
            }
        }
        if (map.isEmpty()) null else map
    } catch (_: Exception) {
        null
    }

    private fun isThemePackage(pkg: String): Boolean =
        pkg.endsWith(".wallpapermulti") ||
            pkg.contains(".overlay") ||
            pkg.startsWith("com.android.theme.")

    fun check(app: Application): CheckResult {
        val id = "pkg_hiding"
        return try {
            val pm = app.packageManager
            val installFlags = PackageManager.MATCH_DISABLED_COMPONENTS or
                PackageManager.MATCH_DISABLED_UNTIL_USED_COMPONENTS
            val installed = pm.getInstalledApplications(installFlags)
            val shown = installed.map { it.packageName }.toHashSet()
            val shownUids = installed.map { it.uid }.toHashSet()
            val uidMap = runPmListU()

            if (uidMap == null) {
                return CheckResult(
                    id, "WARN",
                    "pm list unavailable — hiding check skipped (in-process list only)"
                )
            }

            val groundTruth = uidMap.keys
            val alive = DetectorEngine.aliveUids().toHashSet()
            val uidToPkg = uidMap.entries.associate { (pkg, u) -> u to pkg }

            val hiddenKnown = (groundTruth - shown).filter { pkg ->
                try {
                    pm.getPackageInfo(pkg, KNOWN_FLAGS)
                    false
                } catch (_: PackageManager.NameNotFoundException) {
                    true
                }
            }.toSortedSet()

            val hiddenLive = hiddenKnown.filter { pkg ->
                val u = uidMap[pkg]
                u != null && u > 0 && u in alive
            }
            val hiddenLiveSet = hiddenLive.toHashSet()
            val hidden = hiddenKnown
                .filter { it in hiddenLiveSet || !isThemePackage(it) }
                .toSortedSet()

            val aliveUidsUnmapped = alive
                .filter { it !in shownUids && it !in uidToPkg }
                .sorted()

            val hmaLive = hiddenLive.filter { it in HMA_PACKAGES }
            val toolLive = hiddenLive.filter { it in ROOT_TOOLS }
            val otherLive = hiddenLive.filter { it !in HMA_PACKAGES && it !in ROOT_TOOLS }

            fun label(pkg: String): String {
                val u = uidMap[pkg]
                return if (u != null && u > 0) "$pkg(uid=$u)" else pkg
            }

            val liveItems = (hmaLive + toolLive + otherLive).map { label(it) }
            val deadItems = (hidden - hiddenLiveSet).toList()
            val allItems = liveItems +
                aliveUidsUnmapped.map { "uid=$it" } +
                deadItems

            when {
                hmaLive.isNotEmpty() -> CheckResult(
                    id, "FAIL",
                    "HMA hides itself and its uid answers getpriority(PRIO_USER) — process alive: " +
                        hmaLive.joinToString(" ") { label(it) },
                    allItems
                )
                toolLive.isNotEmpty() -> CheckResult(
                    id, "FAIL",
                    "Hidden root tool with a live process (getpriority uid bug): " +
                        toolLive.joinToString(" ") { label(it) },
                    allItems
                )
                otherLive.isNotEmpty() || aliveUidsUnmapped.isNotEmpty() -> CheckResult(
                    id, "WARN",
                    "Running processes of hidden packages — not necessarily HMA: " +
                        (otherLive.map { label(it) } + aliveUidsUnmapped.map { "uid=$it" })
                            .joinToString(" "),
                    allItems
                )
                hidden.isNotEmpty() -> CheckResult(
                    id, "WARN",
                    "Hidden from PackageManager: ${hidden.joinToString(" ")} — not necessarily HMA" +
                        " (no live process; could be Shamiko-style or getpriority faked)",
                    allItems
                )
                else -> {
                    val aliveTools = ROOT_TOOLS.filter { pkg ->
                        val u = uidMap[pkg]
                        u != null && u > 0 && u in alive
                    }
                    CheckResult(
                        id, "PASS",
                        if (aliveTools.isEmpty()) {
                            "Package lists agree (${shown.size} installed, nothing hidden)"
                        } else {
                            "Package lists agree; getpriority sweep sees a live process of " +
                                aliveTools.joinToString(" ") { label(it) }
                        },
                        aliveTools.map { label(it) }
                    )
                }
            }
        } catch (e: Exception) {
            CheckResult(id, "WARN", e.message ?: "package hiding check error")
        }
    }
}
