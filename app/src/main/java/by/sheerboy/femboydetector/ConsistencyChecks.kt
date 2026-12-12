// Cross-lens consistency checks (UID, props, signer, kernel).

package by.sheerboy.femboydetector

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import by.sheerboy.femboydetector.model.CheckResult
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.zip.ZipFile

object ConsistencyChecks {

    private fun sysprop(key: String): String? = runCatching {
        DetectorEngine.getProp(key).takeIf { it.isNotEmpty() }
    }.getOrNull()

    private fun runShellTruncated(vararg cmd: String): String? {
        var process: java.lang.Process? = null
        return try {
            process = ProcessBuilder(*cmd).redirectErrorStream(true).start()
            if (!process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly()
                process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)
                null
            } else {
                process.inputStream.bufferedReader().use { it.readText() }
                    .lineSequence().firstOrNull()?.trim()?.takeIf { it.isNotBlank() }
            }
        } catch (_: Exception) {
            process?.destroyForcibly()
            null
        }
    }

    fun checkUidCoherence(context: Context): CheckResult {
        val id = "uid_coherence"
        return try {
            val myUid = Process.myUid()
            val owner = android.system.Os.stat(context.dataDir.path).st_uid.toInt()
            if (owner != myUid) {
                CheckResult(
                    id, "FAIL",
                    "UID mismatch: process=$myUid dataDir owner=$owner",
                    listOf("process=$myUid", "dataDir owner=$owner")
                )
            } else {
                CheckResult(id, "PASS", "Process UID matches dataDir owner ($myUid)")
            }
        } catch (e: Exception) {
            CheckResult(id, "WARN", e.message ?: "uid coherence error")
        }
    }

    private fun isGsiIdentity(value: String): Boolean {
        val s = value.trim().lowercase()
        return s.startsWith("generic") || s.startsWith("mainline") ||
            s.startsWith("full-") || s.startsWith("full_") ||
            s.contains("generic_system") || s.contains("mainline_")
    }

    fun checkPropVariants(): CheckResult {
        val id = "prop_variants"
        val parts = listOf("system", "vendor", "product", "system_ext", "odm")
        data class Fam(val label: String, val baseKey: String, val partKey: String)
        val families = listOf(
            Fam("model", "ro.product.model", "ro.product.%s.model"),
            Fam("manufacturer", "ro.product.manufacturer", "ro.product.%s.manufacturer"),
            Fam("brand", "ro.product.brand", "ro.product.%s.brand"),
        )
        val diverged = mutableListOf<String>()
        for (f in families) {
            val base = sysprop(f.baseKey) ?: continue
            if (isGsiIdentity(base)) continue
            val seen = mutableSetOf(base)
            val partsWith = mutableListOf<String>()
            for (p in parts) {
                val v = sysprop(f.partKey.replace("%s", p)) ?: continue
                if (isGsiIdentity(v)) continue
                if (v != base) partsWith.add("$p=$v")
                seen.add(v)
            }
            if (seen.size > 1) {
                val suffix = if (partsWith.isNotEmpty()) " (${partsWith.joinToString(" ")})" else ""
                diverged.add("${f.label}: base=$base$suffix")
            }
        }
        return when {
            diverged.isEmpty() -> CheckResult(id, "PASS", "Partition prop variants consistent")
            else -> CheckResult(id, "WARN", "Partition prop variants diverge: ${diverged.joinToString(" ")}", diverged)
        }
    }

    fun checkPlatformSignerIdentity(context: Context): CheckResult {
        val id = "platform_signer_identity"
        val subject = platformCertificateSubject(context)
            ?: return CheckResult(id, "SKIP", "android package signing certificate unavailable")
        val org = Regex("(?:^|,)\\s*O=([^,]+)").find(subject)
            ?.groupValues?.get(1)?.trim()?.trim('"', '\\')
        val orgToken = idToken(org)
        val claimed = Build.MANUFACTURER
        val claimedToken = idToken(claimed)

        val aospTestKey = subject.contains("android@android.com", ignoreCase = true) ||
            (orgToken == "android" && subject.contains("CN=Android", ignoreCase = true))

        return when {
            aospTestKey ->
                CheckResult(id, "WARN", "AOSP test-key platform certificate (ROM build)")
            orgToken.isEmpty() ->
                CheckResult(id, "SKIP", "Platform certificate has no organization: $subject")
            claimedToken.isEmpty() ->
                CheckResult(id, "WARN", "Build.MANUFACTURER is empty")
            manufacturerEquals(org ?: "", claimed) ->
                CheckResult(id, "PASS", "Platform signer matches claimed OEM ($claimed)",
                    listOf("subject=$subject", "manufacturer=$claimed"))
            claimedToken == "google" && orgToken in KNOWN_OEMS ->
                CheckResult(
                    id, "FAIL",
                    "Claims Google/Pixel but the framework is signed by '$org' — build props are spoofed",
                    listOf("platform O=$org", "Build.MANUFACTURER=$claimed", "subject=$subject")
                )
            else ->
                CheckResult(
                    id, "WARN",
                    "Platform signer O='${org}' differs from Build.MANUFACTURER='$claimed' (unrecognized OEM alias)",
                    listOf("subject=$subject")
                )
        }
    }

    private fun platformCertificateSubject(context: Context): String? = runCatching {
        val pm = context.packageManager
        val bytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.getPackageInfo("android", PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo("android", PackageManager.GET_SIGNATURES)
                .signatures?.firstOrNull()?.toByteArray()
        }
        bytes?.let {
            (CertificateFactory.getInstance("X.509")
                .generateCertificate(it.inputStream()) as? X509Certificate)
                ?.subjectX500Principal?.name
        }
    }.getOrNull()

    fun checkLspatch(context: Context): CheckResult {
        val id = "lspatch_patched_apk"
        val pm = context.packageManager
        val pkg = context.packageName
        val runtime = context.applicationInfo
        val fromPm = runCatching {
            pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)
        }.getOrNull()

        val hard = mutableListOf<String>()
        val soft = mutableListOf<String>()

        val runtimeDir = runtime.sourceDir.orEmpty()
        val pmDir = fromPm?.sourceDir.orEmpty()
        if (runtimeDir.contains("/cache/lspatch/") || runtimeDir.contains("/lspatch/"))
            hard += "runtime sourceDir=$runtimeDir"
        if (pmDir.contains("/lspatch/"))
            hard += "PM sourceDir=$pmDir"
        if (runtimeDir.isNotEmpty() && !runtimeDir.startsWith("/data/app/") &&
            !runtimeDir.startsWith("/system/") && !runtimeDir.startsWith("/product/") &&
            !runtimeDir.startsWith("/vendor/") && !runtimeDir.startsWith("/apex/")
        ) {
            soft += "runtime sourceDir outside /data/app: $runtimeDir"
        }

        val meta = (fromPm ?: runtime).metaData
        for (key in listOf("lspatch", "fake-signature")) {
            if (meta?.containsKey(key) == true) hard += "manifest meta-data '$key'"
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val factory = (fromPm ?: runtime).appComponentFactory.orEmpty()
            if (factory.startsWith("org.lsposed.lspatch."))
                hard += "appComponentFactory=$factory"
            val rtFactory = runtime.appComponentFactory.orEmpty()
            if (rtFactory.startsWith("org.lsposed.lspatch."))
                hard += "runtime appComponentFactory=$rtFactory"
        }

        val creator = runCatching { PackageInfo.CREATOR.javaClass.name }.getOrNull().orEmpty()
        if (creator.isNotEmpty() && !creator.startsWith("android."))
            hard += "PackageInfo.CREATOR=$creator"

        for (cls in listOf(
            "org.lsposed.lspatch.loader.LSPApplication",
            "org.lsposed.lspatch.metaloader.LSPAppComponentFactoryStub",
            "org.lsposed.lspatch.share.Constants"
        )) {
            if (runCatching { Class.forName(cls) }.isSuccess)
                hard += "loaded class $cls"
        }

        val apkPaths = linkedSetOf<String>()
        if (runtimeDir.isNotEmpty()) apkPaths += runtimeDir
        if (pmDir.isNotEmpty()) apkPaths += pmDir
        runtime.splitSourceDirs?.let { apkPaths.addAll(it.toList()) }
        fromPm?.splitSourceDirs?.let { apkPaths.addAll(it.toList()) }
        for (path in apkPaths) hard += findLspatchEntries(path)

        runCatching { File("/proc/self/maps").readLines() }.getOrDefault(emptyList())
            .forEach { line ->
                if (line.contains("/assets/lspatch/") ||
                    line.contains("liblspatch.so") ||
                    line.contains("/cache/lspatch/origin/")
                ) {
                    hard += "maps: ${line.substringAfterLast(' ')}"
                    return@forEach
                }
            }

        val hardUnique = hard.distinct()
        return when {
            hardUnique.isNotEmpty() -> CheckResult(
                id, "FAIL",
                "LSPatch artifacts: ${hardUnique.first()}",
                hardUnique.take(10)
            )
            soft.isNotEmpty() -> CheckResult(id, "WARN", soft.first(), soft)
            else -> CheckResult(id, "PASS", "No LSPatch patch artifacts in this APK/process")
        }
    }

    private fun findLspatchEntries(apkPath: String): List<String> {
        val out = mutableListOf<String>()
        runCatching {
            ZipFile(File(apkPath)).use { zip ->
                val exact = setOf(
                    "assets/lspatch/config.json",
                    "assets/lspatch/loader.dex",
                    "assets/lspatch/metaloader.dex",
                    "assets/lspatch/origin.apk",
                    "assets/lspatch/loader.apk",
                    "assets/lspatch/migrate.zip"
                )
                val prefixes = listOf("assets/lspatch/modules/", "assets/lspatch/so/")
                for (e in zip.entries()) {
                    val n = e.name
                    if (n in exact || prefixes.any { n.startsWith(it) }) {
                        out += "APK entry $n"
                        if (out.size >= 3) break
                    }
                }
            }
        }
        return out
    }

    fun checkXposedModules(context: Context): CheckResult {
        val id = "xposed_module_apks"
        val pm = context.packageManager
        val modern = mutableListOf<String>()
        val legacy = mutableListOf<String>()
        val started = android.os.SystemClock.elapsedRealtime()

        val apps = runCatching {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        }.getOrElse { emptyList() }

        var scanned = 0
        for (app in apps) {
            if (scanned >= 200) break
            if (android.os.SystemClock.elapsedRealtime() - started > 2_500) break
            if (app.packageName == context.packageName) continue

            val isPureSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (app.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            if (isPureSystem) continue

            val path = app.sourceDir ?: continue
            scanned++
            runCatching {
                ZipFile(File(path)).use { zip ->
                    var modernMarker = false
                    var legacyMarker = false
                    for (e in zip.entries()) {
                        when (e.name) {
                            "META-INF/xposed/module.prop",
                            "META-INF/xposed/java_init.list",
                            "META-INF/xposed/native_init.list" -> modernMarker = true
                            "assets/xposed_init" -> legacyMarker = true
                        }
                        if (modernMarker && legacyMarker) break
                    }
                    if (modernMarker) modern += app.packageName
                    else if (legacyMarker) legacy += app.packageName
                }
            }
        }

        return when {
            modern.isNotEmpty() -> CheckResult(
                id, "FAIL",
                "Xposed module APK(s): ${modern.joinToString()}",
                modern.take(10)
            )
            legacy.isNotEmpty() -> CheckResult(
                id, "WARN",
                "Legacy Xposed module marker(s): ${legacy.joinToString()}",
                legacy.take(10)
            )
            else -> CheckResult(id, "PASS", "No Xposed module APKs found ($scanned scanned)")
        }
    }

    fun checkApiLevelConsistency(): CheckResult {
        val id = "api_level_consistency"
        fun propInt(name: String): Int? =
            DetectorEngine.getProp(name).trim().toIntOrNull()

        val fails = mutableListOf<String>()
        var evaluated = 0

        val vendor = propInt("ro.vendor.api_level")
        if (vendor != null) {
            val productFirst = propInt("ro.product.first_api_level")
                ?: Build.VERSION.SDK_INT
            if (productFirst in 20..60) {
                val boardFirst = propInt("ro.board.first_api_level")
                val boardApi = propInt("ro.board.api_level")
                val board = boardApi ?: boardFirst ?: Int.MAX_VALUE
                val derived = minOf(
                    if (productFirst < 35) productFirst
                    else 202404 + (productFirst - 35) * 100,
                    board
                )
                evaluated++
                if (derived != vendor) {
                    fails += "ro.vendor.api_level=$vendor but AOSP derivation=$derived " +
                        "(first=$productFirst boardFirst=$boardFirst boardApi=$boardApi)"
                }
            }
        }

        val device = Build.DEVICE.lowercase(Locale.ROOT)
        val expectedPixel = PIXEL_LAUNCH_API[device]
        if (expectedPixel != null && Build.MANUFACTURER.equals("Google", ignoreCase = true)) {
            val claimed = propInt("ro.product.first_api_level") ?: -1
            evaluated++
            if (claimed != expectedPixel) {
                fails += "claims Pixel '$device' (launch API $expectedPixel) " +
                    "but DEVICE_INITIAL_SDK_INT=$claimed"
            }
        }

        return when {
            fails.isNotEmpty() -> CheckResult(id, "FAIL", fails.first(), fails)
            evaluated == 0 -> CheckResult(id, "SKIP", "API-level properties not present")
            else -> CheckResult(id, "PASS", "API-level properties are self-consistent")
        }
    }

    suspend fun checkKernelUname(): CheckResult {
        val id = "kernel_uname_check"
        val lenses = linkedMapOf(
            "os.version(JVM)" to (System.getProperty("os.version")?.trim()?.takeIf { it.isNotBlank() }),
            "uname -r(sh)" to runShellTruncated("uname", "-r"),
            "uname()(native)" to DetectorEngine.kernelRelease().takeIf { it.isNotBlank() },
        )
        val present = lenses.values.filterNotNull()
        val lensParts = lenses.mapNotNull { (n, v) ->
            if (v == null) "$n=<unavailable>" else "$n=$v"
        }
        val diverge = present.size >= 2 && present.distinct().size > 1

        val native = DetectorEngine.runSingle("kernel_release")

        return when {
            diverge -> CheckResult(
                id, "FAIL",
                "Kernel release differs across lenses: ${lensParts.joinToString(" ")}",
                lensParts
            )
            native.status == "FAIL" || native.status == "WARN" ->
                CheckResult(id, native.status, native.detail.ifBlank { "Kernel anomaly" }, native.foundItems)
            native.status == "SKIP" ->
                CheckResult(id, "WARN", native.detail.ifBlank { "Kernel release unavailable" })
            present.isEmpty() ->
                CheckResult(id, "WARN", "Kernel release unavailable")
            else ->
                CheckResult(
                    id, "PASS",
                    if (native.detail.isNotBlank()) native.detail else "Kernel release consistent: ${present.first()}"
                )
        }
    }
}

private fun idToken(s: String?): String =
    s.orEmpty().lowercase(java.util.Locale.ROOT).replace(Regex("[^a-z0-9]"), "")

private fun manufacturerEquals(a: String, b: String): Boolean {
    val ta = idToken(a)
    val tb = idToken(b)
    if (ta.isEmpty() || tb.isEmpty()) return true
    val aa = OEM_ALIASES[ta] ?: ta
    val bb = OEM_ALIASES[tb] ?: tb
    return ta == tb || ta.contains(tb) || tb.contains(ta) ||
        aa == bb || aa.contains(bb) || bb.contains(aa)
}

private val OEM_ALIASES = mapOf(
    "tecno" to "transsion", "infinix" to "transsion", "itel" to "transsion",
    "cat" to "caterpillar", "nokia" to "hmd", "poco" to "xiaomi", "redmi" to "xiaomi",
    "iqoo" to "vivo", "cmf" to "nothing", "pixel" to "google",
)

private val KNOWN_OEMS = setOf(
    "samsung", "xiaomi", "motorola", "oppo", "vivo", "oneplus", "realme", "huawei",
    "honor", "sony", "asus", "lg", "htc", "zte", "tcl", "nothing", "transsion",
    "caterpillar", "hmd", "lenovo", "meizu", "nubia", "sharp", "kyocera", "fujitsu",
    "panasonic", "nec", "fairphone", "blackberry",
)

private val PIXEL_LAUNCH_API = mapOf(
    "sailfish" to 24, "marlin" to 24,
    "walleye" to 26, "taimen" to 26,
    "blueline" to 28, "crosshatch" to 28,
    "sargo" to 28, "bonito" to 28,
    "flame" to 29, "coral" to 29,
    "sunfish" to 29, "bramble" to 29,
    "redfin" to 30, "barbet" to 30,
    "oriole" to 31, "raven" to 31,
    "bluejay" to 32,
    "panther" to 33, "cheetah" to 33, "lynx" to 33,
    "felix" to 33, "tangorpro" to 33,
    "shiba" to 34, "husky" to 34, "akita" to 34,
    "tokay" to 35, "caiman" to 35, "komodo" to 35,
    "comet" to 35, "tegu" to 35
)
