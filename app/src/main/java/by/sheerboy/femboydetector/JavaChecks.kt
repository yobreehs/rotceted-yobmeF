// Bootloader, build-tag and futility checks.

package by.sheerboy.femboydetector

import by.sheerboy.femboydetector.model.CheckResult

object JavaChecks {

    private fun getProp(name: String): String {
        return try {
            val p = Runtime.getRuntime().exec(arrayOf("getprop", name))
            p.inputStream.bufferedReader().readText().trim().also { p.waitFor() }
        } catch (_: Exception) { "" }
    }

    fun checkBootloaderState(): CheckResult {
        val flashLocked   = getProp("ro.boot.flash.locked")
        val verifiedState = getProp("ro.boot.verifiedbootstate")
        val verityMode    = getProp("ro.boot.veritymode")
        val secureboot    = getProp("ro.secure")
        val debuggable    = getProp("ro.debuggable")
        val buildType     = getProp("ro.build.type")
        val buildTags     = getProp("ro.build.tags")
        val vbmetaState   = getProp("ro.boot.vbmeta.device_state")
        val vbmetaHashAlg = getProp("ro.boot.vbmeta.hash_alg")
        val vbmetaDigest  = getProp("ro.boot.vbmeta.digest")
        val avbVersion    = getProp("ro.boot.avb_version")
        val warrantyBit   = getProp("ro.boot.warranty_bit")
        val warrantyBitAlt = getProp("ro.warranty_bit")
        val knoxState     = getProp("ro.boot.knox.state")
        val partitionSystem   = getProp("partition.system.verified")
        val partitionVendor   = getProp("partition.vendor.verified")
        val partitionProduct  = getProp("partition.product.verified")
        val partitionSysExt   = getProp("partition.system_ext.verified")
        val partitionOdm      = getProp("partition.odm.verified")

        val issues = mutableListOf<String>()

        if (flashLocked == "0") issues.add("flash.locked=0 (unlocked)")
        if (vbmetaState == "unlocked") issues.add("vbmeta.device_state=unlocked")
        if (verifiedState.isNotEmpty() && verifiedState !in listOf("green", "")) {
            issues.add("verifiedbootstate=$verifiedState")
        }
        if (secureboot == "0") issues.add("ro.secure=0")
        if (verityMode in listOf("disabled", "eio")) issues.add("veritymode=$verityMode")

        val partitionProps = mapOf(
            "partition.system" to partitionSystem,
            "partition.vendor" to partitionVendor,
            "partition.product" to partitionProduct,
            "partition.system_ext" to partitionSysExt,
            "partition.odm" to partitionOdm
        )
        for ((name, value) in partitionProps) {
            if (value == "0") issues.add("$name.verified=0 (disabled)")
        }

        if (warrantyBit == "1" || warrantyBitAlt == "1")
            issues.add("warranty_bit=1 (tripped)")
        if (knoxState.uppercase() == "TRIPPED")
            issues.add("knox.state=TRIPPED")

        if (buildType == "userdebug" || buildType == "eng")
            issues.add("build.type=$buildType")
        if (buildTags.contains("test-keys") || buildTags.contains("dev-keys"))
            issues.add("build.tags=$buildTags")

        if (vbmetaHashAlg.isNotEmpty() && vbmetaHashAlg !in listOf("sha256", "sha512"))
            issues.add("vbmeta.hash_alg=$vbmetaHashAlg")

        val detailParts = mutableListOf<String>()
        if (issues.isNotEmpty()) detailParts.addAll(issues)
        if (verifiedState.isNotEmpty()) detailParts.add("vb=$verifiedState")
        if (verityMode.isNotEmpty()) detailParts.add("verity=$verityMode")
        if (avbVersion.isNotEmpty()) detailParts.add("avb=$avbVersion")
        if (vbmetaDigest.isNotEmpty() && vbmetaDigest.length >= 8)
            detailParts.add("digest=${vbmetaDigest.take(8)}...")

        return if (issues.isNotEmpty())
            CheckResult("bootloader_state", "FAIL", detailParts.joinToString(", "))
        else
            CheckResult("bootloader_state", "PASS", detailParts.joinToString(", "))
    }

    fun checkSuInPath(): CheckResult {
        return try {
            val proc = Runtime.getRuntime().exec(arrayOf("which", "su"))
            val out = proc.inputStream.bufferedReader().readText().trim()
            proc.waitFor()
            if (out.isNotEmpty())
                CheckResult("su_path_env", "FAIL", "su found in PATH: $out")
            else
                CheckResult("su_path_env", "PASS", "")
        } catch (_: Exception) {
            CheckResult("su_path_env", "PASS", "")
        }
    }

    fun checkBuildTags(customRomEnabled: Boolean): CheckResult {
        val tags        = getProp("ro.build.tags")
        val fingerprint = getProp("ro.build.fingerprint").lowercase()
        val brand       = getProp("ro.product.brand").lowercase()
        val flavor      = getProp("ro.build.flavor").lowercase()

        if (tags.contains("test-keys") || tags.contains("dev-keys"))
            return CheckResult("build_tags", "FAIL", "ro.build.tags=$tags")

        if (customRomEnabled) {
            val romMarkers = listOf(
                "lineage", "crdroid", "evolutionx", "pixelexperience",
                "arrowos", "havoc", "dotosx", "resurrection", "paranoid",
                "corvus", "potato", "cherish", "nusantara", "elixir"
            )
            for (marker in romMarkers) {
                if (marker in fingerprint || marker in brand || marker in flavor)
                    return CheckResult("build_tags", "FAIL",
                        "Custom ROM detected: $marker in fingerprint")
            }
        }

        return CheckResult("build_tags", "PASS",
            if (tags.isNotEmpty()) "tags=$tags" else "")
    }

    fun checkFutileHide(): CheckResult {
        return try {
            val pipeFd = java.io.PipedOutputStream()
            val pipeIn = java.io.PipedInputStream(pipeFd)

            val mainStat = java.io.File("/proc/self/mountinfo")
            val mainCtime = mainStat.lastModified()

            val childThread = Thread {
                try {
                    val childStat = java.io.File("/proc/self/mountinfo")
                    val childCtime = childStat.lastModified()
                    val delta = Math.abs(mainCtime - childCtime)
                    pipeFd.write(if (delta > 100) 1 else 0)
                    pipeFd.flush()
                } catch (_: Exception) {
                    try { pipeFd.write(0); pipeFd.flush() } catch (_: Exception) {}
                }
            }
            childThread.start()
            childThread.join(2000)

            val result = try { pipeIn.read() } catch (_: Exception) { 0 }
            pipeIn.close()

            if (result == 1)
                CheckResult("futile_hide", "FAIL",
                    "mountinfo ctime diverges between threads — SUSFS hide detected")
            else
                CheckResult("futile_hide", "PASS", "")
        } catch (e: Exception) {
            CheckResult("futile_hide", "SKIP", e.message ?: "error")
        }
    }
}
