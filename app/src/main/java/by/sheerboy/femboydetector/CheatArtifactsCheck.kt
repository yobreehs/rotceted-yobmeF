// Suspicious artifact scan.

package by.sheerboy.femboydetector

import android.app.Application
import android.system.Os
import by.sheerboy.femboydetector.model.CheckResult

object CheatArtifactsCheck {

    private val FILE_PATHS = listOf(
        "/data/nh", "/data/nh2", "/data/nh3", "/data/nh4", "/data/nh5", "/data/nh6", "/data/nh.ko",
        "/data/jz", "/data/jz.sh",
        "/data/system/orange", "/data/system/orange-kernel", "/data/system/orange_kernel",
        "/data/system/orange/kernel", "/data/system/orangekernel",
        "/data/system/xydriver.ko", "/data/system/1iboxmem.so", "/data/system/liborangeinit.so",
        "/data/system/thanos", "/data/system/thanox", "/data/system/out",
        "/data/scene.ko", "/data/omarea.ko", "/data/vtools.ko",
        "/data/gamepad_driver.so", "/data/local/tmp/gamepad_driver.so",
        "/system/lib/hid/gamepad_driver.so", "/data/.gamepad_driver_installed",
        "/dev/Bing", "/data/BingPUBG", "/data/BingHPJY",
        "/data/单发枪配置.txt", "/data/物资.txt", "/data/BY物资", "/data/A内核.ini", "/data/落叶配置",
        "/data/Scene", "/data/Scene5", "/data/Scene6", "/data/scene",
        "/data/scene/config.cfg", "/data/scene/game.cfg", "/data/scene/performance.cfg", "/data/scene/power.cfg",
        "/data/omarea", "/data/omarea/config.ini", "/data/vtools", "/data/vtools/config.ini",
        "/data/HPX", "/data/HPY", "/data/system/HPX", "/data/system/HPY", "/data/PBX", "/data/out",
        "/data/data/88imei", "/data/data/88km", "/data/data/imei", "/data/data/km",
        "/data/data/PBX", "/data/data/out",
        "/sdcard/km", "/sdcard/imei", "/sdcard/M3u898k", "/sdcard/rlgg", "/sdcard/elgg",
        "/storage/emulated/0/elgg", "/storage/emulated/0/Scene", "/storage/emulated/0/omarea",
        "/storage/emulated/0/vtools", "/storage/emulated/0/Han.GJZS", "/storage/emulated/0/BY",
        "/storage/emulated/0/MT2", "/storage/emulated/0/apks",
        "/storage/emulated/0/Download/advanced", "/storage/emulated/0/Documents/advanced",
        "/data/apple", "/data/lolcat", "/data/incremiopcvb", "/data/tmp", "/data/vm",
        "/data/system/AppRetention", "/data/system/NoActive", "/data/system/Freezer",
        "/data/local/stryker", "/data/local/MIO", "/data/DNA", "/data/local/luckys",
        "/data/swap_config.conf", "/dev/cpuset/AppOpt", "/dev/cpuset/scene-daemon",
        "/storage/emulated/0/Android/naki",
        "/storage/emulated/0/Android/Clash",
        "/storage/emulated/0/Android/Yume-Yunyun",
    )

    private const val OMWARE_PKG = "com.omarea."

    private val OMWARE_SUBS = listOf(
        "adj", "boot", "cpu", "gpu", "heart", "ifw", "installer", "io", "monitor",
        "net", "perf", "pro", "scene", "store", "thermal", "toolkit", "vm", "vtools", "xtask",
    )

    private val PACKAGES = listOf(
        "com.scene.manager", "com.scene.assistant",
        "com.jingmatrix.vector", "com.qihoo.magic", "com.lody.virtual",
        "com.excelliance.dualaid", "com.excelliance.multi", "com.lbe.parallel",
        "com.parallel.space", "com.kingouser.com",
        "com.amphoras.hidemyroot", "com.amphoras.hidemyrootadfree",
        "com.devadvance.rootcloak", "com.devadvance.rootcloakplus",
        "com.dergoogler.mmrl", "com.taichi.dreamland", "com.swift.sandhook",
        "com.saurik.substrate", "com.solohsu.android", "com.solohsu.xposed",
    )

    private fun exists(path: String): Boolean = runCatching { Os.lstat(path); true }.getOrDefault(false)

    fun check(app: Application): CheckResult {
        val id = "cheat_artifacts"
        val pm = app.packageManager
        val found = mutableListOf<String>()

        FILE_PATHS.forEach { if (exists(it)) found.add(it) }

        for (sub in OMWARE_SUBS) {
            val pkg = OMWARE_PKG + sub
            if (runCatching { pm.getPackageInfo(pkg, 0) }.isSuccess) found.add(pkg)
            if (exists("/storage/emulated/0/Android/data/$pkg")) found.add("Android/data/$pkg")
            if (exists("/storage/emulated/0/Android/obb/$pkg")) found.add("Android/obb/$pkg")
        }

        for (p in PACKAGES) {
            if (runCatching { pm.getPackageInfo(p, 0) }.isSuccess) found.add(p)
        }

        return when {
            found.isEmpty() -> CheckResult(id, "PASS", "No suspicious artifacts")
            else -> CheckResult(id, "WARN", "Suspicious artifacts present: ${found.toSortedSet().joinToString(" ")}", found.toSortedSet().toList())
        }
    }
}
