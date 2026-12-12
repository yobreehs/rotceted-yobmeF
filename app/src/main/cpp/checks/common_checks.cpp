// Root paths, build tags and app data checks.

#include "../include/detector_types.h"
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>
#include <vector>
#include <string>

static const char* SU_PATHS[] = {
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/system/sd/xbin/su",
    "/system/bin/failsafe/su",
    "/data/local/xbin/su",
    "/data/local/bin/su",
    "/data/local/su",
    "/su/bin/su",
    "/system/usr/we-need-root/su",
    "/system/bin/.ext/su",
    "/dev/su",
    "/cache/su",
    "/data/su",
    "/system/app/Superuser.apk",
    nullptr
};

CheckResult check_su_paths() {
    CheckResult result;
    result.id = "su_paths";
    result.status = CheckStatus::PASS;

    for (int i = 0; SU_PATHS[i]; i++) {
        struct stat st;
        if (stat(SU_PATHS[i], &st) == 0) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(SU_PATHS[i]);
        }
    }

    if (!result.found_items.empty()) {
        result.detail = "Found su: ";
        for (size_t i = 0; i < result.found_items.size(); i++) {
            result.detail += result.found_items[i] + (i == result.found_items.size() - 1 ? "" : ", ");
        }
    }

    return result;
}

CheckResult check_data_adb() {
    CheckResult result;
    result.id = "data_adb";
    result.status = CheckStatus::PASS;

    const char* paths[] = { "/data/adb/magisk", "/data/adb/ksu", "/data/adb/apatch", nullptr };
    for (int i = 0; paths[i]; i++) {
        struct stat st;
        if (stat(paths[i], &st) == 0) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(paths[i]);
        }
    }

    if (!result.found_items.empty()) {
        result.detail = "Found artifacts: ";
        for (size_t i = 0; i < result.found_items.size(); i++) {
            result.detail += result.found_items[i] + (i == result.found_items.size() - 1 ? "" : ", ");
        }
    }

    return result;
}

#include <sys/system_properties.h>

CheckResult check_build_tags() {
    CheckResult result;
    result.id = "build_tags";
    result.status = CheckStatus::PASS;

    char value[PROP_VALUE_MAX];
    if (__system_property_get("ro.build.tags", value) > 0) {
        if (strstr(value, "test-keys") || strstr(value, "dev-keys")) {
            result.status = CheckStatus::FAIL;
            result.detail = "ro.build.tags contains " + std::string(value);
        }
    }

    return result;
}

static const char* ROOT_BINARY_PATHS[] = {
    "/system/bin/su", "/system/xbin/su", "/sbin/su",
    "/system/sd/xbin/su", "/system/bin/failsafe/su",
    "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
    "/su/bin/su", "/system/usr/we-need-root/su", "/system/bin/.ext/su",
    "/dev/su", "/cache/su",
    "/data/adb/magisk", "/data/adb/ksu", "/data/adb/apatch",
    "/data/adb/ap", "/data/adb/ap/bin/apd", "/data/adb/ap/bin/kpatch",
    "/data/adb/ap/bin/busybox", "/data/adb/ap/modules.img",
    "/data/adb/ap/version", "/data/adb/ap/package_config",
    "/data/adb/apd", "/data/adb/kpatch",
    "/debug_ramdisk/shamiko/module.prop", "/debug_ramdisk/su",
    "/data/adb/riru/modules/dreamland", "/data/adb/riru/modules/edxp.prop",
    "/data/adb/lspd",
    "/system/bin/inject", "/system/bin/inject64",
    "/system/vendor/bin/inject", "/system/vendor/bin/inject64",
    "/cache/magisk.log", "/cache/.disable_magisk", "/data/magisk.apk",
    "/dev/magisk/img", "/sbin/.magisk",
    "/system/lib64/libzygisk.so", "/system/lib64/libzygisk_loader.so",
    "/system/usr/we-need-root", "/system/bin/.ext",
    "/system/etc/init/11-magisk.rc", "/system/etc/init/99-magisk.rc",
    "/data/magisk.img", "/cache/.magisk", "/system/bin/magisk",
    "/system/xbin/magisk", "/dev/magisk", "/sbin/magisk",
    "/system/etc/init/apatch.rc",
    "/data/adb/resetprop", "/data/local/tmp/resetprop",
    "/sbin/resetprop", "/system/bin/resetprop", "/system/xbin/resetprop",
    "/sys/kernel/ksu", "/dev/ksu", "/dev/apatch",
    "/dev/.safemode",
    "/system/app/Superuser.apk",
    "/system/xposed.prop",
    "/system/framework/XposedBridge.jar",
    "/system/framework/edxp.jar",
    "/system/framework/lspd.dex",
    "/system/lib/libxposed_art.so", "/system/lib64/libxposed_art.so",
    "/system/lib/libriru_edxp.so", "/system/lib64/libriru_edxp.so",
    "/system/lib/libwhale.edxp.so", "/system/lib64/libwhale.edxp.so",
    "/system/lib/libmemtrack_real.so", "/system/lib64/libmemtrack_real.so",
    "/system/bin/app_process_xposed",
    "/system/bin/app_process32_xposed", "/system/bin/app_process64_xposed",
    "/system/bin/app_process32_orig", "/system/bin/app_process64_orig",
    "/system/bin/dex2oat_xposed", "/system/bin/patchoat_xposed",
    "/dev/zygisk", "/data/adb/zygisk",
    "/data/adb/lite_modules", "/data/adb/lite_modules/zygisk",
    "/data/adb/modules/zygisk_lsposed", "/data/adb/modules/riru_lsposed",
    "/data/adb/modules/riru-core", "/data/adb/modules/lsposed",
    "/data/adb/edxp", "/data/misc/riru", "/data/adb/riru",
    "/data/unencrypted/magisk/riru_lsposed",
    "/data/magisk/resetprop", "/sbin/.magisk/modules/riru_lsposed",
    "/system/lib/libsuperuser.so", "/system/lib64/libsuperuser.so",
    nullptr
};

CheckResult check_root_paths() {
    CheckResult result;
    result.id = "root_paths";
    result.status = CheckStatus::PASS;

    for (int i = 0; ROOT_BINARY_PATHS[i]; i++) {
        struct stat st;
        if (stat(ROOT_BINARY_PATHS[i], &st) == 0) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(ROOT_BINARY_PATHS[i]);
        }
    }

    struct statfs sfs;
    if (statfs("/sbin", &sfs) == 0 && (unsigned long)sfs.f_type == 0x01021994UL) {
        result.status = CheckStatus::FAIL;
        result.found_items.push_back("/sbin (tmpfs)");
    }

    if (!result.found_items.empty()) {
        result.detail = "Found: " + result.found_items[0];
        if (result.found_items.size() > 1)
            result.detail += " (+" + std::to_string(result.found_items.size() - 1) + " more)";
    }

    return result;
}

static const char* DATA_DIR_MARKERS[] = {
    "/data/data/com.topjohnwu.magisk",
    "/data/data/io.github.huskydg.magisk",
    "/data/data/io.github.huskygd.magisk",
    "/data/data/io.github.vvb2060.magisk",
    "/data/data/io.github.vvb2060.magisk.lite",
    "/data/data/com.sukisu.ultra",
    "/data/data/me.weishu.kernelsu",
    "/data/data/me.weishu.exp",
    "/data/data/io.github.a13e300.ksuwebui",
    "/data/data/com.rifsxd.ksunext",
    "/data/data/com.twj.wksu",
    "/data/data/me.bmax.apatch",
    "/data/data/org.lsposed.manager",
    "/data/data/org.lsposed.lspatch",
    "/data/data/org.meowcat.edxposed.manager",
    "/data/data/de.robv.android.xposed.installer",
    "/data/data/com.tsng.hidemyapplist",
    "/data/data/org.frknkrc44.hma_oss",
    "/data/data/com.google.android.hmal",
    "/data/data/me.shingle.fridaserver",
    "/data/data/com.kingo.root",
    "/data/data/com.kingroot.kinguser",
    "/data/data/com.koushikdutta.superuser",
    "/data/data/com.noshufou.android.su",
    "/data/data/com.noshufou.android.su.elite",
    "/data/data/com.alephzain.framaroot",
    "/data/data/com.thirdparty.superuser",
    "/data/data/com.yellowes.su",
    "/data/data/com.zhiqupk.root.global",
    "/data/data/eu.chainfire.supersu",
    "/data/data/com.mwr.dz",
    "/data/data/ru.maximoff.apktool",
    "/data/data/com.ttxapps.wifiadb",
    "/data/data/com.devadvance.rootcloak",
    "/data/data/com.devadvance.rootcloakplus",
    "/data/data/com.formyhm.hideroot",
    "/data/data/com.amphoras.hidemyroot",
    "/data/data/com.zachspong.temprootremovejb",
    "/data/data/com.ramdroid.appquarantine",
    "/data/data/com.smedialink.oneclickroot",
    "/data/data/com.droidspaces.app",
    "/data/data/com.rve.rvkernelmanager",
    "/data/data/flar2.exkernelmanager",
    "/data/data/gr.nikolasspyr.integritycheck",
    "/data/data/io.github.vvb2060.keyattestation",
    "/data/data/io.github.a13e300.fusefixer",
    "/data/data/io.github.muntashirakon.AppManager",
    "/data/data/com.coderstory.toolkit",
    "/data/data/io.github.chsbuffer.revancedxposed",
    "/data/data/com.saurik.substrate",
    "/data/data/io.va.exposed",
    "/data/data/io.va.exposed64",
    "/data/data/com.virtualprotect.exposed",
    "/data/data/com.sollyu.xposed.hook.model",
    "/data/data/xposed.qihao.magicwx",
    "/data/user_de/0/com.topjohnwu.magisk",
    "/data/data/me.phh.superuser",
    "/data/user_de/0/org.lsposed.manager",
    "/data/data/moe.lsposed/dexm/lsposed.dex",
    "/data/misc/profiles/ref/org.lsposed.manager",
    "/config/sdcardfs/org.lsposed.manager",
    nullptr
};

CheckResult check_data_dir_markers() {
    CheckResult result;
    result.id = "data_dir_markers";
    result.status = CheckStatus::PASS;

    for (int i = 0; DATA_DIR_MARKERS[i]; i++) {
        struct stat st;
        if (stat(DATA_DIR_MARKERS[i], &st) == 0) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(DATA_DIR_MARKERS[i]);
        }
    }

    if (!result.found_items.empty()) {
        result.detail = "Found: " + result.found_items[0];
        if (result.found_items.size() > 1)
            result.detail += " (+" + std::to_string(result.found_items.size() - 1) + " more)";
    }

    return result;
}
