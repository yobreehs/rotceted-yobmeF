// getauxval and dl_iterate probes.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <link.h>
#include <errno.h>
#include <string>
#include <vector>
#include <cstdint>

static bool check_getauxval_at_secure(std::string& detail) {
    unsigned long secure = getauxval(AT_SECURE);
    if (secure == 0) return false;

    detail = "AT_SECURE=1 — unsafe environment detected (LD_PRELOAD/setuid tampering)";
    return true;
}

static bool check_getauxval_platform(std::string& detail) {
    const char* platform = (const char*)getauxval(AT_PLATFORM);
    if (!platform) return false;

    if (strcmp(platform, "aarch64") != 0 &&
        strcmp(platform, "armv8l") != 0) {
        detail = std::string("Unexpected AT_PLATFORM=\"") + platform +
                 "\" — possible emulation";
        return true;
    }
    return false;
}

static bool check_getauxval_base_platform(std::string& detail) {
    const char* base = (const char*)getauxval(AT_BASE_PLATFORM);
    if (!base) return false;

    if (strcmp(base, "aarch64") != 0 && strcmp(base, "armv8l") != 0) {
        detail = std::string("Unexpected AT_BASE_PLATFORM=\"") + base +
                 "\" — possible emulation";
        return true;
    }
    return false;
}

CheckResult check_getauxval() {
    CheckResult result;
    result.id = "getauxval";
    result.status = CheckStatus::PASS;

    std::string detail;
    std::vector<std::string> items;

    bool secure = check_getauxval_at_secure(detail);
    bool platform = false, base = false;

    if (secure) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        result.found_items.push_back("AT_SECURE=1");
        return result;
    }

    platform = check_getauxval_platform(detail);
    if (platform) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    base = check_getauxval_base_platform(detail);
    if (base) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    result.detail = "Aux vector OK (AT_SECURE=0, AT_PLATFORM=aarch64)";
    return result;
}

struct DlIterateContext {
    std::vector<std::string> libs;
};

static bool is_suspicious_lib_path(const char* path) {
    if (!path) return false;

    static const char* safe_paths[] = {
        "/system/", "/vendor/", "/product/", "/system_ext/",
        "/data/app/", "/apex/", "/linker",
        nullptr
    };

    for (int i = 0; safe_paths[i]; i++) {
        if (strncmp(path, safe_paths[i], strlen(safe_paths[i])) == 0)
            return false;
    }

    if (strstr(path, "/data/local/tmp") ||
        strstr(path, "/data/data/") ||
        strstr(path, "/data/app/") ||
        strstr(path, "/mnt/") ||
        strstr(path, "/sdcard/") ||
        strstr(path, "/cache/") ||
        strstr(path, "/dev/"))
        return true;

    return false;
}

static bool is_hooking_lib(const char* name) {
    if (!name) return false;

    static const char* hook_libs[] = {
        "frida", "gadget", "zygisk", "magisk",
        "lsplant", "sandhook", "edxposed", "xposed",
        "riru", "dobby", "whale", "pine",
        "lsposed", "lspatch", "inject",
        nullptr
    };

    const char* basename = strrchr(name, '/');
    if (basename) basename++; else basename = name;

    for (int i = 0; hook_libs[i]; i++) {
        if (strstr(basename, hook_libs[i]) ||
            strstr(name, hook_libs[i]))
            return true;
    }
    return false;
}

static int dl_iterate_callback(struct dl_phdr_info* info, size_t size, void* data) {
    auto* ctx = (DlIterateContext*)data;
    if (info->dlpi_name && info->dlpi_name[0]) {
        ctx->libs.push_back(info->dlpi_name);
    }
    return 0;
}

CheckResult check_dl_iterate() {
    CheckResult result;
    result.id = "dl_iterate";
    result.status = CheckStatus::PASS;

    DlIterateContext ctx;
    dl_iterate_phdr(dl_iterate_callback, &ctx);

    std::vector<std::string> found_suspicious;
    std::vector<std::string> found_hooking;

    for (const auto& lib : ctx.libs) {
        if (is_suspicious_lib_path(lib.c_str())) {
            found_suspicious.push_back(lib);
        }
        if (is_hooking_lib(lib.c_str())) {
            found_hooking.push_back(lib);
        }
    }

    if (!found_hooking.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "Hooking library detected via dl_iterate_phdr: " +
                        found_hooking[0];
        result.found_items = std::move(found_hooking);
        return result;
    }

    if (!found_suspicious.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "Library loaded from suspicious path: " +
                        found_suspicious[0];
        result.found_items = std::move(found_suspicious);
        return result;
    }

    char buf[128];
    snprintf(buf, sizeof(buf),
        "dl_iterate_phdr: %zu loaded libs, all legitimate paths",
        ctx.libs.size());
    result.detail = buf;
    return result;
}
