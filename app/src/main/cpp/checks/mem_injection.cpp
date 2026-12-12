// Legacy memory-injection scan.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <string>
#include <vector>
#include <cstdint>

struct MapEntry {
    uintptr_t start, end;
    char perms[8];
    unsigned long inode;
    char path[512];
};

static std::vector<MapEntry> read_maps() {
    std::vector<MapEntry> out;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return out;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        MapEntry e{};
        char perms[8];
        unsigned long long start, end;
        int dev_major, dev_minor;
        int n = sscanf(line, "%llx-%llx %7s %*x %d:%d %lu %511s",
                       &start, &end, perms, &dev_major, &dev_minor, &e.inode, e.path);
        e.start = (uintptr_t)start;
        e.end   = (uintptr_t)end;
        strncpy(e.perms, perms, sizeof(e.perms) - 1);
        if (n < 7) e.path[0] = '\0';
        out.push_back(e);
    }
    fclose(f);
    return out;
}

static bool detect_injection_libs(const std::vector<MapEntry>& maps,
                                   std::string& detail,
                                   std::vector<std::string>* found_items) {
    static const char* INJECTION_LIBS[] = {
        "linjector",
        "libnphook",
        "libsandhook",
        "libfrida",
        "frida-agent",
        "frida-helper",
        "libriru",
        "libzygisk",
        "lsplant",
        "liblsplant",
        "lsposed",
        nullptr
    };

    std::vector<std::string> found;

    for (const auto& e : maps) {
        for (int i = 0; INJECTION_LIBS[i]; i++) {
            if (strcasestr(e.path, INJECTION_LIBS[i])) {
                found.push_back(std::string(INJECTION_LIBS[i]) + " -> " + e.path);
                break;
            }
        }
    }

    if (!found.empty()) {
        detail = "Injection lib: " + found[0];
        if (found.size() > 1) {
            detail += " (+" + std::to_string(found.size() - 1) + " more)";
        }
        if (found_items) *found_items = std::move(found);
        return true;
    }

    return false;
}

static bool detect_hidden_map_files(std::string& detail) {
    return false;
}

static bool detect_solist_anomaly(const std::vector<MapEntry>& maps,
                                    std::string& detail,
                                    std::vector<std::string>* found_items) {

    std::vector<std::string> nonstandard;
    for (const auto& e : maps) {
        const char* p = e.path;
        if (p[0] == '\0') continue;

        if (strstr(p, "jit") || strstr(p, "JIT") ||
            strstr(p, "vdso") || strstr(p, "vvar"))
            continue;

        bool is_standard = (
            strstr(p, "/system/") == p ||
            strstr(p, "/vendor/") == p ||
            strstr(p, "/product/") == p ||
            strstr(p, "/system_ext/") == p ||
            strstr(p, "/apex/") == p ||
            strstr(p, "/data/app/") == p ||
            strstr(p, "/data/data/") == p ||
            strstr(p, "/linker") == p ||
            strstr(p, "/data/misc/apexdata/") == p ||
            strstr(p, "[") == p
        );

        if (!is_standard && e.perms[0] == 'r' && e.perms[2] == 'x') {
            nonstandard.push_back(e.path);
        }
    }

    if (!nonstandard.empty()) {
        detail = "Non-standard loaded lib: " + nonstandard[0];
        if (nonstandard.size() > 1) {
            detail += " (+" + std::to_string(nonstandard.size() - 1) + " more)";
        }
        if (found_items) *found_items = std::move(nonstandard);
        return true;
    }

    return false;
}

CheckResult check_mem_injection() {
    CheckResult result;
    result.id = "mem_injection";
    result.status = CheckStatus::PASS;

    auto maps = read_maps();
    if (maps.empty()) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot read /proc/self/maps";
        return result;
    }

    std::string detail;

    std::vector<std::string> det_found;

    if (detect_injection_libs(maps, detail, &det_found)) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        result.found_items = std::move(det_found);
        return result;
    }

    if (detect_solist_anomaly(maps, detail, &det_found)) {
        result.status = CheckStatus::WARN;
        result.detail = "Solist anomaly: " + detail;
        result.found_items = std::move(det_found);
        return result;
    }

    result.status = CheckStatus::PASS;
    return result;
}
