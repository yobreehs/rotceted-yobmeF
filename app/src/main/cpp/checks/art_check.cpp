// ART method-hooking check.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <errno.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cinttypes>
#include <sys/mman.h>

struct MemRegion {
    uintptr_t start;
    uintptr_t end;
    char perms[8];
    char name[256];
};

static bool get_region_for_addr(uintptr_t addr, MemRegion& region) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        uintptr_t start = 0, end = 0;
        char perms[8] = {}, name[256] = {};
        sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s %*x %*x:%*x %*u %255s",
               &start, &end, perms, name);
        if (addr >= start && addr < end) {
            region.start = start;
            region.end = end;
            strncpy(region.perms, perms, sizeof(region.perms) - 1);
            strncpy(region.name, name, sizeof(region.name) - 1);
            fclose(f);
            return true;
        }
    }
    fclose(f);
    return false;
}

static bool find_art_hook_trampolines(std::string& detail,
                                       std::vector<std::string>* found_items) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;

    char line[1024];
    std::vector<std::string> suspicious;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "jit-code-cache") || strstr(line, "dalvik-jit") ||
            strstr(line, "jit-cache")) {
            continue;
        }

        if (strstr(line, "rwx") && strstr(line, "[anon:")) {
            uintptr_t start = 0, end = 0;
            char perms[8] = {}, name[256] = {};
            sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s %*x %*x:%*x %*u %255s",
                   &start, &end, perms, name);
            if (end <= start) continue;
            size_t size = end - start;
            if (size <= 4096) {
                char buf[128];
                snprintf(buf, sizeof(buf),
                         "Possible ART trampoline: rwx [anon] %" PRIXPTR "-%" PRIXPTR " (%zuB)",
                         start, end, size);
                suspicious.push_back(buf);
            }
        }

        if (strstr(line, "liblsposed") || strstr(line, "lsposed") ||
            strstr(line, "lspatch") || strstr(line, "libsandhook") ||
            strstr(line, "libpine") || strstr(line, "libdobby")) {
            suspicious.push_back(std::string("ART hooking lib: ") + line);
        }

        if (strstr(line, "edxposed") || strstr(line, "edxp")) {
            suspicious.push_back(std::string("EdXposed: ") + line);
        }

        if (strstr(line, "libwhale") || strstr(line, "whale")) {
            suspicious.push_back(std::string("Hooking engine: ") + line);
        }
    }
    fclose(f);

    if (!suspicious.empty()) {
        detail = suspicious[0];
        if (suspicious.size() > 1) {
            detail += " (+" + std::to_string(suspicious.size() - 1) + " more)";
        }
        if (found_items) *found_items = std::move(suspicious);
        return true;
    }

    return false;
}

static bool check_entry_point_redirect(std::string& detail) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;

    char line[1024];
    uintptr_t art_text_start = 0, art_text_end = 0;
    uintptr_t art_jit_start = 0, art_jit_end = 0;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "libart.so") && strstr(line, "r-xp")) {
            uintptr_t s = 0, e = 0;
            char p[8] = {}, n[256] = {};
            sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s %*x %*x:%*x %*u %255s", &s, &e, p, n);
            art_text_start = s;
            art_text_end = e;
        }

        if (strstr(line, "[anon:dalvik-jit-code-cache]") ||
            strstr(line, "[anon:dalvik-zygote-jit-code-cache]")) {
            uintptr_t s = 0, e = 0;
            char p[8] = {};
            sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s", &s, &e, p);
            art_jit_start = s;
            art_jit_end = e;
        }

        if (strstr(line, "memfd:jit-cache") ||
            strstr(line, "/memfd:")) {
            uintptr_t s = 0, e = 0;
            char p[8] = {}, n[256] = {};
            sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s %*x %*x:%*x %*u %255s", &s, &e, p, n);
            if (strstr(n, "jit-cache") ||
                strstr(n, "dalvik") ||
                strstr(n, "zygote")) {
            }
        }
    }
    fclose(f);

    return false;
}

CheckResult check_art_method_hooking() {
    CheckResult result;
    result.id = "art_hooking";
    result.status = CheckStatus::PASS;

    std::string tramp_detail;
    std::vector<std::string> tramp_items;
    bool tramp_found = find_art_hook_trampolines(tramp_detail, &tramp_items);

    std::string entry_detail;
    bool entry_redirected = check_entry_point_redirect(entry_detail);

    if (tramp_found) {
        result.status = CheckStatus::FAIL;
        result.detail = tramp_detail;
        result.found_items = std::move(tramp_items);
        return result;
    }

    if (entry_redirected) {
        result.status = CheckStatus::FAIL;
        result.detail = entry_detail;
        return result;
    }

    result.detail = "No ART hooking artifacts detected";
    return result;
}
