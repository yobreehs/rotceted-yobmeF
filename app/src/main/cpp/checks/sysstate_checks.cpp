// SELinux, uid, module and taint checks.

#include "../include/detector_types.h"
#include "../include/common_paths.h"
#include <sys/system_properties.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <string>
#include <vector>

static std::string read_status_field(const char* field) {
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return "";
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, field, strlen(field)) == 0) {
            fclose(f);
            const char* val = line + strlen(field);
            while (*val == ':' || *val == ' ' || *val == '\t') val++;
            std::string s(val);
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r'))
                s.pop_back();
            return s;
        }
    }
    fclose(f);
    return "";
}

CheckResult check_uid_namespace() {
    CheckResult result;
    result.id = "uid_namespace";
    result.status = CheckStatus::PASS;

    std::string uid_line = read_status_field("Uid");
    std::string gid_line = read_status_field("Gid");

    if (uid_line.empty() || gid_line.empty()) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot read Uid/Gid from /proc/self/status";
        return result;
    }

    int uid_real = 0, uid_eff = 0, uid_saved = 0, uid_fs = 0;
    int gid_real = 0, gid_eff = 0, gid_saved = 0, gid_fs = 0;
    sscanf(uid_line.c_str(), "%d %d %d %d",
           &uid_real, &uid_eff, &uid_saved, &uid_fs);
    sscanf(gid_line.c_str(), "%d %d %d %d",
           &gid_real, &gid_eff, &gid_saved, &gid_fs);

    if (uid_real != uid_eff || uid_real != uid_saved || uid_real != uid_fs) {
        char buf[128];
        snprintf(buf, sizeof(buf),
            "UID mismatch: real=%d eff=%d saved=%d fs=%d — possible setresuid/setuid abuse",
            uid_real, uid_eff, uid_saved, uid_fs);
        result.status = CheckStatus::WARN;
        result.detail = buf;
        return result;
    }

    if (uid_real == 0) {
        result.status = CheckStatus::FAIL;
        result.detail = "Process running as root UID (0) — root shell or setuid binary";
        return result;
    }

    if (gid_real != gid_eff || gid_real != gid_saved || gid_real != gid_fs) {
        char buf[128];
        snprintf(buf, sizeof(buf),
            "GID mismatch: real=%d eff=%d saved=%d fs=%d",
            gid_real, gid_eff, gid_saved, gid_fs);
        result.status = CheckStatus::WARN;
        result.detail = buf;
        return result;
    }

    char ns_link[64] = {};
    ssize_t ns_len = readlink("/proc/self/ns/user", ns_link, sizeof(ns_link) - 1);
    bool in_initial_ns = true;

    if (ns_len > 0) {
        ns_link[ns_len] = '\0';
        unsigned long inode = 0;
        if (sscanf(ns_link, "user:[%lu]", &inode) == 1) {
            in_initial_ns = (inode == 4026531837UL);
        }
    }

    if (!in_initial_ns) {
        FILE* f = fopen("/proc/self/uid_map", "r");
        if (f) {
            char line[256];
            while (fgets(line, sizeof(line), f)) {
                unsigned long ns_start = 0, global_start = 0, length = 0;
                if (sscanf(line, "%lu %lu %lu", &ns_start, &global_start, &length) == 3) {
                    if (ns_start == 0 && global_start == 0 && length > 0) {
                        result.status = CheckStatus::WARN;
                        result.detail = "Non-initial user namespace with 0→0 uid_map — unusual, review context";
                        fclose(f);
                        return result;
                    }
                }
            }
            fclose(f);
        }
    }

    result.detail = "UID namespace consistent (uid=" +
                    std::to_string(uid_real) + ")";
    return result;
}

CheckResult check_selinux_xattr() {
    CheckResult result;
    result.id = "selinux_xattr";
    result.status = CheckStatus::PASS;

    std::vector<std::string> found;

    static const char* XATTR_CHECK_FILES[] = {
        "/proc/self/exe",
        "/proc/self/attr/current",
        nullptr
    };

    for (int i = 0; XATTR_CHECK_FILES[i]; i++) {
        char value[256] = {};
        int len = getxattr(XATTR_CHECK_FILES[i], "security.selinux",
                           value, sizeof(value) - 1);
        if (len < 0 && errno == ENOTSUP) {
            found.push_back(std::string("getxattr not supported on ") +
                          XATTR_CHECK_FILES[i] + " — possible kernel modification");
            break;
        }
    }

    int tmp_fd = open("/proc/self/comm", O_RDONLY);
    if (tmp_fd >= 0) {
        const char* test_ctx = "u:object_r:system_file:s0";
        int ret = fsetxattr(tmp_fd, "security.selinux",
                            test_ctx, strlen(test_ctx), 0);
        if (ret == 0) {
            found.push_back("fsetxattr(security.selinux) succeeded on /proc/self/comm — SELinux xattr protection broken");
        } else {
            if (errno != EPERM && errno != EACCES && errno != ENOTSUP) {
                char buf[128];
                snprintf(buf, sizeof(buf),
                    "fsetxattr returned errno=%d instead of EPERM/EACCES — unusual",
                    errno);
                found.push_back(buf);
            }
        }
        close(tmp_fd);
    }

    static const char* SYSTEM_PATHS[] = {
        "/system/build.prop",
        "/system/etc/hosts",
        nullptr
    };

    int readable_count = 0;
    for (int i = 0; SYSTEM_PATHS[i]; i++) {
        char value[256] = {};
        int len = getxattr(SYSTEM_PATHS[i], "security.selinux",
                           value, sizeof(value) - 1);
        if (len > 0) {
            readable_count++;
            std::string ctx(value, len);
            if (ctx.find("system_file") == std::string::npos) {
                char buf[192];
                snprintf(buf, sizeof(buf),
                    "%s has unusual SELinux context: %s",
                    SYSTEM_PATHS[i], ctx.c_str());
                found.push_back(buf);
            }
        }
    }

    if (!found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = found[0];
        if (found.size() > 1) {
            result.detail += " (+" + std::to_string(found.size() - 1) + " more)";
        }
        result.found_items = std::move(found);
        return result;
    }

    result.detail = "SELinux xattr protection intact, fsetxattr denied as expected";
    return result;
}

#define MAX_PROP_SCAN 10000

struct PropScanState {
    std::vector<std::string> suspicious;
    int count;
    char name_buf[PROP_NAME_MAX + 1];
    char value_buf[PROP_VALUE_MAX + 1];
};

static void prop_scan_callback(const prop_info* pi, void* cookie) {
    auto* state = static_cast<PropScanState*>(cookie);
    if (!pi || state->count >= MAX_PROP_SCAN) return;

    state->name_buf[0] = '\0';
    state->value_buf[0] = '\0';
    __system_property_read(pi, state->name_buf, state->value_buf);
    if (state->name_buf[0] == '\0') return;

    const char* name = state->name_buf;
    const char* value = state->value_buf;
    state->count++;

    if (strstr(name, "pihooks") != nullptr) {
        char buf[256];
        snprintf(buf, sizeof(buf), "persist: %s=%s", name, value);
        state->suspicious.push_back(buf);
        return;
    }

    static const char* const ROOT_KEYWORDS[] = {
        "magisk", "ksu", "kernelsu", "apatch", "zygisk",
        "shamiko", "tricky", "tricky_store", "lsposed", "xposed",
        "riru", "edxposed", "taichi", "virtual", "sandhook",
        "dreamland", "pafish",
        "evolutionx", "lineageos", "crdroid", "havoc", "arrowos",
        "pixelexperience", "resurrection", "paranoid", "corvus", "cherish",
        nullptr
    };
    static const char* const KEYWORD_FALSE_POSITIVE_PREFIXES[] = {
        "ro.surface_flinger.", "ro.hw.use_virtual_display",
        "ro.virtual_ab.", "persist.sys.virtual_ab.",
        nullptr
    };
    static const char* const KEYWORD_FALSE_POSITIVE_SUBSTRS[] = {
        "virtual_display", "virtual_ab", "virtual_sdcard",
        nullptr
    };

    for (int k = 0; ROOT_KEYWORDS[k]; k++) {
        if (keyword_at_boundary(name, ROOT_KEYWORDS[k])) {
            bool fp = false;
            for (int f = 0; KEYWORD_FALSE_POSITIVE_PREFIXES[f]; ++f) {
                if (strncmp(name, KEYWORD_FALSE_POSITIVE_PREFIXES[f],
                            strlen(KEYWORD_FALSE_POSITIVE_PREFIXES[f])) == 0) {
                    fp = true; break;
                }
            }
            if (!fp) {
                for (int f = 0; KEYWORD_FALSE_POSITIVE_SUBSTRS[f]; ++f) {
                    if (strstr(name, KEYWORD_FALSE_POSITIVE_SUBSTRS[f]) != nullptr) {
                        fp = true; break;
                    }
                }
            }
            if (fp) continue;
            char buf[256];
            snprintf(buf, sizeof(buf), "%s=%s (keyword: %s)",
                     name, value, ROOT_KEYWORDS[k]);
            state->suspicious.push_back(buf);
            return;
        }
    }

    if (strcmp(name, "ro.debuggable") == 0 && strcmp(value, "1") == 0) {
        state->suspicious.push_back("ro.debuggable=1 on user build");
        return;
    }

    if (strcmp(name, "ro.secure") == 0 && strcmp(value, "0") == 0) {
        state->suspicious.push_back("ro.secure=0 — root shell enabled");
        return;
    }

    if (strcmp(name, "service.adb.root") == 0 && strcmp(value, "1") == 0) {
        state->suspicious.push_back("service.adb.root=1 — adbd running as root");
        return;
    }

    if (strcmp(name, "ro.build.selinux") == 0 && strcmp(value, "0") == 0) {
        state->suspicious.push_back("ro.build.selinux=0 — SELinux disabled");
        return;
    }

    if (strstr(name, "init") || strstr(name, "boot") ||
        strstr(name, "daemon") || strstr(name, "service")) {
        if (strstr(value, "/data/adb") || strstr(value, "/sbin/") ||
            strstr(value, "/magisk") || strstr(value, "/ksu") ||
            strstr(value, "/apatch")) {
            char buf[256];
            snprintf(buf, sizeof(buf), "%s=%s (service pointing to root path)", name, value);
            state->suspicious.push_back(buf);
        }
    }
}

CheckResult check_property_scan() {
    CheckResult result;
    result.id = "property_scan";
    result.status = CheckStatus::PASS;

    PropScanState state;
    state.count = 0;

    int ret = __system_property_foreach(prop_scan_callback, &state);

    if (ret < 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "__system_property_foreach failed";
        return result;
    }

    if (!state.suspicious.empty()) {
        bool has_critical = false;
        for (const auto& s : state.suspicious) {
            if (s.find("pihooks") != std::string::npos ||
                s.find("ro.debuggable=1") != std::string::npos ||
                s.find("ro.secure=0") != std::string::npos ||
                s.find("service.adb.root=1") != std::string::npos ||
                s.find("ro.build.selinux=0") != std::string::npos ||
                s.find("ksu") != std::string::npos ||
                s.find("magisk") != std::string::npos ||
                s.find("apatch") != std::string::npos) {
                has_critical = true;
                break;
            }
        }

        result.status = has_critical ? CheckStatus::FAIL : CheckStatus::WARN;
        result.detail = state.suspicious[0];
        if (state.suspicious.size() > 1) {
            result.detail += " (+" + std::to_string(state.suspicious.size() - 1) + " more)";
        }
        result.found_items = state.suspicious;
        return result;
    }

    result.detail = "All " + std::to_string(state.count) + " properties clean";
    return result;
}

CheckResult check_boot_errors() {
    CheckResult result;
    result.id = "boot_errors";
    result.status = CheckStatus::PASS;

    char value[PROP_VALUE_MAX];

    if (__system_property_get("ro.boot.verifiedbooterror", value) > 0 && value[0] != '\0') {
        result.status = CheckStatus::WARN;
        result.detail = "ro.boot.verifiedbooterror=" + std::string(value);
        return result;
    }

    if (__system_property_get("ro.boot.verifyerrorpart", value) > 0 && value[0] != '\0') {
        result.status = CheckStatus::WARN;
        result.detail = "ro.boot.verifyerrorpart=" + std::string(value);
        return result;
    }

    if (__system_property_get("ro.boot.bootreason", value) > 0 && value[0] != '\0') {
        std::string reason(value);
        if (reason.find("watchdog") != std::string::npos ||
            reason.find("panic") != std::string::npos ||
            reason.find("kernel") != std::string::npos ||
            reason.find("recovery") != std::string::npos) {
            result.status = CheckStatus::WARN;
            result.detail = "Suspicious boot reason: " + reason;
            return result;
        }
    }

    if (__system_property_get("ro.boot.veritymode", value) > 0 && strcmp(value, "eio") == 0) {
        char digest[PROP_VALUE_MAX];
        if (__system_property_get("ro.boot.vbmeta.digest", digest) > 0 && digest[0] != '\0') {
            result.status = CheckStatus::WARN;
            result.detail = "dm-verity in EIO mode (corruption ignored)";
            return result;
        }
    }

    result.detail = "No boot errors detected";
    return result;
}

static int read_int_file_simple(const char* path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    char buf[16] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    return atoi(buf);
}

CheckResult check_selinux_status() {
    CheckResult result;
    result.id = "selinux_status";
    result.status = CheckStatus::PASS;

    std::vector<std::string> found;

    int enforce = read_int_file_simple("/sys/fs/selinux/enforce");
    if (enforce == 0) {
        found.push_back("SELinux permissive (enforce=0) — SELinux disabled");
    }

    int fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd >= 0) {
        char ctx[256] = {};
        ssize_t n = read(fd, ctx, sizeof(ctx)-1);
        close(fd);

        if (n > 0) {
            std::string context(ctx);
            while (!context.empty() && (context.back() == '\0' || context.back() == '\n'))
                context.pop_back();

            static const char* suspicious[] = {
                "u:r:ksu:", "u:r:su:", "u:r:magisk:", "u:r:shell:", nullptr
            };
            for (int i = 0; suspicious[i]; i++) {
                if (context.find(suspicious[i]) != std::string::npos) {
                    found.push_back(std::string("Suspicious context: ") + context);
                    break;
                }
            }

            struct stat st1{}, st2{};
            stat("/proc/self/attr/current", &st1);
            usleep(10000);
            stat("/proc/self/attr/current", &st2);
            long delta_ns = (st2.st_ctim.tv_sec - st1.st_ctim.tv_sec) * 1000000000L +
                            (st2.st_ctim.tv_nsec - st1.st_ctim.tv_nsec);
            if (delta_ns < 0) delta_ns = -delta_ns;
            if (delta_ns > 1000000) {
                char buf[128];
                snprintf(buf, sizeof(buf), "attr/current ctime anomaly: %ldns", delta_ns);
                found.push_back(buf);
            }

            if (found.empty()) {
                result.detail = std::string("SELinux enforcing, context: ") + context;
                return result;
            }
        } else {
            found.push_back("Cannot read SELinux context");
        }
    } else {
        if (enforce == -1) {
            found.push_back("Cannot determine SELinux mode");
        }
    }

    if (!found.empty()) {
        bool has_critical = false;
        for (const auto& s : found) {
            if (s.find("permissive") != std::string::npos ||
                s.find("ksu:") != std::string::npos ||
                s.find("su:") != std::string::npos ||
                s.find("magisk:") != std::string::npos) {
                has_critical = true;
                break;
            }
        }
        result.status = has_critical ? CheckStatus::FAIL : CheckStatus::WARN;
        result.detail = found[0];
        if (found.size() > 1)
            result.detail += " (+" + std::to_string(found.size()-1) + " more)";
        result.found_items = std::move(found);
    }

    return result;
}

namespace root_module_scan {

static bool read_file_text(const char* path, std::string& out,
                           size_t max_bytes = 1u << 20) {
    out.clear();
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;

    char buf[8192];
    bool ok = true;
    while (out.size() < max_bytes) {
        ssize_t n;
        do {
            n = read(fd, buf, sizeof(buf));
        } while (n < 0 && errno == EINTR);
        if (n < 0) { ok = false; break; }
        if (n == 0) break;
        size_t room = max_bytes - out.size();
        size_t take = static_cast<size_t>(n) < room
                          ? static_cast<size_t>(n) : room;
        out.append(buf, take);
        if (take < static_cast<size_t>(n)) break;
    }
    close(fd);
    return ok;
}

struct ModuleScan {
    std::vector<std::string> found;
    std::vector<std::string> aliases;
    bool sysfs_ok;
    bool proc_ok;

    ModuleScan() : sysfs_ok(false), proc_ok(false) {}
};

static bool list_has_name(const std::vector<std::string>& v,
                          const char* name) {
    for (const auto& s : v) {
        if (s == name) return true;
    }
    return false;
}

static void add_unique(std::vector<std::string>& v, const std::string& s) {
    for (const auto& item : v) {
        if (item == s) return;
    }
    v.push_back(s);
}

static void scan(ModuleScan& out) {
    out = ModuleScan();

    static const char* kRootModules[] = {
        "kernelsu", "susfs", "nomount", "kpatch", "apatch", "kernelpatch"
    };
    static const char* kAliases[] = { "ksu" };
    const size_t root_count = sizeof(kRootModules) / sizeof(kRootModules[0]);
    const size_t alias_count = sizeof(kAliases) / sizeof(kAliases[0]);

    DIR* dir = opendir("/sys/module");
    if (dir != nullptr) {
        std::vector<std::string> entries;
        struct dirent* ent;
        while ((ent = readdir(dir)) != nullptr) {
            if (ent->d_name[0] == '.') continue;
            entries.push_back(ent->d_name);
        }
        closedir(dir);
        out.sysfs_ok = true;
        for (size_t i = 0; i < root_count; ++i) {
            if (list_has_name(entries, kRootModules[i]))
                out.found.push_back(std::string("sysfs:") + kRootModules[i]);
        }
        for (size_t i = 0; i < alias_count; ++i) {
            if (list_has_name(entries, kAliases[i]))
                out.aliases.push_back(std::string("sysfs:") + kAliases[i]);
        }
    } else {
        for (size_t i = 0; i < root_count; ++i) {
            std::string p = std::string("/sys/module/") + kRootModules[i];
            struct stat st;
            errno = 0;
            if (lstat(p.c_str(), &st) == 0) {
                out.sysfs_ok = true;
                out.found.push_back(std::string("sysfs:") + kRootModules[i]);
            } else if (errno == ENOENT || errno == ENOTDIR) {
                out.sysfs_ok = true;
            }
        }
    }

    std::string mods;
    if (read_file_text("/proc/modules", mods, 1u << 20)) {
        out.proc_ok = true;
        size_t pos = 0;
        while (pos < mods.size()) {
            size_t eol = mods.find('\n', pos);
            if (eol == std::string::npos) eol = mods.size();
            std::string line = mods.substr(pos, eol - pos);
            pos = eol + 1;

            size_t sep = line.find_first_of(" \t");
            std::string name = (sep == std::string::npos)
                                   ? line : line.substr(0, sep);
            if (name.empty()) continue;
            for (size_t i = 0; i < root_count; ++i) {
                if (name == kRootModules[i])
                    add_unique(out.found, std::string("proc:") + name);
            }
            for (size_t i = 0; i < alias_count; ++i) {
                if (name == kAliases[i])
                    add_unique(out.aliases, std::string("proc:") + name);
            }
        }
    }
}

}

CheckResult check_kernel_module_scan() {
    CheckResult result;
    result.id = "kernel_module_scan";
    result.status = CheckStatus::PASS;

    root_module_scan::ModuleScan scan;
    root_module_scan::scan(scan);

    if (!scan.sysfs_ok && !scan.proc_ok) {
        result.status = CheckStatus::SKIP;
        result.detail = "/sys/module and /proc/modules unreadable";
        return result;
    }

    if (!scan.found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "known root kernel module present: " + scan.found[0];
        if (scan.found.size() > 1)
            result.detail += " (+" + std::to_string(scan.found.size() - 1) + " more)";
        result.found_items = scan.found;
        for (const auto& a : scan.aliases) result.found_items.push_back(a);
        return result;
    }

    if (!scan.aliases.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "short module alias 'ksu' present (warn-only, verify manually)";
        result.found_items = scan.aliases;
        return result;
    }

    return result;
}

CheckResult check_kernel_taint() {
    CheckResult result;
    result.id = "kernel_taint";
    result.status = CheckStatus::PASS;

    std::string raw;
    if (!root_module_scan::read_file_text("/proc/sys/kernel/tainted", raw,
                                          4096)) {
        result.status = CheckStatus::SKIP;
        result.detail = "/proc/sys/kernel/tainted unreadable";
        return result;
    }

    errno = 0;
    char* end = nullptr;
    unsigned long value = strtoul(raw.c_str(), &end, 10);
    if (end == raw.c_str() || errno != 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "tainted value could not be parsed";
        return result;
    }

    if (value == 0) return result;

    bool oot = (value & (1UL << 12)) != 0;
    bool unsigned_mod = (value & (1UL << 13)) != 0;
    bool forced = (value & (1UL << 1)) != 0;

    char buf[96];
    snprintf(buf, sizeof(buf), "tainted=0x%lx (%lu)", value, value);

    if (!oot && !unsigned_mod && !forced) return result;

    result.found_items.push_back(buf);
    if (oot) result.found_items.push_back("OOT_MODULE");
    if (unsigned_mod) result.found_items.push_back("UNSIGNED_MODULE");
    if (forced) result.found_items.push_back("FORCED_MODULE");

    root_module_scan::ModuleScan scan;
    root_module_scan::scan(scan);

    if (!scan.found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "kernel taint from a known root module: " + scan.found[0];
        for (const auto& m : scan.found) result.found_items.push_back(m);
    } else {
        result.status = CheckStatus::WARN;
        result.detail = "kernel is tainted by an out-of-tree/unsigned module";
    }

    return result;
}
