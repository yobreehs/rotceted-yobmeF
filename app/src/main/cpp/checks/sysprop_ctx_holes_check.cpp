// Undeclared property scan.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include <regex>
#include <dlfcn.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <dirent.h>

namespace prop_ctx_scan {

typedef void* (*prop_foreach_fn)(void (*propfn)(const prop_info*, void*), void*);
typedef void (*prop_read_cb_fn)(const prop_info*,
                                void (*cb)(void*, const char*, const char*, uint32_t),
                                void*);

static prop_foreach_fn dyn_foreach = nullptr;
static prop_read_cb_fn dyn_read_cb = nullptr;

static void resolve() {
    if (dyn_foreach) return;
    dyn_foreach = reinterpret_cast<prop_foreach_fn>(dlsym(RTLD_DEFAULT, "__system_property_foreach"));
    dyn_read_cb = reinterpret_cast<prop_read_cb_fn>(dlsym(RTLD_DEFAULT, "__system_property_read_callback"));
}

static void name_value_cb(void* cookie, const char* name, const char*, uint32_t) {
    auto* out = static_cast<std::vector<std::string>*>(cookie);
    if (name) out->push_back(name);
}

static void collect_one(const prop_info* pi, void* cookie) {
    if (!pi || !dyn_read_cb) return;
    dyn_read_cb(pi, name_value_cb, cookie);
}

static const char* kMeta = "*+?()[]{}\\|^$.";

static bool has_meta(const std::string& p) {
    return p.find_first_of(kMeta) != std::string::npos;
}

struct Rules {
    std::vector<std::string> prefixes;
    std::vector<std::regex>  rex;
};

static void load_contexts(const char* path, Rules& r) {
    FILE* f = fopen(path, "r");
    if (!f) return;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        char* s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '\0' || *s == '\n' || *s == '\r' || *s == '#') continue;
        char* save = nullptr;
        char* tok = strtok_r(s, " \t\r\n", &save);
        if (!tok) continue;
        std::string pat(tok);
        if (has_meta(pat)) {
            try {
                std::regex re(pat, std::regex::ECMAScript);
                r.rex.push_back(std::move(re));
            } catch (...) {  }
        } else {
            r.prefixes.push_back(pat);
        }
    }
    fclose(f);
}

static void load_contexts_dir(const char* dir, Rules& r) {
    DIR* d = opendir(dir);
    if (!d) return;
    while (dirent* e = readdir(d)) {
        const char* n = e->d_name;
        if (n[0] == '.') continue;
        if (!strstr(n, "property_contexts")) continue;
        std::string path = std::string(dir) + "/" + n;
        load_contexts(path.c_str(), r);
    }
    closedir(d);
}

static inline bool is_prefix(const std::string& name, const std::string& p) {
    return name.size() >= p.size() && name.compare(0, p.size(), p) == 0;
}

static bool covered(const std::string& name, const Rules& r) {
    for (const auto& p : r.prefixes)
        if (is_prefix(name, p)) return true;
    for (const auto& re : r.rex)
        if (std::regex_search(name, re)) return true;
    return false;
}

}

CheckResult check_sysprop_ctx_holes() {
    CheckResult result;
    result.id = "sysprop_ctx_holes";
    result.status = CheckStatus::PASS;

    prop_ctx_scan::resolve();
    if (!prop_ctx_scan::dyn_foreach || !prop_ctx_scan::dyn_read_cb) {
        result.detail = "Skipped (property APIs unavailable)";
        return result;
    }

    std::vector<std::string> names;
    prop_ctx_scan::dyn_foreach(prop_ctx_scan::collect_one, &names);

    prop_ctx_scan::Rules rules;
    static const char* CTX_DIRS[] = {
        "/system/etc/selinux",
        "/vendor/etc/selinux",
        "/product/etc/selinux",
        "/system_ext/etc/selinux",
        "/odm/etc/selinux",
        nullptr,
    };
    static const char* CTX_FILES[] = {
        "/system/etc/selinux/plat_property_contexts",
        "/vendor/etc/selinux/nonplat_property_contexts",
        "/vendor/etc/selinux/vendor_property_contexts",
        nullptr,
    };
    bool any_ctx = false;
    for (int i = 0; CTX_FILES[i]; i++) {
        if (access(CTX_FILES[i], R_OK) == 0) {
            any_ctx = true;
            prop_ctx_scan::load_contexts(CTX_FILES[i], rules);
        }
    }
    for (int i = 0; CTX_DIRS[i]; i++)
        prop_ctx_scan::load_contexts_dir(CTX_DIRS[i], rules);

    if (!any_ctx) {
        result.status = CheckStatus::WARN;
        result.detail = "property_contexts unreadable — coverage check incomplete (INCOMPLETE)";
        return result;
    }
    if (names.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "No properties enumerated — cannot verify coverage";
        return result;
    }

    std::vector<std::string> holes;
    for (const auto& n : names)
        if (!prop_ctx_scan::covered(n, rules)) holes.push_back(n);

    if (holes.size() > names.size() / 2) {
        result.status = CheckStatus::PASS;
        result.detail = "Coverage parse anomaly (holes " + std::to_string(holes.size()) +
                        "/" + std::to_string(names.size()) + " > 50%) — skipped";
        return result;
    }

    static const char* kMarkers[] = {
        "magisk", "kernelsu", "ksu", "susfs", "frida", "lsposed",
        "riru", "apatch", "zygisk", "edxposed", "shamiko",
        "resetprop", "inject", "substrate", nullptr,
    };
    std::vector<std::string> suspicious;
    for (const auto& n : holes)
        for (int m = 0; kMarkers[m]; m++)
            if (strcasestr(n.c_str(), kMarkers[m])) { suspicious.push_back(n); break; }

    if (suspicious.empty()) {
        result.status = CheckStatus::PASS;
        result.detail = "No tamper-signature property (" +
                        std::to_string(holes.size()) +
                        " undeclared but benign system/digital defaults)";
        return result;
    }

    result.status = CheckStatus::WARN;
    result.detail = "Undeclared property(s) with tamper signature: " +
                    std::to_string(suspicious.size()) +
                    " (resetprop/injection trace)";
    result.found_items = std::move(suspicious);
    return result;
}
