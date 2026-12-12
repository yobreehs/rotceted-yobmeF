// Blanked property scan.

#include "../include/detector_types.h"
#include <sys/system_properties.h>
#include <cstring>
#include <string>
#include <dlfcn.h>

typedef const prop_info* (*prop_find_fn)(const char*);
typedef void (*prop_read_cb_fn)(const prop_info*, void (*cb)(void*, const char*, const char*, uint32_t), void*);

static prop_find_fn  dyn_prop_find  = nullptr;
static prop_read_cb_fn dyn_prop_read_cb = nullptr;
static bool props_resolved = false;

static void resolve_prop_fns() {
    if (props_resolved) return;
    props_resolved = true;
    dyn_prop_find    = reinterpret_cast<prop_find_fn>(dlsym(RTLD_DEFAULT, "__system_property_find"));
    dyn_prop_read_cb = reinterpret_cast<prop_read_cb_fn>(dlsym(RTLD_DEFAULT, "__system_property_read_callback"));
}

namespace {
struct PropReadCtx {
    bool got = false;
    char value[PROP_VALUE_MAX]{};
};

void prop_read_callback(void* cookie, const char*  , const char* value, uint32_t  ) {
    auto* ctx = static_cast<PropReadCtx*>(cookie);
    ctx->got = true;
    strncpy(ctx->value, value, PROP_VALUE_MAX - 1);
}
}

CheckResult check_prop_holes() {
    CheckResult result;
    result.id = "prop_holes";
    result.status = CheckStatus::PASS;

    resolve_prop_fns();

    if (!dyn_prop_find || !dyn_prop_read_cb) {
        result.status = CheckStatus::SKIP;
        result.detail = "Skipped (API < 26, property_find unavailable)";
        return result;
    }

    static const char* MUST_NOT_BE_EMPTY[] = {
        "ro.product.model",
        "ro.product.manufacturer",
        "ro.product.brand",
        "ro.product.device",
        "ro.product.name",
        "ro.build.fingerprint",
        "ro.build.version.release",
        "ro.build.version.sdk",
        "ro.build.type",
        "ro.build.id",
        "ro.build.display.id",
        "ro.hardware",
        nullptr
    };

    for (int i = 0; MUST_NOT_BE_EMPTY[i]; i++) {
        const prop_info* pi = dyn_prop_find(MUST_NOT_BE_EMPTY[i]);
        if (!pi) continue;

        PropReadCtx ctx;
        dyn_prop_read_cb(pi, prop_read_callback, &ctx);

        if (ctx.got && ctx.value[0] == '\0') {
            result.status = CheckStatus::WARN;
            result.found_items.push_back(
                std::string(MUST_NOT_BE_EMPTY[i]) +
                "=<empty> (node exists, value blanked — resetprop signature)");
        }
    }

    result.detail = result.found_items.empty()
        ? "No anomalously empty properties detected"
        : "Found " + std::to_string(result.found_items.size()) + " anomalously empty prop(s)";

    return result;
}
