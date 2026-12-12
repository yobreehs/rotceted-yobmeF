// Shared path and keyword helpers.

#ifndef COMMON_PATHS_H
#define COMMON_PATHS_H

#include <string.h>
#include <ctype.h>

static const char* SYSTEM_PATH_PREFIXES[] = {
    "/system/", "/vendor/", "/product/", "/system_ext/",
    "/apex/", "/linker",
    nullptr
};

static const char* APP_SAFE_PREFIXES[] = {
    "/data/app/", "/data/data/", "/data/misc/apexdata/",
    nullptr
};

static inline bool is_system_path(const char* path) {
    if (!path || path[0] == '\0' || path[0] == '[') return false;
    for (int i = 0; SYSTEM_PATH_PREFIXES[i]; i++) {
        if (strncmp(path, SYSTEM_PATH_PREFIXES[i], strlen(SYSTEM_PATH_PREFIXES[i])) == 0)
            return true;
    }
    return false;
}

static inline bool is_app_safe_path(const char* path) {
    if (!path || path[0] == '\0' || path[0] == '[') return false;
    for (int i = 0; APP_SAFE_PREFIXES[i]; i++) {
        if (strncmp(path, APP_SAFE_PREFIXES[i], strlen(APP_SAFE_PREFIXES[i])) == 0)
            return true;
    }
    return false;
}

static inline bool is_standard_lib_path(const char* path) {
    return is_system_path(path) || is_app_safe_path(path);
}

static inline bool keyword_at_boundary(const char* haystack, const char* needle) {
    const char* p = haystack;
    size_t nlen = strlen(needle);
    while ((p = strcasestr(p, needle)) != nullptr) {
        bool left_ok  = (p == haystack) || !isalnum((unsigned char)*(p - 1));
        char after    = p[nlen];
        bool right_ok = (after == '\0') || !isalnum((unsigned char)after);
        if (left_ok && right_ok) return true;
        p += 1;
    }
    return false;
}

#endif
