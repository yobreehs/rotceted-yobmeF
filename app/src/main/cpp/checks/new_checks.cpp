// Tracer, fd scan and overlayfs checks.

#include "../include/detector_types.h"
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string>
#include <vector>
#include <strings.h>

static bool path_exists(const char* p) {
    struct stat st{};
    return stat(p, &st) == 0;
}

CheckResult check_extended_paths() {
    CheckResult result;
    result.id = "extended_paths";
    result.status = CheckStatus::PASS;

    static const char* PATHS[] = {
        "/data/adb/ap",
        "/data/adb/ap/bin/apd",
        "/data/adb/ap/bin/kpatch",
        "/data/adb/ap/bin/busybox",
        "/data/adb/ap/modules.img",
        "/data/adb/ap/version",
        "/data/adb/ap/package_config",
        "/data/adb/apd",
        "/data/adb/kpatch",
        "/debug_ramdisk/shamiko/module.prop",
        "/debug_ramdisk/su",
        "/data/adb/riru/modules/dreamland",
        "/data/adb/riru/modules/edxp.prop",
        "/data/adb/lspd",
        "/system/bin/inject",
        "/system/bin/inject64",
        "/system/vendor/bin/inject",
        "/system/vendor/bin/inject64",
        "/cache/magisk.log",
        "/cache/.disable_magisk",
        "/data/magisk.apk",
        "/dev/magisk/img",
        "/sbin/.magisk",
        "/system/lib64/libzygisk.so",
        "/system/lib64/libzygisk_loader.so",
        "/system/usr/we-need-root",
        "/system/bin/.ext",
        "/system/bin/droidspaces",
        nullptr
    };

    for (int i = 0; PATHS[i]; i++) {
        if (path_exists(PATHS[i])) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(PATHS[i]);
        }
    }

    if (!result.found_items.empty())
        result.detail = "Found: " + result.found_items[0] +
            (result.found_items.size() > 1 ?
             " (+" + std::to_string(result.found_items.size()-1) + " more)" : "");
    return result;
}

static int read_tracer_pid_of(const char* status_path) {
    FILE* f = fopen(status_path, "r");
    if (!f) return -1;
    char line[256];
    int tracer = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            sscanf(line + 10, "%d", &tracer);
            break;
        }
    }
    fclose(f);
    return tracer;
}

CheckResult check_tracer_pid() {
    CheckResult result;
    result.id = "tracer_pid";
    result.status = CheckStatus::PASS;

    int main_tracer = read_tracer_pid_of("/proc/self/status");
    if (main_tracer < 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot open /proc/self/status";
        return result;
    }
    if (main_tracer > 0) {
        char buf[128];
        snprintf(buf, sizeof(buf),
            "TracerPid=%d — process is being traced (debugger attached)", main_tracer);
        result.status = CheckStatus::FAIL;
        result.detail = buf;
        return result;
    }

    DIR* dir = opendir("/proc/self/task");
    if (dir) {
        struct dirent* ent;
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            char path[256];
            snprintf(path, sizeof(path), "/proc/self/task/%s/status", ent->d_name);
            int t = read_tracer_pid_of(path);
            if (t > 0) {
                char buf[160];
                snprintf(buf, sizeof(buf),
                    "TracerPid=%d in thread %s — debugger attached to a non-main thread",
                    t, ent->d_name);
                result.status = CheckStatus::FAIL;
                result.detail = buf;
                closedir(dir);
                return result;
            }
        }
        closedir(dir);
    }

    return result;
}

CheckResult check_fd_and_mapfiles() {
    CheckResult result;
    result.id = "fd_scan";
    result.status = CheckStatus::PASS;

    static const char* suspicious_libs[] = {
        "zygisk", "magisk", "frida", "linjector",
        "libnphook", "libsandhook", "riru", "xposed",
        nullptr
    };

    DIR* dir = opendir("/proc/self/map_files/");
    if (dir) {
        struct dirent* ent;
        while ((ent = readdir(dir)) != nullptr) {
            if (ent->d_name[0] == '.') continue;
            char link_path[512];
            snprintf(link_path, sizeof(link_path), "/proc/self/map_files/%s", ent->d_name);
            char target[512] = {};
            ssize_t len = readlink(link_path, target, sizeof(target)-1);
            if (len > 0) {
                for (int i = 0; suspicious_libs[i]; i++) {
                    if (strcasestr(target, suspicious_libs[i])) {
                        result.status = CheckStatus::FAIL;
                        result.found_items.push_back(std::string("map_files: ") + target);
                        break;
                    }
                }
            }
        }
        closedir(dir);
    }

    dir = opendir("/proc/self/fd/");
    if (dir) {
        struct dirent* ent;
        while ((ent = readdir(dir)) != nullptr) {
            if (ent->d_name[0] == '.') continue;
            char link_path[512];
            snprintf(link_path, sizeof(link_path), "/proc/self/fd/%s", ent->d_name);
            char target[512] = {};
            ssize_t len = readlink(link_path, target, sizeof(target)-1);
            if (len > 0) {
                for (int i = 0; suspicious_libs[i]; i++) {
                    if (strcasestr(target, suspicious_libs[i])) {
                        result.status = CheckStatus::FAIL;
                        result.found_items.push_back(std::string("fd: ") + target);
                        break;
                    }
                }
            }
        }
        closedir(dir);
    }

    if (!result.found_items.empty())
        result.detail = result.found_items[0] +
            (result.found_items.size() > 1 ?
             " (+" + std::to_string(result.found_items.size()-1) + " more)" : "");
    return result;
}

#ifndef OVERLAYFS_SUPER_MAGIC
#define OVERLAYFS_SUPER_MAGIC 0x794c7630
#endif

CheckResult check_overlayfs() {
    CheckResult result;
    result.id = "overlayfs";
    result.status = CheckStatus::PASS;

    static const char* CHECK_PATHS[] = {
        "/system", "/vendor", "/product", "/system_ext",
        "/apex", "/data", nullptr
    };

    for (int i = 0; CHECK_PATHS[i]; i++) {
        struct statfs sfs{};
        if (statfs(CHECK_PATHS[i], &sfs) == 0) {
            if ((unsigned long)sfs.f_type == OVERLAYFS_SUPER_MAGIC) {
                result.status = CheckStatus::WARN;
                char buf[128];
                snprintf(buf, sizeof(buf),
                    "OverlayFS (SUPER_MAGIC) on %s", CHECK_PATHS[i]);
                result.detail = buf;
            }
        }
    }

    return result;
}
