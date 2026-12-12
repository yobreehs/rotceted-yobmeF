// Cgroup scan check.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <string>
#include <vector>

static bool check_proc_cgroup(std::string& detail) {
    FILE* f = fopen("/proc/self/cgroup", "r");
    if (!f) return false;

    char line[512];
    bool found_freezer = false;
    std::string freezer_line;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "freezer")) {
            found_freezer = true;
            freezer_line = line;
            if (!freezer_line.empty() && freezer_line.back() == '\n')
                freezer_line.pop_back();
            break;
        }
    }
    fclose(f);

    if (found_freezer) {
        if (strstr(freezer_line.c_str(), "magisk") ||
            strstr(freezer_line.c_str(), "zygisk")) {
            detail = "Freezer cgroup: " + freezer_line;
            return true;
        }
    }

    return false;
}

static bool check_sys_cgroup_freezer(std::string& detail,
                                      std::vector<std::string>* found_items) {
    static const char* paths[] = {
        "/sys/fs/cgroup/freezer/magisk",
        "/sys/fs/cgroup/freezer/magisk_new",
        "/sys/fs/cgroup/freezer/samsu",
        "/sys/fs/cgroup/freezer/frida",
        nullptr
    };

    for (int i = 0; paths[i]; i++) {
        struct stat st;
        if (stat(paths[i], &st) == 0 && S_ISDIR(st.st_mode)) {
            detail = std::string("Found cgroup freezer dir: ") + paths[i];
            if (found_items) found_items->push_back(paths[i]);
            return true;
        }
    }

    return false;
}

CheckResult check_cgroup_scan() {
    CheckResult result;
    result.id = "cgroup_scan";
    result.status = CheckStatus::PASS;

    std::string cgroup_detail;
    bool cgroup_found = check_proc_cgroup(cgroup_detail);

    std::string freezer_detail;
    std::vector<std::string> freezer_items;
    bool freezer_found = check_sys_cgroup_freezer(freezer_detail, &freezer_items);

    if (freezer_found) {
        result.status = CheckStatus::FAIL;
        result.detail = freezer_detail;
        result.found_items = std::move(freezer_items);
        return result;
    }

    if (cgroup_found) {
        result.status = CheckStatus::WARN;
        result.detail = cgroup_detail;
        return result;
    }

    result.detail = "No freezer cgroup abuse detected";
    return result;
}
