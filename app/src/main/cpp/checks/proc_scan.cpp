// Process scan.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/types.h>
#include <fcntl.h>
#include <string>
#include <vector>
#include <cstdlib>

static const char* ROOT_PROCESS_NAMES[] = {
    "magiskd",
    "ksud",
    "apatchd",
    "su",
    nullptr
};

static const char* SUSPICIOUS_CMD_LINES[] = {
    "magisk",
    "ksu",
    "apatch",
    "su --daemon",
    nullptr
};

static std::string read_proc_cmdline(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return "";
    char buf[512] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return "";
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    return std::string(buf);
}

static std::string read_proc_status(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return "";
    char buf[4096] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return "";
    return std::string(buf);
}

static int get_uid_from_status(const std::string& status) {
    const char* p = strstr(status.c_str(), "Uid:");
    if (!p) return -1;
    p += 4;
    unsigned int uid = 0;
    sscanf(p, "%u", &uid);
    return (int)uid;
}

static std::string get_name_from_status(const std::string& status) {
    const char* p = strstr(status.c_str(), "Name:");
    if (!p) return "";
    p += 5;
    while (*p == ' ' || *p == '\t') p++;
    const char* end = p;
    while (*end && *end != '\n') end++;
    return std::string(p, end - p);
}

static bool cmdline_is_root_process(const std::string& cmdline) {
    size_t end = cmdline.find(' ');
    std::string argv0 = cmdline.substr(0, end);
    size_t slash = argv0.rfind('/');
    std::string base = (slash == std::string::npos) ? argv0 : argv0.substr(slash + 1);
    if (base.empty()) return false;
    for (int i = 0; ROOT_PROCESS_NAMES[i]; i++) {
        if (base == ROOT_PROCESS_NAMES[i]) return true;
    }
    return false;
}

CheckResult check_proc_scan() {
    CheckResult result;
    result.id = "proc_scan";
    result.status = CheckStatus::PASS;

    DIR* dir = opendir("/proc");
    if (!dir) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot open /proc";
        return result;
    }

    std::vector<std::string> found;

    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;

        pid_t pid = atoi(ent->d_name);
        if (pid <= 0 || pid == getpid()) continue;

        std::string cmdline = read_proc_cmdline(pid);
        if (cmdline.empty()) continue;

        if (cmdline_is_root_process(cmdline)) {
            char buf[256];
            snprintf(buf, sizeof(buf), "pid=%d cmd=%s",
                     pid, cmdline.substr(0, 128).c_str());
            found.push_back(buf);
        }
    }
    closedir(dir);

    if (found.empty()) {
        dir = opendir("/proc");
        if (dir) {
            while ((ent = readdir(dir)) != nullptr) {
                if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
                pid_t pid = atoi(ent->d_name);
                if (pid <= 0 || pid == getpid()) continue;

                std::string status = read_proc_status(pid);
                if (status.empty()) continue;

                int uid = get_uid_from_status(status);
                if (uid != 0) continue;

                std::string name = get_name_from_status(status);
                bool known = false;
                for (int i = 0; ROOT_PROCESS_NAMES[i]; i++) {
                    if (name == ROOT_PROCESS_NAMES[i]) { known = true; break; }
                }
                if (known) {
                    char buf[256];
                    snprintf(buf, sizeof(buf), "pid=%d name=%s uid=%d",
                             pid, name.c_str(), uid);
                    found.push_back(buf);
                }
            }
            closedir(dir);
        }
    }

    if (!found.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "Suspicious process: " + found[0];
        if (found.size() > 1) {
            result.detail += " (+" + std::to_string(found.size() - 1) + " more)";
        }
        result.found_items = std::move(found);
        return result;
    }

    result.detail = "No suspicious processes found";
    return result;
}
