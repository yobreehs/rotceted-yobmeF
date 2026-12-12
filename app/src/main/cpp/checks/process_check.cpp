// Environment hooking and setresuid checks.

#include "include/detector_types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <errno.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstdio>

static const char* SUSPICIOUS_LIBS[] = {
    "zygisk",
    "libzygisk",
    "magisk",
    "lsplant",
    "liblsplant",
    "edxposed",
    "xposed",
    "frida",
    "libfrida",
    "libnphook",
    "libsandhook",
    "linjector",
    "riru",
    "libriru",
    nullptr
};

static const char* SUSPICIOUS_ENVS[] = {
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "INJECT_",
    nullptr
};

CheckResult check_maps_injection() {
    CheckResult result;
    result.id = "zygisk";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return result;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; SUSPICIOUS_LIBS[i]; i++) {
            if (strcasestr(line, SUSPICIOUS_LIBS[i])) {
                if (strstr(line, "[anon:")) continue;
                result.status = CheckStatus::FAIL;
                std::string entry(line);
                if (!entry.empty() && entry.back() == '\n') entry.pop_back();
                result.found_items.push_back(entry);
                break;
            }
        }
    }
    fclose(f);

    if (!result.found_items.empty()) {
        result.detail = "Found in maps: ";
        for (size_t i = 0; i < result.found_items.size(); i++) {
            result.detail += result.found_items[i] + (i == result.found_items.size() - 1 ? "" : " | ");
        }
    }

    return result;
}

static bool ld_library_path_is_suspicious(const char* value) {
    static const char* markers[] = {
        "/data/adb", "/data/local/tmp", "/data/data/", "/sbin", "/magisk",
        "magisk", "zygisk", "lsposed", "xposed", "riru", "frida", nullptr
    };
    for (int i = 0; markers[i]; ++i) {
        if (strstr(value, markers[i]) != nullptr) return true;
    }
    if (value[0] == '.') return true;
    if (strstr(value, ":.") != nullptr) return true;
    return false;
}

CheckResult check_env_hooking() {
    CheckResult result;
    result.id = "env_hooking";
    result.status = CheckStatus::PASS;

    for (int i = 0; SUSPICIOUS_ENVS[i]; i++) {
        const char* val = getenv(SUSPICIOUS_ENVS[i]);
        if (val && strlen(val) > 0) {
            if (strcmp(SUSPICIOUS_ENVS[i], "LD_LIBRARY_PATH") == 0 &&
                !ld_library_path_is_suspicious(val)) {
                continue;
            }
            std::string entry = std::string(SUSPICIOUS_ENVS[i]) + "=" + val;
            result.found_items.push_back(entry);
            result.status = CheckStatus::FAIL;
        }
    }

    FILE* f = fopen("/proc/self/environ", "r");
    if (f) {
        char buf[65536];
        size_t n = fread(buf, 1, sizeof(buf)-1, f);
        fclose(f);
        buf[n] = '\0';

        const char* p = buf;
        while (p < buf + n) {
            if (strncmp(p, "LD_PRELOAD=", 11) == 0 && strlen(p) > 11) {
                std::string entry(p);
                bool duplicate = false;
                for (const auto& seen : result.found_items) {
                    if (seen == entry) { duplicate = true; break; }
                }
                if (!duplicate) {
                    result.found_items.push_back(entry);
                    result.status = CheckStatus::FAIL;
                }
            }
            p += strlen(p) + 1;
        }
    }

    if (!result.found_items.empty()) {
        result.detail = "Detected: ";
        for (size_t i = 0; i < result.found_items.size(); i++) {
            result.detail += result.found_items[i] + (i == result.found_items.size() - 1 ? "" : ", ");
        }
    }

    return result;
}

#define KSU_MAGIC        0xDEADBEEF
#define KSU_CMD_GET_VER  2
#define KSU_IOCTL_MAGIC  0x9C
#define KSU_IOCTL_GET_INFO _IOR(KSU_IOCTL_MAGIC, 2, uint32_t)

struct ChildReport {
    uint8_t sigkill_on_setresuid;
    uint8_t prctl_hit;
    uint8_t ioctl_hit;
    int32_t prctl_version;
    int32_t setresuid_errno;
};

CheckResult check_setresuid_child() {
    CheckResult result;
    result.id = "setresuid_child";
    result.status = CheckStatus::PASS;

    int pipe_fd[2];
    if (pipe(pipe_fd) != 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "pipe() failed";
        return result;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fd[0]); close(pipe_fd[1]);
        result.status = CheckStatus::SKIP;
        result.detail = "fork() failed";
        return result;
    }

    if (pid == 0) {
        close(pipe_fd[0]);

        ChildReport rep{};

        long prctl_ret = prctl(KSU_MAGIC, KSU_CMD_GET_VER, 0, 0, 0);
        if (prctl_ret > 0 && prctl_ret < 100000 &&
            errno != EINVAL && errno != ENOSYS) {
            rep.prctl_hit = 1;
            rep.prctl_version = (int32_t)prctl_ret;
        }

        int bfd = open("/dev/binder", O_RDONLY | O_NONBLOCK);
        if (bfd >= 0) {
            uint32_t ver = 0;
            if (ioctl(bfd, KSU_IOCTL_GET_INFO, &ver) == 0 && ver > 0)
                rep.ioctl_hit = 1;
            close(bfd);
        }

        int ret = setresuid(1000, 1000, 1000);
        rep.setresuid_errno = (ret == 0) ? 0 : errno;

        write(pipe_fd[1], &rep, sizeof(rep));
        close(pipe_fd[1]);
        _exit(0);
    }

    close(pipe_fd[1]);

    fd_set rset;
    FD_ZERO(&rset);
    FD_SET(pipe_fd[0], &rset);
    struct timeval tv = {2, 0};
    int ready = select(pipe_fd[0] + 1, &rset, nullptr, nullptr, &tv);

    ChildReport rep{};
    bool got_report = false;
    if (ready > 0) {
        ssize_t n = read(pipe_fd[0], &rep, sizeof(rep));
        got_report = (n == sizeof(rep));
    }
    close(pipe_fd[0]);

    int wstatus = 0;
    int waited = waitpid(pid, &wstatus, WNOHANG);
    if (waited == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &wstatus, 0);
    }

    if (WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL && !got_report) {
        result.status = CheckStatus::FAIL;
        result.detail = "Child killed with SIGKILL before sending report — kernel hook detected";
        return result;
    }

    if (!got_report) {
        result.status = CheckStatus::SKIP;
        result.detail = "Child timed out — inconclusive";
        return result;
    }

    if (rep.prctl_hit) {
        char buf[128];
        snprintf(buf, sizeof(buf),
            "prctl(0xDEADBEEF) returned KSU version %d — supercall active",
            rep.prctl_version);
        result.status = CheckStatus::FAIL;
        result.detail = buf;
        return result;
    }

    if (rep.ioctl_hit) {
        result.status = CheckStatus::FAIL;
        result.detail = "KSU_IOCTL_GET_INFO responded in sacrificial child";
        return result;
    }

    if (rep.setresuid_errno == 0) {
        result.status = CheckStatus::FAIL;
        result.detail = "setresuid(1000,1000,1000) succeeded — unexpected privilege change";
        return result;
    }

    if (rep.setresuid_errno != EPERM && rep.setresuid_errno != EACCES) {
        char buf[128];
        snprintf(buf, sizeof(buf),
            "setresuid returned unexpected errno=%d instead of EPERM",
            rep.setresuid_errno);
        result.status = CheckStatus::WARN;
        result.detail = buf;
        return result;
    }

    return result;
}
