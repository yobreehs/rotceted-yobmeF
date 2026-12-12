// Hooking detection.

#include "../include/detector_types.h"
#include "../include/common_paths.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <android/log.h>
#include <sys/ptrace.h>

#define LOG_TAG "FemboyRootDetector"
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <signal.h>
#include <errno.h>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cinttypes>

static int read_int_from_file(const char* path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    char buf[16] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    return atoi(buf);
}

static bool check_ptrace_scope(int& value) {
    value = read_int_from_file("/proc/sys/kernel/yama/ptrace_scope");
    return value >= 0;
}

static bool probe_ptrace_self(std::string& detail) {
    int scope = 0;
    if (!check_ptrace_scope(scope)) {
        detail = "Cannot read ptrace_scope";
        return false;
    }

    if (scope == 0) {
        detail = "ptrace_scope=0 — any process can trace any process";
        return true;
    }

    if (scope >= 2) {
        return false;
    }

    return false;
}

static int check_seccomp_mode() {
    return read_int_from_file("/proc/self/seccomp");
}

struct HwBpChildReport {
    int attach_result;
    int hw_bp_count;
    int hw_wp_count;
    int set_bp_result;
};

#ifdef __aarch64__
#ifndef NT_ARM_HW_BP
#define NT_ARM_HW_BP 0x40b
#endif
#endif

static bool check_hardware_breakpoints(std::string& detail,
                                        std::vector<std::string>* found_items) {
    int pipe_fd[2];
    if (pipe(pipe_fd) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fd[0]); close(pipe_fd[1]);
        return false;
    }

    if (pid == 0) {
        close(pipe_fd[0]);

        HwBpChildReport rep = {};

        pid_t parent = getppid();

        int ret = ptrace(PTRACE_ATTACH, parent, nullptr, nullptr);
        if (ret < 0) {
            if (errno == EPERM) rep.attach_result = 2;
            else if (errno == ESRCH) rep.attach_result = 3;
            else rep.attach_result = 3;
            write(pipe_fd[1], &rep, sizeof(rep));
            close(pipe_fd[1]);
            _exit(0);
        }

        int wstatus = 0;
        waitpid(parent, &wstatus, 0);
        rep.attach_result = 0;

#ifdef __aarch64__
        struct user_hwdebug_state dbg{};
        struct iovec iov{};
        iov.iov_base = &dbg;
        iov.iov_len = sizeof(dbg);

        ret = ptrace(PTRACE_GETREGSET, parent, NT_ARM_HW_BP, &iov);
        if (ret == 0) {
            size_t avail = iov.iov_len;
            if (avail > sizeof(dbg)) avail = sizeof(dbg);
            size_t nregs = 0;
            if (avail > offsetof(struct user_hwdebug_state, dbg_regs)) {
                nregs = (avail - offsetof(struct user_hwdebug_state, dbg_regs)) /
                        sizeof(dbg.dbg_regs[0]);
                if (nregs > 16) nregs = 16;
            }
            for (size_t i = 0; i < nregs; i++) {
                if ((dbg.dbg_regs[i].ctrl & 1u) != 0 && dbg.dbg_regs[i].addr != 0) {
                    rep.hw_bp_count++;
                }
            }
        } else {
            rep.set_bp_result = -1;
        }
#endif

        ptrace(PTRACE_DETACH, parent, nullptr, nullptr);

        write(pipe_fd[1], &rep, sizeof(rep));
        close(pipe_fd[1]);
        _exit(0);
    }

    close(pipe_fd[1]);

    fd_set rset;
    FD_ZERO(&rset);
    FD_SET(pipe_fd[0], &rset);
    struct timeval tv = {3, 0};
    select(pipe_fd[0] + 1, &rset, nullptr, nullptr, &tv);

    HwBpChildReport rep{};
    bool got_report = false;
    ssize_t n = read(pipe_fd[0], &rep, sizeof(rep));
    got_report = (n == sizeof(rep));
    close(pipe_fd[0]);

    int wstatus = 0;
    int waited = waitpid(pid, &wstatus, WNOHANG);
    if (waited == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &wstatus, 0);
    }

    if (!got_report) return false;

    bool detected = false;
    std::string msg;

#ifdef __aarch64__
    if (rep.hw_bp_count > 0) {
        detected = true;
        char b[64];
        snprintf(b, sizeof(b), "%d HW breakpoints active", rep.hw_bp_count);
        if (!msg.empty()) msg += "; ";
        msg += b;
        if (found_items) {
            char it[64];
            snprintf(it, sizeof(it), "hw_breakpoints=%d hw_watchpoints=%d",
                     rep.hw_bp_count, rep.hw_wp_count);
            found_items->push_back(it);
        }
    }
    if (rep.hw_wp_count > 0) {
        detected = true;
        char b[64];
        snprintf(b, sizeof(b), "%d HW watchpoints active", rep.hw_wp_count);
        if (!msg.empty()) msg += "; ";
        msg += b;
    }
    if (rep.set_bp_result < 0 && rep.hw_bp_count == 0) {
        char b[128];
        snprintf(b, sizeof(b), "HW breakpoint probe: set_bp=%d, hw_bp=%d, hw_wp=%d",
                 rep.set_bp_result, rep.hw_bp_count, rep.hw_wp_count);
        if (found_items) found_items->push_back(b);
    }
#else
#endif

    if (detected) {
        detail = msg;
        return true;
    }

    return false;
}

struct SignalCheck {
    int signum;
    const char* name;
};

static bool addr_owned_by_system_lib(void* addr) {
    if (!addr) return false;
    uintptr_t target = (uintptr_t)addr;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;

    char line[1024];
    bool owned = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0;
        char mapname[512] = {};
        if (sscanf(line, "%llx-%llx %*7s %*x %*x:%*x %*u %511s",
                   &start, &end, mapname) < 2) continue;

        if (target < start || target >= end) continue;

        owned = is_system_path(mapname);
        if (!owned) {
            char clean[1024];
            strncpy(clean, line, sizeof(clean) - 1);
            clean[sizeof(clean) - 1] = '\0';
            size_t len = strlen(clean);
            while (len > 0 && (clean[len-1] == '\n' || clean[len-1] == '\r')) clean[--len] = '\0';

            if (len > 0) {
                LOGD("addr_owned_by_system_lib: addr=%p maps_line=[%s]", (void*)addr, clean);
            } else {
                LOGD("addr_owned_by_system_lib: addr=%p not found in any mapping", (void*)addr);
            }
        }
        break;
    }
    fclose(f);
    return owned;
}

static bool check_signal_handlers(std::string& detail,
                                   std::vector<std::string>* found_items) {
    static const SignalCheck signals[] = {
        { SIGTRAP, "SIGTRAP" },
        { SIGILL,  "SIGILL"  },
        { SIGSEGV, "SIGSEGV" },
        { SIGBUS,  "SIGBUS"  },
    };
    constexpr int N = sizeof(signals) / sizeof(signals[0]);

    bool detected = false;
    std::string msg;
    std::vector<std::string> items;

    for (int i = 0; i < N; i++) {
        struct sigaction cur;
        if (sigaction(signals[i].signum, nullptr, &cur) != 0) continue;
        if (cur.sa_handler == SIG_DFL || cur.sa_handler == SIG_IGN) continue;

        if (addr_owned_by_system_lib((void*)cur.sa_handler)) continue;

        detected = true;
        char buf[128];
        snprintf(buf, sizeof(buf),
                 "%s handler = %p (not owned by libsigchain/libart/libc)",
                 signals[i].name, (void*)cur.sa_handler);
        items.push_back(buf);

        {
            uintptr_t haddr = (uintptr_t)cur.sa_handler;
            FILE* mf = fopen("/proc/self/maps", "r");
            if (mf) {
                char mline[1024];
                while (fgets(mline, sizeof(mline), mf)) {
                    unsigned long long mstart = 0, mend = 0;
                    if (sscanf(mline, "%llx-%llx", &mstart, &mend) < 2) continue;
                    if (haddr >= mstart && haddr < mend) {
                        size_t len = strlen(mline);
                        while (len > 0 && (mline[len-1] == '\n' || mline[len-1] == '\r')) mline[--len] = '\0';
                        std::string maps_entry = len > 0 ? std::string(mline) : "anon";
                        items.push_back(std::string("maps: ") + maps_entry);
                        break;
                    }
                }
                fclose(mf);
            }
        }

        if (msg.empty()) msg = signals[i].name;
        else msg += std::string(", ") + signals[i].name;
    }

    if (detected) {
        detail = "Non-default signal handler(s), unknown owner: " + msg;
        if (found_items) *found_items = std::move(items);
        return true;
    }
    return false;
}

struct AnonExecInfo {
    size_t total_pages;
    size_t total_size_kb;
    int region_count;
    size_t max_region_kb;
};

static AnonExecInfo count_anon_exec_pages() {
    AnonExecInfo info = {};

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return info;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char perms[8] = {};
        unsigned long long start = 0, end = 0;
        char mapname[512] = {};
        int n = sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*u %511s",
                       &start, &end, perms, mapname);
        if (n < 3) continue;

        bool is_exec = (perms[2] == 'x');
        if (!is_exec) continue;

        bool is_anon = (mapname[0] == '\0') ||
                       (mapname[0] == '[' && strncmp(mapname, "[anon:", 6) == 0);

        if (!is_anon) continue;

        if (mapname[0] == '[' &&
            (strstr(mapname, "jit") || strstr(mapname, "JIT") ||
             strstr(mapname, "dalvik"))) {
            continue;
        }

        size_t size_kb = (end - start) / 1024;
        size_t pages = (end - start) / 4096;
        if ((end - start) % 4096 != 0) pages++;

        info.total_pages += pages;
        info.total_size_kb += size_kb;
        info.region_count++;

        if (size_kb > info.max_region_kb) info.max_region_kb = size_kb;
    }
    fclose(f);

    return info;
}

static bool scan_maps_for_hooking(std::string& detail,
                                    std::vector<std::string>* found_items) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) {
        detail = "Cannot open /proc/self/maps";
        return false;
    }

    char line[1024];
    std::vector<std::string> suspicious;

    while (fgets(line, sizeof(line), f)) {
        char perms[8] = {};
        unsigned long long start = 0, end = 0;
        char mapname[256] = {};
        int n = sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*u %255s",
                       &start, &end, perms, mapname);
        if (n < 3 || perms[2] != 'x') continue;

        bool is_anon = (mapname[0] == '\0') ||
                       (mapname[0] == '[' && strncmp(mapname, "[anon:", 6) == 0);
        if (!is_anon) continue;

        if (mapname[0] == '[' &&
            (strstr(mapname, "jit") || strstr(mapname, "JIT") ||
             strstr(mapname, "dalvik"))) {
            continue;
        }

        std::string entry(line);
        while (!entry.empty() && (entry.back() == '\n' || entry.back() == '\r')) {
            entry.pop_back();
        }

        if (perms[1] == 'w') {
            suspicious.push_back(std::string("rwx anon: ") + entry);
            continue;
        }

        size_t size_kb = (end - start) / 1024;
        if (size_kb > 4) {
            char buf[128];
            snprintf(buf, sizeof(buf),
                "Anonymous exec mapping [%llx-%llx] %zuK",
                start, end, size_kb);
            suspicious.push_back(buf);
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

CheckResult check_hooking_detection() {
    CheckResult result;
    result.id = "hooking_detection";
    result.status = CheckStatus::PASS;

    std::string ptrace_detail;
    bool ptrace_found = probe_ptrace_self(ptrace_detail);

    int seccomp = check_seccomp_mode();

    std::string hook_detail;
    std::vector<std::string> hook_found;
    bool hook_found_flag = scan_maps_for_hooking(hook_detail, &hook_found);

    std::string hwbp_detail;
    std::vector<std::string> hwbp_items;
    bool hwbp_found = check_hardware_breakpoints(hwbp_detail, &hwbp_items);

    std::string sigh_detail;
    std::vector<std::string> sigh_items;
    bool sigh_found = check_signal_handlers(sigh_detail, &sigh_items);

    AnonExecInfo anon_info = count_anon_exec_pages();

    if (ptrace_found) {
        result.status = CheckStatus::FAIL;
        result.detail = ptrace_detail;
        return result;
    }

    if (hwbp_found) {
        result.status = CheckStatus::FAIL;
        result.detail = hwbp_detail;
        result.found_items = std::move(hwbp_items);
        return result;
    }

    if (sigh_found) {
        result.status = CheckStatus::FAIL;
        result.detail = sigh_detail;
        result.found_items = std::move(sigh_items);
        return result;
    }

    if (hook_found_flag) {
        result.status = CheckStatus::WARN;
        result.detail = std::string("Suspicious memory: ") + hook_detail;
        result.found_items = std::move(hook_found);
        return result;
    }

    if (anon_info.total_pages > 0) {
        result.status = CheckStatus::WARN;
        char buf[256];
        snprintf(buf, sizeof(buf),
            "anon_exec: %zu pages (%zu KB) across %d regions (max region %zu KB)",
            anon_info.total_pages, anon_info.total_size_kb,
            anon_info.region_count, anon_info.max_region_kb);
        result.detail = buf;
        return result;
    }

    if (seccomp == 0) {
        result.status = CheckStatus::WARN;
        result.detail = "seccomp disabled (mode 0) — possible rootkit concealment";
        return result;
    }

    char buf[256];
    snprintf(buf, sizeof(buf),
        "ptrace_scope OK, seccomp=%d, HW BP OK, signals OK, no hooking artifacts",
        seccomp);
    result.detail = buf;
    return result;
}
