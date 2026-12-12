// Root, KSU, hooking and prop-mismatch checks.

#include "../include/detector_types.h"
#include "../include/common_paths.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <string>
#include <vector>
#include <algorithm>
#include <dirent.h>
#include <signal.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/prctl.h>
#include <linux/prctl.h>

static bool path_exists(const char* p) {
    struct stat st{};
    return stat(p, &st) == 0;
}

static bool is_tmpfs(const char* path) {
    struct statfs sfs{};
    if (statfs(path, &sfs) != 0) return false;
    return (unsigned long)sfs.f_type == 0x01021994UL;
}

static int read_int_file(const char* path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    char buf[32] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    return atoi(buf);
}

CheckResult check_kallsyms_scan() {
    CheckResult result;
    result.id = "kallsyms_scan";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/kallsyms", "r");
    if (!f) {
        return result;
    }

    std::vector<std::string> found;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "ksu_") || strstr(line, "kernelsu")) {
            char* addr_end = strchr(line, ' ');
            if (addr_end) {
                char* t = addr_end + 1;
                while (*t == ' ') t++;
                char* sym = t;
                while (*sym && *sym != '\n' && *sym != '\r') sym++;
                *sym = '\0';
                found.push_back(std::string("KernelSU: ") + t);
            }
        }
        if (strstr(line, "magisk")) {
            found.push_back("Magisk kernel symbol");
        }
    }
    fclose(f);

    if (!found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = found[0];
        if (found.size() > 1)
            result.detail += " (+" + std::to_string(found.size() - 1) + " more KSU symbols)";
        result.found_items = std::move(found);
    } else {
        result.detail = "No KernelSU symbols in kallsyms";
    }
    return result;
}

CheckResult check_frida_port() {
    CheckResult result;
    result.id = "frida_port";
    result.status = CheckStatus::PASS;

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        result.status = CheckStatus::SKIP;
        result.detail = std::string("Cannot create socket: ") + strerror(errno);
        return result;
    }

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(27042);
    addr.sin_addr.s_addr = htonl(0x7F000001);

    struct timeval tv{};
    tv.tv_sec = 1;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int ret = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    close(sock);

    if (ret == 0) {
        result.status = CheckStatus::FAIL;
        result.detail = "Frida server detected on 127.0.0.1:27042 — connection succeeded";
    }
    return result;
}

CheckResult check_hook_libs() {
    CheckResult result;
    result.id = "hook_libs";
    result.status = CheckStatus::PASS;

    static const char* HOOK_LIBS[] = {
        "libsandhook", "libshadowhook", "libinlinehook",
        "libfrida-gadget", "libfrida_gadget", "frida-agent",
        "libxposed_art", "libxposed_art_dl",
        "libtaichi", "libmoonlight",
        nullptr
    };

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return result;

    std::vector<std::string> found;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; HOOK_LIBS[i]; i++) {
            if (strstr(line, HOOK_LIBS[i])) {
                found.push_back(HOOK_LIBS[i]);
                break;
            }
        }
    }
    fclose(f);

    if (!found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "Hook libs loaded: " + found[0];
        if (found.size() > 1)
            result.detail += " (+" + std::to_string(found.size() - 1) + " more)";
        result.found_items = std::move(found);
    }
    return result;
}

CheckResult check_pty_fd() {
    CheckResult result;
    result.id = "pty_fd";
    result.status = CheckStatus::PASS;

    DIR* dir = opendir("/proc/self/fd");
    if (!dir) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot open /proc/self/fd";
        return result;
    }

    int pty_count = 0;
    struct dirent* ent;
    while ((ent = readdir(dir)) != nullptr) {
        if (ent->d_name[0] == '.') continue;
        char link[512];
        snprintf(link, sizeof(link), "/proc/self/fd/%s", ent->d_name);
        char target[256] = {};
        ssize_t len = readlink(link, target, sizeof(target) - 1);
        if (len > 0) {
            target[len] = '\0';
            if (strstr(target, "/dev/ptmx") || strstr(target, "/dev/pts/") ||
                strstr(target, "/dev/console")) {
                pty_count++;
            }
        }
    }
    closedir(dir);

    if (pty_count > 0) {
        char detail[128];
        snprintf(detail, sizeof(detail),
            "Found %d PTY file descriptor(s) — interactive shell/debugger session (Frida/ADB)",
            pty_count);
        result.status = CheckStatus::WARN;
        result.detail = detail;
    }
    return result;
}

CheckResult check_high_fd_count() {
    CheckResult result;
    result.id = "high_fd";
    result.status = CheckStatus::PASS;

    DIR* dir = opendir("/proc/self/fd");
    if (!dir) {
        result.status = CheckStatus::SKIP;
        return result;
    }

    int count = 0;
    while (readdir(dir)) count++;
    closedir(dir);
    count -= 2;

    if (count > 500) {
        char detail[128];
        snprintf(detail, sizeof(detail),
            "High FD count: %d open file descriptors — possible root tool running in process",
            count);
        result.status = CheckStatus::WARN;
        result.detail = detail;
    } else {
        char detail[64];
        snprintf(detail, sizeof(detail), "FD count: %d (normal)", count);
        result.detail = detail;
    }
    return result;
}

CheckResult check_interactive_terminal() {
    CheckResult result;
    result.id = "interactive_terminal";
    result.status = CheckStatus::PASS;

    std::string ttys;
    for (int i = 0; i <= 2; i++) {
        if (isatty(i)) {
            if (!ttys.empty()) ttys += ", ";
            ttys += "fd=" + std::to_string(i);
        }
    }

    if (!ttys.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "Interactive terminal detected on " + ttys +
                        " — process likely spawned from ADB shell or terminal emulator (root)";
    }
    return result;
}

CheckResult check_proc1_maps() {
    CheckResult result;
    result.id = "proc1_maps";
    result.status = CheckStatus::PASS;

    static const char* SUSPICIOUS[] = {
        "zygisk", "magisk", "ksu", "apatch",
        nullptr
    };

    FILE* f = fopen("/proc/1/maps", "r");
    if (!f) {
        return result;
    }

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        for (int i = 0; SUSPICIOUS[i]; i++) {
            if (strstr(line, SUSPICIOUS[i])) {
                result.status = CheckStatus::FAIL;
                result.detail = std::string("Root framework injected into init: ") + SUSPICIOUS[i];
                fclose(f);
                return result;
            }
        }
    }
    fclose(f);
    return result;
}

CheckResult check_kernel_cmdline() {
    CheckResult result;
    result.id = "kernel_cmdline";
    result.status = CheckStatus::PASS;

    int fd = open("/proc/cmdline", O_RDONLY);
    if (fd < 0) {
        return result;
    }

    char buf[4096] = {};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return result;

    std::string cmdline(buf);
    std::vector<std::string> issues;

    if (cmdline.find("androidboot.selinux=permissive") != std::string::npos)
        issues.push_back("androidboot.selinux=permissive (SELinux disabled at boot)");

    if (cmdline.find("androidboot.veritymode=disabled") != std::string::npos ||
        cmdline.find("dm_verity.devices_wait=0") != std::string::npos)
        issues.push_back("dm-verity disabled in cmdline (verified boot bypass)");

    if (cmdline.find("androidboot.enable_dm-verity=0") != std::string::npos ||
        cmdline.find("androidboot.verifiedbootstate=orange") != std::string::npos)
        issues.push_back("Bootloader unlocked / verification disabled in cmdline");

    if (cmdline.find("androidboot.flash.locked=0") != std::string::npos)
        issues.push_back("Bootloader flash.locked=0 (unlocked) in cmdline");

    if (cmdline.find("no_console_suspend=1") != std::string::npos)
        issues.push_back("Console suspend disabled — debug kernel");

    if (!issues.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = issues[0];
        if (issues.size() > 1)
            result.detail += " (+" + std::to_string(issues.size() - 1) + " more cmdline issues)";
        result.found_items = std::move(issues);
    }
    return result;
}

CheckResult check_syscall_timing() {
    CheckResult result;
    result.id = "syscall_timing";
    result.status = CheckStatus::PASS;

    for (int i = 0; i < 5; i++) {
        syscall(SYS_getpid, 0, 0, 0, 0, 0, 0);
        getpid();
    }

    long long dir_total = 0;
    for (int i = 0; i < 50; i++) {
        struct timespec ts1{}, ts2{};
        clock_gettime(CLOCK_MONOTONIC, &ts1);
        syscall(SYS_getpid, 0, 0, 0, 0, 0, 0);
        clock_gettime(CLOCK_MONOTONIC, &ts2);
        long long ns = (ts2.tv_sec - ts1.tv_sec) * 1000000000LL +
                       (ts2.tv_nsec - ts1.tv_nsec);
        dir_total += ns;
    }
    long long dir_avg = dir_total / 50;

    long long libc_total = 0;
    for (int i = 0; i < 50; i++) {
        struct timespec ts1{}, ts2{};
        clock_gettime(CLOCK_MONOTONIC, &ts1);
        getpid();
        clock_gettime(CLOCK_MONOTONIC, &ts2);
        long long ns = (ts2.tv_sec - ts1.tv_sec) * 1000000000LL +
                       (ts2.tv_nsec - ts1.tv_nsec);
        libc_total += ns;
    }
    long long libc_avg = libc_total / 50;

    long long overhead = libc_avg - dir_avg;
    bool is_hooked = (overhead > 500 && dir_avg > 50 &&
                      (double)libc_avg / (double)(dir_avg > 0 ? dir_avg : 1) > 2.0);

    char detail[256];
    snprintf(detail, sizeof(detail),
        "syscall avg=%.1fns, libc avg=%.1fns, overhead=%.1fns%s",
        (double)dir_avg, (double)libc_avg, (double)overhead,
        is_hooked ? " — HOOKED (libc getpid significantly slower than direct syscall)" : "");

    if (is_hooked) {
        result.status = CheckStatus::WARN;
    }
    result.detail = detail;
    return result;
}

CheckResult check_process_vm_readv() {
    CheckResult result;
    result.id = "process_vm_readv";
    result.status = CheckStatus::PASS;

    char remote_buf = 0;
    struct iovec local_iov = { &remote_buf, 1 };
    struct iovec remote_iov = { (void*)1, 1 };

    ssize_t ret = process_vm_readv(1, &local_iov, 1, &remote_iov, 1, 0);

    if (ret > 0) {
        result.status = CheckStatus::FAIL;
        result.detail = "process_vm_readv(1) succeeded — app can read init's memory (PTRACE capability)";
        return result;
    }

    if (errno == EFAULT) {
        result.status = CheckStatus::WARN;
        result.detail = "process_vm_readv returned EFAULT (not EPERM) — process likely has PTRACE capability";
    }
    return result;
}

CheckResult check_user_ca_certs() {
    CheckResult result;
    result.id = "user_ca_certs";
    result.status = CheckStatus::PASS;

    DIR* dir = opendir("/data/misc/user/0/cacerts-added/");
    if (!dir) return result;

    int count = 0;
    while (readdir(dir)) count++;
    closedir(dir);
    count -= 2;

    if (count > 0) {
        char detail[128];
        snprintf(detail, sizeof(detail),
            "Found %d user-installed CA certificate(s) in cacerts-added/ — possible MITM proxy (Frida/HttpToolkit)",
            count);
        result.status = CheckStatus::WARN;
        result.detail = detail;
    }
    return result;
}

CheckResult check_resetprop() {
    CheckResult result;
    result.id = "resetprop";
    result.status = CheckStatus::PASS;

    static const char* RESETPROP_PATHS[] = {
        "/data/adb/resetprop",
        "/data/local/tmp/resetprop",
        "/sbin/resetprop",
        "/system/bin/resetprop",
        "/system/xbin/resetprop",
        nullptr
    };

    for (int i = 0; RESETPROP_PATHS[i]; i++) {
        struct stat st{};
        if (stat(RESETPROP_PATHS[i], &st) == 0 && (st.st_mode & S_IXOTH)) {
            result.status = CheckStatus::FAIL;
            result.detail = std::string("resetprop binary found at ") +
                           RESETPROP_PATHS[i] +
                           " — Magisk property manipulation tool present";
            return result;
        }
    }
    return result;
}

CheckResult check_ld_library_path() {
    CheckResult result;
    result.id = "ld_library_path";
    result.status = CheckStatus::PASS;

    const char* ld = getenv("LD_LIBRARY_PATH");
    if (!ld || strlen(ld) == 0) return result;

    std::string path(ld);
    std::vector<std::string> issues;

    if (path.find("/data/adb") != std::string::npos)
        issues.push_back("LD_LIBRARY_PATH contains /data/adb — library injection");
    if (path.find("/sbin") != std::string::npos)
        issues.push_back("LD_LIBRARY_PATH contains /sbin (root binary injection)");
    if (path.find(".") == 0 || path.find(":.") != std::string::npos)
        issues.push_back("LD_LIBRARY_PATH contains current dir '. (injection risk)");
    if (path.find("/data/local/tmp") != std::string::npos)
        issues.push_back("LD_LIBRARY_PATH contains /data/local/tmp (unusual)");
    if (path.find("/magisk") != std::string::npos)
        issues.push_back("LD_LIBRARY_PATH contains magisk path");

    if (!issues.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = issues[0];
        if (issues.size() > 1)
            result.detail += " (+" + std::to_string(issues.size() - 1) + " more issues)";
        result.found_items = std::move(issues);
        return result;
    }

    result.detail = std::string("LD_LIBRARY_PATH=") + path + " (clean)";
    return result;
}

CheckResult check_root_tmpfs() {
    CheckResult result;
    result.id = "root_tmpfs";
    result.status = CheckStatus::PASS;

    std::vector<std::string> found;

    if (is_tmpfs("/sbin")) {
        found.push_back("/sbin (tmpfs)");
    }

    if (path_exists("/sys/kernel/ksu")) {
        found.push_back("/sys/kernel/ksu");
    }

    if (path_exists("/dev/ksu")) {
        found.push_back("/dev/ksu");
    }

    if (path_exists("/dev/apatch")) {
        found.push_back("/dev/apatch");
    }

    if (!found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = found[0];
        if (found.size() > 1)
            result.detail += " (+" + std::to_string(found.size() - 1) + " more root artifacts)";
        result.found_items = std::move(found);
    }
    return result;
}

CheckResult check_ksu_kill_magic() {
    CheckResult result;
    result.id = "ksu_kill_magic";
    result.status = CheckStatus::PASS;

    errno = 0;
    int ret = kill(0, 0x1314);

    if (ret == 0) {
        result.status = CheckStatus::FAIL;
        result.detail = "kill(0, 0x1314) returned 0 — KernelSU magic signal intercepted";
    } else if (errno != EINVAL) {
        char detail[128];
        snprintf(detail, sizeof(detail),
            "kill(0, 0x1314) returned errno=%d instead of EINVAL — unusual kernel behavior",
            errno);
        result.status = CheckStatus::WARN;
        result.detail = detail;
    }
    return result;
}

CheckResult check_ksu_prctl() {
    CheckResult result;
    result.id = "ksu_prctl";
    result.status = CheckStatus::PASS;

    errno = 0;
    long ret = prctl(PR_SET_MM, 0xDEAD, 0, 0, 0);

    if (errno != EINVAL && errno != EPERM && errno != EBADF) {
        char detail[128];
        snprintf(detail, sizeof(detail),
            "prctl(PR_SET_MM, 0xDEAD) returned errno=%d — KernelSU Next modified behavior",
            errno);
        result.status = CheckStatus::WARN;
        result.detail = detail;
    }
    return result;
}

CheckResult check_ksu_socket() {
    CheckResult result;
    result.id = "ksu_socket";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/net/unix", "r");
    if (!f) return result;

    char line[512];
    std::vector<std::string> found;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "ksu") || strstr(line, "kernelsu")) {
            found.push_back("KSU socket: " + std::string(line));
        }
        if (strstr(line, "magisk")) {
            found.push_back("Magisk socket: " + std::string(line));
        }
    }
    fclose(f);

    if (!found.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = found[0];
        if (result.detail.length() > 200)
            result.detail = result.detail.substr(0, 200) + "...";
        if (found.size() > 1)
            result.detail += " (+" + std::to_string(found.size() - 1) + " more sockets)";
        result.found_items = std::move(found);
    }
    return result;
}

CheckResult check_build_prop_mismatch() {
    CheckResult result;
    result.id = "build_prop_mismatch";
    result.status = CheckStatus::PASS;

    static const char* PROP_FILES[] = {
        "/system/build.prop", "/system/system/build.prop",
        "/vendor/build.prop", "/product/build.prop",
        "/system_ext/build.prop", "/odm/build.prop", nullptr
    };
    static const char* CHECK_KEYS[] = {
        "ro.build.fingerprint",
        "ro.build.version.security_patch",
        "ro.build.version.release",
        "ro.product.model",
        "ro.product.device",
        nullptr
    };

    std::string file_vals[8];
    bool have_file[8] = { false };
    std::string file_debuggable, file_secure, file_tags;
    bool parsed_any = false;

    auto parse_file = [&](const char* path) {
        FILE* f = fopen(path, "r");
        if (!f) return;
        parsed_any = true;
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "ro.debuggable=", 14) == 0)
                file_debuggable = std::string(line + 14);
            else if (strncmp(line, "ro.secure=", 10) == 0)
                file_secure = std::string(line + 10);
            else if (strncmp(line, "ro.build.tags=", 14) == 0)
                file_tags = std::string(line + 14);
            for (int k = 0; CHECK_KEYS[k]; k++) {
                size_t klen = strlen(CHECK_KEYS[k]);
                if (strncmp(line, CHECK_KEYS[k], klen) != 0 || line[klen] != '=')
                    continue;
                std::string v(line + klen + 1);
                while (!v.empty() && (v.back() == '\n' || v.back() == '\r')) v.pop_back();
                if (!v.empty()) {
                    if (have_file[k]) file_vals[k] += "|";
                    file_vals[k] += v;
                    have_file[k] = true;
                }
            }
        }
        fclose(f);
    };

    for (int i = 0; PROP_FILES[i]; i++) parse_file(PROP_FILES[i]);

    auto trim = [](std::string& s) {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    };
    trim(file_debuggable);
    trim(file_secure);
    trim(file_tags);

    if (file_tags == "test-keys") {
        result.status = CheckStatus::FAIL;
        result.detail = "/system/build.prop has test-keys — device likely has custom firmware";
        return result;
    }

    if (file_debuggable == "1") {
        result.status = CheckStatus::WARN;
        result.detail = "ro.debuggable=1 in build.prop — debuggable build (userdebug/eng)";
        return result;
    }

    if (file_secure == "0") {
        result.status = CheckStatus::FAIL;
        result.detail = "ro.secure=0 in build.prop — root shell enabled";
        return result;
    }

    if (!parsed_any) return result;

    std::vector<std::string> mism;
    for (int k = 0; CHECK_KEYS[k]; k++) {
        if (!have_file[k]) continue;
        char buf[256];
        if (__system_property_get(CHECK_KEYS[k], buf) <= 0 || buf[0] == '\0')
            continue;
        std::string rt(buf);
        bool ok = false;
        size_t pos = 0;
        while (pos <= file_vals[k].size()) {
            size_t sep = file_vals[k].find('|', pos);
            std::string one = (sep == std::string::npos)
                ? file_vals[k].substr(pos)
                : file_vals[k].substr(pos, sep - pos);
            if (one == rt) { ok = true; break; }
            if (sep == std::string::npos) break;
            pos = sep + 1;
        }
        if (!ok) {
            mism.push_back("Mismatch " + std::string(CHECK_KEYS[k]) +
                ": file=" + file_vals[k] + " runtime=" + rt);
        }
    }

    if (!mism.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = mism[0];
        if (mism.size() > 1)
            result.detail += " (+" + std::to_string(mism.size() - 1) + " more)";
        result.found_items = std::move(mism);
    }

    return result;
}

static const char* HOOK_LIBRARY_NAMES[] = {
    "libsandhook", "libshadowhook", "libinlinehook",
    "libfrida-gadget", "libfrida_gadget", "frida-agent",
    "libxposed_art", "libxposed_art_dl",
    "libtaichi", "libmoonlight",
    "linjector", "libnphook",
    "libriru", "libzygisk", "lsplant", "liblsplant", "lsposed",
    "frida-helper",
    "libepic", "libpine", "libwhale", "libmemtrack_real",
    "libandroid_runtime_hook", "libsubstrate", "libriru_edxp",
    nullptr
};

static bool is_nonstandard_lib_path(const char* path) {
    return !is_standard_lib_path(path);
}

CheckResult check_hook_libraries() {
    CheckResult result;
    result.id = "hook_libraries";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot open /proc/self/maps";
        return result;
    }

    std::vector<std::string> found_hooks;
    std::vector<std::string> found_nonstd;

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char perms[8] = {}, path[512] = {};
        unsigned long long start = 0, end = 0;
        int n = sscanf(line, "%llx-%llx %7s %*x %*x:%*x %*u %511s",
                       &start, &end, perms, path);
        if (n < 3) continue;

        if (strstr(path, "jit") || strstr(path, "JIT") ||
            strstr(path, "vdso") || strstr(path, "vvar") ||
            strcmp(path, "[vectors]") == 0 || strcmp(path, "[sigpage]") == 0 ||
            strcmp(path, "[kuserhelpers]") == 0 ||
            strcmp(path, "[heap]") == 0 || strcmp(path, "[stack]") == 0)
            continue;

        for (int i = 0; HOOK_LIBRARY_NAMES[i]; i++) {
            if (strstr(line, HOOK_LIBRARY_NAMES[i]) ||
                strstr(path, HOOK_LIBRARY_NAMES[i])) {
                if (std::find(found_hooks.begin(), found_hooks.end(),
                              HOOK_LIBRARY_NAMES[i]) == found_hooks.end()) {
                    found_hooks.push_back(HOOK_LIBRARY_NAMES[i]);
                }
                break;
            }
        }

        if (n >= 4 && perms[2] == 'x' && is_nonstandard_lib_path(path)) {
            found_nonstd.push_back(path);
        }
    }
    fclose(f);

    if (!found_hooks.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "Hook libraries loaded: " + found_hooks[0];
        if (found_hooks.size() > 1)
            result.detail += " (+" + std::to_string(found_hooks.size()-1) + " more)";
        result.found_items = std::move(found_hooks);
        return result;
    }

    if (!found_nonstd.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = std::string("Non-standard executable lib: ") + found_nonstd[0];
        if (found_nonstd.size() > 1)
            result.detail += " (+" + std::to_string(found_nonstd.size()-1) + " more)";
        result.found_items = std::move(found_nonstd);
        return result;
    }

    result.detail = "No hook libraries or non-standard paths in maps";
    return result;
}

CheckResult check_native_bridge() {
    CheckResult result;
    result.id = "native_bridge";
    result.status = CheckStatus::PASS;

    const char* prop = "ro.dalvik.vm.native.bridge";
    char value[PROP_VALUE_MAX + 1] = {};
    __system_property_get(prop, value);

    if (strlen(value) > 0 && strcmp(value, "0") != 0) {
        if (strstr(value, "houdini") || strstr(value, "Houdini")) {
            result.status = CheckStatus::WARN;
            result.detail = std::string("Native bridge active: ") + value +
                            " — Houdini ARM→x86 translator (emulator/root indicator)";
        } else {
            result.status = CheckStatus::WARN;
            result.detail = std::string("Native bridge active: ") + value +
                            " — possible emulation layer";
        }
    }
    return result;
}
