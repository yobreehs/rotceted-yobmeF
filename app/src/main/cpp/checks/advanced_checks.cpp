// TEE timing and kernel release checks.

#include "../include/detector_types.h"
#include "../include/common_paths.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <dlfcn.h>
#include <string>
#include <cstring>
#include <cstdint>
#include <time.h>
#include <stdlib.h>
#include <vector>
#include <algorithm>
#include <android/log.h>

#define LOG_TAG "FemboyRootDetector"

#define BINDER_VERSION _IOWR('b', 9, struct binder_version_t)
struct binder_version_t { int32_t protocol_version; };

static uint64_t read_cntvct_safe() {
    uint64_t val = 0;
#if defined(__aarch64__)
    __asm__ volatile("isb; mrs %0, cntvct_el0; isb" : "=r"(val) :: "memory");
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    val = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
#endif
    return val;
}

static uint64_t read_cntfrq_safe() {
    uint64_t val = 0;
#if defined(__aarch64__)
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(val));
#endif
    return val > 0 ? val : 1000000000ULL;
}

static double ticks_to_ns(uint64_t ticks) {
    return (double)ticks * 1e9 / (double)read_cntfrq_safe();
}

static double sample_median(std::vector<double>& v) {
    if (v.empty()) return 0;
    std::sort(v.begin(), v.end());
    return v[v.size()/2];
}

static void find_keystore_pid(int& out_uid, bool& found, bool& maps_clean) {
    out_uid = -1;
    found = false;
    maps_clean = true;
    DIR* proc = opendir("/proc");
    if (!proc) return;
    while (dirent* ent = readdir(proc)) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        std::string pid(ent->d_name);
        std::string cmd_path = "/proc/" + pid + "/cmdline";
        int cfd = open(cmd_path.c_str(), O_RDONLY);
        if (cfd < 0) continue;
        char cmd[256]{};
        ssize_t n = read(cfd, cmd, sizeof(cmd) - 1);
        close(cfd);
        bool is_keystore = false;
        if (n > 0) {
            cmd[n] = '\0';
            std::string cmdline(cmd);
            is_keystore = cmdline.find("keystore") != std::string::npos;
        }
        if (!is_keystore) {
            std::string comm_path = "/proc/" + pid + "/comm";
            int comm_fd = open(comm_path.c_str(), O_RDONLY);
            if (comm_fd >= 0) {
                char comm_buf[64]{};
                ssize_t cn = read(comm_fd, comm_buf, sizeof(comm_buf) - 1);
                close(comm_fd);
                if (cn > 0) {
                    comm_buf[cn] = '\0';
                    std::string comm(comm_buf);
                    if (comm.find("keystore") != std::string::npos) is_keystore = true;
                }
            }
        }
        if (!is_keystore) continue;
        found = true;
        std::string uid_path = "/proc/" + pid + "/status";
        int ufd = open(uid_path.c_str(), O_RDONLY);
        if (ufd >= 0) {
            char ubuf[1024]{};
            ssize_t un = read(ufd, ubuf, sizeof(ubuf) - 1);
            close(ufd);
            if (un > 0) {
                ubuf[un] = '\0';
                const char* uid_tag = strstr(ubuf, "Uid:");
                if (uid_tag) {
                    int uid = 0;
                    sscanf(uid_tag + 4, "%d", &uid);
                    out_uid = uid;
                }
            }
        }
        std::string maps_path = "/proc/" + pid + "/maps";
        int mfd = open(maps_path.c_str(), O_RDONLY);
        if (mfd >= 0) {
            char mbuf[4096]{};
            ssize_t mn = read(mfd, mbuf, sizeof(mbuf) - 1);
            close(mfd);
            if (mn > 0) {
                mbuf[mn] = '\0';
                static const char* hook_markers[] = {
                    "frida", "xposed", "sandhook", "shadowhook",
                    "lsposed", "riru", "zygisk", nullptr
                };
                for (int i = 0; hook_markers[i]; ++i) {
                    if (strstr(mbuf, hook_markers[i]) != nullptr) {
                        maps_clean = false;
                        break;
                    }
                }
            }
        }
        break;
    }
    closedir(proc);
}

static void probe_keystore_integrity(CheckResult& result) {
    int uid = -1;
    bool found = false;
    bool maps_clean = true;
    find_keystore_pid(uid, found, maps_clean);
    if (!found) {
        return;
    }
    constexpr int AID_KEYSTORE = 1017;
    if (uid != AID_KEYSTORE && uid >= 0) {
        result.status = CheckStatus::FAIL;
        char b[64];
        snprintf(b, sizeof(b), "ks_uid:%d (expected %d)", uid, AID_KEYSTORE);
        result.found_items.push_back(b);
    }
    if (!maps_clean) {
        result.status = CheckStatus::FAIL;
        result.found_items.push_back("ks_maps: hook lib in keystore process");
    }
}

CheckResult check_tee_timing() {
    CheckResult result;
    result.id = "tee_timing";
    result.status = CheckStatus::PASS;

    int fd = open("/dev/binder", O_RDWR | O_NONBLOCK);
    if (fd < 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot open /dev/binder";
        return result;
    }

    void* mmap_addr = mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mmap_addr == MAP_FAILED) {
        result.status = CheckStatus::SKIP;
        result.detail = "Cannot mmap binder";
        close(fd);
        return result;
    }
    munmap(mmap_addr, 4096);

    const int N = 16;
    const int WARMUP = 3;
    std::vector<double> libc_times, syscall_times, asm_times;

    static long (*libc_ioctl)(int, unsigned long, void*) =
        (long (*)(int, unsigned long, void*))dlsym(RTLD_NEXT, "ioctl");

    for (int i = 0; i < N + WARMUP; i++) {
        binder_version_t v1{}, v2{}, v3{};

        uint64_t t0 = read_cntvct_safe();
        ioctl(fd, BINDER_VERSION, &v1);
        uint64_t t1 = read_cntvct_safe();

        uint64_t t2 = read_cntvct_safe();
        if (libc_ioctl) libc_ioctl(fd, BINDER_VERSION, &v2);
        else ioctl(fd, BINDER_VERSION, &v2);
        uint64_t t3 = read_cntvct_safe();

        uint64_t t4 = read_cntvct_safe();
        syscall(SYS_ioctl, fd, BINDER_VERSION, &v3);
        uint64_t t5 = read_cntvct_safe();

        if (i >= WARMUP) {
            libc_times.push_back(ticks_to_ns(t1 - t0));
            syscall_times.push_back(ticks_to_ns(t3 - t2));
            asm_times.push_back(ticks_to_ns(t5 - t4));
        }
    }
    close(fd);

    double med_libc    = sample_median(libc_times);
    double med_syscall = sample_median(syscall_times);
    double med_asm     = sample_median(asm_times);

    if (med_syscall < 100) med_syscall = 100;
    if (med_asm < 100)     med_asm     = 100;

    double ratio_libc_vs_syscall = med_libc / med_syscall;
    double ratio_libc_vs_asm     = med_libc / med_asm;

    bool consistent = (std::abs(med_syscall - med_asm) / std::max(med_syscall, med_asm)) < 0.5;

    char buf[256];

    if (!consistent) {
        result.status = CheckStatus::SKIP;
        snprintf(buf, sizeof(buf),
            "syscall/asm backends unstable (syscall=%.0fns asm=%.0fns) — skipping",
            med_syscall, med_asm);
        result.detail = buf;
        return result;
    }

    double ratio = std::min(ratio_libc_vs_syscall, ratio_libc_vs_asm);

    if (ratio > 4.0) {
        result.status = CheckStatus::FAIL;
        snprintf(buf, sizeof(buf),
            "Binder timing anomaly: libc=%.0fns syscall=%.0fns asm=%.0fns ratio=%.1fx",
            med_libc, med_syscall, med_asm, ratio);
        result.detail = buf;
    } else if (ratio > 2.0) {
        result.status = CheckStatus::WARN;
        snprintf(buf, sizeof(buf),
            "Elevated binder latency: ratio=%.1fx (libc=%.0fns vs syscall=%.0fns)",
            ratio, med_libc, med_syscall);
        result.detail = buf;
    } else {
        snprintf(buf, sizeof(buf),
            "Normal: libc=%.0fns syscall=%.0fns ratio=%.2fx",
            med_libc, med_syscall, ratio);
        result.detail = buf;
    }

    probe_keystore_integrity(result);
    if (!result.found_items.empty()) {
        std::string extra;
        for (const auto& item : result.found_items) {
            if (!extra.empty()) extra += "; ";
            extra += item;
        }
        if (result.detail.empty()) result.detail = extra;
        else result.detail += " | " + extra;
    }

    return result;
}

CheckResult check_kernel_version_native() {
    CheckResult result;
    result.id = "kernel_uname_check";
    result.status = CheckStatus::PASS;

    struct utsname uts {};
    if (uname(&uts) != 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "uname() failed";
        return result;
    }

    std::string release(uts.release);
    std::string version(uts.version);

    const char* custom_markers[] = {
        "ksu", "sukisu", "kernelsu", "shirkneko", "wildkernel",
        "apatch", "magisk", "lkm", "susfs",
        "dirty", "maybe", "Wild",
        "yuri", "yuuri",
        nullptr
    };

    for (int i = 0; custom_markers[i]; i++) {
        if (keyword_at_boundary(release.c_str(), custom_markers[i]) ||
            keyword_at_boundary(version.c_str(), custom_markers[i])) {
            result.status = CheckStatus::FAIL;
            result.detail = "Custom kernel marker found: " +
                            std::string(custom_markers[i]) +
                            " in " + release;
            return result;
        }
    }

    for (char c : release) {
        if (c == '@' || c == '#' || c == '~' || c == '$' || c == '+') {
            result.status = CheckStatus::WARN;
            result.detail = "Suspicious char '" + std::string(1, c) +
                            "' in kernel release: " + release;
            return result;
        }
    }

    result.detail = release + " | " + version.substr(0, 64);
    return result;
}
