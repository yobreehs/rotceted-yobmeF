// Sandbox detection.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/system_properties.h>
#include <string>
#include <vector>
#include <cstdint>

static bool check_for_vm_files(std::string& detail,
                                std::vector<std::string>* found_items) {
    static const struct {
        const char* path;
        const char* desc;
    } vm_indicators[] = {
        { "/dev/kvm",          "KVM present" },
        { "/dev/vboxguest",    "VirtualBox guest" },
        { "/dev/vmci",         "VMware VMCI" },
        { "/dev/vsock",        "VMware vsock" },
        { "/dev/xen",          "Xen present" },
        { "/sys/devices/virtual/misc/kvm", "KVM device" },
        { "/system/lib/modules/vmhgfs.ko", "VMware HGFS" },
        { "/.dockerenv",       "Docker container" },
        { "/run/.containerenv","Container env" },
        { "/proc/vz",          "OpenVZ/Virtuozzo" },
        { "/dev/container",    "Container device" },
        { "/system/lib/libndk_translation.so", "WSA/Android emulator" },
        { "/system/bin/wslpath",              "WSL" },
        { nullptr, nullptr }
    };

    for (int i = 0; vm_indicators[i].path; i++) {
        struct stat st;
        if (stat(vm_indicators[i].path, &st) == 0) {
            detail = vm_indicators[i].desc;
            if (found_items) found_items->push_back(vm_indicators[i].path);
            return true;
        }
    }

    return false;
}

static bool check_cpu_hypervisor(std::string& detail) {
    FILE* f = fopen("/proc/cpuinfo", "r");
    if (!f) return false;

    char line[512];
    bool hypervisor = false;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "Features") && strstr(line, "hyp")) {
            hypervisor = true;
        }

        if (strstr(line, "flags") &&
            (strstr(line, "hypervisor") || strstr(line, "vmx") || strstr(line, "svm"))) {
            hypervisor = true;
        }
    }
    fclose(f);

    if (hypervisor) {
        detail = "CPU hypervisor flag detected — possible virtualized environment";
        return true;
    }

    return false;
}

static bool check_proc_uptime_sandbox(std::string& detail) {
    FILE* f = fopen("/proc/uptime", "r");
    if (!f) return false;

    double uptime = 0;
    if (fscanf(f, "%lf", &uptime) != 1) {
        fclose(f);
        return false;
    }
    fclose(f);

    if (uptime < 30.0) {
        char buf[64];
        snprintf(buf, sizeof(buf), "Uptime very short: %.0fs", uptime);
        detail = buf;
        return true;
    }

    return false;
}

static bool check_proc_loadavg(std::string& detail) {
    FILE* f = fopen("/proc/loadavg", "r");
    if (!f) return false;

    double load1 = 0;
    int running = 0, total = 0;
    fscanf(f, "%lf %*f %*f %d/%d", &load1, &running, &total);
    fclose(f);

    return false;
}

static bool check_qemu_proc(std::string& detail) {
    FILE* f = fopen("/proc/self/status", "r");
    if (!f) return false;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "TracerPid:")) {
            int tracer = 0;
            if (sscanf(line, "TracerPid: %d", &tracer) == 1 && tracer > 0) {
                char comm_path[64];
                snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", tracer);
                int fd = open(comm_path, O_RDONLY);
                if (fd >= 0) {
                    char comm[64] = {};
                    read(fd, comm, sizeof(comm) - 1);
                    close(fd);
                    if (strstr(comm, "qemu") || strstr(comm, "tcg")) {
                        detail = "QEMU tracer detected";
                        fclose(f);
                        return true;
                    }
                }
            }
        }
    }
    fclose(f);
    return false;
}

static bool check_selinux_sandbox(std::string& detail) {
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    if (fd >= 0) {
        char c = 0;
        read(fd, &c, 1);
        close(fd);
        if (c == '0') {
            detail = "SELinux permissive — sandbox typical";
            return true;
        }
    }

    FILE* f = fopen("/proc/self/attr/current", "r");
    if (f) {
        char ctx[256] = {};
        if (fgets(ctx, sizeof(ctx), f)) {
            if (strstr(ctx, "kernel") || strstr(ctx, "init")) {
            }
        }
        fclose(f);
    }

    return false;
}

static bool check_known_sandbox_props(std::string& detail) {
    static const struct {
        const char* prop;
        const char* value;
        const char* desc;
    } sandbox_props[] = {
        { "ro.kernel.qemu", "1", "QEMU emulator detected" },
        { "ro.boot.qemu", nullptr, "QEMU boot detected" },
        { "ro.boot.avd", nullptr, "AVD emulator detected" },
        { "ro.emulator", "1", "Emulator detected" },
        { "ro.leapdroid", nullptr, "LeapDroid emulator" },
        { "ro.build.fake", "1", "Fake build props" },
        { "ro.kernel.android.checkjni", "1", "Emulator JNI check" },
        { "ro.hardware.goldfish", nullptr, "Goldfish emulator" },
        { "ro.hardware.vbox_x86", nullptr, "VirtualBox emulator" },
        { "ro.product.cpu.abi2", "x86", "x86 emulator" },
        { "ro.kernel.android.qemud", nullptr, "QEMU daemon" },
        { "ro.kernel.android.kms", nullptr, "QEMU KMS" },
        { nullptr, nullptr, nullptr }
    };

    for (int i = 0; sandbox_props[i].prop; i++) {
        char value[PROP_VALUE_MAX] = {};
        if (__system_property_get(sandbox_props[i].prop, value) > 0) {
            if (sandbox_props[i].value) {
                if (strcmp(value, sandbox_props[i].value) == 0) {
                    detail = sandbox_props[i].desc;
                    return true;
                }
            } else {
                detail = sandbox_props[i].desc;
                return true;
            }
        }
    }

    return false;
}

CheckResult check_sandbox_detection() {
    CheckResult result;
    result.id = "sandbox";
    result.status = CheckStatus::PASS;

    std::string detail;
    std::vector<std::string> items;

    bool vm_files = check_for_vm_files(detail, &items);
    bool hv = check_cpu_hypervisor(detail);
    bool qemu = check_qemu_proc(detail);
    bool uptime = check_proc_uptime_sandbox(detail);

    if (vm_files) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        result.found_items = std::move(items);
        return result;
    }

    if (hv) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    if (qemu) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    if (uptime) {
        result.status = CheckStatus::WARN;
        result.detail = detail;
        return result;
    }

    result.detail = "No sandbox/VM indicators detected";
    return result;
}
