// Emulator detection.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <string>
#include <vector>

static std::string get_system_property(const char* name) {
    char value[PROP_VALUE_MAX] = {};
    if (__system_property_get(name, value) > 0) {
        return std::string(value);
    }
    return "";
}

static std::string to_lower(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c += 32;
    }
    return out;
}

static bool file_contains(const char* path, const char* needle) {
    FILE* f = fopen(path, "r");
    if (!f) return false;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, needle)) {
            fclose(f);
            return true;
        }
    }
    fclose(f);
    return false;
}

static bool check_qemu_cpuinfo(std::string& detail) {
    if (file_contains("/proc/cpuinfo", "QEMU")) {
        detail = "QEMU CPU detected in /proc/cpuinfo";
        return true;
    }
    return false;
}

static bool check_emulator_props(std::string& detail,
                                  std::vector<std::string>* found_items) {
    static const struct {
        const char* prop;
        const char* value;
    } EMU_PROPS[] = {
        {"ro.boot.qemu",        "1"},
        {"ro.kernel.qemu",      "1"},
        {"ro.hardware",         nullptr},
        {"ro.product.manufacturer", nullptr},
        {nullptr, nullptr}
    };

    std::vector<std::string> found;

    for (int i = 0; EMU_PROPS[i].prop; i++) {
        std::string val = to_lower(get_system_property(EMU_PROPS[i].prop));
        if (val.empty()) continue;
        if (EMU_PROPS[i].value) {
            if (val == EMU_PROPS[i].value) {
                found.push_back(std::string(EMU_PROPS[i].prop) + "=" + val);
            }
        }
    }

    std::string hw = to_lower(get_system_property("ro.hardware"));
    static const char* EMU_HARDWARE[] = {
        "ranchu", "goldfish", "vsoc", "qemu", nullptr
    };
    for (int i = 0; EMU_HARDWARE[i]; i++) {
        if (hw.find(EMU_HARDWARE[i]) != std::string::npos) {
            found.push_back(std::string("ro.hardware=") + hw);
            break;
        }
    }

    std::string manuf = to_lower(get_system_property("ro.product.manufacturer"));
    static const char* EMU_MANUFACTURERS[] = {
        "google", "android", "goldfish", "qemu", nullptr
    };
    if (manuf.find("unknown") != std::string::npos ||
        manuf.empty()) {
        found.push_back("ro.product.manufacturer=" + manuf);
    }

    if (!found.empty()) {
        detail = found[0];
        if (found.size() > 1) {
            detail += " (+" + std::to_string(found.size() - 1) + " more)";
        }
        if (found_items) *found_items = std::move(found);
        return true;
    }
    return false;
}

static bool check_emulator_files(std::string& detail) {
    static const char* EMU_FILES[] = {
        "/system/lib/libemulator.so",
        "/system/lib64/libemulator.so",
        "/dev/socket/qemud",
        "/dev/qemu_pipe",
        "/system/bin/qemu-props",
        "/system/bin/nox_adb",
        "/sys/devices/virtual/misc/qemu_pipe",
        "/sys/class/misc/qemu_pipe",
        "/sys/qemu_trace",
        "/system/framework/libqemu_wl.txt",
        "/system/lib/libc_malloc_debug_qemu.so",
        "/system/lib/libc_malloc_debug_qemu.so-arm",
        "/data/downloads/qemu_list.txt",
        "/vendor/bin/qemu-props",
        "/system/lib/libnox.so",
        "/system/bin/nox-vbox-sf",
        "/system/bin/nox-prop",
        "/system/droid4x",
        "/system/bin/droid4x-vbox-sf",
        "/system/lib/libdroid4x.so",
        "/system/bin/droid4x-prop",
        "/sys/module/vboxsf",
        "/system/lib/vboxguest.ko",
        "/system/lib/vboxsf.ko",
        "/sys/class/misc/vboxguest",
        "/sys/class/misc/vboxuser",
        "/dev/vboxuser",
        "/dev/vboxguest",
        "/ueventd.vbox86.rc",
        "/system/bin/genybaseband",
        "/dev/socket/genyd",
        "/dev/socket/baseband_genyd",
        "/system/bin/androVM-vbox-sf",
        "/system/bin/androVM-prop",
        "/system/bin/microvirt-prop",
        "/system/bin/microvirtd",
        "/system/bin/ttVM-vbox-sf",
        "/system/bin/ttVM-prop",
        "/dev/com.bluestacks.superuser.daemon",
        "/data/.bluestacks.prop",
        "/system/lib/egl/libEGL_tiDetectanVM.so",
        "/system/app/com.mumu.launcher",
        "/system/bin/yiwan-prop",
        "/system/bin/yiwan-sf",
        "/system/bin/windroyed",
        "/data/local/tmp/tc/mobileagent",
        nullptr
    };

    for (int i = 0; EMU_FILES[i]; i++) {
        struct stat st{};
        if (stat(EMU_FILES[i], &st) == 0) {
            detail = EMU_FILES[i];
            return true;
        }
    }
    return false;
}

static bool check_usb_config(std::string& detail) {
    std::string usbConfig = get_system_property("sys.usb.config");
    if (!usbConfig.empty() && usbConfig.find("none") != std::string::npos) {
        detail = "sys.usb.config=none (emulator pattern)";
        return true;
    }
    return false;
}

CheckResult check_emulator() {
    CheckResult result;
    result.id = "emulator_check";
    result.status = CheckStatus::PASS;

    std::string detail;
    std::vector<std::string> emu_found;

    if (check_qemu_cpuinfo(detail)) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    if (check_emulator_props(detail, &emu_found)) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        result.found_items = std::move(emu_found);
        return result;
    }

    if (check_emulator_files(detail)) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    std::string brand = to_lower(get_system_property("ro.product.brand"));
    std::string model = to_lower(get_system_property("ro.product.model"));

    if (brand.find("nox") != std::string::npos ||
        model.find("nox") != std::string::npos) {
        result.status = CheckStatus::FAIL;
        result.detail = "Nox Player emulator detected (brand=" + brand + " model=" + model + ")";
        return result;
    }

    if (brand.find("genymotion") != std::string::npos ||
        model.find("genymotion") != std::string::npos) {
        result.status = CheckStatus::FAIL;
        result.detail = "Genymotion emulator detected";
        return result;
    }

    result.detail = "No emulator artifacts detected";
    return result;
}
