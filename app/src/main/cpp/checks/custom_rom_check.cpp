// Custom ROM marker scan.

#include "../include/detector_types.h"
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <elf.h>
#include <string>
#include <vector>
#include <cstring>
#include <cstdint>
#include <sstream>
#include <set>
#include <dlfcn.h>
#include <android/log.h>

#define LOG_TAG "FemboyRootDetector"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)

#if defined(__LP64__)
using ElfHdr   = Elf64_Ehdr;
using ElfShdr  = Elf64_Shdr;
using ElfSym   = Elf64_Sym;
#else
using ElfHdr   = Elf32_Ehdr;
using ElfShdr  = Elf32_Shdr;
using ElfSym   = Elf32_Sym;
#endif

static bool path_exists(const char* p) {
    struct stat st{};
    return stat(p, &st) == 0;
}

static std::string get_prop(const char* name) {
    char val[PROP_VALUE_MAX] = {};
    __system_property_get(name, val);
    return std::string(val);
}

static std::string to_lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32;
    return s;
}

static bool contains(const std::string& s, const char* sub) {
    return s.find(sub) != std::string::npos;
}

static std::string hex_u32(uint32_t v) {
    std::ostringstream os;
    os << "0x" << std::hex << v;
    return os.str();
}

static std::vector<std::string> find_library_paths() {
    std::vector<std::string> paths;
    std::set<std::string>    seen;
    const int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return paths;

    std::string buf;
    char tmp[4096];
    ssize_t n;
    while ((n = read(fd, tmp, sizeof(tmp))) > 0) buf.append(tmp, static_cast<size_t>(n));
    close(fd);
    if (n < 0) return paths;

    std::istringstream ss(buf);
    std::string line;
    while (std::getline(ss, line)) {
        if (line.find("/system/") == std::string::npos &&
            line.find("/apex/")   == std::string::npos) continue;
        size_t slash = line.find('/');
        if (slash == std::string::npos) continue;
        std::string path = line.substr(slash);
        static const char* suffix = " (deleted)";
        size_t slen = strlen(suffix);
        if (path.size() > slen && path.compare(path.size() - slen, slen, suffix) == 0)
            path.erase(path.size() - slen);
        if (path.find(".so") == std::string::npos) continue;
        struct stat st{};
        if (stat(path.c_str(), &st) == 0 && seen.insert(path).second)
            paths.push_back(path);
    }
    return paths;
}

static bool symbol_matches_suspicious(const char* name, const char* target) {
    size_t tlen = strlen(target);
    const char* p = name;
    while ((p = strstr(p, target)) != nullptr) {
        bool word_start = (p == name || !isalnum(static_cast<unsigned char>(p[-1])));
        bool word_end   = !isalnum(static_cast<unsigned char>(p[tlen]));
        if (word_start && word_end) return true;
        p += tlen;
    }
    return false;
}

static bool library_has_symbol(const std::string& path, const char* target) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(ElfHdr))) {
        close(fd);
        return false;
    }
    void* map = mmap(nullptr, static_cast<size_t>(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return false;

    const auto* base = static_cast<const uint8_t*>(map);
    const auto* ehdr = reinterpret_cast<const ElfHdr*>(base);
    bool found = false;
    const size_t fsize = static_cast<size_t>(st.st_size);
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_shoff == 0 || ehdr->e_shnum == 0 ||
        ehdr->e_shentsize != sizeof(ElfShdr)) {
        munmap(map, fsize);
        return false;
    }
    if (ehdr->e_shoff > fsize ||
        static_cast<uint64_t>(ehdr->e_shnum) >
            (static_cast<uint64_t>(fsize) - ehdr->e_shoff) / sizeof(ElfShdr)) {
        munmap(map, fsize);
        return false;
    }

    const auto* shdrs = reinterpret_cast<const ElfShdr*>(base + ehdr->e_shoff);
    for (uint16_t i = 0; i < ehdr->e_shnum && !found; ++i) {
        if (shdrs[i].sh_type != SHT_DYNSYM && shdrs[i].sh_type != SHT_SYMTAB)
            continue;
        if (shdrs[i].sh_entsize != sizeof(ElfSym) || shdrs[i].sh_link >= ehdr->e_shnum)
            continue;
        const ElfShdr& strtab = shdrs[shdrs[i].sh_link];
        if (strtab.sh_offset > fsize ||
            strtab.sh_size > fsize - strtab.sh_offset) continue;
        if (shdrs[i].sh_offset > fsize ||
            shdrs[i].sh_size > fsize - shdrs[i].sh_offset) continue;

        const auto* syms = reinterpret_cast<const ElfSym*>(base + shdrs[i].sh_offset);
        size_t count = shdrs[i].sh_size / sizeof(ElfSym);
        for (size_t j = 0; j < count && !found; ++j) {
            const ElfSym& sym = syms[j];
            if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) continue;
            if (sym.st_name >= strtab.sh_size) continue;
            const char* name = reinterpret_cast<const char*>(base + strtab.sh_offset + sym.st_name);
            if (std::memchr(name, '\0', strtab.sh_size - sym.st_name) == nullptr) continue;
            if (symbol_matches_suspicious(name, target)) found = true;
        }
    }
    munmap(map, fsize);
    return found;
}

static bool library_has_symbol_via_linker(const std::string& path, const char* target) {
    void* h = dlopen(path.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (!h) return false;
    void* sym = dlsym(h, target);
    dlclose(h);
    return sym != nullptr;
}

static void probe_symbols(CheckResult& result) {
    static const char* suspicious[] = {
        "kernelsu", "ksud", "ksu_daemon", "ksu_hook",
        "magisk", "magiskd", "magisk_init",
        "apatch", "apatchd",
        "zksu", "hypervisor_hook", "su_policy",
        "selinux_android_setenforce",
        nullptr
    };
    auto libs = find_library_paths();
    for (const auto& lib : libs) {
        for (int i = 0; suspicious[i]; ++i) {
            if (library_has_symbol(lib, suspicious[i]) ||
                library_has_symbol_via_linker(lib, suspicious[i])) {
                result.status = CheckStatus::WARN;
                result.found_items.push_back(
                    "sym:" + lib + " = " + suspicious[i]);
                break;
            }
        }
    }
}

static void probe_property_integrity(CheckResult& result) {
    DIR* d = opendir("/dev/__properties__");
    if (!d) return;
    while (dirent* ent = readdir(d)) {
        if (ent->d_name[0] == '.') continue;
        std::string name(ent->d_name);
        if (name == "properties_serial" || name == "property_info") continue;
        std::string path = std::string("/dev/__properties__/") + name;
        struct stat st{};
        if (stat(path.c_str(), &st) != 0) continue;
        if ((st.st_mode & 07777) != 0444 || st.st_uid != 0 || st.st_gid != 0) {
            result.status = CheckStatus::WARN;
            result.found_items.push_back(
                "prop_perm:" + name + " mode=" + hex_u32(st.st_mode & 07777));
        }
    }
    closedir(d);
}

CheckResult check_custom_rom() {
    CheckResult result;
    result.id = "custom_rom";
    result.status = CheckStatus::PASS;

    static const char* rom_files[] = {
        "/system/addon.d",
        "/system/etc/lineage-build.prop",
        "/system/etc/lineage_version",
        "/system/etc/init/config/lineage.conf",
        "/system/etc/permissions/com.lineage.hardware.xml",
        "/system/etc/init/11-magisk.rc",
        "/system/etc/init/99-magisk.rc",
        "/data/magisk.img",
        "/cache/.magisk",
        "/system/bin/magisk",
        "/system/xbin/magisk",
        "/dev/magisk",
        "/sbin/magisk",
        "/system/etc/init/apatch.rc",
        "/data/adb/apatch",
        "/product/etc/ota_keys",
        "/system/etc/ota_package_manager.xml",
        "/data/system/users/0/customization",
        "/system/app/ThemeManager",
        "/system/app/CMParts",
        "/system/app/LineageParts",
        "/system/framework/org.lineageos.platform.jar",
        "/system/framework/com.havoc.support.jar",
        "/vendor/etc/init/hw/init.beryllium.rc",
        "/cache/recovery",
        "/sdcard/TWRP",
        "/sdcard/OFRP",
        nullptr
    };

    for (int i = 0; rom_files[i]; i++) {
        if (path_exists(rom_files[i])) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(rom_files[i]);
        }
    }

    struct PropCheck { const char* prop; const char* bad_val; const char* bad_contains; };
    static const PropCheck prop_checks[] = {
        { "ro.build.type",           nullptr,    "eng"       },
        { "ro.build.type",           nullptr,    "userdebug" },
        { "ro.debuggable",           "1",        nullptr     },
        { "ro.secure",               "0",        nullptr     },
        { "ro.build.selinux",        "0",        nullptr     },
        { "ro.adb.secure",           "0",        nullptr     },
        { "ro.boot.verifiedbootstate", nullptr,  "orange"   },
        { "ro.boot.verifiedbootstate", nullptr,  "yellow"   },
        { nullptr, nullptr, nullptr }
    };

    for (int i = 0; prop_checks[i].prop; i++) {
        std::string val = get_prop(prop_checks[i].prop);
        if (val.empty()) continue;
        bool hit = false;
        if (prop_checks[i].bad_val && val == prop_checks[i].bad_val) hit = true;
        if (prop_checks[i].bad_contains && contains(val, prop_checks[i].bad_contains)) hit = true;
        if (hit) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(std::string(prop_checks[i].prop) + "=" + val);
        }
    }

    static const char* rom_props[] = {
        "ro.lineage.version",
        "ro.lineage.build.version",
        "ro.lineage.releasetype",
        "ro.lineage.device",
        "ro.cm.version",
        "ro.havoc.version",
        "ro.evolution.version",
        "ro.dot.version",
        "ro.potato.version",
        "ro.corvus.version",
        "ro.cherish.version",
        "ro.nusantara.version",
        "ro.arrow.version",
        "ro.resurrection.version",
        "ro.pixelexperience.version",
        "ro.crdroid.version",
        "ro.crdroid.build.version",
        "ro.crdroid.device",
        "ro.crdroid.display.version",
        "ro.crdroidlegal.url",
        "ro.pa.version",
        "ro.omni.version",
        "ro.aicp.version",
        "ro.slim.version",
        "persist.sys.recovery_update",
        nullptr
    };

    for (int i = 0; rom_props[i]; i++) {
        std::string val = get_prop(rom_props[i]);
        if (!val.empty()) {
            result.status = CheckStatus::FAIL;
            result.found_items.push_back(std::string(rom_props[i]) + "=" + val);
        }
    }

    static const char* fp_props[] = {
        "ro.build.fingerprint",
        "ro.product.brand",
        "ro.product.name",
        "ro.product.device",
        nullptr
    };
    static const char* fp_markers[] = {
        "lineage", "crdroid", "evolution", "havoc", "pixel_experience",
        "arrowos", "resurrection", "paranoid", "corvus", "cherish",
        "nusantara", "potato", "dotOS", "aicp", "omni", "slim",
        "calyx", "graphene", "calyxos", "grapheneos",
        nullptr
    };

    for (int pi = 0; fp_props[pi]; pi++) {
        std::string val = to_lower(get_prop(fp_props[pi]));
        if (val.empty()) continue;
        for (int mi = 0; fp_markers[mi]; mi++) {
            if (contains(val, fp_markers[mi])) {
                result.status = CheckStatus::FAIL;
                result.found_items.push_back(
                    std::string(fp_props[pi]) + " contains \"" + fp_markers[mi] + "\"");
                break;
            }
        }
    }

    probe_symbols(result);
    probe_property_integrity(result);
    LOGI("custom_rom: found_items.size()=%zu", result.found_items.size());

    if ((result.status == CheckStatus::FAIL || result.status == CheckStatus::WARN)
        && !result.found_items.empty()) {
        result.detail = result.found_items[0];
        if (result.found_items.size() > 1)
            result.detail += " (+" + std::to_string(result.found_items.size()-1) + " more)";
    }

    return result;
}
