// In-memory dex and memfd ELF checks.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <link.h>
#include <string>
#include <vector>

CheckResult check_inmemory_dex() {
    CheckResult result;
    result.id = "inmemory_dex";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) {
        result.detail = "maps unreadable";
        return result;
    }

    std::vector<std::string> hits;
    char line[1024 + 1];
    while (fgets(line, sizeof(line), f)) {
        unsigned long start = 0, end = 0;
        char perms[8] = {};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (strchr(perms, 'x') == nullptr || strchr(perms, 'r') == nullptr) continue;
        const char* path = strchr(line, '/');
        const char* anon = (path == nullptr) ? line : nullptr;
        if (path != nullptr && strncmp(path, "/memfd:", 7) != 0) continue;

        if (path != nullptr && strstr(path, "jit-cache") != nullptr) continue;

        if (path == nullptr) {
            if (strstr(line, "[jit-code-cache]") || strstr(line, "[stack]") ||
                strstr(line, "[heap]") || strstr(line, "vdso") || strstr(line, "vsyscall")) {
                continue;
            }
        }

        if (end <= start) continue;
        const uint8_t* p = reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(start));
        bool dexMagic = false;
        if (end - start >= 5) {
            dexMagic =
                (p[0] == 'd' && p[1] == 'e' && p[2] == 'x' && p[3] == '\n') ||
                (p[0] == 'd' && p[1] == 'e' && p[2] == 'y' && p[3] == '\n') ||
                (p[0] == 'c' && p[1] == 'd' && p[2] == 'e' && p[3] == 'x') ||
                (memcmp(p, "vdex", 4) == 0);
        }
        if (dexMagic) {
            char b[64];
            snprintf(b, sizeof(b), "%lx-%lx rwx-anon dex", start, end);
            hits.push_back(b);
            if (hits.size() >= 8) break;
        }
    }
    fclose(f);

    if (hits.empty()) {
        result.status = CheckStatus::PASS;
        result.detail = "No in-memory dex mappings (anonymous exec regions clean)";
        return result;
    }
    result.status = CheckStatus::WARN;
    result.detail = "In-memory dex mapping(s): " + std::to_string(hits.size());
    result.found_items = std::move(hits);
    return result;
}

namespace memfd_elf_scan {

static bool read_file_text(const char* path, std::string& out,
                           size_t max_bytes = 1u << 20) {
    out.clear();
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;

    char buf[8192];
    bool ok = true;
    while (out.size() < max_bytes) {
        ssize_t n;
        do {
            n = read(fd, buf, sizeof(buf));
        } while (n < 0 && errno == EINTR);
        if (n < 0) { ok = false; break; }
        if (n == 0) break;
        size_t room = max_bytes - out.size();
        size_t take = static_cast<size_t>(n) < room
                          ? static_cast<size_t>(n) : room;
        out.append(buf, take);
        if (take < static_cast<size_t>(n)) break;
    }
    close(fd);
    return ok;
}

static bool starts_with_str(const std::string& s, const char* prefix) {
    size_t n = strlen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

static bool contains_ci_str(const std::string& hay, const char* needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return true;
    if (hay.size() < nlen) return false;
    for (size_t i = 0; i + nlen <= hay.size(); ++i) {
        size_t j = 0;
        while (j < nlen) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
            if (a != b) break;
            ++j;
        }
        if (j == nlen) return true;
    }
    return false;
}

static std::string trim_item(const std::string& s, size_t max_len) {
    if (s.size() <= max_len) return s;
    return s.substr(0, max_len) + "...";
}

static bool elf_is_arm_dyn(const uint8_t* p, size_t n) {
    if (p == nullptr || n < 20) return false;
    if (!(p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F'))
        return false;
    if (p[4] != 1 && p[4] != 2) return false;
    if (p[5] != 1) return false;
    uint16_t type = 0;
    uint16_t machine = 0;
    memcpy(&type, p + 16, sizeof(type));
    memcpy(&machine, p + 18, sizeof(machine));
    return type == 3 && (machine == 183 || machine == 40);
}

struct MapsEntry {
    uintptr_t start;
    uintptr_t end;
    unsigned long long offset;
    bool executable;
    std::string path;

    MapsEntry() : start(0), end(0), offset(0), executable(false) {}
};

static bool parse_maps_line(const std::string& line, MapsEntry& e) {
    unsigned long long start = 0, end = 0, offset = 0, inode = 0;
    char perms[8];
    char dev[16];
    int consumed = 0;
    memset(perms, 0, sizeof(perms));
    memset(dev, 0, sizeof(dev));
    int n = sscanf(line.c_str(), "%llx-%llx %7s %llx %15s %llu %n",
                   &start, &end, perms, &offset, dev, &inode, &consumed);
    if (n < 6) return false;
    e.start = static_cast<uintptr_t>(start);
    e.end = static_cast<uintptr_t>(end);
    e.offset = offset;
    e.executable = strchr(perms, 'x') != nullptr;
    if (consumed > 0 && static_cast<size_t>(consumed) <= line.size())
        e.path = line.substr(static_cast<size_t>(consumed));
    else
        e.path.clear();
    return true;
}

static bool maps_path_candidate(const std::string& path) {
    if (path.empty()) return false;
    if (path.find("memfd:") != std::string::npos) return true;
    if (path.find("/jit-cache") != std::string::npos) return true;
    if (path.find("/proc/self/fd/") != std::string::npos) return true;
    return false;
}

static uintptr_t file_base(const MapsEntry& e) {
    if (e.offset == 0) return e.start;
    if (e.offset > static_cast<unsigned long long>(e.start)) return 0;
    return e.start - static_cast<uintptr_t>(e.offset);
}

static bool read_remote_bytes(pid_t pid, uintptr_t addr, void* buf,
                              size_t len) {
#ifdef __NR_process_vm_readv
    struct iovec local;
    struct iovec remote;
    local.iov_base = buf;
    local.iov_len = len;
    remote.iov_base = reinterpret_cast<void*>(addr);
    remote.iov_len = len;
    errno = 0;
    ssize_t n;
    do {
        n = syscall(__NR_process_vm_readv, pid, &local, 1, &remote, 1, 0);
    } while (n < 0 && errno == EINTR);
    if (n == static_cast<ssize_t>(len)) return true;
#endif
    int fd;
    do {
        fd = open("/proc/self/mem", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n;
        do {
            n = pread(fd, static_cast<char*>(buf) + got, len - got,
                      static_cast<off_t>(addr + got));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    return got == len;
}

static bool read_map_file_bytes(uintptr_t start, uintptr_t end, void* buf,
                                size_t len) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/self/map_files/%llx-%llx",
             static_cast<unsigned long long>(start),
             static_cast<unsigned long long>(end));
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    size_t got = 0;
    while (got < len) {
        ssize_t n;
        do {
            n = pread(fd, static_cast<char*>(buf) + got, len - got,
                      static_cast<off_t>(got));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        got += static_cast<size_t>(n);
    }
    close(fd);
    return got == len;
}

static void add_unique(std::vector<std::string>& v, const std::string& s) {
    for (const auto& item : v) {
        if (item == s) return;
    }
    v.push_back(s);
}

struct DlScanCtx {
    std::vector<std::string> found;
    bool saw_candidate;
    bool any_read;

    DlScanCtx() : saw_candidate(false), any_read(false) {}
};

static int dl_scan_callback(struct dl_phdr_info* info, size_t, void* data) {
    DlScanCtx* ctx = static_cast<DlScanCtx*>(data);
    if (info == nullptr || info->dlpi_name == nullptr) return 0;

    std::string name(info->dlpi_name);
    if (name.empty()) return 0;
    if (name == "[vdso]" || name == "[vvar]") return 0;
    if (name.find("!/lib/") != std::string::npos) return 0;
    if (starts_with_str(name, "/data/data/")) return 0;

    bool candidate = name.find("memfd:") != std::string::npos ||
                     starts_with_str(name, "/jit-cache") ||
                     name.find("/jit-cache-zygisk") != std::string::npos ||
                     name.find("/proc/self/fd/") != std::string::npos ||
                     name.find("/data/adb/") != std::string::npos ||
                     contains_ci_str(name, "zygisk");
    if (!candidate) return 0;

    ctx->saw_candidate = true;

    uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
    if (info->dlpi_phdr != nullptr) {
        for (int i = 0; i < info->dlpi_phnum; ++i) {
            if (info->dlpi_phdr[i].p_type == PT_LOAD) {
                base += static_cast<uintptr_t>(info->dlpi_phdr[i].p_vaddr);
                break;
            }
        }
    }
    if (base == 0) return 0;

    uint8_t hdr[20];
    memset(hdr, 0, sizeof(hdr));
    if (!read_remote_bytes(getpid(), base, hdr, sizeof(hdr))) return 0;
    ctx->any_read = true;

    if (elf_is_arm_dyn(hdr, sizeof(hdr))) {
        char buf[224];
        snprintf(buf, sizeof(buf), "%s @0x%llx e_machine=%u",
                 trim_item(name, 96).c_str(),
                 static_cast<unsigned long long>(base),
                 (unsigned)(hdr[18] | (hdr[19] << 8)));
        add_unique(ctx->found, buf);
    }
    return 0;
}

}

CheckResult check_memfd_elf_module() {
    CheckResult result;
    result.id = "memfd_elf_module";
    result.status = CheckStatus::PASS;

    std::string maps;
    bool maps_ok = memfd_elf_scan::read_file_text(
        "/proc/self/maps", maps, 8u << 20);

    bool saw_candidate = false;
    bool any_read = false;
    std::vector<std::string> seen_names;
    std::vector<std::string> hits;

    if (maps_ok) {
        size_t pos = 0;
        while (pos < maps.size()) {
            size_t eol = maps.find('\n', pos);
            if (eol == std::string::npos) eol = maps.size();
            std::string line = maps.substr(pos, eol - pos);
            pos = eol + 1;

            memfd_elf_scan::MapsEntry e;
            if (!memfd_elf_scan::parse_maps_line(line, e)) continue;
            if (!e.executable) continue;
            if (!memfd_elf_scan::maps_path_candidate(e.path)) continue;

            saw_candidate = true;
            if (e.end <= e.start ||
                static_cast<uint64_t>(e.end - e.start) < 4096)
                continue;

            bool already = false;
            for (const auto& s : seen_names) {
                if (s == e.path) { already = true; break; }
            }
            if (already) continue;
            seen_names.push_back(e.path);

            uint8_t hdr[20];
            memset(hdr, 0, sizeof(hdr));
            bool got = false;
            uintptr_t base = memfd_elf_scan::file_base(e);
            if (base != 0 &&
                memfd_elf_scan::read_remote_bytes(getpid(), base, hdr,
                                                  sizeof(hdr))) {
                got = true;
            } else if (memfd_elf_scan::read_remote_bytes(getpid(), e.start, hdr,
                                                         sizeof(hdr))) {
                base = e.start;
                got = true;
            } else if (memfd_elf_scan::read_map_file_bytes(e.start, e.end, hdr,
                                                           sizeof(hdr))) {
                base = e.start;
                got = true;
            }
            if (!got) continue;
            any_read = true;

            if (memfd_elf_scan::elf_is_arm_dyn(hdr, sizeof(hdr))) {
                char buf[224];
                snprintf(buf, sizeof(buf), "%s @0x%llx e_machine=%u",
                         memfd_elf_scan::trim_item(e.path, 96).c_str(),
                         static_cast<unsigned long long>(base),
                         (unsigned)(hdr[18] | (hdr[19] << 8)));
                memfd_elf_scan::add_unique(hits, buf);
            }
        }
    }

    memfd_elf_scan::DlScanCtx ctx;
    dl_iterate_phdr(memfd_elf_scan::dl_scan_callback, &ctx);
    saw_candidate = saw_candidate || ctx.saw_candidate;
    any_read = any_read || ctx.any_read;
    for (const auto& h : ctx.found) memfd_elf_scan::add_unique(hits, h);

    if (!hits.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "ELF ET_DYN loaded from memfd / jit-cache / fd path: " +
                        hits[0];
        if (hits.size() > 1)
            result.detail += " (+" + std::to_string(hits.size() - 1) + " more)";
        result.found_items = hits;
        return result;
    }

    if (!maps_ok) {
        result.status = CheckStatus::SKIP;
        result.detail = "/proc/self/maps unreadable";
        return result;
    }

    if (saw_candidate && !any_read) {
        result.status = CheckStatus::SKIP;
        result.detail = "memfd/jit-cache mappings present but ELF header unreadable";
        return result;
    }

    return result;
}

namespace memfd_elf_scan {

static std::string trim_maps_path(const std::string& s) {
    size_t end = s.size();
    while (end > 0 && (s[end - 1] == '\n' || s[end - 1] == '\r' ||
                       s[end - 1] == ' ' || s[end - 1] == '\t'))
        --end;
    return s.substr(0, end);
}

static bool anon_name_ignored(const std::string& path) {
    return path.find("jit") != std::string::npos ||
           path.find("JIT") != std::string::npos ||
           path.find("vdso") != std::string::npos ||
           path.find("vvar") != std::string::npos ||
           path.find("sigpage") != std::string::npos ||
           path.find("[stack") != std::string::npos ||
           path.find("[heap") != std::string::npos;
}

static bool elf_header_is_module(const uint8_t* p, size_t n) {
    if (p == nullptr || n < 64) return false;
    if (!(p[0] == 0x7f && p[1] == 'E' && p[2] == 'L' && p[3] == 'F'))
        return false;
    if (p[4] != 1 && p[4] != 2) return false;
    if (p[5] != 1) return false;
    if (p[6] != 1) return false;
    if (p[7] != 0 && p[7] != 3) return false;

    uint16_t e_type = 0, e_machine = 0;
    uint32_t e_version = 0;
    memcpy(&e_type, p + 16, sizeof(e_type));
    memcpy(&e_machine, p + 18, sizeof(e_machine));
    memcpy(&e_version, p + 20, sizeof(e_version));
    if (e_type != 3) return false;
    if (e_machine != 183 && e_machine != 40) return false;
    if (e_version != 1) return false;

    if (p[4] == 2) {
        uint64_t phoff = 0;
        uint16_t ehsize = 0, phentsize = 0, phnum = 0;
        memcpy(&phoff, p + 32, sizeof(phoff));
        memcpy(&ehsize, p + 52, sizeof(ehsize));
        memcpy(&phentsize, p + 54, sizeof(phentsize));
        memcpy(&phnum, p + 56, sizeof(phnum));
        if (ehsize != 64 || phentsize != 56 || phnum == 0 || phnum > 64)
            return false;
        if (phoff == 0 || phoff > 4096) return false;
    } else {
        uint32_t phoff = 0;
        uint16_t ehsize = 0, phentsize = 0, phnum = 0;
        memcpy(&phoff, p + 28, sizeof(phoff));
        memcpy(&ehsize, p + 40, sizeof(ehsize));
        memcpy(&phentsize, p + 42, sizeof(phentsize));
        memcpy(&phnum, p + 44, sizeof(phnum));
        if (ehsize != 52 || phentsize != 32 || phnum == 0 || phnum > 64)
            return false;
        if (phoff == 0 || phoff > 4096) return false;
    }
    return true;
}

static bool elf_has_pt_load(uintptr_t base, const uint8_t* hdr, size_t n) {
    if (n < 64) return false;
    uint64_t phoff = 0;
    uint16_t phentsize = 0, phnum = 0;
    if (hdr[4] == 2) {
        memcpy(&phoff, hdr + 32, sizeof(phoff));
        memcpy(&phentsize, hdr + 54, sizeof(phentsize));
        memcpy(&phnum, hdr + 56, sizeof(phnum));
    } else {
        uint32_t ph32 = 0;
        memcpy(&ph32, hdr + 28, sizeof(ph32));
        phoff = ph32;
        memcpy(&phentsize, hdr + 42, sizeof(phentsize));
        memcpy(&phnum, hdr + 44, sizeof(phnum));
    }
    if (phnum == 0 || phnum > 64 || phentsize == 0) return false;

    uint8_t phdrs[64 * 56];
    size_t need = static_cast<size_t>(phnum) * phentsize;
    if (need > sizeof(phdrs)) return false;
    if (!read_remote_bytes(getpid(), base + static_cast<uintptr_t>(phoff),
                           phdrs, need))
        return true;

    for (uint16_t i = 0; i < phnum; ++i) {
        const uint8_t* ph = phdrs + static_cast<size_t>(i) * phentsize;
        uint32_t p_type = 0;
        memcpy(&p_type, ph, sizeof(p_type));
        if (p_type != 1) continue;
        uint64_t p_filesz = 0, p_memsz = 0;
        if (hdr[4] == 2) {
            memcpy(&p_filesz, ph + 32, sizeof(p_filesz));
            memcpy(&p_memsz, ph + 40, sizeof(p_memsz));
        } else {
            uint32_t f32 = 0, m32 = 0;
            memcpy(&f32, ph + 16, sizeof(f32));
            memcpy(&m32, ph + 20, sizeof(m32));
            p_filesz = f32;
            p_memsz = m32;
        }
        if (p_filesz > 0 && p_memsz >= p_filesz) return true;
    }
    return false;
}

static uint32_t rd32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static bool dex_header_is_valid(const uint8_t* p, size_t n,
                                size_t mapping_size) {
    if (p == nullptr || n < 0x70) return false;
    if (memcmp(p, "dex\n", 4) != 0) return false;
    if (p[4] < '0' || p[4] > '9' ||
        p[5] < '0' || p[5] > '9' ||
        p[6] < '0' || p[6] > '9' ||
        p[7] != 0)
        return false;

    const uint32_t header_size = rd32(p + 0x24);
    const uint32_t endian_tag  = rd32(p + 0x28);
    const uint32_t file_size   = rd32(p + 0x20);
    const uint32_t map_off     = rd32(p + 0x34);
    const uint32_t data_size   = rd32(p + 0x68);
    const uint32_t data_off    = rd32(p + 0x6c);

    if (header_size != 0x70) return false;
    if (endian_tag != 0x12345678) return false;
    if (file_size < 0x70 || file_size > mapping_size + 4096) return false;
    if (map_off < 0x70 || map_off >= file_size) return false;
    if (data_off > file_size || data_size > file_size - data_off)
        return false;
    return true;
}

}  // namespace memfd_elf_scan

CheckResult check_anon_elf_module() {
    CheckResult result;
    result.id = "anon_elf_module";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) {
        result.status = CheckStatus::SKIP;
        result.detail = "/proc/self/maps unreadable";
        return result;
    }

    std::vector<std::string> hits;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        memfd_elf_scan::MapsEntry e;
        if (!memfd_elf_scan::parse_maps_line(line, e)) continue;
        if (!e.executable) continue;
        if (e.offset != 0) continue;
        if (e.end <= e.start ||
            static_cast<uint64_t>(e.end - e.start) < 4096)
            continue;

        const std::string path = memfd_elf_scan::trim_maps_path(e.path);
        const bool anon = path.empty() || path.rfind("[anon:", 0) == 0;
        if (!anon) continue;
        if (memfd_elf_scan::anon_name_ignored(path)) continue;
        if (path.find("dalvik-classes") != std::string::npos ||
            path.find("extracted in memory from") != std::string::npos ||
            (path.find("extracte") != std::string::npos &&
             (path.find("base.apk") != std::string::npos ||
              path.find("femboydetector") != std::string::npos)))
            continue;

        uint8_t hdr[64];
        memset(hdr, 0, sizeof(hdr));
        if (!memfd_elf_scan::read_remote_bytes(getpid(), e.start, hdr,
                                               sizeof(hdr)))
            continue;
        if (!memfd_elf_scan::elf_header_is_module(hdr, sizeof(hdr)))
            continue;
        if (!memfd_elf_scan::elf_has_pt_load(e.start, hdr, sizeof(hdr)))
            continue;

        char buf[224];
        snprintf(buf, sizeof(buf), "%s @0x%llx %zuK e_machine=%u",
                 path.empty() ? "[anon]" : path.c_str(),
                 static_cast<unsigned long long>(e.start),
                 static_cast<size_t>((e.end - e.start) / 1024),
                 static_cast<unsigned>(hdr[18] | (hdr[19] << 8)));
        memfd_elf_scan::add_unique(hits, buf);
        if (hits.size() >= 8) break;
    }
    fclose(f);

    if (hits.empty()) {
        result.detail = "No ET_DYN ELF image in anonymous executable mappings";
        return result;
    }

    result.status = CheckStatus::FAIL;
    result.detail = "Anonymous ELF module:";
    result.found_items = std::move(hits);
    return result;
}

CheckResult check_anon_dex_image() {
    CheckResult result;
    result.id = "anon_dex_image";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) {
        result.status = CheckStatus::SKIP;
        result.detail = "/proc/self/maps unreadable";
        return result;
    }

    std::vector<std::string> hits;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        memfd_elf_scan::MapsEntry e;
        if (!memfd_elf_scan::parse_maps_line(line, e)) continue;
        if (e.executable) continue;
        if (e.offset != 0) continue;
        if (e.end <= e.start) continue;
        const uint64_t size = static_cast<uint64_t>(e.end - e.start);
        if (size < (64u << 10) || size > (64u << 20)) continue;

        const std::string path = memfd_elf_scan::trim_maps_path(e.path);
        const bool anon = path.empty() || path.rfind("[anon:", 0) == 0;
        if (!anon) continue;
        if (memfd_elf_scan::anon_name_ignored(path)) continue;
        if (path.find("dalvik-classes") != std::string::npos ||
            path.find("extracted in memory from") != std::string::npos ||
            (path.find("extracte") != std::string::npos &&
             (path.find("base.apk") != std::string::npos ||
              path.find("femboydetector") != std::string::npos)))
            continue;

        uint8_t hdr[0x70];
        memset(hdr, 0, sizeof(hdr));
        if (!memfd_elf_scan::read_remote_bytes(getpid(), e.start, hdr,
                                               sizeof(hdr)))
            continue;
        if (!memfd_elf_scan::dex_header_is_valid(hdr, sizeof(hdr),
                                                 static_cast<size_t>(size)))
            continue;

        char buf[224];
        snprintf(buf, sizeof(buf),
                 "%s @0x%llx %zuK dex v%c%c%c file_size=%u",
                 path.empty() ? "[anon]" : path.c_str(),
                 static_cast<unsigned long long>(e.start),
                 static_cast<size_t>(size / 1024),
                 hdr[4], hdr[5], hdr[6],
                 memfd_elf_scan::rd32(hdr + 0x20));
        memfd_elf_scan::add_unique(hits, buf);
        if (hits.size() >= 4) break;
    }
    fclose(f);

    if (hits.empty()) {
        result.detail = "No hidden in-memory DEX image in anonymous mappings";
        return result;
    }

    result.status = CheckStatus::WARN;
    result.detail = "In-memory DEX image:";
    result.found_items = std::move(hits);
    return result;
}
