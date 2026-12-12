// Inline hook prologue integrity (arm64): libc in-memory prologues vs on-disk ELF.

#include "../include/detector_types.h"

#include <dlfcn.h>
#include <link.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#if defined(__aarch64__)

namespace {

struct LibcInfo {
    uintptr_t base = 0;
    std::string path;
};

int find_libc_cb(struct dl_phdr_info* info, size_t, void* data) {
    auto* out = static_cast<LibcInfo*>(data);
    const char* name = info->dlpi_name;
    if (!name || !*name) return 0;
    std::string p(name);
    const size_t slash = p.find_last_of('/');
    const std::string leaf = (slash == std::string::npos) ? p : p.substr(slash + 1);
    if (leaf == "libc.so") {
        out->base = static_cast<uintptr_t>(info->dlpi_addr);
        out->path = p;
        return 1;
    }
    return 0;
}

bool inspect_maps(const std::string& path, ino_t ino, bool& writable_text) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;
    char line[1024];
    bool seen = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start = 0, end = 0, off = 0, inode = 0;
        char perms[8] = {}, dev[16] = {}, p[512] = {};
        const int n = sscanf(line, "%llx-%llx %7s %llx %15s %llu %511s",
                             &start, &end, perms, &off, dev, &inode, p);
        if (n < 7) continue;
        if (path != p) continue;
        seen = true;
        if (inode != 0 && static_cast<ino_t>(inode) != ino) {
            fclose(f);
            return false;
        }
        if (perms[0] == 'r' && perms[1] == 'w' && perms[2] == 'x')
            writable_text = true;
    }
    fclose(f);
    return seen;
}

bool vaddr_to_offset(int fd, uint64_t vaddr, uint64_t need, uint64_t& off) {
    Elf64_Ehdr eh{};
    if (pread(fd, &eh, sizeof(eh), 0) != static_cast<ssize_t>(sizeof(eh))) return false;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) return false;
    if (eh.e_ident[EI_CLASS] != ELFCLASS64) return false;

    for (int i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph{};
        const off_t pos = static_cast<off_t>(eh.e_phoff) +
                          static_cast<off_t>(i) * eh.e_phentsize;
        if (pread(fd, &ph, sizeof(ph), pos) != static_cast<ssize_t>(sizeof(ph)))
            return false;
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X)) continue;
        if (vaddr < ph.p_vaddr || vaddr + need > ph.p_vaddr + ph.p_filesz) continue;
        off = ph.p_offset + (vaddr - ph.p_vaddr);
        return true;
    }
    return false;
}

bool hook_like(uint32_t insn) {
    if ((insn & 0xFC000000u) == 0x14000000u) return true;
    if ((insn & 0xFC000000u) == 0x94000000u) return true;
    if ((insn & 0xFF000000u) == 0x58000000u) return true;
    if ((insn & 0x9F000000u) == 0x90000000u) return true;
    if ((insn & 0xFFFFFC1Fu) == 0xD61F0000u) return true;
    if ((insn & 0xFFFFFC1Fu) == 0xD63F0000u) return true;
    if ((insn & 0xFFFFFC1Fu) == 0xD65F0000u) return true;
    if (insn == 0xD503201Fu) return true;
    if ((insn & 0xFFE0001Fu) == 0xD4200000u) return true;
    return false;
}

std::string hex4(const unsigned char* p) {
    char b[16];
    snprintf(b, sizeof(b), "%02x%02x%02x%02x", p[0], p[1], p[2], p[3]);
    return std::string(b);
}

} // namespace

CheckResult check_inline_hook_integrity() {
    CheckResult result;
    result.id = "inline_hook_integrity";
    result.status = CheckStatus::SKIP;

    LibcInfo libc;
    dl_iterate_phdr(find_libc_cb, &libc);
    if (libc.base == 0 || libc.path.empty()) {
        result.detail = "libc not found via dl_iterate_phdr";
        return result;
    }

    struct stat st{};
    if (stat(libc.path.c_str(), &st) != 0) {
        result.detail = "mapped libc is not readable";
        return result;
    }

    bool writable_text = false;
    if (!inspect_maps(libc.path, st.st_ino, writable_text)) {
        result.detail = "libc maps inode differs from on-disk file (stale APEX)";
        return result;
    }
    if (writable_text) {
        result.status = CheckStatus::FAIL;
        result.detail = "libc text page is mapped writable (rwx)";
        result.found_items.push_back("libc text rwx");
        return result;
    }

    const int fd = open(libc.path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        result.detail = "cannot open mapped libc";
        return result;
    }

    static const char* TARGETS[] = {
        "__system_property_get",
        "__system_property_read_callback",
        "open", "openat", "__openat",
        "read", "write",
        "stat", "lstat", "fstat",
        "access", "faccessat",
        "getdents64",
        "readlink", "readlinkat",
        "kill", "prctl",
        "pthread_create",
        "mmap", "munmap",
        nullptr
    };

    void* handle = dlopen("libc.so", RTLD_NOW | RTLD_NOLOAD);
    if (!handle) handle = dlopen("libc.so", RTLD_NOW);

    std::vector<std::string> fails;
    std::vector<std::string> warns;
    int verified = 0;

    for (int i = 0; TARGETS[i]; i++) {
        void* fn = handle ? dlsym(handle, TARGETS[i]) : dlsym(RTLD_DEFAULT, TARGETS[i]);
        if (!fn) continue;

        Dl_info di{};
        if (!dladdr(fn, &di) || !di.dli_fname) continue;
        const std::string origin(di.dli_fname);
        if (origin.find("/libc.so") == std::string::npos) continue;

        const uint64_t vaddr = reinterpret_cast<uintptr_t>(fn) - libc.base;
        uint64_t off = 0;
        if (!vaddr_to_offset(fd, vaddr, 16, off)) continue;

        unsigned char mem[16] = {};
        unsigned char file[16] = {};
        memcpy(mem, fn, sizeof(mem));
        if (pread(fd, file, sizeof(file), static_cast<off_t>(off)) !=
            static_cast<ssize_t>(sizeof(file))) {
            continue;
        }

        if (memcmp(mem, file, sizeof(mem)) == 0) {
            verified++;
            continue;
        }

        bool branch = false;
        for (int k = 0; k < 4; k++) {
            uint32_t insn = 0;
            memcpy(&insn, mem + k * 4, sizeof(insn));
            if (hook_like(insn)) {
                branch = true;
                break;
            }
        }

        char item[256];
        snprintf(item, sizeof(item), "%s mem=%s file=%s",
                 TARGETS[i], hex4(mem).c_str(), hex4(file).c_str());
        if (branch) fails.emplace_back(item);
        else warns.emplace_back(item);
    }

    if (handle) dlclose(handle);
    close(fd);

    if (verified < 8) {
        result.detail = "only " + std::to_string(verified) +
                        " libc prologues could be verified";
        return result;
    }
    if (!fails.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "inline hook prologue rewritten: " + fails.front();
        if (fails.size() > 1)
            result.detail += " (+" + std::to_string(fails.size() - 1) + " more)";
        result.found_items = fails;
        for (const auto& w : warns) result.found_items.push_back("WARN " + w);
        return result;
    }
    if (!warns.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "libc prologue bytes differ without a branch: " + warns.front();
        result.found_items = warns;
        return result;
    }

    result.status = CheckStatus::PASS;
    result.detail = std::to_string(verified) + " libc prologues match on-disk ELF";
    return result;
}

#else

CheckResult check_inline_hook_integrity() {
    CheckResult result;
    result.id = "inline_hook_integrity";
    result.status = CheckStatus::SKIP;
    result.detail = "inline-hook prologue integrity is arm64 only";
    return result;
}

#endif
