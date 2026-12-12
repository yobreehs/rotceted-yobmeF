// TrickyStore hook check.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <string>
#include <vector>
#include <algorithm>
#include <cstdint>

struct MapEntry {
    uintptr_t start, end;
    size_t offset;
    char perms[8];
    char path[512];
};

static std::vector<MapEntry> read_maps() {
    std::vector<MapEntry> out;
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return out;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        MapEntry e{};
        char perms[8] = {};
        unsigned long long start = 0, end = 0, offset = 0;
        int dev_major = 0, dev_minor = 0;
        unsigned long inode = 0;
        int n = sscanf(line, "%llx-%llx %7s %llx %d:%d %lu %511s",
                       &start, &end, perms, &offset, &dev_major, &dev_minor, &inode, e.path);
        e.start  = (uintptr_t)start;
        e.end    = (uintptr_t)end;
        e.offset = (size_t)offset;
        strncpy(e.perms, perms, sizeof(e.perms)-1);
        if (n < 8) e.path[0] = '\0';
        out.push_back(e);
    }
    fclose(f);
    return out;
}

static const MapEntry* find_map(const std::vector<MapEntry>& maps, const char* needle, const char* perms_must = nullptr) {
    for (const auto& e : maps) {
        if (strstr(e.path, needle)) {
            if (!perms_must || strstr(e.perms, perms_must)) return &e;
        }
    }
    return nullptr;
}

CheckResult check_tricky_store() {
    CheckResult result;
    result.id = "trickystore";
    result.status = CheckStatus::PASS;

    auto maps = read_maps();

    if (find_map(maps, "libtricky_store", nullptr) ||
        find_map(maps, "trickystore", nullptr)) {
        result.status = CheckStatus::FAIL;
        result.detail = "libtricky_store.so found in /proc/self/maps";
        return result;
    }

    const MapEntry* binder_rx = find_map(maps, "libbinder.so", "r-x");
    const MapEntry* binder_r  = find_map(maps, "libbinder.so", "r--");
    if (!binder_rx) binder_rx = find_map(maps, "libbinder.so", nullptr);

    if (binder_rx) {
        const char* path = binder_rx->path;
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            struct stat st{};
            fstat(fd, &st);
            size_t fsize = (size_t)st.st_size;
            void* file_map = fsize > 0
                ? mmap(nullptr, fsize, PROT_READ, MAP_PRIVATE, fd, 0)
                : MAP_FAILED;
            close(fd);

            if (file_map != MAP_FAILED) {
                const uint8_t* mem_ptr = (const uint8_t*)binder_rx->start;
                size_t check_size = (size_t)(binder_rx->end - binder_rx->start);
                if (check_size > 512) check_size = 512;
                if (binder_rx->offset > fsize) check_size = 0;
                else if (check_size > fsize - binder_rx->offset)
                    check_size = fsize - binder_rx->offset;
                const uint8_t* disk_ptr = (const uint8_t*)file_map + binder_rx->offset;

                bool mismatch = false;
                for (size_t off = 0; off + 4 <= check_size; off += 4) {
                    uint32_t mem_insn = 0, disk_insn = 0;
                    memcpy(&mem_insn,  mem_ptr  + off, 4);
                    memcpy(&disk_insn, disk_ptr + off, 4);
                    if (mem_insn != disk_insn) {
                        bool hook_insn = false;
#if defined(__aarch64__)
                        hook_insn = (mem_insn & 0xFC000000u) == 0x14000000u ||
                                    (mem_insn & 0xFFFFFC1Fu) == 0xD63F0000u;
#endif
                        if (hook_insn) {
                            mismatch = true;
                            char buf[160];
                            snprintf(buf, sizeof(buf),
                                "libbinder.so inline hook at +0x%zx (vaddr 0x%llx): "
                                "disk=0x%08X mem=0x%08X",
                                off,
                                (unsigned long long)(uintptr_t)(mem_ptr + off),
                                disk_insn, mem_insn);
                            result.detail = buf;
                            break;
                        }
                    }
                }
                munmap(file_map, fsize);
                if (mismatch) {
                    result.status = CheckStatus::FAIL;
                    return result;
                }
            }
        }

        void* lib = dlopen(binder_rx->path, RTLD_NOW | RTLD_NOLOAD);
        if (!lib) lib = dlopen("libbinder.so", RTLD_NOW | RTLD_NOLOAD);
        if (lib) {
            void* ioctl_sym = dlsym(lib, "ioctl");
            if (ioctl_sym) {
                Dl_info info{};
                dladdr(ioctl_sym, &info);
                if (info.dli_saddr && info.dli_saddr != ioctl_sym) {
                    ptrdiff_t diff = (uint8_t*)ioctl_sym - (uint8_t*)info.dli_saddr;
                    if (diff < -128 || diff > 128) {
                        char buf[128];
                        snprintf(buf, sizeof(buf),
                            "ioctl GOT redirected in libbinder.so offset=%+td", diff);
                        result.status = CheckStatus::FAIL;
                        result.detail = buf;
                        dlclose(lib);
                        return result;
                    }
                }
            }
            dlclose(lib);
        }
    }

    struct timespec t0{}, t1{};
    const int N = 15;
    const int WARMUP = 5;
    long times[N];
    for (int i = 0; i < N; i++) {
        clock_gettime(CLOCK_MONOTONIC_RAW, &t0);
        int fd = open("/dev/binder", O_RDONLY | O_NONBLOCK);
        clock_gettime(CLOCK_MONOTONIC_RAW, &t1);
        if (fd >= 0) close(fd);
        times[i] = (t1.tv_sec - t0.tv_sec) * 1000000000L + (t1.tv_nsec - t0.tv_nsec);
    }
    std::sort(times + WARMUP, times + N);
    long median = times[WARMUP + (N - WARMUP) / 2];

    if (median > 500000) {
        char buf[128];
        snprintf(buf, sizeof(buf), "Elevated binder latency: %ldµs median (possible hook)", median/1000);
        result.status = CheckStatus::WARN;
        result.detail = buf;
    }

    return result;
}
