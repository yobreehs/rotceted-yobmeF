// Linker integrity check.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string>
#include <vector>
#include <cstdint>
#include <inttypes.h>
#include <dlfcn.h>
#include <link.h>

static uint64_t crc64_table[256];

static void crc64_init_table() {
    static bool init = false;
    if (init) return;
    for (int i = 0; i < 256; i++) {
        uint64_t crc = i;
        for (int j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xC96C5795D7870F42ULL;
            else
                crc >>= 1;
        }
        crc64_table[i] = crc;
    }
    init = true;
}

static uint64_t crc64_compute(const void* data, size_t len) {
    crc64_init_table();
    uint64_t crc = ~0ULL;
    const uint8_t* buf = (const uint8_t*)data;
    for (size_t i = 0; i < len; i++) {
        crc = crc64_table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
    }
    return ~crc;
}

static size_t read_file_bytes_at(int fd, uint8_t* buf, size_t buf_size, off_t offset) {
    size_t total = 0;
    while (total < buf_size) {
        ssize_t n = pread(fd, buf + total, buf_size - total, offset + (off_t)total);
        if (n < 0) {
            if (errno == EINTR) continue;
            return total;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    return total;
}

struct LibrarySegment {
    uintptr_t start;
    uintptr_t end;
    const char* name;
};

static bool scan_maps_for_lib(const char* lib_name,
                               uintptr_t& text_start,
                               uintptr_t& text_end,
                               size_t& file_offset,
                               std::string& full_path) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return false;

    char line[1024];
    bool found = false;
    text_start = 0;
    text_end = 0;
    file_offset = 0;

    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, lib_name)) continue;
        if (strstr(line, "/dev/")) continue;

        char perms[8] = {};
        uintptr_t start = 0, end = 0;
        size_t offset = 0;
        char path[512] = {};
        int n = sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %7s %zx %*x:%*x %*u %511s",
                       &start, &end, perms, &offset, path);
        if (n < 3) continue;

        if (perms[0] == 'r' && perms[1] == '-' && perms[2] == 'x') {
            if (!found) {
                text_start = start;
                file_offset = offset;
                full_path = path;
            }
            text_end = end;
            found = true;
        }
    }
    fclose(f);
    return found;
}

static bool check_linker_integrity(const char* lib_name,
                                    const char* display_name,
                                    std::string& detail) {
    uintptr_t mem_start = 0, mem_end = 0;
    size_t file_offset = 0;
    std::string lib_path;

    if (!scan_maps_for_lib(lib_name, mem_start, mem_end, file_offset, lib_path)) {
        detail = std::string(display_name) + " not found in maps";
        return false;
    }

    if (lib_path.empty() || lib_path[0] != '/') {
        return false;
    }

    if (strstr(lib_path.c_str(), lib_name) == nullptr) {
        return false;
    }

    size_t mem_size = mem_end - mem_start;
    if (mem_size > 4UL * 1024 * 1024) {
        detail = std::string(display_name) + " .text too large: " +
                 std::to_string(mem_size / 1024) + "KB";
        return false;
    }

    if (mem_size == 0) return false;

    std::vector<uint8_t> mem_buf(mem_size);
    memcpy(mem_buf.data(), (void*)mem_start, mem_size);

    uint64_t mem_crc = crc64_compute(mem_buf.data(), mem_size);

    int fd = open(lib_path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    std::vector<uint8_t> disk_buf(mem_size);
    size_t disk_n = read_file_bytes_at(fd, disk_buf.data(), mem_size, (off_t)file_offset);
    close(fd);
    if (disk_n != mem_size) return false;

    uint64_t disk_crc = crc64_compute(disk_buf.data(), disk_n);

    if (mem_crc != disk_crc) {
        char buf[256];
        snprintf(buf, sizeof(buf),
                 "%s .text CRC mismatch: mem=0x%016" PRIx64 " disk=0x%016" PRIx64
                 " (%zu KB) — possible memory patching",
                 display_name, mem_crc, disk_crc, mem_size / 1024);
        detail = buf;
        return true;
    }

    return false;
}

CheckResult check_linker_integrity() {
    CheckResult result;
    result.id = "linker_integrity";
    result.status = CheckStatus::PASS;
    result.detail = "linker/libc .text integrity OK";

    std::string ld_detail, libc_detail;

    bool ld_bad = check_linker_integrity("linker64", "linker64", ld_detail);
    bool libc_bad = check_linker_integrity("libc.so", "libc.so", libc_detail);

    if (ld_bad) {
        result.status = CheckStatus::FAIL;
        result.detail = ld_detail;
        result.found_items.push_back(ld_detail);
        return result;
    }

    if (libc_bad) {
        result.status = CheckStatus::FAIL;
        result.detail = libc_detail;
        result.found_items.push_back(libc_detail);
        return result;
    }

    return result;
}
