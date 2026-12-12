// Mount namespace, overlay, hosts and stat-lens checks.

#include "../include/detector_types.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <time.h>
#include <linux/magic.h>
#include <vector>
#include <string>
#include <algorithm>
#include <cmath>

#ifndef EROFS_SUPER_MAGIC
#define EROFS_SUPER_MAGIC 0xE0F5E1E2
#endif
#ifndef AT_STATX_SYNC_AS_STAT
#define AT_STATX_SYNC_AS_STAT 0
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef STATX_BASIC_STATS
#define STATX_BASIC_STATS 0x000007ffU
#endif
#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x00001000U
#endif

struct MountEntry {
    int mount_id, parent_id, major, minor, peer_id;
    char mountpoint[256];
};

static std::vector<MountEntry> parse_mountinfo() {
    std::vector<MountEntry> v;
    FILE* f = fopen("/proc/self/mountinfo", "r");
    if (!f) return v;
    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        MountEntry e{};
        char root[256], opts[256], rest[1024];
        int maj, min;
        if (sscanf(line, "%d %d %d:%d %255s %255s %255s %1023[^\n]",
                   &e.mount_id, &e.parent_id, &maj, &min,
                   root, e.mountpoint, opts, rest) >= 6) {
            e.major = maj; e.minor = min; e.peer_id = -1;
            char* pt = strstr(rest, "peer:");
            if (pt) sscanf(pt, "peer:%d", &e.peer_id);
            v.push_back(e);
        }
    }
    fclose(f);
    return v;
}

static double compute_mad(std::vector<int> vals) {
    if (vals.empty()) return 0;
    std::sort(vals.begin(), vals.end());
    double med = vals[vals.size()/2];
    std::vector<double> devs;
    for (int x : vals) devs.push_back(std::abs((double)x - med));
    std::sort(devs.begin(), devs.end());
    return devs[devs.size()/2];
}

CheckResult check_system_bind_mounts() {
    CheckResult result;
    result.id = "bind_mount_system";
    result.status = CheckStatus::PASS;

    static const char* SYSTEM_PATHS[] = {
        "/system", "/vendor", "/product", "/system_ext", nullptr
    };

    FILE* f = fopen("/proc/self/mountinfo", "r");
    if (!f) return result;

    char line[2048];
    struct {
        char mountpoint[256];
        int count;
        bool rw;
        bool multi_dev;
        char non_root[512];
        int dev_maj, dev_min;
    } sys_counts[16] = {};
    int sys_count_idx = 0;

    while (fgets(line, sizeof(line), f)) {
        char root[256] = {}, mountpoint[256] = {}, opts[256] = {}, rest[1024] = {};
        int id, parent, maj, min;
        int n = sscanf(line, "%d %d %d:%d %255s %255s %255s %1023[^\n]",
                       &id, &parent, &maj, &min,
                       root, mountpoint, opts, rest);
        if (n < 6) continue;

        for (int s = 0; SYSTEM_PATHS[s]; s++) {
            if (strcmp(mountpoint, SYSTEM_PATHS[s]) != 0 &&
                strncmp(mountpoint, SYSTEM_PATHS[s], strlen(SYSTEM_PATHS[s])) != 0)
                continue;
            size_t plen = strlen(SYSTEM_PATHS[s]);
            if (strlen(mountpoint) > plen && mountpoint[plen] != '/')
                continue;

            int idx = -1;
            for (int i = 0; i < sys_count_idx; i++) {
                if (strcmp(sys_counts[i].mountpoint, mountpoint) == 0) {
                    idx = i;
                    break;
                }
            }
            if (idx < 0 && sys_count_idx < 16) {
                idx = sys_count_idx++;
                strncpy(sys_counts[idx].mountpoint, mountpoint, sizeof(sys_counts[idx].mountpoint) - 1);
                sys_counts[idx].dev_maj = maj;
                sys_counts[idx].dev_min = min;
            }
            if (idx >= 0) {
                sys_counts[idx].count++;
                if (sys_counts[idx].dev_maj != maj || sys_counts[idx].dev_min != min)
                    sys_counts[idx].multi_dev = true;
                if (strncmp(opts, "rw", 2) == 0 || strstr(opts, ",rw") != nullptr)
                    sys_counts[idx].rw = true;
                if (strcmp(root, "/") != 0) {
                    if (sys_counts[idx].non_root[0] != '\0')
                        strncat(sys_counts[idx].non_root, " ", sizeof(sys_counts[idx].non_root) - strlen(sys_counts[idx].non_root) - 1);
                    strncat(sys_counts[idx].non_root, root, sizeof(sys_counts[idx].non_root) - strlen(sys_counts[idx].non_root) - 1);
                }
            }
            break;
        }
    }
    fclose(f);

    std::vector<std::string> paths, issues;
    for (int i = 0; i < sys_count_idx; i++) {
        bool dup = sys_counts[i].count > 1 &&
                   (sys_counts[i].non_root[0] || sys_counts[i].multi_dev);
        if (dup) {
            char buf[64];
            snprintf(buf, sizeof(buf), "%s (%dx)", sys_counts[i].mountpoint, sys_counts[i].count);
            paths.push_back(sys_counts[i].mountpoint);
            issues.push_back(buf);
        }
        if (sys_counts[i].non_root[0] != '\0') {
            char buf[256];
            snprintf(buf, sizeof(buf), "%s root=%s", sys_counts[i].mountpoint, sys_counts[i].non_root);
            paths.push_back(sys_counts[i].mountpoint);
            issues.push_back(buf);
        }
        if (sys_counts[i].rw && strcmp(sys_counts[i].mountpoint, "/system") == 0) {
            paths.push_back("/system");
            issues.push_back("/system rw");
        }
    }

    if (!issues.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = issues[0];
        if (issues.size() > 1)
            result.detail += " (+" + std::to_string(issues.size() - 1) + " more)";
        result.found_items = std::move(paths);
    }

    return result;
}

CheckResult check_loop_mounts() {
    CheckResult result;
    result.id = "loop_mounts";
    result.status = CheckStatus::PASS;

    FILE* f = fopen("/proc/self/mountinfo", "r");
    if (!f) return result;
    char line[2048];
    std::vector<std::string> hits;
    static const char* BENIGN[] = {"/apex/", "/mnt/", "/sbin/", "/debug_ramdisk/", nullptr};

    while (fgets(line, sizeof(line), f)) {
        char root[256] = {}, mountpoint[256] = {}, opts[256] = {}, rest[1024] = {};
        int id, parent, maj, min;
        if (sscanf(line, "%d %d %d:%d %255s %255s %255s %1023[^\n]",
                   &id, &parent, &maj, &min, root, mountpoint, opts, rest) < 6) continue;
        char* save = nullptr;
        char* tok = strtok_r(rest, " \t\n", &save);
        if (!tok || strcmp(tok, "-") != 0) continue;
        tok = strtok_r(nullptr, " \t\n", &save);
        if (!tok) continue;
        tok = strtok_r(nullptr, " \t\n", &save);
        if (!tok) continue;
        std::string src = tok;
        if (src.find("loop") == std::string::npos) continue;
        std::string mp = mountpoint;
        bool benign = false;
        for (int i = 0; BENIGN[i]; i++)
            if (mp.compare(0, strlen(BENIGN[i]), BENIGN[i]) == 0) { benign = true; break; }
        if (benign) continue;
        hits.push_back(src + " -> " + mp);
    }
    fclose(f);

    if (hits.empty()) {
        result.detail = "No loop mounts outside /apex";
        return result;
    }
    result.status = CheckStatus::WARN;
    result.detail = "Loop devices mounted outside /apex: " + std::to_string(hits.size());
    result.found_items = std::move(hits);
    return result;
}

CheckResult check_mount_namespace() {
    CheckResult result;
    result.id = "mount_namespace";
    result.status = CheckStatus::PASS;

    auto entries = parse_mountinfo();
    if (entries.size() < 4) {
        return result;
    }

    int dm_id = -1;
    for (const auto& e : entries)
        if (strstr(e.mountpoint, "data_mirror")) { dm_id = e.mount_id; break; }

    std::vector<int> ids;
    for (const auto& e : entries)
        if (dm_id < 0 || e.mount_id < dm_id)
            ids.push_back(e.mount_id);
    std::sort(ids.begin(), ids.end());

    std::vector<int> gaps;
    for (size_t i = 1; i < ids.size(); i++)
        gaps.push_back(ids[i] - ids[i-1]);

    if (!gaps.empty()) {
        std::sort(gaps.begin(), gaps.end());
        int median_gap = gaps[gaps.size()/2];
        double gap_mad = compute_mad(gaps);
        int max_gap = gaps.back();
        if (max_gap > 200 && max_gap > median_gap * 10 && gap_mad > 5.0) {
            char buf[256];
            snprintf(buf, sizeof(buf),
                "Suspicious mount_id gap %d (median=%d, MAD=%.1f) — Magic Mount artifact",
                max_gap, median_gap, gap_mad);
            result.status = CheckStatus::FAIL;
            result.detail = buf;
            return result;
        }
    }

    std::vector<int> peers;
    for (const auto& e : entries)
        if (e.peer_id > 0) peers.push_back(e.peer_id);
    if (peers.size() >= 3) {
        std::sort(peers.begin(), peers.end());
        peers.erase(std::unique(peers.begin(), peers.end()), peers.end());
        std::vector<int> pgaps;
        for (size_t i = 1; i < peers.size(); i++)
            pgaps.push_back(peers[i] - peers[i-1]);
        if (!pgaps.empty()) {
            int max_pg = *std::max_element(pgaps.begin(), pgaps.end());
            double pg_mad = compute_mad(pgaps);
            int pg_med = pgaps[pgaps.size()/2];
            if (max_pg > 300 && max_pg > pg_med * 15 && pg_mad > 5.0) {
                char buf[256];
                snprintf(buf, sizeof(buf),
                    "Suspicious peer_group gap %d (median=%d)", max_pg, pg_med);
                result.status = CheckStatus::FAIL;
                result.detail = buf;
                return result;
            }
        }
    }

    return result;
}

namespace {

struct MountRecord {
    std::string root;
    std::string mountpoint;
    std::string fstype;
    std::string source;
    std::string superopts;
};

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

static void split_ws_mount(const std::string& s, std::vector<std::string>& out) {
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' ||
                                s[i] == '\r' || s[i] == '\n'))
            ++i;
        size_t j = i;
        while (j < s.size() && s[j] != ' ' && s[j] != '\t' &&
               s[j] != '\r' && s[j] != '\n')
            ++j;
        if (j > i) out.push_back(s.substr(i, j - i));
        i = j;
    }
}

static bool starts_with_mount(const std::string& s, const char* prefix) {
    size_t n = strlen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

static bool contains_ci_mount(const std::string& hay, const char* needle) {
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

static bool statfs_type_mount(const char* path, unsigned long& ftype) {
    struct statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    if (statfs(path, &sfs) != 0) return false;
    ftype = static_cast<unsigned long>(sfs.f_type);
    return true;
}

static bool is_stock_fs_mount(unsigned long t) {
    return t == static_cast<unsigned long>(EROFS_SUPER_MAGIC) ||
           t == static_cast<unsigned long>(EXT4_SUPER_MAGIC);
}

static bool is_virtual_fs_mount(unsigned long t) {
    return t == static_cast<unsigned long>(OVERLAYFS_SUPER_MAGIC) ||
           t == static_cast<unsigned long>(FUSE_SUPER_MAGIC) ||
           t == static_cast<unsigned long>(TMPFS_MAGIC);
}

static bool lstat_path_mount(const char* path, struct stat& st) {
    memset(&st, 0, sizeof(st));
    long ret;
    do {
        ret = lstat(path, &st);
    } while (ret != 0 && errno == EINTR);
    return ret == 0;
}

static bool statx_path_mount(const char* path, struct statx& stx, int& out_err) {
    memset(&stx, 0, sizeof(stx));
    out_err = 0;
#ifdef __NR_statx
    long ret;
    do {
        ret = syscall(__NR_statx, AT_FDCWD, path,
                      AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_AS_STAT,
                      STATX_BASIC_STATS | STATX_MNT_ID, &stx);
    } while (ret < 0 && errno == EINTR);
    if (ret == 0) return true;
    out_err = errno;
    return false;
#else
    out_err = ENOSYS;
    return false;
#endif
}

static bool faccessat_exists_mount(const char* path, int& out_err) {
    out_err = 0;
#ifdef __NR_faccessat2
    long ret;
    errno = 0;
    do {
        ret = syscall(__NR_faccessat2, AT_FDCWD, path, F_OK,
                      AT_SYMLINK_NOFOLLOW);
    } while (ret < 0 && errno == EINTR);
    if (ret == 0) { out_err = 0; return true; }
    if (errno != ENOSYS) { out_err = errno; return false; }
#endif
#ifdef __NR_faccessat
    long ret2;
    errno = 0;
    do {
        ret2 = syscall(__NR_faccessat, AT_FDCWD, path, F_OK);
    } while (ret2 < 0 && errno == EINTR);
    out_err = (ret2 == 0) ? 0 : errno;
    return ret2 == 0;
#else
    int rc = access(path, F_OK);
    out_err = (rc == 0) ? 0 : errno;
    return rc == 0;
#endif
}

static bool open_path_exists_mount(const char* path, int& out_err) {
    out_err = 0;
    int fd;
    do {
        fd = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        close(fd);
        return true;
    }
    out_err = errno;
    return false;
}

static bool dirent_ino_mount(const char* dirpath, const char* name,
                             uint64_t& ino) {
    ino = 0;
    int fd;
    do {
        fd = open(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;

    const size_t name_len = strlen(name);
    char buf[8192];
    bool found = false;
    for (;;) {
        long n;
        do {
            n = syscall(__NR_getdents64, fd, buf, sizeof(buf));
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        long off = 0;
        while (off + 19 <= n) {
            uint64_t d_ino = 0;
            unsigned short d_reclen = 0;
            memcpy(&d_ino, buf + off, sizeof(d_ino));
            memcpy(&d_reclen, buf + off + 16, sizeof(d_reclen));
            if (d_reclen < 19 || off + d_reclen > n) break;
            const char* d_name = buf + off + 19;
            size_t max_len = static_cast<size_t>(d_reclen) - 19;
            size_t len = strnlen(d_name, max_len);
            if (len == name_len && memcmp(d_name, name, len) == 0) {
                ino = d_ino;
                found = true;
                break;
            }
            off += d_reclen;
        }
        if (found) break;
    }
    close(fd);
    return found;
}

static void split_path_mount(const char* path, std::string& parent,
                             std::string& name) {
    std::string p(path);
    size_t slash = p.find_last_of('/');
    if (slash == std::string::npos) {
        parent = ".";
        name = p;
    } else {
        parent = (slash == 0) ? std::string("/") : p.substr(0, slash);
        name = p.substr(slash + 1);
    }
}

static std::string trim_item_mount(const std::string& s, size_t max_len) {
    if (s.size() <= max_len) return s;
    return s.substr(0, max_len) + "...";
}

static void unescape_mount_field(std::string& s) {
    if (s.find('\\') == std::string::npos) return;
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size()) {
            char a = s[i + 1], b = s[i + 2], c = s[i + 3];
            if (a == '0' && b == '4' && c == '0') {
                out.push_back(' '); i += 3; continue;
            }
            if (a == '0' && b == '1' && c == '1') {
                out.push_back('\t'); i += 3; continue;
            }
            if (a == '0' && b == '1' && c == '2') {
                out.push_back('\n'); i += 3; continue;
            }
            if (a == '1' && b == '3' && c == '4') {
                out.push_back('\\'); i += 3; continue;
            }
        }
        out.push_back(s[i]);
    }
    s.swap(out);
}

static bool parse_mount_records(std::vector<MountRecord>& out) {
    out.clear();
    std::string data;
    if (!read_file_text("/proc/self/mountinfo", data, 4u << 20)) return false;

    size_t pos = 0;
    while (pos < data.size()) {
        size_t eol = data.find('\n', pos);
        if (eol == std::string::npos) eol = data.size();
        std::string line = data.substr(pos, eol - pos);
        pos = eol + 1;

        std::vector<std::string> tok;
        split_ws_mount(line, tok);
        if (tok.size() < 7) continue;

        size_t dash = tok.size();
        for (size_t i = 0; i < tok.size(); ++i) {
            if (tok[i] == "-") { dash = i; break; }
        }
        if (dash == tok.size() || dash < 6 || dash + 3 > tok.size())
            continue;

        MountRecord m;
        m.root = tok[3];
        m.mountpoint = tok[4];
        m.fstype = tok[dash + 1];
        m.source = tok[dash + 2];
        for (size_t i = dash + 3; i < tok.size(); ++i) {
            if (i > dash + 3) m.superopts.push_back(' ');
            m.superopts += tok[i];
        }
        unescape_mount_field(m.root);
        unescape_mount_field(m.mountpoint);
        unescape_mount_field(m.fstype);
        unescape_mount_field(m.source);
        unescape_mount_field(m.superopts);
        out.push_back(std::move(m));
    }
    return !out.empty();
}

struct HostsStats {
    size_t total = 0;
    size_t sinks = 0;
    std::vector<std::string> domains;
};

static bool is_sink_ip(const std::string& t) {
    return t == "0.0.0.0" || t == "127.0.0.1" || t == "::" || t == "::1";
}

static bool is_local_hostname(const std::string& h,
                              const std::string& device_host) {
    static const char* kLocal[] = {
        "localhost", "localhost.localdomain", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes",
        "ip6-allrouters", "android.local", nullptr
    };
    for (int i = 0; kLocal[i]; ++i) {
        if (h == kLocal[i]) return true;
    }
    return !device_host.empty() && h == device_host;
}

static void parse_hosts(const std::string& text, HostsStats& stats,
                        const std::string& device_host) {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;

        size_t hash = line.find('#');
        if (hash != std::string::npos) line.erase(hash);

        std::vector<std::string> tok;
        split_ws_mount(line, tok);
        if (tok.empty()) continue;

        ++stats.total;
        if (tok.size() >= 2 && is_sink_ip(tok[0]) &&
            !is_local_hostname(tok[1], device_host)) {
            ++stats.sinks;
            if (stats.domains.size() < 3)
                stats.domains.push_back(trim_item_mount(tok[1], 64));
        }
    }
}

enum class LensState { EXISTS, ABSENT, UNKNOWN };

struct Lens {
    bool lstat_ok;
    struct stat st;
    int lstat_err;
    bool statx_ok;
    struct statx stx;
    int statx_err;
    bool facc_ok;
    int facc_err;
    bool open_ok;
    int open_err;

    Lens() {
        memset(&st, 0, sizeof(st));
        memset(&stx, 0, sizeof(stx));
        lstat_ok = false; lstat_err = 0;
        statx_ok = false; statx_err = 0;
        facc_ok = false; facc_err = 0;
        open_ok = false; open_err = 0;
    }
};

static Lens probe_path_mount(const char* path, bool is_symlink) {
    Lens l;
    errno = 0;
    if (lstat(path, &l.st) == 0) {
        l.lstat_ok = true;
    } else {
        l.lstat_err = errno;
    }
    l.statx_ok = statx_path_mount(path, l.stx, l.statx_err);
    l.facc_ok = faccessat_exists_mount(path, l.facc_err);
    if (!is_symlink) l.open_ok = open_path_exists_mount(path, l.open_err);
    return l;
}

static LensState lens_state(bool ok, int err) {
    if (ok) return LensState::EXISTS;
    if (err == ENOENT || err == ENOTDIR) return LensState::ABSENT;
    if (err == ELOOP) return LensState::EXISTS;
    return LensState::UNKNOWN;
}

static bool states_disagree(const std::vector<LensState>& states) {
    bool exists = false;
    bool absent = false;
    for (LensState s : states) {
        if (s == LensState::EXISTS) exists = true;
        if (s == LensState::ABSENT) absent = true;
    }
    return exists && absent;
}

static bool all_unknown(const std::vector<LensState>& states) {
    for (LensState s : states) {
        if (s != LensState::UNKNOWN) return false;
    }
    return true;
}

static bool any_absent(const std::vector<LensState>& states) {
    for (LensState s : states) {
        if (s == LensState::ABSENT) return true;
    }
    return false;
}

}

CheckResult check_hosts_tamper() {
    CheckResult result;
    result.id = "hosts_tamper";
    result.status = CheckStatus::PASS;

    std::string hosts;
    const char* used_path = "/system/etc/hosts";
    if (!read_file_text("/system/etc/hosts", hosts, 1u << 20)) {
        used_path = "/etc/hosts";
        if (!read_file_text("/etc/hosts", hosts, 1u << 20)) {
            result.status = CheckStatus::SKIP;
            result.detail = "hosts file unreadable (/system/etc/hosts and /etc/hosts)";
            return result;
        }
    }

    unsigned long sys_fs = 0;
    if (!statfs_type_mount("/system", sys_fs)) {
        result.status = CheckStatus::SKIP;
        result.detail = "statfs(/system) failed";
        return result;
    }
    if (is_virtual_fs_mount(sys_fs)) {
        result.status = CheckStatus::SKIP;
        result.detail = "/system is overlay/FUSE/tmpfs - metadata comparisons not invariant";
        return result;
    }

    char hostname[PROP_VALUE_MAX];
    memset(hostname, 0, sizeof(hostname));
    __system_property_get("net.hostname", hostname);

    HostsStats stats;
    parse_hosts(hosts, stats, std::string(hostname));
    size_t file_size = hosts.size();

    struct stat hosts_st;
    struct stat build_st;
    bool hosts_st_ok = lstat_path_mount("/system/etc/hosts", hosts_st);
    bool build_st_ok = lstat_path_mount("/system/build.prop", build_st);
    bool dev_mismatch = hosts_st_ok && build_st_ok &&
                        hosts_st.st_dev != build_st.st_dev;

    unsigned long hosts_fs = 0;
    bool hosts_fs_ok = statfs_type_mount("/system/etc/hosts", hosts_fs);
    bool fs_mismatch = hosts_fs_ok && is_stock_fs_mount(sys_fs) &&
                       !is_stock_fs_mount(hosts_fs);

    bool dirent_mismatch = false;
    uint64_t d_ino = 0;
    if (hosts_st_ok && hosts_st.st_ino != 0 &&
        dirent_ino_mount("/system/etc", "hosts", d_ino) && d_ino != 0) {
        dirent_mismatch = static_cast<uint64_t>(hosts_st.st_ino) != d_ino;
    }

    bool mount_hit = false;
    bool strong_origin = false;
    std::string mount_desc;
    std::vector<MountRecord> mounts;
    if (parse_mount_records(mounts)) {
        for (const auto& m : mounts) {
            if (m.mountpoint != "/system/etc/hosts" &&
                m.mountpoint != "/etc/hosts")
                continue;
            mount_hit = true;
            std::string hay = m.source + " " + m.superopts;
            if (contains_ci_mount(hay, "/data/adb") ||
                contains_ci_mount(hay, "hostsredirect") ||
                contains_ci_mount(hay, "re-malwack") ||
                contains_ci_mount(hay, "bindhosts")) {
                strong_origin = true;
            }
            mount_desc = m.mountpoint + " <- " + m.fstype + " " +
                         trim_item_mount(m.source, 120);
            break;
        }
    }

    bool artifact = dev_mismatch || fs_mismatch || dirent_mismatch || mount_hit;
    bool large_content = file_size > 4096 || stats.sinks >= 20 ||
                         stats.total >= 40;

    if (artifact && strong_origin) {
        result.status = CheckStatus::FAIL;
        result.detail = "hosts is bind-mounted/redirected from a root module path: " +
                        mount_desc;
    } else if (artifact && large_content) {
        result.status = CheckStatus::FAIL;
        result.detail = "large hosts blocklist on a non-system filesystem";
    } else if (artifact) {
        result.status = CheckStatus::WARN;
        result.detail = "hosts metadata differs from system partition siblings";
    } else if (large_content) {
        result.status = CheckStatus::WARN;
        result.detail = "large hosts blocklist without a visible mount (content-only redirect)";
    }

    if (result.status != CheckStatus::PASS) {
        char buf[192];
        snprintf(buf, sizeof(buf), "source=%s size=%zu entries=%zu sinks=%zu",
                 used_path, file_size, stats.total, stats.sinks);
        result.found_items.push_back(buf);
        if (hosts_st_ok) {
            snprintf(buf, sizeof(buf), "hosts st_dev=%llu st_ino=%llu",
                     static_cast<unsigned long long>(hosts_st.st_dev),
                     static_cast<unsigned long long>(hosts_st.st_ino));
            result.found_items.push_back(buf);
        }
        if (build_st_ok) {
            snprintf(buf, sizeof(buf), "build.prop st_dev=%llu",
                     static_cast<unsigned long long>(build_st.st_dev));
            result.found_items.push_back(buf);
        }
        snprintf(buf, sizeof(buf), "fs system=0x%lx hosts=0x%lx",
                 sys_fs, hosts_fs_ok ? hosts_fs : 0UL);
        result.found_items.push_back(buf);
        if (dirent_mismatch) {
            snprintf(buf, sizeof(buf), "d_ino=%llu st_ino=%llu",
                     static_cast<unsigned long long>(d_ino),
                     static_cast<unsigned long long>(hosts_st.st_ino));
            result.found_items.push_back(buf);
        }
        if (mount_hit) result.found_items.push_back(mount_desc);
        for (const auto& d : stats.domains)
            result.found_items.push_back("sink:" + d);
    }

    return result;
}

CheckResult check_mountinfo_superopts() {
    CheckResult result;
    result.id = "mountinfo_superopts";
    result.status = CheckStatus::PASS;

    std::vector<MountRecord> mounts;
    if (!parse_mount_records(mounts)) {
        result.status = CheckStatus::SKIP;
        result.detail = "/proc/self/mountinfo unreadable";
        return result;
    }

    std::vector<std::string> fails;
    std::vector<std::string> warns;

    for (const auto& m : mounts) {
        bool bad_source = m.source == "KSU" || m.source == "magisk" ||
                          m.source == "worker" || m.source == "APatch" ||
                          m.source == "kpatch";
        bool bad_root = starts_with_mount(m.root, "/adb/modules");
        bool bad_target = starts_with_mount(m.mountpoint, "/data/adb/");
        bool bad_src_path = starts_with_mount(m.source, "/data/adb/") ||
                            starts_with_mount(m.source, "/adb/modules/");

        static const char* kOptKeys[] = { "lowerdir=", "upperdir=", "workdir=" };
        bool bad_opts = false;
        for (int k = 0; k < 3; ++k) {
            size_t p = m.superopts.find(kOptKeys[k]);
            if (p == std::string::npos) continue;
            std::string v = m.superopts.substr(p + strlen(kOptKeys[k]));
            if (v.find("/data/adb") != std::string::npos ||
                v.find("/adb/modules") != std::string::npos) {
                bad_opts = true;
            }
        }
        if (m.fstype == "overlay" && m.source == "overlay" &&
            m.superopts.find("/data/adb") != std::string::npos) {
            bad_opts = true;
        }

        bool hosts_mp = m.mountpoint == "/system/etc/hosts" ||
                        m.mountpoint == "/etc/hosts";
        bool hosts_mount = hosts_mp &&
            (m.source.find("/data/adb") != std::string::npos ||
             m.superopts.find("hosts") != std::string::npos ||
             m.superopts.find("hostsredirect") != std::string::npos);

        bool soft_only = bad_opts && starts_with_mount(m.mountpoint, "/mnt/");
        bool hard = bad_source || bad_root || bad_target || bad_src_path ||
                    hosts_mount || (bad_opts && !soft_only);
        bool soft = soft_only && !hard;
        if (!hard && !soft) continue;

        std::string item = trim_item_mount(m.mountpoint, 96) + " <- " +
                           trim_item_mount(m.fstype, 24) + " " +
                           trim_item_mount(m.source, 96);
        if (bad_opts) {
            size_t p = m.superopts.find("lowerdir=");
            if (p == std::string::npos) p = m.superopts.find("upperdir=");
            if (p == std::string::npos) p = m.superopts.find("workdir=");
            if (p != std::string::npos)
                item += " " + trim_item_mount(m.superopts.substr(p), 120);
            else if (m.superopts.find("/data/adb") != std::string::npos)
                item += " superopts contain /data/adb";
        }
        if (hard) fails.push_back(item); else warns.push_back(item);
    }

    if (!fails.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = "suspicious mount source/superopts: " + fails[0];
        if (fails.size() > 1)
            result.detail += " (+" + std::to_string(fails.size() - 1) + " more)";
        result.found_items = fails;
        for (const auto& w : warns) result.found_items.push_back("warn:" + w);
    } else if (!warns.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = "overlay with /data/adb layers under /mnt (OEM dual-app?): " +
                        warns[0];
        if (warns.size() > 1)
            result.detail += " (+" + std::to_string(warns.size() - 1) + " more)";
        result.found_items = warns;
    }

    return result;
}

CheckResult check_stat_lens_consistency() {
    CheckResult result;
    result.id = "stat_lens_consistency";
    result.status = CheckStatus::PASS;

    unsigned long sys_fs = 0;
    if (!statfs_type_mount("/system", sys_fs)) {
        result.status = CheckStatus::SKIP;
        result.detail = "statfs(/system) failed";
        return result;
    }
    if (is_virtual_fs_mount(sys_fs)) {
        result.status = CheckStatus::SKIP;
        result.detail = "/system is overlay/FUSE/tmpfs - cross-lens comparisons not invariant";
        return result;
    }

    struct ControlPath {
        const char* path;
        const char* partition;
        bool is_symlink;
    };
    static const ControlPath kControls[] = {
        { "/system/build.prop",     "/system",     false },
        { "/system/etc/hosts",      "/system",     false },
        { "/system/bin/sh",         "/system",     true  },
        { "/vendor/build.prop",     "/vendor",     false },
        { "/product/build.prop",    "/product",    false },
        { "/system_ext/build.prop", "/system_ext", false },
    };
    const size_t kControlCount = sizeof(kControls) / sizeof(kControls[0]);

    std::vector<std::string> fails;
    std::vector<std::string> warns;
    std::vector<std::string> notes;
    std::vector<std::string> dirent_notes;
    int dirent_mismatches = 0;
    int evaluated = 0;
    char buf[256];

    struct DevGroup {
        const char* partition;
        dev_t dev;
        bool seen;
    };
    DevGroup groups[4] = {
        { "/system", 0, false },
        { "/vendor", 0, false },
        { "/product", 0, false },
        { "/system_ext", 0, false },
    };

    for (size_t ci = 0; ci < kControlCount; ++ci) {
        const ControlPath& c = kControls[ci];
        Lens l = probe_path_mount(c.path, c.is_symlink);
        if (!l.lstat_ok && !l.statx_ok) continue;

        std::vector<LensState> states;
        states.push_back(lens_state(l.lstat_ok, l.lstat_err));
        states.push_back(lens_state(l.statx_ok, l.statx_err));
        states.push_back(lens_state(l.facc_ok, l.facc_err));
        if (!c.is_symlink)
            states.push_back(lens_state(l.open_ok, l.open_err));
        if (all_unknown(states)) continue;
        ++evaluated;

        if (states_disagree(states)) {
            fails.push_back(std::string("VFS lens disagreement: ") + c.path);
        }

        if (l.lstat_ok) {
            if (l.st.st_dev == 0)
                fails.push_back(std::string("st_dev==0: ") + c.path);
            if (l.st.st_ino == 0)
                fails.push_back(std::string("st_ino==0: ") + c.path);
            if (S_ISREG(l.st.st_mode) && l.st.st_nlink == 0)
                fails.push_back(std::string("st_nlink==0 on regular file: ") + c.path);
        }

        if (l.lstat_ok && l.statx_ok &&
            static_cast<uint64_t>(l.st.st_ino) != l.stx.stx_ino) {
            snprintf(buf, sizeof(buf),
                     "statx/lstat inode mismatch: %s (%llu vs %llu)",
                     c.path,
                     static_cast<unsigned long long>(l.st.st_ino),
                     static_cast<unsigned long long>(l.stx.stx_ino));
            fails.push_back(buf);
        }

        if (!c.is_symlink && l.lstat_ok && S_ISREG(l.st.st_mode) &&
            l.st.st_ino != 0) {
            std::string parent;
            std::string name;
            split_path_mount(c.path, parent, name);
            unsigned long parent_fs = 0;
            uint64_t d_ino = 0;
            if (statfs_type_mount(parent.c_str(), parent_fs) &&
                !is_virtual_fs_mount(parent_fs) &&
                dirent_ino_mount(parent.c_str(), name.c_str(), d_ino) &&
                d_ino != 0 &&
                static_cast<uint64_t>(l.st.st_ino) != d_ino) {
                ++dirent_mismatches;
                snprintf(buf, sizeof(buf), "d_ino=%llu st_ino=%llu: %s",
                         static_cast<unsigned long long>(d_ino),
                         static_cast<unsigned long long>(l.st.st_ino),
                         c.path);
                dirent_notes.push_back(buf);
            }
        }

        if (l.lstat_ok && S_ISREG(l.st.st_mode)) {
            for (size_t g = 0; g < 4; ++g) {
                if (strcmp(c.partition, groups[g].partition) != 0) continue;
                if (!groups[g].seen) {
                    groups[g].seen = true;
                    groups[g].dev = l.st.st_dev;
                } else if (groups[g].dev != l.st.st_dev) {
                    snprintf(buf, sizeof(buf),
                             "st_dev differs from partition siblings: %s (%llu vs %llu)",
                             c.path,
                             static_cast<unsigned long long>(l.st.st_dev),
                             static_cast<unsigned long long>(groups[g].dev));
                    fails.push_back(buf);
                }
                break;
            }
        }

        if (!c.is_symlink && l.lstat_ok) {
            unsigned long part_fs = 0;
            unsigned long ctrl_fs = 0;
            if (statfs_type_mount(c.partition, part_fs) &&
                is_stock_fs_mount(part_fs) &&
                statfs_type_mount(c.path, ctrl_fs) && ctrl_fs != part_fs) {
                snprintf(buf, sizeof(buf),
                         "filesystem type differs from partition: %s (0x%lx vs 0x%lx)",
                         c.path, ctrl_fs, part_fs);
                fails.push_back(buf);
            }
        }
    }

    static const char* kHiddenPaths[] = {
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/etc/init/magisk.rc",
        "/debug_ramdisk/su",
    };
    const size_t kHiddenCount = sizeof(kHiddenPaths) / sizeof(kHiddenPaths[0]);

    for (size_t i = 0; i < kHiddenCount; ++i) {
        const char* path = kHiddenPaths[i];
        Lens l = probe_path_mount(path, false);
        std::vector<LensState> states;
        states.push_back(lens_state(l.lstat_ok, l.lstat_err));
        states.push_back(lens_state(l.statx_ok, l.statx_err));
        states.push_back(lens_state(l.facc_ok, l.facc_err));
        states.push_back(lens_state(l.open_ok, l.open_err));

        if (all_unknown(states)) continue;
        ++evaluated;

        if (states_disagree(states)) {
            fails.push_back(std::string("VFS lens disagreement on hidden path: ") + path);
        } else if (!any_absent(states)) {
            notes.push_back(std::string("hidden path visible through all lenses: ") + path);
        }
    }

    if (dirent_mismatches >= 2) {
        for (const auto& d : dirent_notes) fails.push_back(d);
    } else if (dirent_mismatches == 1 && !dirent_notes.empty()) {
        warns.push_back(dirent_notes[0]);
    }

    if (!fails.empty()) {
        result.status = CheckStatus::FAIL;
        result.detail = fails[0];
        if (fails.size() > 1)
            result.detail += " (+" + std::to_string(fails.size() - 1) + " more)";
        result.found_items = fails;
    } else if (!warns.empty()) {
        result.status = CheckStatus::WARN;
        result.detail = warns[0];
        if (warns.size() > 1)
            result.detail += " (+" + std::to_string(warns.size() - 1) + " more)";
        result.found_items = warns;
    } else if (evaluated == 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "no stat lens produced a usable result";
    } else if (!notes.empty()) {
        result.detail = notes[0];
    }

    return result;
}

namespace nomount_attr_leak {

static bool read_btime_checked(time_t& out) {
    out = 0;
    FILE* f = fopen("/proc/stat", "r");
    if (!f) return false;
    char line[256];
    long long btime = 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "btime %lld", &btime) == 1) break;
    }
    fclose(f);

    const time_t now = time(nullptr);
    if (btime < 1577836800LL || btime > now + 86400LL) return false;
    out = static_cast<time_t>(btime);
    return true;
}

}  // namespace nomount_attr_leak

CheckResult check_nomount_attr_leak() {
    CheckResult result;
    result.id = "nomount_attr_leak";
    result.status = CheckStatus::PASS;

    using namespace nomount_attr_leak;

    time_t btime = 0;
    const bool have_btime = read_btime_checked(btime);

    static const char* kDirs[] = {
        "/system/etc", "/system/bin", "/system/lib64",
        "/vendor/etc", "/vendor/lib64",
        "/product/etc", "/product/lib64",
        "/system_ext/etc",
    };

    std::vector<std::string> hits;
    for (const char* dir : kDirs) {
        struct stat dstat;
        if (stat(dir, &dstat) != 0 || !S_ISDIR(dstat.st_mode)) continue;
        if (dstat.st_uid != 0) continue;

        DIR* d = opendir(dir);
        if (!d) continue;
        int seen = 0;
        struct dirent* de;
        while ((de = readdir(d)) != nullptr && seen < 250) {
            if (de->d_name[0] == '.') continue;

            char path[PATH_MAX];
            int n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
            if (n <= 0 || static_cast<size_t>(n) >= sizeof(path)) continue;

            struct stat st;
            if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            ++seen;

            const bool bad_uid =
                (st.st_uid == 2000 || st.st_uid >= 10000) &&
                st.st_uid != dstat.st_uid;
            const bool bad_mtime =
                have_btime && st.st_mtime > btime + 600;

            if (!bad_uid && !bad_mtime) continue;

            char buf[320];
            snprintf(buf, sizeof(buf),
                     "%s uid=%u gid=%u mtime=%lld%s%s",
                     path, static_cast<unsigned>(st.st_uid),
                     static_cast<unsigned>(st.st_gid),
                     static_cast<long long>(st.st_mtime),
                     bad_uid ? " [non-root owner]" : "",
                     bad_mtime ? " [mtime after boot]" : "");
            hits.push_back(buf);
            if (hits.size() >= 8) break;
        }
        closedir(d);
        if (hits.size() >= 8) break;
    }

    if (hits.empty()) {
        result.detail = "System file ownership/mtime matches read-only stock images";
        return result;
    }

    result.status = CheckStatus::WARN;
    result.detail = "NoMount attribute leak:";
    result.found_items = std::move(hits);
    return result;
}
