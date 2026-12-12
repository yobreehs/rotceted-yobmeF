// KernelSU supercall and driver-fd checks.

#include "include/detector_types.h"
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <poll.h>
#include <stdio.h>
#include <cerrno>
#include <cstring>
#include <cstdint>
#include <string>

#define KSU_MAGIC        0xDEADBEEF
#define KSU_CMD_GET_VER  2

#define KSU_IOCTL_MAGIC      0x9C
#define KSU_IOCTL_GET_INFO   _IOR(KSU_IOCTL_MAGIC, 2, uint32_t)

static bool probe_prctl_supercall(std::string& detail) {
    long result = prctl(KSU_MAGIC, KSU_CMD_GET_VER, 0, 0, 0);

    if (result > 0 && result < 100000) {
        detail = "prctl(0xDEADBEEF, 2) returned KernelSU version " + std::to_string(result);
        return true;
    }

    if (errno != EINVAL && errno != ENOSYS) {
        detail = "prctl(0xDEADBEEF) returned unexpected errno=" + std::to_string(errno)
                 + " instead of EINVAL/ENOSYS";
        return true;
    }

    return false;
}

static bool probe_ioctl_sacrificial(std::string& detail) {
    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return false;
    }

    if (pid == 0) {
        close(pipe_fds[0]);

        int fd = open("/dev/binder", O_RDONLY | O_NONBLOCK);
        if (fd < 0) {
            uint8_t r = 0;
            write(pipe_fds[1], &r, 1);
            close(pipe_fds[1]);
            _exit(0);
        }

        uint32_t version = 0;
        int ret = ioctl(fd, KSU_IOCTL_GET_INFO, &version);
        close(fd);

        uint8_t found = (ret == 0 && version > 0) ? 1 : 0;
        write(pipe_fds[1], &found, 1);
        write(pipe_fds[1], &version, sizeof(version));
        close(pipe_fds[1]);
        _exit(0);
    }

    close(pipe_fds[1]);

    uint8_t found = 0;
    uint32_t version = 0;
    read(pipe_fds[0], &found, 1);
    if (found) read(pipe_fds[0], &version, sizeof(version));
    close(pipe_fds[0]);

    int status;
    waitpid(pid, &status, 0);

    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) {
        detail = "Sacrificial child killed with SIGKILL — kernel KSU hook detected";
        return true;
    }

    if (found) {
        detail = "KSU_IOCTL_GET_INFO returned version " + std::to_string(version);
        return true;
    }

    return false;
}

CheckResult check_ksu_supercall() {
    CheckResult result;
    result.id = "ksu_supercall";
    result.status = CheckStatus::PASS;

    std::string detail;

    if (probe_prctl_supercall(detail)) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    if (probe_ioctl_sacrificial(detail)) {
        result.status = CheckStatus::FAIL;
        result.detail = detail;
        return result;
    }

    return result;
}

namespace ksu_driver_probe {

static const unsigned long KSU_REBOOT_MAGIC1 = 0xDEADBEEFUL;
static const unsigned long KSU_REBOOT_MAGIC2 = 0xCAFEBABEUL;
static const unsigned long KSU_GET_INFO_NEW_IOCTL = 0x80104B02UL;
static const unsigned long KSU_GET_INFO_OLD_IOCTL = 0x80004B02UL;

struct KsuGetInfoCmd {
    uint32_t version;
    uint32_t flags;
    uint32_t features;
    uint32_t uapi_version;
};

struct KsuProbeResult {
    int32_t found;
    int32_t version;
    int32_t reboot_errno;
    int32_t fd;
    int32_t ioctl_errno;
    int32_t legacy_errno;
    char link[96];
};

static int cstr_contains(const char* s, const char* sub) {
    if (s == nullptr || sub == nullptr) return 0;
    if (sub[0] == '\0') return 1;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        size_t j = 0;
        while (sub[j] != '\0' && s[i + j] == sub[j]) ++j;
        if (sub[j] == '\0') return 1;
    }
    return 0;
}

static size_t append_uint(char* out, size_t cap, unsigned int v) {
    char tmp[12];
    size_t n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    } else {
        while (v > 0 && n < sizeof(tmp)) {
            tmp[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    if (n + 1 > cap) return 0;
    for (size_t i = 0; i < n; ++i) out[i] = tmp[n - 1 - i];
    out[n] = '\0';
    return n;
}

static void on_sigsys(int) {
    _exit(70);
}

static void probe_child(int wfd) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigsys;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESETHAND;
    sigaction(SIGSYS, &sa, nullptr);

    KsuProbeResult rep;
    memset(&rep, 0, sizeof(rep));

    int fd = -1;
    errno = 0;
    syscall(__NR_reboot, KSU_REBOOT_MAGIC1, KSU_REBOOT_MAGIC2, 0UL,
            reinterpret_cast<unsigned long>(&fd));
    rep.reboot_errno = errno;
    rep.fd = fd;

    if (fd >= 0) {
        char path[48];
        const char prefix[] = "/proc/self/fd/";
        const size_t prefix_len = sizeof(prefix) - 1;
        memcpy(path, prefix, prefix_len);
        size_t n = append_uint(path + prefix_len,
                               sizeof(path) - prefix_len, (unsigned int)fd);
        if (n > 0) {
            ssize_t len = readlink(path, rep.link, sizeof(rep.link) - 1);
            if (len > 0) rep.link[len] = '\0';
        }

        KsuGetInfoCmd info;
        memset(&info, 0, sizeof(info));
        errno = 0;
        if (ioctl(fd, KSU_GET_INFO_NEW_IOCTL, &info) == 0 &&
            info.version > 0 && info.version < 1000000u) {
            rep.found = 1;
            rep.version = static_cast<int32_t>(info.version);
        } else {
            rep.ioctl_errno = errno;
            uint32_t legacy[3] = { 0, 0, 0 };
            errno = 0;
            if (ioctl(fd, KSU_GET_INFO_OLD_IOCTL, legacy) == 0 &&
                legacy[0] > 0 && legacy[0] < 1000000u) {
                rep.found = 1;
                rep.version = static_cast<int32_t>(legacy[0]);
                rep.legacy_errno = 0;
            } else {
                rep.legacy_errno = errno;
            }
        }
        if (rep.found == 0 && cstr_contains(rep.link, "ksu_driver"))
            rep.found = 2;
        close(fd);
    }

    const char* p = reinterpret_cast<const char*>(&rep);
    size_t left = sizeof(rep);
    while (left > 0) {
        ssize_t w = write(wfd, p, left);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (w == 0) break;
        p += w;
        left -= static_cast<size_t>(w);
    }
    close(wfd);
    _exit(0);
}

}

CheckResult check_ksu_driver_fd() {
    CheckResult result;
    result.id = "ksu_driver_fd";
    result.status = CheckStatus::PASS;

    int pfd[2];
    if (pipe(pfd) != 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "pipe() failed";
        return result;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        result.status = CheckStatus::SKIP;
        result.detail = "fork() failed";
        return result;
    }
    if (pid == 0) {
        close(pfd[0]);
        ksu_driver_probe::probe_child(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);

    struct pollfd pfd_s;
    pfd_s.fd = pfd[0];
    pfd_s.events = POLLIN;
    pfd_s.revents = 0;
    int poll_ret;
    do {
        poll_ret = poll(&pfd_s, 1, 2000);
    } while (poll_ret < 0 && errno == EINTR);

    ksu_driver_probe::KsuProbeResult rep;
    memset(&rep, 0, sizeof(rep));
    size_t got = 0;
    if (poll_ret > 0) {
        while (got < sizeof(rep)) {
            ssize_t n = read(pfd[0], reinterpret_cast<char*>(&rep) + got,
                             sizeof(rep) - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            got += static_cast<size_t>(n);
        }
    }
    close(pfd[0]);

    if (poll_ret <= 0 || got < sizeof(rep)) kill(pid, SIGKILL);

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (poll_ret <= 0 || got < sizeof(rep)) {
        result.status = CheckStatus::SKIP;
        bool seccomp = waited == pid &&
            ((WIFSIGNALED(status) && WTERMSIG(status) == SIGSYS) ||
             (WIFEXITED(status) && WEXITSTATUS(status) == 70));
        if (seccomp) {
            result.detail = "probe child blocked by seccomp (SIGSYS)";
        } else {
            result.detail = "probe child produced no report";
        }
        return result;
    }

    if (rep.found != 0) {
        char buf[256];
        snprintf(buf, sizeof(buf),
                 "KernelSU driver fd installed via reboot magic "
                 "(fd=%d, version=%d, name=%s)",
                 rep.fd, rep.version,
                 rep.link[0] ? rep.link : "unknown");
        result.status = CheckStatus::FAIL;
        result.detail = buf;
        result.found_items.push_back(std::string("anon_inode:") +
                                     (rep.link[0] ? rep.link : "unknown"));
        return result;
    }

    if (rep.reboot_errno == ENOSYS) {
        result.status = CheckStatus::SKIP;
        result.detail = "reboot(2) returns ENOSYS on this kernel";
        return result;
    }

    if (rep.fd >= 0) {
        result.status = CheckStatus::SKIP;
        result.detail = "reboot magic produced an unknown anon fd - not confirming KSU";
        return result;
    }

    if (rep.reboot_errno == EINVAL || rep.reboot_errno == EPERM ||
        rep.reboot_errno == EACCES) {
        result.status = CheckStatus::PASS;
        return result;
    }

    result.status = CheckStatus::SKIP;
    result.detail = "unexpected reboot errno";
    return result;
}
