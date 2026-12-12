// Raw netlink RTM_GETLINK/RTM_GETADDR dump: a VPN-hiding hook in libc cannot see it.
#include "../include/detector_types.h"
#include <sys/syscall.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <unistd.h>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include <set>

#ifndef IFF_UP
#define IFF_UP 0x1
#endif
#ifndef IFF_RUNNING
#define IFF_RUNNING 0x40
#endif

namespace {

struct Iface { std::string name, kind; int index = 0, flags = 0, mtu = 0; };

bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }

bool vpnName(const std::string& n) {
    if (n == "tunl0" || n == "sit0" || n == "ip6tnl0" || n == "ip6gre0" ||
        n == "gre0" || n == "gretap0" || n == "erspan0" ||
        n == "ip_vti0" || n == "ip6_vti0") return false;
    if (n.find("vpn") != std::string::npos) return true;
    static const char* k[] = {"tun", "tap", "wg", "ppp", "ipsec", "xfrm", "utun", "l2tp", "tailscale", "zt", "gre"};
    for (auto p : k) if (startsWith(n, p)) return true;
    if (n.size() > 2 && n[0] == 'i' && n[1] == 'f' &&
        n[2] >= '0' && n[2] <= '9') return true;
    return false;
}

int nlOpen() {
    int fd = (int)syscall(__NR_socket, AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    sockaddr_nl sa{}; sa.nl_family = AF_NETLINK;
    if (syscall(__NR_bind, fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) < 0) {
        syscall(__NR_close, fd); return -1;
    }
    return fd;
}

bool nlDump(int type, size_t payload, std::vector<char>& out) {
    int fd = nlOpen(); if (fd < 0) return false;
    char reqbuf[NLMSG_SPACE(16)] = {};
    auto* h = reinterpret_cast<nlmsghdr*>(reqbuf);
    h->nlmsg_len = NLMSG_LENGTH(payload);
    h->nlmsg_type = type;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    h->nlmsg_seq = 1;
    sockaddr_nl kern{}; kern.nl_family = AF_NETLINK;
    if (syscall(__NR_sendto, fd, reqbuf, h->nlmsg_len, 0,
                reinterpret_cast<sockaddr*>(&kern), sizeof(kern)) < 0) {
        syscall(__NR_close, fd); return false;
    }
    char buf[32768];
    bool done = false;
    while (!done) {
        ssize_t n = syscall(__NR_recvfrom, fd, buf, sizeof(buf), 0, nullptr, nullptr);
        if (n <= 0) break;
        int len = (int)n;
        for (auto* m = reinterpret_cast<nlmsghdr*>(buf); NLMSG_OK(m, len); m = NLMSG_NEXT(m, len)) {
            if (m->nlmsg_type == NLMSG_DONE) { done = true; break; }
            if (m->nlmsg_type == NLMSG_ERROR) { syscall(__NR_close, fd); return false; }
            size_t aligned = NLMSG_ALIGN(m->nlmsg_len);
            out.insert(out.end(), reinterpret_cast<char*>(m),
                       reinterpret_cast<char*>(m) + aligned);
        }
    }
    syscall(__NR_close, fd);
    return done;
}

std::string snapshot() {
    std::vector<char> links;
    if (!nlDump(RTM_GETLINK, sizeof(ifinfomsg), links)) return "!ERR";
    std::vector<Iface> ifaces;
    for (size_t off = 0; off + sizeof(nlmsghdr) <= links.size();) {
        auto* h = reinterpret_cast<nlmsghdr*>(links.data() + off);
        off += NLMSG_ALIGN(h->nlmsg_len);
        if (h->nlmsg_type != RTM_NEWLINK) continue;
        auto* m = reinterpret_cast<ifinfomsg*>(NLMSG_DATA(h));
        Iface f; f.index = m->ifi_index; f.flags = m->ifi_flags;
        int len = (int)h->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*m));
        for (auto* rta = IFLA_RTA(m); RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
            switch (rta->rta_type) {
                case IFLA_IFNAME: f.name = reinterpret_cast<char*>(RTA_DATA(rta)); break;
                case IFLA_MTU: std::memcpy(&f.mtu, RTA_DATA(rta), sizeof(int)); break;
                case IFLA_LINKINFO: {
                    int ll = (int)RTA_PAYLOAD(rta);
                    for (auto* li = reinterpret_cast<rtattr*>(RTA_DATA(rta)); RTA_OK(li, ll);
                         li = RTA_NEXT(li, ll))
                        if (li->rta_type == IFLA_INFO_KIND)
                            f.kind = reinterpret_cast<char*>(RTA_DATA(li));
                } break;
                default: break;
            }
        }
        if (vpnName(f.name) || f.kind == "tun" || f.kind == "wireguard" || f.kind == "xfrm")
            ifaces.push_back(std::move(f));
    }

    std::vector<char> addrs;
    std::set<int> withAddr;
    if (nlDump(RTM_GETADDR, sizeof(ifaddrmsg), addrs)) {
        for (size_t off = 0; off + sizeof(nlmsghdr) <= addrs.size();) {
            auto* h = reinterpret_cast<nlmsghdr*>(addrs.data() + off);
            off += NLMSG_ALIGN(h->nlmsg_len);
            if (h->nlmsg_type != RTM_NEWADDR) continue;
            auto* a = reinterpret_cast<ifaddrmsg*>(NLMSG_DATA(h));
            if (a->ifa_family == AF_INET || a->ifa_family == AF_INET6)
                withAddr.insert((int)a->ifa_index);
        }
    }

    std::string out;
    for (auto& f : ifaces) {
        bool up = (f.flags & IFF_UP) != 0;
        bool running = (f.flags & IFF_RUNNING) != 0;
        bool hasAddr = withAddr.count(f.index) > 0;
        if (!up || (!running && !hasAddr)) continue;
        out += f.name + "|" + (f.kind.empty() ? "?" : f.kind) + "|" + std::to_string(f.mtu) + "\n";
    }
    return out;
}

}

std::string vpn_kernel_ifaces_snapshot() { return snapshot(); }
