#include "blockhead/vip.hpp"

#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/ioctl.h>
#endif

extern char** environ;

namespace blockhead {
namespace {

constexpr std::size_t k_max_vip_peers = 16;
constexpr unsigned k_fail_threshold = 3;
constexpr unsigned k_recover_threshold = 2;

std::string_view trim(std::string_view s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) {
        return {};
    }
    return s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

std::int64_t now_s() {
    return static_cast<std::int64_t>(std::time(nullptr));
}

bool write_atomic(const std::string& path, std::string_view content) {
    if (path.empty()) {
        return false;
    }
    const std::string tmp = path + ".tmp";
    std::FILE* fp = std::fopen(tmp.c_str(), "wb");
    if (fp == nullptr) {
        return false;
    }
    const bool ok = (content.empty() || std::fwrite(content.data(), 1, content.size(), fp) == content.size()) &&
                    std::fflush(fp) == 0;
    const bool closed = std::fclose(fp) == 0;
    if (!ok || !closed) {
        ::unlink(tmp.c_str());
        return false;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

// Auto-detects the local interface whose subnet contains `vip_ip` (IPv4 or IPv6).
// Falls back to the first non-loopback UP interface if none matches.
std::string detect_iface(const std::string& vip_ip) {
    in_addr vip4{};
    in6_addr vip6{};
    const bool is_v6 = ::inet_pton(AF_INET6, vip_ip.c_str(), &vip6) == 1;
    if (!is_v6 && ::inet_pton(AF_INET, vip_ip.c_str(), &vip4) != 1) {
        return {};
    }
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0 || list == nullptr) {
        return {};
    }
    std::string exact_match;
    std::string fallback;
    for (ifaddrs* it = list; it != nullptr; it = it->ifa_next) {
        if (it->ifa_name == nullptr || it->ifa_addr == nullptr) {
            continue;
        }
        const unsigned flags = it->ifa_flags;
        if ((flags & IFF_UP) == 0 || (flags & IFF_LOOPBACK) != 0) {
            continue;
        }
        if (is_v6 && it->ifa_addr->sa_family == AF_INET6) {
            if (fallback.empty()) {
                fallback = it->ifa_name;
            }
            const auto* addr = reinterpret_cast<const sockaddr_in6*>(it->ifa_addr);
            if (it->ifa_netmask != nullptr && it->ifa_netmask->sa_family == AF_INET6) {
                const auto* mask = reinterpret_cast<const sockaddr_in6*>(it->ifa_netmask);
                bool match = true;
                for (int i = 0; i < 16; ++i) {
                    if ((addr->sin6_addr.s6_addr[i] & mask->sin6_addr.s6_addr[i]) !=
                        (vip6.s6_addr[i] & mask->sin6_addr.s6_addr[i])) {
                        match = false;
                        break;
                    }
                }
                if (match && !IN6_IS_ADDR_LINKLOCAL(&addr->sin6_addr)) {
                    exact_match = it->ifa_name;
                    break;
                }
            }
        } else if (!is_v6 && it->ifa_addr->sa_family == AF_INET) {
            const auto* addr = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
            if (fallback.empty()) {
                fallback = it->ifa_name;
            }
            if (it->ifa_netmask != nullptr && it->ifa_netmask->sa_family == AF_INET) {
                const auto* mask = reinterpret_cast<const sockaddr_in*>(it->ifa_netmask);
                if ((addr->sin_addr.s_addr & mask->sin_addr.s_addr) == (vip4.s_addr & mask->sin_addr.s_addr)) {
                    exact_match = it->ifa_name;
                    break;
                }
            }
        }
    }
    ::freeifaddrs(list);
    return exact_match.empty() ? fallback : exact_match;
}

// Probes a peer's DNS port with `ping.blockhead.internal` (answered locally in <0.1ms).
bool probe_peer(std::string_view addr) {
    std::string host;
    unsigned port = 53;
    if (addr.starts_with('[')) {
        const auto close = addr.find(']');
        if (close == std::string_view::npos) {
            return false;
        }
        host = std::string(addr.substr(1, close - 1));
        const std::string_view tail = addr.substr(close + 1);
        if (!tail.empty()) {
            if (!tail.starts_with(':')) {
                return false;
            }
            const std::string_view p = tail.substr(1);
            const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), port);
            if (err != std::errc{} || end != p.data() + p.size() || port == 0 || port > 65535) {
                return false;
            }
        }
    } else if (const auto colon = addr.rfind(':'); colon != std::string_view::npos && addr.find(':') == colon) {
        const std::string_view p = addr.substr(colon + 1);
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), port);
        if (err != std::errc{} || end != p.data() + p.size() || port == 0 || port > 65535) {
            return false;
        }
        host = std::string(addr.substr(0, colon));
    } else {
        host = std::string(addr);
    }
    sockaddr_storage ss{};
    socklen_t slen = 0;
    int family = AF_INET;
    if (in_addr a4{}; ::inet_pton(AF_INET, host.c_str(), &a4) == 1) {
        auto* sa = reinterpret_cast<sockaddr_in*>(&ss);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(static_cast<std::uint16_t>(port));
        sa->sin_addr = a4;
        slen = sizeof(sockaddr_in);
    } else if (in6_addr a6{}; ::inet_pton(AF_INET6, host.c_str(), &a6) == 1) {
        family = AF_INET6;
        auto* sa = reinterpret_cast<sockaddr_in6*>(&ss);
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons(static_cast<std::uint16_t>(port));
        sa->sin6_addr = a6;
        slen = sizeof(sockaddr_in6);
    } else {
        return false;
    }
    const int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    static constexpr std::uint8_t k_query[] = {
        0x42, 0x68, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 'p',
        'i',  'n',  'g',  0x09, 'b',  'l',  'o',  'c',  'k',  'h',  'e',  'a',  'd',  0x08,
        'i',  'n',  't',  'e',  'r',  'n',  'a',  'l',  0x00, 0x00, 0x10, 0x00, 0x01,
    };
    const ssize_t sent =
        ::sendto(fd, k_query, sizeof(k_query), 0, reinterpret_cast<const sockaddr*>(&ss), slen);
    bool ok = false;
    if (sent == static_cast<ssize_t>(sizeof(k_query))) {
        pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&pfd, 1, 250) > 0 && (pfd.revents & POLLIN) != 0) {
            std::array<std::uint8_t, 512> buf{};
            const ssize_t got = ::recv(fd, buf.data(), buf.size(), 0);
            ok = got >= 12 && buf[0] == 0x42 && buf[1] == 0x68 && (buf[2] & 0x80U) != 0;
        }
    }
    ::close(fd);
    return ok;
}

int spawn_cmd(const char* bin, std::vector<std::string> args) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(bin));
    for (auto& a : args) {
        argv.push_back(a.data());
    }
    argv.push_back(nullptr);

    pid_t pid = -1;
    const int rc = ::posix_spawn(&pid, bin, nullptr, nullptr, argv.data(), environ);
    if (rc != 0 || pid < 0) {
        return -1;
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

#ifdef __linux__
// Best-effort Gratuitous ARP broadcast so LAN switches and routers update MAC cache immediately.
void send_gratuitous_arp(const std::string& iface, const std::string& ip) {
    in_addr vip{};
    if (::inet_pton(AF_INET, ip.c_str(), &vip) != 1) {
        return;
    }
    const int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (fd < 0) {
        return;
    }
    ifreq ifr{};
    std::snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface.c_str());
    if (::ioctl(fd, SIOCGIFINDEX, &ifr) != 0) {
        ::close(fd);
        return;
    }
    const int ifindex = ifr.ifr_ifindex;
    if (::ioctl(fd, SIOCGIFHWADDR, &ifr) != 0) {
        ::close(fd);
        return;
    }
    std::array<std::uint8_t, 42> pkt{};
    // Ethernet header: broadcast dst, iface src, EtherType ARP (0x0806).
    std::memset(pkt.data(), 0xff, 6);
    std::memcpy(pkt.data() + 6, ifr.ifr_hwaddr.sa_data, 6);
    pkt[12] = 0x08;
    pkt[13] = 0x06;
    // ARP payload: Ethernet(1), IPv4(0x0800), hlen=6, plen=4, op=1 (request GARP).
    pkt[14] = 0x00;
    pkt[15] = 0x01;
    pkt[16] = 0x08;
    pkt[17] = 0x00;
    pkt[18] = 6;
    pkt[19] = 4;
    pkt[20] = 0x00;
    pkt[21] = 0x01;
    std::memcpy(pkt.data() + 22, ifr.ifr_hwaddr.sa_data, 6);
    std::memcpy(pkt.data() + 28, &vip.s_addr, 4);
    std::memset(pkt.data() + 32, 0x00, 6);
    std::memcpy(pkt.data() + 38, &vip.s_addr, 4);

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    std::memset(sll.sll_addr, 0xff, 6);
    (void)::sendto(fd, pkt.data(), pkt.size(), 0, reinterpret_cast<const sockaddr*>(&sll), sizeof(sll));
    ::close(fd);
}
#endif

} // namespace

bool parse_vip_cidr(std::string_view text, std::string& ip_out, std::uint8_t& prefix_out) {
    const std::string_view t = trim(text);
    if (t.empty()) {
        return false;
    }
    const auto slash = t.find('/');
    const std::string ip(trim(t.substr(0, slash)));
    in_addr addr4{};
    in6_addr addr6{};
    const bool is_v6 = ::inet_pton(AF_INET6, ip.c_str(), &addr6) == 1;
    if (!is_v6 && ::inet_pton(AF_INET, ip.c_str(), &addr4) != 1) {
        return false;
    }
    unsigned pref = is_v6 ? 128U : 24U;
    const unsigned max_pref = is_v6 ? 128U : 32U;
    if (slash != std::string_view::npos) {
        const std::string_view ps = trim(t.substr(slash + 1));
        const auto [end, err] = std::from_chars(ps.data(), ps.data() + ps.size(), pref);
        if (err != std::errc{} || end != ps.data() + ps.size() || pref < 1 || pref > max_pref) {
            return false;
        }
    }
    ip_out = ip;
    prefix_out = static_cast<std::uint8_t>(pref);
    return true;
}

bool valid_iface_name(std::string_view name) {
    if (name.empty() || name.size() > 15) {
        return false;
    }
    for (const char c : name) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                        c == '_' || c == '.' || c == ':';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool valid_vip_peer(std::string_view addr) {
    const std::string_view t = trim(addr);
    if (t.empty()) {
        return false;
    }
    std::string host;
    if (t.starts_with('[')) {
        const auto close = t.find(']');
        if (close == std::string_view::npos) {
            return false;
        }
        host = std::string(t.substr(1, close - 1));
        const std::string_view tail = t.substr(close + 1);
        if (!tail.empty()) {
            if (!tail.starts_with(':')) {
                return false;
            }
            const std::string_view p = tail.substr(1);
            unsigned port = 0;
            const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), port);
            if (err != std::errc{} || end != p.data() + p.size() || port == 0 || port > 65535) {
                return false;
            }
        }
        in6_addr a6{};
        return ::inet_pton(AF_INET6, host.c_str(), &a6) == 1;
    }
    if (const auto colon = t.rfind(':'); colon != std::string_view::npos && t.find(':') == colon) {
        const std::string_view p = t.substr(colon + 1);
        unsigned port = 0;
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), port);
        if (err != std::errc{} || end != p.data() + p.size() || port == 0 || port > 65535) {
            return false;
        }
        host = std::string(t.substr(0, colon));
        in_addr a4{};
        return ::inet_pton(AF_INET, host.c_str(), &a4) == 1;
    }
    host = std::string(t);
    in_addr a4{};
    in6_addr a6{};
    return ::inet_pton(AF_INET, host.c_str(), &a4) == 1 || ::inet_pton(AF_INET6, host.c_str(), &a6) == 1;
}

bool load_vip_file(const std::string& path, VipConfig& out) {
    if (path.empty()) {
        return false;
    }
    std::FILE* fp = std::fopen(path.c_str(), "rb");
    if (fp == nullptr) {
        return false;
    }
    struct Closer {
        std::FILE* f;
        ~Closer() {
            std::fclose(f);
        }
    } closer{fp};
    VipConfig parsed;
    char buf[512];
    while (std::fgets(buf, sizeof(buf), fp) != nullptr) {
        std::size_t len = std::strlen(buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
            --len;
        }
        const std::string_view t = trim(std::string_view(buf, len));
        if (t.empty() || t.front() == '#') {
            continue;
        }
        const auto sp = t.find_first_of(" \t");
        if (sp == std::string_view::npos) {
            continue;
        }
        const std::string_view key = t.substr(0, sp);
        const std::string_view val = trim(t.substr(sp + 1));
        if (key == "vip") {
            std::string ip;
            std::uint8_t pref = 24;
            if (parse_vip_cidr(val, ip, pref)) {
                parsed.ip = std::move(ip);
                parsed.prefix = pref;
            }
        } else if (key == "vip-iface") {
            if (valid_iface_name(val)) {
                parsed.iface = std::string(val);
            }
        } else if (key == "vip-peer") {
            if (valid_vip_peer(val) && parsed.peers.size() < k_max_vip_peers) {
                parsed.peers.emplace_back(val);
            }
        }
    }
    out = std::move(parsed);
    return true;
}

VipManager::VipManager(VipConfig initial, std::string data_root)
    : base_cfg_(std::move(initial)), data_root_(std::move(data_root)) {
    if (!data_root_.empty()) {
        conf_path_ = data_root_ + "/vip.conf";
        state_path_ = data_root_ + "/vip.state";
    }
    if (const char* dr = std::getenv("BLOCKHEAD_VIP_DRYRUN"); dr != nullptr && std::string_view(dr) == "1") {
        dry_run_ = true;
    }
}

VipManager::~VipManager() {
    if (held_) {
        release_vip(held_ip_, held_prefix_, held_iface_);
    }
}

void VipManager::notify() {
    {
        const std::scoped_lock lock(mu_);
        wake_ = true;
    }
    cv_.notify_all();
}

bool VipManager::claim_vip(const std::string& ip, std::uint8_t prefix, const std::string& iface, std::string& err_out) {
    err_out.clear();
    if (dry_run_) {
        in_addr a{};
        if (::inet_pton(AF_INET, ip.c_str(), &a) == 1) {
            active_vip_v4_.store(a.s_addr, std::memory_order_relaxed);
        }
        std::fprintf(stderr, "blockhead: vip [dry-run] claimed %s/%u on %s\n", ip.c_str(), prefix, iface.c_str());
        return true;
    }
    const bool is_v6 = ip.find(':') != std::string::npos;
    const std::string cidr = ip + "/" + std::to_string(prefix);
#ifdef __APPLE__
    const int rc = is_v6
                       ? (::geteuid() == 0
                              ? spawn_cmd("/sbin/ifconfig", {iface, "inet6", ip + "/128", "alias"})
                              : spawn_cmd("/usr/bin/sudo", {"-n", "/sbin/ifconfig", iface, "inet6", ip + "/128", "alias"}))
                       : (::geteuid() == 0
                              ? spawn_cmd("/sbin/ifconfig", {iface, "alias", ip + "/32", "up"})
                              : spawn_cmd("/usr/bin/sudo", {"-n", "/sbin/ifconfig", iface, "alias", ip + "/32", "up"}));
    if (rc != 0) {
        err_out = "ifconfig alias failed (needs root or sudoers)";
        return false;
    }
    if (!is_v6) {
        in_addr a{};
        if (::inet_pton(AF_INET, ip.c_str(), &a) == 1) {
            active_vip_v4_.store(a.s_addr, std::memory_order_relaxed);
        }
    }
    std::fprintf(stderr, "blockhead: vip claimed %s on %s\n", cidr.c_str(), iface.c_str());
    return true;
#elif defined(__linux__)
    const char* ip_bin = ::access("/sbin/ip", X_OK) == 0 ? "/sbin/ip" : "/usr/sbin/ip";
    int rc = is_v6 ? spawn_cmd(ip_bin, {"-6", "addr", "replace", cidr, "dev", iface})
                   : spawn_cmd(ip_bin, {"addr", "replace", cidr, "dev", iface});
    if (rc != 0 && ::geteuid() != 0) {
        rc = is_v6 ? spawn_cmd("/usr/bin/sudo", {"-n", ip_bin, "-6", "addr", "replace", cidr, "dev", iface})
                   : spawn_cmd("/usr/bin/sudo", {"-n", ip_bin, "addr", "replace", cidr, "dev", iface});
    }
    if (rc != 0) {
        err_out = "ip addr replace failed (needs CAP_NET_ADMIN or sudoers)";
        return false;
    }
    if (!is_v6) {
        in_addr a{};
        if (::inet_pton(AF_INET, ip.c_str(), &a) == 1) {
            active_vip_v4_.store(a.s_addr, std::memory_order_relaxed);
        }
        send_gratuitous_arp(iface, ip);
    }
    std::fprintf(stderr, "blockhead: vip claimed %s on %s\n", cidr.c_str(), iface.c_str());
    return true;
#else
    (void)cidr;
    (void)is_v6;
    err_out = "vip unsupported on this OS";
    return false;
#endif
}

void VipManager::release_vip(const std::string& ip, std::uint8_t prefix, const std::string& iface) {
    active_vip_v4_.store(0, std::memory_order_relaxed);
    if (ip.empty() || iface.empty()) {
        return;
    }
    if (dry_run_) {
        std::fprintf(stderr, "blockhead: vip [dry-run] released %s/%u from %s\n", ip.c_str(), prefix, iface.c_str());
        held_ = false;
        return;
    }
    const bool is_v6 = ip.find(':') != std::string::npos;
#ifdef __APPLE__
    (void)prefix;
    if (is_v6) {
        if (::geteuid() == 0) {
            (void)spawn_cmd("/sbin/ifconfig", {iface, "inet6", ip, "-alias"});
        } else {
            (void)spawn_cmd("/usr/bin/sudo", {"-n", "/sbin/ifconfig", iface, "inet6", ip, "-alias"});
        }
    } else if (::geteuid() == 0) {
        (void)spawn_cmd("/sbin/ifconfig", {iface, "-alias", ip});
    } else {
        (void)spawn_cmd("/usr/bin/sudo", {"-n", "/sbin/ifconfig", iface, "-alias", ip});
    }
#elif defined(__linux__)
    const char* ip_bin = ::access("/sbin/ip", X_OK) == 0 ? "/sbin/ip" : "/usr/sbin/ip";
    const std::string cidr = ip + "/" + std::to_string(prefix);
    if (is_v6) {
        if (spawn_cmd(ip_bin, {"-6", "addr", "del", cidr, "dev", iface}) != 0 && ::geteuid() != 0) {
            (void)spawn_cmd("/usr/bin/sudo", {"-n", ip_bin, "-6", "addr", "del", cidr, "dev", iface});
        }
    } else if (spawn_cmd(ip_bin, {"addr", "del", cidr, "dev", iface}) != 0 && ::geteuid() != 0) {
        (void)spawn_cmd("/usr/bin/sudo", {"-n", ip_bin, "addr", "del", cidr, "dev", iface});
    }
#endif
    std::fprintf(stderr, "blockhead: vip released %s from %s\n", ip.c_str(), iface.c_str());
    held_ = false;
}

void VipManager::write_state(bool held, const VipConfig& cfg, const std::string& active_iface, std::int64_t since,
                             std::size_t peers_up, std::string_view err) const {
    if (state_path_.empty()) {
        return;
    }
    std::string out;
    out.reserve(192);
    out += "held=";
    out += held ? "1\n" : "0\n";
    out += "vip=";
    if (!cfg.ip.empty()) {
        out += cfg.ip + "/" + std::to_string(cfg.prefix);
    }
    out += "\niface=" + active_iface;
    out += "\nsince=" + std::to_string(since);
    out += "\npeers_up=" + std::to_string(peers_up);
    out += "\npeers_total=" + std::to_string(cfg.peers.size());
    out += "\nerr=";
    out.append(err.data(), err.size());
    out += '\n';
    (void)write_atomic(state_path_, out);
}

void VipManager::run(const std::atomic<bool>& stop) {
    VipConfig current = base_cfg_;
    unsigned fail_streak = 0;
    unsigned recover_streak = 0;
    std::string last_err;

    while (!stop.load(std::memory_order_relaxed)) {
        VipConfig next = base_cfg_;
        (void)load_vip_file(conf_path_, next);

        const std::string iface = next.ip.empty() ? std::string{} : (next.iface.empty() ? detect_iface(next.ip) : next.iface);

        // If VIP was disabled or target IP/iface changed, release the previous VIP first.
        if (held_ && (next.ip.empty() || next.ip != held_ip_ || next.prefix != held_prefix_ || iface != held_iface_)) {
            release_vip(held_ip_, held_prefix_, held_iface_);
            held_ip_.clear();
            held_iface_.clear();
            held_since_ = 0;
            fail_streak = 0;
            recover_streak = 0;
        }
        if (next != current) {
            current = next;
            fail_streak = 0;
            recover_streak = 0;
            last_err.clear();
        }

        if (current.ip.empty()) {
            write_state(false, current, {}, 0, 0, {});
        } else if (iface.empty()) {
            last_err = "no suitable network interface found";
            write_state(false, current, {}, 0, 0, last_err);
        } else {
            std::size_t peers_up = 0;
            for (const auto& p : current.peers) {
                if (stop.load(std::memory_order_relaxed)) {
                    break;
                }
                if (probe_peer(p)) {
                    ++peers_up;
                }
            }
            if (stop.load(std::memory_order_relaxed)) {
                break;
            }

            if (current.peers.empty()) {
                // Highest priority: claim immediately and hold.
                if (!held_) {
                    if (claim_vip(current.ip, current.prefix, iface, last_err)) {
                        held_ = true;
                        held_ip_ = current.ip;
                        held_prefix_ = current.prefix;
                        held_iface_ = iface;
                        held_since_ = now_s();
                    }
                }
            } else if (peers_up == 0) {
                recover_streak = 0;
                if (fail_streak < k_fail_threshold) {
                    ++fail_streak;
                }
                if (!held_ && fail_streak >= k_fail_threshold) {
                    if (claim_vip(current.ip, current.prefix, iface, last_err)) {
                        held_ = true;
                        held_ip_ = current.ip;
                        held_prefix_ = current.prefix;
                        held_iface_ = iface;
                        held_since_ = now_s();
                    }
                }
            } else {
                fail_streak = 0;
                if (held_) {
                    ++recover_streak;
                    if (recover_streak >= k_recover_threshold) {
                        release_vip(held_ip_, held_prefix_, held_iface_);
                        held_ip_.clear();
                        held_iface_.clear();
                        held_since_ = 0;
                        recover_streak = 0;
                        last_err.clear();
                    }
                }
            }
            write_state(held_, current, iface, held_since_, peers_up, last_err);
        }

        std::unique_lock lock(mu_);
        cv_.wait_for(lock, std::chrono::seconds(1), [&] { return wake_ || stop.load(std::memory_order_relaxed); });
        wake_ = false;
    }

    if (held_) {
        release_vip(held_ip_, held_prefix_, held_iface_);
        held_ip_.clear();
        held_iface_.clear();
        held_since_ = 0;
    }
    write_state(false, current, {}, 0, 0, {});
}

} // namespace blockhead
