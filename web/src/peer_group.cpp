#include "states.hpp"

#include "resources.hpp"

#include "peer_group.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <format>
#include <fstream>
#include <ifaddrs.h>
#include <mutex>
#include <net/if.h>
#include <poll.h>
#include <revet/auth/passkeys.hpp>
#include <revet/auth/tokens.hpp>
#include <revet/auth/users.hpp>
#include <revet/c_api.hpp>
#include <revet/crypto.hpp>
#include <revet/http_client.hpp>
#include <revet/json.hpp>
#include <revet/json_write.hpp>
#include <revet/multi_user.hpp>
#include <sodium.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "data.hpp"
#include "settings.hpp"

namespace peer_group {

namespace {

constexpr std::size_t k_max_adopt_bytes = 16UL * 1024UL;
constexpr std::size_t k_max_sync_bytes = 512UL * 1024UL;
constexpr std::size_t k_max_rules_bytes = 256UL * 1024UL;
constexpr std::size_t k_max_labels_bytes = 64UL * 1024UL;
constexpr std::int64_t k_adv_window_s = 900;

auto now_s() -> std::int64_t {
    return static_cast<std::int64_t>(std::time(nullptr));
}

auto trim(std::string_view s) -> std::string_view {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) {
        return {};
    }
    return s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

auto to_hex(std::span<const unsigned char> bytes) -> std::string {
    std::string out((bytes.size() * 2) + 1, '\0');
    sodium_bin2hex(out.data(), out.size(), bytes.data(), bytes.size());
    out.resize(bytes.size() * 2);
    return out;
}

[[nodiscard]] auto from_hex(std::string_view hex, std::span<unsigned char> out) -> bool {
    if (hex.size() != out.size() * 2) {
        return false;
    }
    std::size_t bin_len = 0;
    return sodium_hex2bin(out.data(), out.size(), hex.data(), hex.size(), nullptr, &bin_len, nullptr) == 0 &&
           bin_len == out.size();
}

[[nodiscard]] auto from_hex_vec(std::string_view hex, std::vector<unsigned char>& out) -> bool {
    if (hex.empty() || (hex.size() % 2) != 0) {
        return false;
    }
    out.resize(hex.size() / 2);
    return from_hex(hex, out);
}

auto blake2b_hex(std::string_view data) -> std::string {
    std::array<unsigned char, 32> digest{};
    crypto_generichash(digest.data(), digest.size(), web::c_api::uchars(data), data.size(), nullptr, 0);
    return to_hex(digest);
}

auto key_fingerprint(std::string_view pk_hex) -> std::string {
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> pk{};
    if (!from_hex(pk_hex, pk)) {
        return "invalid";
    }
    std::array<unsigned char, 16> digest{};
    crypto_generichash(digest.data(), digest.size(), pk.data(), pk.size(), nullptr, 0);
    const std::string h = to_hex(digest);
    return std::format("{}-{}-{}-{}", h.substr(0, 4), h.substr(4, 4), h.substr(8, 4), h.substr(12, 4));
}

auto sanitize_instance_name(std::string_view raw) -> std::string {
    std::string out;
    for (const char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
            out.push_back(c);
        } else if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c + 32));
        }
        if (out.size() >= 32) {
            break;
        }
    }
    if (out.empty()) {
        char host[64]{};
        if (::gethostname(host, sizeof(host) - 1) == 0) {
            std::string_view h(host);
            if (const auto dot = h.find('.'); dot != std::string_view::npos) {
                h = h.substr(0, dot);
            }
            for (const char c : h) {
                if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
                    out.push_back(c);
                } else if (c >= 'A' && c <= 'Z') {
                    out.push_back(static_cast<char>(c + 32));
                }
                if (out.size() >= 32) {
                    break;
                }
            }
        }
    }
    return out.empty() ? std::string("blockhead-node") : out;
}

auto data_root(const blockhead::Config& config) -> std::string {
    if (config.data_dir.empty()) {
        return {};
    }
    if (config.data_dir.ends_with("/lists")) {
        return config.data_dir.substr(0, config.data_dir.size() - 6);
    }
    return config.data_dir;
}

[[nodiscard]] auto write_atomic_file(const std::string& path, std::string_view content, mode_t mode = 0644) -> bool {
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc | std::ios::binary);
        if (!out) {
            return false;
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out) {
            ::unlink(tmp.c_str());
            return false;
        }
    }
    (void)::chmod(tmp.c_str(), mode);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

auto read_capped_file(const std::string& path, std::size_t cap) -> std::string {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    std::string out(cap, '\0');
    in.read(out.data(), static_cast<std::streamsize>(cap));
    out.resize(static_cast<std::size_t>(in.gcount()));
    return out;
}

// Fast local DNS liveness probe (`ping.blockhead.internal` answers locally even on LAN-only peers).
[[nodiscard]] auto probe_peer_dns(std::string_view addr, double& rtt_ms) -> bool {
    std::string host(addr);
    unsigned port = 53;
    if (const auto colon = host.rfind(':'); colon != std::string::npos && host.find(':') == colon) {
        const std::string_view p = std::string_view(host).substr(colon + 1);
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), port);
        if (err != std::errc{} || end != p.data() + p.size() || port == 0 || port > 65535) {
            return false;
        }
        host.resize(colon);
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::inet_pton(AF_INET, host.c_str(), &sa.sin_addr) != 1) {
        return false;
    }
    const web::c_api::UniqueFd fd(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!fd) {
        return false;
    }
    static constexpr std::uint8_t k_query[] = {
        0x42, 0x68, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 'p',
        'i',  'n',  'g',  0x09, 'b',  'l',  'o',  'c',  'k',  'h',  'e',  'a',  'd',  0x08,
        'i',  'n',  't',  'e',  'r',  'n',  'a',  'l',  0x00, 0x00, 0x10, 0x00, 0x01,
    };
    const auto t0 = std::chrono::steady_clock::now();
    if (::sendto(fd.get(), k_query, sizeof(k_query), 0, web::c_api::sockaddr_of(sa), sizeof(sa)) !=
        static_cast<ssize_t>(sizeof(k_query))) {
        return false;
    }
    pollfd pfd{.fd = fd.get(), .events = POLLIN, .revents = 0};
    if (::poll(&pfd, 1, 250) <= 0 || (pfd.revents & POLLIN) == 0) {
        return false;
    }
    std::array<std::uint8_t, 512> buf{};
    const ssize_t got = ::recv(fd.get(), buf.data(), buf.size(), 0);
    if (got < 12 || buf[0] != 0x42 || buf[1] != 0x68 || (buf[2] & 0x80U) == 0) {
        return false;
    }
    const auto t1 = std::chrono::steady_clock::now();
    rtt_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    return true;
}

struct StoredIdentity {
    std::string name;
    std::string box_pk_hex;
    std::string box_sk_hex;
    std::string sign_pk_hex;
    std::string sign_sk_hex;
    std::int64_t advertising_until = 0;
    std::string primary_dns;
    std::string web_url;
};

auto load_or_create_identity(std::string_view preferred_name = {}) -> StoredIdentity {
    web::crypto::init();
    auto db = resources::auth_db<db::Write>();
    db::sqlite::Transaction tx(db);
    auto rows = db.query_as<std::string, std::string, std::string, std::string, std::string, std::int64_t, std::string,
                            std::string>(
        "SELECT name, box_pk, box_sk, sign_pk, sign_sk, advertising_until, primary_dns, web_url "
        "FROM instance_keys WHERE id = 1");
    if (!rows.empty()) {
        auto [name, bpk, bsk, spk, ssk, adv, pdns, wurl] = rows.front();
        if (!preferred_name.empty()) {
            const std::string clean = sanitize_instance_name(preferred_name);
            if (clean != name) {
                name = clean;
                db.exec("UPDATE instance_keys SET name = ? WHERE id = 1", name);
            }
        }
        tx.commit();
        return {.name = std::move(name),
                .box_pk_hex = std::move(bpk),
                .box_sk_hex = std::move(bsk),
                .sign_pk_hex = std::move(spk),
                .sign_sk_hex = std::move(ssk),
                .advertising_until = adv,
                .primary_dns = std::move(pdns),
                .web_url = std::move(wurl)};
    }
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> box_pk{};
    std::array<unsigned char, crypto_box_SECRETKEYBYTES> box_sk{};
    crypto_box_keypair(box_pk.data(), box_sk.data());

    std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> sign_pk{};
    std::array<unsigned char, crypto_sign_SECRETKEYBYTES> sign_sk{};
    crypto_sign_keypair(sign_pk.data(), sign_sk.data());

    StoredIdentity id{.name = sanitize_instance_name(preferred_name),
                      .box_pk_hex = to_hex(box_pk),
                      .box_sk_hex = to_hex(box_sk),
                      .sign_pk_hex = to_hex(sign_pk),
                      .sign_sk_hex = to_hex(sign_sk),
                      .advertising_until = 0,
                      .primary_dns = {},
                      .web_url = {}};
    db.exec("INSERT INTO instance_keys (id, name, box_pk, box_sk, sign_pk, sign_sk, advertising_until, primary_dns, "
            "web_url) VALUES (1, ?, ?, ?, ?, ?, 0, '', '')",
            id.name, id.box_pk_hex, id.box_sk_hex, id.sign_pk_hex, id.sign_sk_hex);
    tx.commit();
    return id;
}

auto system_nameservers() -> std::vector<std::string> {
    std::vector<std::string> out;
    if (const char* env_dns = std::getenv("BLOCKHEAD_PRIMARY_DNS"); env_dns != nullptr && env_dns[0] != '\0') {
        out.emplace_back(env_dns);
    }
    std::ifstream in("/etc/resolv.conf");
    std::string line;
    while (std::getline(in, line)) {
        const std::string_view t = trim(line);
        if (t.starts_with("nameserver ")) {
            const std::string_view ns = trim(t.substr(11));
            if (!ns.empty() && ns.find(':') == std::string_view::npos) {
                std::string addr = std::string(ns) + ":53";
                if (std::ranges::find(out, addr) == out.end()) {
                    out.push_back(std::move(addr));
                }
            }
        }
    }
    if (out.empty()) {
        out.emplace_back("127.0.0.1:53");
    }
    return out;
}

auto parse_listen_port(std::string_view listen_addr) -> std::uint16_t {
    if (const auto colon = listen_addr.rfind(':'); colon != std::string_view::npos) {
        const std::string_view p = listen_addr.substr(colon + 1);
        unsigned v = 0;
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
        if (err == std::errc{} && end == p.data() + p.size() && v >= 1 && v <= 65535) {
            return static_cast<std::uint16_t>(v);
        }
    }
    return 53;
}

auto parse_web_endpoint(const web::Request& req, std::string_view override_url, std::string& scheme_out,
                        std::uint16_t& port_out) -> void {
    scheme_out = "http";
    port_out = static_cast<std::uint16_t>(k_settings.num("port"));
    std::string_view src = trim(override_url);
    if (!src.empty()) {
        if (src.starts_with("https://")) {
            scheme_out = "https";
            src.remove_prefix(8);
        } else if (src.starts_with("http://")) {
            scheme_out = "http";
            src.remove_prefix(7);
        }
        if (const auto slash = src.find('/'); slash != std::string_view::npos) {
            src = src.substr(0, slash);
        }
        if (const auto colon = src.rfind(':'); colon != std::string_view::npos) {
            const std::string_view p = src.substr(colon + 1);
            unsigned v = 0;
            const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
            if (err == std::errc{} && end == p.data() + p.size() && v >= 1 && v <= 65535) {
                port_out = static_cast<std::uint16_t>(v);
                return;
            }
        }
        port_out = scheme_out == "https" ? 443 : 80;
        return;
    }
    if (req.headers.get("x-forwarded-proto") == "https") {
        scheme_out = "https";
    }
    const std::string host = req.headers.get("host");
    if (const auto colon = host.rfind(':'); colon != std::string::npos) {
        const std::string_view p = std::string_view(host).substr(colon + 1);
        unsigned v = 0;
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
        if (err == std::errc{} && end == p.data() + p.size() && v >= 1 && v <= 65535) {
            port_out = static_cast<std::uint16_t>(v);
            return;
        }
    }
    if (!host.empty() && scheme_out == "https") {
        port_out = 443;
    }
}

[[nodiscard]] auto send_join_dns_beacon(std::string_view primary_dns, std::string_view name, std::uint16_t dns_port,
                                        std::uint16_t web_port, std::string_view scheme, std::string_view box_pk_hex)
    -> bool {
    if (box_pk_hex.size() != 64) {
        return false;
    }
    std::string host(trim(primary_dns));
    unsigned pport = 53;
    if (const auto colon = host.rfind(':'); colon != std::string::npos && host.find(':') == colon) {
        const std::string_view ps = std::string_view(host).substr(colon + 1);
        const auto [end, err] = std::from_chars(ps.data(), ps.data() + ps.size(), pport);
        if (err != std::errc{} || end != ps.data() + ps.size() || pport == 0 || pport > 65535) {
            return false;
        }
        host.resize(colon);
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<std::uint16_t>(pport));
    if (::inet_pton(AF_INET, host.c_str(), &sa.sin_addr) != 1) {
        return false;
    }

    const std::string dp_s = std::to_string(dns_port);
    const std::string wp_s = std::to_string(web_port);
    const std::array<std::string_view, 9> labels = {
        "join", name, dp_s, wp_s, scheme, box_pk_hex.substr(0, 32), box_pk_hex.substr(32, 32), "blockhead", "internal"};
    std::array<std::uint8_t, 512> pkt{};
    std::array<unsigned char, 2> qid{};
    randombytes_buf(qid.data(), qid.size());
    pkt[0] = qid[0];
    pkt[1] = qid[1];
    pkt[2] = 0x01; // RD
    pkt[5] = 0x01; // QDCOUNT = 1
    std::size_t at = 12;
    for (const std::string_view lbl : labels) {
        if (lbl.empty() || lbl.size() > 63 || at + 1 + lbl.size() + 5 > pkt.size()) {
            return false;
        }
        pkt[at++] = static_cast<std::uint8_t>(lbl.size());
        std::memcpy(pkt.data() + at, lbl.data(), lbl.size());
        at += lbl.size();
    }
    pkt[at++] = 0;
    pkt[at + 1] = 16; // TXT
    pkt[at + 3] = 1;  // IN
    at += 4;

    const web::c_api::UniqueFd fd(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!fd) {
        return false;
    }
    if (::sendto(fd.get(), pkt.data(), at, 0, web::c_api::sockaddr_of(sa), sizeof(sa)) != static_cast<ssize_t>(at)) {
        return false;
    }
    pollfd pfd{.fd = fd.get(), .events = POLLIN, .revents = 0};
    if (::poll(&pfd, 1, 800) <= 0 || (pfd.revents & POLLIN) == 0) {
        return false;
    }
    std::array<std::uint8_t, 512> rep{};
    const ssize_t got = ::recv(fd.get(), rep.data(), rep.size(), 0);
    return got >= 12 && rep[0] == qid[0] && rep[1] == qid[1] && (rep[3] & 0x0FU) == 0;
}

struct MemberCreds {
    std::string name;
    std::string dns_addr;
    std::string web_url;
    std::string sync_token;
    std::string sync_key_hex;
    std::int64_t seq = 0;
};

struct StoredVipConfig {
    std::string vip;
    std::string iface;
    int primary_priority = 0;
    std::string primary_dns;
};

auto load_vip_config() -> StoredVipConfig {
    auto db = resources::auth_db<db::Read>();
    auto rows = db.query_as<std::string, std::string, int, std::string>(
        "SELECT vip, iface, primary_priority, primary_dns FROM vip_config WHERE id = 1");
    if (rows.empty()) {
        return {};
    }
    auto [v, i, pp, pd] = rows.front();
    return {.vip = std::move(v), .iface = std::move(i), .primary_priority = pp, .primary_dns = std::move(pd)};
}

auto detect_local_ip_for_vip(std::string_view vip_cidr) -> std::string {
    std::string vip_ip;
    std::uint8_t pref = 24;
    in_addr vip_addr{};
    const bool has_vip = blockhead::parse_vip_cidr(vip_cidr, vip_ip, pref) &&
                         ::inet_pton(AF_INET, vip_ip.c_str(), &vip_addr) == 1;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0 || list == nullptr) {
        return "127.0.0.1";
    }
    std::string exact;
    std::string fallback;
    for (ifaddrs* it = list; it != nullptr; it = it->ifa_next) {
        if (it->ifa_addr == nullptr || it->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        if ((it->ifa_flags & IFF_UP) == 0 || (it->ifa_flags & IFF_LOOPBACK) != 0) {
            continue;
        }
        const auto* addr = reinterpret_cast<const sockaddr_in*>(it->ifa_addr);
        char buf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &addr->sin_addr, buf, sizeof(buf)) == nullptr) {
            continue;
        }
        if (fallback.empty()) {
            fallback = buf;
        }
        if (has_vip && it->ifa_netmask != nullptr && it->ifa_netmask->sa_family == AF_INET) {
            const auto* mask = reinterpret_cast<const sockaddr_in*>(it->ifa_netmask);
            if ((addr->sin_addr.s_addr & mask->sin_addr.s_addr) == (vip_addr.s_addr & mask->sin_addr.s_addr)) {
                exact = buf;
                break;
            }
        }
    }
    ::freeifaddrs(list);
    if (!exact.empty()) {
        return exact;
    }
    return fallback.empty() ? std::string("127.0.0.1") : fallback;
}

auto effective_primary_dns(const blockhead::Config& cfg, const StoredVipConfig& vc) -> std::string {
    if (!vc.primary_dns.empty()) {
        return vc.primary_dns;
    }
    std::string host = cfg.listen;
    std::uint16_t port = parse_listen_port(cfg.listen);
    if (const auto colon = host.rfind(':'); colon != std::string::npos && host.find(':') == colon) {
        host.resize(colon);
    }
    if (!host.empty() && host != "0.0.0.0" && host != "::" && host != "[::]") {
        return std::format("{}:{}", host, port);
    }
    return std::format("{}:{}", detect_local_ip_for_vip(vc.vip), port);
}

void write_vip_conf_file(const blockhead::Config& cfg, std::string_view vip_cidr, std::string_view iface,
                         const std::vector<std::string>& higher_peers) {
    const std::string root = data_root(cfg);
    if (root.empty()) {
        return;
    }
    std::ostringstream out;
    out << "# Managed by Blockhead peer group\n";
    if (!vip_cidr.empty()) {
        out << "vip " << vip_cidr << '\n';
        if (!iface.empty()) {
            out << "vip-iface " << iface << '\n';
        }
        for (const auto& p : higher_peers) {
            if (!p.empty()) {
                out << "vip-peer " << p << '\n';
            }
        }
    }
    (void)write_atomic_file(root + "/vip.conf", out.str());
    (void)data::update_lists(cfg);
}

void apply_local_vip_conf(const blockhead::Config& cfg) {
    const auto vc = load_vip_config();
    if (vc.vip.empty()) {
        write_vip_conf_file(cfg, {}, {}, {});
        return;
    }
    const auto order = failover_order(cfg);
    std::vector<std::string> higher;
    for (const auto& m : order) {
        if (m.is_primary) {
            break;
        }
        higher.push_back(m.dns_addr);
    }
    write_vip_conf_file(cfg, vc.vip, vc.iface, higher);
}

[[nodiscard]] auto build_sync_snapshot_json(const blockhead::Config& cfg, std::int64_t seq,
                                            std::string_view target_peer) -> std::string {
    const std::string root = data_root(cfg);
    revet::json::Writer w;
    w.object().key("seq").value(seq).key("issued_at").value(now_s()).key("paused_until").value(data::paused_until(cfg));

    const auto vc = load_vip_config();
    w.key("vip").value(vc.vip).key("vip_iface").value(vc.iface);
    const auto order = failover_order(cfg);
    int target_rank = 0;
    std::vector<std::string> higher_peers;
    for (const auto& m : order) {
        if (!m.is_primary && m.name == target_peer) {
            target_rank = m.rank;
            break;
        }
        if (!m.dns_addr.empty()) {
            higher_peers.push_back(m.dns_addr);
        }
    }
    w.key("vip_rank").value(target_rank);
    w.key("vip_peers").array();
    if (!vc.vip.empty()) {
        for (const auto& hp : higher_peers) {
            w.value(hp);
        }
    }
    w.end();

    w.key("upstreams").array();
    for (const auto& u : data::upstream_entries()) {
        w.value(u);
    }
    w.end();

    w.key("rewrites").array();
    for (const auto& r : data::rewrite_entries()) {
        w.object().key("name").value(r.name).key("ip").value(r.ip).end();
    }
    w.end();

    w.key("forwards").array();
    for (const auto& f : data::forward_entries()) {
        w.object().key("suffix").value(f.suffix).key("upstream").value(f.upstream).end();
    }
    w.end();

    w.key("bypasses").array();
    for (const auto& b : data::bypass_entries()) {
        w.value(b);
    }
    w.end();

    w.key("lists").array();
    for (const auto& l : data::list_entries()) {
        if (!l.source.ends_with("/user-rules.txt")) {
            w.object().key("source").value(l.source).key("enabled").value(l.enabled).end();
        }
    }
    w.end();

    const std::string rules_txt =
        cfg.data_dir.empty() ? std::string{} : read_capped_file(cfg.data_dir + "/user-rules.txt", k_max_rules_bytes);
    const std::string labels_txt =
        cfg.data_dir.empty() ? std::string{} : read_capped_file(cfg.data_dir + "/clients.conf", k_max_labels_bytes);
    (void)root;
    w.key("user_rules").value(rules_txt).key("client_labels").value(labels_txt).end();
    return std::move(w).str();
}

[[nodiscard]] auto encrypt_signed_packet(std::string_view json_payload, std::string_view sign_sk_hex,
                                         std::string_view sync_key_hex, std::string& packet_out) -> bool {
    std::array<unsigned char, crypto_sign_SECRETKEYBYTES> sign_sk{};
    std::array<unsigned char, crypto_secretbox_KEYBYTES> sync_key{};
    if (!from_hex(sign_sk_hex, sign_sk) || !from_hex(sync_key_hex, sync_key)) {
        return false;
    }
    std::vector<unsigned char> plain(crypto_sign_BYTES + json_payload.size());
    crypto_sign_detached(plain.data(), nullptr, web::c_api::uchars(json_payload), json_payload.size(), sign_sk.data());
    std::memcpy(plain.data() + crypto_sign_BYTES, json_payload.data(), json_payload.size());

    packet_out.resize(crypto_secretbox_NONCEBYTES + plain.size() + crypto_secretbox_MACBYTES);
    auto* out_u = reinterpret_cast<unsigned char*>(packet_out.data());
    randombytes_buf(out_u, crypto_secretbox_NONCEBYTES);
    return crypto_secretbox_easy(out_u + crypto_secretbox_NONCEBYTES, plain.data(), plain.size(), out_u,
                                 sync_key.data()) == 0;
}

[[nodiscard]] auto push_member_sync(const blockhead::Config& cfg, const StoredIdentity& id, const MemberCreds& m)
    -> bool {
    const std::string json_payload = build_sync_snapshot_json(cfg, m.seq, m.name);
    std::string packet;
    if (!encrypt_signed_packet(json_payload, id.sign_sk_hex, m.sync_key_hex, packet)) {
        return false;
    }
    http::CurlClient client({.connect_timeout = std::chrono::seconds{3},
                             .total_timeout = std::chrono::seconds{8},
                             .max_response_bytes = 64UL * 1024UL});
    revet::json::Writer pw;
    pw.object().key("packet").value(to_hex({web::c_api::uchars(packet), packet.size()})).end();
    const auto resp = client.execute(
        "POST", m.web_url + "/api/peer/sync",
        {{"Authorization", "Bearer " + m.sync_token}, {"Content-Type", "application/json"}}, std::move(pw).str());
    const bool ok = resp.ok();
    const std::string detail = ok ? "encrypted sync ok" : ("http " + std::to_string(resp.status_code));
    auto db = resources::auth_db<db::Write>();
    db.exec("UPDATE peer_members SET last_sync = ?, sync_ok = ?, sync_detail = ? WHERE name = ?", now_s(), ok ? 1 : 0,
            detail, m.name);
    return ok;
}

} // namespace

void init_db() {
    web::crypto::init();
    auto db = resources::auth_db<db::Write>();
    db.exec("PRAGMA journal_mode=WAL");
    db.exec("PRAGMA synchronous=NORMAL");
    db.exec("PRAGMA foreign_keys=ON");
    db.exec("PRAGMA journal_size_limit=4194304");
    db.exec("PRAGMA auto_vacuum=INCREMENTAL");
    (void)::chmod("build/data/auth.db", 0600);

    web::auth::create_schema(db);
    web::auth::tokens::create_schema(db);
    web::auth::passkeys::create_schema(db);

    db.exec("CREATE TABLE IF NOT EXISTS local_passwords ("
            " user_id TEXT PRIMARY KEY REFERENCES auth_users(id) ON DELETE CASCADE,"
            " username TEXT NOT NULL UNIQUE,"
            " pass_hash TEXT NOT NULL,"
            " created_at BIGINT NOT NULL)");
    db.exec("CREATE TABLE IF NOT EXISTS instance_keys ("
            " id INTEGER PRIMARY KEY CHECK (id = 1),"
            " name TEXT NOT NULL,"
            " box_pk TEXT NOT NULL,"
            " box_sk TEXT NOT NULL,"
            " sign_pk TEXT NOT NULL,"
            " sign_sk TEXT NOT NULL,"
            " advertising_until BIGINT NOT NULL DEFAULT 0,"
            " primary_dns TEXT NOT NULL DEFAULT '',"
            " web_url TEXT NOT NULL DEFAULT '')");
    db.exec("CREATE TABLE IF NOT EXISTS primary_link ("
            " id INTEGER PRIMARY KEY CHECK (id = 1),"
            " primary_name TEXT NOT NULL,"
            " primary_sign_pk TEXT NOT NULL,"
            " primary_box_pk TEXT NOT NULL,"
            " token_hash TEXT NOT NULL,"
            " sync_key TEXT NOT NULL,"
            " last_seq BIGINT NOT NULL DEFAULT 0,"
            " last_sync BIGINT NOT NULL DEFAULT 0)");
    db.exec("CREATE TABLE IF NOT EXISTS peer_members ("
            " name TEXT PRIMARY KEY,"
            " dns_addr TEXT NOT NULL,"
            " web_url TEXT NOT NULL,"
            " peer_box_pk TEXT NOT NULL,"
            " sync_token TEXT NOT NULL,"
            " sync_key TEXT NOT NULL,"
            " next_seq BIGINT NOT NULL DEFAULT 1,"
            " last_sync BIGINT NOT NULL DEFAULT 0,"
            " sync_ok INTEGER NOT NULL DEFAULT 0,"
            " sync_detail TEXT NOT NULL DEFAULT '',"
            " revoked_at BIGINT NOT NULL DEFAULT 0,"
            " authorized_by TEXT NOT NULL DEFAULT '',"
            " created_at BIGINT NOT NULL,"
            " priority INTEGER NOT NULL DEFAULT 100)");
    db.exec("CREATE TABLE IF NOT EXISTS vip_config ("
            " id INTEGER PRIMARY KEY CHECK (id = 1),"
            " vip TEXT NOT NULL DEFAULT '',"
            " iface TEXT NOT NULL DEFAULT '',"
            " primary_priority INTEGER NOT NULL DEFAULT 0,"
            " primary_dns TEXT NOT NULL DEFAULT '')");
    try {
        db.exec("ALTER TABLE peer_members ADD COLUMN priority INTEGER NOT NULL DEFAULT 100");
    } catch (const std::exception&) {}
    try {
        db.exec("ALTER TABLE primary_link ADD COLUMN vip TEXT NOT NULL DEFAULT ''");
    } catch (const std::exception&) {}
    try {
        db.exec("ALTER TABLE primary_link ADD COLUMN vip_rank INTEGER NOT NULL DEFAULT 0");
    } catch (const std::exception&) {}
}

void ensure_passkey_rp(const web::Request& req) {
    static std::mutex mu;
    const std::scoped_lock lock(mu);
    auto& pk = web::auth::passkeys::config();
    pk.rp_name = "Blockhead";
    if (std::getenv("REVET_RP_ID") != nullptr && !pk.rp.rp_id.empty()) {
        return;
    }
    const std::string host_hdr = req.headers.get("host");
    if (host_hdr.empty()) {
        return;
    }
    std::string host = host_hdr;
    if (const auto colon = host.rfind(':'); colon != std::string::npos && host.front() != '[') {
        host.resize(colon);
    }
    const std::string proto = req.headers.get("x-forwarded-proto") == "https" ? "https" : "http";
    const std::string origin = req.headers.has("origin") ? req.headers.get("origin") : (proto + "://" + host_hdr);
    pk.rp.rp_id = host;
    if (std::ranges::find(pk.rp.origins, origin) == pk.rp.origins.end()) {
        pk.rp.origins.push_back(origin);
    }
}

auto proxy_auth_mode() -> bool {
    const char* v = std::getenv("BLOCKHEAD_AUTH");
    return v != nullptr && std::string_view(v) == "proxy";
}

auto proxy_login_url() -> std::string {
    const char* v = std::getenv("BLOCKHEAD_AUTH_LOGIN_URL");
    return (v != nullptr && *v != '\0') ? std::string(v) : "/login";
}

auto proxy_logout_url() -> std::string {
    const char* v = std::getenv("BLOCKHEAD_AUTH_LOGOUT_URL");
    return (v != nullptr && *v != '\0') ? std::string(v) : "/logout";
}

auto proxy_signin_script() -> std::string {
    const char* v = std::getenv("BLOCKHEAD_AUTH_SCRIPT");
    return (v != nullptr && *v != '\0') ? std::string(v) : std::string{};
}

auto has_local_owner() -> bool {
    auto db = resources::auth_db<db::Read>();
    return db.scalar<long long>("SELECT COUNT(*) FROM auth_users").value_or(0) > 0;
}

auto current_user_id(const web::Request& req) -> std::optional<std::string> {
    const auto sess = web::states::get_Session_from_cookies(req.cookies);
    if (!sess.user_id.empty()) {
        auto db = resources::auth_db<db::Read>();
        if (web::auth::user_exists(db, sess.user_id)) {
            return sess.user_id;
        }
    }
    if ((req.peer_ip == "127.0.0.1" || req.peer_ip == "::1") && req.headers.has("remote-user")) {
        const std::string ru = std::string(trim(req.headers.get("remote-user")));
        if (!ru.empty() && ru.size() <= 64) {
            auto db = resources::auth_db<db::Write>();
            return web::auth::find_or_create_user(db, "proxy", ru);
        }
    }
    return std::nullopt;
}

auto user_has_passkey(std::string_view user_id) -> bool {
    auto db = resources::auth_db<db::Read>();
    return db.scalar<long long>("SELECT COUNT(*) FROM auth_identities WHERE user_id = ? AND provider = 'passkey'",
                                std::string(user_id))
               .value_or(0) > 0;
}

auto user_has_password(std::string_view user_id) -> bool {
    auto db = resources::auth_db<db::Read>();
    return db.scalar<long long>("SELECT COUNT(*) FROM local_passwords WHERE user_id = ?", std::string(user_id))
               .value_or(0) > 0;
}

auto create_local_owner(std::string_view username, std::string_view password) -> std::optional<std::string> {
    const std::string_view u = trim(username);
    if (u.empty() || u.size() > 64 || password.size() < 8 || password.size() > 256) {
        return std::nullopt;
    }
    for (const char c : u) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.')) {
            return std::nullopt;
        }
    }
    web::crypto::init();
    std::array<char, crypto_pwhash_STRBYTES> hashed{};
    if (crypto_pwhash_str(hashed.data(), password.data(), password.size(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return std::nullopt;
    }
    auto db = resources::auth_db<db::Write>();
    db::sqlite::Transaction tx(db);
    if (db.scalar<long long>("SELECT COUNT(*) FROM auth_users").value_or(0) > 0) {
        return std::nullopt; // local owner already exists
    }
    const std::string uid = web::crypto::random_hex(16);
    const std::int64_t t = now_s();
    db.exec("INSERT INTO auth_users (id, created_at) VALUES (?, ?)", uid, t);
    db.exec("INSERT INTO auth_identities (user_id, provider, subject, created_at) VALUES (?, 'local', ?, ?)", uid,
            std::string(u), t);
    db.exec("INSERT INTO local_passwords (user_id, username, pass_hash, created_at) VALUES (?, ?, ?, ?)", uid,
            std::string(u), std::string(hashed.data()), t);
    tx.commit();
    return uid;
}

auto verify_local_login(std::string_view username, std::string_view password) -> std::optional<std::string> {
    const std::string_view u = trim(username);
    if (u.empty() || password.empty() || password.size() > 256) {
        return std::nullopt;
    }
    std::string uid;
    std::string hash;
    {
        auto db = resources::auth_db<db::Read>();
        auto rows = db.query_as<std::string, std::string>(
            "SELECT user_id, pass_hash FROM local_passwords WHERE username = ?", std::string(u));
        if (rows.empty()) {
            return std::nullopt;
        }
        std::tie(uid, hash) = rows.front();
    }
    if (crypto_pwhash_str_verify(hash.c_str(), password.data(), password.size()) != 0) {
        return std::nullopt;
    }
    return uid;
}

auto verify_user_password(std::string_view user_id, std::string_view password) -> bool {
    if (user_id.empty() || password.empty() || password.size() > 256) {
        return false;
    }
    std::optional<std::string> hash;
    {
        auto db = resources::auth_db<db::Read>();
        hash = db.scalar<std::string>("SELECT pass_hash FROM local_passwords WHERE user_id = ?", std::string(user_id));
    }
    return hash.has_value() && crypto_pwhash_str_verify(hash->c_str(), password.data(), password.size()) == 0;
}

auto set_user_password(std::string_view user_id, std::string_view username, std::string_view password) -> bool {
    const std::string_view u = trim(username);
    if (user_id.empty() || u.empty() || u.size() > 64 || password.size() < 8 || password.size() > 256) {
        return false;
    }
    web::crypto::init();
    std::array<char, crypto_pwhash_STRBYTES> hashed{};
    if (crypto_pwhash_str(hashed.data(), password.data(), password.size(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        return false;
    }
    auto db = resources::auth_db<db::Write>();
    db::sqlite::Transaction tx(db);
    if (!web::auth::user_exists(db, user_id)) {
        return false;
    }
    const std::int64_t t = now_s();
    db.exec("INSERT INTO local_passwords (user_id, username, pass_hash, created_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET username = excluded.username, pass_hash = excluded.pass_hash",
            std::string(user_id), std::string(u), std::string(hashed.data()), t);
    tx.commit();
    return true;
}

auto instance_info(std::string_view preferred_name) -> InstanceInfo {
    const auto id = load_or_create_identity(preferred_name);
    const std::int64_t active_until = id.advertising_until > now_s() ? id.advertising_until : 0;
    return {.name = id.name,
            .box_pk_hex = id.box_pk_hex,
            .fingerprint = key_fingerprint(id.box_pk_hex),
            .advertising_until = active_until,
            .primary_dns = id.primary_dns};
}

auto current_primary_link() -> std::optional<PrimaryLink> {
    auto db = resources::auth_db<db::Read>();
    auto rows = db.query_as<std::string, std::string, std::int64_t, std::int64_t, std::string, int>(
        "SELECT primary_name, primary_box_pk, last_seq, last_sync, vip, vip_rank FROM primary_link WHERE id = 1");
    if (rows.empty()) {
        return std::nullopt;
    }
    const auto& [pname, pbpk, seq, lsync, vip, vrank] = rows.front();
    return PrimaryLink{.primary_name = pname,
                       .primary_fingerprint = key_fingerprint(pbpk),
                       .last_seq = seq,
                       .last_sync = lsync,
                       .vip = vip,
                       .vip_rank = vrank};
}

auto failover_order(const blockhead::Config& cfg) -> std::vector<FailoverMember> {
    const auto self = load_or_create_identity();
    const auto vc = load_vip_config();
    struct Entry {
        std::string name;
        std::string key;
        std::string dns_addr;
        bool is_primary = false;
        int priority = 0;
        std::int64_t created_at = 0;
    };
    std::vector<Entry> items;
    items.push_back({.name = self.name,
                     .key = "__primary__",
                     .dns_addr = effective_primary_dns(cfg, vc),
                     .is_primary = true,
                     .priority = vc.primary_priority,
                     .created_at = 0});
    {
        auto db = resources::auth_db<db::Read>();
        for (auto&& [n, da, prio, cat] : db.query_as<std::string, std::string, int, std::int64_t>(
                 "SELECT name, dns_addr, priority, created_at FROM peer_members WHERE revoked_at = 0")) {
            items.push_back({.name = std::move(n),
                             .key = {},
                             .dns_addr = std::move(da),
                             .is_primary = false,
                             .priority = prio,
                             .created_at = cat});
            items.back().key = items.back().name;
        }
    }
    std::ranges::stable_sort(items, [](const Entry& a, const Entry& b) {
        if (a.priority != b.priority) {
            return a.priority < b.priority;
        }
        if (a.is_primary != b.is_primary) {
            return a.is_primary;
        }
        return a.created_at < b.created_at;
    });
    std::vector<FailoverMember> out;
    out.reserve(items.size());
    int rank = 1;
    for (auto& it : items) {
        out.push_back({.name = std::move(it.name),
                       .key = std::move(it.key),
                       .dns_addr = std::move(it.dns_addr),
                       .is_primary = it.is_primary,
                       .rank = rank++});
    }
    return out;
}

auto vip_state(const blockhead::Config& cfg) -> VipState {
    VipState st;
    if (const auto link = current_primary_link(); link.has_value()) {
        st.vip = link->vip;
        st.self_rank = link->vip_rank > 0 ? link->vip_rank : 2;
    } else {
        const auto vc = load_vip_config();
        st.vip = vc.vip;
        st.iface = vc.iface;
        st.primary_dns = vc.primary_dns;
        for (const auto& m : failover_order(cfg)) {
            if (m.is_primary) {
                st.self_rank = m.rank;
                break;
            }
        }
    }
    const std::string root = data_root(cfg);
    if (!root.empty()) {
        std::ifstream in(root + "/vip.state");
        std::string line;
        while (std::getline(in, line)) {
            const auto eq = line.find('=');
            if (eq == std::string::npos) {
                continue;
            }
            const std::string_view k = std::string_view(line).substr(0, eq);
            const std::string_view v = trim(std::string_view(line).substr(eq + 1));
            if (k == "held") {
                st.held = (v == "1");
            } else if (k == "iface") {
                st.active_iface = std::string(v);
            } else if (k == "since") {
                (void)std::from_chars(v.data(), v.data() + v.size(), st.since);
            } else if (k == "err") {
                st.err = std::string(v);
            } else if (k == "vip" && st.vip.empty() && !v.empty()) {
                st.vip = std::string(v);
            }
        }
    }
    return st;
}

auto save_vip_config(const blockhead::Config& cfg, std::string_view vip_cidr, std::string_view iface,
                     std::string_view primary_dns, std::string& error_out) -> bool {
    const std::string_view clean_vip = trim(vip_cidr);
    const std::string_view clean_iface = trim(iface);
    const std::string_view clean_pdns = trim(primary_dns);
    std::string norm_vip;
    if (!clean_vip.empty()) {
        std::string ip;
        std::uint8_t pref = 24;
        if (!blockhead::parse_vip_cidr(clean_vip, ip, pref)) {
            error_out = "VIP must be IPv4[/PREFIX] or IPv6[/PREFIX] (e.g. 192.168.1.53/24).";
            return false;
        }
        norm_vip = std::format("{}/{}", ip, pref);
    }
    if (!clean_iface.empty() && !blockhead::valid_iface_name(clean_iface)) {
        error_out = "Invalid interface name.";
        return false;
    }
    if (!clean_pdns.empty() && !blockhead::valid_vip_peer(clean_pdns)) {
        error_out = "Primary DNS must be IPv4 or IPv4:PORT.";
        return false;
    }
    {
        auto db = resources::auth_db<db::Write>();
        db.exec("INSERT INTO vip_config (id, vip, iface, primary_priority, primary_dns) VALUES (1, ?, ?, 0, ?) "
                "ON CONFLICT(id) DO UPDATE SET vip = excluded.vip, iface = excluded.iface, "
                "primary_dns = excluded.primary_dns",
                norm_vip, std::string(clean_iface), std::string(clean_pdns));
    }
    apply_local_vip_conf(cfg);
    notify_config_changed(cfg);
    return true;
}

auto disable_vip(const blockhead::Config& cfg) -> bool {
    {
        auto db = resources::auth_db<db::Write>();
        db.exec("INSERT INTO vip_config (id, vip, iface, primary_priority, primary_dns) VALUES (1, '', '', 0, '') "
                "ON CONFLICT(id) DO UPDATE SET vip = ''");
    }
    apply_local_vip_conf(cfg);
    notify_config_changed(cfg);
    return true;
}

auto move_failover_priority(const blockhead::Config& cfg, std::string_view key, int delta) -> bool {
    if (delta != -1 && delta != 1) {
        return false;
    }
    auto order = failover_order(cfg);
    const auto it = std::ranges::find(order, key, &FailoverMember::key);
    if (it == order.end()) {
        return false;
    }
    const std::size_t idx = static_cast<std::size_t>(it - order.begin());
    const long target = static_cast<long>(idx) + delta;
    if (target < 0 || static_cast<std::size_t>(target) >= order.size()) {
        return false;
    }
    std::swap(order[idx], order[static_cast<std::size_t>(target)]);
    {
        auto db = resources::auth_db<db::Write>();
        db::sqlite::Transaction tx(db);
        int prio = 0;
        for (const auto& m : order) {
            if (m.is_primary) {
                db.exec("INSERT INTO vip_config (id, vip, iface, primary_priority, primary_dns) VALUES (1, '', '', ?, '') "
                        "ON CONFLICT(id) DO UPDATE SET primary_priority = excluded.primary_priority",
                        prio);
            } else {
                db.exec("UPDATE peer_members SET priority = ? WHERE name = ? AND revoked_at = 0", prio, m.name);
            }
            prio += 10;
        }
        tx.commit();
    }
    apply_local_vip_conf(cfg);
    notify_config_changed(cfg);
    return true;
}

auto start_advertising(const blockhead::Config& cfg, const web::Request& req, std::string_view custom_name,
                       std::string_view primary_dns, std::string_view web_url_override) -> bool {
    const auto id = load_or_create_identity(custom_name);
    std::vector<std::string> targets;
    if (!trim(primary_dns).empty()) {
        targets.emplace_back(trim(primary_dns));
    } else {
        targets = system_nameservers();
    }
    std::string scheme;
    std::uint16_t web_port = 0;
    parse_web_endpoint(req, web_url_override, scheme, web_port);
    const std::string stored_web = std::format("{}://:{}", scheme, web_port);
    const std::uint16_t dns_port = parse_listen_port(cfg.listen);

    std::string winner = targets.front();
    bool ok = false;
    for (const auto& t : targets) {
        if (send_join_dns_beacon(t, id.name, dns_port, web_port, scheme, id.box_pk_hex)) {
            winner = t;
            ok = true;
            break;
        }
    }
    const std::int64_t until = now_s() + k_adv_window_s;
    {
        auto db = resources::auth_db<db::Write>();
        db.exec("UPDATE instance_keys SET advertising_until = ?, primary_dns = ?, web_url = ? WHERE id = 1", until,
                winner, stored_web);
    }
    return ok;
}

void refresh_advertising_beacon(const blockhead::Config& cfg, const web::Request& req) {
    const auto id = load_or_create_identity();
    if (id.advertising_until <= now_s() || id.primary_dns.empty()) {
        return;
    }
    std::string scheme;
    std::uint16_t web_port = 0;
    parse_web_endpoint(req, id.web_url, scheme, web_port);
    (void)send_join_dns_beacon(id.primary_dns, id.name, parse_listen_port(cfg.listen), web_port, scheme, id.box_pk_hex);
}

void stop_advertising() {
    auto db = resources::auth_db<db::Write>();
    db.exec("UPDATE instance_keys SET advertising_until = 0 WHERE id = 1");
}

void leave_peer_group() {
    auto db = resources::auth_db<db::Write>();
    db.exec("DELETE FROM primary_link WHERE id = 1");
    write_vip_conf_file(data::config(), {}, {}, {});
}

auto discovered_peers(const blockhead::Config& cfg) -> std::vector<DiscoveredPeer> {
    std::vector<DiscoveredPeer> out;
    const std::string root = data_root(cfg);
    if (root.empty()) {
        return out;
    }
    std::vector<std::string> known_pks;
    std::string own_pk;
    {
        auto db = resources::auth_db<db::Read>();
        for (const auto& [pk] : db.query_as<std::string>("SELECT peer_box_pk FROM peer_members WHERE revoked_at = 0")) {
            known_pks.push_back(pk);
        }
        own_pk = db.scalar<std::string>("SELECT box_pk FROM instance_keys WHERE id = 1").value_or("");
    }
    std::ifstream in(root + "/peers-discovered.tsv");
    std::string line;
    const std::int64_t now = now_s();
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        DiscoveredPeer d;
        if (!(iss >> d.name >> d.dns_addr >> d.web_url >> d.box_pk_hex >> d.seen)) {
            continue;
        }
        if (d.box_pk_hex.size() != 64 || now - d.seen > k_adv_window_s || d.box_pk_hex == own_pk ||
            std::ranges::find(known_pks, d.box_pk_hex) != known_pks.end()) {
            continue;
        }
        d.fingerprint = key_fingerprint(d.box_pk_hex);
        out.push_back(std::move(d));
    }
    return out;
}

auto dismiss_discovered(const blockhead::Config& cfg, std::string_view box_pk_hex) -> bool {
    const std::string root = data_root(cfg);
    if (root.empty()) {
        return false;
    }
    const std::string path = root + "/peers-discovered.tsv";
    std::ifstream in(path);
    if (!in) {
        return false;
    }
    std::ostringstream kept;
    std::string line;
    bool removed = false;
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string n, da, wu, pk;
        if ((iss >> n >> da >> wu >> pk) && pk == box_pk_hex) {
            removed = true;
            continue;
        }
        kept << line << '\n';
    }
    return removed && write_atomic_file(path, kept.str());
}

auto adopted_peers() -> std::vector<AdoptedPeer> {
    struct Row {
        std::string name;
        std::string dns_addr;
        std::string web_url;
        std::string pk_hex;
        int priority = 100;
        std::int64_t last_sync = 0;
        int sync_ok = 0;
        std::string sync_detail;
    };
    std::vector<Row> rows;
    {
        auto db = resources::auth_db<db::Read>();
        for (auto&& [n, da, wu, pk, prio, ls, ok, det] :
             db.query_as<std::string, std::string, std::string, std::string, int, std::int64_t, int, std::string>(
                 "SELECT name, dns_addr, web_url, peer_box_pk, priority, last_sync, sync_ok, sync_detail "
                 "FROM peer_members WHERE revoked_at = 0 ORDER BY priority ASC, created_at ASC")) {
            rows.push_back({.name = std::move(n),
                            .dns_addr = std::move(da),
                            .web_url = std::move(wu),
                            .pk_hex = std::move(pk),
                            .priority = prio,
                            .last_sync = ls,
                            .sync_ok = ok,
                            .sync_detail = std::move(det)});
        }
    }
    const auto order = failover_order(data::config());
    std::vector<AdoptedPeer> out;
    out.reserve(rows.size());
    for (auto& r : rows) {
        double rtt = 0;
        const bool up = probe_peer_dns(r.dns_addr, rtt);
        int rank = 0;
        for (const auto& m : order) {
            if (!m.is_primary && m.name == r.name) {
                rank = m.rank;
                break;
            }
        }
        out.push_back({.name = std::move(r.name),
                       .dns_addr = std::move(r.dns_addr),
                       .web_url = std::move(r.web_url),
                       .fingerprint = key_fingerprint(r.pk_hex),
                       .priority = r.priority,
                       .rank = rank,
                       .up = up,
                       .rtt_ms = rtt,
                       .last_sync = r.last_sync,
                       .sync_ok = r.sync_ok != 0,
                       .sync_detail = std::move(r.sync_detail)});
    }
    return out;
}

auto adopt_discovered_peer(const blockhead::Config& cfg, std::string_view authorizer_user_id,
                           std::string_view box_pk_hex, std::string& error_out) -> bool {
    if (authorizer_user_id.empty()) {
        error_out = "authorization required";
        return false;
    }
    const auto candidates = discovered_peers(cfg);
    const auto it = std::ranges::find(candidates, box_pk_hex, &DiscoveredPeer::box_pk_hex);
    if (it == candidates.end()) {
        error_out = "advertisement expired or not found";
        return false;
    }
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> peer_pk{};
    if (!from_hex(it->box_pk_hex, peer_pk)) {
        error_out = "invalid peer public key";
        return false;
    }

    const auto primary = load_or_create_identity();
    std::array<unsigned char, crypto_secretbox_KEYBYTES> sync_key{};
    randombytes_buf(sync_key.data(), sync_key.size());
    const std::string sync_key_hex = to_hex(sync_key);
    const std::string sync_token = web::crypto::random_hex(32);

    revet::json::Writer jw;
    jw.object()
        .key("primary_name")
        .value(primary.name)
        .key("primary_sign_pk")
        .value(primary.sign_pk_hex)
        .key("primary_box_pk")
        .value(primary.box_pk_hex)
        .key("sync_token")
        .value(sync_token)
        .key("sync_key")
        .value(sync_key_hex)
        .key("issued_at")
        .value(now_s())
        .end();
    const std::string inner_json = std::move(jw).str();

    std::array<unsigned char, crypto_sign_SECRETKEYBYTES> sign_sk{};
    if (!from_hex(primary.sign_sk_hex, sign_sk)) {
        error_out = "primary key error";
        return false;
    }
    std::vector<unsigned char> signed_msg(crypto_sign_BYTES + inner_json.size());
    crypto_sign_detached(signed_msg.data(), nullptr, web::c_api::uchars(inner_json), inner_json.size(), sign_sk.data());
    std::memcpy(signed_msg.data() + crypto_sign_BYTES, inner_json.data(), inner_json.size());

    std::vector<unsigned char> sealed(signed_msg.size() + crypto_box_SEALBYTES);
    if (crypto_box_seal(sealed.data(), signed_msg.data(), signed_msg.size(), peer_pk.data()) != 0) {
        error_out = "key seal failed";
        return false;
    }

    revet::json::Writer req_w;
    req_w.object().key("sealed").value(to_hex(sealed)).end();
    http::CurlClient client({.connect_timeout = std::chrono::seconds{3},
                             .total_timeout = std::chrono::seconds{8},
                             .max_response_bytes = 64UL * 1024UL});
    const auto resp = client.execute("POST", it->web_url + "/api/peer/adopt", {{"Content-Type", "application/json"}},
                                     std::move(req_w).str());
    if (!resp.ok()) {
        error_out = "peer unreachable at " + it->web_url + " (http " + std::to_string(resp.status_code) + ")";
        return false;
    }

    const std::int64_t t = now_s();
    {
        auto db = resources::auth_db<db::Write>();
        db::sqlite::Transaction tx(db);
        const int next_prio = static_cast<int>(
            db.scalar<long long>("SELECT COALESCE(MAX(priority), 0) + 10 FROM peer_members WHERE revoked_at = 0")
                .value_or(10));
        db.exec("INSERT INTO peer_members (name, dns_addr, web_url, peer_box_pk, sync_token, sync_key, next_seq, "
                "last_sync, sync_ok, sync_detail, revoked_at, authorized_by, created_at, priority) "
                "VALUES (?, ?, ?, ?, ?, ?, 2, ?, 0, 'adopted', 0, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET dns_addr = excluded.dns_addr, web_url = excluded.web_url, "
                "peer_box_pk = excluded.peer_box_pk, sync_token = excluded.sync_token, sync_key = excluded.sync_key, "
                "next_seq = 2, revoked_at = 0, authorized_by = excluded.authorized_by",
                it->name, it->dns_addr, it->web_url, it->box_pk_hex, sync_token, sync_key_hex, t,
                std::string(authorizer_user_id), t, next_prio);
        tx.commit();
    }
    (void)dismiss_discovered(cfg, it->box_pk_hex);
    apply_local_vip_conf(cfg);
    (void)push_member_sync(cfg, primary,
                           {.name = it->name,
                            .dns_addr = it->dns_addr,
                            .web_url = it->web_url,
                            .sync_token = sync_token,
                            .sync_key_hex = sync_key_hex,
                            .seq = 1});
    return true;
}

auto revoke_adopted_peer(std::string_view name) -> bool {
    std::optional<MemberCreds> target;
    {
        auto db = resources::auth_db<db::Write>();
        db::sqlite::Transaction tx(db);
        auto rows = db.query_as<std::string, std::string, std::string, std::string, std::int64_t>(
            "SELECT dns_addr, web_url, sync_token, sync_key, next_seq FROM peer_members "
            "WHERE name = ? AND revoked_at = 0",
            std::string(name));
        if (rows.empty()) {
            return false;
        }
        auto [da, wu, tok, sk, seq] = rows.front();
        target = MemberCreds{.name = std::string(name),
                             .dns_addr = std::move(da),
                             .web_url = std::move(wu),
                             .sync_token = std::move(tok),
                             .sync_key_hex = std::move(sk),
                             .seq = seq};
        db.exec("UPDATE peer_members SET revoked_at = ?, sync_token = '', sync_key = '', sync_detail = 'revoked' "
                "WHERE name = ?",
                now_s(), std::string(name));
        tx.commit();
    }

    const auto primary = load_or_create_identity();
    revet::json::Writer w;
    w.object().key("seq").value(target->seq).key("op").value("revoke").end();
    std::string packet;
    if (encrypt_signed_packet(std::move(w).str(), primary.sign_sk_hex, target->sync_key_hex, packet)) {
        http::CurlClient client({.connect_timeout = std::chrono::seconds{2},
                                 .total_timeout = std::chrono::seconds{3},
                                 .max_response_bytes = 16UL * 1024UL});
        revet::json::Writer pw;
        pw.object().key("packet").value(to_hex({web::c_api::uchars(packet), packet.size()})).end();
        (void)client.execute("POST", target->web_url + "/api/peer/revoke",
                             {{"Authorization", "Bearer " + target->sync_token}, {"Content-Type", "application/json"}},
                             std::move(pw).str());
    }
    const auto cfg = data::config();
    apply_local_vip_conf(cfg);
    notify_config_changed(cfg);
    return true;
}

auto sync_all_adopted_peers(const blockhead::Config& cfg) -> bool {
    std::vector<MemberCreds> active;
    {
        auto db = resources::auth_db<db::Write>();
        db::sqlite::Transaction tx(db);
        auto rows = db.query_as<std::string, std::string, std::string, std::string, std::string, std::int64_t>(
            "SELECT name, dns_addr, web_url, sync_token, sync_key, next_seq "
            "FROM peer_members WHERE revoked_at = 0");
        for (auto& [n, da, wu, tok, sk, seq] : rows) {
            db.exec("UPDATE peer_members SET next_seq = ? WHERE name = ?", seq + 1, n);
            active.push_back({.name = std::move(n),
                              .dns_addr = std::move(da),
                              .web_url = std::move(wu),
                              .sync_token = std::move(tok),
                              .sync_key_hex = std::move(sk),
                              .seq = seq});
        }
        tx.commit();
    }
    const auto primary = load_or_create_identity();
    bool all_ok = true;
    for (const auto& m : active) {
        if (!push_member_sync(cfg, primary, m)) {
            all_ok = false;
        }
    }
    return all_ok;
}

void notify_config_changed(const blockhead::Config& cfg) {
    bool has_members = false;
    {
        auto db = resources::auth_db<db::Read>();
        has_members = db.scalar<long long>("SELECT COUNT(*) FROM peer_members WHERE revoked_at = 0").value_or(0) > 0;
    }
    if (has_members) {
        (void)sync_all_adopted_peers(cfg);
    }
}

auto receive_adoption(std::string_view raw_body) -> web::Response {
    if (raw_body.empty() || raw_body.size() > k_max_adopt_bytes) {
        return web::api::error(web::status::bad_request, "invalid_payload_size");
    }
    const auto self = load_or_create_identity();
    if (self.advertising_until <= now_s()) {
        return web::api::error(web::status::forbidden, "not_advertising");
    }
    std::string sealed_hex;
    try {
        revet::json::Document doc{std::string(raw_body)};
        sealed_hex = doc.root().get("sealed", "");
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_json");
    }
    std::vector<unsigned char> sealed;
    std::array<unsigned char, crypto_box_PUBLICKEYBYTES> box_pk{};
    std::array<unsigned char, crypto_box_SECRETKEYBYTES> box_sk{};
    if (!from_hex_vec(sealed_hex, sealed) || sealed.size() <= crypto_box_SEALBYTES + crypto_sign_BYTES ||
        !from_hex(self.box_pk_hex, box_pk) || !from_hex(self.box_sk_hex, box_sk)) {
        return web::api::error(web::status::bad_request, "bad_sealed_box");
    }

    std::vector<unsigned char> opened(sealed.size() - crypto_box_SEALBYTES);
    if (crypto_box_seal_open(opened.data(), sealed.data(), sealed.size(), box_pk.data(), box_sk.data()) != 0) {
        return web::api::error(web::status::unauthorized, "unseal_failed");
    }
    const std::string_view inner_json(reinterpret_cast<const char*>(opened.data() + crypto_sign_BYTES),
                                      opened.size() - crypto_sign_BYTES);
    std::string primary_name, primary_sign_pk_hex, primary_box_pk_hex, sync_token, sync_key_hex;
    std::int64_t issued_at = 0;
    try {
        revet::json::Document doc{std::string(inner_json)};
        auto root = doc.root();
        primary_name = root.get("primary_name", "");
        primary_sign_pk_hex = root.get("primary_sign_pk", "");
        primary_box_pk_hex = root.get("primary_box_pk", "");
        sync_token = root.get("sync_token", "");
        sync_key_hex = root.get("sync_key", "");
        issued_at = root.get<std::int64_t>("issued_at", 0);
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_inner_json");
    }

    std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> primary_sign_pk{};
    std::array<unsigned char, crypto_secretbox_KEYBYTES> sk_check{};
    if (primary_name.empty() || sync_token.size() < 32 || !from_hex(primary_sign_pk_hex, primary_sign_pk) ||
        primary_box_pk_hex.size() != 64 || !from_hex(sync_key_hex, sk_check)) {
        return web::api::error(web::status::bad_request, "invalid_credentials");
    }
    const std::int64_t skew = std::abs(now_s() - issued_at);
    if (skew > 300 || crypto_sign_verify_detached(opened.data(), web::c_api::uchars(inner_json), inner_json.size(),
                                                  primary_sign_pk.data()) != 0) {
        return web::api::error(web::status::unauthorized, "signature_invalid");
    }

    const std::string tok_hash = blake2b_hex(sync_token);
    {
        auto db = resources::auth_db<db::Write>();
        db::sqlite::Transaction tx(db);
        db.exec("INSERT INTO primary_link (id, primary_name, primary_sign_pk, primary_box_pk, token_hash, sync_key, "
                "last_seq, last_sync) VALUES (1, ?, ?, ?, ?, ?, 0, ?) "
                "ON CONFLICT(id) DO UPDATE SET primary_name = excluded.primary_name, "
                "primary_sign_pk = excluded.primary_sign_pk, primary_box_pk = excluded.primary_box_pk, "
                "token_hash = excluded.token_hash, sync_key = excluded.sync_key, last_seq = 0, "
                "last_sync = excluded.last_sync",
                primary_name, primary_sign_pk_hex, primary_box_pk_hex, tok_hash, sync_key_hex, now_s());
        db.exec("UPDATE instance_keys SET advertising_until = 0 WHERE id = 1");
        tx.commit();
    }
    return web::Response{.body = R"({"ok":true})", .content_type = "application/json"};
}

auto receive_encrypted_sync(const blockhead::Config& cfg, const web::Request& req, bool is_revoke) -> web::Response {
    if (req.raw_body.empty() || req.raw_body.size() > (k_max_sync_bytes * 2) + 64) {
        return web::api::error(web::status::bad_request, "invalid_packet_size");
    }
    const std::string auth = req.headers.get("authorization");
    if (!auth.starts_with("Bearer ")) {
        return web::api::error(web::status::unauthorized, "missing_bearer");
    }
    const std::string_view token = trim(std::string_view(auth).substr(7));

    std::string packet_hex;
    try {
        revet::json::Document pdoc{std::string(req.raw_body)};
        packet_hex = pdoc.root().get("packet", "");
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_envelope_json");
    }
    std::vector<unsigned char> raw_vec;
    if (!from_hex_vec(packet_hex, raw_vec) ||
        raw_vec.size() <= crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + crypto_sign_BYTES) {
        return web::api::error(web::status::bad_request, "invalid_packet_hex");
    }

    std::string primary_sign_pk_hex;
    std::string token_hash;
    std::string sync_key_hex;
    std::int64_t last_seq = 0;
    {
        auto db = resources::auth_db<db::Read>();
        auto rows = db.query_as<std::string, std::string, std::string, std::int64_t>(
            "SELECT primary_sign_pk, token_hash, sync_key, last_seq FROM primary_link WHERE id = 1");
        if (rows.empty()) {
            return web::api::error(web::status::forbidden, "not_adopted");
        }
        std::tie(primary_sign_pk_hex, token_hash, sync_key_hex, last_seq) = rows.front();
    }

    if (!web::crypto::secure_eq(blake2b_hex(token), token_hash)) {
        return web::api::error(web::status::unauthorized, "invalid_token");
    }
    std::array<unsigned char, crypto_secretbox_KEYBYTES> sync_key{};
    std::array<unsigned char, crypto_sign_PUBLICKEYBYTES> sign_pk{};
    if (!from_hex(sync_key_hex, sync_key) || !from_hex(primary_sign_pk_hex, sign_pk)) {
        return web::api::error(web::status::internal_error, "stored_key_invalid");
    }

    const unsigned char* nonce = raw_vec.data();
    const unsigned char* cipher = raw_vec.data() + crypto_secretbox_NONCEBYTES;
    const std::size_t cipher_len = raw_vec.size() - crypto_secretbox_NONCEBYTES;
    std::vector<unsigned char> plain(cipher_len - crypto_secretbox_MACBYTES);
    if (crypto_secretbox_open_easy(plain.data(), cipher, cipher_len, nonce, sync_key.data()) != 0) {
        return web::api::error(web::status::unauthorized, "decrypt_failed");
    }

    const std::string_view json_sv(reinterpret_cast<const char*>(plain.data() + crypto_sign_BYTES),
                                   plain.size() - crypto_sign_BYTES);
    if (crypto_sign_verify_detached(plain.data(), web::c_api::uchars(json_sv), json_sv.size(), sign_pk.data()) != 0) {
        return web::api::error(web::status::unauthorized, "signature_invalid");
    }

    try {
        revet::json::Document doc{std::string(json_sv)};
        auto root = doc.root();
        const auto seq = root.get<std::int64_t>("seq", 0);
        if (seq <= last_seq) {
            return web::api::error(web::status::conflict, "replay_rejected");
        }
        if (is_revoke) {
            leave_peer_group();
            return web::Response{.body = R"({"ok":true})", .content_type = "application/json"};
        }
        const auto paused = root.get<std::int64_t>("paused_until", 0);

        const std::string conf_path = data::config_path();
        std::ostringstream conf_out;
        conf_out << "# Encrypted sync from primary (seq " << seq << ")\n";
        if (std::ifstream cin(conf_path); cin) {
            std::string line;
            while (std::getline(cin, line)) {
                const std::string_view t = trim(line);
                if (t.starts_with("listen ") || t.starts_with("data ") || t.starts_with("log ") ||
                    t.starts_with("pid ") || t.starts_with("threads ") || t.starts_with("cache-mb ") ||
                    t.starts_with("log-mb ") || t.starts_with("refresh-hours ")) {
                    conf_out << t << '\n';
                }
            }
        }
        for (const std::string& v : root.get<std::vector<std::string>>("upstreams")) {
            if (!v.empty() && v.find_first_of("\r\n") == std::string::npos) {
                conf_out << "upstream " << v << '\n';
            }
        }
        if (revet::json::Value arr; root.try_at("rewrites", arr)) {
            for (auto& r : static_cast<std::vector<revet::json::Value>>(arr)) {
                const std::string n = r.get("name", "");
                const std::string ip = r.get("ip", "");
                if (!n.empty() && !ip.empty() && n.find_first_of(" \t\r\n") == std::string::npos &&
                    ip.find_first_of(" \t\r\n") == std::string::npos) {
                    conf_out << "rewrite " << n << '=' << ip << '\n';
                }
            }
        }
        if (revet::json::Value arr; root.try_at("forwards", arr)) {
            for (auto& f : static_cast<std::vector<revet::json::Value>>(arr)) {
                const std::string s = f.get("suffix", "");
                const std::string u = f.get("upstream", "");
                if (!s.empty() && !u.empty() && s.find_first_of(" \t\r\n") == std::string::npos &&
                    u.find_first_of(" \t\r\n") == std::string::npos) {
                    conf_out << "forward " << s << '=' << u << '\n';
                }
            }
        }
        for (const std::string& v : root.get<std::vector<std::string>>("bypasses")) {
            if (!v.empty() && v.find_first_of(" \t\r\n") == std::string::npos) {
                conf_out << "bypass " << v << '\n';
            }
        }
        if (revet::json::Value arr; root.try_at("lists", arr)) {
            for (auto& l : static_cast<std::vector<revet::json::Value>>(arr)) {
                const std::string src = l.get("source", "");
                const bool en = l.get<bool>("enabled", true);
                if (!src.empty() && src.find_first_of(" \t\r\n") == std::string::npos) {
                    conf_out << (en ? "list " : "#disabled-list ") << src << '\n';
                }
            }
        }

        const std::string rules = root.get("user_rules", "");
        const std::string labels = root.get("client_labels", "");
        if (!cfg.data_dir.empty()) {
            if (!rules.empty() && rules.size() <= k_max_rules_bytes) {
                const std::string upath = cfg.data_dir + "/user-rules.txt";
                (void)write_atomic_file(upath, rules);
                conf_out << "list " << upath << '\n';
            }
            if (labels.size() <= k_max_labels_bytes) {
                (void)write_atomic_file(cfg.data_dir + "/clients.conf", labels);
            }
            (void)write_atomic_file(cfg.data_dir + "/pause.until", std::to_string(paused) + "\n");
        }
        if (!write_atomic_file(conf_path, conf_out.str())) {
            return web::api::error(web::status::internal_error, "config_write_failed");
        }

        const std::string vip_cidr = root.get("vip", "");
        const std::string vip_iface = root.get("vip_iface", "");
        const int vip_rank = root.get<int>("vip_rank", 0);
        std::vector<std::string> vip_peers;
        if (revet::json::Value arr; root.try_at("vip_peers", arr)) {
            for (const std::string& p : static_cast<std::vector<std::string>>(arr)) {
                if (blockhead::valid_vip_peer(p) && vip_peers.size() < 16) {
                    vip_peers.push_back(p);
                }
            }
        }
        std::string valid_vip;
        if (!vip_cidr.empty()) {
            std::string ip;
            std::uint8_t pref = 24;
            if (blockhead::parse_vip_cidr(vip_cidr, ip, pref)) {
                valid_vip = std::format("{}/{}", ip, pref);
            }
        }
        const std::string valid_if = blockhead::valid_iface_name(vip_iface) ? vip_iface : std::string{};
        write_vip_conf_file(cfg, valid_vip, valid_if, vip_peers);

        {
            auto db = resources::auth_db<db::Write>();
            db.exec("UPDATE primary_link SET last_seq = ?, last_sync = ?, vip = ?, vip_rank = ? WHERE id = 1", seq,
                    now_s(), valid_vip, vip_rank);
        }
        return web::Response{.body = R"({"ok":true})", .content_type = "application/json"};
    } catch (const std::exception&) {
        return web::api::error(web::status::bad_request, "bad_sync_payload");
    }
}

} // namespace peer_group
