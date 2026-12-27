// Unit + E2E tests for compiled mmap index, AdGuard rule modifiers, VIP IPv6,
// DoT/DoH URL parsing, Prometheus /metrics, bypass-schedule, and DoT listener.
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "blockhead/dot.hpp"
#include "blockhead/rules.hpp"
#include "blockhead/vip.hpp"
#include "blockhead/wire.hpp"

#ifdef BLOCKHEAD_TLS
#include <openssl/ssl.h>
#endif

extern char** environ;

namespace {

int g_failures = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

std::vector<std::uint8_t> build_query(std::uint16_t id, std::string_view name, std::uint16_t qtype) {
    std::vector<std::uint8_t> pkt(12, 0);
    pkt[0] = static_cast<std::uint8_t>(id >> 8);
    pkt[1] = static_cast<std::uint8_t>(id & 0xFF);
    pkt[2] = 0x01; // RD
    pkt[5] = 1;    // QDCOUNT=1
    while (!name.empty()) {
        const auto dot = name.find('.');
        const std::string_view lbl = dot == std::string_view::npos ? name : name.substr(0, dot);
        pkt.push_back(static_cast<std::uint8_t>(lbl.size()));
        pkt.insert(pkt.end(), lbl.begin(), lbl.end());
        if (dot == std::string_view::npos) {
            break;
        }
        name.remove_prefix(dot + 1);
    }
    pkt.push_back(0);
    pkt.push_back(static_cast<std::uint8_t>(qtype >> 8));
    pkt.push_back(static_cast<std::uint8_t>(qtype & 0xFF));
    pkt.push_back(0);
    pkt.push_back(1); // IN
    return pkt;
}

// Builds a minimal A/AAAA stub reply with IP 93.184.216.34 or ::1.
std::vector<std::uint8_t> build_stub_reply(const std::uint8_t* req, std::size_t req_len) {
    if (req_len < 12) {
        return {};
    }
    std::size_t off = 12;
    while (off < req_len && req[off] != 0) {
        off += 1 + req[off];
    }
    if (off + 5 > req_len) {
        return {};
    }
    const std::uint16_t qtype = static_cast<std::uint16_t>((req[off + 1] << 8) | req[off + 2]);
    const std::size_t qend = off + 5;
    std::vector<std::uint8_t> out(req, req + qend);
    out[2] = 0x81;
    out[3] = 0x80; // QR|RD|RA, NOERROR
    out[4] = 0;
    out[5] = 1;
    out[6] = 0;
    out[7] = (qtype == 1 || qtype == 28) ? 1 : 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    if (qtype == 1) {
        const std::uint8_t rr[] = {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C,
                                   0x00, 0x04, 93,   184,  216,  34};
        out.insert(out.end(), std::begin(rr), std::end(rr));
    } else if (qtype == 28) {
        const std::uint8_t rr[] = {0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
                                   0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,
                                   0,    0,    0,    1};
        out.insert(out.end(), std::begin(rr), std::end(rr));
    }
    return out;
}

// Extracts the first A record IPv4 bytes from a DNS reply (if present).
bool extract_first_a(const std::vector<std::uint8_t>& pkt, std::array<std::uint8_t, 4>& ip) {
    if (pkt.size() < 12) {
        return false;
    }
    const std::uint16_t ancount = static_cast<std::uint16_t>((pkt[6] << 8) | pkt[7]);
    if (ancount == 0) {
        return false;
    }
    std::size_t off = 12;
    while (off < pkt.size() && pkt[off] != 0) {
        off += 1 + pkt[off];
    }
    off += 5; // null + qtype + qclass
    for (std::uint16_t i = 0; i < ancount && off + 12 <= pkt.size(); ++i) {
        if ((pkt[off] & 0xC0) == 0xC0) {
            off += 2;
        } else {
            while (off < pkt.size() && pkt[off] != 0) {
                off += 1 + pkt[off];
            }
            ++off;
        }
        if (off + 10 > pkt.size()) {
            return false;
        }
        const std::uint16_t type = static_cast<std::uint16_t>((pkt[off] << 8) | pkt[off + 1]);
        const std::uint16_t rdlen = static_cast<std::uint16_t>((pkt[off + 8] << 8) | pkt[off + 9]);
        off += 10;
        if (off + rdlen > pkt.size()) {
            return false;
        }
        if (type == 1 && rdlen == 4) {
            std::memcpy(ip.data(), pkt.data() + off, 4);
            return true;
        }
        off += rdlen;
    }
    return false;
}

bool has_cname_answer(const std::vector<std::uint8_t>& pkt) {
    if (pkt.size() < 12) {
        return false;
    }
    const std::uint16_t ancount = static_cast<std::uint16_t>((pkt[6] << 8) | pkt[7]);
    std::size_t off = 12;
    while (off < pkt.size() && pkt[off] != 0) {
        off += 1 + pkt[off];
    }
    off += 5;
    for (std::uint16_t i = 0; i < ancount && off + 12 <= pkt.size(); ++i) {
        if ((pkt[off] & 0xC0) == 0xC0) {
            off += 2;
        } else {
            while (off < pkt.size() && pkt[off] != 0) {
                off += 1 + pkt[off];
            }
            ++off;
        }
        if (off + 10 > pkt.size()) {
            return false;
        }
        const std::uint16_t type = static_cast<std::uint16_t>((pkt[off] << 8) | pkt[off + 1]);
        const std::uint16_t rdlen = static_cast<std::uint16_t>((pkt[off + 8] << 8) | pkt[off + 9]);
        off += 10;
        if (type == 5) {
            return true;
        }
        off += rdlen;
    }
    return false;
}

std::uint16_t pick_free_port(int sock_type) {
    const int fd = ::socket(AF_INET, sock_type, 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin));
    socklen_t len = sizeof(sin);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &len);
    const std::uint16_t port = ntohs(sin.sin_port);
    ::close(fd);
    return port;
}

std::vector<std::uint8_t> udp_ask(std::uint16_t port, const std::vector<std::uint8_t>& q) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    timeval tv{.tv_sec = 2, .tv_usec = 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&sin), sizeof(sin));
    std::vector<std::uint8_t> buf(4096);
    const ssize_t n = ::recvfrom(fd, buf.data(), buf.size(), 0, nullptr, nullptr);
    ::close(fd);
    if (n <= 0) {
        return {};
    }
    buf.resize(static_cast<std::size_t>(n));
    return buf;
}

std::vector<std::uint8_t> tcp_ask(std::uint16_t port, const std::vector<std::uint8_t>& q) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    timeval tv{.tv_sec = 2, .tv_usec = 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0) {
        ::close(fd);
        return {};
    }
    std::uint8_t hdr[2] = {static_cast<std::uint8_t>(q.size() >> 8), static_cast<std::uint8_t>(q.size() & 0xFF)};
    if (::send(fd, hdr, 2, 0) != 2 || ::send(fd, q.data(), q.size(), 0) != static_cast<ssize_t>(q.size())) {
        ::close(fd);
        return {};
    }
    if (::recv(fd, hdr, 2, MSG_WAITALL) != 2) {
        ::close(fd);
        return {};
    }
    const std::size_t len = (static_cast<std::size_t>(hdr[0]) << 8) | hdr[1];
    std::vector<std::uint8_t> buf(len);
    if (::recv(fd, buf.data(), len, MSG_WAITALL) != static_cast<ssize_t>(len)) {
        ::close(fd);
        return {};
    }
    ::close(fd);
    return buf;
}

std::string http_get(std::uint16_t port, std::string_view path) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    timeval tv{.tv_sec = 2, .tv_usec = 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0) {
        ::close(fd);
        return {};
    }
    const std::string req = "GET " + std::string(path) + " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    (void)::send(fd, req.data(), req.size(), 0);
    std::string out;
    char buf[1024];
    for (;;) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        out.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return out;
}

pid_t spawn_bg(const std::vector<std::string>& args) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& a : args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    pid_t pid = -1;
    if (posix_spawn(&pid, argv[0], nullptr, nullptr, argv.data(), environ) != 0) {
        return -1;
    }
    return pid;
}

int run_sync(const std::vector<std::string>& args) {
    const pid_t pid = spawn_bg(args);
    if (pid < 0) {
        return -1;
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

void test_unit_ruleset_index_and_modifiers() {
    using namespace blockhead;
    const std::string rules_text =
        "||ads.example^\n"
        "@@||ok.ads.example^\n"
        "10.20.30.40 host.example\n"
        "*tracker*.example^\n"
        "/^re[0-9]+\\.example$/\n"
        "||only-a.example^$dnstype=A\n"
        "||not-aaaa.example^$dnstype=~AAAA\n"
        "||client-hit.example^$client=127.0.0.1|10.0.0.0/24\n"
        "||rw-a.example^$dnsrewrite=1.2.3.4\n"
        "||rw-cname.example^$dnsrewrite=NOERROR;CNAME;cdn.example\n"
        "||rw-nx.example^$dnsrewrite=NXDOMAIN\n";
    const ListInput input{.text = rules_text, .id = 0};
    const RuleSet compiled = RuleSet::compile({&input, 1});

    const std::string idx_path = "/tmp/bh-unit-test.idx";
    check(compiled.save(idx_path), "RuleSet::save succeeds");
    auto loaded = RuleSet::load_mapped(idx_path);
    check(loaded.has_value(), "RuleSet::load_mapped succeeds");

    auto verify_rs = [&](const RuleSet& rs, const char* tag) {
        check(rs.match("ads.example").action == Action::block, tag);
        check(rs.match("sub.ads.example").action == Action::block, tag);
        check(rs.match("ok.ads.example").action == Action::allow, tag);
        check(rs.match("host.example").action == Action::block && rs.match("host.example").host_rule, tag);
        std::array<std::array<std::uint8_t, 16>, 4> addrs{};
        check(rs.addresses("host.example", false, addrs) == 1 && addrs[0][0] == 10 && addrs[0][3] == 40, tag);
        check(rs.match("mytracker1.example").action == Action::block, tag);
        check(rs.match("re42.example").action == Action::block, tag);
        check(rs.match("rexx.example").action == Action::none, tag);

        // $dnstype=A
        check(rs.match_query("only-a.example", 1, "127.0.0.1").action == Action::block, tag);
        check(rs.match_query("only-a.example", 28, "127.0.0.1").action == Action::none, tag);

        // $dnstype=~AAAA
        check(rs.match_query("not-aaaa.example", 1, "127.0.0.1").action == Action::block, tag);
        check(rs.match_query("not-aaaa.example", 28, "127.0.0.1").action == Action::none, tag);

        // $client (including IPv4-mapped IPv6)
        check(rs.match_query("client-hit.example", 1, "127.0.0.1").action == Action::block, tag);
        check(rs.match_query("client-hit.example", 1, "::ffff:127.0.0.1").action == Action::block, tag);
        check(rs.match_query("client-hit.example", 1, "10.0.0.42").action == Action::block, tag);
        check(rs.match_query("client-hit.example", 1, "192.168.1.9").action == Action::none, tag);

        // $dnsrewrite
        const Verdict va = rs.match_query("rw-a.example", 1, "127.0.0.1");
        const DnsRewrite* rwa = rs.dns_rewrite(va.rewrite_idx);
        check(va.action == Action::block && rwa != nullptr && rwa->rrtype == 1 && rwa->ip[0] == 1 && rwa->ip[3] == 4,
              tag);

        const Verdict vc = rs.match_query("rw-cname.example", 1, "127.0.0.1");
        const DnsRewrite* rwc = rs.dns_rewrite(vc.rewrite_idx);
        check(vc.action == Action::block && rwc != nullptr && rwc->rrtype == 5 && rwc->target == "cdn.example", tag);

        const Verdict vnx = rs.match_query("rw-nx.example", 1, "127.0.0.1");
        const DnsRewrite* rwnx = rs.dns_rewrite(vnx.rewrite_idx);
        check(vnx.action == Action::block && rwnx != nullptr && rwnx->rcode == 3, tag);
    };

    verify_rs(compiled, "compiled RuleSet");
    if (loaded) {
        verify_rs(*loaded, "mmap-loaded RuleSet");
    }

    // Truncated/corrupt file must be rejected cleanly.
    {
        std::ofstream bad("/tmp/bh-unit-bad.idx", std::ios::trunc | std::ios::binary);
        bad << "BHDIDX01truncated";
    }
    check(!RuleSet::load_mapped("/tmp/bh-unit-bad.idx").has_value(), "corrupt index rejected");
    ::unlink(idx_path.c_str());
    ::unlink("/tmp/bh-unit-bad.idx");
}

void test_unit_vip_and_urls() {
    using namespace blockhead;
    std::string ip;
    std::uint8_t pref = 0;
    check(parse_vip_cidr("192.168.1.53/24", ip, pref) && ip == "192.168.1.53" && pref == 24, "vip ipv4 cidr");
    check(parse_vip_cidr("192.168.1.53", ip, pref) && ip == "192.168.1.53" && pref == 24, "vip ipv4 default pref");
    check(parse_vip_cidr("fd00::53/64", ip, pref) && ip == "fd00::53" && pref == 64, "vip ipv6 cidr");
    check(parse_vip_cidr("fd00::53", ip, pref) && ip == "fd00::53" && pref == 128, "vip ipv6 default pref");
    check(!parse_vip_cidr("192.168.1.53/33", ip, pref), "vip ipv4 bad pref");
    check(!parse_vip_cidr("fd00::53/129", ip, pref), "vip ipv6 bad pref");
    check(!parse_vip_cidr("not-an-ip", ip, pref), "vip bad ip");
    check(valid_vip_peer("192.168.1.2:5353") && valid_vip_peer("[fd00::2]:5353") && valid_vip_peer("fd00::2"),
          "vip ipv4 and ipv6 peers");
    check(!valid_vip_peer("[fd00::2]:99999"), "vip bad ipv6 peer port");

    std::string host;
    std::uint16_t port = 0;
    std::string path;
    check(DotClient::parse_url("tls://1.1.1.1", host, port) && host == "1.1.1.1" && port == 853, "dot default port");
    check(DotClient::parse_url("tls://dns.quad9.net:8853", host, port) && host == "dns.quad9.net" && port == 8853,
          "dot custom port");
    check(DotClient::parse_doh_url("https://cloudflare-dns.com/dns-query", host, port, path) &&
              host == "cloudflare-dns.com" && port == 443 && path == "/dns-query",
          "doh standard url");
    check(DotClient::parse_doh_url("https://[2606:4700:4700::1111]:8443/custom", host, port, path) &&
              host == "2606:4700:4700::1111" && port == 8443 && path == "/custom",
          "doh ipv6 custom url");
    check(!DotClient::parse_doh_url("http://example.com/dns-query", host, port, path), "doh rejects http");
    check(!DotClient::parse_doh_url("https://example.com/dns-query\r\nX-Bad: 1", host, port, path),
          "doh rejects crlf injection");
}

void test_e2e_server(const std::string& bin_path, const std::string& tls_bin_path) {
    const std::string dir = "/tmp/bh-e2e-" + std::to_string(::getpid());
    ::mkdir(dir.c_str(), 0700);

    const std::string list_path = dir + "/rules.txt";
    const std::string idx_path = dir + "/rules.idx";
    const std::string log_path = dir + "/query.log";
    {
        std::ofstream out(list_path);
        out << "||ads.example^\n"
            << "||only-a.example^$dnstype=A\n"
            << "||client-hit.example^$client=127.0.0.1\n"
            << "||client-miss.example^$client=10.99.99.99\n"
            << "||rw-a.example^$dnsrewrite=1.2.3.4\n"
            << "||rw-nx.example^$dnsrewrite=NXDOMAIN\n";
    }

    // 1. Compile rules to binary index via CLI.
    check(run_sync({bin_path, "compile", idx_path, list_path}) == 0, "e2e: blockhead compile exits 0");

    // 2. Start stub UDP+TCP upstream on loopback.
    const std::uint16_t stub_port = pick_free_port(SOCK_DGRAM);
    const int stub_udp = ::socket(AF_INET, SOCK_DGRAM, 0);
    const int stub_tcp = ::socket(AF_INET, SOCK_STREAM, 0);
    const int on = 1;
    ::setsockopt(stub_tcp, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    sockaddr_in ssin{};
    ssin.sin_family = AF_INET;
    ssin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ssin.sin_port = htons(stub_port);
    check(::bind(stub_udp, reinterpret_cast<sockaddr*>(&ssin), sizeof(ssin)) == 0, "e2e: bind stub udp");
    check(::bind(stub_tcp, reinterpret_cast<sockaddr*>(&ssin), sizeof(ssin)) == 0 && ::listen(stub_tcp, 8) == 0,
          "e2e: bind stub tcp");

    std::atomic<bool> stub_stop{false};
    std::atomic<int> stub_hits{0};
    std::jthread stub_thread([&] {
        std::uint8_t buf[2048];
        while (!stub_stop.load(std::memory_order_relaxed)) {
            pollfd pfds[2] = {{.fd = stub_udp, .events = POLLIN, .revents = 0},
                              {.fd = stub_tcp, .events = POLLIN, .revents = 0}};
            if (::poll(pfds, 2, 100) <= 0) {
                continue;
            }
            if ((pfds[0].revents & POLLIN) != 0) {
                sockaddr_storage peer{};
                socklen_t plen = sizeof(peer);
                const ssize_t n = ::recvfrom(stub_udp, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
                if (n > 0) {
                    ++stub_hits;
                    const auto rep = build_stub_reply(buf, static_cast<std::size_t>(n));
                    (void)::sendto(stub_udp, rep.data(), rep.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                }
            }
            if ((pfds[1].revents & POLLIN) != 0) {
                const int cfd = ::accept(stub_tcp, nullptr, nullptr);
                if (cfd >= 0) {
                    std::uint8_t lenb[2]{};
                    if (::recv(cfd, lenb, 2, MSG_WAITALL) == 2) {
                        const std::size_t qlen = (static_cast<std::size_t>(lenb[0]) << 8) | lenb[1];
                        if (qlen <= sizeof(buf) && ::recv(cfd, buf, qlen, MSG_WAITALL) == static_cast<ssize_t>(qlen)) {
                            ++stub_hits;
                            const auto rep = build_stub_reply(buf, qlen);
                            std::uint8_t rh[2] = {static_cast<std::uint8_t>(rep.size() >> 8),
                                                  static_cast<std::uint8_t>(rep.size() & 0xFF)};
                            (void)::send(cfd, rh, 2, 0);
                            (void)::send(cfd, rep.data(), rep.size(), 0);
                        }
                    }
                    ::close(cfd);
                }
            }
        }
    });

    // 3. Launch blockhead with --index and --metrics-listen.
    const std::uint16_t dns_port = pick_free_port(SOCK_DGRAM);
    const std::uint16_t metrics_port = pick_free_port(SOCK_STREAM);
    const pid_t pid = spawn_bg({bin_path, "serve", "--listen", "127.0.0.1:" + std::to_string(dns_port), "--upstream",
                                "127.0.0.1:" + std::to_string(stub_port), "--index", idx_path, "--metrics-listen",
                                "127.0.0.1:" + std::to_string(metrics_port), "--rewrite",
                                "alias.example=target.example", "--log", log_path});
    check(pid > 0, "e2e: spawn blockhead");

    // Wait for server readiness.
    bool ready = false;
    for (int i = 0; i < 40; ++i) {
        const auto r = udp_ask(dns_port, build_query(1, "ads.example", 1));
        if (!r.empty()) {
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    check(ready, "e2e: server became ready");

    std::array<std::uint8_t, 4> ip{};
    // Plain block (from --index)
    auto r = udp_ask(dns_port, build_query(2, "ads.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{0, 0, 0, 0}, "e2e: plain blocked -> 0.0.0.0");

    // $dnstype=A (from --index): A blocked, AAAA forwarded
    r = udp_ask(dns_port, build_query(3, "only-a.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{0, 0, 0, 0}, "e2e: $dnstype=A blocks A");
    const int before_aaaa = stub_hits.load();
    r = udp_ask(dns_port, build_query(4, "only-a.example", 28));
    check(!r.empty() && stub_hits.load() > before_aaaa, "e2e: $dnstype=A forwards AAAA");

    // $client=127.0.0.1 vs $client=10.99.99.99
    r = udp_ask(dns_port, build_query(5, "client-hit.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{0, 0, 0, 0}, "e2e: $client=127.0.0.1 blocks");
    r = udp_ask(dns_port, build_query(6, "client-miss.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{93, 184, 216, 34},
          "e2e: $client=10.99.99.99 forwards");

    // $dnsrewrite=1.2.3.4 and NXDOMAIN
    r = udp_ask(dns_port, build_query(7, "rw-a.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{1, 2, 3, 4}, "e2e: $dnsrewrite=1.2.3.4");
    r = udp_ask(dns_port, build_query(8, "rw-nx.example", 1));
    check(r.size() >= 12 && (r[3] & 0x0F) == 3, "e2e: $dnsrewrite=NXDOMAIN");

    // CNAME rewrite
    r = udp_ask(dns_port, build_query(9, "alias.example", 1));
    check(has_cname_answer(r), "e2e: CNAME rewrite returns CNAME RR");

    // Forward + cache hit
    const int before_ok = stub_hits.load();
    r = udp_ask(dns_port, build_query(10, "ok.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{93, 184, 216, 34}, "e2e: upstream forward");
    check(stub_hits.load() == before_ok + 1, "e2e: stub hit once");
    r = udp_ask(dns_port, build_query(11, "ok.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{93, 184, 216, 34} &&
              stub_hits.load() == before_ok + 1,
          "e2e: second query served from cache");

    // TCP query
    r = tcp_ask(dns_port, build_query(12, "rw-a.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{1, 2, 3, 4}, "e2e: TCP $dnsrewrite");
    r = tcp_ask(dns_port, build_query(13, "tcp-fresh.example", 1));
    check(extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{93, 184, 216, 34}, "e2e: TCP upstream forward");

    // Prometheus /metrics
    const std::string metrics = http_get(metrics_port, "/metrics");
    check(metrics.find("200 OK") != std::string::npos, "e2e: /metrics returns 200 OK");
    check(metrics.find("blockhead_queries_total ") != std::string::npos, "e2e: /metrics has queries_total");
    check(metrics.find("blockhead_blocked_total ") != std::string::npos, "e2e: /metrics has blocked_total");
    check(metrics.find("blockhead_cache_hits_total ") != std::string::npos, "e2e: /metrics has cache_hits_total");
    check(metrics.find("blockhead_rules_loaded 6") != std::string::npos, "e2e: /metrics has 6 rules loaded");
    const std::string notfound = http_get(metrics_port, "/nope");
    check(notfound.find("404 Not Found") != std::string::npos, "e2e: /nope returns 404");

    ::kill(pid, SIGTERM);
    int st = 0;
    ::waitpid(pid, &st, 0);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "e2e: clean SIGTERM exit");

    // 4. Test bypass-schedule active window (00:00-23:59 -> ads.example bypassed!)
    const std::uint16_t sched_port = pick_free_port(SOCK_DGRAM);
    const pid_t pid2 =
        spawn_bg({bin_path, "serve", "--listen", "127.0.0.1:" + std::to_string(sched_port), "--upstream",
                  "127.0.0.1:" + std::to_string(stub_port), "--index", idx_path, "--bypass-schedule",
                  "127.0.0.1 00:00-23:59"});
    ready = false;
    for (int i = 0; i < 40; ++i) {
        r = udp_ask(sched_port, build_query(20, "ads.example", 1));
        if (!r.empty()) {
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    check(ready && extract_first_a(r, ip) && ip == std::array<std::uint8_t, 4>{93, 184, 216, 34},
          "e2e: bypass-schedule bypasses blocking during active window");
    ::kill(pid2, SIGTERM);
    ::waitpid(pid2, &st, 0);

    // 5. Test DoT server listener with TLS=1 binary (if provided).
#ifdef BLOCKHEAD_TLS
    if (!tls_bin_path.empty()) {
        const std::string cert = dir + "/cert.pem";
        const std::string key = dir + "/key.pem";
        const int gen_rc = run_sync({"/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout",
                                     key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"});
        check(gen_rc == 0, "e2e-tls: generated ephemeral self-signed cert");
        if (gen_rc == 0) {
            const std::uint16_t tdns_port = pick_free_port(SOCK_DGRAM);
            const std::uint16_t dot_port = pick_free_port(SOCK_STREAM);
            const pid_t pid3 = spawn_bg({tls_bin_path, "serve", "--listen", "127.0.0.1:" + std::to_string(tdns_port),
                                         "--upstream", "127.0.0.1:" + std::to_string(stub_port), "--index", idx_path,
                                         "--dot-listen", "127.0.0.1:" + std::to_string(dot_port), "--dot-cert", cert,
                                         "--dot-key", key});
            for (int i = 0; i < 40; ++i) {
                if (!udp_ask(tdns_port, build_query(30, "ads.example", 1)).empty()) {
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            // Connect to DoT listener over TLS and send framed DNS queries.
            SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
            const int sfd = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in dsin{};
            dsin.sin_family = AF_INET;
            dsin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            dsin.sin_port = htons(dot_port);
            bool dot_ok = false;
            if (::connect(sfd, reinterpret_cast<sockaddr*>(&dsin), sizeof(dsin)) == 0) {
                SSL* ssl = SSL_new(ctx);
                SSL_set_fd(ssl, sfd);
                if (SSL_connect(ssl) == 1) {
                    auto ask_dot = [&](std::string_view name) -> std::vector<std::uint8_t> {
                        const auto q = build_query(31, name, 1);
                        std::uint8_t hdr[2] = {static_cast<std::uint8_t>(q.size() >> 8),
                                               static_cast<std::uint8_t>(q.size() & 0xFF)};
                        if (SSL_write(ssl, hdr, 2) != 2 || SSL_write(ssl, q.data(), static_cast<int>(q.size())) <= 0) {
                            return {};
                        }
                        if (SSL_read(ssl, hdr, 2) != 2) {
                            return {};
                        }
                        const std::size_t n = (static_cast<std::size_t>(hdr[0]) << 8) | hdr[1];
                        std::vector<std::uint8_t> out(n);
                        std::size_t off = 0;
                        while (off < n) {
                            const int got = SSL_read(ssl, out.data() + off, static_cast<int>(n - off));
                            if (got <= 0) {
                                return {};
                            }
                            off += static_cast<std::size_t>(got);
                        }
                        return out;
                    };
                    const auto rb = ask_dot("ads.example");
                    const auto ro = ask_dot("dot-ok.example");
                    std::array<std::uint8_t, 4> ip1{};
                    std::array<std::uint8_t, 4> ip2{};
                    dot_ok = extract_first_a(rb, ip1) && ip1 == std::array<std::uint8_t, 4>{0, 0, 0, 0} &&
                             extract_first_a(ro, ip2) && ip2 == std::array<std::uint8_t, 4>{93, 184, 216, 34};
                }
                SSL_shutdown(ssl);
                SSL_free(ssl);
            }
            ::close(sfd);
            SSL_CTX_free(ctx);
            check(dot_ok, "e2e-tls: DoT listener blocks ads.example and forwards dot-ok.example over TLS");
            ::kill(pid3, SIGTERM);
            ::waitpid(pid3, &st, 0);
        }
        ::unlink(cert.c_str());
        ::unlink(key.c_str());
    }
#else
    (void)tls_bin_path;
#endif

    stub_stop.store(true, std::memory_order_relaxed);
    stub_thread.join();
    ::close(stub_udp);
    ::close(stub_tcp);
    ::unlink(list_path.c_str());
    ::unlink(idx_path.c_str());
    ::unlink(log_path.c_str());
    ::rmdir(dir.c_str());
}

} // namespace

int main(int argc, char** argv) {
    test_unit_ruleset_index_and_modifiers();
    test_unit_vip_and_urls();
    if (argc >= 2) {
        test_e2e_server(argv[1], argc >= 3 ? argv[2] : "");
    }
    if (g_failures == 0) {
        std::printf("features test ok\n");
        return 0;
    }
    std::fprintf(stderr, "features test FAILED (%d failures)\n", g_failures);
    return 1;
}
