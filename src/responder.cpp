#include <algorithm>
#include <charconv>
#include <cstring>

#include "blockhead/server.hpp"

namespace blockhead {
namespace {

using namespace wire;

constexpr std::uint32_t k_local_ttl = 10;
constexpr std::uint16_t k_name_pointer = 0xC000U | k_header; // the question's name

// Copies the header and question, and sets the reply flags.
std::size_t begin(const Query& q, std::span<const std::uint8_t> request, std::uint16_t rcode, std::uint8_t* out) {
    std::memcpy(out, request.data(), q.question_end);
    put16(out + 2, static_cast<std::uint16_t>(k_qr | k_ra | (q.flags & (k_rd | k_cd)) | rcode));
    put16(out + 4, 1);
    put16(out + 6, 0);
    put16(out + 8, 0);
    put16(out + 10, 0);
    return q.question_end;
}

std::size_t add_opt(std::uint8_t* out, std::size_t n, std::uint16_t size, bool dnssec_ok) {
    out[n] = 0;
    put16(out + n + 1, k_type_opt);
    put16(out + n + 3, size);
    put32(out + n + 5, dnssec_ok ? 0x8000U : 0U);
    put16(out + n + 9, 0);
    put16(out + 10, 1);
    return n + 11;
}

std::size_t add_cname(std::uint8_t* out, std::size_t n, std::string_view target) {
    put16(out + n, k_name_pointer);
    put16(out + n + 2, 5); // CNAME
    put16(out + n + 4, 1);
    put32(out + n + 6, k_local_ttl);
    std::size_t at = n + 12;
    while (!target.empty()) {
        const auto dot = target.find('.');
        const std::string_view label = dot == std::string_view::npos ? target : target.substr(0, dot);
        if (label.empty() || label.size() > 63 || at + 1 + label.size() >= Responder::k_max_reply - 16) {
            return n;
        }
        out[at++] = static_cast<std::uint8_t>(label.size());
        std::memcpy(out + at, label.data(), label.size());
        at += label.size();
        if (dot == std::string_view::npos) {
            break;
        }
        target.remove_prefix(dot + 1);
    }
    out[at++] = 0;
    put16(out + n + 10, static_cast<std::uint16_t>(at - (n + 12)));
    put16(out + 6, static_cast<std::uint16_t>(get16(out + 6) + 1));
    return at;
}

std::size_t add_address(std::uint8_t* out, std::size_t n, std::uint16_t type, const std::uint8_t* ip) {
    const std::uint16_t len = type == k_type_a ? 4 : 16;
    put16(out + n, k_name_pointer);
    put16(out + n + 2, type);
    put16(out + n + 4, 1);
    put32(out + n + 6, k_local_ttl);
    put16(out + n + 10, len);
    std::memcpy(out + n + 12, ip, len);
    put16(out + 6, static_cast<std::uint16_t>(get16(out + 6) + 1));
    return n + 12 + len;
}

// The SOA that lets clients cache "no such record" for a short while. Its
// contents are the ones AdGuard Home sends.
std::size_t add_soa(std::uint8_t* out, std::size_t n) {
    static constexpr std::string_view k_mname{"\x19"
                                              "fake-for-negative-caching\x07"
                                              "adguard\x03"
                                              "com\0",
                                              39};
    static constexpr std::string_view k_rname_label{"\x0A"
                                                    "hostmaster"};
    put16(out + n, k_name_pointer);
    put16(out + n + 2, k_type_soa);
    put16(out + n + 4, 1);
    put32(out + n + 6, k_local_ttl);
    std::size_t at = n + 12;
    std::memcpy(out + at, k_mname.data(), k_mname.size());
    at += k_mname.size();
    std::memcpy(out + at, k_rname_label.data(), k_rname_label.size());
    at += k_rname_label.size();
    put16(out + at, k_name_pointer);
    at += 2;
    for (const std::uint32_t v : {100500U, 1800U, 900U, 604800U, 86400U}) {
        put32(out + at, v);
        at += 4;
    }
    put16(out + n + 10, static_cast<std::uint16_t>(at - (n + 12)));
    put16(out + 8, 1);
    return at;
}

// True for the reverse-lookup name of an address that is not on the
// internet: loopback, private and link-local ranges.
bool private_reverse(std::string_view host) {
    constexpr std::string_view k_v4 = ".in-addr.arpa";
    constexpr std::string_view k_v6 = ".ip6.arpa";
    if (host.ends_with(k_v4)) {
        host.remove_suffix(k_v4.size());
        // The labels are the address backwards: the last one is its first byte.
        std::array<unsigned, 2> lead{256, 256};
        for (unsigned& part : lead) {
            if (host.empty()) {
                break;
            }
            const auto dot = host.rfind('.');
            const std::string_view label = dot == std::string_view::npos ? host : host.substr(dot + 1);
            host = dot == std::string_view::npos ? std::string_view{} : host.substr(0, dot);
            unsigned v = 0;
            const auto [end, err] = std::from_chars(label.data(), label.data() + label.size(), v);
            if (err != std::errc{} || end != label.data() + label.size() || v > 255) {
                return false;
            }
            part = v;
        }
        return lead[0] == 10 || lead[0] == 127 || (lead[0] == 172 && lead[1] >= 16 && lead[1] <= 31) ||
               (lead[0] == 192 && lead[1] == 168) || (lead[0] == 169 && lead[1] == 254);
    }
    if (host.ends_with(k_v6)) {
        host.remove_suffix(k_v6.size());
        // One hex digit per label, last label first in the address.
        if (host.ends_with("8.b.d.0.1.0.0.2")) {
            return true; // 2001:db8::/32, the range kept for examples
        }
        if (host.size() == 63 && host.front() == '1' &&
            std::ranges::all_of(host.substr(1), [](char c) { return c == '0' || c == '.'; })) {
            return true; // ::1
        }
        if (host.size() < 3 || host[host.size() - 1] != 'f' || host[host.size() - 2] != '.') {
            return false;
        }
        const char second = host[host.size() - 3];
        if (second == 'c' || second == 'd') {
            return true; // fc00::/7
        }
        if (host.size() < 5) {
            return false;
        }
        const char third = host[host.size() - 5];
        return second == 'e' && host[host.size() - 4] == '.' &&
               (third == '8' || third == '9' || third == 'a' || third == 'b');
    }
    return false;
}

} // namespace

std::size_t Responder::error(const Query& q, std::span<const std::uint8_t> request, std::uint16_t rcode,
                             std::uint8_t* out) {
    if (q.question_end != 0) {
        return begin(q, request, rcode, out);
    }
    // The question could not be read: the header alone goes back.
    put16(out, q.id);
    put16(out + 2, static_cast<std::uint16_t>(k_qr | k_ra | (q.flags & (k_opcode | k_rd)) | rcode));
    std::memset(out + 4, 0, 8);
    return k_header;
}

std::size_t Responder::answer(const RuleSet& rules, const Query& q, std::span<const std::uint8_t> request,
                              std::uint8_t* out, Kind& kind, Verdict& verdict, std::string_view client_ip) const {
    const std::string_view host = q.host_view();
    auto with_opt = [&](std::size_t n) { return q.edns ? add_opt(out, n, q.udp_size, q.dnssec_ok) : n; };

    if (q.qtype == k_type_any) {
        kind = Kind::refused_any;
        const std::size_t n = begin(q, request, k_rcode_notimp, out);
        return q.edns ? add_opt(out, n, 1452, false) : n;
    }

    if (host == "version.bind" || host == "id.server" || host == "hostname.bind") {
        kind = Kind::refused_name;
        return with_opt(begin(q, request, k_rcode_refused, out));
    }

    // Names that must not leave the house: the name Firefox asks to decide
    // whether to bypass this resolver, the name clients ask to find an
    // encrypted resolver (there is none here), and reverse lookups of
    // private addresses.
    if ((q.qtype == k_type_a || q.qtype == k_type_aaaa) && host == "use-application-dns.net") {
        kind = Kind::local_name;
        return with_opt(add_soa(out, begin(q, request, k_rcode_nxdomain, out)));
    }
    if (host == "_dns.resolver.arpa") {
        kind = Kind::local_name;
        return with_opt(begin(q, request, 0, out));
    }
    if ((q.qtype == k_type_ptr || q.qtype == k_type_soa || q.qtype == k_type_ns) && private_reverse(host)) {
        kind = Kind::local_name;
        return with_opt(add_soa(out, begin(q, request, k_rcode_nxdomain, out)));
    }

    for (const Rewrite& r : rewrites_) {
        const bool hit = r.wildcard ? host.size() > r.name.size() && host.ends_with(r.name) : host == r.name;
        if (!hit) {
            continue;
        }
        kind = Kind::rewritten;
        std::size_t n = begin(q, request, 0, out);
        if (r.cname) {
            if (q.qtype == k_type_a || q.qtype == k_type_aaaa || q.qtype == 5 || q.qtype == k_type_https) {
                n = add_cname(out, n, r.target);
            }
        } else if (q.qtype == (r.v6 ? k_type_aaaa : k_type_a)) {
            n = add_address(out, n, q.qtype, r.ip.data());
        }
        return with_opt(n);
    }

    if (const Verdict v = host.empty() ? Verdict{} : rules.match_query(host, q.qtype, client_ip);
        v.action == Action::block) {
        if (const DnsRewrite* rw = rules.dns_rewrite(v.rewrite_idx); rw != nullptr) {
            kind = Kind::rewritten;
            verdict = v;
            std::size_t n = begin(q, request, rw->rcode, out);
            if (rw->rcode == 0) {
                if (rw->rrtype == k_type_a && q.qtype == k_type_a) {
                    n = add_address(out, n, k_type_a, rw->ip.data());
                } else if (rw->rrtype == k_type_aaaa && q.qtype == k_type_aaaa) {
                    n = add_address(out, n, k_type_aaaa, rw->ip.data());
                } else if (rw->rrtype == 5 &&
                           (q.qtype == k_type_a || q.qtype == k_type_aaaa || q.qtype == 5 || q.qtype == k_type_https)) {
                    n = add_cname(out, n, rw->target);
                }
            }
            return with_opt(n);
        }
        kind = Kind::blocked;
        verdict = v;
        std::size_t n = begin(q, request, 0, out);
        static constexpr std::array<std::uint8_t, 16> k_zero{};
        if (q.qtype == k_type_a || q.qtype == k_type_aaaa) {
            // A hosts-file line can give the name addresses of its own.
            std::array<std::array<std::uint8_t, 16>, 8> own;
            const std::size_t count = v.host_rule ? rules.addresses(host, q.qtype == k_type_aaaa, own) : 0;
            for (std::size_t i = 0; i < count; ++i) {
                n = add_address(out, n, q.qtype, own[i].data());
            }
            if (count == 0) {
                n = add_address(out, n, q.qtype, k_zero.data());
            }
        } else if (q.qtype != k_type_https) {
            n = add_soa(out, n);
        }
        return with_opt(n);
    }

    kind = Kind::forward;
    return 0;
}

} // namespace blockhead
