#include "blockhead/wire.hpp"

#include <algorithm>
#include <cstring>

namespace blockhead::wire {

std::size_t skip_name(std::span<const std::uint8_t> msg, std::size_t at) {
    while (at < msg.size()) {
        const std::uint8_t len = msg[at];
        if (len == 0) {
            return at + 1;
        }
        if ((len & 0xC0U) == 0xC0U) {
            return at + 2 <= msg.size() ? at + 2 : 0;
        }
        if (len > 63) {
            return 0;
        }
        at += 1U + len;
    }
    return 0;
}

Parse parse_query(std::span<const std::uint8_t> msg, Query& q) {
    if (msg.size() < k_header) {
        return Parse::drop;
    }
    const std::uint8_t* m = msg.data();
    q.id = get16(m);
    q.flags = get16(m + 2);
    q.udp_size = 512;
    q.edns = false;
    q.dnssec_ok = false;
    q.name_len = 0;
    q.host_len = 0;
    q.question_end = 0;
    if ((q.flags & k_qr) != 0) {
        return Parse::drop;
    }
    if ((q.flags & k_opcode) != 0) {
        return Parse::notimp;
    }
    if (get16(m + 4) != 1) {
        return Parse::formerr;
    }

    std::size_t at = k_header;
    std::size_t host_len = 0;
    for (;;) {
        if (at >= msg.size()) {
            return Parse::formerr;
        }
        const std::size_t len = m[at];
        if (len == 0) {
            ++at;
            break;
        }
        // A query name is written out in full: no compression pointers.
        if (len > 63 || at + 1 + len >= msg.size() || (at - k_header) + len + 2 > k_max_name) {
            return Parse::formerr;
        }
        if (host_len != 0) {
            q.host[host_len++] = '.';
        }
        for (std::size_t i = 0; i < len; ++i) {
            const std::uint8_t c = m[at + 1 + i];
            q.host[host_len++] = static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
        }
        at += 1 + len;
    }
    const std::size_t name_len = at - k_header;
    if (at + 4 > msg.size()) {
        return Parse::formerr;
    }
    std::memcpy(q.name.data(), m + k_header, name_len);
    // Length bytes are at most 63, below 'A', so lowering every byte is safe.
    std::ranges::transform(std::span(q.name).first(name_len), q.lower.begin(),
                           [](std::uint8_t c) { return static_cast<std::uint8_t>(c >= 'A' && c <= 'Z' ? c + 32 : c); });
    q.name_len = static_cast<std::uint16_t>(name_len);
    q.host_len = static_cast<std::uint16_t>(host_len);
    q.qtype = get16(m + at);
    q.qclass = get16(m + at + 2);
    at += 4;
    q.question_end = static_cast<std::uint16_t>(at);

    // Whatever follows the question is read for its EDNS record only. Counts
    // that promise records which are not there are let pass, as AdGuard Home
    // does: the question is still clear.
    const std::size_t records = std::size_t{get16(m + 6)} + get16(m + 8) + get16(m + 10);
    for (std::size_t i = 0; i < records; ++i) {
        const std::size_t fixed = skip_name(msg, at);
        if (fixed == 0 || fixed + 10 > msg.size()) {
            break;
        }
        const std::size_t end = fixed + 10 + get16(m + fixed + 8);
        if (end > msg.size()) {
            break;
        }
        if (get16(m + fixed) == k_type_opt) {
            q.edns = true;
            q.udp_size = get16(m + fixed + 2);
            q.dnssec_ok = (m[fixed + 6] & 0x80U) != 0;
        }
        at = end;
    }
    return Parse::ok;
}

Shape inspect(std::span<std::uint8_t> msg, std::uint32_t set_ttl) {
    Shape s;
    if (msg.size() < k_header || get16(msg.data() + 4) != 1) {
        return s;
    }
    std::uint8_t* m = msg.data();
    std::size_t at = skip_name(msg, k_header);
    if (at == 0 || at + 4 > msg.size()) {
        return s;
    }
    at += 4;
    s.question_end = at;
    s.answers = get16(m + 6);
    const std::array<std::uint16_t, 3> counts{s.answers, get16(m + 8), get16(m + 10)};
    std::uint32_t min_ttl = 0xFFFFFFFFU;
    for (std::size_t section = 0; section < counts.size(); ++section) {
        for (std::uint16_t i = 0; i < counts[section]; ++i) {
            const std::size_t fixed = skip_name(msg, at);
            if (fixed == 0 || fixed + 10 > msg.size()) {
                return s;
            }
            const std::uint16_t type = get16(m + fixed);
            const std::size_t rdata = fixed + 10;
            const std::size_t end = rdata + get16(m + fixed + 8);
            if (end > msg.size()) {
                return s;
            }
            if (type == k_type_opt) {
                s.opt_at = at;
                s.opt_end = end;
                at = end;
                continue;
            }
            std::uint32_t ttl = get32(m + fixed + 4);
            if (ttl > 0x7FFFFFFFU) {
                ttl = 0;
            }
            if (type == k_type_soa && section == 1) {
                const std::span<const std::uint8_t> upto(m, end);
                std::size_t tail = skip_name(upto, rdata);
                tail = tail == 0 ? 0 : skip_name(upto, tail);
                if (tail == 0 || tail + 20 > end) {
                    return s;
                }
                s.soa = true;
                s.soa_ttl = ttl;
            }
            min_ttl = std::min(min_ttl, ttl);
            if (set_ttl != 0) {
                put32(m + fixed + 4, set_ttl);
            }
            at = end;
        }
    }
    s.min_ttl = min_ttl == 0xFFFFFFFFU ? 0 : min_ttl;
    s.ok = true;
    return s;
}

} // namespace blockhead::wire
