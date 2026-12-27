#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

// DNS messages as bytes on the wire (RFC 1035, EDNS from RFC 6891).
namespace blockhead::wire {

inline constexpr std::size_t k_header = 12;
inline constexpr std::size_t k_max_name = 255;

inline constexpr std::uint16_t k_type_a = 1;
inline constexpr std::uint16_t k_type_ns = 2;
inline constexpr std::uint16_t k_type_soa = 6;
inline constexpr std::uint16_t k_type_ptr = 12;
inline constexpr std::uint16_t k_type_aaaa = 28;
inline constexpr std::uint16_t k_type_opt = 41;
inline constexpr std::uint16_t k_type_https = 65;
inline constexpr std::uint16_t k_type_any = 255;

inline constexpr std::uint16_t k_qr = 0x8000;
inline constexpr std::uint16_t k_aa = 0x0400;
inline constexpr std::uint16_t k_opcode = 0x7800;
inline constexpr std::uint16_t k_tc = 0x0200;
inline constexpr std::uint16_t k_rd = 0x0100;
inline constexpr std::uint16_t k_ra = 0x0080;
inline constexpr std::uint16_t k_ad = 0x0020;
inline constexpr std::uint16_t k_cd = 0x0010;
inline constexpr std::uint16_t k_rcode = 0x000F;

inline constexpr std::uint16_t k_rcode_formerr = 1;
inline constexpr std::uint16_t k_rcode_servfail = 2;
inline constexpr std::uint16_t k_rcode_nxdomain = 3;
inline constexpr std::uint16_t k_rcode_notimp = 4;
inline constexpr std::uint16_t k_rcode_refused = 5;

inline std::uint16_t get16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>((p[0] << 8) | p[1]);
}
inline std::uint32_t get32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | p[3];
}
inline void put16(std::uint8_t* p, std::uint16_t v) {
    p[0] = static_cast<std::uint8_t>(v >> 8);
    p[1] = static_cast<std::uint8_t>(v);
}
inline void put32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v >> 24);
    p[1] = static_cast<std::uint8_t>(v >> 16);
    p[2] = static_cast<std::uint8_t>(v >> 8);
    p[3] = static_cast<std::uint8_t>(v);
}

// One question as a client sent it.
struct Query {
    std::uint16_t id = 0;
    std::uint16_t flags = 0;
    std::uint16_t qtype = 0;
    std::uint16_t qclass = 0;
    std::uint16_t udp_size = 512; // what the client says it can receive
    bool edns = false;
    bool dnssec_ok = false;
    std::uint16_t name_len = 0;                 // bytes of the name on the wire, root byte included
    std::uint16_t host_len = 0;                 // bytes of host
    std::uint16_t question_end = 0;             // offset just past the question
    std::array<std::uint8_t, k_max_name> name;  // as sent
    std::array<std::uint8_t, k_max_name> lower; // the same, lowercase
    std::array<char, k_max_name> host;          // lowercase, dotted, no trailing dot

    [[nodiscard]] std::string_view host_view() const {
        return {host.data(), host_len};
    }
};

enum class Parse : std::uint8_t {
    ok,
    drop,    // not a query, or too short to answer
    formerr, // id and flags are set
    notimp,  // id and flags are set
};

Parse parse_query(std::span<const std::uint8_t> msg, Query& q);

// Offset just past the name at `at`, or 0 if it runs off the message.
std::size_t skip_name(std::span<const std::uint8_t> msg, std::size_t at);

// What a response holds, as far as caching and trimming need to know.
struct Shape {
    bool ok = false;
    bool soa = false; // an SOA in the authority section
    std::uint16_t answers = 0;
    std::uint32_t min_ttl = 0; // over every record but OPT; 0 with no records
    std::uint32_t soa_ttl = 0; // the SOA's own TTL: upstream has already capped it
    std::size_t question_end = 0;
    std::size_t opt_at = 0; // the OPT record, 0 if none
    std::size_t opt_end = 0;
};

// Walks a response once. With set_ttl > 0 every TTL is set to it on the way:
// an answer served from the cache carries the time it has left.
Shape inspect(std::span<std::uint8_t> msg, std::uint32_t set_ttl);

} // namespace blockhead::wire
