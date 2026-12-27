#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace blockhead {

// DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484) upstream client.
// Compiled when BLOCKHEAD_TLS=1 (Makefile: `make TLS=1`). Without it, available() returns false.
class DotClient {
public:
    static bool available() noexcept;

    // Parses "tls://host[:port]" (default port 853). Returns false on bad syntax.
    static bool parse_url(std::string_view url, std::string& host, std::uint16_t& port);

    // Parses "https://host[:port][/path]" (default port 443, path "/dns-query").
    static bool parse_doh_url(std::string_view url, std::string& host, std::uint16_t& port, std::string& path);

    DotClient(std::string host, std::uint16_t port, std::string doh_path = {});
    ~DotClient();

    DotClient(const DotClient&) = delete;
    DotClient& operator=(const DotClient&) = delete;

    // Sends one raw DNS wire query and reads the reply into `reply_out`.
    // Reconnects once on a stale TLS connection. Returns reply length, or 0 on failure.
    std::size_t exchange(std::span<const std::uint8_t> query, std::span<std::uint8_t> reply_out);

private:
    struct Impl;
    [[maybe_unused]] Impl* impl_ = nullptr;
};

} // namespace blockhead
