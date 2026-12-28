#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <stdexcept>

#include "blockhead/server.hpp"

namespace blockhead {
namespace {

std::string_view trim(std::string_view s) {
    const auto first = s.find_first_not_of(" \t\r");
    if (first == std::string_view::npos) {
        return {};
    }
    return s.substr(first, s.find_last_not_of(" \t\r") - first + 1);
}

// "name=IP" or "name IP"; "*.name" covers every name below it.
Rewrite parse_rewrite(std::string_view text) {
    const auto cut = text.find_first_of("= \t");
    if (cut == std::string_view::npos || cut == 0) {
        throw std::runtime_error("rewrite must be NAME=IP: " + std::string(text));
    }
    Rewrite r;
    std::string name(text.substr(0, cut));
    std::ranges::transform(name, name.begin(),
                           [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    r.wildcard = name.starts_with("*.");
    r.name = r.wildcard ? name.substr(1) : name;
    const std::string rhs(trim(text.substr(cut + 1)));
    if (inet_pton(AF_INET, rhs.c_str(), r.ip.data()) == 1) {
        r.v6 = false;
    } else if (inet_pton(AF_INET6, rhs.c_str(), r.ip.data()) == 1) {
        r.v6 = true;
    } else if (!rhs.empty() && rhs.size() <= 253) {
        std::string target = rhs;
        while (!target.empty() && target.back() == '.') {
            target.pop_back();
        }
        std::ranges::transform(target, target.begin(),
                               [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
        const bool ok = !target.empty() && std::ranges::all_of(target, [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
        });
        if (!ok) {
            throw std::runtime_error("rewrite needs an IP address or hostname: " + std::string(text));
        }
        r.cname = true;
        r.target = std::move(target);
    } else {
        throw std::runtime_error("rewrite needs an IP address or hostname: " + std::string(text));
    }
    return r;
}

Bypass parse_bypass(std::string_view text) {
    Bypass b;
    const auto slash = text.find('/');
    const std::string ip(trim(text.substr(0, slash)));
    if (inet_pton(AF_INET, ip.c_str(), b.net.data()) == 1) {
        b.v6 = false;
        b.bits = 32;
    } else if (inet_pton(AF_INET6, ip.c_str(), b.net.data()) == 1) {
        b.v6 = true;
        b.bits = 128;
    } else {
        throw std::runtime_error("bypass needs an IP or CIDR: " + std::string(text));
    }
    if (slash != std::string_view::npos) {
        const std::string_view pref = trim(text.substr(slash + 1));
        const unsigned max = b.v6 ? 128U : 32U;
        unsigned v = 0;
        const auto [end, err] = std::from_chars(pref.data(), pref.data() + pref.size(), v);
        if (err != std::errc{} || end != pref.data() + pref.size() || v > max) {
            throw std::runtime_error("bad prefix length for bypass: " + std::string(text));
        }
        b.bits = static_cast<std::uint8_t>(v);
    }
    return b;
}

Forward parse_forward(std::string_view text) {
    const auto cut = text.find('=');
    if (cut == std::string_view::npos || cut == 0) {
        throw std::runtime_error("forward must be SUFFIX=UPSTREAM: " + std::string(text));
    }
    std::string suffix(trim(text.substr(0, cut)));
    if (suffix.starts_with("*.")) {
        suffix.erase(0, 2);
    }
    while (!suffix.empty() && suffix.front() == '.') {
        suffix.erase(0, 1);
    }
    while (!suffix.empty() && suffix.back() == '.') {
        suffix.pop_back();
    }
    std::ranges::transform(suffix, suffix.begin(),
                           [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    const std::string upstream(trim(text.substr(cut + 1)));
    if (suffix.empty() || upstream.empty()) {
        throw std::runtime_error("forward must be SUFFIX=UPSTREAM: " + std::string(text));
    }
    return Forward{.suffix = std::move(suffix), .upstream = upstream};
}

unsigned number(std::string_view key, std::string_view value, unsigned max) {
    unsigned v = 0;
    const auto [end, err] = std::from_chars(value.data(), value.data() + value.size(), v);
    if (err != std::errc{} || end != value.data() + value.size() || v > max) {
        throw std::runtime_error("bad number for " + std::string(key) + ": " + std::string(value));
    }
    return v;
}

} // namespace

void set_option(Config& config, std::string_view key, std::string_view value) {
    if (value.empty()) {
        throw std::runtime_error("missing value for " + std::string(key));
    }
    if (key == "listen") {
        config.listen = value;
    } else if (key == "upstream") {
        config.upstreams.emplace_back(value);
    } else if (key == "list") {
        if (config.lists.size() >= 32) {
            throw std::runtime_error("at most 32 lists");
        }
        config.lists.emplace_back(value);
    } else if (key == "rewrite") {
        config.rewrites.push_back(parse_rewrite(value));
    } else if (key == "bypass") {
        config.bypass.push_back(parse_bypass(value));
    } else if (key == "bypass-schedule") {
        const auto sp = value.find_first_of(" \t");
        if (sp == std::string_view::npos) {
            throw std::runtime_error("bypass-schedule must be IP[/PREFIX] HH:MM-HH:MM");
        }
        Config::BypassSchedule bs;
        bs.net = parse_bypass(trim(value.substr(0, sp)));
        const std::string_view win = trim(value.substr(sp + 1));
        const auto dash = win.find('-');
        if (dash == std::string_view::npos) {
            throw std::runtime_error("bypass-schedule window must be HH:MM-HH:MM");
        }
        auto parse_hhmm = [](std::string_view s) -> std::uint16_t {
            if (s.size() != 5 || s[2] != ':') {
                throw std::runtime_error("bad time in bypass-schedule (expected HH:MM)");
            }
            unsigned hh = 0;
            unsigned mm = 0;
            const auto [e1, r1] = std::from_chars(s.data(), s.data() + 2, hh);
            const auto [e2, r2] = std::from_chars(s.data() + 3, s.data() + 5, mm);
            if (r1 != std::errc{} || e1 != s.data() + 2 || r2 != std::errc{} || e2 != s.data() + 5 || hh > 23 ||
                mm > 59) {
                throw std::runtime_error("bad time in bypass-schedule (expected HH:MM)");
            }
            return static_cast<std::uint16_t>(hh * 60U + mm);
        };
        bs.start_min = parse_hhmm(win.substr(0, dash));
        bs.end_min = parse_hhmm(win.substr(dash + 1));
        config.bypass_schedules.push_back(bs);
    } else if (key == "forward") {
        config.forwards.push_back(parse_forward(value));
    } else if (key == "data") {
        config.data_dir = value;
    } else if (key == "pid") {
        config.pid_path = value;
    } else if (key == "index") {
        config.index_path = value;
    } else if (key == "metrics-listen") {
        config.metrics_listen = value;
    } else if (key == "dot-listen") {
        config.dot_listen = value;
    } else if (key == "dot-cert") {
        config.dot_cert = value;
    } else if (key == "dot-key") {
        config.dot_key = value;
    } else if (key == "log") {
        config.log_path = value;
    } else if (key == "threads") {
        config.threads = number(key, value, 64);
    } else if (key == "cache-mb") {
        config.cache_bytes = std::size_t{number(key, value, 1024)} * 1024 * 1024;
    } else if (key == "log-mb") {
        config.log_megabytes = number(key, value, 1024);
    } else if (key == "refresh-hours") {
        config.refresh_hours = number(key, value, 24 * 365);
    } else if (key == "vip") {
        if (!parse_vip_cidr(value, config.vip.ip, config.vip.prefix)) {
            throw std::runtime_error("vip must be IPv4[/PREFIX]: " + std::string(value));
        }
    } else if (key == "vip-iface") {
        if (!valid_iface_name(value)) {
            throw std::runtime_error("bad vip-iface: " + std::string(value));
        }
        config.vip.iface = value;
    } else if (key == "vip-peer") {
        if (!valid_vip_peer(value)) {
            throw std::runtime_error("vip-peer must be IPv4[:PORT]: " + std::string(value));
        }
        if (config.vip.peers.size() >= 16) {
            throw std::runtime_error("at most 16 vip-peers");
        }
        config.vip.peers.emplace_back(value);
    } else if (key == "config") {
        load_config(config, std::string(value));
    } else {
        throw std::runtime_error("unknown option " + std::string(key));
    }
}

void load_config(Config& config, const std::string& path) {
    std::FILE* fp = std::fopen(path.c_str(), "rb");
    if (fp == nullptr) {
        throw std::runtime_error("cannot read " + path);
    }
    struct Closer {
        std::FILE* f;
        ~Closer() {
            std::fclose(f);
        }
    } closer{fp};
    std::string line;
    char chunk[1024];
    for (unsigned n = 1;; ++n) {
        line.clear();
        bool got_any = false;
        while (std::fgets(chunk, sizeof(chunk), fp) != nullptr) {
            got_any = true;
            const std::size_t len = std::strlen(chunk);
            if (len > 0 && chunk[len - 1] == '\n') {
                line.append(chunk, len - 1);
                break;
            }
            line.append(chunk, len);
        }
        if (!got_any) {
            break;
        }
        std::string_view text = line;
        // A '#' starts a comment at the start of a line or after a space.
        for (std::size_t at = text.find('#'); at != std::string_view::npos; at = text.find('#', at + 1)) {
            if (at == 0 || text[at - 1] == ' ' || text[at - 1] == '\t') {
                text = text.substr(0, at);
                break;
            }
        }
        text = trim(text);
        if (text.empty()) {
            continue;
        }
        const auto space = text.find_first_of(" \t");
        const std::string_view key = text.substr(0, space);
        const std::string_view value = space == std::string_view::npos ? std::string_view{} : trim(text.substr(space));
        if (key == "config") {
            throw std::runtime_error(path + " line " + std::to_string(n) + ": a config file cannot name another");
        }
        try {
            set_option(config, key, value);
        } catch (const std::runtime_error& e) {
            throw std::runtime_error(path + " line " + std::to_string(n) + ": " + e.what());
        }
    }
}

} // namespace blockhead
