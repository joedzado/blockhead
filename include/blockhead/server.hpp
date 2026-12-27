#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "blockhead/rules.hpp"
#include "blockhead/vip.hpp"
#include "blockhead/wire.hpp"

namespace blockhead {

// "name=IP" answers that name with that address; "*.name=IP" answers every
// name below it. "name=other.name" returns a CNAME record.
struct Rewrite {
    std::string name; // lowercase; for a wildcard the part after "*", dot included
    bool wildcard = false;
    bool v6 = false;
    bool cname = false;
    std::array<std::uint8_t, 16> ip{};
    std::string target; // lowercase target domain when cname == true
};

// "IP" or "IP/PREFIX" whose queries skip ad/tracker filtering.
struct Bypass {
    std::array<std::uint8_t, 16> net{};
    std::uint8_t bits = 0;
    bool v6 = false;
};

// "suffix=IP[:PORT]" routes matching domains (and subdomains) to that upstream.
struct Forward {
    std::string suffix;   // lowercase, no leading dot or "*."
    std::string upstream; // IP or IP:port
};

struct Config {
    std::string listen = "127.0.0.1:5353";
    std::vector<std::string> upstreams;
    std::vector<Rewrite> rewrites;
    std::vector<Bypass> bypass;
    std::vector<Forward> forwards;
    unsigned threads = 0; // UDP worker threads; 0 means 1, which measured fastest
    std::size_t cache_bytes = 4UL * 1024 * 1024;
    std::string log_path; // empty: no query log
    unsigned log_megabytes = 16;
    std::vector<std::string> lists; // files, or http(s) URLs kept as copies in data_dir
    std::string data_dir;
    std::string pid_path;        // if set, the process id is written here while serving
    std::string index_path;      // optional precompiled rule index file (mapped at start)
    std::string metrics_listen;  // optional HTTP address:port serving Prometheus /metrics
    std::string dot_listen;      // optional DNS-over-TLS listener (host:port, requires TLS=1)
    std::string dot_cert;        // TLS certificate PEM path for dot-listen
    std::string dot_key;         // TLS private key PEM path for dot-listen
    unsigned refresh_hours = 24; // how often URLs are fetched again; 0 means never
    VipConfig vip;               // optional shared IPv4 Virtual IP failover
    // Optional per-client bypass schedules: "bypass-schedule IP[/PREFIX] HH:MM-HH:MM".
    struct BypassSchedule {
        Bypass net;
        std::uint16_t start_min = 0; // 0..1439
        std::uint16_t end_min = 0;   // 0..1439
    };
    std::vector<BypassSchedule> bypass_schedules;
};

// The answers the server makes on its own, without asking upstream.
class Responder {
public:
    static constexpr std::size_t k_max_reply = 512;

    explicit Responder(std::span<const Rewrite> rewrites) : rewrites_(rewrites) {}

    enum class Kind : std::uint8_t {
        forward,
        refused_any,
        rewritten,
        blocked,
        local_name,
        // Names that probe what software the server runs. The reply says
        // "refused"; it is sent over TCP only, and over UDP nothing is.
        refused_name,
    };

    // Writes the reply to `out` (at least k_max_reply bytes) and returns its
    // length, or 0 when the question has to go upstream. For a blocked
    // name `verdict` says which rule did it.
    std::size_t answer(const RuleSet& rules, const wire::Query& q, std::span<const std::uint8_t> request,
                       std::uint8_t* out, Kind& kind, Verdict& verdict, std::string_view client_ip = {}) const;

    // A reply that carries only an error code.
    static std::size_t error(const wire::Query& q, std::span<const std::uint8_t> request, std::uint16_t rcode,
                             std::uint8_t* out);

private:
    std::span<const Rewrite> rewrites_;
};

// Sets one option by its name: the command-line flag without the dashes, and
// the first word of a config file line. Throws std::runtime_error.
void set_option(Config& config, std::string_view key, std::string_view value);
// A config file: one "name value" per line, '#' starts a comment.
void load_config(Config& config, const std::string& path);

// Serves DNS until SIGINT or SIGTERM; SIGHUP reloads the lists. Returns the
// process exit code.
int serve(const Config& config);

} // namespace blockhead
