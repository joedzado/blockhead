#pragma once
// What the pages show, read from the running Blockhead server's files.

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "blockhead/server.hpp"

namespace data {

// Active config file path (BLOCKHEAD_CONFIG env var, or compiled-in app.config).
auto config_path() -> std::string;

// The server's settings, read fresh. Empty if its config file cannot be read.
auto config() -> blockhead::Config;

struct List {
    std::string source; // a file or URL, as the config names it
    std::size_t rules = 0;
    std::uint64_t age_s = 0;
    bool present = false; // a copy is on disk
};
auto lists(const blockhead::Config& config) -> std::vector<List>;

// Whether the server named by the pid file is running.
auto running(const blockhead::Config& config) -> bool;
// Tells the server to fetch its lists again. False if it is not running.
auto update_lists(const blockhead::Config& config) -> bool;

// Client labels stored in <data_dir>/clients.conf as "IP LABEL" per line.
auto labels(const blockhead::Config& config) -> std::map<std::string, std::string>;
auto label_for(const std::map<std::string, std::string>& map, std::string_view ip) -> std::string_view;
// Saves or removes (when label is empty) one IP -> label entry atomically.
auto set_label(const blockhead::Config& config, std::string_view ip, std::string_view label) -> bool;

// Config-file list management (supports enabled `list` and disabled `#disabled-list` entries).
struct ListEntry {
    std::string source;
    bool enabled = true;
};
auto list_entries() -> std::vector<ListEntry>;
auto add_list(std::string_view source) -> bool;
auto toggle_list(std::string_view source) -> bool;
auto remove_list(std::string_view source) -> bool;

// Adds an exact allow (`@@||domain^`) or block (`||domain^`) rule to <data_dir>/user-rules.txt,
// ensures it is listed in config, and sends SIGHUP when running.
auto add_user_rule(const blockhead::Config& config, std::string_view domain, bool allow) -> bool;

// Blocking pause state in <data_dir>/pause.until: 0 = active, -1 = indefinite, >0 = unix timestamp.
auto paused_until(const blockhead::Config& config) -> std::int64_t;
auto set_pause(const blockhead::Config& config, std::int64_t seconds) -> bool;

// Config-file local DNS rewrites (`rewrite NAME=IP`).
struct RewriteEntry {
    std::string name;
    std::string ip;
};
auto rewrite_entries() -> std::vector<RewriteEntry>;
auto add_rewrite(std::string_view name, std::string_view ip) -> bool;
auto remove_rewrite(std::string_view name) -> bool;

// Config-file upstreams (`upstream IP[:PORT]`).
auto upstream_entries() -> std::vector<std::string>;
auto add_upstream(std::string_view addr) -> bool;
auto remove_upstream(std::string_view addr) -> bool;

// Config-file per-client bypass rules (`bypass IP` or `bypass IP/PREFIX`).
auto bypass_entries() -> std::vector<std::string>;
auto add_bypass(std::string_view cidr) -> bool;
auto remove_bypass(std::string_view cidr) -> bool;

// Config-file conditional forwarding (`forward SUFFIX=UPSTREAM`).
struct ForwardEntry {
    std::string suffix;
    std::string upstream;
};
auto forward_entries() -> std::vector<ForwardEntry>;
auto add_forward(std::string_view suffix, std::string_view upstream) -> bool;
auto remove_forward(std::string_view suffix) -> bool;

// Live per-upstream counters written by the server to <data_root>/upstreams.tsv.
struct UpstreamStat {
    std::string addr;
    std::uint64_t sent = 0;
    std::uint64_t hedges = 0;
    std::uint64_t wins = 0;
    double rtt_ewma_ms = 0;
    double rtt_avg_ms = 0;
};
auto upstream_stats(const blockhead::Config& config) -> std::map<std::string, UpstreamStat>;

// Multi-instance peers stored in <data_root>/peers.conf ("NAME HOST[:PORT] SSH_TARGET SSH_PORT").
struct PeerStatus {
    std::string name;
    std::string addr;
    std::string ssh_target;
    int ssh_port = 22;
    bool primary = false;
    bool up = false;
    double rtt_ms = 0;
    std::int64_t last_sync = 0;
    bool sync_ok = false;
    std::string sync_detail;
};
auto peer_statuses(const blockhead::Config& config) -> std::vector<PeerStatus>;
auto add_peer(const blockhead::Config& config, std::string_view name, std::string_view addr,
              std::string_view ssh_target, int ssh_port) -> bool;
auto remove_peer(const blockhead::Config& config, std::string_view name) -> bool;
auto sync_peers(const blockhead::Config& config) -> bool;

} // namespace data
