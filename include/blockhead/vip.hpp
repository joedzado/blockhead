#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace blockhead {

struct VipConfig {
    std::string ip;                 // IPv4 address (empty = VIP disabled)
    std::uint8_t prefix = 24;       // 1..32
    std::string iface;              // network interface (empty = auto-detect)
    std::vector<std::string> peers; // higher-priority peers ("IP[:PORT]"), max 16

    bool operator==(const VipConfig&) const = default;
};

// Parses "IP" or "IP/PREFIX" into ip + prefix. Returns false if invalid IPv4/prefix.
[[nodiscard]] bool parse_vip_cidr(std::string_view text, std::string& ip_out, std::uint8_t& prefix_out);

// Validates a network interface name (alphanumeric, '-', '_', '.', ':', max 15 chars).
[[nodiscard]] bool valid_iface_name(std::string_view name);

// Validates a peer address ("IPv4" or "IPv4:PORT").
[[nodiscard]] bool valid_vip_peer(std::string_view addr);

// Reads dynamic VIP config from <data_root>/vip.conf when present.
// Returns true if the file existed and was parsed.
bool load_vip_file(const std::string& path, VipConfig& out);

// Manages a shared IPv4 Virtual IP across Blockhead peers using DNS liveness
// probes against higher-priority peers (preemptive failover, macOS + Linux).
class VipManager {
public:
    VipManager(VipConfig initial, std::string data_root);
    ~VipManager();

    VipManager(const VipManager&) = delete;
    VipManager& operator=(const VipManager&) = delete;

    // Runs the election loop until `stop` becomes true. Releases VIP on exit.
    void run(const std::atomic<bool>& stop);

    // Wakes the loop to re-read <data_root>/vip.conf or exit promptly.
    void notify();

    // Network-order IPv4 address of the currently held VIP, or 0 if not held.
    [[nodiscard]] std::uint32_t active_vip_v4() const noexcept {
        return active_vip_v4_.load(std::memory_order_relaxed);
    }

private:
    bool claim_vip(const std::string& ip, std::uint8_t prefix, const std::string& iface, std::string& err_out);
    void release_vip(const std::string& ip, std::uint8_t prefix, const std::string& iface);
    void write_state(bool held, const VipConfig& cfg, const std::string& active_iface, std::int64_t since,
                     std::size_t peers_up, std::string_view err) const;

    VipConfig base_cfg_;
    std::string data_root_;
    std::string conf_path_;
    std::string state_path_;
    bool dry_run_ = false;

    std::mutex mu_;
    std::condition_variable cv_;
    bool wake_ = false;

    bool held_ = false;
    std::atomic<std::uint32_t> active_vip_v4_{0};
    std::string held_ip_;
    std::uint8_t held_prefix_ = 24;
    std::string held_iface_;
    std::int64_t held_since_ = 0;
};

} // namespace blockhead
