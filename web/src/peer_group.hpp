#pragma once
// Local-only private accounts (passkey + Argon2id password) and libsodium
// end-to-end encrypted peer-group discovery, authorization, revocation, and sync.

#include <cstdint>
#include <optional>
#include <revet/web.hpp>
#include <string>
#include <string_view>
#include <vector>

#include "blockhead/server.hpp"

namespace peer_group {

// Initializes local SQLite tables, WAL/bounds pragmas, and 0600 file permissions.
void init_db();

// Configures WebAuthn RP ID / Origin from request headers when REVET_RP_ID is not pinned in env.
void ensure_passkey_rp(const web::Request& req);

// True when BLOCKHEAD_AUTH=proxy (reverse-proxied with Remote-User header).
[[nodiscard]] auto proxy_auth_mode() -> bool;
[[nodiscard]] auto proxy_login_url() -> std::string;
[[nodiscard]] auto proxy_logout_url() -> std::string;
[[nodiscard]] auto proxy_signin_script() -> std::string;

// True when at least one local account or passkey owner exists on this instance.
[[nodiscard]] auto has_local_owner() -> bool;

// Resolves the signed-in local user_id from the encrypted Session cookie or loopback Remote-User.
[[nodiscard]] auto current_user_id(const web::Request& req) -> std::optional<std::string>;

[[nodiscard]] auto user_has_passkey(std::string_view user_id) -> bool;
[[nodiscard]] auto user_has_password(std::string_view user_id) -> bool;

// Creates the initial local owner account (refused once any owner exists on this instance).
[[nodiscard]] auto create_local_owner(std::string_view username, std::string_view password)
    -> std::optional<std::string>;

// Verifies local username + Argon2id password login.
[[nodiscard]] auto verify_local_login(std::string_view username, std::string_view password)
    -> std::optional<std::string>;

// Step-up check: verifies the signed-in user's Argon2id password.
[[nodiscard]] auto verify_user_password(std::string_view user_id, std::string_view password) -> bool;

// Sets or updates a local Argon2id password for an already signed-in owner (for HTTP step-up fallback).
[[nodiscard]] auto set_user_password(std::string_view user_id, std::string_view username, std::string_view password)
    -> bool;

struct InstanceInfo {
    std::string name;
    std::string box_pk_hex;
    std::string fingerprint; // XXXX-XXXX-XXXX-XXXX
    std::int64_t advertising_until = 0;
    std::string primary_dns;
};
[[nodiscard]] auto instance_info(std::string_view preferred_name = {}) -> InstanceInfo;

struct PrimaryLink {
    std::string primary_name;
    std::string primary_fingerprint;
    std::int64_t last_seq = 0;
    std::int64_t last_sync = 0;
    std::string vip;
    int vip_rank = 0;
};
[[nodiscard]] auto current_primary_link() -> std::optional<PrimaryLink>;

// Virtual IP failover configuration and live daemon state (<data_root>/vip.state).
struct VipState {
    std::string vip;          // e.g. "192.168.1.53/24" (empty = disabled)
    std::string iface;        // configured interface (empty = auto)
    std::string active_iface; // resolved interface from vip.state
    bool held = false;        // whether this instance currently holds the VIP
    std::int64_t since = 0;
    std::string err;
    int self_rank = 1;        // 1-indexed failover rank of this instance
    std::string primary_dns;  // optional explicit primary DNS probe address
};
struct FailoverMember {
    std::string name;
    std::string key; // "__primary__" or adopted peer name
    std::string dns_addr;
    bool is_primary = false;
    int rank = 1; // 1 = highest priority (claims VIP first)
};
[[nodiscard]] auto vip_state(const blockhead::Config& cfg) -> VipState;
[[nodiscard]] auto failover_order(const blockhead::Config& cfg) -> std::vector<FailoverMember>;
[[nodiscard]] auto save_vip_config(const blockhead::Config& cfg, std::string_view vip_cidr, std::string_view iface,
                                   std::string_view primary_dns, std::string& error_out) -> bool;
[[nodiscard]] auto disable_vip(const blockhead::Config& cfg) -> bool;
[[nodiscard]] auto move_failover_priority(const blockhead::Config& cfg, std::string_view key, int delta) -> bool;

// Step 3: Secondary clicks "Join peer group" -> advertises public key over DNS to primary.
[[nodiscard]] auto start_advertising(const blockhead::Config& cfg, const web::Request& req,
                                     std::string_view custom_name = {}, std::string_view primary_dns = {},
                                     std::string_view web_url_override = {}) -> bool;
void refresh_advertising_beacon(const blockhead::Config& cfg, const web::Request& req);
void stop_advertising();
void leave_peer_group();

// Step 4: Discovered peers waiting for authorization on the primary.
struct DiscoveredPeer {
    std::string name;
    std::string dns_addr;
    std::string web_url;
    std::string box_pk_hex;
    std::string fingerprint;
    std::int64_t seen = 0;
};
[[nodiscard]] auto discovered_peers(const blockhead::Config& cfg) -> std::vector<DiscoveredPeer>;
[[nodiscard]] auto dismiss_discovered(const blockhead::Config& cfg, std::string_view box_pk_hex) -> bool;

// Adopted peer members managed by this primary.
struct AdoptedPeer {
    std::string name;
    std::string dns_addr;
    std::string web_url;
    std::string fingerprint;
    int priority = 100;
    int rank = 0;
    bool up = false;
    double rtt_ms = 0;
    std::int64_t last_sync = 0;
    bool sync_ok = false;
    std::string sync_detail;
};
[[nodiscard]] auto adopted_peers() -> std::vector<AdoptedPeer>;

// Step 5 & 6: Primary authorizes a discovered peer (after passkey/account verification),
// exchanges sealed sync credentials, and pushes initial encrypted config.
[[nodiscard]] auto adopt_discovered_peer(const blockhead::Config& cfg, std::string_view authorizer_user_id,
                                         std::string_view box_pk_hex, std::string& error_out) -> bool;

// Revokes a peer immediately (notifies secondary best-effort and wipes its credentials on primary).
[[nodiscard]] auto revoke_adopted_peer(std::string_view name) -> bool;

// Step 7: Pushes signed + encrypted config/rules snapshot to all active adopted peers.
[[nodiscard]] auto sync_all_adopted_peers(const blockhead::Config& cfg) -> bool;
void notify_config_changed(const blockhead::Config& cfg);

// Machine-to-machine encrypted peer endpoints (/api/peer/{adopt,sync,revoke}).
[[nodiscard]] auto receive_adoption(std::string_view raw_body) -> web::Response;
[[nodiscard]] auto receive_encrypted_sync(const blockhead::Config& cfg, const web::Request& req, bool is_revoke)
    -> web::Response;

} // namespace peer_group
