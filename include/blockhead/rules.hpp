#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "blockhead/pages.hpp"
#include "blockhead/regex.hpp"

namespace blockhead {

struct ListInput {
    std::string_view text;
    std::uint8_t id = 0; // 0..31
};

enum class Action : std::uint8_t { none, block, allow };

struct Verdict {
    static constexpr std::uint32_t k_plain = 0xFFFFFFFFU;

    Action action = Action::none;
    std::uint8_t list = 0;
    // Index into RuleSet::rule_text for a pattern rule; k_plain for a
    // "||name^" rule, whose text is "||" + host.substr(suffix) + "^".
    std::uint32_t rule = k_plain;
    std::uint16_t suffix = 0;
    // Blocked by a line that names this exact host: a bare name, or a
    // hosts-file line, whose addresses RuleSet::addresses gives.
    bool host_rule = false;
    bool important = false;
    // Index into RuleSet::dns_rewrite() when matched by a $dnsrewrite rule; -1 otherwise.
    std::int32_t rewrite_idx = -1;
};

struct DnsRewrite {
    std::uint16_t rcode = 0; // NOERROR=0, NXDOMAIN=3, REFUSED=5
    std::uint16_t rrtype = 0; // A=1, CNAME=5, AAAA=28, 0=rcode only
    std::array<std::uint8_t, 16> ip{};
    std::string target;
};

struct CompileStats {
    std::size_t lines = 0;
    std::size_t plain = 0;
    std::size_t exact = 0;
    std::size_t pattern = 0;
    std::size_t regex = 0;
    std::size_t always = 0;   // pattern rules with no usable literal, tried on every name
    std::size_t cosmetic = 0; // not DNS rules; the Go engine skips them too
    std::size_t too_wide = 0;
    std::size_t negated = 0;     // removed by a $badfilter rule
    std::size_t unsupported = 0; // rules this engine cannot yet apply
    std::vector<std::string> unsupported_samples;
};

// Block-list rules compiled for matching host names. Matching follows
// AdGuard's urlfilter DNS engine; tests/parity checks it name by name.
class RuleSet {
public:
    RuleSet() = default;
    ~RuleSet();
    RuleSet(const RuleSet&) = delete;
    RuleSet& operator=(const RuleSet&) = delete;
    RuleSet(RuleSet&& other) noexcept;
    RuleSet& operator=(RuleSet&& other) noexcept;

    static RuleSet compile(std::span<const ListInput> lists);

    // Saves this compiled index to `path` for zero-copy mmap startup.
    [[nodiscard]] bool save(const std::string& path) const;
    // Maps a previously saved compiled index file read-only into memory.
    [[nodiscard]] static std::optional<RuleSet> load_mapped(const std::string& path);

    // host must be lowercase with no trailing dot, at most 255 bytes.
    [[nodiscard]] Verdict match(std::string_view host) const;

    // Extended match evaluating $dnstype, $client, and $dnsrewrite rules in addition to base rules.
    [[nodiscard]] Verdict match_query(std::string_view host, std::uint16_t qtype, std::string_view client_ip) const;

    [[nodiscard]] const DnsRewrite* dns_rewrite(std::int32_t idx) const {
        if (idx < 0 || static_cast<std::size_t>(idx) >= dns_rewrites_.size()) {
            return nullptr;
        }
        return &dns_rewrites_[static_cast<std::size_t>(idx)];
    }

    [[nodiscard]] bool has_modifiers() const noexcept {
        return !modifier_rules_.empty();
    }

    // The addresses hosts-file lines give for this exact host, of one family,
    // in list order. Returns how many were written. None means the name is
    // answered like any blocked name.
    std::size_t addresses(std::string_view host, bool v6, std::span<std::array<std::uint8_t, 16>> out) const;

    [[nodiscard]] const CompileStats& stats() const {
        return stats_;
    }
    [[nodiscard]] std::string_view rule_text(std::uint32_t rule) const {
        if (mmap_base_ != nullptr) {
            const auto& mp = m_patterns_[rule];
            return {m_strings_.data() + mp.text_off, mp.text_len};
        }
        return patterns_[rule].text;
    }
    [[nodiscard]] std::size_t memory_bytes() const;

private:
    enum class Start : std::uint8_t { anywhere, begin, label };
    struct Token {
        enum class Kind : std::uint8_t { literal, any, separator };
        Kind kind;
        std::string literal;
    };
    struct Pattern {
        std::vector<Token> tokens;
        std::vector<Regex> regex; // empty or one
        std::string text;
        std::uint64_t needs = 0; // character classes a matching name must contain
        Start start = Start::anywhere;
        bool end_anchor = false;
        bool on_url = false;
        std::uint8_t rank = 0;
        std::uint8_t list = 0;
    };
    // Index entry of a pattern rule: the first 4 or 8 bytes every match has
    // at a label start or at a dot.
    struct Gram {
        std::uint64_t key;
        std::uint32_t pattern;
        std::uint32_t head = 0; // by_suffix_ only: four bytes a match has at a label start, or 0
    };

    struct MappedToken {
        Token::Kind kind;
        std::uint8_t pad[3]{};
        std::uint32_t lit_off;
        std::uint32_t lit_len;
    };
    struct MappedPattern {
        std::uint64_t needs;
        std::uint32_t tok_off;
        std::uint32_t tok_len;
        std::uint32_t text_off;
        std::uint32_t text_len;
        std::uint32_t re_idx; // 0xFFFFFFFFU when not a regex rule
        Start start;
        std::uint8_t end_anchor;
        std::uint8_t on_url;
        std::uint8_t rank;
        std::uint8_t list;
        std::uint8_t pad[3]{};
    };

    [[nodiscard]] bool pattern_matches(const Pattern& p, std::string_view host, std::uint32_t valid_prefix) const;
    [[nodiscard]] bool pattern_matches_mapped(const MappedPattern& p, std::string_view host,
                                              std::uint32_t valid_prefix) const;
    void consider(const Pattern& p, std::uint32_t index, std::string_view host, std::uint32_t valid_prefix,
                  int& best_rank, Verdict& best) const;
    void consider_idx(std::uint32_t index, std::string_view host, std::uint32_t valid_prefix, int& best_rank,
                      Verdict& best) const;

    // The plain names as 64-bit hashes, grouped by the hash's top bits into
    // lines of at most 64. buckets_[n] is where line n starts in tags_,
    // entries_ holds one uint32_t per name in the same order as tags_: the low
    // 24 bits of the hash above the 8-bit rule kind and list. Together with
    // the line number and 8-bit tag, 45+ hash bits are compared for typical
    // lists and none is stored twice: 5 bytes a name.
    static constexpr std::size_t k_line = 64;
    // On pages of their own: sized exactly, and gone from the process the
    // moment a reload replaces them.
    template<typename T>
    using Paged = std::vector<T, PageAllocator<T>>;
    Paged<std::uint8_t> tags_;     // with 64 spare bytes, so a 64-byte read never leaves it
    Paged<std::uint32_t> entries_; // bits 0-23 of hash in [31:8], kind+list meta in [7:0]
    Paged<std::uint32_t> buckets_;
    unsigned line_shift_ = 64;
    std::uint64_t label_counts_ = 0;

    // gram_bits_ has the first four bytes of every entry; long_bits_ and
    // short_bits_ then say which of the two tables to search.
    std::vector<std::uint64_t> gram_bits_;
    std::vector<std::uint64_t> long_bits_;
    std::vector<std::uint64_t> short_bits_;
    std::vector<Gram> grams_long_;
    std::vector<Gram> grams_short_;
    // Pattern rules that end in a fixed name: keyed by that name's hash, which
    // also sits in hashes_ with a marker, so they cost no probe of their own.
    std::vector<Gram> by_suffix_;
    bool probe_dot_end_ = false;
    // Pattern rules with no index entry, tried on every host name.
    std::vector<std::uint32_t> always_;
    std::vector<Pattern> patterns_;
    struct HostAddress {
        std::uint64_t hash;
        bool v6;
        std::array<std::uint8_t, 16> ip;
    };
    std::vector<HostAddress> host_addresses_; // sorted by hash
    struct ClientNet {
        std::array<std::uint8_t, 16> net{};
        std::uint8_t bits = 0;
        bool v6 = false;
        bool negate = false;
    };
    struct ModifierRule {
        std::string domain; // lowercase, without "||" / "^"
        bool subdomain = false;
        bool allow = false;
        bool important = false;
        std::uint8_t list = 0;
        std::vector<std::uint16_t> dnstypes;
        bool dnstype_invert = false;
        std::vector<ClientNet> clients;
        std::int32_t rewrite_idx = -1;
        std::string text;
    };
    std::vector<ModifierRule> modifier_rules_;
    std::vector<DnsRewrite> dns_rewrites_;
    CompileStats stats_;

    // When loaded via load_mapped(), mmap_base_ owns the read-only mapping and
    // these spans point directly into its pages (zero copy).
    void* mmap_base_ = nullptr;
    std::size_t mmap_size_ = 0;
    std::span<const std::uint8_t> m_tags_;
    std::span<const std::uint32_t> m_entries_;
    std::span<const std::uint32_t> m_buckets_;
    std::span<const std::uint64_t> m_gram_bits_;
    std::span<const std::uint64_t> m_long_bits_;
    std::span<const std::uint64_t> m_short_bits_;
    std::span<const Gram> m_grams_long_;
    std::span<const Gram> m_grams_short_;
    std::span<const Gram> m_by_suffix_;
    std::span<const std::uint32_t> m_always_;
    std::span<const HostAddress> m_host_addresses_;
    std::span<const MappedPattern> m_patterns_;
    std::span<const MappedToken> m_tokens_;
    std::span<const char> m_strings_;
    std::vector<Regex> m_regexes_;
};

} // namespace blockhead
