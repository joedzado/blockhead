#include "blockhead/rules.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <bit>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <utility>

#include "blockhead/pages.hpp"

// The two hot loops have a 16-bytes-at-a-time form for ARM (NEON) and for
// x86 (SSE2, which every 64-bit x86 has). BLOCKHEAD_NO_SIMD forces the plain form,
// which the tests use to check all three give the same answers.
#if defined(__ARM_NEON) && !defined(BLOCKHEAD_NO_SIMD)
#define BLOCKHEAD_NEON 1
#include <arm_neon.h>
#elif defined(__SSE2__) && !defined(BLOCKHEAD_NO_SIMD)
#define BLOCKHEAD_SSE2 1
#include <emmintrin.h>
#endif

namespace blockhead {

namespace {

constexpr std::size_t k_max_host = 255;
constexpr unsigned k_gram_bits = 17;
constexpr std::size_t k_gram = 4;

// meta_ bits. The low two are the rank: a higher rank wins.
constexpr std::uint8_t k_allow = 1;
constexpr std::uint8_t k_important = 2;
constexpr std::uint8_t k_exact = 4;
constexpr unsigned k_list_shift = 3;
// No rule is both an exact-name rule and an exception, so this pair marks an
// entry that stands for pattern rules in by_suffix_.
constexpr std::uint8_t k_kind = k_exact | k_allow | k_important;
constexpr std::uint8_t k_pattern_mark = k_exact | k_allow;

// Character classes. Up to k_cls_percent a byte may sit in front of a "||"
// match; from k_cls_first_sep on it is a separator for "^".
constexpr std::uint8_t k_cls_percent = 39;
constexpr std::uint8_t k_cls_first_sep = 40;
constexpr std::uint8_t k_cls_other = 43;

constexpr std::array<std::uint8_t, 256> k_cls = [] {
    std::array<std::uint8_t, 256> t{};
    t.fill(k_cls_other);
    for (unsigned c = 'a'; c <= 'z'; ++c) {
        t[c] = static_cast<std::uint8_t>(c - 'a');
        // Names are lowercased before matching; an upper-case byte can only
        // come from a rule, where it means the same letter.
        t[c - 0x20U] = t[c];
    }
    for (unsigned c = '0'; c <= '9'; ++c) {
        t[c] = static_cast<std::uint8_t>(26 + c - '0');
    }
    t['-'] = 36;
    t['.'] = 37;
    t['_'] = 38;
    t['%'] = k_cls_percent;
    t[':'] = 40;
    t['/'] = 41;
    t['#'] = 42;
    return t;
}();

std::uint64_t load64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::uint32_t load32(const char* p) {
    std::uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::uint64_t mum(std::uint64_t a, std::uint64_t b) {
    const auto m = static_cast<unsigned __int128>(a) * b;
    return static_cast<std::uint64_t>(m) ^ static_cast<std::uint64_t>(m >> 64U);
}

constexpr std::uint64_t k_seed = 0x9E3779B97F4A7C15ULL;
constexpr std::uint64_t k_mul_a = 0xA0761D6478BD642FULL;
constexpr std::uint64_t k_mul_b = 0xE7037ED1A0B428DBULL;

// Hashes of every suffix of a name, built from the end in 8-byte words so the
// suffixes at each label start share one chain. Reads only the name's bytes.
struct SuffixHasher {
    const std::uint8_t* end;
    std::size_t size;
    std::array<std::uint64_t, (k_max_host / 8) + 2> chain;

    SuffixHasher(const std::uint8_t* name_end, std::size_t name_size) : end(name_end), size(name_size) {
        chain[0] = k_seed;
        for (std::size_t k = 0; k < size / 8; ++k) {
            chain[k + 1] = mum(chain[k] ^ load64(end - (8 * (k + 1))), k_mul_a);
        }
    }

    // The words cover the suffix's tail; `part` is its first len % 8 bytes.
    [[nodiscard]] std::uint64_t suffix(std::size_t len) const {
        const std::size_t words = len / 8;
        const std::size_t rest = len % 8;
        std::uint64_t part = 0;
        if (rest != 0) {
            if (len >= 8) {
                part = load64(end - len) & ((1ULL << (8 * rest)) - 1);
            } else if (size >= 8) {
                part = load64(end - 8) >> (8 * (8 - rest));
            } else {
                std::memcpy(&part, end - len, rest);
            }
        }
        return mum(chain[words] ^ part, k_mul_b ^ len);
    }
};

std::uint64_t hash_name(std::string_view name) {
    const auto* begin = reinterpret_cast<const std::uint8_t*>(name.data());
    return SuffixHasher(begin + name.size(), name.size()).suffix(name.size());
}

std::size_t line_of(std::uint64_t hash, unsigned shift) {
    return shift == 64 ? 0 : hash >> shift;
}

// The eight hash bits below the line number; 0 is kept for an empty slot.
std::uint8_t tag_of(std::uint64_t hash, unsigned shift) {
    const auto tag = static_cast<std::uint8_t>(hash >> (shift - 8));
    return tag == 0 ? 1 : tag;
}

// Calls fn(slot) for every slot among the first `count` that holds tag. It
// reads in steps of 16 bytes, so up to 15 bytes past the count.
template<typename Fn>
void for_each_tag(const std::uint8_t* tags, std::uint32_t count, std::uint8_t tag, Fn&& fn) {
#if defined(BLOCKHEAD_NEON)
    const uint8x16_t want = vdupq_n_u8(tag);
    for (std::uint32_t at = 0; at < count; at += 16) {
        const uint8x16_t eq = vceqq_u8(vld1q_u8(tags + at), want);
        // Four mask bits per byte.
        std::uint64_t mask = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)), 0);
        for (mask &= 0x1111111111111111ULL; mask != 0; mask &= mask - 1) {
            const std::uint32_t slot = at + (static_cast<std::uint32_t>(std::countr_zero(mask)) >> 2U);
            if (slot < count) {
                fn(slot);
            }
        }
    }
#elif defined(BLOCKHEAD_SSE2)
    const __m128i want = _mm_set1_epi8(static_cast<char>(tag));
    for (std::uint32_t at = 0; at < count; at += 16) {
        const __m128i eq = _mm_cmpeq_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(tags + at)), want);
        for (auto mask = static_cast<std::uint32_t>(_mm_movemask_epi8(eq)); mask != 0; mask &= mask - 1) {
            const std::uint32_t slot = at + static_cast<std::uint32_t>(std::countr_zero(mask));
            if (slot < count) {
                fn(slot);
            }
        }
    }
#else
    for (std::uint32_t slot = 0; slot < count; ++slot) {
        if (tags[slot] == tag) {
            fn(slot);
        }
    }
#endif
}

std::uint32_t gram_slot(std::uint32_t gram) {
    return (gram * 0x9E3779B1U) >> (32U - k_gram_bits);
}

constexpr std::size_t k_long = 8;
constexpr unsigned k_long_bits = 14;

std::uint32_t long_slot(std::uint64_t key) {
    return static_cast<std::uint32_t>((key * k_seed) >> (64U - k_long_bits));
}

std::uint64_t load64(const char* p) {
    std::uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void set_bit(std::vector<std::uint64_t>& bits, std::uint32_t slot) {
    bits[slot >> 6U] |= 1ULL << (slot & 63U);
}

bool test_bit(const std::uint64_t* bits, std::uint32_t slot) {
    return ((bits[slot >> 6U] >> (slot & 63U)) & 1U) != 0;
}

std::string_view trim(std::string_view s) {
    constexpr std::string_view k_space = " \t\r\n\v\f";
    const auto a = s.find_first_not_of(k_space);
    if (a == std::string_view::npos) {
        return {};
    }
    return s.substr(a, s.find_last_not_of(k_space) - a + 1);
}

bool is_comment(std::string_view line) {
    if (line.front() == '!') {
        return true;
    }
    if (line.front() != '#') {
        return false;
    }
    if (line.size() == 1) {
        return true;
    }
    constexpr std::array<std::string_view, 10> k_markers{"##",   "#@#",  "#?#",   "#@?#", "#$#",
                                                         "#@$#", "#$?#", "#@$?#", "#%#",  "#@%#"};
    return std::ranges::none_of(k_markers, [&](std::string_view m) { return line.starts_with(m); });
}

bool is_cosmetic(std::string_view line) {
    constexpr std::array<std::string_view, 12> k_markers{"##",   "#@#",   "#?#", "#@?#", "#$#", "#@$#",
                                                         "#$?#", "#@$?#", "#%#", "#@%#", "$$",  "$@$"};
    return std::ranges::any_of(k_markers, [&](std::string_view m) { return line.contains(m); });
}

// Go's isDomainName, which decides whether a bare line is a host rule.
bool is_domain_name(std::string_view s) {
    if (s.empty() || s.size() > 254) {
        return false;
    }
    char last = '.';
    bool non_numeric = false;
    std::size_t part = 0;
    for (const char c : s) {
        const auto u = static_cast<std::uint8_t>(c);
        if ((u | 0x20U) >= 'a' && (u | 0x20U) <= 'z') {
            non_numeric = true;
            ++part;
        } else if (c == '_') {
            non_numeric = true;
            ++part;
        } else if (c >= '0' && c <= '9') {
            ++part;
        } else if (c == '-') {
            if (last == '.') {
                return false;
            }
            ++part;
            non_numeric = true;
        } else if (c == '.') {
            if (last == '.' || last == '-' || part > 63 || part == 0) {
                return false;
            }
            part = 0;
        } else {
            return false;
        }
        last = c;
    }
    return last != '-' && part <= 63 && non_numeric;
}

std::string lower(std::string_view s) {
    std::string out(s);
    for (auto& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c | 0x20);
        }
    }
    return out;
}

// Bytes of a lowercase "||name^" rule that needs no further parsing.
constexpr std::array<bool, 256> k_plain_lower = [] {
    std::array<bool, 256> t{};
    for (unsigned c = 0; c < 256; ++c) {
        t[c] = k_cls[c] < k_cls_percent && (c < 'A' || c > 'Z');
    }
    return t;
}();

bool is_plain_name(std::string_view d) {
    return !d.empty() && d.size() <= k_max_host && d.front() != '.' &&
           std::ranges::all_of(d, [](char c) { return k_cls[static_cast<std::uint8_t>(c)] < k_cls_percent; });
}

bool parse_ip(std::string_view text, bool& v6, std::array<std::uint8_t, 16>& ip) {
    const std::string z(text);
    v6 = false;
    if (inet_pton(AF_INET, z.c_str(), ip.data()) == 1) {
        return true;
    }
    v6 = true;
    return inet_pton(AF_INET6, z.c_str(), ip.data()) == 1;
}

struct Parsed {
    std::string_view line;
    std::string pattern; // lowercased, except for a regex
    std::uint8_t list = 0;
    std::uint8_t rank = 0;
    bool badfilter = false;
    bool exact = false;
};

std::string negation_key(const Parsed& p) {
    std::string key(1, static_cast<char>('0' + p.rank));
    key += p.pattern;
    return key;
}

} // namespace

RuleSet RuleSet::compile(std::span<const ListInput> lists) {
    RuleSet set;
    CompileStats& st = set.stats_;
    std::vector<Parsed> parsed;
    std::size_t bytes = 0;
    for (const auto& l : lists) {
        bytes += l.text.size();
    }

    struct Plain {
        std::uint64_t hash;
        std::uint8_t meta;
    };
    // The big scratch vectors live in pages of their own, which go back to
    // the system when this function returns.
    using PlainVec = std::vector<Plain, PageAllocator<Plain>>;
    using FreqVec = std::vector<std::uint16_t, PageAllocator<std::uint16_t>>;
    PlainVec plain;
    FreqVec gram_freq(1U << k_gram_bits);
    // The plain names stand in for ordinary traffic when choosing which
    // bytes of a pattern rule are rarest. One name in eight is counted,
    // picked by its hash so the choice does not depend on how the work is
    // split.
    auto sample = [](FreqVec& freq, std::string_view name, std::uint64_t hash) {
        if ((hash & 7U) == 0) {
            for (std::size_t i = 0; i + k_gram <= name.size(); ++i) {
                auto& f = freq[gram_slot(load32(name.data() + i))];
                f = static_cast<std::uint16_t>(std::min<unsigned>(f + 1U, 0xFFFFU));
            }
        }
    };

    // Which label counts the names in the table have: a suffix of a host
    // name with any other count is not looked up.
    auto note_labels = [&](std::string_view name) {
        const auto labels = static_cast<unsigned>(std::ranges::count(name, '.')) + 1U;
        set.label_counts_ |= 1ULL << std::min(labels, 63U);
    };

    // The lists are cut at line ends into about one piece per core. Each
    // piece is scanned on its own: "||name^" lines are hashed on the spot and
    // every other line is set aside for the full parser below.
    struct Slow {
        std::string_view raw;
        std::uint8_t list;
    };
    struct Piece {
        std::string_view text;
        std::uint8_t list = 0;
        PlainVec plain;
        std::vector<Slow> slow;
        FreqVec freq;
        std::size_t lines = 0;
        std::size_t negated = 0;
        std::uint64_t label_counts = 0;
    };
    const unsigned cores = std::clamp(std::thread::hardware_concurrency(), 1U, 8U);
    const std::size_t piece_bytes = std::max<std::size_t>(bytes / cores, 64UL * 1024);
    std::vector<Piece> pieces;
    for (const auto& list : lists) {
        std::string_view rest = list.text;
        while (!rest.empty()) {
            std::size_t cut = rest.size();
            if (rest.size() > piece_bytes + (piece_bytes / 4)) {
                const auto nl = rest.find('\n', piece_bytes);
                cut = nl == std::string_view::npos ? rest.size() : nl + 1;
            }
            pieces.push_back({.text = rest.substr(0, cut), .list = list.id});
            rest.remove_prefix(cut);
        }
    }
    auto scan = [&](Piece& piece) {
        piece.plain.reserve(piece.text.size() / 20);
        piece.freq.assign(1U << k_gram_bits, 0);
        std::string_view rest = piece.text;
        while (!rest.empty()) {
            const auto nl = rest.find('\n');
            const std::string_view raw = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            if (raw.size() >= 4 && raw[0] == '|' && raw[1] == '|' && raw.back() == '^') {
                const std::string_view name = raw.substr(2, raw.size() - 3);
                if (name.size() <= k_max_host && name.front() != '.' &&
                    std::ranges::all_of(name, [](char c) { return k_plain_lower[static_cast<std::uint8_t>(c)]; })) {
                    ++piece.lines;
                    const std::uint64_t hash = hash_name(name);
                    piece.plain.push_back({hash, static_cast<std::uint8_t>(piece.list << k_list_shift)});
                    const auto labels = static_cast<unsigned>(std::ranges::count(name, '.')) + 1U;
                    piece.label_counts |= 1ULL << std::min(labels, 63U);
                    sample(piece.freq, name, hash);
                    continue;
                }
            }
            piece.slow.push_back({raw, piece.list});
        }
    };
    {
        std::atomic<std::size_t> next{0};
        auto work = [&] {
            for (std::size_t i = next.fetch_add(1); i < pieces.size(); i = next.fetch_add(1)) {
                scan(pieces[i]);
            }
        };
        std::vector<std::thread> helpers;
        for (std::size_t i = 1; i < std::min<std::size_t>(cores, pieces.size()); ++i) {
            helpers.emplace_back(work);
        }
        work();
        for (auto& h : helpers) {
            h.join();
        }
    }
    // A "||name^" line can be negated by a "||name^$badfilter" line anywhere
    // in the lists. Those lines went to the full parser's pile; find them
    // there and take the negated names back out.
    std::vector<Plain> negated_plain;
    for (const auto& piece : pieces) {
        for (const auto& slow : piece.slow) {
            constexpr std::string_view k_word = "badfilter";
            if (!slow.raw.contains(k_word)) {
                continue;
            }
            std::string_view line = trim(slow.raw);
            std::uint8_t rank = 0;
            if (line.starts_with("@@")) {
                rank |= k_allow;
                line.remove_prefix(2);
            }
            const auto dollar = line.rfind('$');
            if (dollar == std::string_view::npos || !line.starts_with("||") || dollar < 4 || line[dollar - 1] != '^') {
                continue;
            }
            bool negates = false;
            bool known = true;
            std::string_view options = line.substr(dollar + 1);
            while (!options.empty()) {
                const auto comma = options.find(',');
                const std::string_view opt = options.substr(0, comma);
                options = comma == std::string_view::npos ? std::string_view{} : options.substr(comma + 1);
                negates = negates || opt == k_word;
                rank |= opt == "important" ? k_important : 0;
                known = known && (opt == k_word || opt == "important");
            }
            const std::string name = lower(line.substr(2, dollar - 3));
            if (negates && known && is_plain_name(name)) {
                negated_plain.push_back({hash_name(name), rank});
            }
        }
    }

    auto unsupported = [&](std::string_view line) {
        ++st.unsupported;
        if (st.unsupported_samples.size() < 8) {
            st.unsupported_samples.emplace_back(line);
        }
    };

    for (auto& piece : pieces) {
        if (!negated_plain.empty()) {
            piece.negated = std::erase_if(piece.plain, [&](const Plain& e) {
                return std::ranges::any_of(negated_plain,
                                           [&](const Plain& n) { return n.meta == 0 && n.hash == e.hash; });
            });
        }
        st.lines += piece.lines;
        st.plain += piece.plain.size();
        st.negated += piece.negated;
        set.label_counts_ |= piece.label_counts;
        for (std::size_t i = 0; i < gram_freq.size(); ++i) {
            gram_freq[i] = static_cast<std::uint16_t>(std::min<unsigned>(gram_freq[i] + piece.freq[i], 0xFFFFU));
        }
    }

    for (const auto& piece : pieces) {
        for (const auto& slow : piece.slow) {
            const std::string_view raw = slow.raw;
            std::string_view line = trim(raw);
            if (line.empty() || is_comment(line)) {
                continue;
            }
            ++st.lines;
            if (is_cosmetic(line)) {
                ++st.cosmetic;
                continue;
            }
            Parsed p{.line = line, .list = slow.list};

            // Host-rule syntax comes first, as in the Go engine: a bare domain
            // name blocks exactly that name.
            std::string_view host_part = line;
            if (const auto hash = line.find('#'); hash != std::string_view::npos && hash > 0) {
                host_part = line.substr(0, hash - 1);
            }
            const auto space = host_part.find_first_of(" \t");
            if (space == std::string_view::npos) {
                if (is_domain_name(host_part)) {
                    // Taken as written: with a capital letter it can never
                    // equal a query name, which is always lowercase.
                    if (lower(host_part) == host_part) {
                        p.pattern = std::string(host_part);
                        p.exact = true;
                        parsed.push_back(std::move(p));
                    }
                    continue;
                }
            } else if (HostAddress address{.hash = 0, .v6 = false, .ip = {}};
                       parse_ip(host_part.substr(0, space), address.v6, address.ip)) {
                // A hosts-file line, "IP name name...": each name is blocked
                // exactly, and answered with that address unless it is the
                // all-zero one. A first word that only looks like an address
                // makes the line an ordinary rule, handled below.
                const bool unspecified = std::ranges::all_of(address.ip, [](std::uint8_t b) { return b == 0; });
                std::string_view rest_names = host_part.substr(space);
                while (!rest_names.empty()) {
                    const auto begin = rest_names.find_first_not_of(" \t");
                    if (begin == std::string_view::npos) {
                        break;
                    }
                    const auto end = rest_names.find_first_of(" \t", begin);
                    const std::string_view name =
                        rest_names.substr(begin, end == std::string_view::npos ? end : end - begin);
                    rest_names = end == std::string_view::npos ? std::string_view{} : rest_names.substr(end);
                    // Names are taken as written, with no check that they are
                    // well-formed; one that is not plain lowercase host
                    // characters can never equal a query name.
                    if (!is_plain_name(name)) {
                        continue;
                    }
                    Parsed named{.line = line, .list = slow.list};
                    named.pattern = std::string(name);
                    named.exact = true;
                    parsed.push_back(std::move(named));
                    if (!unspecified) {
                        address.hash = hash_name(name);
                        set.host_addresses_.push_back(address);
                    }
                }
                continue;
            }

            std::string_view body = line;
            if (body.starts_with("@@")) {
                p.rank |= k_allow;
                body.remove_prefix(2);
            }
            std::string_view options;
            const bool bare_regex =
                body.size() > 1 && body.front() == '/' && body.back() == '/' && !body.contains("replace=");
            if (!bare_regex) {
                for (std::size_t i = body.size(); i-- > 0;) {
                    if (body[i] == '$' && (i == 0 || body[i - 1] != '\\')) {
                        options = body.substr(i + 1);
                        body = body.substr(0, i);
                        break;
                    }
                }
            }
            bool ok = true;
            bool has_mod = false;
            std::vector<std::uint16_t> mod_dnstypes;
            bool mod_dnstype_invert = false;
            std::vector<RuleSet::ClientNet> mod_clients;
            std::optional<DnsRewrite> mod_rewrite;
            while (!options.empty()) {
                const auto comma = options.find(',');
                const std::string_view opt = options.substr(0, comma);
                options = comma == std::string_view::npos ? std::string_view{} : options.substr(comma + 1);
                if (opt == "important") {
                    p.rank |= k_important;
                } else if (opt == "badfilter") {
                    p.badfilter = true;
                } else if (opt.starts_with("dnstype=")) {
                    has_mod = true;
                    std::string_view val = opt.substr(8);
                    auto type_code = [](std::string_view t) -> std::uint16_t {
                        std::string u;
                        u.reserve(t.size());
                        for (char c : t) {
                            u.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 32) : c);
                        }
                        if (u == "A") { return 1; }
                        if (u == "NS") { return 2; }
                        if (u == "CNAME") { return 5; }
                        if (u == "SOA") { return 6; }
                        if (u == "PTR") { return 12; }
                        if (u == "MX") { return 15; }
                        if (u == "TXT") { return 16; }
                        if (u == "AAAA") { return 28; }
                        if (u == "SRV") { return 33; }
                        if (u == "SVCB") { return 64; }
                        if (u == "HTTPS") { return 65; }
                        if (u == "ANY") { return 255; }
                        return 0;
                    };
                    bool first = true;
                    while (!val.empty()) {
                        const auto bar = val.find('|');
                        std::string_view tok = val.substr(0, bar);
                        val = bar == std::string_view::npos ? std::string_view{} : val.substr(bar + 1);
                        if (!tok.empty() && tok.front() == '~') {
                            if (first) { mod_dnstype_invert = true; }
                            tok.remove_prefix(1);
                        }
                        first = false;
                        const std::uint16_t code = type_code(tok);
                        if (code == 0) { ok = false; break; }
                        mod_dnstypes.push_back(code);
                    }
                } else if (opt.starts_with("client=")) {
                    has_mod = true;
                    std::string_view val = opt.substr(7);
                    while (!val.empty()) {
                        const auto bar = val.find('|');
                        std::string_view tok = val.substr(0, bar);
                        val = bar == std::string_view::npos ? std::string_view{} : val.substr(bar + 1);
                        RuleSet::ClientNet cn{};
                        if (!tok.empty() && tok.front() == '~') {
                            cn.negate = true;
                            tok.remove_prefix(1);
                        }
                        if (!tok.empty() && tok.front() == '\'' && tok.back() == '\'' && tok.size() > 2) {
                            tok = tok.substr(1, tok.size() - 2);
                        }
                        const auto slash = tok.find('/');
                        const std::string ip(tok.substr(0, slash));
                        if (inet_pton(AF_INET, ip.c_str(), cn.net.data()) == 1) {
                            cn.v6 = false;
                            cn.bits = 32;
                        } else if (inet_pton(AF_INET6, ip.c_str(), cn.net.data()) == 1) {
                            cn.v6 = true;
                            cn.bits = 128;
                        } else {
                            ok = false;
                            break;
                        }
                        if (slash != std::string_view::npos) {
                            const std::string_view pref = tok.substr(slash + 1);
                            unsigned v = 0;
                            const unsigned maxb = cn.v6 ? 128U : 32U;
                            const auto [end, err] = std::from_chars(pref.data(), pref.data() + pref.size(), v);
                            if (err != std::errc{} || end != pref.data() + pref.size() || v > maxb) {
                                ok = false;
                                break;
                            }
                            cn.bits = static_cast<std::uint8_t>(v);
                        }
                        mod_clients.push_back(cn);
                    }
                } else if (opt.starts_with("dnsrewrite=")) {
                    has_mod = true;
                    std::string_view val = opt.substr(11);
                    DnsRewrite rw{};
                    if (val == "NXDOMAIN") {
                        rw.rcode = 3;
                    } else if (val == "REFUSED") {
                        rw.rcode = 5;
                    } else if (val == "NOERROR") {
                        rw.rcode = 0;
                    } else {
                        std::string_view parts[3];
                        int np = 0;
                        std::string_view rem = val;
                        while (np < 3) {
                            const auto sc = rem.find(';');
                            parts[np++] = rem.substr(0, sc);
                            if (sc == std::string_view::npos) { break; }
                            rem = rem.substr(sc + 1);
                        }
                        std::string_view rhs = (np == 3) ? parts[2] : parts[0];
                        if (np == 3) {
                            if (parts[0] == "NXDOMAIN") { rw.rcode = 3; }
                            else if (parts[0] == "REFUSED") { rw.rcode = 5; }
                            else { rw.rcode = 0; }
                            if (parts[1] == "A") { rw.rrtype = 1; }
                            else if (parts[1] == "AAAA") { rw.rrtype = 28; }
                            else if (parts[1] == "CNAME") { rw.rrtype = 5; }
                        }
                        const std::string rhs_s(rhs);
                        if (inet_pton(AF_INET, rhs_s.c_str(), rw.ip.data()) == 1) {
                            rw.rrtype = 1;
                        } else if (inet_pton(AF_INET6, rhs_s.c_str(), rw.ip.data()) == 1) {
                            rw.rrtype = 28;
                        } else if (!rhs_s.empty() && rhs_s.size() <= 253) {
                            rw.rrtype = 5;
                            rw.target = lower(rhs_s);
                            while (!rw.target.empty() && rw.target.back() == '.') {
                                rw.target.pop_back();
                            }
                        } else {
                            ok = false;
                        }
                    }
                    mod_rewrite = std::move(rw);
                } else {
                    ok = false;
                }
            }
            if (!ok || body.empty()) {
                unsupported(line);
                continue;
            }
            if (has_mod) {
                RuleSet::ModifierRule mr;
                std::string_view dom = body;
                if (dom.starts_with("||")) {
                    dom.remove_prefix(2);
                    mr.subdomain = true;
                }
                if (dom.ends_with("^")) {
                    dom.remove_suffix(1);
                }
                mr.domain = lower(dom);
                mr.allow = (p.rank & k_allow) != 0;
                mr.important = (p.rank & k_important) != 0;
                mr.list = p.list;
                mr.dnstypes = std::move(mod_dnstypes);
                mr.dnstype_invert = mod_dnstype_invert;
                mr.clients = std::move(mod_clients);
                mr.text = std::string(line);
                if (mod_rewrite.has_value()) {
                    mr.rewrite_idx = static_cast<std::int32_t>(set.dns_rewrites_.size());
                    set.dns_rewrites_.push_back(std::move(*mod_rewrite));
                }
                set.modifier_rules_.push_back(std::move(mr));
                ++st.pattern;
                continue;
            }
            const bool is_regex = body.size() > 1 && body.front() == '/' && body.back() == '/';
            p.pattern = is_regex ? std::string(body) : lower(body);
            if (p.pattern.ends_with("/*")) {
                p.pattern.replace(p.pattern.size() - 2, 2, "^");
            }
            if (body.size() < 3 || body == "||" || body == "|" || body == "*") {
                ++st.too_wide;
                continue;
            }
            parsed.push_back(std::move(p));
        }
    }

    std::unordered_set<std::string> negated;
    for (const auto& p : parsed) {
        if (p.badfilter) {
            negated.insert(negation_key(p));
        }
    }

    for (auto& p : parsed) {
        if (p.badfilter) {
            continue;
        }
        if (!negated.empty() && !p.exact && negated.contains(negation_key(p))) {
            ++st.negated;
            continue;
        }
        const auto meta = static_cast<std::uint8_t>(p.rank | (p.list << k_list_shift));
        if (p.exact) {
            ++st.exact;
            plain.push_back({hash_name(p.pattern), static_cast<std::uint8_t>(meta | k_exact)});
            note_labels(p.pattern);
            continue;
        }
        const std::string_view pat = p.pattern;
        if (pat.starts_with("||") && pat.ends_with('^') && is_plain_name(pat.substr(2, pat.size() - 3))) {
            const std::string_view name = pat.substr(2, pat.size() - 3);
            ++st.plain;
            plain.push_back({hash_name(name), meta});
            note_labels(name);
            continue;
        }

        Pattern rule{.text = std::string(p.line), .rank = p.rank, .list = p.list};
        std::vector<std::string> runs;
        if (pat.size() > 1 && pat.front() == '/' && pat.back() == '/') {
            auto re = Regex::compile(pat.substr(1, pat.size() - 2), true);
            if (!re) {
                unsupported(p.line);
                continue;
            }
            runs = re->required_runs();
            rule.regex.push_back(std::move(*re));
            ++st.regex;
        } else {
            std::string_view body = pat;
            rule.on_url = body.starts_with("||") || body.starts_with("http://") || body.starts_with("https://") ||
                          body.starts_with("://") || (body.front() == '/' && body.back() == '.');
            if (body.starts_with("||")) {
                rule.start = Start::label;
                body.remove_prefix(2);
            } else if (body.starts_with('|') && body.size() > 1) {
                rule.start = Start::begin;
                body.remove_prefix(1);
            }
            if (body.ends_with('|') && (body.size() > 1 || rule.start != Start::anywhere)) {
                rule.end_anchor = true;
                body.remove_suffix(1);
            }
            for (const char c : body) {
                if (c == '*') {
                    if (rule.tokens.empty() || rule.tokens.back().kind != Token::Kind::any) {
                        rule.tokens.push_back({.kind = Token::Kind::any, .literal = {}});
                    }
                } else if (c == '^') {
                    rule.tokens.push_back({.kind = Token::Kind::separator, .literal = {}});
                } else {
                    if (rule.tokens.empty() || rule.tokens.back().kind != Token::Kind::literal) {
                        rule.tokens.push_back({.kind = Token::Kind::literal, .literal = {}});
                    }
                    rule.tokens.back().literal.push_back(c);
                }
            }
            for (const auto& t : rule.tokens) {
                if (t.kind == Token::Kind::literal) {
                    runs.push_back(t.literal);
                }
            }
            ++st.pattern;
        }

        // Index entry: bytes every match has at a label start, from a dot or
        // a hyphen on, or up to a dot. A name is then probed only around its
        // dots and at its hyphens.
        // A URL rule is matched against "http://" + name, so its text up to
        // "://" is not part of the name.
        const bool url_text = rule.on_url && rule.start != Start::label;
        // Eight bytes beat four; within a length the rarer first four win.
        // Kinds of key, by where a name is probed for them: `head` at the
        // name's first byte and, with a dot in front, at every dot; `inner`
        // at a dot or hyphen; `dot_end` in the four bytes up to a dot.
        enum class Key : std::uint8_t { head, head_first_only, inner, dot_end };
        std::string best_gram;
        std::string_view best_head;
        Key best_kind = Key::inner;
        unsigned best_score = ~0U;
        auto offer = [&](std::string_view text, Key kind = Key::inner) {
            const std::size_t len = text.size() >= k_long ? k_long : k_gram;
            // The probe for dot_end runs only when some rule needs it, so
            // take it last.
            const unsigned score = gram_freq[gram_slot(load32(text.data()))] + (len == k_long ? 0U : 1U << 20U) +
                                   (kind == Key::dot_end ? 1U << 21U : 0U);
            if (score < best_score) {
                best_score = score;
                best_gram.assign(text.substr(0, len));
                best_kind = kind;
                best_head = text;
            }
        };
        if (!rule.regex.empty()) {
            if (const std::string fixed = rule.regex.front().fixed_prefix(); !fixed.empty()) {
                offer(fixed, Key::head_first_only);
            }
        } else if (!rule.tokens.empty() && rule.tokens.front().kind == Token::Kind::literal &&
                   (rule.start != Start::anywhere || url_text)) {
            std::string_view head = rule.tokens.front().literal;
            if (url_text) {
                const auto scheme = head.find("://");
                head = scheme == std::string_view::npos || rule.start != Start::anywhere ? std::string_view{}
                                                                                         : head.substr(scheme + 3);
            }
            head = head.substr(0, head.find_first_of(":/"));
            if (head.size() >= k_gram) {
                offer(head, rule.start == Start::label ? Key::head : Key::head_first_only);
            }
        }
        const bool anchored_regex = !rule.regex.empty() && rule.regex.front().anchored();
        for (const std::string_view run : runs) {
            std::size_t from = 0;
            while (from <= run.size()) {
                const std::size_t to = std::min(run.find_first_of(":/", from), run.size());
                const std::string_view piece = run.substr(from, to - from);
                from = to + 1;
                for (const char c : piece) {
                    rule.needs |= 1ULL << k_cls[static_cast<std::uint8_t>(c)];
                }
                // The prefix test of a start-anchored regex is sharper than a
                // dot entry such as ".com".
                for (std::size_t i = 0; !anchored_regex && i + k_gram <= piece.size(); ++i) {
                    if (piece[i] == '.' || piece[i] == '-') {
                        offer(piece.substr(i));
                    }
                    // Four bytes that end at a dot.
                    if (piece[i + k_gram - 1] == '.') {
                        offer(piece.substr(i, k_gram), Key::dot_end);
                    }
                }
            }
        }
        if (url_text) {
            rule.needs = 0;
        }
        const auto index = static_cast<std::uint32_t>(set.patterns_.size());
        // A rule that ends "name^" can only match a host name that ends in
        // that name, at a label start: file it under the name's hash. The
        // name is the whole literal when the rule starts at it, else what
        // follows the literal's first dot, if that is more than a bare TLD.
        if (rule.regex.empty() && rule.tokens.size() >= 2 && rule.tokens.back().kind == Token::Kind::separator &&
            rule.tokens[rule.tokens.size() - 2].kind == Token::Kind::literal) {
            std::string_view tail = rule.tokens[rule.tokens.size() - 2].literal;
            bool whole = rule.tokens.size() == 2 && rule.start != Start::anywhere && !url_text;
            if (const auto scheme = tail.find("://"); url_text && rule.tokens.size() == 2 &&
                                                      rule.start == Start::anywhere &&
                                                      scheme != std::string_view::npos) {
                tail = tail.substr(scheme + 3);
                whole = true;
            }
            if (!whole) {
                const auto dot = tail.find('.');
                tail = dot == std::string_view::npos ? std::string_view{} : tail.substr(dot + 1);
                whole = tail.contains('.');
            }
            if (whole && is_plain_name(tail) && tail.back() != '.') {
                const std::uint64_t hash = hash_name(tail);
                plain.push_back({hash, k_pattern_mark});
                note_labels(tail);
                // Most of these start "||text": the name must then have that
                // text at a label start, which four bytes can rule out.
                std::uint32_t head = 0;
                if (rule.start == Start::label && rule.tokens.front().kind == Token::Kind::literal &&
                    rule.tokens.front().literal.size() >= k_gram) {
                    head = load32(rule.tokens.front().literal.data());
                }
                set.by_suffix_.push_back({.key = hash, .pattern = index, .head = head});
                set.patterns_.push_back(std::move(rule));
                continue;
            }
        }
        if (best_gram.empty()) {
            set.always_.push_back(index);
            ++st.always;
        } else {
            auto add = [&](std::string_view key) {
                if (key.size() == k_long) {
                    set.grams_long_.push_back({.key = load64(key.data()), .pattern = index});
                } else {
                    set.grams_short_.push_back({.key = load32(key.data()), .pattern = index});
                }
            };
            add(best_gram);
            set.probe_dot_end_ = set.probe_dot_end_ || best_kind == Key::dot_end;
            if (best_kind == Key::head) {
                // After the first label the rule starts behind a dot, and
                // that is where a name is probed.
                const std::string dotted = "." + std::string(best_head.substr(0, k_long - 1));
                add(std::string_view(dotted).substr(0, dotted.size() >= k_long ? k_long : k_gram));
            }
        }
        set.patterns_.push_back(std::move(rule));
    }

    // Group by line with a counting pass instead of a sort. A line is the
    // 64 one-byte tags of the names whose hash starts with the line's
    // number, so a lookup reads one cache line and goes on to the full
    // hashes only on a tag match. A name several lists carry is kept twice:
    // a lookup sees both and the result is the same.
    std::vector<const PlainVec*> parts;
    std::size_t total = plain.size();
    for (const auto& piece : pieces) {
        parts.push_back(&piece.plain);
        total += piece.plain.size();
    }
    parts.push_back(&plain);
    unsigned bits = 0;
    while ((32ULL << bits) < total && bits < 26) {
        ++bits;
    }
    std::vector<std::uint32_t> cursor;
    while (true) {
        set.line_shift_ = 64 - bits;
        cursor.assign((1ULL << bits) + 1, 0);
        for (const auto* part : parts) {
            for (const auto& e : *part) {
                ++cursor[line_of(e.hash, set.line_shift_) + 1];
            }
        }
        if (std::ranges::max(cursor) <= k_line) {
            break;
        }
        ++bits;
    }
    for (std::size_t i = 1; i < cursor.size(); ++i) {
        cursor[i] += cursor[i - 1];
    }
    set.buckets_.assign(cursor.begin(), cursor.end());
    set.tags_.assign(total + k_line, 0);
    set.entries_.resize(total);
    for (const auto* part : parts) {
        for (const auto& e : *part) {
            const std::size_t line = line_of(e.hash, set.line_shift_);
            const std::uint32_t at = cursor[line]++;
            set.entries_[at] = (static_cast<std::uint32_t>(e.hash) << 8U) | e.meta;
            set.tags_[at] = tag_of(e.hash, set.line_shift_);
        }
    }

    // A rule that needs a byte no host name has is reached only on the
    // try-everything path for such names.
    std::erase_if(set.always_, [&](std::uint32_t i) { return (set.patterns_[i].needs >> k_cls_percent) != 0; });

    std::ranges::sort(set.by_suffix_, {}, &Gram::key);
    std::ranges::sort(set.grams_long_, {}, &Gram::key);
    std::ranges::sort(set.grams_short_, {}, &Gram::key);
    set.gram_bits_.assign((1U << k_gram_bits) / 64, 0);
    set.long_bits_.assign((1U << k_long_bits) / 64, 0);
    set.short_bits_.assign((1U << k_long_bits) / 64, 0);
    for (const auto& g : set.grams_long_) {
        set_bit(set.gram_bits_, gram_slot(static_cast<std::uint32_t>(g.key)));
        set_bit(set.long_bits_, long_slot(g.key));
    }
    for (const auto& g : set.grams_short_) {
        set_bit(set.gram_bits_, gram_slot(static_cast<std::uint32_t>(g.key)));
        set_bit(set.short_bits_, long_slot(g.key));
    }
    std::ranges::stable_sort(set.host_addresses_, {}, &HostAddress::hash);
    return set;
}

std::size_t RuleSet::addresses(std::string_view host, bool v6, std::span<std::array<std::uint8_t, 16>> out) const {
    const auto addrs = mmap_base_ != nullptr ? m_host_addresses_ : std::span<const HostAddress>(host_addresses_);
    if (addrs.empty()) {
        return 0;
    }
    const std::uint64_t hash = hash_name(host);
    std::size_t n = 0;
    for (auto it = std::ranges::lower_bound(addrs, hash, {}, &HostAddress::hash);
         it != addrs.end() && it->hash == hash && n < out.size(); ++it) {
        if (it->v6 == v6) {
            out[n++] = it->ip;
        }
    }
    return n;
}

std::size_t RuleSet::memory_bytes() const {
    if (mmap_base_ != nullptr) {
        return mmap_size_;
    }
    return (entries_.size() * sizeof(std::uint32_t)) + (buckets_.size() * sizeof(std::uint32_t)) + tags_.size() +
           ((gram_bits_.size() + long_bits_.size() + short_bits_.size()) * sizeof(std::uint64_t)) +
           ((grams_long_.size() + grams_short_.size() + by_suffix_.size()) * sizeof(Gram));
}

RuleSet::~RuleSet() {
    if (mmap_base_ != nullptr && mmap_size_ > 0) {
        munmap(mmap_base_, mmap_size_);
    }
}

RuleSet::RuleSet(RuleSet&& other) noexcept
    : tags_(std::move(other.tags_)), entries_(std::move(other.entries_)), buckets_(std::move(other.buckets_)),
      line_shift_(other.line_shift_), label_counts_(other.label_counts_), gram_bits_(std::move(other.gram_bits_)),
      long_bits_(std::move(other.long_bits_)), short_bits_(std::move(other.short_bits_)),
      grams_long_(std::move(other.grams_long_)), grams_short_(std::move(other.grams_short_)),
      by_suffix_(std::move(other.by_suffix_)), probe_dot_end_(other.probe_dot_end_), always_(std::move(other.always_)),
      patterns_(std::move(other.patterns_)), host_addresses_(std::move(other.host_addresses_)),
      modifier_rules_(std::move(other.modifier_rules_)), dns_rewrites_(std::move(other.dns_rewrites_)),
      stats_(std::move(other.stats_)), mmap_base_(other.mmap_base_), mmap_size_(other.mmap_size_),
      m_tags_(other.m_tags_), m_entries_(other.m_entries_), m_buckets_(other.m_buckets_),
      m_gram_bits_(other.m_gram_bits_), m_long_bits_(other.m_long_bits_), m_short_bits_(other.m_short_bits_),
      m_grams_long_(other.m_grams_long_), m_grams_short_(other.m_grams_short_), m_by_suffix_(other.m_by_suffix_),
      m_always_(other.m_always_), m_host_addresses_(other.m_host_addresses_), m_patterns_(other.m_patterns_),
      m_tokens_(other.m_tokens_), m_strings_(other.m_strings_), m_regexes_(std::move(other.m_regexes_)) {
    other.mmap_base_ = nullptr;
    other.mmap_size_ = 0;
}

RuleSet& RuleSet::operator=(RuleSet&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    if (mmap_base_ != nullptr && mmap_size_ > 0) {
        munmap(mmap_base_, mmap_size_);
    }
    tags_ = std::move(other.tags_);
    entries_ = std::move(other.entries_);
    buckets_ = std::move(other.buckets_);
    line_shift_ = other.line_shift_;
    label_counts_ = other.label_counts_;
    gram_bits_ = std::move(other.gram_bits_);
    long_bits_ = std::move(other.long_bits_);
    short_bits_ = std::move(other.short_bits_);
    grams_long_ = std::move(other.grams_long_);
    grams_short_ = std::move(other.grams_short_);
    by_suffix_ = std::move(other.by_suffix_);
    probe_dot_end_ = other.probe_dot_end_;
    always_ = std::move(other.always_);
    patterns_ = std::move(other.patterns_);
    host_addresses_ = std::move(other.host_addresses_);
    modifier_rules_ = std::move(other.modifier_rules_);
    dns_rewrites_ = std::move(other.dns_rewrites_);
    stats_ = std::move(other.stats_);
    mmap_base_ = other.mmap_base_;
    mmap_size_ = other.mmap_size_;
    m_tags_ = other.m_tags_;
    m_entries_ = other.m_entries_;
    m_buckets_ = other.m_buckets_;
    m_gram_bits_ = other.m_gram_bits_;
    m_long_bits_ = other.m_long_bits_;
    m_short_bits_ = other.m_short_bits_;
    m_grams_long_ = other.m_grams_long_;
    m_grams_short_ = other.m_grams_short_;
    m_by_suffix_ = other.m_by_suffix_;
    m_always_ = other.m_always_;
    m_host_addresses_ = other.m_host_addresses_;
    m_patterns_ = other.m_patterns_;
    m_tokens_ = other.m_tokens_;
    m_strings_ = other.m_strings_;
    m_regexes_ = std::move(other.m_regexes_);
    other.mmap_base_ = nullptr;
    other.mmap_size_ = 0;
    return *this;
}

namespace {

constexpr char k_idx_magic[8] = {'B', 'H', 'D', 'I', 'D', 'X', '0', '1'};
constexpr std::uint32_t k_idx_version = 4;
constexpr std::uint32_t k_idx_endian = 0x01020304U;
constexpr std::uint32_t k_no_regex = 0xFFFFFFFFU;

struct IdxHeader {
    char magic[8];
    std::uint32_t version;
    std::uint32_t endian;
    std::uint64_t total_size;
    std::uint64_t label_counts;
    std::uint32_t line_shift;
    std::uint32_t probe_dot_end;
    std::uint64_t n_plain;
    std::uint64_t n_exact;
    std::uint64_t n_pattern;
    std::uint64_t n_regex;
    std::uint64_t n_always;
    std::uint64_t n_tags;
    std::uint64_t n_entries;
    std::uint64_t n_buckets;
    std::uint64_t n_gram_bits;
    std::uint64_t n_long_bits;
    std::uint64_t n_short_bits;
    std::uint64_t n_grams_long;
    std::uint64_t n_grams_short;
    std::uint64_t n_by_suffix;
    std::uint64_t n_always_idx;
    std::uint64_t n_host_addrs;
    std::uint64_t n_patterns;
    std::uint64_t n_tokens;
    std::uint64_t n_strings;
    std::uint64_t patterns_bytes;
};

void pad_to(std::string& buf, std::size_t align) {
    const std::size_t rem = buf.size() % align;
    if (rem != 0) {
        buf.append(align - rem, '\0');
    }
}

template<typename T>
void append_span(std::string& buf, std::span<const T> s, std::size_t align = alignof(T)) {
    pad_to(buf, align);
    if (!s.empty()) {
        buf.append(reinterpret_cast<const char*>(s.data()), s.size_bytes());
    }
}

template<typename T>
bool take_span(const std::uint8_t* base, std::size_t total, std::size_t& off, std::uint64_t count,
               std::span<const T>& out, std::size_t align = alignof(T)) {
    const std::size_t rem = off % align;
    if (rem != 0) {
        off += align - rem;
    }
    if (off > total || count > (total - off) / sizeof(T)) {
        return false;
    }
    const std::size_t bytes = static_cast<std::size_t>(count) * sizeof(T);
    out = {reinterpret_cast<const T*>(base + off), static_cast<std::size_t>(count)};
    off += bytes;
    return true;
}

template<typename T>
void put_pod(std::string& out, const T& v) {
    out.append(reinterpret_cast<const char*>(&v), sizeof(v));
}

template<typename T>
bool get_pod(std::string_view& in, T& v) {
    if (in.size() < sizeof(T)) {
        return false;
    }
    std::memcpy(&v, in.data(), sizeof(T));
    in.remove_prefix(sizeof(T));
    return true;
}

} // namespace

bool RuleSet::save(const std::string& path) const {
    const auto tags = mmap_base_ != nullptr ? m_tags_ : std::span<const std::uint8_t>(tags_);
    const auto entries = mmap_base_ != nullptr ? m_entries_ : std::span<const std::uint32_t>(entries_);
    const auto buckets = mmap_base_ != nullptr ? m_buckets_ : std::span<const std::uint32_t>(buckets_);
    const auto gram_bits = mmap_base_ != nullptr ? m_gram_bits_ : std::span<const std::uint64_t>(gram_bits_);
    const auto long_bits = mmap_base_ != nullptr ? m_long_bits_ : std::span<const std::uint64_t>(long_bits_);
    const auto short_bits = mmap_base_ != nullptr ? m_short_bits_ : std::span<const std::uint64_t>(short_bits_);
    const auto grams_long = mmap_base_ != nullptr ? m_grams_long_ : std::span<const Gram>(grams_long_);
    const auto grams_short = mmap_base_ != nullptr ? m_grams_short_ : std::span<const Gram>(grams_short_);
    const auto by_suffix = mmap_base_ != nullptr ? m_by_suffix_ : std::span<const Gram>(by_suffix_);
    const auto always = mmap_base_ != nullptr ? m_always_ : std::span<const std::uint32_t>(always_);
    const auto host_addrs = mmap_base_ != nullptr ? m_host_addresses_ : std::span<const HostAddress>(host_addresses_);

    std::vector<MappedPattern> mp_owned;
    std::vector<MappedToken> mt_owned;
    std::string ms_owned;
    std::string pbuf;
    if (mmap_base_ != nullptr) {
        const auto n_re = static_cast<std::uint32_t>(m_regexes_.size());
        put_pod(pbuf, n_re);
        for (const auto& re : m_regexes_) {
            re.serialize(pbuf);
        }
    } else {
        std::vector<const Regex*> regexes;
        mp_owned.reserve(patterns_.size());
        for (const auto& p : patterns_) {
            MappedPattern mp{};
            mp.needs = p.needs;
            mp.tok_off = static_cast<std::uint32_t>(mt_owned.size());
            mp.tok_len = static_cast<std::uint32_t>(p.tokens.size());
            for (const auto& t : p.tokens) {
                MappedToken mt{};
                mt.kind = t.kind;
                mt.lit_off = static_cast<std::uint32_t>(ms_owned.size());
                mt.lit_len = static_cast<std::uint32_t>(t.literal.size());
                ms_owned.append(t.literal.data(), t.literal.size());
                mt_owned.push_back(mt);
            }
            mp.text_off = static_cast<std::uint32_t>(ms_owned.size());
            mp.text_len = static_cast<std::uint32_t>(p.text.size());
            ms_owned.append(p.text.data(), p.text.size());
            if (!p.regex.empty()) {
                mp.re_idx = static_cast<std::uint32_t>(regexes.size());
                regexes.push_back(&p.regex.front());
            } else {
                mp.re_idx = k_no_regex;
            }
            mp.start = p.start;
            mp.end_anchor = p.end_anchor ? 1 : 0;
            mp.on_url = p.on_url ? 1 : 0;
            mp.rank = p.rank;
            mp.list = p.list;
            mp_owned.push_back(mp);
        }
        const auto n_re = static_cast<std::uint32_t>(regexes.size());
        put_pod(pbuf, n_re);
        for (const Regex* re : regexes) {
            re->serialize(pbuf);
        }
    }
    const auto m_pats = mmap_base_ != nullptr ? m_patterns_ : std::span<const MappedPattern>(mp_owned);
    const auto m_toks = mmap_base_ != nullptr ? m_tokens_ : std::span<const MappedToken>(mt_owned);
    const auto m_strs = mmap_base_ != nullptr ? m_strings_ : std::span<const char>(ms_owned.data(), ms_owned.size());
    const auto n_rw = static_cast<std::uint32_t>(dns_rewrites_.size());
    put_pod(pbuf, n_rw);
    for (const auto& rw : dns_rewrites_) {
        put_pod(pbuf, rw.rcode);
        put_pod(pbuf, rw.rrtype);
        put_pod(pbuf, rw.ip);
        const auto tlen = static_cast<std::uint32_t>(rw.target.size());
        put_pod(pbuf, tlen);
        pbuf.append(rw.target.data(), tlen);
    }
    const auto n_mod = static_cast<std::uint32_t>(modifier_rules_.size());
    put_pod(pbuf, n_mod);
    for (const auto& mr : modifier_rules_) {
        const auto dlen = static_cast<std::uint32_t>(mr.domain.size());
        put_pod(pbuf, dlen);
        pbuf.append(mr.domain.data(), dlen);
        const std::uint8_t flags = static_cast<std::uint8_t>((mr.subdomain ? 1U : 0U) | (mr.allow ? 2U : 0U) |
                                                             (mr.important ? 4U : 0U) | (mr.dnstype_invert ? 8U : 0U));
        put_pod(pbuf, flags);
        put_pod(pbuf, mr.list);
        put_pod(pbuf, mr.rewrite_idx);
        const auto nt = static_cast<std::uint32_t>(mr.dnstypes.size());
        put_pod(pbuf, nt);
        for (const auto dt : mr.dnstypes) {
            put_pod(pbuf, dt);
        }
        const auto nc = static_cast<std::uint32_t>(mr.clients.size());
        put_pod(pbuf, nc);
        for (const auto& cn : mr.clients) {
            put_pod(pbuf, cn.net);
            put_pod(pbuf, cn.bits);
            const std::uint8_t cflags = static_cast<std::uint8_t>((cn.v6 ? 1U : 0U) | (cn.negate ? 2U : 0U));
            put_pod(pbuf, cflags);
        }
        const auto xlen = static_cast<std::uint32_t>(mr.text.size());
        put_pod(pbuf, xlen);
        pbuf.append(mr.text.data(), xlen);
    }

    IdxHeader hdr{};
    std::memcpy(hdr.magic, k_idx_magic, sizeof(k_idx_magic));
    hdr.version = k_idx_version;
    hdr.endian = k_idx_endian;
    hdr.label_counts = label_counts_;
    hdr.line_shift = line_shift_;
    hdr.probe_dot_end = probe_dot_end_ ? 1 : 0;
    hdr.n_plain = stats_.plain;
    hdr.n_exact = stats_.exact;
    hdr.n_pattern = stats_.pattern;
    hdr.n_regex = stats_.regex;
    hdr.n_always = stats_.always;
    hdr.n_tags = tags.size();
    hdr.n_entries = entries.size();
    hdr.n_buckets = buckets.size();
    hdr.n_gram_bits = gram_bits.size();
    hdr.n_long_bits = long_bits.size();
    hdr.n_short_bits = short_bits.size();
    hdr.n_grams_long = grams_long.size();
    hdr.n_grams_short = grams_short.size();
    hdr.n_by_suffix = by_suffix.size();
    hdr.n_always_idx = always.size();
    hdr.n_host_addrs = host_addrs.size();
    hdr.n_patterns = m_pats.size();
    hdr.n_tokens = m_toks.size();
    hdr.n_strings = m_strs.size();
    hdr.patterns_bytes = pbuf.size();

    std::string buf;
    buf.reserve(sizeof(hdr) + tags.size() + entries.size_bytes() + buckets.size_bytes() + gram_bits.size_bytes() +
                long_bits.size_bytes() + short_bits.size_bytes() + grams_long.size_bytes() + grams_short.size_bytes() +
                by_suffix.size_bytes() + always.size_bytes() + host_addrs.size_bytes() + m_pats.size_bytes() +
                m_toks.size_bytes() + m_strs.size_bytes() + pbuf.size() + 256);
    buf.append(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    append_span(buf, tags, 64);
    append_span(buf, entries, 64);
    append_span(buf, buckets, 64);
    append_span(buf, gram_bits, 8);
    append_span(buf, long_bits, 8);
    append_span(buf, short_bits, 8);
    append_span(buf, grams_long, 8);
    append_span(buf, grams_short, 8);
    append_span(buf, by_suffix, 8);
    append_span(buf, always, 8);
    append_span(buf, host_addrs, 8);
    append_span(buf, m_pats, 8);
    append_span(buf, m_toks, 4);
    append_span(buf, m_strs, 1);
    pad_to(buf, 8);
    buf.append(pbuf);
    hdr.total_size = buf.size();
    std::memcpy(buf.data(), &hdr, sizeof(hdr));

    const std::string tmp = path + ".tmp";
    const int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return false;
    }
    std::size_t written = 0;
    while (written < buf.size()) {
        const ssize_t n = write(fd, buf.data() + written, buf.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        written += static_cast<std::size_t>(n);
    }
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

std::optional<RuleSet> RuleSet::load_mapped(const std::string& path) {
    const int fd = open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return std::nullopt;
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(IdxHeader))) {
        close(fd);
        return std::nullopt;
    }
    const auto size = static_cast<std::size_t>(st.st_size);
    void* base = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (base == MAP_FAILED) {
        return std::nullopt;
    }

    RuleSet rs;
    rs.mmap_base_ = base;
    rs.mmap_size_ = size;

    IdxHeader hdr{};
    std::memcpy(&hdr, base, sizeof(hdr));
    if (std::memcmp(hdr.magic, k_idx_magic, sizeof(k_idx_magic)) != 0 || hdr.version != k_idx_version ||
        hdr.endian != k_idx_endian || hdr.total_size != size || hdr.line_shift > 64) {
        return std::nullopt;
    }
    rs.label_counts_ = hdr.label_counts;
    rs.line_shift_ = hdr.line_shift;
    rs.probe_dot_end_ = hdr.probe_dot_end != 0;
    rs.stats_.plain = hdr.n_plain;
    rs.stats_.exact = hdr.n_exact;
    rs.stats_.pattern = hdr.n_pattern;
    rs.stats_.regex = hdr.n_regex;
    rs.stats_.always = hdr.n_always;

    const auto* bytes = static_cast<const std::uint8_t*>(base);
    std::size_t off = sizeof(hdr);
    if (!take_span(bytes, size, off, hdr.n_tags, rs.m_tags_, 64) ||
        !take_span(bytes, size, off, hdr.n_entries, rs.m_entries_, 64) ||
        !take_span(bytes, size, off, hdr.n_buckets, rs.m_buckets_, 64) ||
        !take_span(bytes, size, off, hdr.n_gram_bits, rs.m_gram_bits_, 8) ||
        !take_span(bytes, size, off, hdr.n_long_bits, rs.m_long_bits_, 8) ||
        !take_span(bytes, size, off, hdr.n_short_bits, rs.m_short_bits_, 8) ||
        !take_span(bytes, size, off, hdr.n_grams_long, rs.m_grams_long_, 8) ||
        !take_span(bytes, size, off, hdr.n_grams_short, rs.m_grams_short_, 8) ||
        !take_span(bytes, size, off, hdr.n_by_suffix, rs.m_by_suffix_, 8) ||
        !take_span(bytes, size, off, hdr.n_always_idx, rs.m_always_, 8) ||
        !take_span(bytes, size, off, hdr.n_host_addrs, rs.m_host_addresses_, 8) ||
        !take_span(bytes, size, off, hdr.n_patterns, rs.m_patterns_, 8) ||
        !take_span(bytes, size, off, hdr.n_tokens, rs.m_tokens_, 4) ||
        !take_span(bytes, size, off, hdr.n_strings, rs.m_strings_, 1)) {
        return std::nullopt;
    }
    const std::size_t rem = off % 8;
    if (rem != 0) {
        off += 8 - rem;
    }
    if (off + hdr.patterns_bytes != size) {
        return std::nullopt;
    }
    std::string_view pview(reinterpret_cast<const char*>(bytes + off), static_cast<std::size_t>(hdr.patterns_bytes));
    std::uint32_t n_re = 0;
    if (!get_pod(pview, n_re) || n_re > 65536) {
        return std::nullopt;
    }
    rs.m_regexes_.reserve(n_re);
    for (std::uint32_t r = 0; r < n_re; ++r) {
        auto re = Regex::deserialize(pview);
        if (!re) {
            return std::nullopt;
        }
        rs.m_regexes_.push_back(std::move(*re));
    }
    std::uint32_t n_rw = 0;
    if (!get_pod(pview, n_rw) || n_rw > 65536) {
        return std::nullopt;
    }
    rs.dns_rewrites_.reserve(n_rw);
    for (std::uint32_t i = 0; i < n_rw; ++i) {
        DnsRewrite rw;
        std::uint32_t tlen = 0;
        if (!get_pod(pview, rw.rcode) || !get_pod(pview, rw.rrtype) || !get_pod(pview, rw.ip) ||
            !get_pod(pview, tlen) || tlen > 4096 || pview.size() < tlen) {
            return std::nullopt;
        }
        rw.target.assign(pview.data(), tlen);
        pview.remove_prefix(tlen);
        rs.dns_rewrites_.push_back(std::move(rw));
    }
    std::uint32_t n_mod = 0;
    if (!get_pod(pview, n_mod) || n_mod > 65536) {
        return std::nullopt;
    }
    rs.modifier_rules_.reserve(n_mod);
    for (std::uint32_t i = 0; i < n_mod; ++i) {
        ModifierRule mr;
        std::uint32_t dlen = 0;
        std::uint8_t flags = 0;
        if (!get_pod(pview, dlen) || dlen > 4096 || pview.size() < dlen) {
            return std::nullopt;
        }
        mr.domain.assign(pview.data(), dlen);
        pview.remove_prefix(dlen);
        if (!get_pod(pview, flags) || !get_pod(pview, mr.list) || !get_pod(pview, mr.rewrite_idx)) {
            return std::nullopt;
        }
        if (mr.rewrite_idx >= 0 && static_cast<std::size_t>(mr.rewrite_idx) >= rs.dns_rewrites_.size()) {
            return std::nullopt;
        }
        mr.subdomain = (flags & 1U) != 0;
        mr.allow = (flags & 2U) != 0;
        mr.important = (flags & 4U) != 0;
        mr.dnstype_invert = (flags & 8U) != 0;
        std::uint32_t nt = 0;
        if (!get_pod(pview, nt) || nt > 64) {
            return std::nullopt;
        }
        mr.dnstypes.resize(nt);
        for (auto& dt : mr.dnstypes) {
            if (!get_pod(pview, dt)) {
                return std::nullopt;
            }
        }
        std::uint32_t nc = 0;
        if (!get_pod(pview, nc) || nc > 256) {
            return std::nullopt;
        }
        mr.clients.resize(nc);
        for (auto& cn : mr.clients) {
            std::uint8_t cflags = 0;
            if (!get_pod(pview, cn.net) || !get_pod(pview, cn.bits) || !get_pod(pview, cflags)) {
                return std::nullopt;
            }
            cn.v6 = (cflags & 1U) != 0;
            cn.negate = (cflags & 2U) != 0;
        }
        std::uint32_t xlen = 0;
        if (!get_pod(pview, xlen) || xlen > 4096 || pview.size() < xlen) {
            return std::nullopt;
        }
        mr.text.assign(pview.data(), xlen);
        pview.remove_prefix(xlen);
        rs.modifier_rules_.push_back(std::move(mr));
    }
    if (!pview.empty()) {
        return std::nullopt;
    }
    // Sanity-check mapped table sizes and bounds so a malformed index cannot OOB in match().
    if (!rs.m_entries_.empty() && rs.m_tags_.size() < rs.m_entries_.size() + k_line) {
        return std::nullopt;
    }
    if (rs.line_shift_ < 64) {
        if (rs.line_shift_ < 32) {
            return std::nullopt;
        }
        const std::size_t want_buckets = (std::size_t{1} << (64U - rs.line_shift_)) + 1U;
        if (rs.m_buckets_.size() != want_buckets) {
            return std::nullopt;
        }
        for (std::size_t i = 0; i + 1 < rs.m_buckets_.size(); ++i) {
            if (rs.m_buckets_[i] > rs.m_buckets_[i + 1] || rs.m_buckets_[i + 1] > rs.m_entries_.size()) {
                return std::nullopt;
            }
        }
    } else if (!rs.m_buckets_.empty()) {
        if (rs.m_buckets_.size() < 2 || rs.m_buckets_[0] > rs.m_buckets_[1] ||
            rs.m_buckets_[1] > rs.m_entries_.size()) {
            return std::nullopt;
        }
    }
    if (!rs.m_gram_bits_.empty() && rs.m_gram_bits_.size() != (1ULL << (k_gram_bits - 6U))) {
        return std::nullopt;
    }
    if (!rs.m_long_bits_.empty() && rs.m_long_bits_.size() != (1ULL << (k_long_bits - 6U))) {
        return std::nullopt;
    }
    if (!rs.m_short_bits_.empty() && rs.m_short_bits_.size() != (1ULL << (k_long_bits - 6U))) {
        return std::nullopt;
    }
    // Sanity-check mapped pattern spans and indices.
    for (const auto& mp : rs.m_patterns_) {
        if (mp.tok_off > rs.m_tokens_.size() || mp.tok_len > rs.m_tokens_.size() - mp.tok_off ||
            mp.text_off > rs.m_strings_.size() || mp.text_len > rs.m_strings_.size() - mp.text_off ||
            (mp.re_idx != k_no_regex && mp.re_idx >= rs.m_regexes_.size())) {
            return std::nullopt;
        }
    }
    for (const auto& mt : rs.m_tokens_) {
        if (mt.lit_off > rs.m_strings_.size() || mt.lit_len > rs.m_strings_.size() - mt.lit_off) {
            return std::nullopt;
        }
    }
    const std::size_t n_pats = rs.m_patterns_.size();
    for (const auto& g : rs.m_grams_long_) {
        if (g.pattern >= n_pats) {
            return std::nullopt;
        }
    }
    for (const auto& g : rs.m_grams_short_) {
        if (g.pattern >= n_pats) {
            return std::nullopt;
        }
    }
    for (const auto& g : rs.m_by_suffix_) {
        if (g.pattern >= n_pats) {
            return std::nullopt;
        }
    }
    for (const auto idx : rs.m_always_) {
        if (idx >= n_pats) {
            return std::nullopt;
        }
    }
    return rs;
}

namespace {

// The 16-bytes-at-a-time scan for names of up to 64 bytes. It reports
// letters coarsely: every letter class is set, which only makes a rule's
// needs test pass more often.
// Returns false, having done nothing, where it does not apply.
bool scan_wide([[maybe_unused]] const std::uint8_t* name, [[maybe_unused]] std::size_t len,
               [[maybe_unused]] std::uint64_t& seen, [[maybe_unused]] std::uint64_t& hyphens,
               [[maybe_unused]] std::array<std::uint16_t, k_max_host + 2>& starts,
               [[maybe_unused]] std::size_t& n_starts) {
#if defined(BLOCKHEAD_NEON)
    if (len > 64) {
        return false;
    }
    constexpr std::uint64_t k_letters = (1ULL << 26U) - 1;
    // 1 << digit, split over two tables of byte-wide bits; any other byte
    // indexes a zero.
    const uint8x16_t low_bit = vcombine_u8(vcreate_u8(0x8040201008040201ULL), vdup_n_u8(0));
    const uint8x16_t high_bit = vcombine_u8(vdup_n_u8(0), vcreate_u8(0x0201ULL));
    const uint8x16_t weights = vcombine_u8(vcreate_u8(0x8040201008040201ULL), vcreate_u8(0x8040201008040201ULL));
    auto mask_of = [&](uint8x16_t eq) {
        const uint8x16_t bits = vandq_u8(eq, weights);
        return static_cast<std::uint64_t>(vaddv_u8(vget_low_u8(bits))) |
               (static_cast<std::uint64_t>(vaddv_u8(vget_high_u8(bits))) << 8U);
    };
    std::uint64_t dots = 0;
    uint8x16_t digits_low = vdupq_n_u8(0);
    uint8x16_t digits_high = vdupq_n_u8(0);
    uint8x16_t any_under = vdupq_n_u8(0);
    uint8x16_t any_other = vdupq_n_u8(0);
    auto chunk = [&](uint8x16_t v, std::size_t at) {
        const uint8x16_t dot = vceqq_u8(v, vdupq_n_u8('.'));
        const uint8x16_t hyphen = vceqq_u8(v, vdupq_n_u8('-'));
        const uint8x16_t under = vceqq_u8(v, vdupq_n_u8('_'));
        const uint8x16_t digit = vcltq_u8(vsubq_u8(v, vdupq_n_u8('0')), vdupq_n_u8(10));
        const uint8x16_t letter = vcltq_u8(vsubq_u8(v, vdupq_n_u8('a')), vdupq_n_u8(26));
        const uint8x16_t number = vsubq_u8(v, vdupq_n_u8('0'));
        digits_low = vorrq_u8(digits_low, vqtbl1q_u8(low_bit, number));
        digits_high = vorrq_u8(digits_high, vqtbl1q_u8(high_bit, number));
        any_under = vorrq_u8(any_under, under);
        any_other = vornq_u8(any_other, vorrq_u8(vorrq_u8(dot, hyphen), vorrq_u8(under, vorrq_u8(digit, letter))));
        dots |= mask_of(dot) << at;
        hyphens |= mask_of(hyphen) << at;
    };
    std::size_t at = 0;
    for (; at + 16 <= len; at += 16) {
        chunk(vld1q_u8(name + at), at);
    }
    if (at < len) {
        if (len >= 16) {
            // The last 16 bytes overlap what was done; the same bits again.
            chunk(vld1q_u8(name + len - 16), len - 16);
        } else {
            std::array<std::uint8_t, 16> tail;
            tail.fill('a');
            for (std::size_t i = 0; i < len; ++i) {
                tail[i] = name[i];
            }
            chunk(vld1q_u8(tail.data()), 0);
        }
    }
    seen = k_letters | (1ULL << k_cls['.']);
    auto fold = [](uint8x16_t bytes) {
        std::uint64_t x =
            vgetq_lane_u64(vreinterpretq_u64_u8(bytes), 0) | vgetq_lane_u64(vreinterpretq_u64_u8(bytes), 1);
        x |= x >> 32U;
        x |= x >> 16U;
        x |= x >> 8U;
        return x & 0xFFU;
    };
    seen |= (fold(digits_low) | (fold(digits_high) << 8U)) << 26U;
    seen |= vmaxvq_u8(any_under) != 0 ? 1ULL << k_cls['_'] : 0;
    seen |= hyphens != 0 ? 1ULL << k_cls['-'] : 0;
    seen |= vmaxvq_u8(any_other) != 0 ? 1ULL << k_cls_other : 0;
    for (; dots != 0; dots &= dots - 1) {
        starts[n_starts++] = static_cast<std::uint16_t>(std::countr_zero(dots) + 1);
    }
    return true;
#elif defined(BLOCKHEAD_SSE2)
    if (len > 64) {
        return false;
    }
    constexpr std::uint64_t k_letters = (1ULL << 26U) - 1;
    std::uint64_t dots = 0;
    std::uint64_t digits = 0; // exact: bit d for digit d
    unsigned any_under = 0;
    unsigned any_other = 0;
    auto bits = [](__m128i eq) {
        return static_cast<std::uint64_t>(static_cast<std::uint32_t>(_mm_movemask_epi8(eq)));
    };
    // SSE2 compares bytes as signed; "x <= limit" unsigned is min(x, limit) == x.
    auto at_most = [](__m128i x, char limit) { return _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(limit)), x); };
    auto chunk = [&](const std::uint8_t* bytes, std::size_t at) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(bytes));
        const __m128i dot = _mm_cmpeq_epi8(v, _mm_set1_epi8('.'));
        const __m128i hyphen = _mm_cmpeq_epi8(v, _mm_set1_epi8('-'));
        const __m128i under = _mm_cmpeq_epi8(v, _mm_set1_epi8('_'));
        const __m128i digit = at_most(_mm_sub_epi8(v, _mm_set1_epi8('0')), 9);
        const __m128i letter = at_most(_mm_sub_epi8(v, _mm_set1_epi8('a')), 25);
        dots |= bits(dot) << at;
        hyphens |= bits(hyphen) << at;
        any_under |= static_cast<unsigned>(bits(under));
        const __m128i known = _mm_or_si128(_mm_or_si128(dot, hyphen), _mm_or_si128(under, _mm_or_si128(digit, letter)));
        any_other |= static_cast<unsigned>(bits(known)) ^ 0xFFFFU;
        for (std::uint64_t m = bits(digit); m != 0; m &= m - 1) {
            digits |= 1ULL << static_cast<unsigned>(bytes[std::countr_zero(m)] - '0');
        }
    };
    std::size_t at = 0;
    for (; at + 16 <= len; at += 16) {
        chunk(name + at, at);
    }
    if (at < len) {
        if (len >= 16) {
            // The last 16 bytes overlap what was done; the same bits again.
            chunk(name + len - 16, len - 16);
        } else {
            std::array<std::uint8_t, 16> tail;
            tail.fill('a');
            for (std::size_t i = 0; i < len; ++i) {
                tail[i] = name[i];
            }
            chunk(tail.data(), 0);
        }
    }
    seen = k_letters | (1ULL << k_cls['.']);
    seen |= digits << 26U;
    seen |= any_under != 0 ? 1ULL << k_cls['_'] : 0;
    seen |= hyphens != 0 ? 1ULL << k_cls['-'] : 0;
    seen |= any_other != 0 ? 1ULL << k_cls_other : 0;
    for (; dots != 0; dots &= dots - 1) {
        starts[n_starts++] = static_cast<std::uint16_t>(std::countr_zero(dots) + 1);
    }
    return true;
#else
    return false;
#endif
}

bool is_separator(char c) {
    return k_cls[static_cast<std::uint8_t>(c)] >= k_cls_first_sep;
}

} // namespace

bool RuleSet::pattern_matches(const Pattern& p, std::string_view host, std::uint32_t valid_prefix) const {
    if (!p.regex.empty()) {
        return p.regex.front().search(host);
    }
    std::array<char, k_max_host + 8> url_buf{};
    std::string_view subject = host;
    if (p.on_url && p.start != Start::label) {
        std::memcpy(url_buf.data(), "http://", 7);
        std::memcpy(url_buf.data() + 7, host.data(), host.size());
        subject = {url_buf.data(), host.size() + 7};
    }
    const auto& tokens = p.tokens;
    auto here = [&](this auto&& self, std::size_t ti, std::size_t si) -> bool {
        if (ti == tokens.size()) {
            return !p.end_anchor || si == subject.size();
        }
        const Token& t = tokens[ti];
        switch (t.kind) {
            case Token::Kind::literal:
                return subject.substr(si).starts_with(t.literal) && self(ti + 1, si + t.literal.size());
            case Token::Kind::separator:
                if (si < subject.size() && is_separator(subject[si]) && self(ti + 1, si + 1)) {
                    return true;
                }
                return si == subject.size() && self(ti + 1, si);
            case Token::Kind::any:
                for (std::size_t s = si; s <= subject.size(); ++s) {
                    if (self(ti + 1, s)) {
                        return true;
                    }
                }
                return false;
        }
        return false;
    };
    if (p.start == Start::begin) {
        return here(0, 0);
    }
    for (std::size_t s = 0; s <= subject.size(); ++s) {
        // "||" may start at the name, or after a dot with at least one
        // byte before it and only name bytes in front.
        if (p.start == Start::label && s != 0 && (s < 2 || subject[s - 1] != '.' || s > valid_prefix)) {
            continue;
        }
        if (here(0, s)) {
            return true;
        }
    }
    return false;
}

bool RuleSet::pattern_matches_mapped(const MappedPattern& p, std::string_view host, std::uint32_t valid_prefix) const {
    if (p.re_idx != k_no_regex) {
        return m_regexes_[p.re_idx].search(host);
    }
    std::array<char, k_max_host + 8> url_buf{};
    std::string_view subject = host;
    if (p.on_url != 0 && p.start != Start::label) {
        std::memcpy(url_buf.data(), "http://", 7);
        std::memcpy(url_buf.data() + 7, host.data(), host.size());
        subject = {url_buf.data(), host.size() + 7};
    }
    const auto tokens = m_tokens_.subspan(p.tok_off, p.tok_len);
    const char* strs = m_strings_.data();
    auto here = [&](this auto&& self, std::size_t ti, std::size_t si) -> bool {
        if (ti == tokens.size()) {
            return p.end_anchor == 0 || si == subject.size();
        }
        const MappedToken& t = tokens[ti];
        switch (t.kind) {
            case Token::Kind::literal: {
                const std::string_view lit(strs + t.lit_off, t.lit_len);
                return subject.substr(si).starts_with(lit) && self(ti + 1, si + lit.size());
            }
            case Token::Kind::separator:
                if (si < subject.size() && is_separator(subject[si]) && self(ti + 1, si + 1)) {
                    return true;
                }
                return si == subject.size() && self(ti + 1, si);
            case Token::Kind::any:
                for (std::size_t s = si; s <= subject.size(); ++s) {
                    if (self(ti + 1, s)) {
                        return true;
                    }
                }
                return false;
        }
        return false;
    };
    if (p.start == Start::begin) {
        return here(0, 0);
    }
    for (std::size_t s = 0; s <= subject.size(); ++s) {
        if (p.start == Start::label && s != 0 && (s < 2 || subject[s - 1] != '.' || s > valid_prefix)) {
            continue;
        }
        if (here(0, s)) {
            return true;
        }
    }
    return false;
}

void RuleSet::consider(const Pattern& p, std::uint32_t index, std::string_view host, std::uint32_t valid_prefix,
                       int& best_rank, Verdict& best) const {
    if (p.rank > best_rank && pattern_matches(p, host, valid_prefix)) {
        best_rank = p.rank;
        best = {.action = (p.rank & k_allow) != 0 ? Action::allow : Action::block,
                .list = p.list,
                .rule = index,
                .important = (p.rank & k_important) != 0};
    }
}

void RuleSet::consider_idx(std::uint32_t index, std::string_view host, std::uint32_t valid_prefix, int& best_rank,
                           Verdict& best) const {
    if (mmap_base_ != nullptr) {
        const MappedPattern& p = m_patterns_[index];
        if (p.rank > best_rank && pattern_matches_mapped(p, host, valid_prefix)) {
            best_rank = p.rank;
            best = {.action = (p.rank & k_allow) != 0 ? Action::allow : Action::block,
                    .list = p.list,
                    .rule = index,
                    .important = (p.rank & k_important) != 0};
        }
        return;
    }
    consider(patterns_[index], index, host, valid_prefix, best_rank, best);
}

Verdict RuleSet::match(std::string_view host) const {
    const auto buckets = mmap_base_ != nullptr ? m_buckets_ : std::span<const std::uint32_t>(buckets_);
    const std::size_t n_pats = mmap_base_ != nullptr ? m_patterns_.size() : patterns_.size();
    if (host.empty() || host.size() > k_max_host || (buckets.empty() && n_pats == 0)) {
        return {};
    }
    const auto* name = reinterpret_cast<const std::uint8_t*>(host.data());

    // One pass for what the rest needs: where the labels start, where the
    // hyphens are, and which kinds of byte the name has.
    std::uint64_t seen = 0;
    std::array<std::uint16_t, k_max_host + 2> starts;
    std::size_t n_starts = 0;
    starts[n_starts++] = 0;
    std::uint64_t hyphens = 0;
    const bool wide = scan_wide(name, host.size(), seen, hyphens, starts, n_starts);
    if (!wide) {
        for (std::size_t i = 0; i < host.size(); ++i) {
            const std::uint8_t c = name[i];
            seen |= 1ULL << k_cls[c];
            starts[n_starts] = static_cast<std::uint16_t>(i + 1);
            n_starts += static_cast<std::size_t>(c == '.');
        }
    }

    // Rare: a byte that cannot be in a host name. "^" ends a plain rule at
    // the first separator, and "||" cannot start after a non-name byte.
    std::size_t plain_len = host.size();
    auto valid_prefix = static_cast<std::uint32_t>(host.size());
    if ((seen >> k_cls_percent) != 0) {
        for (std::size_t i = host.size(); i-- > 0;) {
            const auto cls = k_cls[name[i]];
            if (cls >= k_cls_first_sep) {
                plain_len = i;
            }
            if (cls >= k_cls_percent) {
                valid_prefix = static_cast<std::uint32_t>(i);
            }
        }
    }

    int best_rank = -1;
    Verdict best;
    bool exact_hit = false;
    std::uint8_t exact_list = 0;

    const auto tags = mmap_base_ != nullptr ? m_tags_ : std::span<const std::uint8_t>(tags_);
    const auto entries = mmap_base_ != nullptr ? m_entries_ : std::span<const std::uint32_t>(entries_);
    const auto by_suffix = mmap_base_ != nullptr ? m_by_suffix_ : std::span<const Gram>(by_suffix_);
    const SuffixHasher hasher(name + plain_len, plain_len);
    const std::uint8_t* tag_at = tags.data();
    const std::uint32_t* bucket_at = buckets.data();
    for (std::size_t s = 0; s < n_starts; ++s) {
        const std::size_t at = starts[s];
        if (at >= plain_len || at > valid_prefix) {
            continue;
        }
        // For a real host name the suffix from label s on has n_starts - s
        // labels.
        if (plain_len == host.size() && ((label_counts_ >> std::min<std::size_t>(n_starts - s, 63)) & 1U) == 0) {
            continue;
        }
        const std::uint64_t h = hasher.suffix(plain_len - at);
        const std::uint32_t want_hi = static_cast<std::uint32_t>(h) << 8U;
        const std::size_t line = line_of(h, line_shift_);
        const std::uint32_t first = bucket_at[line];
        const std::uint32_t count = bucket_at[line + 1] - first;
        for_each_tag(tag_at + first, count, tag_of(h, line_shift_), [&](std::uint32_t slot) {
            const std::uint32_t entry = entries[first + slot];
            if ((entry & 0xFFFFFF00U) != want_hi) {
                return;
            }
            const auto meta = static_cast<std::uint8_t>(entry);
            if ((meta & k_kind) == k_pattern_mark) {
                for (const auto& g : std::ranges::equal_range(by_suffix, h, {}, &Gram::key)) {
                    bool possible = g.head == 0;
                    for (std::size_t k = 0; !possible && k < n_starts; ++k) {
                        possible = starts[k] + k_gram <= host.size() && load32(host.data() + starts[k]) == g.head;
                    }
                    if (possible) {
                        consider_idx(g.pattern, host, valid_prefix, best_rank, best);
                    }
                }
                return;
            }
            // "||" needs at least one byte in front of the dot it starts after.
            if (at == 1) {
                return;
            }
            if ((meta & k_exact) != 0) {
                if (at == 0 && plain_len == host.size()) {
                    exact_hit = true;
                    exact_list = meta >> k_list_shift;
                }
                return;
            }
            const int rank = meta & (k_allow | k_important);
            if (rank > best_rank) {
                best_rank = rank;
                best = {.action = (rank & k_allow) != 0 ? Action::allow : Action::block,
                        .list = static_cast<std::uint8_t>(meta >> k_list_shift),
                        .rule = Verdict::k_plain,
                        .suffix = static_cast<std::uint16_t>(at),
                        .important = (rank & k_important) != 0};
            }
        });
    }

    if ((seen >> k_cls_percent) != 0) {
        // Not a host name: the index assumes name bytes, so try every rule.
        for (std::uint32_t i = 0; i < n_pats; ++i) {
            consider_idx(i, host, valid_prefix, best_rank, best);
        }
    } else {
        const auto gram_bits = mmap_base_ != nullptr ? m_gram_bits_ : std::span<const std::uint64_t>(gram_bits_);
        const auto long_bits = mmap_base_ != nullptr ? m_long_bits_ : std::span<const std::uint64_t>(long_bits_);
        const auto short_bits = mmap_base_ != nullptr ? m_short_bits_ : std::span<const std::uint64_t>(short_bits_);
        const auto grams_long = mmap_base_ != nullptr ? m_grams_long_ : std::span<const Gram>(grams_long_);
        const auto grams_short = mmap_base_ != nullptr ? m_grams_short_ : std::span<const Gram>(grams_short_);
        const auto always = mmap_base_ != nullptr ? m_always_ : std::span<const std::uint32_t>(always_);
        const std::uint64_t* bits = gram_bits.data();
        const std::size_t size = host.size();
        auto search = [&](std::span<const Gram> table, std::uint64_t key) {
            for (const auto& g : std::ranges::equal_range(table, key, {}, &Gram::key)) {
                consider_idx(g.pattern, host, valid_prefix, best_rank, best);
            }
        };
        auto probe = [&](std::size_t at) {
            const std::uint32_t gram = load32(host.data() + at);
            if (!test_bit(bits, gram_slot(gram))) [[likely]] {
                return;
            }
            if (test_bit(short_bits.data(), long_slot(gram))) {
                search(grams_short, gram);
            }
            if (at + k_long <= size) {
                const std::uint64_t key = load64(host.data() + at);
                if (test_bit(long_bits.data(), long_slot(key))) {
                    search(grams_long, key);
                }
            }
        };
        if (!gram_bits.empty() && host.size() >= k_gram) {
            const std::size_t last = host.size() - k_gram;
            probe(0);
            for (std::size_t s = 1; s < n_starts; ++s) {
                const std::size_t at = starts[s];
                if (at - 1 <= last) {
                    probe(at - 1);
                }
                if (probe_dot_end_ && at >= k_gram) {
                    probe(at - k_gram);
                }
            }
            for (std::uint64_t left = hyphens; left != 0; left &= left - 1) {
                if (const auto at = static_cast<std::size_t>(std::countr_zero(left)); at <= last) {
                    probe(at);
                }
            }
            if (!wide && ((seen >> k_cls['-']) & 1U) != 0) {
                for (std::size_t at = host.find('-'); at <= last; at = host.find('-', at + 1)) {
                    probe(at);
                }
            }
        }
        bool exact_seen = !wide;
        for (const auto index : always) {
            const std::uint64_t needs = mmap_base_ != nullptr ? m_patterns_[index].needs : patterns_[index].needs;
            const Regex* re =
                mmap_base_ != nullptr
                    ? (m_patterns_[index].re_idx != k_no_regex ? &m_regexes_[m_patterns_[index].re_idx] : nullptr)
                    : (!patterns_[index].regex.empty() ? &patterns_[index].regex.front() : nullptr);
            if ((needs & ~seen) != 0 || (re != nullptr && !re->may_match(host))) {
                continue;
            }
            // The wide scan lumps the letters together; get the exact byte
            // kinds once a rule comes this far.
            if (!exact_seen) {
                exact_seen = true;
                seen = 0;
                for (std::size_t i = 0; i < host.size(); ++i) {
                    seen |= 1ULL << k_cls[name[i]];
                }
                if ((needs & ~seen) != 0) {
                    continue;
                }
            }
            consider_idx(index, host, valid_prefix, best_rank, best);
        }
    }

    if (best_rank < 0 && exact_hit) {
        return {.action = Action::block, .list = exact_list, .rule = Verdict::k_plain, .suffix = 0, .host_rule = true};
    }
    return best;
}

Verdict RuleSet::match_query(std::string_view host, std::uint16_t qtype, std::string_view client_ip) const {
    Verdict base = match(host);
    if (modifier_rules_.empty()) {
        return base;
    }
    std::array<std::uint8_t, 16> cip{};
    bool cip_v6 = false;
    bool has_cip = false;
    if (!client_ip.empty()) {
        const std::string cip_s(client_ip);
        if (inet_pton(AF_INET, cip_s.c_str(), cip.data()) == 1) {
            has_cip = true;
            cip_v6 = false;
        } else if (inet_pton(AF_INET6, cip_s.c_str(), cip.data()) == 1) {
            has_cip = true;
            // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) so $client IPv4 rules match dual-stack clients.
            static constexpr std::array<std::uint8_t, 12> k_v4map{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
            if (std::memcmp(cip.data(), k_v4map.data(), 12) == 0) {
                std::memmove(cip.data(), cip.data() + 12, 4);
                cip_v6 = false;
            } else {
                cip_v6 = true;
            }
        }
    }
    auto match_net = [&](const ClientNet& cn) -> bool {
        if (!has_cip || cn.v6 != cip_v6) {
            return false;
        }
        const std::size_t full = cn.bits / 8U;
        const std::size_t rem = cn.bits % 8U;
        if (full > 0 && std::memcmp(cn.net.data(), cip.data(), full) != 0) {
            return false;
        }
        if (rem > 0) {
            const auto mask = static_cast<std::uint8_t>(0xFFU << (8U - rem));
            if ((cn.net[full] & mask) != (cip[full] & mask)) {
                return false;
            }
        }
        return true;
    };
    int best_rank = -1;
    if (base.action == Action::block) {
        best_rank = base.important ? 2 : 0;
    } else if (base.action == Action::allow) {
        best_rank = base.important ? 3 : 1;
    }
    Verdict best = base;
    for (const auto& mr : modifier_rules_) {
        const bool dom_ok = mr.subdomain ? (host == mr.domain ||
                                            (host.size() > mr.domain.size() && host.ends_with(mr.domain) &&
                                             host[host.size() - mr.domain.size() - 1] == '.'))
                                         : (host == mr.domain);
        if (!dom_ok) {
            continue;
        }
        if (!mr.dnstypes.empty()) {
            const bool found = std::ranges::find(mr.dnstypes, qtype) != mr.dnstypes.end();
            if (mr.dnstype_invert ? found : !found) {
                continue;
            }
        }
        if (!mr.clients.empty()) {
            bool any_pos = false;
            bool hit_pos = false;
            bool hit_neg = false;
            for (const auto& cn : mr.clients) {
                if (cn.negate) {
                    if (match_net(cn)) {
                        hit_neg = true;
                    }
                } else {
                    any_pos = true;
                    if (match_net(cn)) {
                        hit_pos = true;
                    }
                }
            }
            if (hit_neg || (any_pos && !hit_pos)) {
                continue;
            }
        }
        const int rank = (mr.allow ? 1 : 0) | (mr.important ? 2 : 0);
        if (rank >= best_rank) {
            best_rank = rank;
            best = {.action = mr.allow ? Action::allow : Action::block,
                    .list = mr.list,
                    .rule = Verdict::k_plain,
                    .suffix = 0,
                    .host_rule = false,
                    .rewrite_idx = mr.rewrite_idx};
        }
    }
    return best;
}

} // namespace blockhead
