#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace blockhead {

struct ByteSet {
    std::array<std::uint64_t, 4> words{};

    void add(std::uint8_t c) {
        words[c >> 6U] |= 1ULL << (c & 63U);
    }
    [[nodiscard]] bool has(std::uint8_t c) const {
        return ((words[c >> 6U] >> (c & 63U)) & 1U) != 0;
    }
    void invert() {
        for (auto& w : words) {
            w = ~w;
        }
    }
    [[nodiscard]] int count() const {
        int n = 0;
        for (auto w : words) {
            n += __builtin_popcountll(w);
        }
        return n;
    }
};

// The subset of RE2 syntax that block lists use, run as a Pike VM so a match
// is linear in the input however the pattern is written. No captures, no
// lookaround, no backreferences.
class Regex {
public:
    // nullopt when the pattern uses syntax outside the subset or is too large.
    static std::optional<Regex> compile(std::string_view pattern, bool fold_case);

    [[nodiscard]] bool search(std::string_view text) const;

    // A cheap test that rules out most texts for a pattern anchored at the
    // start: each of the first bytes must be one a match can have there.
    [[nodiscard]] bool may_match(std::string_view text) const {
        if (!anchored_) {
            return true;
        }
        const std::size_t n = text.size() < k_prefix ? text.size() : k_prefix;
        for (std::size_t i = 0; i < n; ++i) {
            if (!prefix_[i].has(static_cast<std::uint8_t>(text[i]))) {
                return false;
            }
        }
        return true;
    }
    [[nodiscard]] bool anchored() const {
        return anchored_;
    }
    // The first four bytes of every match, lowercased, when the pattern is
    // anchored at the start and fixes them; empty otherwise.
    [[nodiscard]] std::string fixed_prefix() const;

    // Every literal run that any match must contain, lowercased.
    [[nodiscard]] const std::vector<std::string>& required_runs() const {
        return runs_;
    }

    void serialize(std::string& out) const;
    static std::optional<Regex> deserialize(std::string_view& in);

private:
    enum class Op : std::uint8_t { set, split, jump, begin, end, match };
    struct Inst {
        Op op;
        std::uint32_t x = 0;
        std::uint32_t y = 0;
    };

    struct Node;
    struct Parser;

    void emit(const Node& node);
    void add_thread(std::vector<std::uint32_t>& list, std::vector<std::uint32_t>& mark, std::uint32_t stamp,
                    std::uint32_t pc, bool at_begin, bool at_end) const;

    std::vector<Inst> prog_;
    std::vector<ByteSet> sets_;
    std::vector<std::string> runs_;
    // Set when every match starts at the beginning of the text; prefix_[i]
    // then holds the bytes a matching text can have at offset i.
    static constexpr std::size_t k_prefix = 4;
    std::array<ByteSet, k_prefix> prefix_{};
    bool anchored_ = false;
};

} // namespace blockhead
