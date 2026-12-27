#pragma once
// Build-time settings. settings.hpp embeds revet.toml with #embed and reads keys at compile time:
// a changed value takes effect on the next build, and a missing or mistyped key fails the build.
//
//   // settings.hpp
//   #pragma once
//   #include "embed_config.hpp"
//   #pragma clang diagnostic push
//   #pragma clang diagnostic ignored "-Wc23-extensions"
//   inline constexpr char k_settings_text[] = {
//   #embed "../revet.toml"
//       , 0};
//   #pragma clang diagnostic pop
//   inline constexpr embed_config::Config k_settings{k_settings_text};
//
//   // revet.toml
//   [app]
//   nas_host = "nas.local"
//   nas_port = 22
//   cams = ["front", "back"]
//
//   constexpr std::string_view host = k_settings.str("app.nas_host");
//   constexpr long long port = k_settings.num("app.nas_port");
//   constexpr auto cams = k_settings.list<k_settings.count("app.cams")>("app.cams");
//
// Reads a TOML subset: [table] headers, # comments, and one-line values: "string" (no escapes),
// integer (with optional sign and _ separators), true/false, or an array of strings. Keys are
// "table.key", or "key" for the top level. Lines it does not understand are skipped, so the rest of
// revet.toml can use full TOML. #embed records the file in the compiler's depfile, so make and ninja
// rebuild when it changes and ccache does not reuse a stale object.

#include <array>
#include <cstddef>
#include <optional>
#include <string_view>

namespace embed_config {

namespace detail {

// Never defined constexpr: reaching one in a constant expression stops the build, and the compiler
// error names the problem.
void key_not_in_config();
void value_is_not_a_string();
void value_is_not_an_integer();
void value_is_not_true_or_false();
void value_is_not_an_array_of_strings();
void array_size_does_not_match_count();

consteval auto trim(std::string_view s) -> std::string_view {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

consteval auto unquote(std::string_view s) -> std::string_view {
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

// The value text after '=': a quoted string or a bracketed array through its close, otherwise up to a comment.
consteval auto value_text(std::string_view v) -> std::string_view {
    v = trim(v);
    if (!v.empty() && (v.front() == '"' || v.front() == '[')) {
        const char close = v.front() == '"' ? '"' : ']';
        bool in_string = v.front() == '"';
        for (std::size_t i = 1; i < v.size(); ++i) {
            if (close == ']' && v[i] == '"') {
                in_string = !in_string;
            } else if (v[i] == close && (close == '"' || !in_string)) {
                return v.substr(0, i + 1);
            }
        }
        return v; // unterminated: callers reject it
    }
    return trim(v.substr(0, v.find('#')));
}

// Calls fn(element) for each element of a one-line array of strings; returns the element count.
template<class Fn>
consteval auto each_string(std::string_view v, Fn fn) -> std::size_t {
    if (v.size() < 2 || v.front() != '[' || v.back() != ']') {
        value_is_not_an_array_of_strings();
    }
    v = trim(v.substr(1, v.size() - 2));
    std::size_t n = 0;
    while (!v.empty()) {
        if (v.front() != '"') {
            value_is_not_an_array_of_strings();
        }
        const std::size_t end = v.find('"', 1);
        if (end == std::string_view::npos) {
            value_is_not_an_array_of_strings();
        }
        fn(n++, v.substr(1, end - 1));
        v = trim(v.substr(end + 1));
        if (!v.empty()) {
            if (v.front() != ',') {
                value_is_not_an_array_of_strings();
            }
            v = trim(v.substr(1));
        }
    }
    return n;
}

} // namespace detail

class Config {
public:
    consteval explicit Config(const char* nul_terminated) : text_(nul_terminated) {}

    [[nodiscard]] consteval auto has(std::string_view key) const -> bool {
        return find(key).has_value();
    }

    [[nodiscard]] consteval auto str(std::string_view key) const -> std::string_view {
        const std::string_view v = require(key);
        if (v.size() < 2 || v.front() != '"' || v.back() != '"') {
            detail::value_is_not_a_string();
        }
        return v.substr(1, v.size() - 2);
    }

    [[nodiscard]] consteval auto num(std::string_view key) const -> long long {
        std::string_view v = require(key);
        bool negative = false;
        if (!v.empty() && (v.front() == '-' || v.front() == '+')) {
            negative = v.front() == '-';
            v.remove_prefix(1);
        }
        if (v.empty()) {
            detail::value_is_not_an_integer();
        }
        long long n = 0;
        for (const char c : v) {
            if (c == '_') {
                continue;
            }
            if (c < '0' || c > '9') {
                detail::value_is_not_an_integer();
            }
            n = (n * 10) + (c - '0');
        }
        return negative ? -n : n;
    }

    [[nodiscard]] consteval auto flag(std::string_view key) const -> bool {
        const std::string_view v = require(key);
        if (v == "true") {
            return true;
        }
        if (v != "false") {
            detail::value_is_not_true_or_false();
        }
        return false;
    }

    [[nodiscard]] consteval auto count(std::string_view key) const -> std::size_t {
        return detail::each_string(require(key), [](std::size_t, std::string_view) -> void {});
    }

    template<std::size_t N>
    [[nodiscard]] consteval auto list(std::string_view key) const -> std::array<std::string_view, N> {
        std::array<std::string_view, N> out{};
        const std::size_t n = detail::each_string(require(key), [&](std::size_t i, std::string_view s) -> void {
            if (i < N) {
                out[i] = s;
            }
        });
        if (n != N) {
            detail::array_size_does_not_match_count();
        }
        return out;
    }

private:
    std::string_view text_;

    [[nodiscard]] consteval auto require(std::string_view key) const -> std::string_view {
        const auto v = find(key);
        if (!v) {
            detail::key_not_in_config();
        }
        return *v;
    }

    [[nodiscard]] consteval auto find(std::string_view want) const -> std::optional<std::string_view> {
        std::string_view rest = text_;
        std::string_view table;
        while (!rest.empty()) {
            const std::size_t nl = rest.find('\n');
            const std::string_view line = detail::trim(rest.substr(0, nl));
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            if (line.empty() || line.front() == '#') {
                continue;
            }
            if (line.front() == '[') {
                std::string_view h = line.substr(line.starts_with("[[") ? 2 : 1);
                h = h.substr(0, h.find(']'));
                table = detail::trim(h);
                continue;
            }
            const std::size_t eq = line.find('=');
            if (eq == std::string_view::npos) {
                continue;
            }
            const std::string_view key = detail::unquote(detail::trim(line.substr(0, eq)));
            const bool match = table.empty()
                                   ? want == key
                                   : want.size() == table.size() + 1 + key.size() && want.starts_with(table) &&
                                         want[table.size()] == '.' && want.ends_with(key);
            if (match) {
                return detail::value_text(line.substr(eq + 1));
            }
        }
        return std::nullopt;
    }
};

} // namespace embed_config
