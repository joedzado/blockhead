#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include "blockhead/lists.hpp"
#include "blockhead/log.hpp"
#include "blockhead/rules.hpp"
#include "blockhead/server.hpp"

namespace {

std::vector<std::string> strings(std::span<char*> args) {
    return {args.begin(), args.end()};
}

// Prints one verdict per name read from stdin: B blocked, A allowed by an
// exception rule, - no rule.
int check(std::span<char*> paths) {
    const auto rules = blockhead::compile_files(strings(paths));
    std::string out;
    char buf[1024];
    while (std::fgets(buf, sizeof(buf), stdin) != nullptr) {
        std::size_t len = std::strlen(buf);
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
            --len;
        }
        const std::string_view name(buf, len);
        const auto v = rules.match(name);
        out.append(name);
        out += '\t';
        out += v.action == blockhead::Action::block ? 'B' : (v.action == blockhead::Action::allow ? 'A' : '-');
        out += '\n';
    }
    std::fwrite(out.data(), 1, out.size(), stdout);
    return 0;
}

int stats(std::span<char*> paths) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto rules = blockhead::compile_files(strings(paths));
    const std::chrono::duration<double, std::milli> ms = std::chrono::steady_clock::now() - t0;
    const auto& st = rules.stats();
    std::printf("read and compile %.1f ms, index %.2f MB\n", ms.count(),
                static_cast<double>(rules.memory_bytes()) / (1024.0 * 1024.0));
    std::printf("rules %zu: plain %zu, exact %zu, pattern %zu, regex %zu (tried on every name: %zu)\n",
                st.plain + st.exact + st.pattern + st.regex, st.plain, st.exact, st.pattern, st.regex, st.always);
    std::printf("skipped: cosmetic %zu, too wide %zu, negated %zu, unsupported %zu\n", st.cosmetic, st.too_wide,
                st.negated, st.unsupported);
    for (const auto& sample : st.unsupported_samples) {
        std::printf("  unsupported: %s\n", sample.c_str());
    }
    return 0;
}

// Every option is "--name value"; the same names work as lines in a config file.
int serve(std::span<char*> args) {
    blockhead::Config config;
    for (std::size_t i = 0; i < args.size(); i += 2) {
        const std::string_view flag = args[i];
        if (!flag.starts_with("--") || i + 1 >= args.size()) {
            throw std::runtime_error("expected --option value, got " + std::string(flag));
        }
        blockhead::set_option(config, flag.substr(2), args[i + 1]);
    }
    return blockhead::serve(config);
}

int log(std::span<char*> args) {
    std::size_t limit = 50;
    std::string_view name;
    bool blocked_only = false;
    for (std::size_t i = 1; i < args.size(); ++i) {
        const std::string_view flag = args[i];
        if (flag == "--blocked") {
            blocked_only = true;
        } else if (flag == "--name" && i + 1 < args.size()) {
            name = args[++i];
        } else if (flag == "-n" && i + 1 < args.size()) {
            limit = std::strtoull(args[++i], nullptr, 10);
        } else {
            throw std::runtime_error("unknown option " + std::string(flag));
        }
    }
    return blockhead::print_log(args[0], limit, name, blocked_only);
}

int compile_cmd(std::span<char*> args) {
    const std::string out_path(args[0]);
    const auto rules = blockhead::compile_files(strings(args.subspan(1)));
    if (!rules.save(out_path)) {
        throw std::runtime_error("cannot write index " + out_path);
    }
    const auto& st = rules.stats();
    std::printf("compiled %zu rules (%zu plain, %zu exact, %zu pattern, %zu regex) to %s\n",
                st.plain + st.exact + st.pattern + st.regex, st.plain, st.exact, st.pattern, st.regex,
                out_path.c_str());
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    const std::span<char*> args(argv, static_cast<std::size_t>(argc));
    const std::string_view command = args.size() >= 2 ? std::string_view(args[1]) : std::string_view{};
    try {
        if (command == "serve") {
            return serve(args.subspan(2));
        }
        if (command == "log" && args.size() >= 3) {
            return log(args.subspan(2));
        }
        if (command == "report" && args.size() >= 3) {
            const unsigned hours = args.size() >= 4 ? static_cast<unsigned>(std::strtoul(args[3], nullptr, 10)) : 24;
            return blockhead::print_report(args[2], std::clamp(hours, 1U, 720U));
        }
        if (command == "check" && args.size() >= 3) {
            return check(args.subspan(2));
        }
        if (command == "stats" && args.size() >= 3) {
            return stats(args.subspan(2));
        }
        if (command == "compile" && args.size() >= 4) {
            return compile_cmd(args.subspan(2));
        }
        if (command == "--version") {
            std::puts("blockhead 0.2.0");
            return 0;
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "blockhead: %s\n", e.what());
        return 1;
    }
    std::fputs(
        "usage: blockhead serve --config FILE\n"
        "       blockhead serve --listen ADDR:PORT --upstream ADDR[:PORT]... [--list FILE-OR-URL]...\n"
        "                  [--rewrite NAME=IP|TARGET]... [--bypass IP[/PREFIX]]...\n"
        "                  [--bypass-schedule 'IP[/PREFIX] HH:MM-HH:MM']... [--forward SUFFIX=UPSTREAM]...\n"
        "                  [--data DIR] [--refresh-hours N] [--threads N] [--cache-mb N]\n"
        "                  [--log FILE] [--log-mb N] [--pid FILE] [--index FILE]\n"
        "                  [--metrics-listen ADDR:PORT] [--dot-listen ADDR:PORT --dot-cert FILE --dot-key FILE]\n"
        "                  [--vip IP[/PREFIX]] [--vip-iface IFACE] [--vip-peer IP[:PORT]]...\n"
        "       blockhead compile OUT.idx LIST...\n"
        "       blockhead log FILE [-n N] [--blocked] [--name TEXT]\n"
        "       blockhead report FILE [HOURS]\n"
        "       blockhead check LIST... < names\n"
        "       blockhead stats LIST...\n",
        stderr);
    return 2;
}
