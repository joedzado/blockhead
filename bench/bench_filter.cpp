// Times the filter step on the same inputs as the Go benchmarks in
// Benchmark corpus: the live top names (allowed), every 200th plain rule of the
// main list (blocked), and compiling the three lists.
#include <algorithm>
#include <chrono>
#include <fstream>
#include <print>
#include <sstream>
#include <string>
#include <vector>

#include "blockhead/rules.hpp"

namespace {

using Clock = std::chrono::steady_clock;

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::println(stderr, "cannot read {}", path);
        std::exit(1);
    }
    std::ostringstream out;
    out << in.rdbuf();
    return std::move(out).str();
}

// Best of several passes, in nanoseconds per call.
template<typename Fn>
double best_ns(std::size_t calls, Fn&& fn) {
    double best = 1e18;
    for (int pass = 0; pass < 7; ++pass) {
        const auto t0 = Clock::now();
        fn();
        const std::chrono::duration<double, std::nano> ns = Clock::now() - t0;
        best = std::min(best, ns.count() / static_cast<double>(calls));
    }
    return best;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) {
        std::println(stderr, "usage: bench_filter ADGUARD_PERF_DIR [allowed|blocked|load]");
        return 2;
    }
    const std::string_view only = argc == 3 ? argv[2] : "";
    auto wanted = [&](std::string_view name) { return only.empty() || only == name; };
    const std::string root = argv[1];
    std::vector<std::string> texts;
    for (const char* name : {"filter_1.txt", "filter_11.txt", "filter_30.txt"}) {
        texts.push_back(read_file(root + "/lists/" + name));
    }
    std::vector<blockhead::ListInput> inputs;
    for (std::size_t i = 0; i < texts.size(); ++i) {
        inputs.push_back({.text = texts[i], .id = static_cast<std::uint8_t>(i)});
    }

    std::vector<std::string> allowed;
    std::istringstream workload(read_file(root + "/data/workload.tsv"));
    for (std::string line; std::getline(workload, line);) {
        const auto a = line.find('\t');
        const auto b = line.rfind('\t');
        if (line.starts_with("queried_domains\t") && b > a) {
            allowed.push_back(line.substr(a + 1, b - a - 1));
        }
    }
    std::vector<std::string> blocked;
    std::istringstream list(texts[0]);
    std::size_t n = 0;
    for (std::string line; std::getline(list, line); ++n) {
        if (n % 200 == 0 && line.starts_with("||") && line.ends_with("^") &&
            line.find_first_of("*/$|^:", 2) == line.size() - 1) {
            blocked.push_back(line.substr(2, line.size() - 3));
        }
    }

    const auto rules = blockhead::RuleSet::compile(inputs);
    std::size_t hits = 0;
    auto run = [&](const std::vector<std::string>& names) {
        constexpr std::size_t k_calls = 2'000'000;
        return best_ns(k_calls, [&] {
            for (std::size_t i = 0; i < k_calls; ++i) {
                hits +=
                    static_cast<std::size_t>(rules.match(names[i % names.size()]).action == blockhead::Action::block);
            }
        });
    };
    if (wanted("allowed")) {
        std::println("filter_allowed_ns {:.2f}", run(allowed));
    }
    if (wanted("blocked")) {
        std::println("filter_blocked_ns {:.2f}", run(blocked));
    }
    if (wanted("load")) {
        const double load_ns = best_ns(1, [&] { hits += blockhead::RuleSet::compile(inputs).stats().plain; });
        std::println("load_lists_ms {:.3f}", load_ns / 1e6);
    }
    std::println("index_mb {:.2f}", static_cast<double>(rules.memory_bytes()) / 1e6);
    return hits == 0 ? 1 : 0;
}
