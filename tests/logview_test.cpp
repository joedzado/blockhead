// The log as the web page reads it: what was written comes back, filters
// filter, totals add up, and a damaged file is refused or read without harm.
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#include "blockhead/log.hpp"
#include "blockhead/logview.hpp"

using namespace blockhead;

namespace {

int failures = 0;
void check(bool ok, const char* what) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++failures;
    }
}

} // namespace

int main() {
    const std::string path = "/tmp/blockhead-logview-test-" + std::to_string(getpid()) + ".log";
    constexpr int k_queries = 200000; // more than one megabyte holds, so the file wraps
    {
        std::string error;
        auto log = QueryLog::open(path, 1, error);
        check(log != nullptr, "log opens");
        if (!log) {
            return 1;
        }
        QueryLog::Writer* writer = log->writer(false);
        std::atomic<std::uint32_t> clock{100};
        log->start(clock);
        for (int i = 0; i < k_queries; ++i) {
            LogEvent e;
            e.time_s = 100;
            e.qtype = 1;
            e.client = {192, 168, 1, static_cast<std::uint8_t>(i % 3 == 0 ? 7 : 9)};
            std::string host = "host" + std::to_string(i % 500) + ".example.com";
            if (i % 4 == 0) {
                e.result = Result::blocked;
                e.detail = 1;
                host = "ads" + std::to_string(i % 20) + ".tracker.test";
                e.name_len = static_cast<std::uint8_t>(host.size());
                writer->add(e, host, i % 8 == 0 ? "/ads[0-9]+/" : "");
            } else {
                e.result = i % 4 == 1 ? Result::answered : Result::cached;
                e.elapsed_us = 4200;
                e.name_len = static_cast<std::uint8_t>(host.size());
                writer->add(e, host);
            }
            if (i % 200 == 0) {
                usleep(1000); // let the log thread keep up, as real traffic does
            }
        }
        log->stop();
        check(log->dropped() == 0, "nothing dropped");
    }

    Summary sum;
    check(read_summary(path, 24, sum), "summary reads");
    check(sum.queries == k_queries, "every query is in the hourly totals");
    check(sum.blocked == k_queries / 4, "a quarter blocked");
    check(sum.hours.size() == 24, "one point per hour");
    check(sum.top_clients.size() == 2 && sum.top_clients[0].label == "192.168.1.9", "busiest client first");
    check(sum.top_blocked.size() == 5 && sum.top_blocked[0].label.ends_with(".tracker.test"),
          "top blocked are blocked names");
    std::uint64_t held = 0;
    for (const Counted& c : sum.top_clients) {
        held += c.count;
    }
    check(held > 1000 && held < k_queries, "the file wrapped and still holds the newest");

    std::vector<LogRow> rows;
    check(read_log(path, {.limit = 50}, rows) && rows.size() == 50, "newest fifty");
    check(!rows.empty() && rows[0].name == "host499.example.com", "newest first");
    rows.clear();
    check(read_log(path, {.limit = 2000, .blocked_only = true}, rows) && rows.size() == 1000,
          "limit is capped at 1000");
    bool all_blocked = true;
    for (const LogRow& row : rows) {
        all_blocked = all_blocked && row.result == Result::blocked && row.list == 2 && !row.note.empty();
    }
    check(all_blocked, "blocked filter gives only blocked rows, each with its rule");
    rows.clear();
    check(read_log(path, {.limit = 10, .name = "ADS8.tracker"}, rows) && rows.size() == 10 &&
              rows[0].name == "ads8.tracker.test",
          "name filter ignores case");
    rows.clear();
    check(read_log(path, {.limit = 10, .client = "192.168.1.7"}, rows) && rows.size() == 10 &&
              rows[9].client == "192.168.1.7",
          "client filter");
    rows.clear();
    check(read_log(path, {.limit = 10, .name = "no-such-name"}, rows) && rows.empty(), "no match, no rows");

    // Damage: every byte of the file flipped in turn at a stride, then a cut-off file. Reading
    // must neither crash nor run off the end (the sanitizer build is the judge).
    std::string bytes;
    {
        std::ifstream in(path, std::ios::binary);
        bytes.assign(std::istreambuf_iterator<char>(in), {});
    }
    const std::string bad = path + ".bad";
    for (std::size_t at = 0; at < bytes.size(); at += 4099) {
        std::string copy = bytes;
        for (std::size_t i = at; i < at + 64 && i < copy.size(); ++i) {
            copy[i] = static_cast<char>(~copy[i]);
        }
        std::ofstream(bad, std::ios::binary).write(copy.data(), static_cast<std::streamsize>(copy.size()));
        rows.clear();
        Summary s2;
        (void)read_log(bad, {.limit = 1000}, rows);
        (void)read_summary(bad, 720, s2);
    }
    std::ofstream(bad, std::ios::binary).write(bytes.data(), 70000);
    rows.clear();
    check(!read_log(bad, {}, rows), "a cut-off file is refused");
    check(!read_log(path + ".none", {}, rows), "a missing file is refused");
    ::unlink(bad.c_str());
    ::unlink(path.c_str());

    std::printf(failures == 0 ? "logview test ok\n" : "logview test FAILED\n");
    return failures == 0 ? 0 : 1;
}
