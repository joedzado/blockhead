#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "blockhead/pages.hpp"
#include "blockhead/rules.hpp"

// The query log, and the statistics that come out of it.
//
// A thread that answers a query copies about 60 bytes into a ring of its own
// and does nothing else: no lock, no formatting, no system call. One
// background thread empties the rings, and everything costly happens there:
// names are stored once per block instead of once per query, hourly totals
// are added up, and the result goes to a file of fixed size that wraps
// around, so the log can never grow past what it was given.
//
// Statistics are not kept separately. Totals per hour live in the file's
// first block; top names, top clients and response times are worked out
// from the log itself when asked for.
namespace blockhead {

enum class Result : std::uint8_t {
    answered, // by an upstream; detail is the response code
    cached,   // detail is the response code
    blocked,  // detail is the list
    rewritten,
    local, // a name this server answers itself
    refused,
    failed, // no upstream answered
};

constexpr std::uint8_t k_log_vip = 0x01; // query arrived on the active Virtual IP

struct LogEvent {
    std::uint32_t time_s = 0; // the server's coarse clock
    std::uint32_t elapsed_us = 0;
    std::uint16_t qtype = 0;
    Result result = Result::answered;
    std::uint8_t detail = 0;
    std::uint8_t suffix = 0; // blocked by a "||name^" rule: where that name starts in the host
    std::uint8_t name_len = 0;
    std::uint8_t family = 4;   // 4 or 6
    std::uint8_t rule_len = 0; // bytes of rule text after the name; 0 for a "||name^" rule
    std::uint8_t flags = 0;    // bitmask (k_log_vip)
    std::array<std::uint8_t, 3> unused{};
    std::array<std::uint8_t, 16> client{};
};
static_assert(sizeof(LogEvent) == 36);

class QueryLog {
public:
    // One per thread that answers queries.
    class Writer {
    public:
        // `rule` is the text of the rule that blocked the name, when it is not
        // simply "||name^".
        void add(LogEvent event, std::string_view host, std::string_view rule = {});

    private:
        friend class QueryLog;
        static constexpr std::uint32_t k_bytes = 1U << 16;
        Writer(QueryLog& log, bool shared) : log_(log), shared_(shared) {}

        QueryLog& log_;
        bool shared_; // used by several threads: add() takes the mutex
        std::mutex mutex_;
        Pages bytes_{k_bytes};
        alignas(64) std::atomic<std::uint32_t> head_{0};
        alignas(64) std::atomic<std::uint32_t> tail_{0};
        std::atomic<std::uint64_t> dropped_{0};
    };

    // megabytes is the size of the file, fixed from then on.
    static std::unique_ptr<QueryLog> open(const std::string& path, unsigned megabytes, std::string& error);
    ~QueryLog();
    QueryLog(const QueryLog&) = delete;
    QueryLog& operator=(const QueryLog&) = delete;

    // Call before start(). The writer lives as long as the log.
    Writer* writer(bool shared);
    void start(const std::atomic<std::uint32_t>& clock_s);
    void stop();
    [[nodiscard]] std::uint64_t dropped() const;

private:
    struct File;
    explicit QueryLog(std::unique_ptr<File> file);
    void run(const std::atomic<std::uint32_t>& clock_s);
    void drain(Writer& w, std::int64_t wall_offset);
    void wake();

    std::unique_ptr<File> file_;
    std::vector<std::unique_ptr<Writer>> writers_;
    std::mutex mutex_;
    std::condition_variable ready_;
    bool wanted_ = false;
    bool stopping_ = false;
    std::thread thread_;
};

// `blockhead log FILE ...` and `blockhead report FILE ...`.
int print_log(const std::string& path, std::size_t limit, std::string_view name_filter, bool blocked_only);
int print_report(const std::string& path, unsigned hours);

} // namespace blockhead
