#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "blockhead/log.hpp"

// Reading the query log from another program, such as the web page, while
// the server keeps writing it.
namespace blockhead {

struct LogRow {
    std::uint64_t time = 0; // unix seconds
    Result result = Result::answered;
    std::uint8_t list = 0; // blocked: which list, from 1
    bool via_vip = false;  // arrived on the active Virtual IP
    std::string client;
    std::string type;
    std::string name; // safe to show: odd bytes are written \DDD
    std::string note; // blocked: the rule; from upstream: the time taken; plus any error
};

struct LogQuery {
    std::size_t limit = 100;
    std::string_view name;   // part of a name; empty for all
    std::string_view client; // an address, exactly; empty for all
    bool blocked_only = false;
};

// The newest matching queries, newest first. False if the file is not a log.
bool read_log(const std::string& path, const LogQuery& query, std::vector<LogRow>& out);

struct Counted {
    std::string label;
    std::uint32_t count = 0;
};

struct Summary {
    struct Hour {
        std::uint64_t start = 0; // unix seconds
        std::uint32_t queries = 0;
        std::uint32_t blocked = 0;
        std::uint32_t cached = 0;
        std::uint32_t failed = 0;
        std::uint32_t answered = 0;
        std::uint64_t upstream_us = 0;
    };
    std::uint64_t queries = 0;
    std::uint64_t blocked = 0;
    std::uint64_t cached = 0;
    std::uint64_t answered = 0;
    std::uint64_t failed = 0;
    double upstream_ms = 0;  // average
    double p50_ms = 0;       // median upstream latency from log entries
    double p99_ms = 0;       // 99th percentile upstream latency from log entries
    std::vector<Hour> hours; // one per hour, oldest first
    std::vector<Counted> top_names;
    std::vector<Counted> top_blocked;
    std::vector<Counted> top_clients;
};

// Totals for the last `hours` hours and the ten busiest of each kind.
bool read_summary(const std::string& path, unsigned hours, Summary& out);

} // namespace blockhead
