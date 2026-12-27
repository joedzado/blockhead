#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <vector>

#include "blockhead/pages.hpp"

namespace blockhead {

std::uint64_t hash_bytes(std::span<const std::uint8_t> bytes);

// Answers kept until their TTL runs out. Each of 16 parts is an arena of
// bytes filled front to back. When it is full the dead answers (run out, or
// replaced) are squeezed out; only if what is left still fills half of it
// does the arena grow, up to its share of the limit, and it shrinks again
// when little is left. So the memory in use follows the answers that are
// alive, and the limit is only the worst case. At the limit with everything
// alive, the oldest quarter goes.
class Cache {
public:
    static constexpr std::size_t k_max_message = 4096;
    // How long past expiry an answer may still be served while it is refreshed.
    static constexpr std::uint32_t k_stale_grace_s = 3600;

    explicit Cache(std::size_t bytes);

    // Copies the stored message to `out` and returns its length; 0 if there
    // is none or it has run out. When `stale` is given, an answer up to
    // k_stale_grace_s past expiry is also returned with *stale = true and
    // left = 0 so the caller can reply at once and refresh in the background.
    std::size_t get(std::uint64_t hash, std::span<const std::uint8_t> key, std::uint32_t now,
                    std::span<std::uint8_t> out, std::uint32_t& left, bool* stale = nullptr);

    void put(std::uint64_t hash, std::span<const std::uint8_t> key, std::span<const std::uint8_t> message,
             std::uint32_t now, std::uint32_t ttl);

    // The most it can come to hold.
    [[nodiscard]] std::size_t capacity_bytes() const {
        return k_parts * (max_bytes_ + (buckets_ * sizeof(Bucket)));
    }
    // What the arenas have grown to now.
    [[nodiscard]] std::size_t arena_bytes();

private:
    static constexpr std::size_t k_parts = 16;
    static constexpr std::size_t k_ways = 4;
    using Bucket = std::array<std::uint64_t, k_ways>; // tag in the top 16 bits, offset + 1 below; 0 is empty
    struct Part {
        std::mutex mutex;
        Pages arena;       // max_bytes_ reserved; pages past `size` are untouched or handed back
        Pages index_pages; // buckets_ of Bucket
        Bucket* index = nullptr;
        std::size_t size = 0; // bytes it may fill now
        std::size_t used = 0; // bytes filled
    };

    void make_room(Part& part, std::size_t need, std::uint32_t now) const;
    void squeeze(Part& part, std::uint32_t now, std::size_t drop_before) const;

    std::size_t max_bytes_;
    std::size_t min_bytes_;
    std::size_t buckets_;
    std::array<Part, k_parts> parts_;
};

} // namespace blockhead
