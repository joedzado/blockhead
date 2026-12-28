#include "blockhead/cache.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace blockhead {
namespace {

constexpr std::uint64_t k_pos_mask = (1ULL << 48) - 1;

struct Entry {
    std::uint64_t hash;
    std::uint32_t stored;
    std::uint32_t expires;
    std::uint16_t key_len;
    std::uint16_t message_len;
    std::uint32_t unused;
};
static_assert(sizeof(Entry) == 24);

std::uint64_t mix(std::uint64_t a, std::uint64_t b) {
    const auto product = static_cast<unsigned __int128>(a) * b;
    return static_cast<std::uint64_t>(product) ^ static_cast<std::uint64_t>(product >> 64);
}

// An arena starts at one OS page; a quiet house never needs more of most of them.
#if defined(__APPLE__)
constexpr std::size_t k_start_bytes = 16384;
#else
constexpr std::size_t k_start_bytes = 4096;
#endif

std::size_t entry_size(std::size_t key_len, std::size_t message_len) {
    return (sizeof(Entry) + key_len + message_len + 7) & ~std::size_t{7};
}

std::uint64_t tag_of(std::uint64_t hash) {
    return (hash >> 28) & 0xFFFFU;
}

} // namespace

std::uint64_t hash_bytes(std::span<const std::uint8_t> bytes) {
    std::uint64_t h = 0x9E3779B97F4A7C15ULL ^ bytes.size();
    std::size_t i = 0;
    for (; i + 8 <= bytes.size(); i += 8) {
        std::uint64_t word = 0;
        std::memcpy(&word, bytes.data() + i, 8);
        h = mix(h ^ word, 0xD6E8FEB86659FD93ULL);
    }
    std::uint64_t word = 0;
    std::memcpy(&word, bytes.data() + i, bytes.size() - i);
    return mix(h ^ word, 0xA0761D6478BD642FULL);
}

Cache::Cache(std::size_t bytes)
    : max_bytes_(std::max<std::size_t>(bytes / k_parts, 4 * (k_max_message + 512)) & ~std::size_t{7}),
      min_bytes_(std::min<std::size_t>(max_bytes_, k_start_bytes)), buckets_(std::bit_ceil(max_bytes_ / 512)) {
    for (auto& part : parts_) {
        part.arena = Pages(max_bytes_);
        part.index_pages = Pages(buckets_ * sizeof(Bucket));
        part.index = part.index_pages.as<Bucket>();
        part.size = min_bytes_;
    }
}

std::size_t Cache::arena_bytes() {
    std::size_t total = 0;
    for (auto& part : parts_) {
        const std::scoped_lock lock(part.mutex);
        total += part.size;
    }
    return total;
}

std::size_t Cache::get(std::uint64_t hash, std::span<const std::uint8_t> key, std::uint32_t now,
                       std::span<std::uint8_t> out, std::uint32_t& left, bool* stale) {
    Part& part = parts_[hash >> 60];
    const std::uint64_t tag = tag_of(hash);
    const std::scoped_lock lock(part.mutex);
    for (const std::uint64_t slot : part.index[hash & (buckets_ - 1)]) {
        if (slot == 0 || (slot >> 48) != tag) {
            continue;
        }
        // A slot always points at the start of an entry: squeezing moves or
        // clears it together with the entry.
        const std::uint8_t* at = part.arena.as<std::uint8_t>() + ((slot & k_pos_mask) - 1);
        Entry e;
        std::memcpy(&e, at, sizeof(e));
        if (e.hash != hash || e.key_len != key.size() || std::memcmp(at + sizeof(e), key.data(), key.size()) != 0) {
            continue;
        }
        if (e.message_len > out.size()) {
            return 0;
        }
        if (now >= e.expires) {
            if (stale == nullptr || now >= e.expires + k_stale_grace_s) {
                return 0;
            }
            std::memcpy(out.data(), at + sizeof(e) + e.key_len, e.message_len);
            left = 0;
            *stale = true;
            return e.message_len;
        }
        std::memcpy(out.data(), at + sizeof(e) + e.key_len, e.message_len);
        left = e.expires - now;
        if (stale != nullptr) {
            *stale = false;
        }
        return e.message_len;
    }
    return 0;
}

// Moves the entries still wanted to the front, in order, and fixes the slots
// that point at them. An entry goes if it has run out, if no slot points at
// it any more (a newer answer took its place), or if it starts before
// `drop_before`.
void Cache::squeeze(Part& part, std::uint32_t now, std::size_t drop_before) const {
    std::uint8_t* base = part.arena.as<std::uint8_t>();
    std::size_t to = 0;
    for (std::size_t from = 0; from < part.used;) {
        Entry e;
        std::memcpy(&e, base + from, sizeof(e));
        const std::size_t size = entry_size(e.key_len, e.message_len);
        std::uint64_t* slot = nullptr;
        for (std::uint64_t& candidate : part.index[e.hash & (buckets_ - 1)]) {
            if ((candidate & k_pos_mask) == from + 1) {
                slot = &candidate;
                break;
            }
        }
        if (slot != nullptr) {
            if (now >= e.expires + k_stale_grace_s || from < drop_before) {
                *slot = 0;
            } else {
                if (to != from) {
                    std::memmove(base + to, base + from, size);
                    *slot = (*slot & ~k_pos_mask) | (to + 1);
                }
                to += size;
            }
        }
        from += size;
    }
    part.used = to;
}

// Makes `need` bytes free at the end of the arena.
void Cache::make_room(Part& part, std::size_t need, std::uint32_t now) const {
    if (part.used + need <= part.size) {
        return;
    }
    squeeze(part, now, 0);
    // Still more than half full of live answers: it is too small.
    while ((part.used + need > part.size / 2) && part.size < max_bytes_) {
        part.size = std::min(part.size * 2, max_bytes_);
    }
    if (part.used + need > part.size) {
        // At the limit and all alive: the oldest quarter goes.
        squeeze(part, now, part.size / 4);
        if (part.used + need > part.size) {
            squeeze(part, now, part.used); // entries bigger than a quarter: start over
        }
    }
    // Mostly empty: hand the far end back.
    std::size_t smaller = part.size;
    while (smaller > min_bytes_ && (part.used + need) * 8 < smaller) {
        smaller = std::max(min_bytes_, (smaller / 2) & ~(k_start_bytes - 1));
    }
    if (smaller < part.size) {
        part.arena.give_back(smaller, part.size - smaller);
        part.size = smaller;
    }
}

void Cache::put(std::uint64_t hash, std::span<const std::uint8_t> key, std::span<const std::uint8_t> message,
                std::uint32_t now, std::uint32_t ttl) {
    if (message.size() > k_max_message || key.size() > 512 || ttl == 0) {
        return;
    }
    const std::size_t size = entry_size(key.size(), message.size());
    Part& part = parts_[hash >> 60];
    const std::uint64_t tag = tag_of(hash);
    const std::scoped_lock lock(part.mutex);
    make_room(part, size, now);
    const std::size_t pos = part.used;
    part.used += size;

    // Take the slot of the same question if there is one, else an empty
    // slot, else the oldest. The entry a slot pointed at is squeezed out later.
    Bucket& bucket = part.index[hash & (buckets_ - 1)];
    std::uint64_t* target = nullptr;
    for (std::uint64_t& slot : bucket) {
        if (slot == 0) {
            target = target == nullptr ? &slot : target;
            continue;
        }
        if ((slot >> 48) != tag) {
            continue;
        }
        const std::uint8_t* at = part.arena.as<std::uint8_t>() + ((slot & k_pos_mask) - 1);
        Entry e;
        std::memcpy(&e, at, sizeof(e));
        if (e.hash == hash && e.key_len == key.size() && std::memcmp(at + sizeof(e), key.data(), key.size()) == 0) {
            target = &slot;
            break;
        }
    }
    if (target == nullptr) {
        target = &*std::ranges::min_element(bucket, {}, [](std::uint64_t slot) { return slot & k_pos_mask; });
    }
    *target = (tag << 48) | (pos + 1);

    std::uint8_t* at = part.arena.as<std::uint8_t>() + pos;
    const Entry e{.hash = hash,
                  .stored = now,
                  .expires = now + std::min<std::uint32_t>(ttl, 7U * 24 * 3600),
                  .key_len = static_cast<std::uint16_t>(key.size()),
                  .message_len = static_cast<std::uint16_t>(message.size()),
                  .unused = 0};
    std::memcpy(at, &e, sizeof(e));
    std::memcpy(at + sizeof(e), key.data(), key.size());
    std::memcpy(at + sizeof(e) + key.size(), message.data(), message.size());
}

} // namespace blockhead
