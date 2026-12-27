// Checks the answer cache against a plain map: it never returns a wrong or
// run-out answer, keeps what fits, and its memory follows what is alive.
#include <cstdio>
#include <cstdlib>
#include <map>
#include <random>
#include <string>
#include <vector>

#include "blockhead/cache.hpp"

namespace {

int failures = 0;

void check(bool ok, const char* what) {
    if (!ok) {
        ++failures;
        std::printf("FAIL %s\n", what);
    }
}

struct Model {
    std::string message;
    std::uint32_t expires;
};

std::span<const std::uint8_t> bytes(const std::string& s) {
    return {reinterpret_cast<const std::uint8_t*>(s.data()), s.size()};
}

} // namespace

int main() {
    using blockhead::Cache;
    std::mt19937_64 rng(7);
    constexpr std::size_t k_limit = 4U << 20U;

    // 1. A small working set with short lives, for a long time: every answer
    // is right, nearly everything alive is found, and memory stays small.
    {
        Cache cache(k_limit);
        std::map<std::string, Model> model;
        std::vector<std::uint8_t> out(Cache::k_max_message);
        std::uint64_t wanted = 0;
        std::uint64_t found = 0;
        std::size_t peak = 0;
        for (std::uint32_t now = 1; now <= 20000; ++now) {
            for (int i = 0; i < 20; ++i) {
                const std::string key = "name" + std::to_string(rng() % 3000) + ".example";
                const std::uint64_t hash = blockhead::hash_bytes(bytes(key));
                std::uint32_t left = 0;
                const std::size_t n = cache.get(hash, bytes(key), now, out, left);
                const auto it = model.find(key);
                const bool alive = it != model.end() && it->second.expires > now;
                if (n != 0) {
                    check(alive, "returned an answer that had run out or was never stored");
                    if (alive) {
                        check(std::string(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(n)) ==
                                  it->second.message,
                              "returned the wrong answer");
                        check(left == it->second.expires - now, "wrong time left");
                    }
                }
                wanted += alive ? 1 : 0;
                found += alive && n != 0 ? 1 : 0;
                if (n == 0) {
                    std::string message(40 + (rng() % 200), static_cast<char>('a' + (rng() % 26)));
                    message += key;
                    const std::uint32_t ttl = 30 + static_cast<std::uint32_t>(rng() % 600);
                    cache.put(hash, bytes(key), bytes(message), now, ttl);
                    model[key] = {message, now + ttl};
                }
            }
            peak = std::max(peak, cache.arena_bytes());
        }
        std::printf("small set: found %.2f%% of live answers, arenas peak %zu KB of %zu KB allowed\n",
                    100.0 * static_cast<double>(found) / static_cast<double>(wanted), peak / 1024, k_limit / 1024);
        check(found * 1000 >= wanted * 995, "lost live answers with room to spare");
        check(peak <= 2U << 20U, "used more than 2 MB for under 1 MB of live answers");
    }

    // 2. A burst far over the limit, then quiet: nothing wrong is returned,
    // the limit holds, and the memory comes back down.
    {
        Cache cache(k_limit);
        std::vector<std::uint8_t> out(Cache::k_max_message);
        std::uint64_t wrong = 0;
        for (std::uint32_t i = 0; i < 200000; ++i) {
            const std::string key = "burst" + std::to_string(i) + ".example";
            const std::string message = std::string(900, 'x') + key;
            cache.put(blockhead::hash_bytes(bytes(key)), bytes(key), bytes(message), 100, 60);
            if (i % 7 == 0) {
                const std::string probe = "burst" + std::to_string(rng() % (i + 1)) + ".example";
                std::uint32_t left = 0;
                const std::size_t n = cache.get(blockhead::hash_bytes(bytes(probe)), bytes(probe), 100, out, left);
                if (n != 0 && std::string(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(n)) !=
                                  std::string(900, 'x') + probe) {
                    ++wrong;
                }
            }
        }
        check(wrong == 0, "wrong answer during a burst");
        const std::size_t full = cache.arena_bytes();
        check(full <= k_limit, "grew past the limit");
        std::uint32_t left = 0;
        const std::string last = "burst199999.example";
        check(cache.get(blockhead::hash_bytes(bytes(last)), bytes(last), 100, out, left) != 0,
              "newest answer lost in a burst");
        // An hour later everything has run out; ordinary traffic resumes.
        for (std::uint32_t i = 0; i < 20000; ++i) {
            const std::string key = "calm" + std::to_string(i % 500) + ".example";
            cache.put(blockhead::hash_bytes(bytes(key)), bytes(key), bytes(std::string(100, 'y')), 4000 + (i / 100),
                      60);
        }
        std::printf("burst: arenas %zu KB at the peak, %zu KB after it passed\n", full / 1024,
                    cache.arena_bytes() / 1024);
        check(cache.arena_bytes() <= 1U << 20U, "memory did not come back down after a burst");
    }

    // 3. Biggest entries and odd sizes.
    {
        Cache cache(1);
        std::vector<std::uint8_t> out(Cache::k_max_message);
        for (std::uint32_t i = 0; i < 5000; ++i) {
            const std::string key(1 + (rng() % 300), static_cast<char>('a' + (i % 26)));
            const std::string message(rng() % (Cache::k_max_message + 1), 'm');
            const std::uint64_t hash = blockhead::hash_bytes(bytes(key));
            cache.put(hash, bytes(key), bytes(message), i, 1 + static_cast<std::uint32_t>(rng() % 50));
            std::uint32_t left = 0;
            const std::size_t n = cache.get(hash, bytes(key), i, out, left);
            check(n == message.size(), "an answer just stored was not found");
        }
    }
    // 4. Stale-while-revalidate: past expiry within grace returns stale = true
    // and left = 0; past grace returns 0.
    {
        Cache cache(k_limit);
        std::vector<std::uint8_t> out(Cache::k_max_message);
        const std::string key = "stale.example";
        const std::string message = "answer-bytes";
        const std::uint64_t hash = blockhead::hash_bytes(bytes(key));
        cache.put(hash, bytes(key), bytes(message), 100, 30);

        std::uint32_t left = 99;
        bool stale = true;
        check(cache.get(hash, bytes(key), 120, out, left, &stale) == message.size() && !stale && left == 10,
              "live entry was marked stale");
        check(cache.get(hash, bytes(key), 130, out, left) == 0, "default get returned expired entry");
        check(cache.get(hash, bytes(key), 130, out, left, &stale) == message.size() && stale && left == 0,
              "stale entry within grace was not returned");
        check(cache.get(hash, bytes(key), 130 + Cache::k_stale_grace_s, out, left, &stale) == 0,
              "entry past stale grace was returned");
    }
    if (failures == 0) {
        std::printf("cache test ok\n");
    }
    return failures == 0 ? 0 : 1;
}
