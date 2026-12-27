#include "blockhead/log.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <memory_resource>
#include <span>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>

#include "blockhead/cache.hpp"
#include "blockhead/logview.hpp"

namespace blockhead {
namespace {

// The file: one block of totals, then `blocks` blocks of queries used in a
// circle. Every block is k_block bytes.
constexpr std::size_t k_block = 65536;
constexpr std::uint32_t k_hours = 720; // 30 days of hourly totals
constexpr std::size_t k_hours_at = 4096;
constexpr std::size_t k_strings_max = 3000; // distinct names in one block
constexpr std::uint8_t k_v6 = 0x80;         // in Record::result: client is an offset to 16 bytes
constexpr std::uint8_t k_vip = 0x40;        // in Record::result: query arrived on the active Virtual IP

struct FileHeader {
    std::array<char, 8> magic;
    std::uint32_t block_bytes;
    std::uint32_t blocks;
    std::uint64_t created;
};
constexpr std::array<char, 8> k_file_magic{'D', 'N', 'S', 'D', 'L', 'O', 'G', '1'};

struct Hour {
    std::uint32_t hour;                 // unix time / 3600
    std::array<std::uint32_t, 7> count; // by Result
    std::uint64_t upstream_us;
};
static_assert(sizeof(Hour) == 40);
static_assert(k_hours_at + (k_hours * sizeof(Hour)) <= k_block);

// A block: this header, then `records` Records, then free space, then the
// strings the records point at, growing down from the end. A string is a
// length byte and its bytes, stored once however many records use it.
struct BlockHeader {
    std::array<char, 4> magic;
    std::uint32_t records;
    std::uint32_t strings_at;
    std::uint32_t unused;
    std::uint64_t seq; // goes up by one per block written; the highest is the newest
    std::uint64_t base_time;
};
static_assert(sizeof(BlockHeader) == 32);
constexpr std::array<char, 4> k_block_magic{'D', 'Q', 'B', '1'};

struct Record {
    std::uint16_t name_at;
    std::uint16_t qtype;
    std::uint8_t result; // Result, plus k_v6
    std::uint8_t detail;
    std::uint16_t dt; // seconds after the block's base_time
    // answered, failed: microseconds. blocked: (offset of the rule's text
    // << 8) | suffix; no offset means the rule is "||" + name.substr(suffix) + "^".
    std::uint32_t extra;
    std::uint32_t client; // IPv4 address in network order, or an offset
};
static_assert(sizeof(Record) == 16);

bool pwrite_all(int fd, const void* data, std::size_t n, std::size_t at) {
    return ::pwrite(fd, data, n, static_cast<off_t>(at)) == static_cast<ssize_t>(n);
}

} // namespace

struct QueryLog::File {
    int fd = -1;
    std::uint32_t blocks = 0;
    std::uint32_t index = 0;
    BlockHeader head{
        .magic = k_block_magic, .records = 0, .strings_at = k_block, .unused = 0, .seq = 1, .base_time = 0};
    std::uint32_t flushed_records = 0;
    std::uint32_t flushed_strings_at = k_block;
    std::array<std::uint8_t, k_block> block;
    std::array<std::uint16_t, 4096> strings{}; // offsets of the strings in this block, by hash
    std::size_t string_count = 0;
    std::vector<Hour> hours = std::vector<Hour>(k_hours);
    std::int64_t dirty_hour = -1;
    bool failed = false;

    File() = default;
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() {
        if (fd >= 0) {
            ::close(fd);
        }
    }

    // Offset of the string in this block, adding it if it is new. 0 if the
    // block has no room for it and for one more record.
    std::uint16_t intern(std::span<const std::uint8_t> bytes) {
        const std::size_t len = std::min<std::size_t>(bytes.size(), 255);
        const std::uint64_t hash = hash_bytes(bytes.first(len));
        for (std::size_t i = hash & (strings.size() - 1);; i = (i + 1) & (strings.size() - 1)) {
            const std::uint16_t at = strings[i];
            if (at == 0) {
                const std::size_t floor = sizeof(BlockHeader) + ((head.records + std::size_t{1}) * sizeof(Record));
                if (string_count >= k_strings_max || head.strings_at < floor + len + 1) {
                    return 0;
                }
                head.strings_at -= static_cast<std::uint32_t>(len + 1);
                block[head.strings_at] = static_cast<std::uint8_t>(len);
                if (len > 0) {
                    std::memcpy(block.data() + head.strings_at + 1, bytes.data(), len);
                }
                strings[i] = static_cast<std::uint16_t>(head.strings_at);
                ++string_count;
                return strings[i];
            }
            if (block[at] == len && (len == 0 || std::memcmp(block.data() + at + 1, bytes.data(), len) == 0)) {
                return at;
            }
        }
    }

    // Writes what changed since the last flush: the new strings, the new
    // records, and the header last, so the header never counts a record
    // that is not in the file yet.
    void flush() {
        const std::size_t at = (std::size_t{1} + index) * k_block;
        if (head.records != flushed_records) {
            bool ok = pwrite_all(fd, block.data() + head.strings_at, flushed_strings_at - head.strings_at,
                                 at + head.strings_at);
            const std::size_t from = sizeof(BlockHeader) + (flushed_records * sizeof(Record));
            ok =
                ok && pwrite_all(fd, block.data() + from, (head.records - flushed_records) * sizeof(Record), at + from);
            ok = ok && pwrite_all(fd, &head, sizeof(head), at);
            failed = failed || !ok;
            flushed_records = head.records;
            flushed_strings_at = head.strings_at;
        }
        if (dirty_hour >= 0) {
            const auto i = static_cast<std::size_t>(dirty_hour);
            failed = !pwrite_all(fd, &hours[i], sizeof(Hour), k_hours_at + (i * sizeof(Hour))) || failed;
            dirty_hour = -1;
        }
    }

    void next_block() {
        flush();
        index = (index + 1) % blocks;
        head.seq += 1;
        head.records = 0;
        head.strings_at = k_block;
        head.base_time = 0;
        flushed_records = 0;
        flushed_strings_at = k_block;
        strings.fill(0);
        string_count = 0;
    }

    Hour& hour_at(std::uint64_t unix_time) {
        const auto hour = static_cast<std::uint32_t>(unix_time / 3600);
        const std::size_t i = hour % k_hours;
        if (dirty_hour >= 0 && static_cast<std::size_t>(dirty_hour) != i) {
            flush();
        }
        if (hours[i].hour != hour) {
            hours[i] = Hour{.hour = hour, .count = {}, .upstream_us = 0};
        }
        dirty_hour = static_cast<std::int64_t>(i);
        return hours[i];
    }

    void append(const LogEvent& e, std::string_view host, std::string_view rule, std::uint64_t unix_time) {
        Hour& hour = hour_at(unix_time);
        hour.count[static_cast<std::size_t>(e.result)] += 1;
        hour.upstream_us += e.result == Result::answered ? e.elapsed_us : 0;

        for (int attempt = 0; attempt < 2; ++attempt) {
            if (head.records == 0) {
                head.base_time = unix_time;
            }
            const std::uint64_t dt = unix_time >= head.base_time ? unix_time - head.base_time : 0;
            const auto bytes = [](std::string_view s) {
                return std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
            };
            // Room for the record itself; intern() checks the same for each
            // string it has to add.
            const bool room =
                sizeof(BlockHeader) + ((head.records + std::size_t{1}) * sizeof(Record)) <= head.strings_at;
            const std::uint16_t name_at = dt > 0xFFFF || !room ? 0 : intern(bytes(host));
            const std::uint16_t rule_at = name_at == 0 || rule.empty() ? 0 : intern(bytes(rule));
            const std::uint16_t client_at = name_at == 0 || e.family != 6 ? 0 : intern(e.client);
            if (name_at == 0 || (!rule.empty() && rule_at == 0) || (e.family == 6 && client_at == 0)) {
                next_block();
                continue;
            }
            Record r{.name_at = name_at,
                     .qtype = e.qtype,
                     .result = static_cast<std::uint8_t>(static_cast<std::uint8_t>(e.result) |
                                                         (e.family == 6 ? k_v6 : 0) |
                                                         ((e.flags & k_log_vip) != 0 ? k_vip : 0)),
                     .detail = e.detail,
                     .dt = static_cast<std::uint16_t>(dt),
                     .extra = e.result == Result::blocked ? (std::uint32_t{rule_at} << 8) | e.suffix : e.elapsed_us,
                     .client = client_at};
            if (e.family != 6) {
                std::memcpy(&r.client, e.client.data(), 4);
            }
            std::memcpy(block.data() + sizeof(BlockHeader) + (head.records * sizeof(Record)), &r, sizeof(r));
            head.records += 1;
            return;
        }
    }
};

void QueryLog::Writer::add(LogEvent event, std::string_view host, std::string_view rule) {
    event.name_len = static_cast<std::uint8_t>(std::min<std::size_t>(host.size(), 255));
    event.rule_len = static_cast<std::uint8_t>(std::min<std::size_t>(rule.size(), 255));
    const std::uint32_t size = (sizeof(LogEvent) + event.name_len + event.rule_len + 3U) & ~3U;
    std::unique_lock<std::mutex> lock;
    if (shared_) {
        lock = std::unique_lock(mutex_);
    }
    const std::uint32_t head = head_.load(std::memory_order_relaxed);
    const std::uint32_t used = head - tail_.load(std::memory_order_acquire);
    if (k_bytes - used < size) {
        // The background thread has fallen behind. Answering comes first:
        // the entry is counted and let go.
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    auto* ring = bytes_.as<std::uint8_t>();
    auto put = [&](std::uint32_t at, const void* data, std::uint32_t n) {
        if (n == 0) {
            return;
        }
        at &= k_bytes - 1;
        const std::uint32_t first = std::min(n, k_bytes - at);
        std::memcpy(ring + at, data, first);
        if (n > first) {
            std::memcpy(ring, static_cast<const std::uint8_t*>(data) + first, n - first);
        }
    };
    put(head, &event, sizeof(event));
    put(head + sizeof(event), host.data(), event.name_len);
    put(head + sizeof(event) + event.name_len, rule.data(), event.rule_len);
    head_.store(head + size, std::memory_order_release);
    // Crossing the half-way mark wakes the background thread early.
    if (used < k_bytes / 2 && used + size >= k_bytes / 2) {
        log_.wake();
    }
}

void QueryLog::wake() {
    {
        const std::scoped_lock lock(mutex_);
        wanted_ = true;
    }
    ready_.notify_one();
}

void QueryLog::drain(Writer& w, std::int64_t wall_offset) {
    const auto* ring = w.bytes_.as<std::uint8_t>();
    auto get = [&](std::uint32_t at, void* out, std::uint32_t n) {
        if (n == 0) {
            return;
        }
        at &= Writer::k_bytes - 1;
        const std::uint32_t first = std::min(n, Writer::k_bytes - at);
        std::memcpy(out, ring + at, first);
        if (n > first) {
            std::memcpy(static_cast<std::uint8_t*>(out) + first, ring, n - first);
        }
    };
    std::uint32_t tail = w.tail_.load(std::memory_order_relaxed);
    const std::uint32_t head = w.head_.load(std::memory_order_acquire);
    std::array<char, 256> host;
    std::array<char, 256> rule;
    while (tail != head) {
        LogEvent e;
        get(tail, &e, sizeof(e));
        get(tail + sizeof(e), host.data(), e.name_len);
        get(tail + sizeof(e) + e.name_len, rule.data(), e.rule_len);
        tail += (sizeof(LogEvent) + e.name_len + e.rule_len + 3U) & ~3U;
        file_->append(e, {host.data(), e.name_len}, {rule.data(), e.rule_len},
                      static_cast<std::uint64_t>(e.time_s + wall_offset));
    }
    w.tail_.store(tail, std::memory_order_release);
}

void QueryLog::run(const std::atomic<std::uint32_t>& clock_s) {
    for (;;) {
        bool stop = false;
        {
            std::unique_lock lock(mutex_);
            ready_.wait_for(lock, std::chrono::seconds(1), [&] { return wanted_ || stopping_; });
            wanted_ = false;
            stop = stopping_;
        }
        const std::int64_t wall_offset =
            static_cast<std::int64_t>(std::time(nullptr)) - clock_s.load(std::memory_order_relaxed);
        for (const auto& w : writers_) {
            drain(*w, wall_offset);
        }
        file_->flush();
        if (stop) {
            return;
        }
    }
}

QueryLog::QueryLog(std::unique_ptr<File> file) : file_(std::move(file)) {}

QueryLog::~QueryLog() {
    stop();
}

QueryLog::Writer* QueryLog::writer(bool shared) {
    writers_.push_back(std::unique_ptr<Writer>(new Writer(*this, shared)));
    return writers_.back().get();
}

void QueryLog::start(const std::atomic<std::uint32_t>& clock_s) {
    thread_ = std::thread([this, &clock_s] { run(clock_s); });
}

void QueryLog::stop() {
    if (!thread_.joinable()) {
        return;
    }
    {
        const std::scoped_lock lock(mutex_);
        stopping_ = true;
    }
    ready_.notify_one();
    thread_.join();
}

std::uint64_t QueryLog::dropped() const {
    std::uint64_t n = 0;
    for (const auto& w : writers_) {
        n += w->dropped_.load(std::memory_order_relaxed);
    }
    return n;
}

std::unique_ptr<QueryLog> QueryLog::open(const std::string& path, unsigned megabytes, std::string& error) {
    auto file = std::make_unique<File>();
    file->blocks = std::clamp<std::uint32_t>(megabytes * 16U, 2, 16384) - 1;
    const std::size_t want = (std::size_t{1} + file->blocks) * k_block;
    // Readable by its owner only: the log is the household's browsing.
    file->fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    struct stat st{};
    if (file->fd < 0 || ::fstat(file->fd, &st) != 0) {
        error = "cannot open " + path + ": " + std::strerror(errno);
        return nullptr;
    }
    FileHeader header{};
    const bool readable = ::pread(file->fd, &header, sizeof(header), 0) == static_cast<ssize_t>(sizeof(header));
    const bool same = readable && static_cast<std::size_t>(st.st_size) == want && header.magic == k_file_magic &&
                      header.block_bytes == k_block && header.blocks == file->blocks;
    if (same) {
        // Carry on after the newest block already there.
        const auto hours_bytes = static_cast<ssize_t>(k_hours * sizeof(Hour));
        if (::pread(file->fd, file->hours.data(), static_cast<std::size_t>(hours_bytes), k_hours_at) != hours_bytes) {
            std::ranges::fill(file->hours, Hour{});
        }
        std::uint64_t newest = 0;
        for (std::uint32_t i = 0; i < file->blocks; ++i) {
            BlockHeader b{};
            const auto at = static_cast<off_t>((std::size_t{1} + i) * k_block);
            if (::pread(file->fd, &b, sizeof(b), at) == static_cast<ssize_t>(sizeof(b)) && b.magic == k_block_magic &&
                b.seq > newest) {
                newest = b.seq;
                file->index = (i + 1) % file->blocks;
            }
        }
        file->head.seq = newest + 1;
    } else {
        // New, or made with another size: start empty at the size asked for.
        // The size is set once here and the file never grows.
        header = FileHeader{.magic = k_file_magic,
                            .block_bytes = k_block,
                            .blocks = file->blocks,
                            .created = static_cast<std::uint64_t>(std::time(nullptr))};
        if (::ftruncate(file->fd, 0) != 0 || ::ftruncate(file->fd, static_cast<off_t>(want)) != 0 ||
            !pwrite_all(file->fd, &header, sizeof(header), 0)) {
            error = "cannot size " + path + ": " + std::strerror(errno);
            return nullptr;
        }
    }
    return std::unique_ptr<QueryLog>(new QueryLog(std::move(file)));
}

// ---- reading ----

namespace {

struct Entry {
    std::uint64_t time = 0;
    std::uint16_t qtype = 0;
    Result result = Result::answered;
    std::uint8_t detail = 0;
    bool via_vip = false;
    std::uint32_t extra = 0;
    std::string_view name;
    std::string_view rule; // blocked by a rule that is not "||name^"
    std::uint32_t v4 = 0;
    std::string_view v6;
    std::uint32_t name_at = 0; // where the name's text sits in its block: the same name, the same place
};

// The file is mapped, not read: a look at the newest queries touches a block
// or two, not all of it. The server may be writing meanwhile, so nothing is
// parsed in place: each block is copied first and the copy is checked.
class Reader {
public:
    Reader() = default;
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;
    ~Reader() {
        if (map_ != nullptr) {
            ::munmap(map_, size_);
        }
    }

    bool load(const std::string& path) {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat st{};
        if (fd < 0 || ::fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(2 * k_block)) {
            if (fd >= 0) {
                ::close(fd);
            }
            return false;
        }
        size_ = static_cast<std::size_t>(st.st_size);
        void* map = ::mmap(nullptr, size_, PROT_READ, MAP_SHARED, fd, 0);
        ::close(fd);
        if (map == MAP_FAILED) {
            return false;
        }
        map_ = static_cast<std::uint8_t*>(map);
        FileHeader header{};
        std::memcpy(&header, map_, sizeof(header));
        if (header.magic != k_file_magic || header.block_bytes != k_block ||
            (std::size_t{1} + header.blocks) * k_block != size_) {
            return false;
        }
        hours_.resize(k_hours);
        std::memcpy(hours_.data(), map_ + k_hours_at, k_hours * sizeof(Hour));
        for (std::uint32_t i = 0; i < header.blocks; ++i) {
            const std::uint8_t* block = map_ + ((std::size_t{1} + i) * k_block);
            BlockHeader b{};
            std::memcpy(&b, block, sizeof(b));
            if (b.magic == k_block_magic && b.records != 0) {
                blocks_.push_back({b.seq, block});
            }
        }
        std::ranges::sort(blocks_, std::greater{}, &Block::seq);
        scratch_.resize(k_block);
        return true;
    }

    // Newest first. fn returns false to stop.
    template<typename Fn>
    void each(Fn&& fn) const {
        each(fn, [] {});
    }

    // The same, and block_done is called after the last entry of each block,
    // while the text of its entries is still there.
    template<typename Fn, typename Done>
    void each(Fn&& fn, Done&& block_done) const {
        for (const Block& mapped : blocks_) {
            std::memcpy(scratch_.data(), mapped.data, k_block);
            const Block block{mapped.seq, scratch_.data()};
            BlockHeader b{};
            std::memcpy(&b, block.data, sizeof(b));
            if (b.magic != k_block_magic || b.strings_at > k_block ||
                sizeof(BlockHeader) + (std::size_t{b.records} * sizeof(Record)) > b.strings_at) {
                continue;
            }
            auto text = [&](std::size_t at) -> std::string_view {
                if (at < b.strings_at || at >= k_block || at + 1 + block.data[at] > k_block) {
                    return {};
                }
                return {reinterpret_cast<const char*>(block.data + at + 1), block.data[at]};
            };
            for (std::uint32_t i = b.records; i > 0; --i) {
                Record r{};
                std::memcpy(&r, block.data + sizeof(BlockHeader) + ((i - 1) * sizeof(Record)), sizeof(r));
                Entry e;
                e.time = b.base_time + r.dt;
                e.qtype = r.qtype;
                e.result = static_cast<Result>(r.result & ~(k_v6 | k_vip));
                e.via_vip = (r.result & k_vip) != 0;
                e.detail = r.detail;
                e.extra = r.extra;
                e.name = text(r.name_at);
                e.name_at = r.name_at;
                if (e.result == Result::blocked && (r.extra >> 8) != 0) {
                    e.rule = text(r.extra >> 8);
                }
                if ((r.result & k_v6) != 0) {
                    e.v6 = text(r.client);
                } else {
                    e.v4 = r.client;
                }
                if (!fn(e)) {
                    return;
                }
            }
            block_done();
        }
    }

    [[nodiscard]] const std::vector<Hour>& hours() const {
        return hours_;
    }

private:
    struct Block {
        std::uint64_t seq;
        const std::uint8_t* data;
    };
    std::uint8_t* map_ = nullptr;
    std::size_t size_ = 0;
    std::vector<Block> blocks_;
    std::vector<Hour> hours_;
    mutable std::vector<std::uint8_t, PageAllocator<std::uint8_t>>
        scratch_; // the block being read; an Entry's text points into it
};

// A name or rule as it is safe to print: a client can put any byte in a
// name, so anything but plain visible characters comes out as \DDD, the way
// DNS writes such bytes.
std::string printable(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (const char c : raw) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte > 0x20 && byte < 0x7F && c != '\\') {
            out += c;
        } else {
            std::array<char, 8> esc{};
            std::snprintf(esc.data(), esc.size(), "\\%03u", static_cast<unsigned>(byte));
            out += esc.data();
        }
    }
    return out;
}

std::string client_text(const Entry& e) {
    std::array<char, INET6_ADDRSTRLEN> out{};
    if (e.v6.size() == 16) {
        inet_ntop(AF_INET6, e.v6.data(), out.data(), out.size());
    } else {
        inet_ntop(AF_INET, &e.v4, out.data(), out.size());
    }
    return out.data();
}

std::string type_text(std::uint16_t type) {
    static constexpr std::array<std::pair<std::uint16_t, std::string_view>, 15> k_names{{{1, "A"},
                                                                                         {2, "NS"},
                                                                                         {5, "CNAME"},
                                                                                         {6, "SOA"},
                                                                                         {12, "PTR"},
                                                                                         {15, "MX"},
                                                                                         {16, "TXT"},
                                                                                         {28, "AAAA"},
                                                                                         {33, "SRV"},
                                                                                         {43, "DS"},
                                                                                         {48, "DNSKEY"},
                                                                                         {64, "SVCB"},
                                                                                         {65, "HTTPS"},
                                                                                         {255, "ANY"},
                                                                                         {257, "CAA"}}};
    for (const auto& [value, name] : k_names) {
        if (value == type) {
            return std::string(name);
        }
    }
    return "TYPE" + std::to_string(type);
}

std::string_view rcode_text(std::uint8_t rcode) {
    static constexpr std::array<std::string_view, 6> k_names{
        "", "format error", "server failure", "no such name", "not implemented", "refused"};
    return rcode < k_names.size() ? k_names[rcode] : std::string_view{"error"};
}

std::string outcome_text(const Entry& e) {
    std::array<char, 64> ms{};
    std::snprintf(ms.data(), ms.size(), "%.1f ms", e.extra / 1000.0);
    switch (e.result) {
        case Result::answered:
        case Result::cached: {
            std::string out = e.result == Result::cached ? "cached" : std::string("upstream ") + ms.data();
            if (e.detail != 0) {
                out += ", ";
                out += rcode_text(e.detail);
            }
            return out;
        }
        case Result::blocked: {
            std::string out = "BLOCKED list " + std::to_string(e.detail + 1) + " ";
            if (!e.rule.empty()) {
                return out + printable(e.rule);
            }
            const std::size_t suffix = std::min<std::size_t>(e.extra & 0xFFU, e.name.size());
            return out + "||" + printable(e.name.substr(suffix)) + "^";
        }
        case Result::rewritten:
            return "rewritten";
        case Result::local:
            return "answered here";
        case Result::refused:
            return "refused";
        case Result::failed:
            return std::string("FAILED after ") + ms.data();
    }
    return "?";
}

std::string time_text(std::uint64_t unix_time, const char* format) {
    const auto t = static_cast<std::time_t>(unix_time);
    std::tm tm{};
    localtime_r(&t, &tm);
    std::array<char, 32> out{};
    std::strftime(out.data(), out.size(), format, &tm);
    return out.data();
}

// Counts by text. The keys own their bytes: an Entry's text lasts only for
// its block.
struct TextHash {
    using is_transparent = void;
    std::size_t operator()(std::string_view text) const {
        return std::hash<std::string_view>{}(text);
    }
};
using NameCounts = std::pmr::unordered_map<std::pmr::string, std::uint32_t, TextHash, std::equal_to<>>;

void count_many(NameCounts& counts, std::string_view text, std::uint32_t n) {
    const auto it = counts.find(text);
    if (it != counts.end()) {
        it->second += n;
    } else {
        counts.emplace(std::piecewise_construct, std::forward_as_tuple(text), std::forward_as_tuple(n));
    }
}

void count_one(NameCounts& counts, std::string_view text) {
    count_many(counts, text, 1);
}

// Memory for one pass over the log, taken from the system in whole pages
// and all handed back when the pass is over. Counting a full log makes tens
// of thousands of small pieces; from the heap they would stay with this
// process for good.
class PageResource final : public std::pmr::memory_resource {
    void* do_allocate(std::size_t bytes, std::size_t /*alignment*/) override {
        void* p = ::mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p == MAP_FAILED) {
            throw std::bad_alloc();
        }
        return p;
    }
    void do_deallocate(void* p, std::size_t bytes, std::size_t /*alignment*/) override {
        ::munmap(p, bytes);
    }
    [[nodiscard]] bool do_is_equal(const std::pmr::memory_resource& other) const noexcept override {
        return this == &other;
    }
};

// Counts names a block at a time. A block stores each name once, so within
// it a name is known by where its text sits and counting is an array bump;
// the costly lookup by text happens once per name per block, not per query.
class BlockCounts {
public:
    void add(std::uint32_t at, std::string_view text) {
        if (at < count_.size() && count_[at]++ == 0) {
            used_.emplace_back(at, text);
        }
    }
    // Call while the block's text is still there.
    void flush(NameCounts& into) {
        for (const auto& [at, text] : used_) {
            count_many(into, text, count_[at]);
            count_[at] = 0;
        }
        used_.clear();
    }

private:
    // Whole pages, which go straight back to the system; the heap would keep them.
    std::vector<std::uint32_t, PageAllocator<std::uint32_t>> count_ =
        std::vector<std::uint32_t, PageAllocator<std::uint32_t>>(k_block);
    std::vector<std::pair<std::uint32_t, std::string_view>> used_;
};

std::vector<Counted> busiest(const NameCounts& counts, std::size_t keep) {
    std::vector<std::pair<std::uint32_t, std::string_view>> rows;
    rows.reserve(counts.size());
    for (const auto& [key, n] : counts) {
        rows.emplace_back(n, key);
    }
    keep = std::min(keep, rows.size());
    std::ranges::partial_sort(rows, rows.begin() + static_cast<std::ptrdiff_t>(keep), std::greater{});
    std::vector<Counted> out;
    for (std::size_t i = 0; i < keep; ++i) {
        out.push_back({printable(rows[i].second), rows[i].first});
    }
    return out;
}

// The rule that blocked it, as it is written in a list.
std::string rule_text(const Entry& e) {
    if (!e.rule.empty()) {
        return printable(e.rule);
    }
    const std::size_t suffix = std::min<std::size_t>(e.extra & 0xFFU, e.name.size());
    return "||" + printable(e.name.substr(suffix)) + "^";
}

} // namespace

bool read_log(const std::string& path, const LogQuery& query, std::vector<LogRow>& out) {
    Reader reader;
    if (!reader.load(path)) {
        return false;
    }
    std::string needle(query.name);
    std::ranges::transform(needle, needle.begin(),
                           [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    const std::size_t limit = std::min<std::size_t>(query.limit, 1000);
    reader.each([&](const Entry& e) {
        if (out.size() >= limit) {
            return false;
        }
        if ((query.blocked_only && e.result != Result::blocked) || e.name.find(needle) == std::string_view::npos) {
            return true;
        }
        std::string client = client_text(e);
        if (!query.client.empty() && client != query.client) {
            return true;
        }
        LogRow row;
        row.time = e.time;
        row.result = e.result;
        row.via_vip = e.via_vip;
        row.client = std::move(client);
        row.type = type_text(e.qtype);
        row.name = printable(e.name);
        if (e.result == Result::blocked) {
            row.list = static_cast<std::uint8_t>(e.detail + 1);
            row.note = rule_text(e);
        } else {
            if (e.result == Result::answered || e.result == Result::failed) {
                std::array<char, 32> ms{};
                std::snprintf(ms.data(), ms.size(), e.extra < 10000 ? "%.1f ms" : "%.0f ms", e.extra / 1000.0);
                row.note = ms.data();
            }
            if ((e.result == Result::answered || e.result == Result::cached) && e.detail != 0) {
                row.note += row.note.empty() ? "" : ", ";
                row.note += rcode_text(e.detail);
            }
        }
        out.push_back(std::move(row));
        return true;
    });
    return true;
}

bool read_summary(const std::string& path, unsigned hours, Summary& out) {
    Reader reader;
    if (!reader.load(path)) {
        return false;
    }
    hours = std::clamp(hours, 1U, k_hours);
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    const std::uint64_t last_hour = now / 3600;
    std::uint64_t upstream_us = 0;
    std::uint64_t answered = 0;
    for (std::uint64_t hour = last_hour + 1 - hours; hour <= last_hour; ++hour) {
        Summary::Hour point{
            .start = hour * 3600, .queries = 0, .blocked = 0, .cached = 0, .failed = 0, .answered = 0, .upstream_us = 0};
        const Hour& h = reader.hours()[hour % k_hours];
        if (h.hour == hour) {
            for (const std::uint32_t c : h.count) {
                point.queries += c;
            }
            point.blocked = h.count[static_cast<std::size_t>(Result::blocked)];
            point.cached = h.count[static_cast<std::size_t>(Result::cached)];
            point.failed = h.count[static_cast<std::size_t>(Result::failed)];
            point.answered = h.count[static_cast<std::size_t>(Result::answered)];
            point.upstream_us = h.upstream_us;
            out.cached += point.cached;
            out.failed += point.failed;
            out.answered += point.answered;
            answered += point.answered;
            upstream_us += h.upstream_us;
        }
        out.queries += point.queries;
        out.blocked += point.blocked;
        out.hours.push_back(point);
    }
    out.upstream_ms = answered == 0 ? 0 : static_cast<double>(upstream_us) / 1000.0 / static_cast<double>(answered);

    const std::uint64_t from = (last_hour + 1 - hours) * 3600;
    PageResource pages;
    std::pmr::monotonic_buffer_resource arena(std::size_t{1} << 16, &pages);
    NameCounts names(&arena);
    NameCounts blocked(&arena);
    NameCounts clients(&arena);
    BlockCounts block_names;
    BlockCounts block_blocked;
    std::pmr::unordered_map<std::uint32_t, std::uint32_t> v4_clients(&arena);
    std::vector<std::uint32_t, PageAllocator<std::uint32_t>> times;
    const auto block_done = [&] {
        block_names.flush(names);
        block_blocked.flush(blocked);
    };
    reader.each(
        [&](const Entry& e) {
            if (e.time < from) {
                return false;
            }
            block_names.add(e.name_at, e.name);
            if (e.result == Result::blocked) {
                block_blocked.add(e.name_at, e.name);
            } else if (e.result == Result::answered) {
                times.push_back(e.extra);
            }
            if (e.v6.empty()) {
                ++v4_clients[e.v4];
            } else {
                count_one(clients, client_text(e));
            }
            return true;
        },
        block_done);
    block_done(); // a block it stopped part way through
    if (!times.empty()) {
        auto at = [&](double q) {
            const auto i = static_cast<std::size_t>(q * static_cast<double>(times.size() - 1));
            std::ranges::nth_element(times, times.begin() + static_cast<std::ptrdiff_t>(i));
            return times[i] / 1000.0;
        };
        out.p50_ms = at(0.5);
        out.p99_ms = at(0.99);
    }
    for (const auto& [address, n] : v4_clients) {
        Entry e;
        e.v4 = address;
        count_many(clients, client_text(e), n);
    }
    out.top_names = busiest(names, 10);
    out.top_blocked = busiest(blocked, 10);
    out.top_clients = busiest(clients, 10);
    return true;
}

int print_log(const std::string& path, std::size_t limit, std::string_view name_filter, bool blocked_only) {
    Reader reader;
    if (!reader.load(path)) {
        std::fprintf(stderr, "blockhead: %s is not a query log\n", path.c_str());
        return 1;
    }
    std::size_t shown = 0;
    reader.each([&](const Entry& e) {
        if ((blocked_only && e.result != Result::blocked) || e.name.find(name_filter) == std::string_view::npos) {
            return true;
        }
        std::printf("%s  %-15s  %-5s  %s  %s%s\n", time_text(e.time, "%m-%d %H:%M:%S").c_str(),
                    client_text(e).c_str(), type_text(e.qtype).c_str(), printable(e.name).c_str(),
                    outcome_text(e).c_str(), e.via_vip ? " [vip]" : "");
        return ++shown < limit;
    });
    return 0;
}

int print_report(const std::string& path, unsigned hours) {
    Reader reader;
    if (!reader.load(path)) {
        std::fprintf(stderr, "blockhead: %s is not a query log\n", path.c_str());
        return 1;
    }
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    const std::uint64_t from = now - (std::uint64_t{hours} * 3600);

    // Totals come from the hourly table, which reaches back 30 days however
    // small the log is.
    std::array<std::uint64_t, 7> count{};
    std::uint64_t upstream_us = 0;
    for (const Hour& h : reader.hours()) {
        if (std::uint64_t{h.hour} * 3600 + 3600 > from && std::uint64_t{h.hour} * 3600 <= now) {
            for (std::size_t i = 0; i < count.size(); ++i) {
                count[i] += h.count[i];
            }
            upstream_us += h.upstream_us;
        }
    }
    std::uint64_t total = 0;
    for (const std::uint64_t c : count) {
        total += c;
    }

    // The rest comes from the queries still in the log.
    NameCounts names;
    NameCounts blocked;
    NameCounts clients;
    std::vector<std::uint32_t> times;
    std::uint64_t seen = 0;
    std::uint64_t oldest = now;
    reader.each([&](const Entry& e) {
        if (e.time < from) {
            return false;
        }
        ++seen;
        oldest = std::min(oldest, e.time);
        count_one(names, e.name);
        count_one(clients, client_text(e));
        if (e.result == Result::blocked) {
            count_one(blocked, e.name);
        } else if (e.result == Result::answered) {
            times.push_back(e.extra);
        }
        return true;
    });

    auto share = [&](std::uint64_t n) {
        return total == 0 ? 0.0 : 100.0 * static_cast<double>(n) / static_cast<double>(total);
    };
    auto of = [&](Result r) { return count[static_cast<std::size_t>(r)]; };
    std::printf("last %u h: %llu queries\n", hours, static_cast<unsigned long long>(total));
    const std::array<std::pair<const char*, Result>, 7> rows{{{"blocked", Result::blocked},
                                                              {"from cache", Result::cached},
                                                              {"from upstream", Result::answered},
                                                              {"rewritten", Result::rewritten},
                                                              {"answered here", Result::local},
                                                              {"refused", Result::refused},
                                                              {"failed", Result::failed}}};
    for (const auto& [label, result] : rows) {
        if (of(result) != 0) {
            std::printf("  %-14s %9llu  %5.1f%%\n", label, static_cast<unsigned long long>(of(result)),
                        share(of(result)));
        }
    }
    if (of(Result::answered) != 0) {
        std::printf("upstream time: average %.1f ms",
                    static_cast<double>(upstream_us) / 1000.0 / static_cast<double>(of(Result::answered)));
        if (!times.empty()) {
            auto at = [&](double q) {
                const auto i = static_cast<std::size_t>(q * static_cast<double>(times.size() - 1));
                std::ranges::nth_element(times, times.begin() + static_cast<std::ptrdiff_t>(i));
                return times[i] / 1000.0;
            };
            std::printf(", half under %.1f ms, 99%% under %.1f ms", at(0.5), at(0.99));
        }
        std::printf("\n");
    }
    std::printf("log holds %llu of them, back to %s\n", static_cast<unsigned long long>(seen),
                time_text(oldest, "%m-%d %H:%M").c_str());

    auto top = [](const char* title, const NameCounts& map) {
        const std::vector<Counted> rows = busiest(map, 10);
        if (!rows.empty()) {
            std::printf("\n%s\n", title);
        }
        for (const Counted& row : rows) {
            std::printf("  %8u  %s\n", row.count, row.label.c_str());
        }
    };
    top("top names", names);
    top("top blocked", blocked);
    top("top clients", clients);
    return 0;
}

} // namespace blockhead
