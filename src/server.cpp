#include "blockhead/server.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/random.h>
#if defined(__APPLE__)
#include <sys/event.h>
#endif
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#include "blockhead/cache.hpp"
#include "blockhead/dot.hpp"
#include "blockhead/lists.hpp"
#include "blockhead/log.hpp"
#include "blockhead/pages.hpp"
#ifdef BLOCKHEAD_TLS
#include <openssl/ssl.h>
#endif

namespace blockhead {
namespace {

using namespace wire;

constexpr std::size_t k_udp_in = 1500;    // a query never needs more
constexpr std::size_t k_udp_reply = 4096; // largest answer taken from upstream over UDP
constexpr std::size_t k_tcp_message = 65535;
constexpr std::size_t k_opt_bytes = 11;        // an EDNS record with no options
constexpr std::uint16_t k_upstream_udp = 1232; // what we tell upstream we can receive
constexpr std::size_t k_pending_max = 2048;    // questions waiting on upstream at once
constexpr std::size_t k_tcp_jobs_max = 64;
constexpr std::size_t k_ready = 32; // sockets kept open ahead of need, per upstream
constexpr std::size_t k_upstreams_max = 16;
constexpr std::size_t k_waiters_max = 32; // clients that can share one upstream question
constexpr std::size_t k_flight_buckets = 4096;
constexpr unsigned k_tcp_clients_max = 32;
constexpr unsigned k_tries_max = 4;
constexpr std::size_t k_race_max = k_tries_max; // keep racing legs open up to k_tries_max
constexpr std::uint64_t k_hedge_ns = 50'000'000ULL;
constexpr std::uint64_t k_try_ns = 1'000'000'000ULL;
constexpr int k_tcp_timeout_ms = 3000;

std::atomic<bool> g_stop{false};

std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

std::uint64_t random64() {
    thread_local std::uint64_t state = [] {
        std::uint64_t seed = 0;
        if (getentropy(&seed, sizeof(seed)) != 0 || seed == 0) {
            seed = now_ns() | 1U;
        }
        return seed;
    }();
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

// Numbers nobody can predict from earlier ones. The message id and source
// port of an upstream question are all that tell a real answer from a forged
// one, so they do not come from random64.
std::uint16_t secret16() {
    thread_local std::array<std::uint16_t, 128> pool;
    thread_local std::size_t left = 0;
    if (left == 0) {
        if (getentropy(pool.data(), sizeof(pool)) != 0) {
            for (std::uint16_t& v : pool) {
                v = static_cast<std::uint16_t>(random64() >> 24);
            }
        }
        left = pool.size();
    }
    return pool[--left];
}

class Fd {
public:
    Fd() = default;
    // Close-on-exec: the curl that fetches lists must not inherit sockets.
    explicit Fd(int fd) : fd_(fd) {
        if (fd_ >= 0) {
            fcntl(fd_, F_SETFD, FD_CLOEXEC);
        }
    }
    Fd(Fd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Fd& operator=(Fd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() {
        reset();
    }
    [[nodiscard]] int get() const {
        return fd_;
    }
    [[nodiscard]] bool ok() const {
        return fd_ >= 0;
    }

private:
    void reset() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = -1;
    }
    int fd_ = -1;
};

struct Address {
    sockaddr_storage storage{};
    socklen_t len = 0;
    // A client's question came to this address of ours (IPv4, when listening on
    // every address). The answer must leave from it: a machine with two
    // addresses on one network would otherwise pick either, and the client
    // drops an answer from an address it did not ask. Zero: the system picks.
    in_addr local{};
    [[nodiscard]] const sockaddr* get() const {
        return reinterpret_cast<const sockaddr*>(&storage);
    }
};

// "1.2.3.4", "1.2.3.4:53", "[::1]:53" or "::1".
bool parse_address(const std::string& text, const char* default_port, Address& out) {
    std::string host = text;
    std::string port = default_port;
    if (!text.empty() && text.front() == '[') {
        const auto close = text.find(']');
        if (close == std::string::npos) {
            return false;
        }
        host = text.substr(1, close - 1);
        if (close + 2 < text.size() && text[close + 1] == ':') {
            port = text.substr(close + 2);
        }
    } else if (std::ranges::count(text, ':') == 1) {
        const auto colon = text.find(':');
        host = text.substr(0, colon);
        port = text.substr(colon + 1);
    }
    addrinfo hints{};
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* found = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &found) != 0 || found == nullptr) {
        return false;
    }
    std::memcpy(&out.storage, found->ai_addr, found->ai_addrlen);
    out.len = found->ai_addrlen;
    freeaddrinfo(found);
    return true;
}

void set_timeouts(int fd, int ms) {
    const timeval tv{.tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool read_full(int fd, std::uint8_t* out, std::size_t n) {
    while (n > 0) {
        const ssize_t got = ::recv(fd, out, n, 0);
        if (got <= 0) {
            if (got < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        out += got;
        n -= static_cast<std::size_t>(got);
    }
    return true;
}

bool write_full(int fd, const std::uint8_t* data, std::size_t n) {
    while (n > 0) {
        const ssize_t sent = ::send(fd, data, n, 0);
        if (sent <= 0) {
            if (sent < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        data += sent;
        n -= static_cast<std::size_t>(sent);
    }
    return true;
}

// A message over TCP is its length in two bytes, then the message.
bool write_framed(int fd, std::uint8_t* frame, std::size_t n) {
    put16(frame, static_cast<std::uint16_t>(n));
    return write_full(fd, frame, n + 2);
}

// One question and answer with an upstream over TCP. Returns the answer's
// length, 0 on any failure.
std::size_t tcp_exchange(const Address& to, std::span<const std::uint8_t> query, std::span<std::uint8_t> out) {
    const Fd fd(::socket(to.storage.ss_family, SOCK_STREAM, 0));
    if (!fd.ok()) {
        return 0;
    }
    // connect() has no timeout of its own: start it without waiting, then
    // wait for the socket to become writable.
    const int flags = fcntl(fd.get(), F_GETFL, 0);
    fcntl(fd.get(), F_SETFL, flags | O_NONBLOCK);
    if (::connect(fd.get(), to.get(), to.len) != 0) {
        if (errno != EINPROGRESS) {
            return 0;
        }
        pollfd wait{.fd = fd.get(), .events = POLLOUT, .revents = 0};
        int err = 0;
        socklen_t err_len = sizeof(err);
        if (::poll(&wait, 1, k_tcp_timeout_ms) != 1 ||
            getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &err, &err_len) != 0 || err != 0) {
            return 0;
        }
    }
    fcntl(fd.get(), F_SETFL, flags);
    set_timeouts(fd.get(), k_tcp_timeout_ms);
    std::array<std::uint8_t, 2 + k_udp_in> frame;
    if (query.size() > k_udp_in) {
        return 0;
    }
    std::memcpy(frame.data() + 2, query.data(), query.size());
    std::array<std::uint8_t, 2> len_bytes{};
    if (!write_framed(fd.get(), frame.data(), query.size()) || !read_full(fd.get(), len_bytes.data(), 2)) {
        return 0;
    }
    const std::size_t len = get16(len_bytes.data());
    if (len < k_header || len > out.size() || !read_full(fd.get(), out.data(), len)) {
        return 0;
    }
    return len;
}

// One socket to an upstream, on a source port of its own.
// A socket to an upstream on a random source port. It carries one question
// and is closed when that is answered or given up on, so every question
// leaves from a port nobody has seen before, as with AdGuard.
struct Port {
    Fd fd;
    std::uint16_t owner = 0; // index + 1 of the question it carries, or 0
};

struct Upstream {
    Address address;
    std::string text;
    bool conditional = false; // only chosen by matching `forward` rules
    // Sockets opened ahead of need, so that asking costs one send.
    std::vector<std::uint16_t> ready;
    std::atomic<std::uint32_t> rtt_us{0}; // smoothed; grows when it does not answer
    std::atomic<std::uint64_t> sent{0};
    std::atomic<std::uint64_t> hedges{0};
    std::atomic<std::uint64_t> wins{0};
    std::atomic<std::uint64_t> rtt_sum_us{0};
    std::unique_ptr<DotClient> dot; // non-null for tls:// upstreams
};

// Tells the reader thread which sockets have something to read. A closed
// socket drops out by itself.
class Events {
public:
#if defined(__APPLE__) && !defined(BLOCKHEAD_POLL)
    Events() : queue_(::kqueue()) {}
    [[nodiscard]] bool ok() const {
        return queue_.ok();
    }
    void add(int fd, std::uint16_t tag) const {
        struct kevent change{};
        EV_SET(&change, fd, EVFILT_READ, EV_ADD, 0, 0, reinterpret_cast<void*>(static_cast<std::uintptr_t>(tag)));
        ::kevent(queue_.get(), &change, 1, nullptr, 0, nullptr);
    }
    void remove(int /*fd*/) const {}
    // Writes the tags of readable sockets; waits at most that long for one.
    std::size_t wait(std::span<std::uint16_t> tags, int timeout_ms) const {
        std::array<struct kevent, 64> events;
        const timespec timeout{.tv_sec = timeout_ms / 1000, .tv_nsec = (timeout_ms % 1000) * 1'000'000L};
        const int n = ::kevent(queue_.get(), nullptr, 0, events.data(),
                               static_cast<int>(std::min(tags.size(), events.size())), &timeout);
        for (int i = 0; i < n; ++i) {
            tags[static_cast<std::size_t>(i)] =
                static_cast<std::uint16_t>(reinterpret_cast<std::uintptr_t>(events[static_cast<std::size_t>(i)].udata));
        }
        return n > 0 ? static_cast<std::size_t>(n) : 0;
    }

private:
    Fd queue_;
#else
    // The portable form: poll over a list. A pipe wakes the waiting thread
    // when the list grows.
    Events() {
        std::array<int, 2> ends{-1, -1};
        if (::pipe(ends.data()) == 0) {
            wake_read_ = Fd(ends[0]);
            wake_write_ = Fd(ends[1]);
            fcntl(ends[0], F_SETFL, O_NONBLOCK);
            fcntl(ends[1], F_SETFL, O_NONBLOCK);
        }
    }
    [[nodiscard]] bool ok() const {
        return wake_read_.ok();
    }
    void add(int fd, std::uint16_t tag) {
        const std::scoped_lock lock(mutex_);
        fds_.push_back({.fd = fd, .events = POLLIN, .revents = 0});
        tags_.push_back(tag);
        const char byte = 0;
        (void)!::write(wake_write_.get(), &byte, 1);
    }
    // Before the socket is closed.
    void remove(int fd) {
        const std::scoped_lock lock(mutex_);
        for (std::size_t i = 0; i < fds_.size(); ++i) {
            if (fds_[i].fd == fd) {
                fds_[i] = fds_.back();
                tags_[i] = tags_.back();
                fds_.pop_back();
                tags_.pop_back();
                return;
            }
        }
    }
    std::size_t wait(std::span<std::uint16_t> tags, int timeout_ms) {
        {
            const std::scoped_lock lock(mutex_);
            polled_ = fds_;
            polled_tags_ = tags_;
        }
        polled_.push_back({.fd = wake_read_.get(), .events = POLLIN, .revents = 0});
        if (::poll(polled_.data(), static_cast<nfds_t>(polled_.size()), timeout_ms) <= 0) {
            return 0;
        }
        if ((polled_.back().revents & POLLIN) != 0) {
            std::array<char, 256> drain;
            while (::read(wake_read_.get(), drain.data(), drain.size()) > 0) {
            }
        }
        std::size_t n = 0;
        // Start somewhere else each time so a full answer list starves nobody.
        const std::size_t count = polled_tags_.size();
        for (std::size_t i = 0; i < count && n < tags.size(); ++i) {
            const std::size_t at = (i + turn_) % count;
            if ((polled_[at].revents & POLLIN) != 0) {
                tags[n++] = polled_tags_[at];
            }
        }
        turn_ += 61;
        return n;
    }

private:
    std::mutex mutex_;
    std::vector<pollfd> fds_;
    std::vector<std::uint16_t> tags_;
    std::vector<pollfd> polled_; // the waiting thread's own copy
    std::vector<std::uint16_t> polled_tags_;
    std::size_t turn_ = 0;
    Fd wake_read_;
    Fd wake_write_;
#endif
};

struct Leg {
    std::uint64_t sent = 0;
    std::uint16_t port = 0;
    std::uint16_t id = 0;
    std::uint8_t upstream = 0;
    bool active = false;
};

struct Pending {
    Query query;
    Address client;
    std::uint64_t hash = 0;
    std::uint64_t asked = 0; // when it first went upstream
    std::uint64_t deadline = 0;
    std::array<Leg, k_race_max> legs{};
    std::uint16_t next_waiter = 0;    // index + 1 of the next client waiting on the same question
    std::uint16_t next_in_bucket = 0; // index + 1 of the next question in flight with this hash bucket
    std::uint16_t asked_mask = 0;     // bitmask of upstreams already queried for this question
    std::uint8_t upstream = 0;        // winning upstream (used if TC=1 falls back to TCP)
    std::uint8_t tries = 0;
    std::uint8_t waiters = 0;
    bool refresh = false; // background stale-while-revalidate; no client waits on this slot
};

// Lists of these can reach megabytes in a flood. On pages of their own, that
// memory goes back to the system when the list dies; the heap would keep it.
using PendingList = std::vector<Pending, PageAllocator<Pending>>;

// Slots of the pending pool.
constexpr std::uint8_t k_slot_free = 0;
constexpr std::uint8_t k_slot_asked = 1;   // went upstream
constexpr std::uint8_t k_slot_waiting = 2; // rides on another client's identical question

struct alignas(64) PerThread {
    std::uint64_t queries = 0;
    std::uint64_t blocked = 0;
    std::uint64_t rewritten = 0;
    std::uint64_t local = 0;
    std::uint64_t cache_hits = 0;
    std::uint64_t forwarded = 0;
    std::uint64_t failed = 0;
    std::uint64_t malformed = 0;
    QueryLog::Writer* log = nullptr; // this thread's end of the query log, if there is one
};

using Key = std::array<std::uint8_t, k_max_name + 5>;

// What a cached answer is filed under: the lowercase name, type, class, and
// the two request flags that change what upstream sends back.
std::size_t make_key(const Query& q, Key& key) {
    std::memcpy(key.data(), q.lower.data(), q.name_len);
    put16(key.data() + q.name_len, q.qtype);
    put16(key.data() + q.name_len + 2, q.qclass);
    key[q.name_len + 4U] = static_cast<std::uint8_t>((q.dnssec_ok ? 1U : 0U) | ((q.flags & k_cd) != 0 ? 2U : 0U));
    return q.name_len + 5U;
}

// The question as it goes upstream: lowercase, with EDNS, and asking for the
// DNSSEC result flag.
std::size_t make_upstream_query(const Query& q, std::uint16_t id, std::uint8_t* out) {
    put16(out, id);
    put16(out + 2, static_cast<std::uint16_t>(k_rd | k_ad | (q.flags & k_cd)));
    put16(out + 4, 1);
    put16(out + 6, 0);
    put16(out + 8, 0);
    put16(out + 10, 1);
    std::size_t n = k_header;
    std::memcpy(out + n, q.lower.data(), q.name_len);
    n += q.name_len;
    put16(out + n, q.qtype);
    put16(out + n + 2, q.qclass);
    n += 4;
    out[n] = 0;
    put16(out + n + 1, k_type_opt);
    put16(out + n + 3, k_upstream_udp);
    put32(out + n + 5, q.dnssec_ok ? 0x8000U : 0U);
    put16(out + n + 9, 0);
    return n + 11;
}

// True if `reply` answers the question in `q`: guards against stray and
// forged packets.
bool answers_question(const Query& q, std::span<const std::uint8_t> reply) {
    const std::size_t need = k_header + q.name_len + 4U;
    if (reply.size() < need || (get16(reply.data() + 2) & k_qr) == 0 || get16(reply.data() + 4) != 1) {
        return false;
    }
    const std::uint8_t* name = reply.data() + k_header;
    for (std::size_t i = 0; i < q.name_len; ++i) {
        const std::uint8_t c = name[i];
        if ((c >= 'A' && c <= 'Z' ? c + 32 : c) != q.lower[i]) {
            return false;
        }
    }
    return get16(name + q.name_len) == q.qtype && get16(name + q.name_len + 2) == q.qclass;
}

// `msg` needs room for k_opt_bytes more than n.
// Turns a stored or upstream answer into the reply for one client: its id
// and flags, its spelling of the name, TTLs set to `ttl` unless that is 0, no EDNS record
// if it sent none, and cut short if it is more than the client can take.
std::size_t finish_reply(const Query& q, std::uint8_t* msg, std::size_t n, std::uint32_t ttl, std::size_t limit) {
    const Shape shape = inspect({msg, n}, ttl);
    put16(msg, q.id);
    std::uint16_t flags = get16(msg + 2);
    const bool wants_ad = q.dnssec_ok || (q.flags & k_ad) != 0;
    flags = static_cast<std::uint16_t>((flags & ~(k_aa | k_rd | k_cd | (wants_ad ? 0U : k_ad))) |
                                       (q.flags & (k_rd | k_cd)));
    std::memcpy(msg + k_header, q.name.data(), q.name_len);
    if (shape.ok && !q.edns && shape.opt_at != 0 && shape.opt_end == n) {
        n = shape.opt_at;
        put16(msg + 10, static_cast<std::uint16_t>(get16(msg + 10) - 1));
    }
    if (shape.ok && q.edns && shape.opt_at == 0 && n + k_opt_bytes <= limit) {
        // The client used EDNS and upstream did not answer in kind.
        msg[n] = 0;
        put16(msg + n + 1, k_type_opt);
        put16(msg + n + 3, q.udp_size);
        put32(msg + n + 5, q.dnssec_ok ? 0x8000U : 0U);
        put16(msg + n + 9, 0);
        put16(msg + 10, static_cast<std::uint16_t>(get16(msg + 10) + 1));
        n += k_opt_bytes;
    }
    if (n > limit) {
        flags |= k_tc;
        n = k_header + q.name_len + 4U;
        put16(msg + 6, 0);
        put16(msg + 8, 0);
        put16(msg + 10, 0);
    }
    put16(msg + 2, flags);
    return n;
}

// Builds the "server failure" reply for a question that got no answer.
std::size_t make_failure(const Query& q, std::uint8_t* out) {
    put16(out, q.id);
    put16(out + 2, static_cast<std::uint16_t>(k_qr | k_ra | (q.flags & k_rd) | k_rcode_servfail));
    put16(out + 4, 1);
    std::memset(out + 6, 0, 6);
    std::memcpy(out + k_header, q.name.data(), q.name_len);
    put16(out + k_header + q.name_len, q.qtype);
    put16(out + k_header + q.name_len + 2, q.qclass);
    return k_header + q.name_len + 4U;
}

std::size_t udp_limit(const Query& q) {
    return q.edns ? std::max<std::size_t>(q.udp_size, 512) : 512;
}

class Server {
public:
    explicit Server(const Config& config) : config_(config), responder_(config_.rewrites), cache_(config.cache_bytes) {}

    int run();

private:
    bool open_sockets();
    void udp_worker(PerThread& count);
    void upstream_reader(PerThread& count);
    void tcp_helper(PerThread& count);
    void tcp_listener(PerThread& count);
    void list_keeper();
    void load_rules();
    void tcp_client(Fd fd, Address peer, PerThread& count);

    void forward(const Query& q, const Address& client, std::uint64_t hash, PerThread& count, bool refresh = false);
    static void send_upstream(int fd, std::uint16_t id, const Query& q);
    void complete(std::span<const Pending> group, std::span<std::uint8_t> reply, PerThread& count);
    static Fd open_port(const Address& to);
    int claim_port(Pending& p, std::size_t leg, std::uint8_t upstream, std::uint16_t index, Fd* fresh = nullptr);
    void add_ready(std::uint8_t upstream, std::size_t count);
    void drop_ports(Pending& p, std::vector<Fd>& spent);
    void refill_ports();
    void close_ports(std::vector<Fd>& spent);
    void release_group(std::uint16_t index, PendingList& out, std::vector<Fd>& spent);
    void fail(const Pending& p, PerThread& count);
    void expire(PerThread& count, std::vector<Fd>& spent);
    bool keep(const Query& q, std::uint64_t hash, std::span<std::uint8_t> reply);
    std::uint8_t pick_upstream();
    int pick_next_unasked(std::uint16_t asked_mask) const;
    // One line for the query log. Costs a copy of about 60 bytes.
    void note(const PerThread& thread, const Query& q, const Address& client, Result result, std::uint8_t detail,
              std::uint64_t elapsed_ns = 0, std::uint8_t suffix = 0, std::string_view rule = {}) const {
        if (thread.log == nullptr) {
            return;
        }
        LogEvent e;
        e.time_s = now_s();
        e.elapsed_us = static_cast<std::uint32_t>(std::min<std::uint64_t>(elapsed_ns / 1000, 0xFFFFFFFFU));
        e.suffix = suffix;
        e.qtype = q.qtype;
        e.result = result;
        e.detail = detail;
        if (vip_ != nullptr && client.local.s_addr != 0 && client.local.s_addr == vip_->active_vip_v4()) {
            e.flags |= k_log_vip;
        }
        if (client.storage.ss_family == AF_INET6) {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&client.storage);
            if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
                std::memcpy(e.client.data(), in6->sin6_addr.s6_addr + 12, 4);
            } else {
                e.family = 6;
                std::memcpy(e.client.data(), in6->sin6_addr.s6_addr, 16);
            }
        } else {
            std::memcpy(e.client.data(), &reinterpret_cast<const sockaddr_in*>(&client.storage)->sin_addr, 4);
        }
        thread.log->add(e, q.host_view(), rule);
    }
    // Answers this server makes itself.
    void note_local(const PerThread& thread, const RuleSet& rules, const Query& q, const Address& client,
                    Responder::Kind kind, const Verdict& verdict) const {
        switch (kind) {
            case Responder::Kind::blocked:
                // The rule's text is copied now, while the rules that matched
                // are certainly still loaded.
                note(thread, q, client, Result::blocked, verdict.list, 0, static_cast<std::uint8_t>(verdict.suffix),
                     verdict.rule == Verdict::k_plain ? std::string_view{} : rules.rule_text(verdict.rule));
                break;
            case Responder::Kind::rewritten:
                note(thread, q, client, Result::rewritten, 0);
                break;
            case Responder::Kind::local_name:
                note(thread, q, client, Result::local, 0);
                break;
            default:
                note(thread, q, client, Result::refused, 0);
                break;
        }
    }
    void reply_udp(const Address& to, const std::uint8_t* data, std::size_t n) const {
        if (to.local.s_addr == 0) {
            ::sendto(udp_.get(), data, n, 0, to.get(), to.len);
            return;
        }
        iovec piece{.iov_base = const_cast<std::uint8_t*>(data), .iov_len = n};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(in_pktinfo))> control{};
        msghdr msg{};
        msg.msg_name = const_cast<sockaddr*>(to.get());
        msg.msg_namelen = to.len;
        msg.msg_iov = &piece;
        msg.msg_iovlen = 1;
        msg.msg_control = control.data();
        msg.msg_controllen = static_cast<decltype(msg.msg_controllen)>(control.size());
        cmsghdr* c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = IPPROTO_IP;
        c->cmsg_type = IP_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(in_pktinfo));
        in_pktinfo info{};
        info.ipi_spec_dst = to.local;
        std::memcpy(CMSG_DATA(c), &info, sizeof(info));
        ::sendmsg(udp_.get(), &msg, 0);
    }
    // One question from the UDP socket; fills in who asked and, when
    // listening on every address, which of ours they asked.
    ssize_t receive_udp(std::span<std::uint8_t> in, Address& client) const {
        client.len = sizeof(client.storage);
        if (!every_address_) {
            return ::recvfrom(udp_.get(), in.data(), in.size(), 0, reinterpret_cast<sockaddr*>(&client.storage),
                              &client.len);
        }
        iovec piece{.iov_base = in.data(), .iov_len = in.size()};
        alignas(cmsghdr) std::array<char, 64> control{};
        msghdr msg{};
        msg.msg_name = &client.storage;
        msg.msg_namelen = client.len;
        msg.msg_iov = &piece;
        msg.msg_iovlen = 1;
        msg.msg_control = control.data();
        msg.msg_controllen = static_cast<decltype(msg.msg_controllen)>(control.size());
        const ssize_t got = ::recvmsg(udp_.get(), &msg, 0);
        if (got < 0) {
            return got;
        }
        client.len = msg.msg_namelen;
        for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c != nullptr; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
                in_pktinfo info{};
                std::memcpy(&info, CMSG_DATA(c), sizeof(info));
                client.local = info.ipi_addr;
            }
        }
        return got;
    }
    void check_pause(std::uint64_t now) {
        if (config_.data_dir.empty() || now - pause_checked_ns_ < 1'000'000'000ULL) {
            return;
        }
        pause_checked_ns_ = now;
        bool p = false;
        if (std::FILE* fp = std::fopen((config_.data_dir + "/pause.until").c_str(), "rb"); fp != nullptr) {
            long long until = 0;
            if (std::fscanf(fp, "%lld", &until) == 1) {
                p = until == -1 || until > static_cast<long long>(std::time(nullptr));
            }
            std::fclose(fp);
        }
        paused_.store(p, std::memory_order_relaxed);
        if (now - stats_written_ns_ >= 5'000'000'000ULL && !upstreams_.empty()) {
            stats_written_ns_ = now;
            std::string root = config_.data_dir;
            if (root.ends_with("/lists")) {
                root.resize(root.size() - 6);
            }
            const std::string out_path = root + "/upstreams.tsv";
            const std::string tmp_path = out_path + ".tmp";
            if (std::FILE* fp = std::fopen(tmp_path.c_str(), "wb"); fp != nullptr) {
                bool ok = true;
                for (const auto& u : upstreams_) {
                    const std::uint64_t s = u->sent.load(std::memory_order_relaxed);
                    const std::uint64_t h = u->hedges.load(std::memory_order_relaxed);
                    const std::uint64_t w = u->wins.load(std::memory_order_relaxed);
                    const std::uint32_t ewma = u->rtt_us.load(std::memory_order_relaxed);
                    const std::uint64_t sum = u->rtt_sum_us.load(std::memory_order_relaxed);
                    const std::uint64_t avg = w == 0 ? 0 : sum / w;
                    if (std::fprintf(fp, "%s\t%llu\t%llu\t%llu\t%u\t%llu\n", u->text.c_str(),
                                     static_cast<unsigned long long>(s), static_cast<unsigned long long>(h),
                                     static_cast<unsigned long long>(w), ewma,
                                     static_cast<unsigned long long>(avg)) < 0) {
                        ok = false;
                        break;
                    }
                }
                ok = ok && std::fflush(fp) == 0;
                ok = std::fclose(fp) == 0 && ok;
                if (ok) {
                    ::rename(tmp_path.c_str(), out_path.c_str());
                } else {
                    ::unlink(tmp_path.c_str());
                }
            }
        }
    }

    [[nodiscard]] bool is_bypassed(const Address& client) const {
        if (config_.bypass.empty()) {
            return false;
        }
        const bool is_v6 = client.storage.ss_family == AF_INET6;
        std::array<std::uint8_t, 16> raw{};
        if (is_v6) {
            std::memcpy(raw.data(), &reinterpret_cast<const sockaddr_in6*>(&client.storage)->sin6_addr, 16);
        } else {
            std::memcpy(raw.data(), &reinterpret_cast<const sockaddr_in*>(&client.storage)->sin_addr, 4);
        }
        for (const Bypass& b : config_.bypass) {
            if (b.v6 != is_v6) {
                continue;
            }
            const std::size_t full = b.bits / 8;
            const std::uint8_t rem = b.bits % 8;
            if (full > 0 && std::memcmp(raw.data(), b.net.data(), full) != 0) {
                continue;
            }
            if (rem != 0) {
                const auto mask = static_cast<std::uint8_t>(0xFFU << (8 - rem));
                if ((raw[full] & mask) != (b.net[full] & mask)) {
                    continue;
                }
            }
            return true;
        }
        return false;
    }

    [[nodiscard]] const RuleSet& active_rules(const Address& client) const {
        if (paused_.load(std::memory_order_relaxed) || is_bypassed(client)) {
            return empty_rules_;
        }
        if (!config_.bypass_schedules.empty()) {
            const std::time_t t = std::time(nullptr);
            struct tm lt{};
            localtime_r(&t, &lt);
            const auto now_min = static_cast<std::uint16_t>(lt.tm_hour * 60 + lt.tm_min);
            for (const auto& bs : config_.bypass_schedules) {
                const bool in_win = bs.start_min <= bs.end_min
                                        ? (now_min >= bs.start_min && now_min < bs.end_min)
                                        : (now_min >= bs.start_min || now_min < bs.end_min);
                if (!in_win) {
                    continue;
                }
                const auto& b = bs.net;
                const void* raw = nullptr;
                if (!b.v6 && client.storage.ss_family == AF_INET) {
                    raw = &reinterpret_cast<const sockaddr_in*>(&client.storage)->sin_addr;
                } else if (b.v6 && client.storage.ss_family == AF_INET6) {
                    raw = &reinterpret_cast<const sockaddr_in6*>(&client.storage)->sin6_addr;
                } else {
                    continue;
                }
                const auto* bytes = static_cast<const std::uint8_t*>(raw);
                const std::size_t full = b.bits / 8U;
                const std::size_t rem = b.bits % 8U;
                if (full > 0 && std::memcmp(b.net.data(), bytes, full) != 0) {
                    continue;
                }
                if (rem > 0) {
                    const auto mask = static_cast<std::uint8_t>(0xFFU << (8U - rem));
                    if ((b.net[full] & mask) != (bytes[full] & mask)) {
                        continue;
                    }
                }
                return empty_rules_;
            }
        }
        return *rules_.load(std::memory_order_acquire);
    }

    static std::string_view format_client_ip(const Address& addr, std::array<char, INET6_ADDRSTRLEN>& buf) {
        if (addr.storage.ss_family == AF_INET) {
            const char* p = inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(&addr.storage)->sin_addr,
                                      buf.data(), static_cast<socklen_t>(buf.size()));
            return p != nullptr ? std::string_view(p) : std::string_view{};
        }
        if (addr.storage.ss_family == AF_INET6) {
            const char* p = inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&addr.storage)->sin6_addr,
                                      buf.data(), static_cast<socklen_t>(buf.size()));
            return p != nullptr ? std::string_view(p) : std::string_view{};
        }
        return {};
    }

    [[nodiscard]] std::uint32_t now_s() const {
        return clock_s_.load(std::memory_order_relaxed);
    }

    Config config_;
    // The rules in force. A reload builds a new set and swaps this pointer;
    // a thread reads it once per query and the old set is kept a while
    // longer, so no query is ever left holding freed rules.
    std::atomic<const RuleSet*> rules_{nullptr};
    RuleSet empty_rules_;
    std::atomic<bool> paused_{false};
    std::uint64_t pause_checked_ns_ = 0;
    std::uint64_t stats_written_ns_ = 0;
    std::unique_ptr<const RuleSet> current_;
    std::unique_ptr<const RuleSet> retired_;
    std::vector<std::string> list_paths_; // the file each configured list is read from
    std::mutex lists_mutex_;
    std::condition_variable lists_wake_;
    bool reload_wanted_ = false;
    Responder responder_;
    Cache cache_;
    Address listen_;
    bool every_address_ = false; // listening on 0.0.0.0: answers leave from the address asked
    const VipManager* vip_ = nullptr;
    Fd udp_;
    Fd tcp_;
    std::vector<std::unique_ptr<Upstream>> upstreams_;
    struct CondRoute {
        std::string suffix;
        std::uint8_t upstream = 0;
    };
    std::vector<CondRoute> cond_routes_;
    std::size_t default_upstreams_ = 0;

    // Questions sent upstream and not yet answered. A fixed pool: when it is
    // full the client gets "server failure" at once.
    std::mutex pending_mutex_;
    Pages pending_pages_{k_pending_max * sizeof(Pending)};
    Pending* pending_ = pending_pages_.as<Pending>();
    std::vector<std::uint8_t> pending_used_ = std::vector<std::uint8_t>(k_pending_max);
    std::vector<std::uint16_t> pending_free_;
    std::atomic<std::uint32_t> pending_count_{0};
    std::atomic<std::uint32_t> picks_{0};
    // Questions in flight by hash, so that a second client asking the same
    // thing waits for the first answer: index + 1 of the first in each bucket.
    std::vector<std::uint16_t> flights_ = std::vector<std::uint16_t>(k_flight_buckets);
    // Every upstream socket, in flight or ready. Slots grow lazily up to
    // k_ports_max so idle memory stays tiny. Guarded by pending_mutex_.
    static constexpr std::size_t k_ports_max = (k_pending_max * k_race_max) + (k_upstreams_max * k_ready);
    std::vector<Port> ports_;
    std::vector<std::uint16_t> ports_free_;
    int alloc_port_slot() {
        if (!ports_free_.empty()) {
            const std::uint16_t slot = ports_free_.back();
            ports_free_.pop_back();
            return slot;
        }
        if (ports_.size() < k_ports_max) {
            const auto slot = static_cast<std::uint16_t>(ports_.size());
            ports_.emplace_back();
            return slot;
        }
        return -1;
    }
    Events events_;

    // Answers that came back cut short and are being asked again over TCP.
    std::mutex tcp_mutex_;
    std::condition_variable tcp_ready_;
    struct DotJob {
        Query query;
        Address client;
        std::uint64_t hash = 0;
        std::uint8_t upstream = 0;
        bool refresh = false;
        std::uint64_t asked = 0;
    };
    void dot_worker(PerThread& count);
    void dot_listener(PerThread& count);
    void metrics_server(const std::vector<PerThread>& counters);
    std::mutex dot_mutex_;
    std::condition_variable dot_ready_;
    std::deque<DotJob> dot_jobs_;
    bool has_dot_ = false;
    std::mutex enroll_mutex_;
    std::size_t handle_internal(const Query& q, std::span<const std::uint8_t> request, const Address& client,
                                std::uint8_t* out, PerThread& count);
    std::deque<PendingList> tcp_jobs_;

    std::atomic<std::uint32_t> clock_s_{1};
    std::atomic<unsigned> tcp_clients_{0};
};

bool Server::open_sockets() {
    if (!parse_address(config_.listen, "53", listen_)) {
        std::fprintf(stderr, "blockhead: bad listen address %s\n", config_.listen.c_str());
        return false;
    }
    const int on = 1;
    const int buffer = 1 << 20;
    udp_ = Fd(::socket(listen_.storage.ss_family, SOCK_DGRAM, 0));
    tcp_ = Fd(::socket(listen_.storage.ss_family, SOCK_STREAM, 0));
    if (!udp_.ok() || !tcp_.ok()) {
        std::perror("blockhead: socket");
        return false;
    }
    setsockopt(udp_.get(), SOL_SOCKET, SO_RCVBUF, &buffer, sizeof(buffer));
    setsockopt(udp_.get(), SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer));
#if defined(__linux__) && defined(SO_REUSEPORT)
    if (config_.threads > 1) {
        setsockopt(udp_.get(), SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
    }
#endif
    setsockopt(tcp_.get(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (listen_.storage.ss_family == AF_INET &&
        reinterpret_cast<const sockaddr_in*>(&listen_.storage)->sin_addr.s_addr == htonl(INADDR_ANY)) {
#ifdef IP_RECVPKTINFO
        every_address_ = setsockopt(udp_.get(), IPPROTO_IP, IP_RECVPKTINFO, &on, sizeof(on)) == 0;
#else
        every_address_ = setsockopt(udp_.get(), IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) == 0;
#endif
    }
    if (::bind(udp_.get(), listen_.get(), listen_.len) != 0 || ::bind(tcp_.get(), listen_.get(), listen_.len) != 0 ||
        ::listen(tcp_.get(), 64) != 0) {
        std::fprintf(stderr, "blockhead: cannot listen on %s: %s\n", config_.listen.c_str(), std::strerror(errno));
        return false;
    }
    if (!config_.dot_listen.empty()) {
        if (!DotClient::available()) {
            std::fprintf(stderr, "blockhead: dot-listen requires building with make TLS=1\n");
            return false;
        }
        if (config_.dot_cert.empty() || config_.dot_key.empty()) {
            std::fprintf(stderr, "blockhead: dot-listen requires dot-cert and dot-key\n");
            return false;
        }
    }
    for (const std::string& text : config_.upstreams) {
        auto up = std::make_unique<Upstream>();
        up->text = text;
        if (text.starts_with("tls://")) {
            if (!DotClient::available()) {
                std::fprintf(stderr, "blockhead: tls:// upstream requires building with make TLS=1 (%s)\n",
                             text.c_str());
                return false;
            }
            std::string host;
            std::uint16_t port = 853;
            if (!DotClient::parse_url(text, host, port)) {
                std::fprintf(stderr, "blockhead: bad tls:// upstream URL %s\n", text.c_str());
                return false;
            }
            up->dot = std::make_unique<DotClient>(std::move(host), port);
            has_dot_ = true;
        } else if (text.starts_with("https://")) {
            if (!DotClient::available()) {
                std::fprintf(stderr, "blockhead: https:// DoH upstream requires building with make TLS=1 (%s)\n",
                             text.c_str());
                return false;
            }
            std::string host;
            std::uint16_t port = 443;
            std::string path;
            if (!DotClient::parse_doh_url(text, host, port, path)) {
                std::fprintf(stderr, "blockhead: bad https:// DoH upstream URL %s\n", text.c_str());
                return false;
            }
            up->dot = std::make_unique<DotClient>(std::move(host), port, std::move(path));
            has_dot_ = true;
        } else if (!parse_address(text, "53", up->address)) {
            std::fprintf(stderr, "blockhead: bad upstream address %s\n", text.c_str());
            return false;
        }
        upstreams_.push_back(std::move(up));
    }
    default_upstreams_ = upstreams_.size();
    for (const Forward& fwd : config_.forwards) {
        int idx = -1;
        for (std::size_t i = 0; i < upstreams_.size(); ++i) {
            if (upstreams_[i]->text == fwd.upstream) {
                idx = static_cast<int>(i);
                break;
            }
        }
        if (idx < 0) {
            if (upstreams_.size() >= k_upstreams_max) {
                std::fprintf(stderr, "blockhead: too many upstreams for forward %s\n", fwd.suffix.c_str());
                return false;
            }
            auto up = std::make_unique<Upstream>();
            up->text = fwd.upstream;
            up->conditional = true;
            if (!parse_address(fwd.upstream, "53", up->address)) {
                std::fprintf(stderr, "blockhead: bad forward upstream %s\n", fwd.upstream.c_str());
                return false;
            }
            idx = static_cast<int>(upstreams_.size());
            upstreams_.push_back(std::move(up));
        }
        cond_routes_.push_back({.suffix = fwd.suffix, .upstream = static_cast<std::uint8_t>(idx)});
    }
    if (default_upstreams_ == 0 || upstreams_.size() > k_upstreams_max) {
        std::fprintf(stderr, "blockhead: need between 1 and 16 upstreams\n");
        return false;
    }
    refill_ports();
    for (const auto& up : upstreams_) {
        if (!events_.ok() || (up->dot == nullptr && up->ready.empty())) {
            std::fprintf(stderr, "blockhead: cannot reach upstream %s: %s\n", up->text.c_str(), std::strerror(errno));
            return false;
        }
    }
    return true;
}

// A socket to that upstream. The system picks its source port, at random from
// the short-lived range on macOS (net.inet.udp.randomize_ports) and on Linux.
// Asking for a random port ourselves first was measured and costs twice as
// much: the port search is the slow part (16 of 23 microseconds).
Fd Server::open_port(const Address& to) {
    Fd fd(::socket(to.storage.ss_family, SOCK_DGRAM, 0));
    if (fd.ok() && ::connect(fd.get(), to.get(), to.len) != 0) {
        return Fd();
    }
    return fd;
}

// Needs pending_mutex_. Gives the question's `leg` a socket of its own: one
// opened ahead, or `fresh` if the caller brought one. -1 if there is neither;
// the caller then opens one with the lock released and comes back.
int Server::claim_port(Pending& p, std::size_t leg, std::uint8_t upstream, std::uint16_t index, Fd* fresh) {
    Upstream& up = *upstreams_[upstream];
    std::uint16_t slot = 0;
    if (!up.ready.empty()) {
        slot = up.ready.back();
        up.ready.pop_back();
    } else if (fresh != nullptr && fresh->ok()) {
        const int allocated = alloc_port_slot();
        if (allocated < 0) {
            return -1;
        }
        slot = static_cast<std::uint16_t>(allocated);
        ports_[slot].fd = std::move(*fresh);
        events_.add(ports_[slot].fd.get(), slot);
    } else {
        return -1;
    }
    ports_[slot].owner = static_cast<std::uint16_t>(index + 1);
    Leg& l = p.legs[leg];
    l.port = slot;
    l.id = secret16();
    l.upstream = upstream;
    l.active = true;
    p.asked_mask |= static_cast<std::uint16_t>(1U << upstream);
    return ports_[slot].fd.get();
}

// Needs pending_mutex_. The question is done with all of its sockets; the
// caller closes what lands in `spent` once the lock is released.
void Server::drop_ports(Pending& p, std::vector<Fd>& spent) {
    for (Leg& l : p.legs) {
        if (!l.active) {
            continue;
        }
        l.active = false;
        Port& port = ports_[l.port];
        port.owner = 0;
        spent.push_back(std::move(port.fd));
        ports_free_.push_back(l.port);
    }
}

void Server::close_ports(std::vector<Fd>& spent) {
    for (const Fd& fd : spent) {
        events_.remove(fd.get());
    }
    spent.clear();
}

// Opens that many sockets to the upstream and puts them with the ready ones.
// Opening is slow, so it is done with the lock released.
void Server::add_ready(std::uint8_t upstream, std::size_t count) {
    Upstream& up = *upstreams_[upstream];
    if (up.dot != nullptr) {
        return;
    }
    for (std::size_t i = 0; i < count; ++i) {
        Fd fd = open_port(up.address);
        const std::scoped_lock lock(pending_mutex_);
        if (!fd.ok()) {
            return;
        }
        const int allocated = alloc_port_slot();
        if (allocated < 0) {
            return;
        }
        const auto slot = static_cast<std::uint16_t>(allocated);
        ports_[slot].fd = std::move(fd);
        ports_[slot].owner = 0;
        events_.add(ports_[slot].fd.get(), slot);
        up.ready.push_back(slot);
    }
}

// Opens sockets ahead of need, off the answering thread's path.
void Server::refill_ports() {
    for (std::size_t u = 0; u < upstreams_.size(); ++u) {
        if (upstreams_[u]->dot != nullptr) {
            continue;
        }
        std::size_t have = 0;
        {
            const std::scoped_lock lock(pending_mutex_);
            have = upstreams_[u]->ready.size();
        }
        if (have < k_ready) {
            add_ready(static_cast<std::uint8_t>(u), k_ready - have);
        }
    }
}

// The upstream that has been answering fastest; one question in 64 goes to
// the others in turn so a slow one can win its place back.
std::uint8_t Server::pick_upstream() {
    const std::uint32_t turn = picks_.fetch_add(1, std::memory_order_relaxed);
    if ((turn & 63U) == 63U) {
        return static_cast<std::uint8_t>((turn >> 6) % default_upstreams_);
    }
    std::size_t best = 0;
    for (std::size_t i = 1; i < default_upstreams_; ++i) {
        if (upstreams_[i]->rtt_us.load(std::memory_order_relaxed) <
            upstreams_[best]->rtt_us.load(std::memory_order_relaxed)) {
            best = i;
        }
    }
    return static_cast<std::uint8_t>(best);
}

// Fastest upstream that has not yet been queried for this question; -1 if none.
int Server::pick_next_unasked(std::uint16_t asked_mask) const {
    int best = -1;
    std::uint32_t best_rtt = UINT32_MAX;
    for (std::size_t i = 0; i < default_upstreams_; ++i) {
        if ((asked_mask & (1U << i)) != 0) {
            continue;
        }
        const std::uint32_t rtt = upstreams_[i]->rtt_us.load(std::memory_order_relaxed);
        if (best < 0 || rtt < best_rtt) {
            best = static_cast<int>(i);
            best_rtt = rtt;
        }
    }
    return best;
}

// Needs pending_mutex_. Takes a question that went upstream, and every client
// waiting on it, out of the pool and appends them to `out`, the asker first.
void Server::release_group(std::uint16_t index, PendingList& out, std::vector<Fd>& spent) {
    Pending& lead = pending_[index];
    drop_ports(lead, spent);
    for (std::uint16_t* link = &flights_[lead.hash % k_flight_buckets]; *link != 0;
         link = &pending_[*link - 1].next_in_bucket) {
        if (*link == index + 1) {
            *link = lead.next_in_bucket;
            break;
        }
    }
    for (std::uint16_t at = static_cast<std::uint16_t>(index + 1); at != 0;) {
        const auto slot = static_cast<std::uint16_t>(at - 1);
        out.push_back(pending_[slot]);
        at = pending_[slot].next_waiter;
        pending_used_[slot] = k_slot_free;
        pending_free_.push_back(slot);
        pending_count_.fetch_sub(1, std::memory_order_relaxed);
    }
}

void Server::send_upstream(int fd, std::uint16_t id, const Query& q) {
    std::array<std::uint8_t, k_header + k_max_name + 4 + 11> out;
    const std::size_t n = make_upstream_query(q, id, out.data());
    ::send(fd, out.data(), n, 0);
}

namespace {

// Whether one upstream answer serves both: the same name, type, class and
// DNSSEC wishes, which is what the cache key holds.
bool same_question(const Query& a, const Query& b) {
    Key key_a;
    Key key_b;
    const std::size_t len = make_key(a, key_a);
    return make_key(b, key_b) == len && std::memcmp(key_a.data(), key_b.data(), len) == 0;
}

} // namespace

void Server::forward(const Query& q, const Address& client, std::uint64_t hash, PerThread& count, bool refresh) {
    int fd = -1;
    std::uint16_t id = 0;
    const std::string_view host = q.host_view();
    int forced = -1;
    for (const auto& cr : cond_routes_) {
        if (host == cr.suffix || (host.size() > cr.suffix.size() + 1 && host.ends_with(cr.suffix) &&
                                  host[host.size() - cr.suffix.size() - 1] == '.')) {
            forced = static_cast<int>(cr.upstream);
            break;
        }
    }
    const std::uint8_t upstream = forced >= 0 ? static_cast<std::uint8_t>(forced) : pick_upstream();
    if (upstreams_[upstream]->dot != nullptr) {
        const std::scoped_lock lock(dot_mutex_);
        if (dot_jobs_.size() >= k_tcp_jobs_max) {
            if (!refresh) {
                fail(Pending{.query = q, .client = client, .asked = now_ns()}, count);
            }
            return;
        }
        if (!refresh) {
            ++count.forwarded;
        }
        upstreams_[upstream]->sent.fetch_add(1, std::memory_order_relaxed);
        dot_jobs_.push_back(DotJob{
            .query = q, .client = client, .hash = hash, .upstream = upstream, .refresh = refresh, .asked = now_ns()});
        dot_ready_.notify_one();
        return;
    }
    // Normally one pass. When no socket is ready, a second one after opening
    // a socket with the lock released.
    Fd fresh;
    for (int pass = 0; pass < 2 && fd < 0; ++pass) {
        if (pass == 1) {
            fresh = open_port(upstreams_[upstream]->address);
        }
        const std::scoped_lock lock(pending_mutex_);
        // Never let background refreshes starve real client questions.
        if (pending_free_.empty() || (refresh && pending_free_.size() < 128)) {
            if (refresh) {
                return;
            }
            ++count.failed;
            note(count, q, client, Result::failed, 0);
            std::array<std::uint8_t, k_header + k_max_name + 4> out;
            reply_udp(client, out.data(), make_failure(q, out.data()));
            return;
        }
        const std::uint16_t index = pending_free_.back();
        Pending& p = pending_[index];
        p.query = q;
        p.client = client;
        p.hash = hash;
        p.asked = now_ns();
        p.waiters = 0;
        p.legs = {};
        p.asked_mask = 0;
        p.refresh = refresh;
        p.next_in_bucket = 0;
        // Already on its way for someone else? Then wait for that answer (or
        // skip altogether if this is just a background refresh).
        std::uint16_t& bucket = flights_[hash % k_flight_buckets];
        for (std::uint16_t at = bucket; at != 0; at = pending_[at - 1].next_in_bucket) {
            Pending& lead = pending_[at - 1];
            if (lead.hash == hash && same_question(lead.query, q)) {
                if (refresh) {
                    return;
                }
                if (lead.waiters < k_waiters_max) {
                    pending_free_.pop_back();
                    pending_count_.fetch_add(1, std::memory_order_relaxed);
                    ++count.forwarded;
                    pending_used_[index] = k_slot_waiting;
                    p.next_waiter = lead.next_waiter;
                    lead.next_waiter = static_cast<std::uint16_t>(index + 1);
                    ++lead.waiters;
                    return;
                }
            }
        }
        p.upstream = upstream;
        fd = claim_port(p, 0, upstream, index, &fresh);
        if (fd < 0) {
            if (pass == 0) {
                continue; // nothing was taken; open a socket and come back
            }
            if (refresh) {
                return;
            }
            ++count.failed;
            note(count, q, client, Result::failed, 0);
            std::array<std::uint8_t, k_header + k_max_name + 4> out;
            reply_udp(client, out.data(), make_failure(q, out.data()));
            return;
        }
        pending_free_.pop_back();
        pending_count_.fetch_add(1, std::memory_order_relaxed);
        if (!refresh) {
            ++count.forwarded;
        }
        pending_used_[index] = k_slot_asked;
        p.next_waiter = 0;
        p.next_in_bucket = bucket;
        bucket = static_cast<std::uint16_t>(index + 1);
        id = p.legs[0].id;
        p.legs[0].sent = p.asked;
        // Hedge after k_hedge_ns if another upstream is available; else wait k_try_ns.
        p.deadline = p.asked + (upstreams_.size() > 1 ? k_hedge_ns : k_try_ns);
        p.tries = 1;
        upstreams_[upstream]->sent.fetch_add(1, std::memory_order_relaxed);
    }
    send_upstream(fd, id, q);
}

bool Server::keep(const Query& q, std::uint64_t hash, std::span<std::uint8_t> reply) {
    const Shape shape = inspect(reply, 0);
    if (!shape.ok) {
        return false;
    }
    const std::uint16_t flags = get16(reply.data() + 2);
    const std::uint16_t rcode = flags & k_rcode;
    std::uint32_t ttl = 0;
    if ((flags & k_tc) == 0) {
        if (rcode == 0 && shape.answers != 0) {
            ttl = shape.min_ttl;
        } else if ((rcode == 0 || rcode == k_rcode_nxdomain) && shape.soa) {
            ttl = std::min(shape.min_ttl, shape.soa_ttl);
        }
    }
    if (ttl != 0 && reply.size() <= Cache::k_max_message) {
        Key key;
        const std::size_t key_len = make_key(q, key);
        put16(reply.data(), 0);
        std::memcpy(reply.data() + k_header, q.lower.data(), q.name_len);
        cache_.put(hash, {key.data(), key_len}, reply, now_s(), ttl);
    }
    return true;
}

void Server::fail(const Pending& p, PerThread& count) {
    if (p.refresh) {
        return;
    }
    ++count.failed;
    note(count, p.query, p.client, Result::failed, 0, now_ns() - p.asked);
    std::array<std::uint8_t, k_header + k_max_name + 4> out;
    reply_udp(p.client, out.data(), make_failure(p.query, out.data()));
}

// One upstream answer for the client that asked and everyone who waited with it.
void Server::complete(std::span<const Pending> group, std::span<std::uint8_t> reply, PerThread& count) {
    const Pending& lead = group.front();
    if (!keep(lead.query, lead.hash, reply)) {
        for (const Pending& p : group) {
            fail(p, count);
        }
        return;
    }
    const std::uint64_t now = now_ns();
    const auto rcode = static_cast<std::uint8_t>(reply[3] & 0x0FU);
    if (group.size() > 1) {
        // Finishing a reply for one client rewrites it, so the others get copies.
        std::vector<std::uint8_t> copy(reply.size() + k_opt_bytes);
        for (const Pending& p : group.subspan(1)) {
            if (p.refresh) {
                continue;
            }
            std::memcpy(copy.data(), reply.data(), reply.size());
            note(count, p.query, p.client, Result::answered, rcode, now - p.asked);
            reply_udp(p.client, copy.data(), finish_reply(p.query, copy.data(), reply.size(), 0, udp_limit(p.query)));
        }
    }
    if (!lead.refresh) {
        note(count, lead.query, lead.client, Result::answered, rcode, now - lead.asked);
        reply_udp(lead.client, reply.data(),
                  finish_reply(lead.query, reply.data(), reply.size(), 0, udp_limit(lead.query)));
    }
}

// Questions whose upstream did not answer in time go to the next upstream,
// and after the last try the client is told it failed.
void Server::expire(PerThread& count, std::vector<Fd>& spent) {
    const std::uint64_t now = now_ns();
    PendingList failed;
    struct Resend {
        int fd;
        std::uint16_t id;
        Query query;
    };
    std::vector<Resend, PageAllocator<Resend>> resend;
    // A second pass only when the first ran out of ready sockets: they are
    // opened in between, with the lock released.
    std::array<std::uint16_t, k_upstreams_max> short_of{};
    for (int pass = 0; pass < 2; ++pass) {
        if (pass == 1) {
            bool any = false;
            for (std::size_t u = 0; u < upstreams_.size(); ++u) {
                if (short_of[u] != 0) {
                    add_ready(static_cast<std::uint8_t>(u), short_of[u]);
                    any = true;
                }
            }
            if (!any) {
                break;
            }
        }
        const std::scoped_lock lock(pending_mutex_);
        for (std::uint16_t i = 0; i < k_pending_max; ++i) {
            if (pending_used_[i] != k_slot_asked || pending_[i].deadline > now) {
                continue;
            }
            Pending& p = pending_[i];
            if (p.tries >= k_tries_max) {
                for (const Leg& l : p.legs) {
                    if (l.active) {
                        auto& rtt = upstreams_[l.upstream]->rtt_us;
                        rtt.store(std::min<std::uint32_t>(std::max<std::uint32_t>(rtt.load() * 2, 200'000), 8'000'000));
                    }
                }
                release_group(i, failed, spent);
                continue;
            }
            int next = pick_next_unasked(p.asked_mask);
            // Once every upstream has been tried once, retry round-robin after k_try_ns.
            if (next < 0) {
                const std::uint8_t prev = p.legs[p.tries - 1].upstream;
                next = static_cast<int>((prev + 1U) % upstreams_.size());
            }
            if (upstreams_[static_cast<std::size_t>(next)]->ready.empty()) {
                if (pass == 0) {
                    ++short_of[static_cast<std::size_t>(next)];
                } else {
                    // Couldn't open a hedge socket; keep waiting on existing legs up to k_try_ns.
                    p.deadline = now + k_try_ns;
                }
                continue;
            }
            // Keep earlier legs open and race the next upstream alongside them.
            // Any still-waiting leg has already taken at least (now - sent), so
            // raise its RTT floor if lower; otherwise a winning hedge leaves a
            // dead/slow upstream stuck at 0 (looking fastest forever).
            for (const Leg& l : p.legs) {
                if (l.active) {
                    auto& rtt = upstreams_[l.upstream]->rtt_us;
                    const auto waited_us =
                        static_cast<std::uint32_t>(std::min<std::uint64_t>((now - l.sent) / 1000, 8'000'000));
                    const std::uint32_t old = rtt.load(std::memory_order_relaxed);
                    if (old < waited_us) {
                        rtt.store(waited_us, std::memory_order_relaxed);
                    }
                }
            }
            const std::size_t leg = p.tries;
            const int fd = claim_port(p, leg, static_cast<std::uint8_t>(next), i);
            if (fd < 0) {
                p.deadline = now + k_try_ns;
                continue;
            }
            p.legs[leg].sent = now;
            ++p.tries;
            upstreams_[next]->sent.fetch_add(1, std::memory_order_relaxed);
            upstreams_[next]->hedges.fetch_add(1, std::memory_order_relaxed);
            const bool more_unasked = pick_next_unasked(p.asked_mask) >= 0;
            p.deadline = now + (more_unasked ? k_hedge_ns : k_try_ns);
            resend.push_back({fd, p.legs[leg].id, p.query});
        }
    }
    for (const Resend& r : resend) {
        send_upstream(r.fd, r.id, r.query);
    }
    for (const Pending& p : failed) {
        fail(p, count);
    }
}

void Server::upstream_reader(PerThread& count) {
    std::array<std::uint16_t, 64> tags;
    PendingList group;
    std::vector<Fd> spent; // sockets that carried their question, closed outside the lock
    bool flooded = false;
    std::array<std::uint8_t, k_udp_reply + k_opt_bytes> buf;
    std::uint64_t swept = now_ns();
    while (!g_stop.load(std::memory_order_relaxed)) {
        const bool busy = pending_count_.load(std::memory_order_relaxed) != 0;
        const std::size_t ready = events_.wait(tags, 20);
        const std::uint64_t now = now_ns();
        clock_s_.store(static_cast<std::uint32_t>(now / 1'000'000'000ULL) + 1, std::memory_order_relaxed);
        check_pause(now);
        for (std::size_t t = 0; t < ready; ++t) {
            const std::uint16_t slot = tags[t];
            // A socket takes one answer; a few wrong ones may come first.
            for (int tries = 0; tries < 8; ++tries) {
                int fd = -1;
                {
                    const std::scoped_lock lock(pending_mutex_);
                    fd = ports_[slot].fd.get();
                }
                const ssize_t got = fd < 0 ? -1 : ::recv(fd, buf.data(), k_udp_reply, MSG_DONTWAIT);
                if (got < 0) {
                    break;
                }
                if (got < static_cast<ssize_t>(k_header)) {
                    continue;
                }
                const std::span<std::uint8_t> reply(buf.data(), static_cast<std::size_t>(got));
                group.clear();
                std::uint8_t win_upstream = 0;
                std::uint64_t win_sent = 0;
                {
                    // It must be for the question this socket carries: its
                    // id, and the question repeated in the answer.
                    const std::scoped_lock lock(pending_mutex_);
                    const std::uint16_t owner = ports_[slot].owner;
                    if (owner == 0 || ports_[slot].fd.get() != fd) {
                        continue;
                    }
                    Pending& lead = pending_[owner - 1];
                    const std::uint16_t rid = get16(buf.data());
                    const Leg* hit = nullptr;
                    for (const Leg& l : lead.legs) {
                        if (l.active && l.port == slot && l.id == rid) {
                            hit = &l;
                            break;
                        }
                    }
                    if (hit == nullptr || !answers_question(lead.query, reply)) {
                        continue;
                    }
                    win_upstream = hit->upstream;
                    win_sent = hit->sent;
                    lead.upstream = win_upstream;
                    release_group(static_cast<std::uint16_t>(owner - 1), group, spent);
                }
                auto& win_up = *upstreams_[win_upstream];
                auto& rtt = win_up.rtt_us;
                const auto took =
                    static_cast<std::uint32_t>(std::min<std::uint64_t>((now_ns() - win_sent) / 1000, 8'000'000));
                const std::uint32_t old = rtt.load(std::memory_order_relaxed);
                rtt.store(old == 0 ? took : ((old * 7U) + took) / 8U, std::memory_order_relaxed);
                win_up.wins.fetch_add(1, std::memory_order_relaxed);
                win_up.rtt_sum_us.fetch_add(took, std::memory_order_relaxed);
                bool handed_on = false;
                if ((get16(buf.data() + 2) & k_tc) != 0) {
                    const std::scoped_lock lock(tcp_mutex_);
                    if (tcp_jobs_.size() < k_tcp_jobs_max) {
                        tcp_jobs_.push_back(group);
                        tcp_ready_.notify_one();
                        handed_on = true;
                    }
                }
                if (!handed_on) {
                    complete(group, reply, count);
                }
                break;
            }
        }
        if (now - swept >= 20'000'000ULL) {
            swept = now;
            if (busy) {
                expire(count, spent);
            }
        }
        close_ports(spent);
        refill_ports();
        // After a flood of questions nobody answered, the pool and the heap
        // hold memory that ordinary use never touches: give it back.
        const std::uint32_t waiting = pending_count_.load(std::memory_order_relaxed);
        if (waiting > 256) {
            flooded = true;
        } else if (flooded && waiting == 0) {
            flooded = false;
            {
                const std::scoped_lock lock(pending_mutex_);
                if (pending_count_.load(std::memory_order_relaxed) == 0) {
                    pending_pages_.give_back();
                }
            }
            trim_heap();
        }
    }
    tcp_ready_.notify_all();
}

void Server::tcp_helper(PerThread& count) {
    const auto buf = std::make_unique_for_overwrite<std::uint8_t[]>(k_tcp_message + k_opt_bytes);
    for (;;) {
        PendingList job;
        {
            std::unique_lock lock(tcp_mutex_);
            tcp_ready_.wait_for(lock, std::chrono::milliseconds(500),
                                [&] { return !tcp_jobs_.empty() || g_stop.load(std::memory_order_relaxed); });
            if (g_stop.load(std::memory_order_relaxed)) {
                return;
            }
            if (tcp_jobs_.empty()) {
                continue;
            }
            job = std::move(tcp_jobs_.front());
            tcp_jobs_.pop_front();
        }
        const Pending& p = job.front();
        std::array<std::uint8_t, k_header + k_max_name + 4 + 11> ask;
        const std::size_t ask_len = make_upstream_query(p.query, secret16(), ask.data());
        const std::size_t got =
            tcp_exchange(upstreams_[p.upstream]->address, {ask.data(), ask_len}, {buf.get(), k_tcp_message});
        if (got == 0 || get16(buf.get()) != get16(ask.data()) || !answers_question(p.query, {buf.get(), got})) {
            for (const Pending& each : job) {
                fail(each, count);
            }
            continue;
        }
        complete(job, {buf.get(), got}, count);
    }
}

std::size_t Server::handle_internal(const Query& q, std::span<const std::uint8_t> request, const Address& client,
                                    std::uint8_t* out, PerThread& count) {
    // Peer group advertisement beacon:
    //   join.<name>.<dns_port>.<web_port>.<http|https>.<pk_hi32>.<pk_lo32>.blockhead.internal
    constexpr std::string_view k_zone = ".blockhead.internal";
    constexpr std::string_view k_prefix = "join.";
    constexpr std::size_t k_discovered_cap = 32;
    constexpr long long k_adv_ttl_s = 900;
    const std::string_view host = q.host_view();
    if (host != "blockhead.internal" && !host.ends_with(k_zone)) {
        return 0;
    }
    const auto refuse = [&] {
        ++count.local;
        note(count, q, client, Result::refused, 0);
        return Responder::error(q, request, k_rcode_refused, out);
    };
    if (!host.starts_with(k_prefix) || !host.ends_with(k_zone) || host.size() <= k_prefix.size() + k_zone.size() ||
        config_.data_dir.empty()) {
        return refuse();
    }
    std::string_view rest = host.substr(k_prefix.size(), host.size() - k_prefix.size() - k_zone.size());
    std::array<std::string_view, 6> parts{};
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const auto dot = rest.find('.');
        if (i + 1 < parts.size()) {
            if (dot == std::string_view::npos) {
                return refuse();
            }
            parts[i] = rest.substr(0, dot);
            rest.remove_prefix(dot + 1);
        } else {
            if (dot != std::string_view::npos) {
                return refuse();
            }
            parts[i] = rest;
        }
    }
    const std::string_view name_sv = parts[0];
    const std::string_view dns_port_sv = parts[1];
    const std::string_view web_port_sv = parts[2];
    const std::string_view scheme_sv = parts[3];
    const std::string_view pk_hi = parts[4];
    const std::string_view pk_lo = parts[5];

    if (name_sv.empty() || name_sv.size() > 32 || (scheme_sv != "http" && scheme_sv != "https") || pk_hi.size() != 32 ||
        pk_lo.size() != 32) {
        return refuse();
    }
    for (const char c : name_sv) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return refuse();
        }
    }
    const auto is_hex = [](std::string_view s) {
        return std::ranges::all_of(s, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
    };
    if (!is_hex(pk_hi) || !is_hex(pk_lo)) {
        return refuse();
    }
    const auto parse_u16_port = [](std::string_view s, unsigned& p) {
        const auto [end, err] = std::from_chars(s.data(), s.data() + s.size(), p);
        return !s.empty() && err == std::errc{} && end == s.data() + s.size() && p >= 1 && p <= 65535;
    };
    unsigned dns_port = 0;
    unsigned web_port = 0;
    if (!parse_u16_port(dns_port_sv, dns_port) || !parse_u16_port(web_port_sv, web_port)) {
        return refuse();
    }

    std::string root = config_.data_dir;
    if (root.ends_with("/lists")) {
        root.resize(root.size() - 6);
    }

    char ip_buf[INET6_ADDRSTRLEN]{};
    bool v6_brackets = false;
    if (client.storage.ss_family == AF_INET6) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(&client.storage);
        if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
            in_addr v4{};
            std::memcpy(&v4, in6->sin6_addr.s6_addr + 12, 4);
            ::inet_ntop(AF_INET, &v4, ip_buf, sizeof(ip_buf));
        } else {
            ::inet_ntop(AF_INET6, &in6->sin6_addr, ip_buf, sizeof(ip_buf));
            v6_brackets = true;
        }
    } else {
        const auto* in4 = reinterpret_cast<const sockaddr_in*>(&client.storage);
        ::inet_ntop(AF_INET, &in4->sin_addr, ip_buf, sizeof(ip_buf));
    }
    if (ip_buf[0] == '\0') {
        return refuse();
    }

    const std::string host_bracketed = v6_brackets ? ("[" + std::string(ip_buf) + "]") : std::string(ip_buf);
    const std::string dns_addr = host_bracketed + ":" + std::to_string(dns_port);
    const std::string web_url = std::string(scheme_sv) + "://" + host_bracketed + ":" + std::to_string(web_port);
    const std::string pk_hex = std::string(pk_hi) + std::string(pk_lo);
    const auto now_unix = static_cast<long long>(std::time(nullptr));

    {
        const std::scoped_lock lock(enroll_mutex_);
        struct Row {
            std::string name;
            std::string dns_addr;
            std::string web_url;
            std::string pk_hex;
            long long seen = 0;
        };
        std::vector<Row> rows;
        const std::string disc_path = root + "/peers-discovered.tsv";
        if (std::FILE* pin = std::fopen(disc_path.c_str(), "rb"); pin != nullptr) {
            char lbuf[1024];
            while (std::fgets(lbuf, sizeof(lbuf), pin) != nullptr) {
                char c_name[256]{};
                char c_dns[256]{};
                char c_web[256]{};
                char c_pk[256]{};
                long long seen = 0;
                if (std::sscanf(lbuf, "%255s %255s %255s %255s %lld", c_name, c_dns, c_web, c_pk, &seen) == 5 &&
                    now_unix - seen < k_adv_ttl_s && c_pk != pk_hex && c_web != web_url) {
                    rows.push_back(
                        Row{.name = c_name, .dns_addr = c_dns, .web_url = c_web, .pk_hex = c_pk, .seen = seen});
                }
            }
            std::fclose(pin);
        }
        if (rows.size() >= k_discovered_cap) {
            rows.erase(rows.begin(), rows.begin() + static_cast<std::ptrdiff_t>(rows.size() - k_discovered_cap + 1));
        }
        rows.push_back(Row{.name = std::string(name_sv),
                           .dns_addr = dns_addr,
                           .web_url = web_url,
                           .pk_hex = pk_hex,
                           .seen = now_unix});

        const std::string tmp_path = disc_path + ".tmp";
        std::FILE* pout = std::fopen(tmp_path.c_str(), "wb");
        if (pout == nullptr) {
            return refuse();
        }
        bool wok = true;
        for (const auto& r : rows) {
            if (std::fprintf(pout, "%s\t%s\t%s\t%s\t%lld\n", r.name.c_str(), r.dns_addr.c_str(), r.web_url.c_str(),
                             r.pk_hex.c_str(), r.seen) < 0) {
                wok = false;
                break;
            }
        }
        wok = wok && std::fflush(pout) == 0;
        wok = std::fclose(pout) == 0 && wok;
        if (!wok || ::rename(tmp_path.c_str(), disc_path.c_str()) != 0) {
            ::unlink(tmp_path.c_str());
            return refuse();
        }
    }

    ++count.local;
    note(count, q, client, Result::local, 0);
    std::memcpy(out, request.data(), q.question_end);
    put16(out + 2, static_cast<std::uint16_t>(k_qr | k_ra | (q.flags & (k_rd | k_cd))));
    put16(out + 4, 1);
    put16(out + 6, 0);
    put16(out + 8, 0);
    put16(out + 10, 0);
    std::size_t n = q.question_end;
    if (q.qtype == 16 || q.qtype == k_type_any) { // TXT
        static constexpr std::string_view k_txt = "join=advertised";
        put16(out + n, static_cast<std::uint16_t>(0xC000U | k_header));
        put16(out + n + 2, 16);
        put16(out + n + 4, 1);
        put32(out + n + 6, 0);
        put16(out + n + 10, static_cast<std::uint16_t>(1 + k_txt.size()));
        out[n + 12] = static_cast<std::uint8_t>(k_txt.size());
        std::memcpy(out + n + 13, k_txt.data(), k_txt.size());
        n += 13 + k_txt.size();
        put16(out + 6, 1);
    }
    return n;
}

void Server::udp_worker(PerThread& count) {
    Query q;
    Key key;
    auto handle_one = [&](std::span<const std::uint8_t> request, const Address& client,
                          std::array<std::uint8_t, k_udp_reply + k_opt_bytes>& out) -> std::size_t {
        ++count.queries;
        const Parse parsed = parse_query(request, q);
        if (parsed != Parse::ok) {
            ++count.malformed;
            if (parsed != Parse::drop) {
                const std::uint16_t rcode = parsed == Parse::formerr ? k_rcode_formerr : k_rcode_notimp;
                q.question_end = 0;
                return Responder::error(q, request, rcode, out.data());
            }
            return 0;
        }
        if (const std::size_t n = handle_internal(q, request, client, out.data(), count); n != 0) {
            return n;
        }
        Responder::Kind kind{};
        Verdict verdict;
        const RuleSet& rules = active_rules(client);
        std::array<char, INET6_ADDRSTRLEN> cip_buf{};
        const std::string_view cip = rules.has_modifiers() ? format_client_ip(client, cip_buf) : std::string_view{};
        if (const std::size_t n = responder_.answer(rules, q, request, out.data(), kind, verdict, cip); n != 0) {
            note_local(count, rules, q, client, kind, verdict);
            if (kind == Responder::Kind::refused_name) {
                ++count.local;
                return 0;
            }
            count.blocked += kind == Responder::Kind::blocked ? 1 : 0;
            count.rewritten += kind == Responder::Kind::rewritten ? 1 : 0;
            count.local += kind == Responder::Kind::local_name || kind == Responder::Kind::refused_any ? 1 : 0;
            return n;
        }
        const std::size_t key_len = make_key(q, key);
        const std::uint64_t hash = hash_bytes({key.data(), key_len});
        std::uint32_t left = 0;
        bool stale = false;
        if (const std::size_t n =
                cache_.get(hash, {key.data(), key_len}, now_s(), {out.data(), k_udp_reply}, left, &stale);
            n != 0) {
            ++count.cache_hits;
            note(count, q, client, Result::cached, static_cast<std::uint8_t>(out[3] & 0x0FU));
            const std::uint32_t wire_ttl = stale ? 5U : left;
            const std::size_t reply_len = finish_reply(q, out.data(), n, wire_ttl, udp_limit(q));
            if (stale) {
                forward(q, {}, hash, count, true);
            }
            return reply_len;
        }
        forward(q, client, hash, count);
        return 0;
    };

#if defined(__linux__)
    constexpr unsigned k_batch = 16;
    std::array<std::array<std::uint8_t, k_udp_in>, k_batch> in_bufs;
    std::array<std::array<std::uint8_t, k_udp_reply + k_opt_bytes>, k_batch> out_bufs;
    std::array<Address, k_batch> clients;
    std::array<iovec, k_batch> in_iov{};
    std::array<iovec, k_batch> out_iov{};
    std::array<mmsghdr, k_batch> in_msgs{};
    std::array<mmsghdr, k_batch> out_msgs{};
    std::array<std::array<char, 64>, k_batch> in_ctrl{};
    std::array<std::array<char, CMSG_SPACE(sizeof(in_pktinfo))>, k_batch> out_ctrl{};
    for (;;) {
        for (unsigned i = 0; i < k_batch; ++i) {
            clients[i] = Address{};
            clients[i].len = sizeof(clients[i].storage);
            in_iov[i] = {.iov_base = in_bufs[i].data(), .iov_len = in_bufs[i].size()};
            in_msgs[i].msg_hdr = {};
            in_msgs[i].msg_hdr.msg_name = &clients[i].storage;
            in_msgs[i].msg_hdr.msg_namelen = clients[i].len;
            in_msgs[i].msg_hdr.msg_iov = &in_iov[i];
            in_msgs[i].msg_hdr.msg_iovlen = 1;
            if (every_address_) {
                in_msgs[i].msg_hdr.msg_control = in_ctrl[i].data();
                in_msgs[i].msg_hdr.msg_controllen = in_ctrl[i].size();
            }
        }
        const int n_recv = ::recvmmsg(udp_.get(), in_msgs.data(), k_batch, MSG_WAITFORONE, nullptr);
        if (g_stop.load(std::memory_order_relaxed)) {
            return;
        }
        if (n_recv <= 0) {
            continue;
        }
        unsigned n_send = 0;
        for (int i = 0; i < n_recv; ++i) {
            const auto ui = static_cast<unsigned>(i);
            clients[ui].len = in_msgs[ui].msg_hdr.msg_namelen;
            if (every_address_) {
                for (cmsghdr* c = CMSG_FIRSTHDR(&in_msgs[ui].msg_hdr); c != nullptr;
                     c = CMSG_NXTHDR(&in_msgs[ui].msg_hdr, c)) {
                    if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
                        in_pktinfo info{};
                        std::memcpy(&info, CMSG_DATA(c), sizeof(info));
                        clients[ui].local = info.ipi_addr;
                    }
                }
            }
            const std::size_t got = in_msgs[ui].msg_len;
            const std::size_t rlen = handle_one({in_bufs[ui].data(), got}, clients[ui], out_bufs[ui]);
            if (rlen == 0) {
                continue;
            }
            out_iov[n_send] = {.iov_base = out_bufs[ui].data(), .iov_len = rlen};
            out_msgs[n_send].msg_hdr = {};
            out_msgs[n_send].msg_hdr.msg_name = &clients[ui].storage;
            out_msgs[n_send].msg_hdr.msg_namelen = clients[ui].len;
            out_msgs[n_send].msg_hdr.msg_iov = &out_iov[n_send];
            out_msgs[n_send].msg_hdr.msg_iovlen = 1;
            if (every_address_ && clients[ui].local.s_addr != 0 && clients[ui].storage.ss_family == AF_INET) {
                out_ctrl[n_send].fill(0);
                out_msgs[n_send].msg_hdr.msg_control = out_ctrl[n_send].data();
                out_msgs[n_send].msg_hdr.msg_controllen = out_ctrl[n_send].size();
                cmsghdr* c = CMSG_FIRSTHDR(&out_msgs[n_send].msg_hdr);
                c->cmsg_level = IPPROTO_IP;
                c->cmsg_type = IP_PKTINFO;
                c->cmsg_len = CMSG_LEN(sizeof(in_pktinfo));
                in_pktinfo info{};
                info.ipi_spec_dst = clients[ui].local;
                std::memcpy(CMSG_DATA(c), &info, sizeof(info));
            }
            ++n_send;
        }
        if (n_send > 0) {
            ::sendmmsg(udp_.get(), out_msgs.data(), n_send, 0);
        }
    }
#else
    std::array<std::uint8_t, k_udp_in> in;
    std::array<std::uint8_t, k_udp_reply + k_opt_bytes> out;
    for (;;) {
        Address client;
        const ssize_t got = receive_udp(in, client);
        if (g_stop.load(std::memory_order_relaxed)) {
            return;
        }
        if (got < 0) {
            continue;
        }
        if (const std::size_t n = handle_one({in.data(), static_cast<std::size_t>(got)}, client, out); n != 0) {
            reply_udp(client, out.data(), n);
        }
    }
#endif
}

void Server::tcp_client(Fd fd, Address peer, PerThread& count) {
    const auto in = std::make_unique_for_overwrite<std::uint8_t[]>(k_tcp_message);
    const auto frame = std::make_unique_for_overwrite<std::uint8_t[]>(k_tcp_message + 2 + k_opt_bytes);
    std::uint8_t* out = frame.get() + 2;
    set_timeouts(fd.get(), k_tcp_timeout_ms);
    Query q;
    Key key;
    std::array<std::uint8_t, 2> len_bytes{};
    while (!g_stop.load(std::memory_order_relaxed) && read_full(fd.get(), len_bytes.data(), 2)) {
        const std::size_t len = get16(len_bytes.data());
        if (len < k_header || !read_full(fd.get(), in.get(), len)) {
            break;
        }
        const std::span<const std::uint8_t> request(in.get(), len);
        ++count.queries;
        std::size_t n = 0;
        const Parse parsed = parse_query(request, q);
        Responder::Kind kind{};
        Verdict verdict;
        if (parsed == Parse::drop || (parsed == Parse::ok && len > k_udp_in)) {
            break;
        }
        if (parsed != Parse::ok) {
            q.question_end = 0;
            n = Responder::error(q, request, parsed == Parse::formerr ? k_rcode_formerr : k_rcode_notimp, out);
        } else if ((n = handle_internal(q, request, peer, out, count)) != 0) {
            // Handled locally (.blockhead.internal).
        } else if (const RuleSet& rules = active_rules(peer); [&] {
                       std::array<char, INET6_ADDRSTRLEN> cip_buf{};
                       const std::string_view cip =
                           rules.has_modifiers() ? format_client_ip(peer, cip_buf) : std::string_view{};
                       n = responder_.answer(rules, q, request, out, kind, verdict, cip);
                       return n != 0;
                   }()) {
            note_local(count, rules, q, peer, kind, verdict);
        } else {
            const std::size_t key_len = make_key(q, key);
            const std::uint64_t hash = hash_bytes({key.data(), key_len});
            std::uint32_t left = 0;
            n = cache_.get(hash, {key.data(), key_len}, now_s(), {out, k_tcp_message}, left);
            if (n == 0) {
                const std::uint64_t asked = now_ns();
                // Not stored: ask each upstream in turn over TCP.
                std::array<std::uint8_t, k_header + k_max_name + 4 + 11> ask;
                const std::size_t ask_len = make_upstream_query(q, secret16(), ask.data());
                const std::uint8_t first = pick_upstream();
                for (std::size_t i = 0; i < upstreams_.size() && n == 0; ++i) {
                    const Upstream& up = *upstreams_[(first + i) % upstreams_.size()];
                    n = up.dot != nullptr ? up.dot->exchange({ask.data(), ask_len}, {out, k_tcp_message})
                                          : tcp_exchange(up.address, {ask.data(), ask_len}, {out, k_tcp_message});
                    if (n != 0 && (get16(out) != get16(ask.data()) || !answers_question(q, {out, n}) ||
                                   !keep(q, hash, {out, n}))) {
                        n = 0;
                    }
                }
                ++count.forwarded;
                note(count, q, peer, n == 0 ? Result::failed : Result::answered,
                     n == 0 ? std::uint8_t{0} : static_cast<std::uint8_t>(out[3] & 0x0FU), now_ns() - asked);
            } else {
                ++count.cache_hits;
                note(count, q, peer, Result::cached, static_cast<std::uint8_t>(out[3] & 0x0FU));
            }
            n = n == 0 ? make_failure(q, out) : finish_reply(q, out, n, left, k_tcp_message);
        }
        if (!write_framed(fd.get(), frame.get(), n)) {
            break;
        }
    }
    tcp_clients_.fetch_sub(1);
}

void Server::tcp_listener(PerThread& count) {
    pollfd wait{.fd = tcp_.get(), .events = POLLIN, .revents = 0};
    while (!g_stop.load(std::memory_order_relaxed)) {
        if (::poll(&wait, 1, 1000) != 1) {
            continue;
        }
        Address peer;
        peer.len = sizeof(peer.storage);
        Fd client(::accept(tcp_.get(), reinterpret_cast<sockaddr*>(&peer.storage), &peer.len));
        if (!client.ok()) {
            continue;
        }
        // A fixed number of TCP clients at once; one over that is hung up on.
        if (tcp_clients_.fetch_add(1) >= k_tcp_clients_max) {
            tcp_clients_.fetch_sub(1);
            continue;
        }
        // The counters are shared by the few TCP clients; they are only a
        // rough tally there.
        std::thread([this, fd = std::move(client), peer, &count]() mutable {
            tcp_client(std::move(fd), peer, count);
        }).detach();
    }
}

// Builds the rules from the list files as they are now and puts them in force.
void Server::load_rules() {
    if (!config_.index_path.empty() && current_ == nullptr) {
        if (auto mapped = RuleSet::load_mapped(config_.index_path)) {
            const auto& st = mapped->stats();
            std::fprintf(stderr, "blockhead: mapped %zu rules from index %s (%.2f MB)\n",
                         st.plain + st.exact + st.pattern + st.regex, config_.index_path.c_str(),
                         static_cast<double>(mapped->memory_bytes()) / (1024.0 * 1024.0));
            current_ = std::make_unique<const RuleSet>(std::move(*mapped));
            rules_.store(current_.get(), std::memory_order_release);
            return;
        }
    }
    std::vector<std::string> missing;
    auto fresh = std::make_unique<const RuleSet>(compile_files(list_paths_, &missing));
    const auto& st = fresh->stats();
    std::fprintf(stderr, "blockhead: %zu rules from %zu lists, %zu lines not understood\n",
                 st.plain + st.exact + st.pattern + st.regex, list_paths_.size() - missing.size(), st.unsupported);
    for (const std::string& path : missing) {
        std::fprintf(stderr, "blockhead: list not there yet: %s\n", path.c_str());
    }
    if (!config_.index_path.empty() && missing.empty() && !list_paths_.empty()) {
        if (fresh->save(config_.index_path)) {
            std::fprintf(stderr, "blockhead: saved compiled index to %s\n", config_.index_path.c_str());
        }
    }
    retired_ = std::move(current_);
    current_ = std::move(fresh);
    rules_.store(current_.get(), std::memory_order_release);
}

void Server::dot_listener(PerThread& count) {
#ifndef BLOCKHEAD_TLS
    (void)count;
    std::fprintf(stderr, "blockhead: dot-listen requires building with make TLS=1\n");
#else
    if (config_.dot_cert.empty() || config_.dot_key.empty()) {
        std::fprintf(stderr, "blockhead: dot-listen requires dot-cert and dot-key\n");
        return;
    }
    Address bind_addr;
    if (!parse_address(config_.dot_listen, "853", bind_addr)) {
        std::fprintf(stderr, "blockhead: bad dot-listen address %s\n", config_.dot_listen.c_str());
        return;
    }
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == nullptr) {
        std::fprintf(stderr, "blockhead: SSL_CTX_new failed\n");
        return;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (SSL_CTX_use_certificate_chain_file(ctx, config_.dot_cert.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, config_.dot_key.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        std::fprintf(stderr, "blockhead: failed to load dot-cert/dot-key\n");
        SSL_CTX_free(ctx);
        return;
    }
    Fd sock(::socket(bind_addr.storage.ss_family, SOCK_STREAM, 0));
    if (!sock.ok()) {
        SSL_CTX_free(ctx);
        return;
    }
    const int on = 1;
    setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (::bind(sock.get(), bind_addr.get(), bind_addr.len) != 0 || ::listen(sock.get(), 32) != 0) {
        std::fprintf(stderr, "blockhead: cannot listen for DoT on %s: %s\n", config_.dot_listen.c_str(),
                     std::strerror(errno));
        SSL_CTX_free(ctx);
        return;
    }
    std::fprintf(stderr, "blockhead: DoT listening on %s\n", config_.dot_listen.c_str());
    while (!g_stop.load(std::memory_order_relaxed)) {
        pollfd pfd{.fd = sock.get(), .events = POLLIN, .revents = 0};
        if (::poll(&pfd, 1, 500) <= 0 || (pfd.revents & POLLIN) == 0) {
            continue;
        }
        Address peer;
        peer.len = sizeof(peer.storage);
        Fd client(::accept(sock.get(), reinterpret_cast<sockaddr*>(&peer.storage), &peer.len));
        if (!client.ok()) {
            continue;
        }
        if (tcp_clients_.fetch_add(1) >= k_tcp_clients_max) {
            tcp_clients_.fetch_sub(1);
            continue;
        }
        if (SSL_CTX_up_ref(ctx) != 1) {
            tcp_clients_.fetch_sub(1);
            continue;
        }
        std::thread([this, ctx, fd = std::move(client), peer, &count]() mutable {
            struct Guard {
                std::atomic<unsigned>& n;
                SSL_CTX* c;
                ~Guard() {
                    SSL_CTX_free(c);
                    n.fetch_sub(1);
                }
            } g{tcp_clients_, ctx};
            set_timeouts(fd.get(), k_tcp_timeout_ms);
            SSL* ssl = SSL_new(ctx);
            if (ssl == nullptr) {
                return;
            }
            SSL_set_fd(ssl, fd.get());
            if (SSL_accept(ssl) != 1) {
                SSL_free(ssl);
                return;
            }
            auto ssl_read_all = [&](std::uint8_t* dst, std::size_t n) -> bool {
                std::size_t off = 0;
                while (off < n) {
                    const int r = SSL_read(ssl, dst + off, static_cast<int>(n - off));
                    if (r <= 0) {
                        return false;
                    }
                    off += static_cast<std::size_t>(r);
                }
                return true;
            };
            auto ssl_write_all = [&](const std::uint8_t* src, std::size_t n) -> bool {
                std::size_t off = 0;
                while (off < n) {
                    const int r = SSL_write(ssl, src + off, static_cast<int>(n - off));
                    if (r <= 0) {
                        return false;
                    }
                    off += static_cast<std::size_t>(r);
                }
                return true;
            };
            const auto in = std::make_unique_for_overwrite<std::uint8_t[]>(k_tcp_message);
            const auto frame = std::make_unique_for_overwrite<std::uint8_t[]>(k_tcp_message + 2 + k_opt_bytes);
            std::uint8_t* out = frame.get() + 2;
            std::array<std::uint8_t, 2> len_bytes{};
            Query q;
            Key key;
            while (!g_stop.load(std::memory_order_relaxed) && ssl_read_all(len_bytes.data(), 2)) {
                const std::size_t len = get16(len_bytes.data());
                if (len < k_header || !ssl_read_all(in.get(), len)) {
                    break;
                }
                ++count.queries;
                const std::span<const std::uint8_t> request(in.get(), len);
                const Parse parsed = parse_query(request, q);
                std::size_t n = 0;
                Responder::Kind kind{};
                Verdict verdict;
                if (parsed == Parse::drop || (parsed == Parse::ok && len > k_udp_in)) {
                    break;
                }
                if (parsed != Parse::ok) {
                    ++count.malformed;
                    q.question_end = 0;
                    n = Responder::error(q, request, parsed == Parse::formerr ? k_rcode_formerr : k_rcode_notimp, out);
                } else if (const RuleSet& rules = active_rules(peer); [&] {
                               std::array<char, INET6_ADDRSTRLEN> cip_buf{};
                               const std::string_view cip =
                                   rules.has_modifiers() ? format_client_ip(peer, cip_buf) : std::string_view{};
                               n = responder_.answer(rules, q, request, out, kind, verdict, cip);
                               return n != 0;
                           }()) {
                    note_local(count, rules, q, peer, kind, verdict);
                    count.blocked += kind == Responder::Kind::blocked ? 1 : 0;
                    count.rewritten += kind == Responder::Kind::rewritten ? 1 : 0;
                    count.local += kind == Responder::Kind::local_name || kind == Responder::Kind::refused_any ||
                                           kind == Responder::Kind::refused_name
                                       ? 1
                                       : 0;
                } else {
                    const std::size_t key_len = make_key(q, key);
                    const std::uint64_t hash = hash_bytes({key.data(), key_len});
                    std::uint32_t left = 0;
                    n = cache_.get(hash, {key.data(), key_len}, now_s(), {out, k_tcp_message}, left);
                    if (n == 0) {
                        const std::uint64_t asked = now_ns();
                        std::array<std::uint8_t, k_header + k_max_name + 4 + 11> ask;
                        const std::size_t ask_len = make_upstream_query(q, secret16(), ask.data());
                        const std::uint8_t first = pick_upstream();
                        for (std::size_t i = 0; i < upstreams_.size() && n == 0; ++i) {
                            const Upstream& up = *upstreams_[(first + i) % upstreams_.size()];
                            n = up.dot != nullptr ? up.dot->exchange({ask.data(), ask_len}, {out, k_tcp_message})
                                                  : tcp_exchange(up.address, {ask.data(), ask_len}, {out, k_tcp_message});
                            if (n != 0 && (get16(out) != get16(ask.data()) || !answers_question(q, {out, n}) ||
                                           !keep(q, hash, {out, n}))) {
                                n = 0;
                            }
                        }
                        ++count.forwarded;
                        note(count, q, peer, n == 0 ? Result::failed : Result::answered,
                             n == 0 ? std::uint8_t{0} : static_cast<std::uint8_t>(out[3] & 0x0FU), now_ns() - asked);
                    } else {
                        ++count.cache_hits;
                        note(count, q, peer, Result::cached, static_cast<std::uint8_t>(out[3] & 0x0FU));
                    }
                    n = n == 0 ? make_failure(q, out) : finish_reply(q, out, n, left, k_tcp_message);
                }
                put16(frame.get(), static_cast<std::uint16_t>(n));
                if (!ssl_write_all(frame.get(), n + 2)) {
                    break;
                }
            }
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }).detach();
    }
    SSL_CTX_free(ctx);
#endif
}

void Server::metrics_server(const std::vector<PerThread>& counters) {
    Address bind_addr;
    if (!parse_address(config_.metrics_listen, "9617", bind_addr)) {
        std::fprintf(stderr, "blockhead: bad metrics-listen address %s\n", config_.metrics_listen.c_str());
        return;
    }
    Fd sock(::socket(bind_addr.storage.ss_family, SOCK_STREAM, 0));
    if (!sock.ok()) {
        std::perror("blockhead: metrics socket");
        return;
    }
    const int on = 1;
    setsockopt(sock.get(), SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (::bind(sock.get(), bind_addr.get(), bind_addr.len) != 0 || ::listen(sock.get(), 8) != 0) {
        std::fprintf(stderr, "blockhead: cannot listen for metrics on %s: %s\n", config_.metrics_listen.c_str(),
                     std::strerror(errno));
        return;
    }
    std::fprintf(stderr, "blockhead: metrics on http://%s/metrics\n", config_.metrics_listen.c_str());
    const std::uint64_t start_s = now_s();
    std::array<char, 512> req{};
    while (!g_stop.load(std::memory_order_relaxed)) {
        pollfd pfd{.fd = sock.get(), .events = POLLIN, .revents = 0};
        if (::poll(&pfd, 1, 500) <= 0 || (pfd.revents & POLLIN) == 0) {
            continue;
        }
        Fd client(::accept(sock.get(), nullptr, nullptr));
        if (!client.ok()) {
            continue;
        }
        set_timeouts(client.get(), 1000);
        const ssize_t n = ::recv(client.get(), req.data(), req.size() - 1, 0);
        if (n <= 0) {
            continue;
        }
        req[static_cast<std::size_t>(n)] = '\0';
        const std::string_view req_sv(req.data(), static_cast<std::size_t>(n));
        if (!req_sv.starts_with("GET /metrics") && !req_sv.starts_with("GET / ")) {
            constexpr std::string_view k_404 =
                "HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n";
            (void)write_full(client.get(), reinterpret_cast<const std::uint8_t*>(k_404.data()), k_404.size());
            continue;
        }
        std::uint64_t queries = 0;
        std::uint64_t blocked = 0;
        std::uint64_t rewritten = 0;
        std::uint64_t local = 0;
        std::uint64_t cache_hits = 0;
        std::uint64_t forwarded = 0;
        std::uint64_t failed = 0;
        std::uint64_t malformed = 0;
        for (const auto& c : counters) {
            queries += c.queries;
            blocked += c.blocked;
            rewritten += c.rewritten;
            local += c.local;
            cache_hits += c.cache_hits;
            forwarded += c.forwarded;
            failed += c.failed;
            malformed += c.malformed;
        }
        const RuleSet* r = rules_.load(std::memory_order_acquire);
        const std::size_t rule_count = r != nullptr ? (r->stats().plain + r->stats().exact + r->stats().pattern +
                                                       r->stats().regex)
                                                    : 0;
        const std::size_t rule_bytes = r != nullptr ? r->memory_bytes() : 0;
        const std::uint64_t up_s = now_s() >= start_s ? (now_s() - start_s) : 0;
        std::string body;
        body.reserve(1024);
        body += "# HELP blockhead_queries_total Total DNS queries received.\n"
                "# TYPE blockhead_queries_total counter\n";
        body += "blockhead_queries_total " + std::to_string(queries) + "\n";
        body += "# HELP blockhead_blocked_total Total DNS queries blocked.\n"
                "# TYPE blockhead_blocked_total counter\n";
        body += "blockhead_blocked_total " + std::to_string(blocked) + "\n";
        body += "# HELP blockhead_rewritten_total Total DNS queries answered by rewrite.\n"
                "# TYPE blockhead_rewritten_total counter\n";
        body += "blockhead_rewritten_total " + std::to_string(rewritten) + "\n";
        body += "# HELP blockhead_local_total Total DNS queries answered locally.\n"
                "# TYPE blockhead_local_total counter\n";
        body += "blockhead_local_total " + std::to_string(local) + "\n";
        body += "# HELP blockhead_cache_hits_total Total DNS cache hits.\n"
                "# TYPE blockhead_cache_hits_total counter\n";
        body += "blockhead_cache_hits_total " + std::to_string(cache_hits) + "\n";
        body += "# HELP blockhead_forwarded_total Total DNS queries forwarded upstream.\n"
                "# TYPE blockhead_forwarded_total counter\n";
        body += "blockhead_forwarded_total " + std::to_string(forwarded) + "\n";
        body += "# HELP blockhead_failed_total Total DNS queries that failed.\n"
                "# TYPE blockhead_failed_total counter\n";
        body += "blockhead_failed_total " + std::to_string(failed) + "\n";
        body += "# HELP blockhead_malformed_total Total malformed DNS packets.\n"
                "# TYPE blockhead_malformed_total counter\n";
        body += "blockhead_malformed_total " + std::to_string(malformed) + "\n";
        body += "# HELP blockhead_rules_loaded Active filter rules.\n"
                "# TYPE blockhead_rules_loaded gauge\n";
        body += "blockhead_rules_loaded " + std::to_string(rule_count) + "\n";
        body += "# HELP blockhead_rules_bytes Active filter index size in bytes.\n"
                "# TYPE blockhead_rules_bytes gauge\n";
        body += "blockhead_rules_bytes " + std::to_string(rule_bytes) + "\n";
        body += "# HELP blockhead_paused Whether filtering is currently paused.\n"
                "# TYPE blockhead_paused gauge\n";
        body += std::string("blockhead_paused ") + (paused_.load(std::memory_order_relaxed) ? "1\n" : "0\n");
        body += "# HELP blockhead_uptime_seconds Server uptime in seconds.\n"
                "# TYPE blockhead_uptime_seconds gauge\n";
        body += "blockhead_uptime_seconds " + std::to_string(up_s) + "\n";
        auto esc_label = [](std::string_view s) -> std::string {
            std::string out;
            out.reserve(s.size());
            for (const char c : s) {
                if (c == '\\' || c == '"') {
                    out.push_back('\\');
                }
                if (c != '\n' && c != '\r') {
                    out.push_back(c);
                }
            }
            return out;
        };
        body += "# HELP blockhead_upstream_sent_total Queries sent per upstream.\n"
                "# TYPE blockhead_upstream_sent_total counter\n";
        for (const auto& u : upstreams_) {
            body += "blockhead_upstream_sent_total{upstream=\"" + esc_label(u->text) + "\"} " +
                    std::to_string(u->sent.load(std::memory_order_relaxed)) + "\n";
        }
        body += "# HELP blockhead_upstream_wins_total Winning replies per upstream.\n"
                "# TYPE blockhead_upstream_wins_total counter\n";
        for (const auto& u : upstreams_) {
            body += "blockhead_upstream_wins_total{upstream=\"" + esc_label(u->text) + "\"} " +
                    std::to_string(u->wins.load(std::memory_order_relaxed)) + "\n";
        }
        body += "# HELP blockhead_upstream_hedges_total Hedged queries sent per upstream.\n"
                "# TYPE blockhead_upstream_hedges_total counter\n";
        for (const auto& u : upstreams_) {
            body += "blockhead_upstream_hedges_total{upstream=\"" + esc_label(u->text) + "\"} " +
                    std::to_string(u->hedges.load(std::memory_order_relaxed)) + "\n";
        }
        body += "# HELP blockhead_upstream_rtt_us Smoothed RTT in microseconds per upstream.\n"
                "# TYPE blockhead_upstream_rtt_us gauge\n";
        for (const auto& u : upstreams_) {
            body += "blockhead_upstream_rtt_us{upstream=\"" + esc_label(u->text) + "\"} " +
                    std::to_string(u->rtt_us.load(std::memory_order_relaxed)) + "\n";
        }
        const std::string header = "HTTP/1.1 200 OK\r\n"
                                   "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                                   "Content-Length: " +
                                   std::to_string(body.size()) +
                                   "\r\n"
                                   "Connection: close\r\n\r\n";
        (void)write_full(client.get(), reinterpret_cast<const std::uint8_t*>(header.data()), header.size());
        (void)write_full(client.get(), reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
    }
}

void Server::dot_worker(PerThread& count) {
    std::array<std::uint8_t, k_header + k_max_name + 4 + 11> req{};
    std::array<std::uint8_t, 4096 + k_opt_bytes> rep{};
    for (;;) {
        DotJob job;
        {
            std::unique_lock lock(dot_mutex_);
            dot_ready_.wait(lock, [&] { return !dot_jobs_.empty() || g_stop.load(std::memory_order_relaxed); });
            if (dot_jobs_.empty()) {
                return;
            }
            job = dot_jobs_.front();
            dot_jobs_.pop_front();
        }
        const std::uint16_t id = secret16();
        const std::size_t qlen = make_upstream_query(job.query, id, req.data());
        auto& up = *upstreams_[job.upstream];
        const std::uint64_t t0 = now_ns();
        const std::size_t rlen = up.dot->exchange({req.data(), qlen}, {rep.data(), 4096});
        const std::uint64_t took_ns = now_ns() - t0;
        const auto took_us = static_cast<std::uint32_t>(std::min<std::uint64_t>(took_ns / 1000, 8'000'000));
        if (rlen >= k_header && get16(rep.data()) == id && answers_question(job.query, {rep.data(), rlen})) {
            const std::uint32_t old = up.rtt_us.load(std::memory_order_relaxed);
            up.rtt_us.store(old == 0 ? took_us : ((old * 7U) + took_us) / 8U, std::memory_order_relaxed);
            up.wins.fetch_add(1, std::memory_order_relaxed);
            up.rtt_sum_us.fetch_add(took_us, std::memory_order_relaxed);
            keep(job.query, job.hash, {rep.data(), rlen});
            if (!job.refresh) {
                const auto rcode = static_cast<std::uint8_t>(rep[3] & 0x0FU);
                note(count, job.query, job.client, Result::answered, rcode, took_ns);
                reply_udp(job.client, rep.data(), finish_reply(job.query, rep.data(), rlen, 0, udp_limit(job.query)));
            }
        } else if (!job.refresh) {
            fail(Pending{.query = job.query, .client = job.client, .asked = job.asked}, count);
        }
    }
}

// Keeps the downloaded lists fresh: fetches each URL when its copy is older
// than the refresh interval (or missing), and on SIGHUP re-reads everything.
void Server::list_keeper() {
    const std::uint64_t interval = std::uint64_t{config_.refresh_hours} * 3600;
    std::uint64_t hold_off = 0; // after a failed fetch, seconds to wait before trying again
    for (;;) {
        std::uint64_t wait = 24 * 3600;
        if (interval != 0) {
            for (std::size_t i = 0; i < config_.lists.size(); ++i) {
                if (is_url(config_.lists[i])) {
                    const std::uint64_t age = file_age_seconds(list_paths_[i]);
                    wait = std::min(wait, age >= interval ? 0 : interval - age);
                }
            }
        }
        wait = std::max(wait, hold_off);
        bool reload = false;
        {
            std::unique_lock lock(lists_mutex_);
            lists_wake_.wait_for(lock, std::chrono::seconds(wait),
                                 [&] { return reload_wanted_ || g_stop.load(std::memory_order_relaxed); });
            if (g_stop.load(std::memory_order_relaxed)) {
                return;
            }
            reload = std::exchange(reload_wanted_, false);
        }
        // What was put aside by the last reload is long out of use by now.
        retired_.reset();
        bool changed = reload;
        hold_off = 0;
        for (std::size_t i = 0; i < config_.lists.size(); ++i) {
            if (!is_url(config_.lists[i]) ||
                (!reload && (interval == 0 || file_age_seconds(list_paths_[i]) < interval))) {
                continue;
            }
            std::string error;
            const Fetch got = fetch_list(config_.lists[i], list_paths_[i], g_stop, error);
            if (got == Fetch::failed) {
                if (g_stop.load(std::memory_order_relaxed)) {
                    return;
                }
                std::fprintf(stderr, "blockhead: %s; trying again in 10 minutes\n", error.c_str());
                hold_off = 600;
            }
            changed = changed || got == Fetch::updated;
        }
        if (changed) {
            load_rules();
        }
    }
}

int Server::run() {
    for (const std::string& list : config_.lists) {
        if (is_url(list) && config_.data_dir.empty()) {
            std::fprintf(stderr, "blockhead: a list is a URL, so 'data' must name a folder to keep its copy in\n");
            return 1;
        }
        list_paths_.push_back(is_url(list) ? download_path(config_.data_dir, list) : list);
    }
    if (!config_.data_dir.empty() && ::mkdir(config_.data_dir.c_str(), 0700) != 0 && errno != EEXIST) {
        std::fprintf(stderr, "blockhead: cannot make %s: %s\n", config_.data_dir.c_str(), std::strerror(errno));
        return 1;
    }
    // Room for the upstream sockets: a shell's usual limit of 256 open files
    // is too few for many upstreams.
    if (rlimit files{}; getrlimit(RLIMIT_NOFILE, &files) == 0 && files.rlim_cur < 4096) {
        files.rlim_cur = std::min<rlim_t>(files.rlim_max, 4096);
        setrlimit(RLIMIT_NOFILE, &files);
    }
    load_rules();
    if (!open_sockets()) {
        return 1;
    }
    // For whoever wants to signal this server, such as the web page's
    // "update lists". Gone again on a clean exit.
    struct PidFile {
        explicit PidFile(const std::string& path) : path_(path) {
            if (!path_.empty()) {
                if (std::FILE* f = std::fopen(path_.c_str(), "w"); f != nullptr) {
                    std::fprintf(f, "%d\n", static_cast<int>(getpid()));
                    std::fclose(f);
                }
            }
        }
        PidFile(const PidFile&) = delete;
        PidFile& operator=(const PidFile&) = delete;
        ~PidFile() {
            if (!path_.empty()) {
                ::unlink(path_.c_str());
            }
        }
        const std::string& path_;
    };
    const PidFile pid_file(config_.pid_path);
    // Set before any thread stamps a query with it.
    clock_s_.store(static_cast<std::uint32_t>(now_ns() / 1'000'000'000ULL) + 1, std::memory_order_relaxed);
    pending_free_.reserve(k_pending_max);
    for (std::size_t i = k_pending_max; i > 0; --i) {
        pending_free_.push_back(static_cast<std::uint16_t>(i - 1));
    }
    // Every thread ignores the stop signals; this one waits for them below.
    sigset_t stop_signals;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGTERM);
    sigaddset(&stop_signals, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &stop_signals, nullptr);
    std::signal(SIGPIPE, SIG_IGN);

    // One thread answers faster than several: they would all wait on the one
    // socket, and measured at 64 clients that cost more than it gained (8
    // threads 78k answers a second, 1 thread 208k).
    const unsigned workers = config_.threads != 0 ? config_.threads : 1;
    std::vector<PerThread> counters(workers + 4);
    std::unique_ptr<QueryLog> log;
    if (!config_.log_path.empty()) {
        std::string error;
        log = QueryLog::open(config_.log_path, config_.log_megabytes, error);
        if (log == nullptr) {
            std::fprintf(stderr, "blockhead: %s\n", error.c_str());
            return 1;
        }
        for (std::size_t i = 0; i < counters.size(); ++i) {
            // The last one is shared by the TCP client threads.
            counters[i].log = log->writer(i + 1 == counters.size());
        }
        log->start(clock_s_);
    }
    {
        std::string vip_root = config_.data_dir;
        if (vip_root.ends_with("/lists")) {
            vip_root.resize(vip_root.size() - 6);
        }
        VipManager vip(config_.vip, std::move(vip_root));
        vip_ = &vip;
        std::vector<std::thread> threads;
        for (unsigned i = 0; i < workers; ++i) {
            threads.emplace_back([this, &counters, i] { udp_worker(counters[i]); });
        }
        threads.emplace_back([this, &counters, workers] { upstream_reader(counters[workers]); });
        threads.emplace_back([this, &counters, workers] { tcp_helper(counters[workers + 1]); });
        threads.emplace_back([this, &counters, workers] { tcp_listener(counters[workers + 2]); });
        if (has_dot_) {
            threads.emplace_back([this, &counters, workers] { dot_worker(counters[workers + 3]); });
        }
        if (!config_.dot_listen.empty()) {
            threads.emplace_back([this, &counters, workers] { dot_listener(counters[workers + 2]); });
        }
        threads.emplace_back([this] { list_keeper(); });
        threads.emplace_back([&vip] { vip.run(g_stop); });
        if (!config_.metrics_listen.empty()) {
            threads.emplace_back([this, &counters] { metrics_server(counters); });
        }
        std::fprintf(stderr, "blockhead: serving on %s, %u threads, %zu upstreams\n", config_.listen.c_str(), workers,
                     upstreams_.size());

        for (int caught = 0; sigwait(&stop_signals, &caught) == 0 && caught == SIGHUP;) {
            // SIGHUP: fetch and read the lists again, and reload dynamic VIP config.
            {
                const std::scoped_lock lock(lists_mutex_);
                reload_wanted_ = true;
                lists_wake_.notify_all();
            }
            vip.notify();
        }
        g_stop.store(true, std::memory_order_relaxed);
        vip.notify();
        {
            const std::scoped_lock lock(lists_mutex_);
            lists_wake_.notify_all();
        }
        {
            const std::scoped_lock lock(dot_mutex_);
            dot_ready_.notify_all();
        }
        // The workers sleep in recvfrom: one datagram each wakes them to see
        // the stop flag.
        Address self = listen_;
        if (self.storage.ss_family == AF_INET) {
            auto* in4 = reinterpret_cast<sockaddr_in*>(&self.storage);
            if (in4->sin_addr.s_addr == htonl(INADDR_ANY)) {
                in4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            }
        } else {
            auto* in6 = reinterpret_cast<sockaddr_in6*>(&self.storage);
            if (IN6_IS_ADDR_UNSPECIFIED(&in6->sin6_addr)) {
                in6->sin6_addr = in6addr_loopback;
            }
        }
        const Fd wake(::socket(self.storage.ss_family, SOCK_DGRAM, 0));
        for (unsigned i = 0; i < workers; ++i) {
            ::sendto(wake.get(), "", 1, 0, self.get(), self.len);
        }
        for (auto& t : threads) {
            t.join();
        }
    }
    vip_ = nullptr;
    // TCP clients hold a pointer to this object: wait for the last to leave.
    while (tcp_clients_.load() != 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (log != nullptr) {
        log->stop();
        if (log->dropped() != 0) {
            std::fprintf(stderr, "blockhead: %llu log entries dropped under load\n",
                         static_cast<unsigned long long>(log->dropped()));
        }
    }
    PerThread total;
    for (const PerThread& c : counters) {
        total.queries += c.queries;
        total.blocked += c.blocked;
        total.rewritten += c.rewritten;
        total.local += c.local;
        total.cache_hits += c.cache_hits;
        total.forwarded += c.forwarded;
        total.failed += c.failed;
        total.malformed += c.malformed;
    }
    std::fprintf(
        stderr,
        "blockhead: stopped. queries %llu, blocked %llu, rewritten %llu, local %llu, from cache %llu, upstream %llu, "
        "failed %llu, malformed %llu\n",
        static_cast<unsigned long long>(total.queries), static_cast<unsigned long long>(total.blocked),
        static_cast<unsigned long long>(total.rewritten), static_cast<unsigned long long>(total.local),
        static_cast<unsigned long long>(total.cache_hits), static_cast<unsigned long long>(total.forwarded),
        static_cast<unsigned long long>(total.failed), static_cast<unsigned long long>(total.malformed));
    return 0;
}

} // namespace

int serve(const Config& config) {
    Server server(config);
    return server.run();
}

} // namespace blockhead
