#include "blockhead/dot.hpp"

#include <charconv>

#ifdef BLOCKHEAD_TLS
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace blockhead {

bool DotClient::parse_url(std::string_view url, std::string& host, std::uint16_t& port) {
    if (!url.starts_with("tls://")) {
        return false;
    }
    std::string_view rest = url.substr(6);
    if (const auto slash = rest.find('/'); slash != std::string_view::npos) {
        rest = rest.substr(0, slash);
    }
    if (rest.empty()) {
        return false;
    }
    port = 853;
    if (rest.front() == '[') {
        const auto close = rest.find(']');
        if (close == std::string_view::npos) {
            return false;
        }
        host = std::string(rest.substr(1, close - 1));
        const std::string_view tail = rest.substr(close + 1);
        if (!tail.empty()) {
            if (!tail.starts_with(':')) {
                return false;
            }
            const std::string_view p = tail.substr(1);
            unsigned v = 0;
            const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
            if (err != std::errc{} || end != p.data() + p.size() || v == 0 || v > 65535) {
                return false;
            }
            port = static_cast<std::uint16_t>(v);
        }
    } else if (const auto colon = rest.find(':');
               colon != std::string_view::npos && rest.find(':', colon + 1) == std::string_view::npos) {
        host = std::string(rest.substr(0, colon));
        const std::string_view p = rest.substr(colon + 1);
        unsigned v = 0;
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
        if (err != std::errc{} || end != p.data() + p.size() || v == 0 || v > 65535) {
            return false;
        }
        port = static_cast<std::uint16_t>(v);
    } else {
        host = std::string(rest);
    }
    for (const char c : host) {
        if (static_cast<unsigned char>(c) <= 0x20 || c == '\x7f') {
            return false;
        }
    }
    return !host.empty();
}

bool DotClient::parse_doh_url(std::string_view url, std::string& host, std::uint16_t& port, std::string& path) {
    if (!url.starts_with("https://")) {
        return false;
    }
    std::string_view rest = url.substr(8);
    path = "/dns-query";
    if (const auto slash = rest.find('/'); slash != std::string_view::npos) {
        path = std::string(rest.substr(slash));
        rest = rest.substr(0, slash);
    }
    if (rest.empty()) {
        return false;
    }
    port = 443;
    if (rest.front() == '[') {
        const auto close = rest.find(']');
        if (close == std::string_view::npos) {
            return false;
        }
        host = std::string(rest.substr(1, close - 1));
        const std::string_view tail = rest.substr(close + 1);
        if (!tail.empty()) {
            if (!tail.starts_with(':')) {
                return false;
            }
            const std::string_view p = tail.substr(1);
            unsigned v = 0;
            const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
            if (err != std::errc{} || end != p.data() + p.size() || v == 0 || v > 65535) {
                return false;
            }
            port = static_cast<std::uint16_t>(v);
        }
    } else if (const auto colon = rest.find(':');
               colon != std::string_view::npos && rest.find(':', colon + 1) == std::string_view::npos) {
        host = std::string(rest.substr(0, colon));
        const std::string_view p = rest.substr(colon + 1);
        unsigned v = 0;
        const auto [end, err] = std::from_chars(p.data(), p.data() + p.size(), v);
        if (err != std::errc{} || end != p.data() + p.size() || v == 0 || v > 65535) {
            return false;
        }
        port = static_cast<std::uint16_t>(v);
    } else {
        host = std::string(rest);
    }
    for (const char c : host) {
        if (static_cast<unsigned char>(c) <= 0x20 || c == '\x7f') {
            return false;
        }
    }
    for (const char c : path) {
        if (static_cast<unsigned char>(c) <= 0x20 || c == '\x7f') {
            return false;
        }
    }
    return !host.empty();
}

#ifndef BLOCKHEAD_TLS

struct DotClient::Impl {};

bool DotClient::available() noexcept {
    return false;
}

DotClient::DotClient(std::string /*host*/, std::uint16_t /*port*/, std::string /*doh_path*/) {}
DotClient::~DotClient() = default;

std::size_t DotClient::exchange(std::span<const std::uint8_t> /*query*/, std::span<std::uint8_t> /*reply_out*/) {
    return 0;
}

#else

namespace {

constexpr int k_dot_timeout_ms = 2500;

bool wait_fd(int fd, short events, int timeout_ms) {
    pollfd pfd{.fd = fd, .events = events, .revents = 0};
    const int rc = ::poll(&pfd, 1, timeout_ms);
    return rc > 0 && (pfd.revents & (events | POLLERR | POLLHUP)) != 0;
}

bool set_nonblock(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

bool is_ip_literal(const std::string& host) {
    std::uint8_t buf[16]{};
    return ::inet_pton(AF_INET, host.c_str(), buf) == 1 || ::inet_pton(AF_INET6, host.c_str(), buf) == 1;
}

} // namespace

struct DotClient::Impl {
    std::string host;
    std::uint16_t port = 853;
    std::string doh_path;
    std::mutex mu;
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    int fd = -1;

    Impl(std::string h, std::uint16_t p, std::string dp) : host(std::move(h)), port(p), doh_path(std::move(dp)) {
        ctx = SSL_CTX_new(TLS_client_method());
        if (ctx != nullptr) {
            SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
            SSL_CTX_set_default_verify_paths(ctx);
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        }
    }

    ~Impl() {
        drop();
        if (ctx != nullptr) {
            SSL_CTX_free(ctx);
        }
    }

    void drop() {
        if (ssl != nullptr) {
            SSL_free(ssl);
            ssl = nullptr;
        }
        if (fd >= 0) {
            ::close(fd);
            fd = -1;
        }
    }

    bool connect() {
        drop();
        if (ctx == nullptr) {
            return false;
        }
        const std::string port_s = std::to_string(port);
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(host.c_str(), port_s.c_str(), &hints, &res) != 0) {
            return false;
        }
        int sock = -1;
        for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
            sock = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (sock < 0) {
                continue;
            }
            set_nonblock(sock);
            const int rc = ::connect(sock, ai->ai_addr, ai->ai_addrlen);
            if (rc == 0 || (rc < 0 && errno == EINPROGRESS && wait_fd(sock, POLLOUT, k_dot_timeout_ms))) {
                int so_err = 0;
                socklen_t len = sizeof(so_err);
                if (::getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
                    break;
                }
            }
            ::close(sock);
            sock = -1;
        }
        ::freeaddrinfo(res);
        if (sock < 0) {
            return false;
        }
        fd = sock;
        ssl = SSL_new(ctx);
        if (ssl == nullptr) {
            drop();
            return false;
        }
        const bool ip = is_ip_literal(host);
        if (!ip) {
            SSL_set_tlsext_host_name(ssl, host.c_str());
        }
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
        if (ip) {
            X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str());
        } else {
            X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size());
        }
        SSL_set_fd(ssl, fd);
        for (;;) {
            const int rc = SSL_connect(ssl);
            if (rc == 1) {
                return true;
            }
            const int err = SSL_get_error(ssl, rc);
            if (err == SSL_ERROR_WANT_READ && wait_fd(fd, POLLIN, k_dot_timeout_ms)) {
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE && wait_fd(fd, POLLOUT, k_dot_timeout_ms)) {
                continue;
            }
            drop();
            return false;
        }
    }

    bool write_all(const std::uint8_t* data, std::size_t n) {
        std::size_t off = 0;
        while (off < n) {
            const int rc = SSL_write(ssl, data + off, static_cast<int>(n - off));
            if (rc > 0) {
                off += static_cast<std::size_t>(rc);
                continue;
            }
            const int err = SSL_get_error(ssl, rc);
            if (err == SSL_ERROR_WANT_READ && wait_fd(fd, POLLIN, k_dot_timeout_ms)) {
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE && wait_fd(fd, POLLOUT, k_dot_timeout_ms)) {
                continue;
            }
            return false;
        }
        return true;
    }

    bool read_all(std::uint8_t* data, std::size_t n) {
        std::size_t off = 0;
        while (off < n) {
            const int rc = SSL_read(ssl, data + off, static_cast<int>(n - off));
            if (rc > 0) {
                off += static_cast<std::size_t>(rc);
                continue;
            }
            const int err = SSL_get_error(ssl, rc);
            if (err == SSL_ERROR_WANT_READ && wait_fd(fd, POLLIN, k_dot_timeout_ms)) {
                continue;
            }
            if (err == SSL_ERROR_WANT_WRITE && wait_fd(fd, POLLOUT, k_dot_timeout_ms)) {
                continue;
            }
            return false;
        }
        return true;
    }
};

bool DotClient::available() noexcept {
    return true;
}

DotClient::DotClient(std::string host, std::uint16_t port, std::string doh_path)
    : impl_(new Impl(std::move(host), port, std::move(doh_path))) {}
DotClient::~DotClient() {
    delete impl_;
}

std::size_t DotClient::exchange(std::span<const std::uint8_t> query, std::span<std::uint8_t> reply_out) {
    if (query.empty() || query.size() > 4096 || reply_out.size() < 12) {
        return 0;
    }
    const std::scoped_lock lock(impl_->mu);
    if (!impl_->doh_path.empty()) {
        std::string req;
        req.reserve(160 + impl_->host.size() + impl_->doh_path.size() + query.size());
        const std::string host_hdr =
            impl_->host.find(':') != std::string::npos ? ("[" + impl_->host + "]") : impl_->host;
        req += "POST " + impl_->doh_path + " HTTP/1.1\r\n";
        req += "Host: " + host_hdr + "\r\n";
        req += "Content-Type: application/dns-message\r\n";
        req += "Accept: application/dns-message\r\n";
        req += "Content-Length: " + std::to_string(query.size()) + "\r\n";
        req += "Connection: close\r\n\r\n";
        req.append(reinterpret_cast<const char*>(query.data()), query.size());
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (impl_->ssl == nullptr && !impl_->connect()) {
                return 0;
            }
            if (!impl_->write_all(reinterpret_cast<const std::uint8_t*>(req.data()), req.size())) {
                impl_->drop();
                continue;
            }
            std::string resp;
            resp.reserve(1024);
            std::uint8_t buf[2048];
            bool ok = true;
            std::size_t header_end = std::string::npos;
            std::size_t content_len = std::string::npos;
            bool chunked = false;
            auto ci_find = [](std::string_view hay, std::string_view needle) -> std::size_t {
                if (needle.size() > hay.size()) {
                    return std::string_view::npos;
                }
                for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
                    bool eq = true;
                    for (std::size_t j = 0; j < needle.size(); ++j) {
                        char a = hay[i + j];
                        char b = needle[j];
                        if (a >= 'A' && a <= 'Z') { a = static_cast<char>(a + 32); }
                        if (b >= 'A' && b <= 'Z') { b = static_cast<char>(b + 32); }
                        if (a != b) { eq = false; break; }
                    }
                    if (eq) { return i; }
                }
                return std::string_view::npos;
            };
            while (resp.size() < 16384) {
                const int rc = SSL_read(impl_->ssl, buf, sizeof(buf));
                if (rc > 0) {
                    resp.append(reinterpret_cast<const char*>(buf), static_cast<std::size_t>(rc));
                    if (header_end == std::string::npos) {
                        header_end = resp.find("\r\n\r\n");
                        if (header_end != std::string::npos) {
                            const std::string_view hdr(resp.data(), header_end);
                            if (const auto at = ci_find(hdr, "content-length:"); at != std::string_view::npos) {
                                std::size_t vpos = at + 15;
                                while (vpos < hdr.size() && (hdr[vpos] == ' ' || hdr[vpos] == '\t')) {
                                    ++vpos;
                                }
                                std::size_t val = 0;
                                const auto [end, err] =
                                    std::from_chars(hdr.data() + vpos, hdr.data() + hdr.size(), val);
                                if (err == std::errc{}) {
                                    content_len = val;
                                }
                            }
                            if (const auto te = ci_find(hdr, "transfer-encoding:"); te != std::string_view::npos) {
                                const auto eol = hdr.find("\r\n", te);
                                const std::string_view val = hdr.substr(te, eol - te);
                                chunked = ci_find(val, "chunked") != std::string_view::npos;
                            }
                        }
                    }
                    if (header_end != std::string::npos && !chunked && content_len != std::string::npos &&
                        resp.size() >= header_end + 4 + content_len) {
                        break;
                    }
                    continue;
                }
                const int err = SSL_get_error(impl_->ssl, rc);
                if (err == SSL_ERROR_WANT_READ && wait_fd(impl_->fd, POLLIN, k_dot_timeout_ms)) {
                    continue;
                }
                if (err == SSL_ERROR_WANT_WRITE && wait_fd(impl_->fd, POLLOUT, k_dot_timeout_ms)) {
                    continue;
                }
                if (err == SSL_ERROR_ZERO_RETURN) {
                    break;
                }
                ok = false;
                break;
            }
            impl_->drop();
            if (!ok || header_end == std::string::npos) {
                continue;
            }
            const auto status_eol = resp.find("\r\n");
            const std::string_view status_line(resp.data(), status_eol == std::string::npos ? header_end : status_eol);
            if (!status_line.starts_with("HTTP/1.") || status_line.find(" 200") == std::string_view::npos) {
                return 0;
            }
            const std::size_t body_off = header_end + 4;
            if (chunked) {
                std::string decoded;
                std::size_t pos = body_off;
                while (pos < resp.size()) {
                    const auto crlf = resp.find("\r\n", pos);
                    if (crlf == std::string::npos) {
                        return 0;
                    }
                    std::size_t clen = 0;
                    const auto [end, err] = std::from_chars(resp.data() + pos, resp.data() + crlf, clen, 16);
                    if (err != std::errc{}) {
                        return 0;
                    }
                    pos = crlf + 2;
                    if (clen == 0) {
                        break;
                    }
                    if (pos + clen + 2 > resp.size() || decoded.size() + clen > reply_out.size()) {
                        return 0;
                    }
                    decoded.append(resp.data() + pos, clen);
                    pos += clen + 2;
                }
                if (decoded.size() < 12 || decoded.size() > reply_out.size()) {
                    return 0;
                }
                std::memcpy(reply_out.data(), decoded.data(), decoded.size());
                return decoded.size();
            }
            const std::size_t body_len = content_len != std::string::npos ? content_len : (resp.size() - body_off);
            if (body_len < 12 || body_len > reply_out.size() || body_off + body_len > resp.size()) {
                return 0;
            }
            std::memcpy(reply_out.data(), resp.data() + body_off, body_len);
            return body_len;
        }
        return 0;
    }

    std::uint8_t frame[4098];
    frame[0] = static_cast<std::uint8_t>((query.size() >> 8) & 0xFFU);
    frame[1] = static_cast<std::uint8_t>(query.size() & 0xFFU);
    std::memcpy(frame + 2, query.data(), query.size());
    const std::size_t frame_len = query.size() + 2;

    for (int attempt = 0; attempt < 2; ++attempt) {
        if (impl_->ssl == nullptr && !impl_->connect()) {
            return 0;
        }
        std::uint8_t len_buf[2]{};
        if (!impl_->write_all(frame, frame_len) || !impl_->read_all(len_buf, 2)) {
            impl_->drop();
            continue;
        }
        const std::size_t msg_len = (static_cast<std::size_t>(len_buf[0]) << 8) | len_buf[1];
        if (msg_len < 12 || msg_len > reply_out.size()) {
            impl_->drop();
            return 0;
        }
        if (!impl_->read_all(reply_out.data(), msg_len)) {
            impl_->drop();
            continue;
        }
        return msg_len;
    }
    return 0;
}

#endif

} // namespace blockhead
