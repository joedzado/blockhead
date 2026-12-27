#include "blockhead/lists.hpp"

#include <fcntl.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <malloc/malloc.h>
#else
#include <malloc.h>
#endif

#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <thread>
#include <utility>

#include "blockhead/cache.hpp"

extern char** environ; // NOLINT(readability-redundant-declaration)

namespace blockhead {
namespace {

constexpr long long k_max_list_bytes = 256LL * 1024 * 1024;
constexpr int k_fetch_seconds = 120;

// A file mapped read-only: its pages are the kernel's, not this process's
// heap, and go back the moment it is unmapped.
class MappedFile {
public:
    explicit MappedFile(const std::string& path) {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat st{};
        if (fd < 0 || ::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            if (fd >= 0) {
                ::close(fd);
            }
            return;
        }
        ok_ = true;
        size_ = static_cast<std::size_t>(st.st_size);
        if (size_ != 0) {
            data_ = ::mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, fd, 0);
            if (data_ == MAP_FAILED) {
                data_ = nullptr;
                size_ = 0;
                ok_ = false;
            }
        }
        ::close(fd);
    }
    MappedFile(MappedFile&& other) noexcept
        : data_(std::exchange(other.data_, nullptr)), size_(std::exchange(other.size_, 0)), ok_(other.ok_) {}
    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;
    MappedFile& operator=(MappedFile&&) = delete;
    ~MappedFile() {
        if (data_ != nullptr) {
            ::munmap(data_, size_);
        }
    }
    [[nodiscard]] bool ok() const {
        return ok_;
    }
    [[nodiscard]] std::string_view text() const {
        return {static_cast<const char*>(data_), size_};
    }

private:
    void* data_ = nullptr;
    std::size_t size_ = 0;
    bool ok_ = false;
};

} // namespace

void trim_heap() {
#if defined(__APPLE__)
    malloc_zone_pressure_relief(nullptr, 0);
#elif defined(__GLIBC__)
    malloc_trim(0);
#endif
}

RuleSet compile_files(std::span<const std::string> paths, std::vector<std::string>* missing) {
    auto rules = [&] {
        std::vector<MappedFile> files;
        std::vector<ListInput> inputs;
        files.reserve(paths.size());
        for (std::size_t i = 0; i < paths.size(); ++i) {
            files.emplace_back(paths[i]);
            if (!files.back().ok() && missing != nullptr) {
                missing->push_back(paths[i]);
            }
            // The list keeps its number even when another is missing, so the
            // query log's "list 2" always means the second one configured.
            inputs.push_back({.text = files.back().text(), .id = static_cast<std::uint8_t>(i)});
        }
        return RuleSet::compile(inputs);
    }();
    // Building the rules used several times the memory the result needs.
    trim_heap();
    return rules;
}

std::string download_path(const std::string& data_dir, const std::string& url) {
    const std::uint64_t hash = hash_bytes({reinterpret_cast<const std::uint8_t*>(url.data()), url.size()});
    std::array<char, 40> name{};
    std::snprintf(name.data(), name.size(), "/list-%016llx.txt", static_cast<unsigned long long>(hash));
    return data_dir + name.data();
}

std::uint64_t file_age_seconds(const std::string& path) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) {
        return ~std::uint64_t{0};
    }
    const std::time_t now = std::time(nullptr);
    return now > st.st_mtime ? static_cast<std::uint64_t>(now - st.st_mtime) : 0;
}

Fetch fetch_list(const std::string& url, const std::string& dest, const std::atomic<bool>& stop, std::string& error) {
    if (!is_url(url)) {
        error = "not a URL: " + url;
        return Fetch::failed;
    }
    const std::string tmp = dest + ".part";
    ::unlink(tmp.c_str());
    const std::string max_bytes = std::to_string(k_max_list_bytes);
    const std::string max_time = std::to_string(k_fetch_seconds);
    std::vector<std::string> args{"curl",    "--fail",      "--silent",   "--show-error", "--location",
                                  "--proto", "=https,http", "--max-time", max_time,       "--max-filesize",
                                  max_bytes, "--output",    tmp};
    struct stat have{};
    if (::stat(dest.c_str(), &have) == 0) {
        // Only if newer than the copy already here.
        args.insert(args.end(), {"--time-cond", dest});
    }
    args.insert(args.end(), {"--", url});
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (std::string& a : args) {
        argv.push_back(a.data());
    }
    argv.push_back(nullptr);

    // The child gets default signal handling (this process blocks the stop
    // signals) and none of our sockets: those are opened close-on-exec.
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    sigset_t none;
    sigemptyset(&none);
    posix_spawnattr_setsigmask(&attr, &none);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
    pid_t pid = 0;
    const int spawned = posix_spawnp(&pid, "curl", nullptr, &attr, argv.data(), environ);
    posix_spawnattr_destroy(&attr);
    if (spawned != 0) {
        error = std::string("cannot run curl: ") + std::strerror(spawned);
        return Fetch::failed;
    }
    int status = 0;
    for (;;) {
        const pid_t done = ::waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            break;
        }
        if (done < 0 && errno != EINTR) {
            error = "lost track of curl";
            return Fetch::failed;
        }
        if (stop.load(std::memory_order_relaxed)) {
            ::kill(pid, SIGTERM);
            ::waitpid(pid, &status, 0);
            ::unlink(tmp.c_str());
            error = "stopped";
            return Fetch::failed;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        ::unlink(tmp.c_str());
        error =
            "curl failed for " + url + " (exit " + std::to_string(WIFEXITED(status) ? WEXITSTATUS(status) : -1) + ")";
        return Fetch::failed;
    }
    struct stat got{};
    if (::stat(tmp.c_str(), &got) != 0) {
        // Nothing written: the copy here is current. Note that we looked.
        ::utimes(dest.c_str(), nullptr);
        return Fetch::unchanged;
    }
    if (got.st_size == 0 || ::rename(tmp.c_str(), dest.c_str()) != 0) {
        ::unlink(tmp.c_str());
        error = "empty or unwritable download for " + url;
        return Fetch::failed;
    }
    return Fetch::updated;
}

} // namespace blockhead
