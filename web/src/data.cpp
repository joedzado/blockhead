#include "data.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <map>
#include <mutex>
#include <poll.h>
#include <revet/crypto.hpp>
#include <sodium.h>
#include <sstream>
#include <stdexcept>
#include <sys/socket.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
#include <utility>

#ifdef __APPLE__
#include <libproc.h>
#endif

#include "blockhead/lists.hpp"
#include "settings.hpp"

namespace data {

namespace {

// Counting a list's rules means compiling it, so the count is kept until the file changes. One entry per list.
struct Counted {
    std::int64_t written = 0;
    std::size_t rules = 0;
};

auto rule_count(const std::string& path, std::int64_t written, std::size_t keep) -> std::size_t {
    static std::mutex mutex;
    static std::map<std::string, Counted> known;
    const std::scoped_lock lock(mutex);
    if (const auto it = known.find(path); it != known.end() && it->second.written == written) {
        return it->second.rules;
    }
    if (known.size() >= keep) {
        known.clear();
    }
    const std::string paths[] = {path};
    const auto& st = blockhead::compile_files(paths).stats();
    const std::size_t rules = st.plain + st.exact + st.pattern + st.regex;
    known[path] = {.written = written, .rules = rules};
    blockhead::trim_heap();
    return rules;
}

// The process id in the pid file, if that process is a Blockhead server. A stale file can name
// some other program by now, and a signal must never reach that.
auto server_pid(const blockhead::Config& config) -> pid_t {
    if (config.pid_path.empty()) {
        return 0;
    }
    std::ifstream in(config.pid_path);
    long pid = 0;
    if (!(in >> pid) || pid <= 1) {
        return 0;
    }
    std::string name;
#ifdef __APPLE__
    char buf[64] = {};
    if (proc_name(static_cast<int>(pid), buf, sizeof(buf)) > 0) {
        name = buf;
    }
#else
    std::ifstream comm("/proc/" + std::to_string(pid) + "/comm");
    std::getline(comm, name);
#endif
    return name == "blockhead" ? static_cast<pid_t>(pid) : 0;
}

auto trim(std::string_view s) -> std::string_view {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) {
        return {};
    }
    return s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
}

auto valid_ip(std::string_view ip) -> bool {
    const std::string s(ip);
    std::uint8_t buf[16] = {};
    return inet_pton(AF_INET, s.c_str(), buf) == 1 || inet_pton(AF_INET6, s.c_str(), buf) == 1;
}

auto write_atomic(const std::string& path, const std::string& content) -> bool {
    const std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            return false;
        }
        out << content;
        out.flush();
        if (!out) {
            ::unlink(tmp.c_str());
            return false;
        }
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

auto labels_path(const blockhead::Config& config) -> std::string {
    if (config.data_dir.empty()) {
        return {};
    }
    return config.data_dir + "/clients.conf";
}

} // namespace

auto config_path() -> std::string {
    const char* env_path = std::getenv("BLOCKHEAD_CONFIG");
    return env_path != nullptr && env_path[0] != '\0' ? std::string(env_path)
                                                      : std::string(k_settings.str("app.config"));
}

auto config() -> blockhead::Config {
    blockhead::Config out;
    try {
        blockhead::load_config(out, config_path());
    } catch (const std::runtime_error&) {
        return {};
    }
    return out;
}

auto lists(const blockhead::Config& config) -> std::vector<List> {
    std::vector<List> out;
    for (const std::string& source : config.lists) {
        const std::string path = blockhead::is_url(source) ? blockhead::download_path(config.data_dir, source) : source;
        List row{.source = source};
        struct stat st{};
        if (::stat(path.c_str(), &st) == 0) {
            row.present = true;
            row.age_s = blockhead::file_age_seconds(path);
            row.rules = rule_count(path, static_cast<std::int64_t>(st.st_mtime), config.lists.size());
        }
        out.push_back(std::move(row));
    }
    return out;
}

auto running(const blockhead::Config& config) -> bool {
    return server_pid(config) != 0;
}

auto update_lists(const blockhead::Config& config) -> bool {
    const pid_t pid = server_pid(config);
    return pid != 0 && ::kill(pid, SIGHUP) == 0;
}

auto labels(const blockhead::Config& config) -> std::map<std::string, std::string> {
    std::map<std::string, std::string> out;
    const std::string path = labels_path(config);
    if (path.empty()) {
        return out;
    }
    std::ifstream in(path);
    std::string line;
    while (std::getline(in, line)) {
        const std::string_view t = trim(line);
        if (t.empty() || t.front() == '#') {
            continue;
        }
        const auto sp = t.find_first_of(" \t");
        if (sp == std::string_view::npos) {
            continue;
        }
        const std::string_view ip = t.substr(0, sp);
        const std::string_view name = trim(t.substr(sp));
        if (valid_ip(ip) && !name.empty()) {
            out[std::string(ip)] = std::string(name);
        }
    }
    return out;
}

auto label_for(const std::map<std::string, std::string>& map, std::string_view ip) -> std::string_view {
    if (const auto it = map.find(std::string(ip)); it != map.end()) {
        return it->second;
    }
    return {};
}

auto set_label(const blockhead::Config& config, std::string_view ip, std::string_view label) -> bool {
    const std::string path = labels_path(config);
    const std::string_view clean_ip = trim(ip);
    const std::string_view clean_label = trim(label);
    if (path.empty() || !valid_ip(clean_ip) || clean_label.size() > 64) {
        return false;
    }
    for (const char c : clean_label) {
        if (static_cast<unsigned char>(c) < 0x20 || c == '\n' || c == '\r') {
            return false;
        }
    }
    auto map = labels(config);
    if (clean_label.empty()) {
        map.erase(std::string(clean_ip));
    } else {
        map[std::string(clean_ip)] = std::string(clean_label);
    }
    std::ostringstream out;
    out << "# Client labels: IP NAME\n";
    for (const auto& [k, v] : map) {
        out << k << ' ' << v << '\n';
    }
    return write_atomic(path, out.str());
}

namespace {

auto read_lines(const std::string& path, std::vector<std::string>& lines) -> bool {
    std::ifstream in(path);
    if (!in) {
        return false;
    }
    std::string line;
    while (std::getline(in, line)) {
        lines.push_back(std::move(line));
    }
    return true;
}

auto write_lines(const std::string& path, const std::vector<std::string>& lines) -> bool {
    std::ostringstream out;
    for (const auto& l : lines) {
        out << l << '\n';
    }
    return write_atomic(path, out.str());
}

auto parse_list_line(std::string_view line, ListEntry& entry) -> bool {
    const std::string_view t = trim(line);
    if (t.starts_with("list ")) {
        entry.source = std::string(trim(t.substr(5)));
        entry.enabled = true;
        return !entry.source.empty();
    }
    if (t.starts_with("#disabled-list ")) {
        entry.source = std::string(trim(t.substr(15)));
        entry.enabled = false;
        return !entry.source.empty();
    }
    return false;
}

auto valid_list_source(std::string_view s) -> bool {
    if (s.empty() || s.size() > 512) {
        return false;
    }
    for (const char c : s) {
        if (static_cast<unsigned char>(c) <= 0x20 || c == '\r' || c == '\n') {
            return false;
        }
    }
    return s.starts_with("https://") || s.starts_with("http://") || s.starts_with('/');
}

} // namespace

auto list_entries() -> std::vector<ListEntry> {
    std::vector<ListEntry> out;
    std::vector<std::string> lines;
    if (!read_lines(config_path(), lines)) {
        return out;
    }
    for (const auto& l : lines) {
        ListEntry e;
        if (parse_list_line(l, e)) {
            out.push_back(std::move(e));
        }
    }
    return out;
}

auto add_list(std::string_view source) -> bool {
    const std::string_view clean = trim(source);
    if (!valid_list_source(clean)) {
        return false;
    }
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    std::size_t active = 0;
    for (const auto& l : lines) {
        ListEntry e;
        if (parse_list_line(l, e)) {
            if (e.source == clean) {
                return false;
            }
            if (e.enabled) {
                ++active;
            }
        }
    }
    if (active >= 32) {
        return false;
    }
    lines.push_back("list " + std::string(clean));
    return write_lines(path, lines);
}

auto toggle_list(std::string_view source) -> bool {
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    bool changed = false;
    for (auto& l : lines) {
        ListEntry e;
        if (parse_list_line(l, e) && e.source == source) {
            l = (e.enabled ? "#disabled-list " : "list ") + e.source;
            changed = true;
            break;
        }
    }
    return changed && write_lines(path, lines);
}

auto remove_list(std::string_view source) -> bool {
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    const auto before = lines.size();
    std::erase_if(lines, [&](const std::string& l) {
        ListEntry e;
        return parse_list_line(l, e) && e.source == source;
    });
    return lines.size() != before && write_lines(path, lines);
}

auto add_user_rule(const blockhead::Config& config, std::string_view domain, bool allow) -> bool {
    if (config.data_dir.empty()) {
        return false;
    }
    std::string clean(trim(domain));
    if (clean.empty() || clean.size() > 253) {
        return false;
    }
    for (char& c : clean) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
        if (!ok) {
            return false;
        }
    }
    while (!clean.empty() && clean.back() == '.') {
        clean.pop_back();
    }
    if (clean.empty()) {
        return false;
    }
    const std::string path = config.data_dir + "/user-rules.txt";
    std::vector<std::string> lines;
    read_lines(path, lines); // ok if missing on first write
    const std::string block_rule = "||" + clean + "^";
    const std::string allow_rule = "@@||" + clean + "^";
    std::erase_if(lines, [&](const std::string& l) {
        const std::string_view t = trim(l);
        return t == block_rule || t == allow_rule;
    });
    lines.push_back(allow ? allow_rule : block_rule);
    if (!write_lines(path, lines)) {
        return false;
    }
    add_list(path); // idempotent: ignores if already in config
    update_lists(config);
    return true;
}

auto paused_until(const blockhead::Config& config) -> std::int64_t {
    if (config.data_dir.empty()) {
        return 0;
    }
    std::ifstream in(config.data_dir + "/pause.until");
    long long until = 0;
    if (!(in >> until)) {
        return 0;
    }
    if (until == -1) {
        return -1;
    }
    return until > static_cast<long long>(std::time(nullptr)) ? static_cast<std::int64_t>(until) : 0;
}

auto set_pause(const blockhead::Config& config, std::int64_t seconds) -> bool {
    if (config.data_dir.empty()) {
        return false;
    }
    const std::int64_t until =
        seconds == 0 ? 0 : (seconds < 0 ? -1 : static_cast<std::int64_t>(std::time(nullptr)) + seconds);
    return write_atomic(config.data_dir + "/pause.until", std::to_string(until) + "\n");
}

namespace {

auto parse_rewrite_line(std::string_view line, RewriteEntry& entry) -> bool {
    const std::string_view t = trim(line);
    if (!t.starts_with("rewrite ")) {
        return false;
    }
    const std::string_view rest = trim(t.substr(8));
    const auto cut = rest.find_first_of("= \t");
    if (cut == std::string_view::npos || cut == 0) {
        return false;
    }
    entry.name = std::string(trim(rest.substr(0, cut)));
    entry.ip = std::string(trim(rest.substr(cut + 1)));
    return !entry.name.empty() && !entry.ip.empty();
}

auto valid_rewrite_name(std::string_view name) -> bool {
    if (name.empty() || name.size() > 253) {
        return false;
    }
    const std::string_view check = name.starts_with("*.") ? name.substr(2) : name;
    if (check.empty()) {
        return false;
    }
    for (const char c : check) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                        c == '.' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

} // namespace

auto rewrite_entries() -> std::vector<RewriteEntry> {
    std::vector<RewriteEntry> out;
    std::vector<std::string> lines;
    if (!read_lines(config_path(), lines)) {
        return out;
    }
    for (const auto& l : lines) {
        RewriteEntry e;
        if (parse_rewrite_line(l, e)) {
            out.push_back(std::move(e));
        }
    }
    return out;
}

auto add_rewrite(std::string_view name, std::string_view ip) -> bool {
    std::string clean_name(trim(name));
    std::string clean_rhs(trim(ip));
    if (!valid_rewrite_name(clean_name) || (!valid_ip(clean_rhs) && !valid_rewrite_name(clean_rhs))) {
        return false;
    }
    for (char& c : clean_name) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
    }
    if (!valid_ip(clean_rhs)) {
        for (char& c : clean_rhs) {
            if (c >= 'A' && c <= 'Z') {
                c = static_cast<char>(c + 32);
            }
        }
    }
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    const std::string replacement = "rewrite " + clean_name + "=" + clean_rhs;
    bool updated = false;
    for (auto& l : lines) {
        RewriteEntry e;
        if (parse_rewrite_line(l, e) && e.name == clean_name) {
            l = replacement;
            updated = true;
            break;
        }
    }
    if (!updated) {
        lines.push_back(replacement);
    }
    return write_lines(path, lines);
}

auto remove_rewrite(std::string_view name) -> bool {
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    const auto before = lines.size();
    std::erase_if(lines, [&](const std::string& l) {
        RewriteEntry e;
        return parse_rewrite_line(l, e) && e.name == name;
    });
    return lines.size() != before && write_lines(path, lines);
}

namespace {

auto valid_upstream(std::string_view s) -> bool {
    if (s.empty() || s.size() > 128) {
        return false;
    }
    if (s.starts_with("tls://")) {
        std::string_view host = s.substr(6);
        if (host.empty()) {
            return false;
        }
        if (const auto colon = host.rfind(':'); colon != std::string_view::npos && host.find(':') == colon) {
            host = host.substr(0, colon);
        }
        return !host.empty() && host.find_first_of(" \t\r\n/") == std::string_view::npos;
    }
    std::string_view host = s;
    if (s.front() == '[') {
        const auto close = s.find(']');
        if (close == std::string_view::npos) {
            return false;
        }
        host = s.substr(1, close - 1);
        const std::string_view rest = s.substr(close + 1);
        if (!rest.empty()) {
            if (!rest.starts_with(':') || rest.size() == 1) {
                return false;
            }
            for (const char c : rest.substr(1)) {
                if (c < '0' || c > '9') {
                    return false;
                }
            }
        }
    } else if (const auto colon = s.find(':');
               colon != std::string_view::npos && s.find(':', colon + 1) == std::string_view::npos) {
        host = s.substr(0, colon);
        const std::string_view port = s.substr(colon + 1);
        if (port.empty()) {
            return false;
        }
        for (const char c : port) {
            if (c < '0' || c > '9') {
                return false;
            }
        }
    }
    return valid_ip(host);
}

auto parse_upstream_line(std::string_view line, std::string& addr) -> bool {
    const std::string_view t = trim(line);
    if (!t.starts_with("upstream ")) {
        return false;
    }
    addr = std::string(trim(t.substr(9)));
    return !addr.empty();
}

} // namespace

auto upstream_entries() -> std::vector<std::string> {
    std::vector<std::string> out;
    std::vector<std::string> lines;
    if (!read_lines(config_path(), lines)) {
        return out;
    }
    for (const auto& l : lines) {
        std::string addr;
        if (parse_upstream_line(l, addr)) {
            out.push_back(std::move(addr));
        }
    }
    return out;
}

auto add_upstream(std::string_view addr) -> bool {
    const std::string_view clean = trim(addr);
    if (!valid_upstream(clean)) {
        return false;
    }
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    std::size_t count = 0;
    for (const auto& l : lines) {
        std::string existing;
        if (parse_upstream_line(l, existing)) {
            if (existing == clean) {
                return false;
            }
            ++count;
        }
    }
    if (count >= 16) {
        return false;
    }
    lines.push_back("upstream " + std::string(clean));
    return write_lines(path, lines);
}

auto remove_upstream(std::string_view addr) -> bool {
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    std::size_t count = 0;
    for (const auto& l : lines) {
        std::string existing;
        if (parse_upstream_line(l, existing)) {
            ++count;
        }
    }
    if (count <= 1) {
        return false; // never allow deleting the last upstream
    }
    const auto before = lines.size();
    std::erase_if(lines, [&](const std::string& l) {
        std::string existing;
        return parse_upstream_line(l, existing) && existing == addr;
    });
    return lines.size() != before && write_lines(path, lines);
}

namespace {

auto valid_bypass(std::string_view s) -> bool {
    if (s.empty() || s.size() > 64) {
        return false;
    }
    const auto slash = s.find('/');
    const std::string ip(trim(s.substr(0, slash)));
    std::uint8_t buf[16] = {};
    bool v6 = false;
    if (inet_pton(AF_INET, ip.c_str(), buf) == 1) {
        v6 = false;
    } else if (inet_pton(AF_INET6, ip.c_str(), buf) == 1) {
        v6 = true;
    } else {
        return false;
    }
    if (slash != std::string_view::npos) {
        const std::string_view pref = trim(s.substr(slash + 1));
        if (pref.empty()) {
            return false;
        }
        unsigned v = 0;
        for (const char c : pref) {
            if (c < '0' || c > '9') {
                return false;
            }
            v = (v * 10) + static_cast<unsigned>(c - '0');
            if (v > (v6 ? 128U : 32U)) {
                return false;
            }
        }
    }
    return true;
}

auto parse_bypass_line(std::string_view line, std::string& cidr) -> bool {
    const std::string_view t = trim(line);
    if (!t.starts_with("bypass ")) {
        return false;
    }
    cidr = std::string(trim(t.substr(7)));
    return !cidr.empty();
}

} // namespace

auto bypass_entries() -> std::vector<std::string> {
    std::vector<std::string> out;
    std::vector<std::string> lines;
    if (!read_lines(config_path(), lines)) {
        return out;
    }
    for (const auto& l : lines) {
        std::string cidr;
        if (parse_bypass_line(l, cidr)) {
            out.push_back(std::move(cidr));
        }
    }
    return out;
}

auto add_bypass(std::string_view cidr) -> bool {
    const std::string_view clean = trim(cidr);
    if (!valid_bypass(clean)) {
        return false;
    }
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    for (const auto& l : lines) {
        std::string existing;
        if (parse_bypass_line(l, existing) && existing == clean) {
            return false;
        }
    }
    lines.push_back("bypass " + std::string(clean));
    return write_lines(path, lines);
}

auto remove_bypass(std::string_view cidr) -> bool {
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    const auto before = lines.size();
    std::erase_if(lines, [&](const std::string& l) {
        std::string existing;
        return parse_bypass_line(l, existing) && existing == cidr;
    });
    return lines.size() != before && write_lines(path, lines);
}

namespace {

auto parse_forward_line(std::string_view line, ForwardEntry& entry) -> bool {
    const std::string_view t = trim(line);
    if (!t.starts_with("forward ")) {
        return false;
    }
    const std::string_view rest = trim(t.substr(8));
    const auto cut = rest.find('=');
    if (cut == std::string_view::npos || cut == 0) {
        return false;
    }
    entry.suffix = std::string(trim(rest.substr(0, cut)));
    entry.upstream = std::string(trim(rest.substr(cut + 1)));
    return !entry.suffix.empty() && !entry.upstream.empty();
}

} // namespace

auto forward_entries() -> std::vector<ForwardEntry> {
    std::vector<ForwardEntry> out;
    std::vector<std::string> lines;
    if (!read_lines(config_path(), lines)) {
        return out;
    }
    for (const auto& l : lines) {
        ForwardEntry e;
        if (parse_forward_line(l, e)) {
            out.push_back(std::move(e));
        }
    }
    return out;
}

auto add_forward(std::string_view suffix, std::string_view upstream) -> bool {
    std::string clean_suffix(trim(suffix));
    const std::string_view clean_up = trim(upstream);
    if (clean_suffix.starts_with("*.")) {
        clean_suffix.erase(0, 2);
    }
    while (!clean_suffix.empty() && clean_suffix.front() == '.') {
        clean_suffix.erase(0, 1);
    }
    while (!clean_suffix.empty() && clean_suffix.back() == '.') {
        clean_suffix.pop_back();
    }
    if (!valid_rewrite_name(clean_suffix) || !valid_upstream(clean_up)) {
        return false;
    }
    for (char& c : clean_suffix) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
    }
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    const std::string replacement = "forward " + clean_suffix + "=" + std::string(clean_up);
    bool updated = false;
    for (auto& l : lines) {
        ForwardEntry e;
        if (parse_forward_line(l, e) && e.suffix == clean_suffix) {
            l = replacement;
            updated = true;
            break;
        }
    }
    if (!updated) {
        lines.push_back(replacement);
    }
    return write_lines(path, lines);
}

auto remove_forward(std::string_view suffix) -> bool {
    const std::string path = config_path();
    std::vector<std::string> lines;
    if (!read_lines(path, lines)) {
        return false;
    }
    const auto before = lines.size();
    std::erase_if(lines, [&](const std::string& l) {
        ForwardEntry e;
        return parse_forward_line(l, e) && e.suffix == suffix;
    });
    return lines.size() != before && write_lines(path, lines);
}

namespace {

auto data_root(const blockhead::Config& config) -> std::string {
    if (config.data_dir.empty()) {
        return {};
    }
    if (config.data_dir.ends_with("/lists")) {
        return config.data_dir.substr(0, config.data_dir.size() - 6);
    }
    return config.data_dir;
}

auto peers_path(const blockhead::Config& config) -> std::string {
    const std::string root = data_root(config);
    return root.empty() ? std::string{} : root + "/peers.conf";
}

auto peers_sync_path(const blockhead::Config& config) -> std::string {
    const std::string root = data_root(config);
    return root.empty() ? std::string{} : root + "/peers-sync.tsv";
}

// Fast 250 ms real DNS UDP A query for example.com to measure live reachability & RTT.
auto probe_dns(std::string_view addr, double& rtt_ms) -> bool {
    std::string host(addr);
    int port = 53;
    if (const auto colon = host.rfind(':'); colon != std::string::npos && host.find(':') == colon) {
        port = std::atoi(host.substr(colon + 1).c_str());
        host = host.substr(0, colon);
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<std::uint16_t>(port));
    if (inet_pton(AF_INET, host.c_str(), &sa.sin_addr) != 1) {
        return false;
    }
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    static constexpr std::uint8_t k_query[] = {
        0x42, 0x68, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 'p',
        'i',  'n',  'g',  0x09, 'b',  'l',  'o',  'c',  'k',  'h',  'e',  'a',  'd',  0x08,
        'i',  'n',  't',  'e',  'r',  'n',  'a',  'l',  0x00, 0x00, 0x10, 0x00, 0x01,
    };
    const auto t0 = std::chrono::steady_clock::now();
    const ssize_t sent = ::sendto(fd, k_query, sizeof(k_query), 0, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
    bool ok = false;
    if (sent == static_cast<ssize_t>(sizeof(k_query))) {
        pollfd pfd{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&pfd, 1, 250) > 0 && (pfd.revents & POLLIN) != 0) {
            std::uint8_t buf[512];
            const ssize_t got = ::recv(fd, buf, sizeof(buf), 0);
            if (got >= 12 && buf[0] == 0x42 && buf[1] == 0x68) {
                const auto t1 = std::chrono::steady_clock::now();
                rtt_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
                ok = true;
            }
        }
    }
    ::close(fd);
    return ok;
}

} // namespace

auto upstream_stats(const blockhead::Config& config) -> std::map<std::string, UpstreamStat> {
    std::map<std::string, UpstreamStat> out;
    const std::string root = data_root(config);
    if (root.empty()) {
        return out;
    }
    std::ifstream in(root + "/upstreams.tsv");
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string addr;
        std::uint64_t sent = 0;
        std::uint64_t hedges = 0;
        std::uint64_t wins = 0;
        std::uint64_t ewma_us = 0;
        std::uint64_t avg_us = 0;
        if (std::getline(iss, addr, '\t') && (iss >> sent >> hedges >> wins >> ewma_us >> avg_us)) {
            out[addr] = {.addr = addr,
                         .sent = sent,
                         .hedges = hedges,
                         .wins = wins,
                         .rtt_ewma_ms = static_cast<double>(ewma_us) / 1000.0,
                         .rtt_avg_ms = static_cast<double>(avg_us) / 1000.0};
        }
    }
    return out;
}

auto peer_statuses(const blockhead::Config& config) -> std::vector<PeerStatus> {
    std::vector<PeerStatus> out;
    struct SyncRec {
        std::int64_t ts = 0;
        bool ok = false;
        std::string detail;
    };
    std::map<std::string, SyncRec> synced;
    if (std::ifstream sin(peers_sync_path(config)); sin) {
        std::string line;
        while (std::getline(sin, line)) {
            std::istringstream iss(line);
            std::string name;
            std::string ts;
            std::string status;
            std::string detail;
            if (std::getline(iss, name, '\t') && std::getline(iss, ts, '\t') && std::getline(iss, status, '\t')) {
                std::getline(iss, detail);
                synced[name] = {.ts = std::strtoll(ts.c_str(), nullptr, 10), .ok = status == "OK", .detail = detail};
            }
        }
    }
    std::vector<std::string> lines;
    read_lines(peers_path(config), lines);
    for (const auto& l : lines) {
        const std::string_view t = trim(l);
        if (t.empty() || t.front() == '#') {
            continue;
        }
        std::istringstream iss{std::string(t)};
        PeerStatus p;
        if (!(iss >> p.name >> p.addr)) {
            continue;
        }
        if (!(iss >> p.ssh_target)) {
            p.ssh_target = "local";
        }
        if (!(iss >> p.ssh_port)) {
            p.ssh_port = 22;
        }
        p.primary = p.ssh_target == "local" || p.ssh_target == "-";
        p.up = probe_dns(p.addr, p.rtt_ms);
        if (const auto it = synced.find(p.name); it != synced.end()) {
            p.last_sync = it->second.ts;
            p.sync_ok = it->second.ok;
            p.sync_detail = it->second.detail;
        }
        out.push_back(std::move(p));
    }
    return out;
}

auto add_peer(const blockhead::Config& config, std::string_view name, std::string_view addr,
              std::string_view ssh_target, int ssh_port) -> bool {
    const std::string path = peers_path(config);
    const std::string_view n = trim(name);
    const std::string_view a = trim(addr);
    const std::string_view s = trim(ssh_target);
    if (path.empty() || n.empty() || a.empty() || n.find_first_of(" \t\r\n") != std::string_view::npos ||
        a.find_first_of(" \t\r\n") != std::string_view::npos || s.find_first_of(" \t\r\n") != std::string_view::npos ||
        ssh_port < 1 || ssh_port > 65535) {
        return false;
    }
    std::vector<std::string> lines;
    read_lines(path, lines);
    std::erase_if(lines, [&](const std::string& l) {
        std::istringstream iss(l);
        std::string existing;
        return (iss >> existing) && existing == n;
    });
    std::ostringstream entry;
    entry << n << ' ' << a << ' ' << (s.empty() ? "-" : s) << ' ' << ssh_port;
    lines.push_back(entry.str());
    return write_lines(path, lines);
}

auto remove_peer(const blockhead::Config& config, std::string_view name) -> bool {
    const std::string path = peers_path(config);
    std::vector<std::string> lines;
    if (path.empty() || !read_lines(path, lines)) {
        return false;
    }
    const auto before = lines.size();
    std::erase_if(lines, [&](const std::string& l) {
        std::istringstream iss(l);
        std::string existing;
        return (iss >> existing) && existing == name;
    });
    return lines.size() != before && write_lines(path, lines);
}

auto sync_peers(const blockhead::Config& config) -> bool {
    (void)config;
    std::string script;
    if (const char* env = std::getenv("BLOCKHEAD_SYNC_SCRIPT"); env != nullptr && *env != '\0') {
        script = env;
    } else if (::access("../scripts/sync-peers.sh", R_OK) == 0) {
        script = "../scripts/sync-peers.sh";
    } else if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        script = std::string(home) + "/blockhead/scripts/sync-peers.sh";
    } else {
        return false;
    }
    std::vector<std::string> env_store;
    if (environ != nullptr) {
        for (char** e = environ; *e != nullptr; ++e) {
            if (std::string_view(*e).starts_with("BLOCKHEAD_CONFIG=")) {
                continue;
            }
            env_store.emplace_back(*e);
        }
    }
    env_store.push_back("BLOCKHEAD_CONFIG=" + config_path());
    std::vector<char*> envp;
    envp.reserve(env_store.size() + 1);
    for (auto& s : env_store) {
        envp.push_back(s.data());
    }
    envp.push_back(nullptr);
    char sh_arg[] = "/bin/sh";
    char* argv[] = {sh_arg, script.data(), nullptr};
    pid_t pid = -1;
    if (::posix_spawn(&pid, "/bin/sh", nullptr, nullptr, argv, envp.data()) != 0) {
        return false;
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return false;
        }
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

} // namespace data
