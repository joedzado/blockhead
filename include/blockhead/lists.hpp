#pragma once

#include <atomic>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "blockhead/rules.hpp"

namespace blockhead {

// Builds the rules from list files on disk. Files that cannot be read are
// named in `missing` and left out. The files are mapped only while this runs.
RuleSet compile_files(std::span<const std::string> paths, std::vector<std::string>* missing = nullptr);

// Hands heap memory that was freed back to the system, where the heap would
// keep it for later. For after a burst of work, not for every call.
void trim_heap();

inline bool is_url(std::string_view location) {
    return location.starts_with("https://") || location.starts_with("http://");
}

// Where the copy of a downloaded list is kept.
std::string download_path(const std::string& data_dir, const std::string& url);

enum class Fetch : std::uint8_t { unchanged, updated, failed };

// Downloads `url` to `dest` if it is newer than the copy there, by running
// curl: this program holds no TLS code of its own. The download goes to a
// temporary file and replaces `dest` only when complete. Gives up when
// `stop` becomes true.
Fetch fetch_list(const std::string& url, const std::string& dest, const std::atomic<bool>& stop, std::string& error);

// Seconds since the file was last written; a very large number if it is not there.
std::uint64_t file_age_seconds(const std::string& path);

} // namespace blockhead
