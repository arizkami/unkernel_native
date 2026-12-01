#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "kernel.hpp"

namespace ush::util {

struct DirEntry {
    std::string name;
    unsigned char type;  // DT_* from getdents64
};

// getdents64 over a directory; "." and ".." are dropped. Returns <0 errno.
k::klong list_dir(const std::string& path, std::vector<DirEntry>& out);

bool fnmatch(std::string_view pattern, std::string_view name);
// Expands a pattern whose last path component holds * ? [..]. Sorted.
std::vector<std::string> glob(const std::string& pattern);
// PATH lookup for a regular file in the kernel file system; "" if none.
std::string find_in_path(const std::string& name, const std::string& path_var);

std::string join_path(const std::string& dir, const std::string& name);
std::string base_name(const std::string& path);
std::string format(const char* fmt, ...);
std::string mode_string(unsigned mode);
std::string human_size(std::uint64_t bytes);
std::string format_time(std::int64_t unix_seconds);  // "YYYY-MM-DD HH:MM:SS"
std::vector<std::string_view> split_lines(std::string_view text);

bool is_dir(const std::string& path);
bool exists(const std::string& path);

}  // namespace ush::util
