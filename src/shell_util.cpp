#include "shell_util.hpp"

#include <algorithm>
#include <cstdarg>
#include <cstdio>

namespace ush::util {

k::klong list_dir(const std::string& path, std::vector<DirEntry>& out) {
    k::klong fd = k::open(path.c_str(), lkl::kO_RDONLY | lkl::kO_DIRECTORY | lkl::kO_CLOEXEC);
    if (fd < 0) return fd;
    alignas(8) char buf[8192];
    k::klong n;
    while ((n = k::getdents64(static_cast<int>(fd), buf, sizeof buf)) > 0) {
        for (k::klong off = 0; off < n;) {
            auto* d = reinterpret_cast<lkl::dirent64*>(buf + off);
            std::string name = d->d_name;
            if (name != "." && name != "..") out.push_back({name, d->d_type});
            off += d->d_reclen;
        }
    }
    k::close(static_cast<int>(fd));
    return n < 0 ? n : 0;
}

bool fnmatch(std::string_view p, std::string_view s) {
    std::size_t pi = 0, si = 0, star = std::string_view::npos, mark = 0;
    while (si < s.size()) {
        if (pi < p.size() && p[pi] == '[') {
            std::size_t end = p.find(']', pi + 1);
            if (end != std::string_view::npos) {
                bool neg = p[pi + 1] == '!' || p[pi + 1] == '^';
                bool hit = false;
                for (std::size_t j = pi + 1 + (neg ? 1 : 0); j < end; ++j) {
                    if (j + 2 < end && p[j + 1] == '-') {
                        if (s[si] >= p[j] && s[si] <= p[j + 2]) hit = true;
                        j += 2;
                    } else if (p[j] == s[si]) {
                        hit = true;
                    }
                }
                if (hit != neg) {
                    pi = end + 1;
                    ++si;
                    continue;
                }
            }
        } else if (pi < p.size() && (p[pi] == '?' || p[pi] == s[si])) {
            ++pi;
            ++si;
            continue;
        } else if (pi < p.size() && p[pi] == '*') {
            star = pi++;
            mark = si;
            continue;
        }
        if (star == std::string_view::npos) return false;
        pi = star + 1;
        si = ++mark;
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

std::vector<std::string> glob(const std::string& pattern) {
    std::vector<std::string> result;
    std::size_t slash = pattern.rfind('/');
    std::string dir = slash == std::string::npos ? "." : (slash == 0 ? "/" : pattern.substr(0, slash));
    std::string pat = slash == std::string::npos ? pattern : pattern.substr(slash + 1);
    if (dir.find_first_of("*?[") != std::string::npos) return result;
    std::vector<DirEntry> entries;
    if (list_dir(dir, entries) < 0) return result;
    for (const DirEntry& e : entries) {
        if (e.name[0] == '.' && (pat.empty() || pat[0] != '.')) continue;
        if (!fnmatch(pat, e.name)) continue;
        result.push_back(slash == std::string::npos ? e.name : join_path(dir, e.name));
    }
    std::sort(result.begin(), result.end());
    return result;
}

std::string find_in_path(const std::string& name, const std::string& path_var) {
    auto is_file = [](const std::string& p) {
        lkl::stat st{};
        return k::stat(p.c_str(), &st) == 0 && (st.st_mode & lkl::kS_IFMT) == lkl::kS_IFREG;
    };
    if (name.find('/') != std::string::npos) return is_file(name) ? name : "";
    std::size_t start = 0;
    while (start <= path_var.size()) {
        std::size_t end = path_var.find(':', start);
        if (end == std::string::npos) end = path_var.size();
        std::string dir = path_var.substr(start, end - start);
        if (!dir.empty()) {
            std::string candidate = join_path(dir, name);
            if (is_file(candidate)) return candidate;
        }
        start = end + 1;
    }
    return "";
}

std::string join_path(const std::string& dir, const std::string& name) {
    if (dir.empty() || dir == ".") return name;
    return dir.back() == '/' ? dir + name : dir + "/" + name;
}

std::string base_name(const std::string& path) {
    std::string p = path;
    while (p.size() > 1 && p.back() == '/') p.pop_back();
    std::size_t s = p.rfind('/');
    return s == std::string::npos ? p : p.substr(s + 1);
}

std::string format(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0) return {};
    if (static_cast<std::size_t>(n) < sizeof buf) return std::string(buf, static_cast<std::size_t>(n));
    std::string big(static_cast<std::size_t>(n) + 1, '\0');
    va_start(ap, fmt);
    std::vsnprintf(big.data(), big.size(), fmt, ap);
    va_end(ap);
    big.pop_back();
    return big;
}

std::string mode_string(unsigned mode) {
    std::string s = "?---------";
    switch (mode & lkl::kS_IFMT) {
        case lkl::kS_IFDIR: s[0] = 'd'; break;
        case lkl::kS_IFREG: s[0] = '-'; break;
        case lkl::kS_IFLNK: s[0] = 'l'; break;
        case lkl::kS_IFCHR: s[0] = 'c'; break;
        case lkl::kS_IFBLK: s[0] = 'b'; break;
        case lkl::kS_IFIFO: s[0] = 'p'; break;
        case lkl::kS_IFSOCK: s[0] = 's'; break;
    }
    const char* rwx = "rwxrwxrwx";
    for (int i = 0; i < 9; ++i)
        if (mode & (0400u >> i)) s[1 + i] = rwx[i];
    if (mode & 04000) s[3] = (mode & 0100) ? 's' : 'S';
    if (mode & 02000) s[6] = (mode & 0010) ? 's' : 'S';
    if (mode & 01000) s[9] = (mode & 0001) ? 't' : 'T';
    return s;
}

std::string human_size(std::uint64_t b) {
    const char* units[] = {"B", "K", "M", "G", "T"};
    double v = static_cast<double>(b);
    int u = 0;
    while (v >= 1024 && u < 4) {
        v /= 1024;
        ++u;
    }
    return u == 0 ? format("%lluB", static_cast<unsigned long long>(b)) : format("%.1f%s", v, units[u]);
}

std::string format_time(std::int64_t t) {
    // Howard Hinnant's civil_from_days.
    std::int64_t days = t >= 0 ? t / 86400 : (t - 86399) / 86400;
    std::int64_t secs = t - days * 86400;
    days += 719468;
    std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
    std::int64_t doe = days - era * 146097;
    std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    std::int64_t y = yoe + era * 400;
    std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    std::int64_t mp = (5 * doy + 2) / 153;
    std::int64_t d = doy - (153 * mp + 2) / 5 + 1;
    std::int64_t m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2) ++y;
    return format("%04lld-%02lld-%02lld %02lld:%02lld:%02lld", static_cast<long long>(y),
                  static_cast<long long>(m), static_cast<long long>(d),
                  static_cast<long long>(secs / 3600), static_cast<long long>(secs / 60 % 60),
                  static_cast<long long>(secs % 60));
}

std::vector<std::string_view> split_lines(std::string_view text) {
    std::vector<std::string_view> lines;
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            lines.push_back(text.substr(pos));
            break;
        }
        lines.push_back(text.substr(pos, nl - pos));
        pos = nl + 1;
    }
    return lines;
}

bool is_dir(const std::string& path) {
    lkl::stat st{};
    return k::stat(path.c_str(), &st) == 0 && (st.st_mode & lkl::kS_IFMT) == lkl::kS_IFDIR;
}

bool exists(const std::string& path) {
    lkl::stat st{};
    return k::lstat(path.c_str(), &st) == 0;
}

}  // namespace ush::util
