#include "kernel.hpp"

#include "shell_util.hpp"

namespace k {

const char* strerror(klong err) {
    switch (-err) {
        case 1: return "Operation not permitted";
        case 2: return "No such file or directory";
        case 3: return "No such process";
        case 4: return "Interrupted system call";
        case 5: return "I/O error";
        case 6: return "No such device or address";
        case 7: return "Argument list too long";
        case 8: return "Exec format error";
        case 9: return "Bad file descriptor";
        case 11: return "Resource temporarily unavailable";
        case 12: return "Out of memory";
        case 13: return "Permission denied";
        case 14: return "Bad address";
        case 15: return "Block device required";
        case 16: return "Device or resource busy";
        case 17: return "File exists";
        case 18: return "Invalid cross-device link";
        case 19: return "No such device";
        case 20: return "Not a directory";
        case 21: return "Is a directory";
        case 22: return "Invalid argument";
        case 23: return "Too many open files in system";
        case 24: return "Too many open files";
        case 25: return "Inappropriate ioctl for device";
        case 26: return "Text file busy";
        case 27: return "File too large";
        case 28: return "No space left on device";
        case 29: return "Illegal seek";
        case 30: return "Read-only file system";
        case 31: return "Too many links";
        case 32: return "Broken pipe";
        case 36: return "File name too long";
        case 38: return "Function not implemented";
        case 39: return "Directory not empty";
        case 40: return "Too many levels of symbolic links";
        case 95: return "Operation not supported";
        case 110: return "Connection timed out";
        default: return "Unknown error";
    }
}

klong read_file(const std::string& path, std::string& out, std::size_t limit) {
    klong fd = open(path.c_str(), lkl::kO_RDONLY | lkl::kO_CLOEXEC);
    if (fd < 0) return fd;
    out.clear();
    char buf[16384];
    klong r;
    while ((r = read(static_cast<int>(fd), buf, sizeof buf)) > 0) {
        out.append(buf, static_cast<std::size_t>(r));
        if (out.size() >= limit) break;
    }
    close(static_cast<int>(fd));
    return r < 0 ? r : static_cast<klong>(out.size());
}

klong write_file(const std::string& path, std::string_view data, bool append, unsigned mode) {
    int flags = lkl::kO_WRONLY | lkl::kO_CREAT | lkl::kO_CLOEXEC | (append ? lkl::kO_APPEND : lkl::kO_TRUNC);
    klong fd = open(path.c_str(), flags, mode);
    if (fd < 0) return fd;
    std::size_t off = 0;
    while (off < data.size()) {
        klong r = write(static_cast<int>(fd), data.data() + off, data.size() - off);
        if (r < 0) {
            close(static_cast<int>(fd));
            return r;
        }
        off += static_cast<std::size_t>(r);
    }
    return close(static_cast<int>(fd));
}

static klong mount_probe(const char* src, const char* target, const std::string& type, unsigned long flags,
                         const char* data, std::string* used);

klong mount_auto(const char* src, const char* target, const std::string& type, unsigned long flags,
                 const char* data, std::string* used) {
    klong r = mount_probe(src, target, type, flags, data, used);
    // Like util-linux: a read-only device gets mounted read-only.
    if ((r == -13 || r == -30) && !(flags & lkl::kMS_RDONLY))
        r = mount_probe(src, target, type, flags | lkl::kMS_RDONLY, data, used);
    return r;
}

static klong mount_probe(const char* src, const char* target, const std::string& type, unsigned long flags,
                         const char* data, std::string* used) {
    if (!type.empty()) {
        klong r = mount(src, target, type.c_str(), flags, data);
        if (r == 0 && used) *used = type;
        return r;
    }
    std::string list;
    klong r = read_file("/proc/filesystems", list);
    if (r < 0) return r;
    // ext4 registers itself as ext3 and ext2 too, ahead of "ext4"; probing
    // those first only logs feature-mismatch noise, so ext4 goes first.
    std::vector<std::string> types;
    for (std::string_view line : ush::util::split_lines(list)) {
        if (line.substr(0, 5) == "nodev") continue;
        std::size_t b = line.find_first_not_of(" \t");
        if (b == std::string_view::npos) continue;
        std::string fs(line.substr(b));
        if (fs == "ext4")
            types.insert(types.begin(), fs);
        else
            types.push_back(fs);
    }
    klong last = -19;  // ENODEV
    for (const std::string& fs : types) {
        r = mount(src, target, fs.c_str(), flags, data);
        if (r == 0) {
            if (used) *used = fs;
            return 0;
        }
        // EINVAL / ENODEV / EBADMSG etc. just mean "not this file system";
        // anything that is about the source or target is final.
        if (r == -2 || r == -6 || r == -13 || r == -15 || r == -16 || r == -20 || r == -30) return r;
        last = r;
    }
    return last;
}

klong switch_root(const std::string& new_root) {
    static const char* const kMoved[] = {"/proc", "/sys", "/dev", "/tmp", "/run"};
    for (const char* m : kMoved) {
        std::string dst = new_root + m;
        mkdir(dst.c_str(), 0755);
        klong r = mount(m, dst.c_str(), nullptr, lkl::kMS_MOVE, nullptr);
        if (r < 0 && r != -22) return r;  // EINVAL: was not a mount point
    }
    klong r = chdir(new_root.c_str());
    if (r < 0) return r;
    r = mount(".", "/", nullptr, lkl::kMS_MOVE, nullptr);
    if (r < 0) return r;
    r = chroot(".");
    if (r < 0) return r;
    return chdir("/");
}

}  // namespace k
