// ush builtins. Each one is a thin wrapper over Linux syscalls executed by
// lkl.o; nothing here touches the Windows file system except win2lx/lx2win.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "host.hpp"
#include "kernel.hpp"
#include "shell.hpp"
#include "shell_util.hpp"

namespace ush {
namespace {

using util::format;

constexpr const char* kBlue = "\x1b[1;34m";
constexpr const char* kCyan = "\x1b[1;36m";
constexpr const char* kGreen = "\x1b[1;32m";
constexpr const char* kYellow = "\x1b[1;33m";
constexpr const char* kRed = "\x1b[1;31m";
constexpr const char* kReset = "\x1b[0m";

// Strips leading "-abc" options (letters must be in `allowed`) from args,
// leaving args[0] and the operands. Returns false on an unknown option.
bool take_flags(Args& args, const char* allowed, std::string& flags, Io& io) {
    std::size_t i = 1;
    for (; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--") {
            ++i;
            break;
        }
        if (a.size() < 2 || a[0] != '-') break;
        if (std::isdigit(static_cast<unsigned char>(a[1]))) break;  // negative number operand
        for (std::size_t j = 1; j < a.size(); ++j) {
            if (!std::strchr(allowed, a[j])) {
                io.eprint(args[0] + ": unknown option -" + a[j] + "\n");
                return false;
            }
            flags += a[j];
        }
    }
    args.erase(args.begin() + 1, args.begin() + static_cast<long>(i));
    return true;
}

bool has(const std::string& flags, char c) { return flags.find(c) != std::string::npos; }

int fail(Io& io, const std::string& what, k::klong err) {
    io.eprint(what + ": " + k::strerror(err) + "\n");
    return 1;
}

// Concatenated contents of the operand files, or stdin when there are none.
bool gather_input(const Args& args, std::size_t first, Io& io, std::string& data) {
    if (args.size() <= first) {
        if (io.in) data = *io.in;
        return true;
    }
    for (std::size_t i = first; i < args.size(); ++i) {
        std::string part;
        k::klong r = k::read_file(args[i], part);
        if (r < 0) {
            fail(io, args[0] + ": " + args[i], r);
            return false;
        }
        data += part;
    }
    return true;
}

bool parse_int(const std::string& s, long long& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    out = std::strtoll(s.c_str(), &end, 0);
    return end && *end == '\0';
}

k::klong copy_file(const std::string& from, const std::string& to) {
    lkl::stat st{};
    k::klong r = k::stat(from.c_str(), &st);
    if (r < 0) return r;
    k::klong in = k::open(from.c_str(), lkl::kO_RDONLY | lkl::kO_CLOEXEC);
    if (in < 0) return in;
    k::klong out = k::open(to.c_str(), lkl::kO_WRONLY | lkl::kO_CREAT | lkl::kO_TRUNC | lkl::kO_CLOEXEC,
                           st.st_mode & 07777);
    if (out < 0) {
        k::close(static_cast<int>(in));
        return out;
    }
    std::unique_ptr<char[]> buf(new char[65536]);
    k::klong n;
    while ((n = k::read(static_cast<int>(in), buf.get(), 65536)) > 0) {
        for (k::klong off = 0; off < n;) {
            k::klong w = k::write(static_cast<int>(out), buf.get() + off, static_cast<std::size_t>(n - off));
            if (w < 0) {
                n = w;
                break;
            }
            off += w;
        }
        if (n < 0) break;
    }
    k::close(static_cast<int>(in));
    k::close(static_cast<int>(out));
    return n < 0 ? n : 0;
}

k::klong copy_tree(const std::string& from, const std::string& to) {
    lkl::stat st{};
    k::klong r = k::lstat(from.c_str(), &st);
    if (r < 0) return r;
    switch (st.st_mode & lkl::kS_IFMT) {
        case lkl::kS_IFDIR: {
            r = k::mkdir(to.c_str(), st.st_mode & 07777);
            if (r < 0 && r != -17) return r;
            std::vector<util::DirEntry> entries;
            if ((r = util::list_dir(from, entries)) < 0) return r;
            for (const auto& e : entries) {
                if ((r = copy_tree(util::join_path(from, e.name), util::join_path(to, e.name))) < 0)
                    return r;
            }
            return 0;
        }
        case lkl::kS_IFLNK: {
            char target[4096];
            k::klong n = k::readlink(from.c_str(), target, sizeof target - 1);
            if (n < 0) return n;
            target[n] = '\0';
            return k::symlink(target, to.c_str());
        }
        case lkl::kS_IFREG:
            return copy_file(from, to);
        default:
            return k::mknod(to.c_str(), st.st_mode, st.st_rdev);
    }
}

k::klong remove_tree(const std::string& path) {
    lkl::stat st{};
    k::klong r = k::lstat(path.c_str(), &st);
    if (r < 0) return r;
    if ((st.st_mode & lkl::kS_IFMT) != lkl::kS_IFDIR) return k::unlink(path.c_str());
    std::vector<util::DirEntry> entries;
    if ((r = util::list_dir(path, entries)) < 0) return r;
    for (const auto& e : entries)
        if ((r = remove_tree(util::join_path(path, e.name))) < 0) return r;
    return k::rmdir(path.c_str());
}

std::wstring widen(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string win_error(DWORD code) {
    char buf[256] = {};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, buf,
                   sizeof buf, nullptr);
    std::string s = buf;
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == '.')) s.pop_back();
    return s;
}

const char* type_color(unsigned mode) {
    switch (mode & lkl::kS_IFMT) {
        case lkl::kS_IFDIR: return kBlue;
        case lkl::kS_IFLNK: return kCyan;
        case lkl::kS_IFCHR:
        case lkl::kS_IFBLK: return kYellow;
        case lkl::kS_IFREG: return (mode & 0111) ? kGreen : nullptr;
        default: return nullptr;
    }
}

std::string paint(const Io& io, const char* color, const std::string& text) {
    if (!color || !io.out->tty) return text;
    return std::string(color) + text + kReset;
}

}  // namespace

int Shell::b_help(Args& a, Io& io) {
    if (a.size() > 1) {
        auto it = builtins_.find(a[1]);
        if (it == builtins_.end()) {
            io.eprint("help: no such command: " + a[1] + "\n");
            return 1;
        }
        io.print(format("usage: %s\n  %s\n", it->second.usage, it->second.help));
        return 0;
    }
    io.print(
        "ush - shell for the Linux kernel running as a library inside this Windows process.\n"
        "Every command below is implemented with Linux syscalls into the kernel.\n"
        "Syntax: 'quotes' \"$VAR\" globs * ? [..]  a | b  a && b  a || b  a ; b  < > >> 2> 2>&1\n\n");
    for (const auto& [name, b] : builtins_) io.print(format("  %-10s %s\n", name.c_str(), b.help));
    return 0;
}

int Shell::b_echo(Args& a, Io& io) {
    bool newline = true, escapes = false;
    std::size_t i = 1;
    for (; i < a.size() && (a[i] == "-n" || a[i] == "-e" || a[i] == "-ne" || a[i] == "-en"); ++i) {
        if (a[i].find('n') != std::string::npos) newline = false;
        if (a[i].find('e') != std::string::npos) escapes = true;
    }
    std::string out;
    for (std::size_t j = i; j < a.size(); ++j) {
        if (j > i) out += ' ';
        out += a[j];
    }
    if (escapes) {
        std::string e;
        for (std::size_t j = 0; j < out.size(); ++j) {
            if (out[j] != '\\' || j + 1 == out.size()) {
                e += out[j];
                continue;
            }
            switch (out[++j]) {
                case 'n': e += '\n'; break;
                case 't': e += '\t'; break;
                case 'r': e += '\r'; break;
                case 'e': e += '\x1b'; break;
                case '0': e += '\0'; break;
                case '\\': e += '\\'; break;
                default: e += '\\'; e += out[j];
            }
        }
        out = e;
    }
    if (newline) out += '\n';
    io.print(out);
    return 0;
}

int Shell::b_cat(Args& a, Io& io) {
    if (a.size() == 1) {
        if (io.in) io.print(*io.in);
        return 0;
    }
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        k::klong fd = k::open(a[i].c_str(), lkl::kO_RDONLY | lkl::kO_CLOEXEC);
        if (fd < 0) {
            status = fail(io, "cat: " + a[i], fd);
            continue;
        }
        char buf[16384];
        k::klong n;
        while ((n = k::read(static_cast<int>(fd), buf, sizeof buf)) > 0 && !g_interrupted)
            io.print(std::string_view(buf, static_cast<std::size_t>(n)));
        if (n < 0) status = fail(io, "cat: " + a[i], n);
        k::close(static_cast<int>(fd));
    }
    return status;
}

int Shell::b_ls(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "la1dh", flags, io)) return 2;
    const bool longfmt = has(flags, 'l'), all = has(flags, 'a'), one = has(flags, '1') || !io.out->tty;
    if (a.size() == 1) a.push_back(".");

    auto entry_line = [&](const std::string& dir, const std::string& name, std::string& out) {
        std::string path = dir.empty() ? name : util::join_path(dir, name);
        lkl::stat st{};
        if (k::lstat(path.c_str(), &st) < 0) {
            out += name + "\n";
            return;
        }
        std::string shown = paint(io, type_color(st.st_mode), name);
        if (!longfmt) {
            out += shown;
            return;
        }
        std::string size = ((st.st_mode & lkl::kS_IFMT) == lkl::kS_IFCHR || (st.st_mode & lkl::kS_IFMT) == lkl::kS_IFBLK)
                               ? format("%3llu, %3llu", static_cast<unsigned long long>((st.st_rdev >> 8) & 0xfff),
                                        static_cast<unsigned long long>((st.st_rdev & 0xff) | ((st.st_rdev >> 12) & ~0xffull)))
                           : has(flags, 'h') ? util::human_size(static_cast<std::uint64_t>(st.st_size))
                                             : std::to_string(st.st_size);
        out += format("%s %3u %4u %4u %9s %s %s", util::mode_string(st.st_mode).c_str(), st.st_nlink,
                      st.st_uid, st.st_gid, size.c_str(), util::format_time(st.st_mtime).substr(0, 16).c_str(),
                      shown.c_str());
        if ((st.st_mode & lkl::kS_IFMT) == lkl::kS_IFLNK) {
            char target[4096];
            k::klong n = k::readlink(path.c_str(), target, sizeof target - 1);
            if (n >= 0) out += " -> " + std::string(target, static_cast<std::size_t>(n));
        }
    };

    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        const std::string& path = a[i];
        lkl::stat st{};
        k::klong r = k::stat(path.c_str(), &st);
        if (r < 0) r = k::lstat(path.c_str(), &st);
        if (r < 0) {
            status = fail(io, "ls: " + path, r);
            continue;
        }
        std::vector<std::string> names;
        std::string dir;
        if ((st.st_mode & lkl::kS_IFMT) == lkl::kS_IFDIR && !has(flags, 'd')) {
            std::vector<util::DirEntry> entries;
            if ((r = util::list_dir(path, entries)) < 0) {
                status = fail(io, "ls: " + path, r);
                continue;
            }
            if (all) {
                names.push_back(".");
                names.push_back("..");
            }
            for (const auto& e : entries)
                if (all || e.name[0] != '.') names.push_back(e.name);
            std::sort(names.begin(), names.end());
            dir = path;
        } else {
            names.push_back(path);
        }
        if (a.size() > 2 && !dir.empty()) io.print(path + ":\n");

        std::string out;
        if (longfmt || one) {
            for (const auto& n : names) {
                entry_line(dir, n, out);
                out += "\n";
            }
        } else {
            std::size_t width = 1;
            for (const auto& n : names) width = std::max(width, n.size() + 2);
            std::size_t cols = std::max<std::size_t>(1, 80 / width);
            std::size_t rows = (names.size() + cols - 1) / cols;
            for (std::size_t row = 0; row < rows; ++row) {
                for (std::size_t c = 0; c < cols; ++c) {
                    std::size_t idx = c * rows + row;
                    if (idx >= names.size()) break;
                    std::string cell;
                    entry_line(dir, names[idx], cell);
                    out += cell;
                    if ((c + 1) * rows + row < names.size()) out += std::string(width - names[idx].size(), ' ');
                }
                out += "\n";
            }
        }
        io.print(out);
        if (a.size() > 2 && i + 1 < a.size() && !dir.empty()) io.print("\n");
    }
    return status;
}

int Shell::b_cd(Args& a, Io& io) {
    std::string dir = a.size() > 1 ? a[1] : get_var("HOME");
    if (dir == "-") dir = get_var("OLDPWD");
    char cwd[4096] = "";
    k::getcwd(cwd, sizeof cwd);
    k::klong r = k::chdir(dir.c_str());
    if (r < 0) return fail(io, "cd: " + dir, r);
    vars_["OLDPWD"] = cwd;
    if (k::getcwd(cwd, sizeof cwd) >= 0) vars_["PWD"] = cwd;
    return 0;
}

int Shell::b_pwd(Args&, Io& io) {
    char cwd[4096];
    k::klong r = k::getcwd(cwd, sizeof cwd);
    if (r < 0) return fail(io, "pwd", r);
    io.print(std::string(cwd) + "\n");
    return 0;
}

int Shell::b_mkdir(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "p", flags, io)) return 2;
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        if (has(flags, 'p')) {
            std::string path;
            std::size_t pos = 0;
            const std::string& full = a[i];
            while (pos != std::string::npos) {
                pos = full.find('/', pos + 1);
                path = full.substr(0, pos);
                if (path.empty()) continue;
                k::klong r = k::mkdir(path.c_str(), 0755);
                if (r < 0 && r != -17) {
                    status = fail(io, "mkdir: " + path, r);
                    break;
                }
            }
        } else {
            k::klong r = k::mkdir(a[i].c_str(), 0755);
            if (r < 0) status = fail(io, "mkdir: " + a[i], r);
        }
    }
    return status;
}

int Shell::b_rmdir(Args& a, Io& io) {
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        k::klong r = k::rmdir(a[i].c_str());
        if (r < 0) status = fail(io, "rmdir: " + a[i], r);
    }
    return status;
}

int Shell::b_rm(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "rRf", flags, io)) return 2;
    const bool recursive = has(flags, 'r') || has(flags, 'R'), force = has(flags, 'f');
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        k::klong r = recursive ? remove_tree(a[i]) : k::unlink(a[i].c_str());
        if (r < 0 && !(force && r == -2)) status = fail(io, "rm: " + a[i], r);
    }
    return status;
}

int Shell::b_touch(Args& a, Io& io) {
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        k::klong fd = k::open(a[i].c_str(), lkl::kO_WRONLY | lkl::kO_CREAT | lkl::kO_CLOEXEC, 0644);
        if (fd < 0) {
            status = fail(io, "touch: " + a[i], fd);
            continue;
        }
        k::close(static_cast<int>(fd));
        k::syscall(nr::utimensat, lkl::kAT_FDCWD, k::arg(a[i].c_str()), 0, 0);  // now
    }
    return status;
}

int Shell::b_cp(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "rRa", flags, io)) return 2;
    if (a.size() < 3) {
        io.eprint("usage: cp [-r] src... dst\n");
        return 2;
    }
    const bool recursive = !flags.empty();
    const std::string& dst = a.back();
    const bool into = util::is_dir(dst);
    int status = 0;
    for (std::size_t i = 1; i + 1 < a.size(); ++i) {
        std::string target = into ? util::join_path(dst, util::base_name(a[i])) : dst;
        if (util::is_dir(a[i]) && !recursive) {
            io.eprint("cp: " + a[i] + ": is a directory (use -r)\n");
            status = 1;
            continue;
        }
        k::klong r = recursive ? copy_tree(a[i], target) : copy_file(a[i], target);
        if (r < 0) status = fail(io, "cp: " + a[i], r);
    }
    return status;
}

int Shell::b_mv(Args& a, Io& io) {
    if (a.size() < 3) {
        io.eprint("usage: mv src... dst\n");
        return 2;
    }
    const std::string& dst = a.back();
    const bool into = util::is_dir(dst);
    int status = 0;
    for (std::size_t i = 1; i + 1 < a.size(); ++i) {
        std::string target = into ? util::join_path(dst, util::base_name(a[i])) : dst;
        k::klong r = k::rename(a[i].c_str(), target.c_str());
        if (r == -18) {  // EXDEV: copy then delete
            r = copy_tree(a[i], target);
            if (r >= 0) r = remove_tree(a[i]);
        }
        if (r < 0) status = fail(io, "mv: " + a[i], r);
    }
    return status;
}

int Shell::b_ln(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "sf", flags, io)) return 2;
    if (a.size() != 3) {
        io.eprint("usage: ln [-s] [-f] target name\n");
        return 2;
    }
    std::string name = util::is_dir(a[2]) ? util::join_path(a[2], util::base_name(a[1])) : a[2];
    if (has(flags, 'f')) k::unlink(name.c_str());
    k::klong r = has(flags, 's') ? k::symlink(a[1].c_str(), name.c_str()) : k::link(a[1].c_str(), name.c_str());
    return r < 0 ? fail(io, "ln: " + name, r) : 0;
}

int Shell::b_readlink(Args& a, Io& io) {
    if (a.size() != 2) {
        io.eprint("usage: readlink path\n");
        return 2;
    }
    char buf[4096];
    k::klong n = k::readlink(a[1].c_str(), buf, sizeof buf);
    if (n < 0) return fail(io, "readlink: " + a[1], n);
    io.print(std::string(buf, static_cast<std::size_t>(n)) + "\n");
    return 0;
}

int Shell::b_stat(Args& a, Io& io) {
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        lkl::stat st{};
        k::klong r = k::lstat(a[i].c_str(), &st);
        if (r < 0) {
            status = fail(io, "stat: " + a[i], r);
            continue;
        }
        const char* type = "unknown";
        switch (st.st_mode & lkl::kS_IFMT) {
            case lkl::kS_IFREG: type = "regular file"; break;
            case lkl::kS_IFDIR: type = "directory"; break;
            case lkl::kS_IFLNK: type = "symbolic link"; break;
            case lkl::kS_IFCHR: type = "character device"; break;
            case lkl::kS_IFBLK: type = "block device"; break;
            case lkl::kS_IFIFO: type = "fifo"; break;
            case lkl::kS_IFSOCK: type = "socket"; break;
        }
        io.print(format("  File: %s\n  Size: %-12lld Blocks: %-8lld IO Block: %-6d %s\n"
                        "Device: %llxh  Inode: %-10llu Links: %u\n"
                        "Access: (%04o/%s)  Uid: %u  Gid: %u\n"
                        "Modify: %s UTC\nChange: %s UTC\n",
                        a[i].c_str(), static_cast<long long>(st.st_size), static_cast<long long>(st.st_blocks),
                        st.st_blksize, type, static_cast<unsigned long long>(st.st_dev),
                        static_cast<unsigned long long>(st.st_ino), st.st_nlink, st.st_mode & 07777,
                        util::mode_string(st.st_mode).c_str(), st.st_uid, st.st_gid,
                        util::format_time(st.st_mtime).c_str(), util::format_time(st.st_ctime).c_str()));
    }
    return status;
}

int Shell::b_chmod(Args& a, Io& io) {
    long long mode;
    if (a.size() < 3 || !parse_int("0" + a[1], mode)) {
        io.eprint("usage: chmod OCTAL_MODE paths...\n");
        return 2;
    }
    int status = 0;
    for (std::size_t i = 2; i < a.size(); ++i) {
        k::klong r = k::chmod(a[i].c_str(), static_cast<unsigned>(mode));
        if (r < 0) status = fail(io, "chmod: " + a[i], r);
    }
    return status;
}

int Shell::b_chown(Args& a, Io& io) {
    long long uid = -1, gid = -1;
    if (a.size() < 3) {
        io.eprint("usage: chown UID[:GID] paths...\n");
        return 2;
    }
    std::size_t colon = a[1].find(':');
    if (!parse_int(a[1].substr(0, colon), uid) ||
        (colon != std::string::npos && !parse_int(a[1].substr(colon + 1), gid))) {
        io.eprint("chown: numeric ids only (no /etc/passwd lookup)\n");
        return 2;
    }
    int status = 0;
    for (std::size_t i = 2; i < a.size(); ++i) {
        k::klong r = k::lchown(a[i].c_str(), static_cast<unsigned>(uid), static_cast<unsigned>(gid));
        if (r < 0) status = fail(io, "chown: " + a[i], r);
    }
    return status;
}

int Shell::b_mknod(Args& a, Io& io) {
    long long major = 0, minor = 0;
    if (a.size() < 3 || (a[2] != "p" && (a.size() != 5 || !parse_int(a[3], major) || !parse_int(a[4], minor)))) {
        io.eprint("usage: mknod path c|b MAJOR MINOR | mknod path p\n");
        return 2;
    }
    unsigned type = a[2] == "c" ? lkl::kS_IFCHR : a[2] == "b" ? lkl::kS_IFBLK : lkl::kS_IFIFO;
    k::klong r = k::mknod(a[1].c_str(), type | 0644,
                          lkl::makedev(static_cast<std::uint32_t>(major), static_cast<std::uint32_t>(minor)));
    return r < 0 ? fail(io, "mknod: " + a[1], r) : 0;
}

int Shell::b_truncate(Args& a, Io& io) {
    long long size;
    if (a.size() < 4 || a[1] != "-s" || !parse_int(a[2], size)) {
        io.eprint("usage: truncate -s SIZE files...\n");
        return 2;
    }
    int status = 0;
    for (std::size_t i = 3; i < a.size(); ++i) {
        k::klong fd = k::open(a[i].c_str(), lkl::kO_WRONLY | lkl::kO_CREAT | lkl::kO_CLOEXEC, 0644);
        k::klong r = fd < 0 ? fd : k::ftruncate(static_cast<int>(fd), size);
        if (fd >= 0) k::close(static_cast<int>(fd));
        if (r < 0) status = fail(io, "truncate: " + a[i], r);
    }
    return status;
}

int Shell::b_mount(Args& a, Io& io) {
    if (a.size() == 1) {
        std::string mounts;
        k::klong r = k::read_file("/proc/mounts", mounts);
        if (r < 0) return fail(io, "mount: /proc/mounts", r);
        io.print(mounts);
        return 0;
    }
    std::string type, opts;
    Args pos;
    for (std::size_t i = 1; i < a.size(); ++i) {
        if (a[i] == "-t" && i + 1 < a.size())
            type = a[++i];
        else if (a[i] == "-o" && i + 1 < a.size())
            opts = a[++i];
        else
            pos.push_back(a[i]);
    }
    if (pos.empty() || pos.size() > 2) {
        io.eprint("usage: mount [-t type] [-o opts] [source] dir\n");
        return 2;
    }
    std::string src = pos.size() == 2 ? pos[0] : (type.empty() ? "none" : type);
    std::string dir = pos.back();
    unsigned long flags = 0;
    std::string data;
    std::size_t start = 0;
    while (start <= opts.size() && !opts.empty()) {
        std::size_t end = opts.find(',', start);
        std::string o = opts.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (o == "ro")
            flags |= lkl::kMS_RDONLY;
        else if (o == "rw") {
        } else if (o == "remount")
            flags |= lkl::kMS_REMOUNT;
        else if (o == "bind")
            flags |= lkl::kMS_BIND;
        else if (!o.empty())
            data += (data.empty() ? "" : ",") + o;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    // Pseudo file systems (proc, tmpfs, ...) are named by their source when
    // no -t is given; block devices and files are probed.
    if (type.empty() && pos.size() == 2 && src.rfind("/", 0) != 0 && !(flags & lkl::kMS_BIND)) type = src;
    k::klong r = (flags & lkl::kMS_BIND)
                     ? k::mount(src.c_str(), dir.c_str(), nullptr, flags, nullptr)
                     : k::mount_auto(src.c_str(), dir.c_str(), type, flags, data.empty() ? nullptr : data.c_str());
    return r < 0 ? fail(io, "mount: " + dir, r) : 0;
}

int Shell::b_chroot(Args& a, Io& io) {
    if (a.size() != 2) {
        io.eprint("usage: chroot dir\n");
        return 2;
    }
    k::klong r = k::chroot(a[1].c_str());
    if (r < 0) return fail(io, "chroot: " + a[1], r);
    k::chdir("/");
    return 0;
}

int Shell::b_switch_root(Args& a, Io& io) {
    if (a.size() != 2) {
        io.eprint("usage: switch_root dir\n");
        return 2;
    }
    k::klong r = k::switch_root(a[1]);
    return r < 0 ? fail(io, "switch_root: " + a[1], r) : 0;
}

int Shell::b_lsblk(Args&, Io& io) {
    std::string mounts;
    k::read_file("/proc/mounts", mounts);
    k::klong fd = k::open("/sys/block", lkl::kO_RDONLY | lkl::kO_DIRECTORY | lkl::kO_CLOEXEC);
    if (fd < 0) return fail(io, "lsblk: /sys/block", fd);
    std::vector<std::string> names;
    char buf[4096];
    k::klong n;
    while ((n = k::getdents64(static_cast<int>(fd), buf, sizeof buf)) > 0) {
        for (k::klong off = 0; off < n;) {
            auto* d = reinterpret_cast<lkl::dirent64*>(buf + off);
            std::string name = d->d_name;
            if (name != "." && name != ".." && name.rfind("loop", 0) != 0) names.push_back(name);
            off += d->d_reclen;
        }
    }
    k::close(static_cast<int>(fd));
    std::sort(names.begin(), names.end());
    auto field = [](const std::string& path) {
        std::string v;
        k::read_file(path, v);
        while (!v.empty() && (v.back() == '\n' || v.back() == ' ')) v.pop_back();
        return v;
    };
    std::string out = format("%-8s %7s %3s %6s  %s\n", "NAME", "MAJ:MIN", "RO", "SIZE", "MOUNTPOINTS");
    for (const std::string& name : names) {
        std::string base = "/sys/block/" + name + "/";
        std::uint64_t sectors = std::strtoull(field(base + "size").c_str(), nullptr, 10);
        std::string where;
        for (std::string_view line : util::split_lines(mounts)) {
            std::string l(line);
            std::size_t s1 = l.find(' '), s2 = l.find(' ', s1 + 1);
            if (s1 == std::string::npos || s2 == std::string::npos) continue;
            if (l.substr(0, s1) == "/dev/" + name) where += (where.empty() ? "" : ",") + l.substr(s1 + 1, s2 - s1 - 1);
        }
        out += format("%-8s %7s %3s %6s  %s\n", name.c_str(), field(base + "dev").c_str(),
                      field(base + "ro").c_str(), util::human_size(sectors * 512).c_str(), where.c_str());
    }
    io.print(out);
    return 0;
}

int Shell::b_umount(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "l", flags, io)) return 2;
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        k::klong r = k::umount(a[i].c_str(), has(flags, 'l') ? lkl::kMNT_DETACH : 0);
        if (r < 0) status = fail(io, "umount: " + a[i], r);
    }
    return status;
}

int Shell::b_df(Args&, Io& io) {
    std::string mounts;
    k::klong r = k::read_file("/proc/mounts", mounts);
    if (r < 0) return fail(io, "df: /proc/mounts", r);
    std::string out = format("%-12s %8s %8s %8s %4s  %s\n", "Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on");
    for (std::string_view line : util::split_lines(mounts)) {
        std::string l(line);
        std::size_t s1 = l.find(' '), s2 = l.find(' ', s1 + 1);
        if (s1 == std::string::npos || s2 == std::string::npos) continue;
        std::string dev = l.substr(0, s1), dir = l.substr(s1 + 1, s2 - s1 - 1);
        lkl::statfs sf{};
        if (k::statfs(dir.c_str(), &sf) < 0) continue;
        if (sf.f_blocks == 0) {  // ramfs-backed (LKL has no shmem) or pseudo fs: no size
            out += format("%-12s %8s %8s %8s %4s  %s\n", dev.c_str(), "-", "-", "-", "-", dir.c_str());
            continue;
        }
        std::uint64_t bs = static_cast<std::uint64_t>(sf.f_frsize ? sf.f_frsize : sf.f_bsize);
        std::uint64_t size = sf.f_blocks * bs, avail = sf.f_bavail * bs, used = (sf.f_blocks - sf.f_bfree) * bs;
        out += format("%-12s %8s %8s %8s %3llu%%  %s\n", dev.c_str(), util::human_size(size).c_str(),
                      util::human_size(used).c_str(), util::human_size(avail).c_str(),
                      static_cast<unsigned long long>(size ? used * 100 / size : 0), dir.c_str());
    }
    io.print(out);
    return 0;
}

int Shell::b_free(Args&, Io& io) {
    lkl::sysinfo si{};
    k::klong r = k::sysinfo(&si);
    if (r < 0) return fail(io, "free", r);
    auto kib = [&](std::uint64_t v) { return static_cast<unsigned long long>(v * si.mem_unit / 1024); };
    io.print(format("%-6s %12s %12s %12s %12s %12s\n", "", "total", "used", "free", "shared", "buffers"));
    io.print(format("%-6s %12llu %12llu %12llu %12llu %12llu\n", "Mem:", kib(si.totalram),
                    kib(si.totalram - si.freeram), kib(si.freeram), kib(si.sharedram), kib(si.bufferram)));
    io.print(format("%-6s %12llu %12llu %12llu\n", "Swap:", kib(si.totalswap), kib(si.totalswap - si.freeswap),
                    kib(si.freeswap)));
    io.print(format("%-6s %12llu   (Windows memory committed for kernel RAM; grows on demand)\n", "Host:",
                    static_cast<unsigned long long>(host::kernel_ram_committed() / 1024)));
    return 0;
}

int Shell::b_uptime(Args&, Io& io) {
    lkl::sysinfo si{};
    k::klong r = k::sysinfo(&si);
    if (r < 0) return fail(io, "uptime", r);
    long long up = si.uptime;
    auto load = [&](int i) { return static_cast<double>(si.loads[i]) / 65536.0; };
    io.print(format("up %lld:%02lld:%02lld, %u tasks, load average: %.2f, %.2f, %.2f\n", up / 3600, up / 60 % 60,
                    up % 60, si.procs, load(0), load(1), load(2)));
    return 0;
}

int Shell::b_uname(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "asnrvmo", flags, io)) return 2;
    lkl::utsname u{};
    k::klong r = k::uname(&u);
    if (r < 0) return fail(io, "uname", r);
    if (flags.empty()) flags = "s";
    if (has(flags, 'a')) flags = "snrvmo";
    std::string out;
    auto add = [&](char f, const char* v) {
        if (has(flags, f)) out += (out.empty() ? "" : " ") + std::string(v);
    };
    add('s', u.sysname);
    add('n', u.nodename);
    add('r', u.release);
    add('v', u.version);
    add('m', u.machine);
    add('o', "Linux-on-Windows (LKL)");
    io.print(out + "\n");
    return 0;
}

int Shell::b_hostname(Args& a, Io& io) {
    if (a.size() > 1) {
        k::klong r = k::sethostname(a[1].c_str(), a[1].size());
        return r < 0 ? fail(io, "hostname", r) : 0;
    }
    lkl::utsname u{};
    k::uname(&u);
    io.print(std::string(u.nodename) + "\n");
    return 0;
}

int Shell::b_dmesg(Args&, Io& io) {
    k::klong size = k::syslog(lkl::kSYSLOG_ACTION_SIZE_BUFFER, nullptr, 0);
    if (size <= 0) size = 1 << 17;
    std::string buf(static_cast<std::size_t>(size), '\0');
    k::klong n = k::syslog(lkl::kSYSLOG_ACTION_READ_ALL, buf.data(), static_cast<int>(size));
    if (n < 0) return fail(io, "dmesg", n);
    buf.resize(static_cast<std::size_t>(n));
    // Strip the "<level>" prefixes the raw ring buffer carries.
    std::string out;
    for (std::string_view line : util::split_lines(buf)) {
        if (line.size() > 2 && line[0] == '<') {
            std::size_t gt = line.find('>');
            if (gt != std::string_view::npos && gt < 5) line.remove_prefix(gt + 1);
        }
        out.append(line);
        out += '\n';
    }
    io.print(out);
    return 0;
}

int Shell::b_ps(Args&, Io& io) {
    std::vector<util::DirEntry> entries;
    k::klong r = util::list_dir("/proc", entries);
    if (r < 0) return fail(io, "ps: /proc", r);
    std::vector<long long> pids;
    for (const auto& e : entries) {
        long long pid;
        if (parse_int(e.name, pid)) pids.push_back(pid);
    }
    std::sort(pids.begin(), pids.end());
    std::string out = format("%6s %6s %-4s %s\n", "PID", "PPID", "STAT", "COMMAND");
    for (long long pid : pids) {
        std::string stat;
        if (k::read_file("/proc/" + std::to_string(pid) + "/stat", stat) < 0) continue;
        std::size_t lp = stat.find('('), rp = stat.rfind(')');
        if (lp == std::string::npos || rp == std::string::npos) continue;
        std::string comm = stat.substr(lp + 1, rp - lp - 1);
        char state = rp + 2 < stat.size() ? stat[rp + 2] : '?';
        long long ppid = std::atoll(stat.c_str() + rp + 4);
        // kthreadd (pid 2) and its children are kernel threads; pid 1 is this shell.
        bool kthread = pid == 2 || ppid == 2;
        out += format("%6lld %6lld %-4c %s\n", pid, ppid, state,
                      (kthread ? "[" + comm + "]" : comm).c_str());
    }
    io.print(out);
    return 0;
}

int Shell::b_kill(Args& a, Io& io) {
    int sig = lkl::kSIGTERM;
    std::size_t i = 1;
    if (i < a.size() && a[i].size() > 1 && a[i][0] == '-') {
        std::string s = a[i].substr(1);
        long long n;
        if (parse_int(s, n))
            sig = static_cast<int>(n);
        else if (s == "KILL" || s == "SIGKILL")
            sig = lkl::kSIGKILL;
        else if (s == "TERM" || s == "SIGTERM")
            sig = lkl::kSIGTERM;
        else {
            io.eprint("kill: unknown signal " + s + "\n");
            return 2;
        }
        ++i;
    }
    int status = 0;
    for (; i < a.size(); ++i) {
        long long pid;
        if (!parse_int(a[i], pid)) {
            io.eprint("kill: bad pid " + a[i] + "\n");
            status = 2;
            continue;
        }
        k::klong r = k::kill(static_cast<int>(pid), sig);
        if (r < 0) status = fail(io, "kill: " + a[i], r);
    }
    return status;
}

int Shell::b_sync(Args&, Io&) {
    k::sync();
    return 0;
}

int Shell::b_date(Args&, Io& io) {
    lkl::timespec ts{};
    k::klong r = k::clock_gettime(lkl::kCLOCK_REALTIME, &ts);
    if (r < 0) return fail(io, "date", r);
    io.print(util::format_time(ts.tv_sec) + " UTC\n");
    return 0;
}

int Shell::b_sleep(Args& a, Io& io) {
    double secs = a.size() > 1 ? std::atof(a[1].c_str()) : 0;
    if (a.size() != 2 || secs < 0) {
        io.eprint("usage: sleep SECONDS\n");
        return 2;
    }
    long long remaining_ns = static_cast<long long>(secs * 1e9);
    while (remaining_ns > 0 && !g_interrupted) {
        long long step = std::min<long long>(remaining_ns, 100000000);  // 100 ms slices for Ctrl+C
        lkl::timespec ts{step / 1000000000, step % 1000000000};
        k::nanosleep(&ts);
        remaining_ns -= step;
    }
    return g_interrupted ? 130 : 0;
}

int Shell::b_env(Args&, Io& io) {
    for (const auto& [k, v] : vars_) io.print(k + "=" + v + "\n");
    return 0;
}

int Shell::b_export(Args& a, Io& io) {
    if (a.size() == 1) return b_env(a, io);
    for (std::size_t i = 1; i < a.size(); ++i) {
        std::size_t eq = a[i].find('=');
        if (eq == std::string::npos) {
            vars_.emplace(a[i], "");
            continue;
        }
        vars_[a[i].substr(0, eq)] = a[i].substr(eq + 1);
    }
    return 0;
}

int Shell::b_unset(Args& a, Io&) {
    for (std::size_t i = 1; i < a.size(); ++i) vars_.erase(a[i]);
    return 0;
}

int Shell::b_clear(Args&, Io& io) {
    io.print("\x1b[2J\x1b[3J\x1b[H");
    return 0;
}

int Shell::b_true(Args&, Io&) { return 0; }
int Shell::b_false(Args&, Io&) { return 1; }

int Shell::b_exit(Args& a, Io&) {
    int status = a.size() > 1 ? std::atoi(a[1].c_str()) : last_status_;
    last_status_ = status;
    if (script_depth_ > 0) {
        script_return_ = true;
    } else {
        exit_requested_ = true;
        exit_status_ = status;
    }
    return status;
}

int Shell::b_poweroff(Args&, Io&) {
    exit_requested_ = true;
    exit_status_ = 0;
    return 0;
}

int Shell::b_wc(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "lwc", flags, io)) return 2;
    if (flags.empty()) flags = "lwc";
    auto count = [&flags](std::string_view d) {
        unsigned long long lines = 0, words = 0;
        bool in = false;
        for (char c : d) {
            if (c == '\n') ++lines;
            bool space = std::isspace(static_cast<unsigned char>(c)) != 0;
            if (!space && !in) ++words;
            in = !space;
        }
        std::string out;
        if (has(flags, 'l')) out += format(out.empty() ? "%7llu" : " %7llu", lines);
        if (has(flags, 'w')) out += format(out.empty() ? "%7llu" : " %7llu", words);
        if (has(flags, 'c'))
            out += format(out.empty() ? "%7llu" : " %7llu", static_cast<unsigned long long>(d.size()));
        return out;
    };
    if (a.size() == 1) {
        io.print(count(io.in ? *io.in : std::string()) + "\n");
        return 0;
    }
    int status = 0;
    std::string total;
    for (std::size_t i = 1; i < a.size(); ++i) {
        std::string d;
        k::klong r = k::read_file(a[i], d);
        if (r < 0) {
            status = fail(io, "wc: " + a[i], r);
            continue;
        }
        total += d;
        io.print(count(d) + " " + a[i] + "\n");
    }
    if (a.size() > 2) io.print(count(total) + " total\n");
    return status;
}

int Shell::b_head(Args& a, Io& io) {
    long long n = 10;
    if (a.size() > 2 && a[1] == "-n" && parse_int(a[2], n)) a.erase(a.begin() + 1, a.begin() + 3);
    std::string data;
    if (!gather_input(a, 1, io, data)) return 1;
    auto lines = util::split_lines(data);
    std::string out;
    for (std::size_t i = 0; i < lines.size() && static_cast<long long>(i) < n; ++i) {
        out.append(lines[i]);
        out += '\n';
    }
    io.print(out);
    return 0;
}

int Shell::b_tail(Args& a, Io& io) {
    long long n = 10;
    if (a.size() > 2 && a[1] == "-n" && parse_int(a[2], n)) a.erase(a.begin() + 1, a.begin() + 3);
    std::string data;
    if (!gather_input(a, 1, io, data)) return 1;
    auto lines = util::split_lines(data);
    std::size_t start = lines.size() > static_cast<std::size_t>(n) ? lines.size() - static_cast<std::size_t>(n) : 0;
    std::string out;
    for (std::size_t i = start; i < lines.size(); ++i) {
        out.append(lines[i]);
        out += '\n';
    }
    io.print(out);
    return 0;
}

int Shell::b_grep(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "ivnc", flags, io)) return 2;
    if (a.size() < 2) {
        io.eprint("usage: grep [-i] [-v] [-n] [-c] TEXT [files...]\n");
        return 2;
    }
    const bool icase = has(flags, 'i'), invert = has(flags, 'v');
    auto lower = [](std::string s) {
        for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return s;
    };
    const std::string needle = icase ? lower(a[1]) : a[1];
    std::string data;
    if (!gather_input(a, 2, io, data)) return 2;
    std::string out;
    unsigned long long matches = 0, lineno = 0;
    for (std::string_view line : util::split_lines(data)) {
        ++lineno;
        std::string hay = icase ? lower(std::string(line)) : std::string(line);
        std::size_t at = hay.find(needle);
        if ((at != std::string::npos) == invert) continue;
        ++matches;
        if (has(flags, 'c')) continue;
        if (has(flags, 'n')) out += paint(io, kGreen, std::to_string(lineno)) + ":";
        if (!invert && io.out->tty && !needle.empty()) {
            out += std::string(line.substr(0, at)) + kRed + std::string(line.substr(at, needle.size())) + kReset +
                   std::string(line.substr(at + needle.size()));
        } else {
            out.append(line);
        }
        out += '\n';
    }
    if (has(flags, 'c')) out = std::to_string(matches) + "\n";
    io.print(out);
    return matches ? 0 : 1;
}

int Shell::b_hexdump(Args& a, Io& io) {
    std::string data;
    if (!gather_input(a, 1, io, data)) return 1;
    std::string out;
    for (std::size_t off = 0; off < data.size() && !g_interrupted; off += 16) {
        out += format("%08zx: ", off);
        for (std::size_t i = 0; i < 16; ++i) {
            if (off + i < data.size())
                out += format("%02x", static_cast<unsigned char>(data[off + i]));
            else
                out += "  ";
            if (i % 2) out += ' ';
        }
        out += ' ';
        for (std::size_t i = 0; i < 16 && off + i < data.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(data[off + i]);
            out += (c >= 32 && c < 127) ? static_cast<char>(c) : '.';
        }
        out += '\n';
        if (out.size() > 65536) {
            io.print(out);
            out.clear();
        }
    }
    io.print(out);
    return 0;
}

int Shell::b_tee(Args& a, Io& io) {
    std::string flags;
    if (!take_flags(a, "a", flags, io)) return 2;
    const std::string data = io.in ? *io.in : std::string();
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        k::klong r = k::write_file(a[i], data, has(flags, 'a'));
        if (r < 0) status = fail(io, "tee: " + a[i], r);
    }
    io.print(data);
    return status;
}

int Shell::b_tree(Args& a, Io& io) {
    std::string root = a.size() > 1 ? a[1] : ".";
    unsigned dirs = 0, files = 0;
    std::string out = paint(io, kBlue, root) + "\n";
    std::function<void(const std::string&, const std::string&)> walk = [&](const std::string& dir,
                                                                           const std::string& prefix) {
        std::vector<util::DirEntry> entries;
        if (util::list_dir(dir, entries) < 0 || g_interrupted) return;
        std::sort(entries.begin(), entries.end(),
                  [](const util::DirEntry& x, const util::DirEntry& y) { return x.name < y.name; });
        for (std::size_t i = 0; i < entries.size(); ++i) {
            const bool lastone = i + 1 == entries.size();
            std::string path = util::join_path(dir, entries[i].name);
            lkl::stat st{};
            k::lstat(path.c_str(), &st);
            out += prefix + (lastone ? "\xe2\x94\x94\xe2\x94\x80\xe2\x94\x80 " : "\xe2\x94\x9c\xe2\x94\x80\xe2\x94\x80 ") +
                   paint(io, type_color(st.st_mode), entries[i].name);
            if ((st.st_mode & lkl::kS_IFMT) == lkl::kS_IFLNK) {
                char t[4096];
                k::klong n = k::readlink(path.c_str(), t, sizeof t);
                if (n >= 0) out += " -> " + std::string(t, static_cast<std::size_t>(n));
            }
            out += "\n";
            if ((st.st_mode & lkl::kS_IFMT) == lkl::kS_IFDIR) {
                ++dirs;
                walk(path, prefix + (lastone ? "    " : "\xe2\x94\x82   "));
            } else {
                ++files;
            }
        }
    };
    walk(root, "");
    out += format("\n%u directories, %u files\n", dirs, files);
    io.print(out);
    return 0;
}

int Shell::b_find(Args& a, Io& io) {
    std::string root = ".", name, type;
    for (std::size_t i = 1; i < a.size(); ++i) {
        if (a[i] == "-name" && i + 1 < a.size())
            name = a[++i];
        else if (a[i] == "-type" && i + 1 < a.size())
            type = a[++i];
        else if (i == 1)
            root = a[i];
        else {
            io.eprint("find: unknown argument " + a[i] + "\n");
            return 2;
        }
    }
    std::string out;
    std::function<void(const std::string&)> walk = [&](const std::string& path) {
        if (g_interrupted) return;
        lkl::stat st{};
        if (k::lstat(path.c_str(), &st) < 0) return;
        unsigned fmt = st.st_mode & lkl::kS_IFMT;
        bool type_ok = type.empty() || (type == "f" && fmt == lkl::kS_IFREG) || (type == "d" && fmt == lkl::kS_IFDIR) ||
                       (type == "l" && fmt == lkl::kS_IFLNK) || (type == "c" && fmt == lkl::kS_IFCHR);
        if (type_ok && (name.empty() || util::fnmatch(name, util::base_name(path)))) out += path + "\n";
        if (fmt != lkl::kS_IFDIR) return;
        std::vector<util::DirEntry> entries;
        if (util::list_dir(path, entries) < 0) return;
        std::sort(entries.begin(), entries.end(),
                  [](const util::DirEntry& x, const util::DirEntry& y) { return x.name < y.name; });
        for (const auto& e : entries) walk(util::join_path(path, e.name));
    };
    walk(root);
    io.print(out);
    return 0;
}

int Shell::b_sysctl(Args& a, Io& io) {
    auto key_to_path = [](std::string key) {
        std::replace(key.begin(), key.end(), '.', '/');
        return "/proc/sys/" + key;
    };
    auto show = [&](const std::string& key) {
        std::string v;
        k::klong r = k::read_file(key_to_path(key), v);
        if (r < 0) return fail(io, "sysctl: " + key, r);
        while (!v.empty() && v.back() == '\n') v.pop_back();
        io.print(key + " = " + v + "\n");
        return 0;
    };
    if (a.size() == 1 || a[1] == "-a") {
        std::function<void(const std::string&, const std::string&)> walk = [&](const std::string& dir,
                                                                               const std::string& prefix) {
            std::vector<util::DirEntry> entries;
            if (util::list_dir(dir, entries) < 0) return;
            std::sort(entries.begin(), entries.end(),
                      [](const util::DirEntry& x, const util::DirEntry& y) { return x.name < y.name; });
            for (const auto& e : entries) {
                std::string path = util::join_path(dir, e.name), key = prefix.empty() ? e.name : prefix + "." + e.name;
                if (util::is_dir(path))
                    walk(path, key);
                else {
                    lkl::stat st{};
                    if (k::stat(path.c_str(), &st) == 0 && (st.st_mode & 0444)) show(key);
                }
            }
        };
        walk("/proc/sys", "");
        return 0;
    }
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        std::size_t eq = a[i].find('=');
        if (eq == std::string::npos) {
            status |= show(a[i]);
            continue;
        }
        std::string key = a[i].substr(0, eq), value = a[i].substr(eq + 1) + "\n";
        k::klong fd = k::open(key_to_path(key).c_str(), lkl::kO_WRONLY | lkl::kO_CLOEXEC);
        k::klong r = fd < 0 ? fd : k::write(static_cast<int>(fd), value.data(), value.size());
        if (fd >= 0) k::close(static_cast<int>(fd));
        status |= r < 0 ? fail(io, "sysctl: " + key, r) : show(key);
    }
    return status;
}

int Shell::b_which(Args& a, Io& io) {
    int status = 0;
    for (std::size_t i = 1; i < a.size(); ++i) {
        if (builtins_.count(a[i])) {
            io.print(a[i] + ": shell builtin\n");
            continue;
        }
        std::string p = util::find_in_path(a[i], get_var("PATH"));
        if (p.empty()) {
            io.eprint(a[i] + ": not found\n");
            status = 1;
        } else {
            io.print(p + "\n");
        }
    }
    return status;
}

int Shell::b_source(Args& a, Io& io) {
    if (a.size() < 2) {
        io.eprint("usage: source FILE [args]\n");
        return 2;
    }
    Args args(a.begin() + 1, a.end());
    return run_script(a[1], args);
}

int Shell::b_sh(Args& a, Io& io) {
    if (a.size() >= 3 && a[1] == "-c") return run_line(a[2]);
    if (a.size() < 2) {
        io.eprint("usage: sh FILE [args] | sh -c CMD\n");
        return 2;
    }
    Args args(a.begin() + 1, a.end());
    return run_script(a[1], args);
}

int Shell::b_win2lx(Args& a, Io& io) {
    if (a.size() != 3) {
        io.eprint("usage: win2lx WINDOWS_FILE LINUX_PATH\n");
        return 2;
    }
    HANDLE h = CreateFileW(widen(a[1]).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        io.eprint("win2lx: " + a[1] + ": " + win_error(GetLastError()) + "\n");
        return 1;
    }
    const std::string win_base = a[1].substr(a[1].find_last_of("\\/:") + 1);
    std::string target = util::is_dir(a[2]) ? util::join_path(a[2], win_base) : a[2];
    k::klong fd = k::open(target.c_str(), lkl::kO_WRONLY | lkl::kO_CREAT | lkl::kO_TRUNC | lkl::kO_CLOEXEC, 0644);
    if (fd < 0) {
        CloseHandle(h);
        return fail(io, "win2lx: " + target, fd);
    }
    std::unique_ptr<char[]> buf(new char[1 << 20]);
    unsigned long long total = 0;
    DWORD got = 0;
    k::klong r = 0;
    while (ReadFile(h, buf.get(), 1 << 20, &got, nullptr) && got > 0) {
        for (DWORD off = 0; off < got;) {
            r = k::write(static_cast<int>(fd), buf.get() + off, got - off);
            if (r < 0) break;
            off += static_cast<DWORD>(r);
        }
        if (r < 0) break;
        total += got;
    }
    CloseHandle(h);
    k::close(static_cast<int>(fd));
    if (r < 0) return fail(io, "win2lx: " + target, r);
    io.print(format("%s -> %s (%llu bytes)\n", a[1].c_str(), target.c_str(), total));
    return 0;
}

int Shell::b_lx2win(Args& a, Io& io) {
    if (a.size() != 3) {
        io.eprint("usage: lx2win LINUX_FILE WINDOWS_PATH\n");
        return 2;
    }
    k::klong fd = k::open(a[1].c_str(), lkl::kO_RDONLY | lkl::kO_CLOEXEC);
    if (fd < 0) return fail(io, "lx2win: " + a[1], fd);
    std::wstring target = widen(a[2]);
    DWORD attr = GetFileAttributesW(target.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
        target += L"\\" + widen(util::base_name(a[1]));
    HANDLE h = CreateFileW(target.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        k::close(static_cast<int>(fd));
        io.eprint("lx2win: " + a[2] + ": " + win_error(GetLastError()) + "\n");
        return 1;
    }
    std::unique_ptr<char[]> buf(new char[1 << 20]);
    unsigned long long total = 0;
    k::klong n;
    bool ok = true;
    while ((n = k::read(static_cast<int>(fd), buf.get(), 1 << 20)) > 0) {
        DWORD written = 0;
        if (!WriteFile(h, buf.get(), static_cast<DWORD>(n), &written, nullptr) || written != n) {
            ok = false;
            break;
        }
        total += static_cast<unsigned long long>(n);
    }
    CloseHandle(h);
    k::close(static_cast<int>(fd));
    if (n < 0) return fail(io, "lx2win: " + a[1], n);
    if (!ok) {
        io.eprint("lx2win: " + a[2] + ": " + win_error(GetLastError()) + "\n");
        return 1;
    }
    io.print(format("%s -> %s (%llu bytes)\n", a[1].c_str(), a[2].c_str(), total));
    return 0;
}

int Shell::b_syscall(Args& a, Io& io) {
    if (a.size() < 2 || a.size() > 8) {
        io.eprint("usage: syscall NAME|NR [args...]   (max 6 args)\n"
                  "  args: integers (123, 0x1f, -100), strings, or @N for an N-byte zeroed buffer\n"
                  "  e.g.  syscall getpid      syscall uname @390      syscall mkdirat -100 /tmp/x 0755\n");
        return 2;
    }
    long long nr_value = -1;
    if (!parse_int(a[1], nr_value)) {
        for (const auto& s : nr::table)
            if (a[1] == s.name) nr_value = s.nr;
        if (nr_value < 0) {
            io.eprint("syscall: unknown syscall " + a[1] + "\n");
            return 2;
        }
    }
    std::vector<std::string> strings(6);
    std::vector<std::vector<unsigned char>> buffers(6);
    k::klong params[6] = {};
    for (std::size_t i = 2; i < a.size(); ++i) {
        std::size_t p = i - 2;
        long long v;
        if (a[i].size() > 1 && a[i][0] == '@' && parse_int(a[i].substr(1), v) && v > 0 && v <= (1 << 20)) {
            buffers[p].assign(static_cast<std::size_t>(v), 0);
            params[p] = reinterpret_cast<k::klong>(buffers[p].data());
        } else if (parse_int(a[i], v)) {
            params[p] = v;
        } else {
            strings[p] = a[i];
            params[p] = reinterpret_cast<k::klong>(strings[p].c_str());
        }
    }
    k::klong r = lkl_syscall(nr_value, params);
    io.print(r < 0 ? format("= %lld (%s)\n", static_cast<long long>(r), k::strerror(r))
                   : format("= %lld (0x%llx)\n", static_cast<long long>(r), static_cast<unsigned long long>(r)));
    for (std::size_t p = 0; p < 6; ++p) {
        if (buffers[p].empty()) continue;
        std::size_t shown = std::min<std::size_t>(buffers[p].size(), 512);
        std::string data(reinterpret_cast<const char*>(buffers[p].data()), shown);
        Args hd{"hexdump"};
        Io sub = io;
        std::string in = data;
        sub.in = &in;
        io.print(format("arg%zu buffer (%zu of %zu bytes):\n", p, shown, buffers[p].size()));
        b_hexdump(hd, sub);
    }
    return r < 0 ? 1 : 0;
}

}  // namespace ush
