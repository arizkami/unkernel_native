// Typed C++ wrappers over lkl_syscall(). Every call runs inside the Linux
// kernel on the calling Windows thread; results follow the kernel convention
// (>= 0 success, negative errno on failure).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "lkl_abi.hpp"
#include "syscall_nr.hpp"  // generated from the kernel build (build/gen)

namespace k {

using lkl::klong;

inline klong syscall(klong nr, klong a = 0, klong b = 0, klong c = 0, klong d = 0, klong e = 0,
                     klong f = 0) {
    klong params[6] = {a, b, c, d, e, f};
    return lkl_syscall(nr, params);
}

template <typename T>
inline klong arg(T* p) {
    return reinterpret_cast<klong>(p);
}
template <typename T>
inline klong arg(const T* p) {
    return reinterpret_cast<klong>(p);
}

inline klong open(const char* path, int flags, unsigned mode = 0) {
    return syscall(nr::openat, lkl::kAT_FDCWD, arg(path), flags, mode);
}
inline klong close(int fd) { return syscall(nr::close, fd); }
inline klong read(int fd, void* buf, std::size_t n) {
    return syscall(nr::read, fd, arg(buf), static_cast<klong>(n));
}
inline klong write(int fd, const void* buf, std::size_t n) {
    return syscall(nr::write, fd, arg(buf), static_cast<klong>(n));
}
inline klong lseek(int fd, klong off, int whence) { return syscall(nr::lseek, fd, off, whence); }
inline klong ftruncate(int fd, klong len) { return syscall(nr::ftruncate, fd, len); }
inline klong fsync(int fd) { return syscall(nr::fsync, fd); }
inline klong mkdir(const char* path, unsigned mode) {
    return syscall(nr::mkdirat, lkl::kAT_FDCWD, arg(path), mode);
}
inline klong unlink(const char* path) { return syscall(nr::unlinkat, lkl::kAT_FDCWD, arg(path), 0); }
inline klong rmdir(const char* path) {
    return syscall(nr::unlinkat, lkl::kAT_FDCWD, arg(path), lkl::kAT_REMOVEDIR);
}
inline klong symlink(const char* target, const char* path) {
    return syscall(nr::symlinkat, arg(target), lkl::kAT_FDCWD, arg(path));
}
inline klong link(const char* from, const char* to) {
    return syscall(nr::linkat, lkl::kAT_FDCWD, arg(from), lkl::kAT_FDCWD, arg(to), 0);
}
inline klong readlink(const char* path, char* buf, std::size_t n) {
    return syscall(nr::readlinkat, lkl::kAT_FDCWD, arg(path), arg(buf), static_cast<klong>(n));
}
inline klong rename(const char* from, const char* to) {
    return syscall(nr::renameat2, lkl::kAT_FDCWD, arg(from), lkl::kAT_FDCWD, arg(to), 0);
}
inline klong stat(const char* path, lkl::stat* st) {
    return syscall(nr::newfstatat, lkl::kAT_FDCWD, arg(path), arg(st), 0);
}
inline klong lstat(const char* path, lkl::stat* st) {
    return syscall(nr::newfstatat, lkl::kAT_FDCWD, arg(path), arg(st), lkl::kAT_SYMLINK_NOFOLLOW);
}
inline klong chmod(const char* path, unsigned mode) {
    return syscall(nr::fchmodat, lkl::kAT_FDCWD, arg(path), mode);
}
inline klong lchown(const char* path, unsigned uid, unsigned gid) {
    return syscall(nr::fchownat, lkl::kAT_FDCWD, arg(path), uid, gid, lkl::kAT_SYMLINK_NOFOLLOW);
}
inline klong mknod(const char* path, unsigned mode, std::uint64_t dev) {
    return syscall(nr::mknodat, lkl::kAT_FDCWD, arg(path), mode, static_cast<klong>(dev));
}
inline klong utimens(const char* path, const lkl::timespec ts[2]) {
    return syscall(nr::utimensat, lkl::kAT_FDCWD, arg(path), arg(ts), lkl::kAT_SYMLINK_NOFOLLOW);
}
inline klong chdir(const char* path) { return syscall(nr::chdir, arg(path)); }
inline klong chroot(const char* path) { return syscall(nr::chroot, arg(path)); }
inline klong getcwd(char* buf, std::size_t n) {
    return syscall(nr::getcwd, arg(buf), static_cast<klong>(n));
}
inline klong getdents64(int fd, void* buf, std::size_t n) {
    return syscall(nr::getdents64, fd, arg(buf), static_cast<klong>(n));
}
inline klong mount(const char* src, const char* target, const char* type, unsigned long flags,
                   const void* data) {
    return syscall(nr::mount, arg(src), arg(target), arg(type), static_cast<klong>(flags),
                   arg(data));
}
inline klong umount(const char* target, int flags) {
    return syscall(nr::umount2, arg(target), flags);
}
inline klong uname(lkl::utsname* u) { return syscall(nr::uname, arg(u)); }
inline klong sethostname(const char* name, std::size_t n) {
    return syscall(nr::sethostname, arg(name), static_cast<klong>(n));
}
inline klong sysinfo(lkl::sysinfo* si) { return syscall(nr::sysinfo, arg(si)); }
inline klong syslog(int type, char* buf, int len) {
    return syscall(nr::syslog, type, arg(buf), len);
}
inline klong clock_gettime(int clk, lkl::timespec* ts) {
    return syscall(nr::clock_gettime, clk, arg(ts));
}
inline klong clock_settime(int clk, const lkl::timespec* ts) {
    return syscall(nr::clock_settime, clk, arg(ts));
}
inline klong nanosleep(const lkl::timespec* ts) {
    return syscall(nr::nanosleep, arg(ts), 0);
}
inline klong statfs(const char* path, lkl::statfs* st) {
    return syscall(nr::statfs, arg(path), arg(st));
}
inline klong kill(int pid, int sig) { return syscall(nr::kill, pid, sig); }
inline klong getpid() { return syscall(nr::getpid); }
inline klong sync() { return syscall(nr::sync); }

// errno name and message for a negative return value.
const char* strerror(klong err);

// Whole-file helpers on top of open/read/write.
klong read_file(const std::string& path, std::string& out, std::size_t limit = 64u << 20);
klong write_file(const std::string& path, std::string_view data, bool append = false,
                 unsigned mode = 0644);

// mount(2) with type detection: when type is empty, every block file system
// listed in /proc/filesystems is tried in turn. *used gets the one that took.
klong mount_auto(const char* src, const char* target, const std::string& type, unsigned long flags,
                 const char* data, std::string* used = nullptr);

// switch_root: moves /proc /sys /dev /tmp /run under new_root, makes
// new_root the root (MS_MOVE onto / + chroot) and changes into it.
klong switch_root(const std::string& new_root);

}  // namespace k
