// unkernel.exe: boots the Linux kernel (lkl.o, linked into this PE32+ image)
// inside the current Windows process, unpacks initramfs.img into its rootfs,
// and hands the console to ush running as the kernel's init process.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "host.hpp"
#include "initramfs.hpp"
#include "kernel.hpp"
#include "linux/lx_run.hpp"
#include "shell.hpp"
#include "shell_util.hpp"
#include "unet.hpp"
#include "virtio.hpp"

namespace {

struct Options {
    std::wstring initrd;
    std::string mem;  // empty: all of the host's physical RAM, committed on demand
    std::vector<std::pair<std::wstring, bool>> disks;  // path, read-only
    std::string root;                                  // e.g. /dev/vda
    std::string rootfstype;
    std::string append;
    std::vector<std::string> commands;
    bool verbose = false;
    bool quiet = false;
    bool net = true;
    std::vector<unet::Forward> forwards;
};

std::string narrow(const std::wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

void out(const std::string& s) { host::console_write(s.data(), s.size()); }

void status(bool ok, const std::string& what, double ms, const Options& o) {
    if (o.quiet) return;
    char buf[64];
    std::snprintf(buf, sizeof buf, " (%.0f ms)", ms);
    const bool tty = host::console_is_tty();
    const char* tag = ok ? (tty ? "[  \x1b[32mOK\x1b[0m  ] " : "[  OK  ] ")
                         : (tty ? "[\x1b[31mFAILED\x1b[0m] " : "[FAILED] ");
    out(std::string(tag) + what + (ms >= 0 ? buf : "") + "\n");
}

// LKL has no hardware entropy source, so the kernel's CRNG would stay
// uninitialised: getrandom(GRND_NONBLOCK) fails and /dev/urandom readers fall
// back to jitter entropy, which takes seconds per read here. Credit it with
// bytes from the Windows RNG instead.
void seed_rng() {
    struct {
        std::int32_t entropy_count;  // bits
        std::int32_t buf_size;
        std::uint8_t buf[64];
    } info{};
    if (BCryptGenRandom(nullptr, info.buf, sizeof info.buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return;
    info.entropy_count = 8 * sizeof info.buf;
    info.buf_size = sizeof info.buf;
    k::klong fd = k::open("/dev/urandom", 1 /* O_WRONLY */);
    if (fd < 0) return;
    k::syscall(nr::ioctl, fd, 0x40085203 /* RNDADDENTROPY */, k::arg(&info));
    k::close(static_cast<int>(fd));
}

void usage() {
    out("usage: unkernel [options]\n"
        "  -i, --initrd FILE    initramfs (cpio newc) to unpack into rootfs\n"
        "                       (default: initramfs.img next to unkernel.exe)\n"
        "  -m, --mem SIZE       kernel RAM size, e.g. 512M, 64G (default: host RAM).\n"
        "                       Only reserved; Windows commits pages as the kernel uses them\n"
        "  -d, --disk FILE[,ro] attach a disk image as /dev/vda, /dev/vdb, ... (repeatable)\n"
        "  -r, --root DEV       mount DEV (e.g. /dev/vda) and switch_root into it\n"
        "      --rootfstype FS  file system of --root (default: probe)\n"
        "  -a, --append ARGS    extra kernel command line\n"
        "  -c, --command CMD    run CMD in ush and power off (repeatable)\n"
        "  -p, --forward H:G    forward TCP port H on 127.0.0.1 to port G of the guest;\n"
        "                       any:H:G listens on every interface (repeatable)\n"
        "      --no-net         no network device\n"
        "  -v, --verbose        show kernel printk on the console\n"
        "  -q, --quiet          no boot status lines\n"
        "  -h, --help           this help\n");
}

bool parse_args(Options& o) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto value = [&]() -> std::wstring {
            if (i + 1 >= argc) {
                out("unkernel: " + narrow(a) + " needs a value\n");
                ExitProcess(2);
            }
            return argv[++i];
        };
        if (a == L"-i" || a == L"--initrd")
            o.initrd = value();
        else if (a == L"-m" || a == L"--mem")
            o.mem = narrow(value());
        else if (a == L"-d" || a == L"--disk") {
            std::wstring v = value();
            bool ro = v.size() > 3 && v.compare(v.size() - 3, 3, L",ro") == 0;
            if (ro) v.resize(v.size() - 3);
            o.disks.emplace_back(v, ro);
        } else if (a == L"-r" || a == L"--root")
            o.root = narrow(value());
        else if (a == L"--rootfstype")
            o.rootfstype = narrow(value());
        else if (a == L"-a" || a == L"--append")
            o.append += " " + narrow(value());
        else if (a == L"-c" || a == L"--command")
            o.commands.push_back(narrow(value()));
        else if (a == L"-p" || a == L"--forward") {
            std::string v = narrow(value());
            unet::Forward f;
            if (!unet::parse_forward(v, &f)) {
                out("unkernel: bad port forward " + v + " (want HOST:GUEST)\n");
                ExitProcess(2);
            }
            o.forwards.push_back(f);
        } else if (a == L"--no-net")
            o.net = false;
        else if (a == L"-v" || a == L"--verbose")
            o.verbose = true;
        else if (a == L"-q" || a == L"--quiet")
            o.quiet = true;
        else if (a == L"-h" || a == L"--help") {
            usage();
            return false;
        } else {
            out("unkernel: unknown argument " + narrow(a) + "\n");
            usage();
            LocalFree(argv);
            ExitProcess(2);
        }
    }
    LocalFree(argv);
    if (o.initrd.empty()) {
        wchar_t exe[MAX_PATH];
        DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring dir(exe, n);
        dir = dir.substr(0, dir.find_last_of(L"\\/") + 1);
        o.initrd = dir + L"initramfs.img";
    }
    return true;
}

bool read_windows_file(const std::wstring& path, std::string& data, std::string& err) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "cannot open (Windows error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    LARGE_INTEGER size;
    GetFileSizeEx(h, &size);
    data.resize(static_cast<std::size_t>(size.QuadPart));
    std::size_t off = 0;
    while (off < data.size()) {
        DWORD got = 0;
        DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(data.size() - off, 1u << 30));
        if (!ReadFile(h, data.data() + off, chunk, &got, nullptr) || got == 0) break;
        off += got;
    }
    CloseHandle(h);
    if (off != data.size()) {
        err = "short read";
        return false;
    }
    return true;
}

std::string human(std::uint64_t bytes) {
    const char* units = "BKMGTP";
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024 && u < 5) {
        v /= 1024;
        ++u;
    }
    char buf[32];
    std::snprintf(buf, sizeof buf, v < 10 && u ? "%.1f%c" : "%.0f%c", v, units[u]);
    return buf;
}

double ms_since(std::chrono::steady_clock::time_point t) {
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count();
}

// With no network device the kernel's ip= autoconfiguration does not run,
// and it is what brings lo up otherwise.
void loopback_up() {
    k::klong s = k::syscall(nr::socket, 2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
    if (s < 0) return;
    struct {
        char name[16];
        std::int16_t flags;
        char pad[22];
    } ifr{};
    std::memcpy(ifr.name, "lo", 3);
    if (k::syscall(nr::ioctl, s, 0x8913 /* SIOCGIFFLAGS */, k::arg(&ifr)) == 0) {
        ifr.flags |= 1 /* IFF_UP */;
        k::syscall(nr::ioctl, s, 0x8914 /* SIOCSIFFLAGS */, k::arg(&ifr));
    }
    k::close(static_cast<int>(s));
}

// Points the resolver at the NAT's DNS relay, unless the root file system
// already names a server. Ubuntu's /etc/resolv.conf may be a link into
// /run/systemd/resolve, which nothing creates here.
void setup_resolver() {
    std::string conf;
    if (k::read_file("/etc/resolv.conf", conf) > 0 && conf.find("nameserver") != std::string::npos) return;
    const std::string text = "# written by unkernel: the user-mode NAT relays DNS to the Windows host\nnameserver 10.0.2.3\n";
    char target[256];
    k::klong n = k::readlink("/etc/resolv.conf", target, sizeof target - 1);
    if (n > 0) {
        std::string t(target, static_cast<std::size_t>(n));
        if (t[0] != '/') t = "/etc/" + t;
        std::string dir = t.substr(0, t.rfind('/'));
        for (std::size_t i = 1; i <= dir.size(); ++i)
            if (i == dir.size() || dir[i] == '/') k::mkdir(dir.substr(0, i).c_str(), 0755);
        if (k::write_file(t, text) >= 0) return;
        k::unlink("/etc/resolv.conf");
    }
    k::mkdir("/etc", 0755);
    k::write_file("/etc/resolv.conf", text);
}

struct Boot {
    Options opts;
    int exit_code = 0;
};

void boot(void* p) {
    Boot& b = *static_cast<Boot*>(p);
    const Options& o = b.opts;
    using clock = std::chrono::steady_clock;

    // ---- kernel ------------------------------------------------------------
    auto t = clock::now();
    host::set_kernel_log_to_console(o.verbose);
    for (const auto& [path, ro] : o.disks) {
        std::string err;
        if (!virtio::add_disk(path, ro, &err)) {
            status(false, "Attaching " + narrow(path) + ": " + err, -1, o);
            b.exit_code = 1;
            return;
        }
    }
    if (o.net) {
        std::string err;
        if (!virtio::add_net(o.forwards, &err)) status(false, "Network: " + err, -1, o);
    }
    virtio::install(host::operations());

    std::string mem = o.mem, mem_note;
    if (mem.empty()) {
        std::uint64_t phys = host::host_physical_ram();
        if (phys < (256ull << 20)) phys = 256ull << 20;
        mem = std::to_string(phys >> 20) + "M";
        mem_note = human(phys >> 20 << 20);
    } else {
        mem_note = mem;
    }
    mem_note += " RAM on demand";
    int r = lkl_init(host::operations());
    if (r < 0) {
        status(false, "lkl_init: " + std::to_string(r), -1, o);
        b.exit_code = 1;
        return;
    }
    std::string cmdline = "mem=" + mem + (o.verbose ? " loglevel=7" : " loglevel=4") +
                          (virtio::has_net() ? unet::kernel_ip_arg() : "") + o.append;
    r = lkl_start_kernel("%s", cmdline.c_str());
    if (r < 0) {
        status(false, "Starting Linux: " + std::to_string(r), -1, o);
        b.exit_code = 1;
        return;
    }
    lkl::utsname u{};
    k::uname(&u);
    status(true, std::string("Started Linux ") + u.release + " (" + u.machine + ", " + mem_note + ")", ms_since(t), o);
    host::set_kernel_log_to_console(true);  // warnings after boot still reach the console

    // ---- initramfs ---------------------------------------------------------
    t = clock::now();
    std::string archive, err;
    std::string name = narrow(o.initrd);
    if (!read_windows_file(o.initrd, archive, err)) {
        status(false, "Loading " + name + ": " + err, -1, o);
    } else {
        initramfs::Result res = initramfs::unpack(archive);
        if (res.ok)
            status(true, "Unpacked " + name + " (" + std::to_string(res.entries) + " entries, " +
                             std::to_string(archive.size() / 1024) + " KiB)", ms_since(t), o);
        else
            status(false, "Unpacking " + name + ": " + res.error, -1, o);
    }

    // ---- pseudo file systems ----------------------------------------------
    t = clock::now();
    struct M {
        const char *src, *dir, *type, *data;
    } mounts[] = {{"proc", "/proc", "proc", nullptr},
                  {"sysfs", "/sys", "sysfs", nullptr},
                  {"devtmpfs", "/dev", "devtmpfs", nullptr},
                  {"devpts", "/dev/pts", "devpts", "mode=620,ptmxmode=666"},
                  {"tmpfs", "/tmp", "tmpfs", "mode=1777"},
                  {"tmpfs", "/run", "tmpfs", "mode=0755"}};
    std::string mounted, failed;
    for (const M& m : mounts) {
        k::mkdir(m.dir, 0755);
        k::klong mr = k::mount(m.src, m.dir, m.type, 0, m.data);
        if (mr < 0 && mr != -16)  // EBUSY: already mounted
            failed += std::string(" ") + m.dir + "(" + k::strerror(mr) + ")";
        else
            mounted += std::string(" ") + m.dir;
    }
    status(failed.empty(), "Mounted" + mounted + (failed.empty() ? "" : "; failed:" + failed), ms_since(t), o);
    seed_rng();

    // ---- disks and the real root ------------------------------------------
    for (const virtio::DiskInfo& d : virtio::disks())
        status(true, "Attached " + narrow(d.path) + " as /dev/" + d.name + " (" + human(d.bytes) +
                         (d.read_only ? ", read-only)" : ")"), -1, o);
    if (!o.root.empty()) {
        t = clock::now();
        lkl::stat st{};
        for (int i = 0; i < 100 && k::stat(o.root.c_str(), &st) < 0; ++i) {  // devtmpfs node may lag the probe
            lkl::timespec ts{0, 10000000};
            k::nanosleep(&ts);
        }
        k::mkdir("/newroot", 0755);
        std::string fstype;
        k::klong mr = k::mount_auto(o.root.c_str(), "/newroot", o.rootfstype, 0, nullptr, &fstype);
        if (mr < 0) {
            status(false, "Mounting " + o.root + ": " + k::strerror(mr) + "; staying on initramfs", -1, o);
        } else if ((mr = k::switch_root("/newroot")) < 0) {
            status(false, std::string("switch_root: ") + k::strerror(mr), -1, o);
        } else {
            status(true, "Switched root to " + o.root + " (" + fstype + ")", ms_since(t), o);
        }
    }

    if (virtio::has_net()) {
        setup_resolver();
        std::string fwd;
        for (const unet::Forward& f : o.forwards)
            fwd += (fwd.empty() ? ", " : " ") + std::string(f.any ? "*:" : "") + std::to_string(f.host_port) +
                   "->" + std::to_string(f.guest_port);
        status(true, "Network eth0 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3 (user-mode NAT" + fwd + ")", -1, o);
    } else {
        loopback_up();
    }

    std::string hostname;
    if (k::read_file("/etc/hostname", hostname) > 0) {
        while (!hostname.empty() && (hostname.back() == '\n' || hostname.back() == '\r')) hostname.pop_back();
        k::sethostname(hostname.c_str(), hostname.size());
    }
    if (k::chdir("/root") < 0) k::chdir("/");

    // ---- shell -------------------------------------------------------------
    ush::Shell shell;
    std::string motd;
    lkl::stat st{};
    if (k::stat("/etc/rcS", &st) == 0) shell.run_script("/etc/rcS", {"/etc/rcS"});
    if (o.commands.empty()) {
        if (!o.quiet && k::read_file("/etc/motd", motd) > 0) out(motd);
        if (!shell.exit_requested()) shell.repl();
        b.exit_code = shell.exit_status();
    } else {
        int last = 0;
        for (const std::string& c : o.commands) {
            last = shell.run_line(c);
            if (shell.exit_requested()) break;
        }
        b.exit_code = shell.exit_requested() ? shell.exit_status() : last;
    }

    // ---- shutdown ----------------------------------------------------------
    // LKL's halt does not unmount anything (on real Linux init does that),
    // so disk file systems are unmounted, or remounted read-only for the
    // root, here. Otherwise ext4 is left with needs_recovery set.
    k::sync();
    std::string mount_table;
    k::read_file("/proc/mounts", mount_table);
    std::vector<std::pair<std::string, std::string>> disk_mounts;
    for (std::string_view line : ush::util::split_lines(mount_table)) {
        std::size_t s1 = line.find(' '), s2 = line.find(' ', s1 + 1);
        if (s1 == std::string_view::npos || s2 == std::string_view::npos) continue;
        if (line.substr(0, 5) != "/dev/") continue;
        disk_mounts.emplace_back(std::string(line.substr(0, s1)), std::string(line.substr(s1 + 1, s2 - s1 - 1)));
    }
    for (auto it = disk_mounts.rbegin(); it != disk_mounts.rend(); ++it) {
        const std::string& dir = it->second;
        k::klong ur = dir == "/" ? -16 : k::umount(dir.c_str(), 0);
        if (ur < 0) ur = k::mount(nullptr, dir.c_str(), nullptr, lkl::kMS_REMOUNT | lkl::kMS_RDONLY, nullptr);
        if (ur < 0) status(false, "Unmounting " + it->first + " from " + dir + ": " + k::strerror(ur), -1, o);
    }
    k::sync();
    // The halt path joins kernel threads; never let a stuck one keep the
    // process alive.
    CreateThread(nullptr, 0, [](LPVOID code) -> DWORD {
        Sleep(3000);
        ExitProcess(static_cast<UINT>(reinterpret_cast<std::uintptr_t>(code)));
    }, reinterpret_cast<LPVOID>(static_cast<std::uintptr_t>(b.exit_code)), 0, nullptr);
    host::set_kernel_log_to_console(o.verbose);
    lkl_sys_halt();
    virtio::shutdown();
    status(true, "Powered off", -1, o);
}

}  // namespace

int main() {
    lx::hold_low_zone();
    host::console_init();
    Boot b;
    if (!parse_args(b.opts)) return 0;
    // Boot and run the shell on a thread whose stack is committed up front:
    // lkl.o is compiled without stack probes.
    if (!host::run_on_kernel_stack(boot, &b, 8u << 20)) {
        out("unkernel: cannot create the init thread\n");
        return 1;
    }
    return b.exit_code;
}
