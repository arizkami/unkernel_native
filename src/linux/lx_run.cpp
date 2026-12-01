// Spawning a Linux program for ush and pumping its standard streams.
#include "linux/lx_run.hpp"

#include <cstring>

#include "host.hpp"
#include "linux/lx.hpp"
#include "syscall_nr.hpp"

namespace lx {
namespace {

constexpr short kPollIn = 1, kPollOut = 4, kPollErr = 8, kPollHup = 0x10;
constexpr int kO_NOCTTY = 0400, kO_NONBLOCK = 04000;
constexpr int kF_SETFL = 4;
constexpr unsigned kTIOCSPTLCK = 0x40045431, kTIOCGPTN = 0x80045430, kTIOCSWINSZ = 0x5414;

struct PollFd {
    int fd;
    short events, revents;
};

int shell_status(int st) { return (st & 0x7f) ? 128 + (st & 0x7f) : (st >> 8) & 0xff; }

i64 kopen(const char* path, int flags) { return lkl(nr::openat, abi::AT_FDCWD, reinterpret_cast<i64>(path), flags); }
void kclose(int& fd) {
    if (fd >= 0) lkl(nr::close, fd);
    fd = -1;
}

bool write_all(int fd, const char* p, std::size_t n) {
    while (n) {
        i64 r = lkl(nr::write, fd, reinterpret_cast<i64>(p), static_cast<i64>(n));
        if (r == -abi::EINTR || r == -abi::EAGAIN) continue;
        if (r <= 0) return false;
        p += r;
        n -= static_cast<std::size_t>(r);
    }
    return true;
}

void set_winsize(int master) {
    CONSOLE_SCREEN_BUFFER_INFO ci;
    if (!GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &ci)) return;
    struct {
        unsigned short row, col, xpixel, ypixel;
    } ws{static_cast<unsigned short>(ci.srWindow.Bottom - ci.srWindow.Top + 1),
         static_cast<unsigned short>(ci.srWindow.Right - ci.srWindow.Left + 1), 0, 0};
    lkl(nr::ioctl, master, kTIOCSWINSZ, reinterpret_cast<i64>(&ws));
}

bool open_pty(int* master, int* slave) {
    i64 m = kopen("/dev/ptmx", abi::O_RDWR | kO_NOCTTY | abi::O_CLOEXEC);
    if (m < 0) return false;
    int unlock = 0;
    unsigned n = 0;
    lkl(nr::ioctl, m, kTIOCSPTLCK, reinterpret_cast<i64>(&unlock));
    if (lkl(nr::ioctl, m, kTIOCGPTN, reinterpret_cast<i64>(&n)) < 0) {
        lkl(nr::close, m);
        return false;
    }
    std::string path = "/dev/pts/" + std::to_string(n);
    i64 s = kopen(path.c_str(), abi::O_RDWR | kO_NOCTTY | abi::O_CLOEXEC);
    if (s < 0) {
        lkl(nr::close, m);
        return false;
    }
    *master = static_cast<int>(m);
    *slave = static_cast<int>(s);
    return true;
}

struct InputPump {
    HANDLE stop = nullptr;
    HANDLE thread = nullptr;
    int master = -1;
};

DWORD WINAPI input_pump(void* arg) {
    auto* ip = static_cast<InputPump*>(arg);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hs[2] = {ip->stop, in};
    for (;;) {
        DWORD w = WaitForMultipleObjects(2, hs, FALSE, INFINITE);
        if (w != WAIT_OBJECT_0 + 1) break;
        INPUT_RECORD recs[64];
        DWORD n = 0;
        if (!PeekConsoleInputW(in, recs, 64, &n) || n == 0) continue;
        bool chars = false, resize = false;
        for (DWORD i = 0; i < n; ++i) {
            if (recs[i].EventType == KEY_EVENT && recs[i].Event.KeyEvent.bKeyDown &&
                recs[i].Event.KeyEvent.uChar.UnicodeChar)
                chars = true;
            else if (recs[i].EventType == WINDOW_BUFFER_SIZE_EVENT)
                resize = true;
        }
        if (resize) set_winsize(ip->master);
        if (!chars) {
            ReadConsoleInputW(in, recs, n, &n);
            continue;
        }
        char buf[512];
        DWORD got = 0;
        if (!ReadFile(in, buf, sizeof buf, &got, nullptr) || got == 0) continue;
        write_all(ip->master, buf, got);
        for (DWORD i = 0; i < got; ++i)
            if (buf[i] == 3 || buf[i] == 0x1c || buf[i] == 0x1a) ++g_sig_epoch;  // ^C ^\ ^Z: the tty signals
    }
    return 0;
}

bool console_input() {
    DWORD m;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &m) != 0 && host::console_is_tty();
}

}  // namespace

bool is_elf(std::string_view h) {
    return h.size() >= 20 && h.compare(0, 4, "\x7f" "ELF") == 0 && h[4] == 2 &&
           static_cast<unsigned char>(h[18]) == abi::EM_X86_64 && h[19] == 0;
}

int run(const RunSpec& spec, std::string* what) {
    init_runtime();
    SpawnSpec ss;
    ss.path = spec.path;
    ss.argv = spec.argv;
    ss.envp = spec.envp;

    bool console = spec.console && console_input();
    int master = -1, slave = -1, in_w = -1, out_r = -1, err_r = -1;
    std::vector<int> child_side;
    if (console && open_pty(&master, &slave)) {
        set_winsize(master);
        ss.stdio[0] = ss.stdio[1] = ss.stdio[2] = slave;
        ss.ctty = true;
        child_side.push_back(slave);
    } else {
        console = false;
        int fds[2];
        if (spec.input && lkl(nr::pipe2, reinterpret_cast<i64>(fds), abi::O_CLOEXEC) == 0) {
            ss.stdio[0] = fds[0];
            in_w = fds[1];
            lkl(nr::fcntl, in_w, kF_SETFL, kO_NONBLOCK);
        } else {
            i64 nul = kopen("/dev/null", abi::O_RDONLY | abi::O_CLOEXEC);
            ss.stdio[0] = nul >= 0 ? static_cast<int>(nul) : 0;
        }
        child_side.push_back(ss.stdio[0]);
        if (lkl(nr::pipe2, reinterpret_cast<i64>(fds), abi::O_CLOEXEC) == 0) {
            out_r = fds[0];
            ss.stdio[1] = fds[1];
            child_side.push_back(fds[1]);
        }
        ss.stdio[2] = ss.stdio[1];
        if (spec.err && lkl(nr::pipe2, reinterpret_cast<i64>(fds), abi::O_CLOEXEC) == 0) {
            err_r = fds[0];
            ss.stdio[2] = fds[1];
            child_side.push_back(fds[1]);
        }
    }

    i64 res = 0;
    Process* p = spawn(ss, &res);
    for (int& fd : child_side) kclose(fd);
    if (res < 0) {
        kclose(master);
        kclose(in_w);
        kclose(out_r);
        kclose(err_r);
        process_release(p);
        if (what) *what = spec.path;
        return static_cast<int>(res);
    }

    std::vector<char> buf(64 * 1024);
    abi::timespec tick{0, 50 * 1000000};
    if (console) {
        HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
        DWORD old_mode = 0;
        GetConsoleMode(hin, &old_mode);
        SetConsoleMode(hin, (old_mode & (ENABLE_EXTENDED_FLAGS | ENABLE_QUICK_EDIT_MODE | ENABLE_INSERT_MODE)) |
                                ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT);
        InputPump pump;
        pump.master = master;
        pump.stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        pump.thread = CreateThread(nullptr, 256 * 1024, input_pump, &pump, 0, nullptr);
        for (;;) {
            // After the exit, the tty flush worker may still be moving the last output to the
            // master side: drain until the slave hangs up, a read fails, or a tick passes quietly.
            bool exited = WaitForSingleObject(p->exited_event, 0) == WAIT_OBJECT_0;
            PollFd pf{master, kPollIn, 0};
            i64 r = lkl(nr::ppoll, reinterpret_cast<i64>(&pf), 1, reinterpret_cast<i64>(&tick), 0, 8);
            if (r > 0 && (pf.revents & kPollIn)) {
                i64 n = lkl(nr::read, master, reinterpret_cast<i64>(buf.data()), static_cast<i64>(buf.size()));
                if (n > 0) {
                    host::console_write(buf.data(), static_cast<std::size_t>(n));
                    continue;
                }
                if (exited) break;
            }
            if (exited && (r <= 0 || (pf.revents & (kPollHup | kPollErr)))) break;
            if (!exited && r > 0 && !(pf.revents & kPollIn))  // hung up, child still running: no spin
                WaitForSingleObject(p->exited_event, 50);
        }
        SetEvent(pump.stop);
        if (pump.thread) {
            WaitForSingleObject(pump.thread, INFINITE);
            CloseHandle(pump.thread);
        }
        CloseHandle(pump.stop);
        SetConsoleMode(hin, old_mode);
    } else {
        std::size_t in_off = 0;
        ULONGLONG exited_at = 0;
        bool sent_int = false;
        for (;;) {
            if (in_w >= 0 && (!spec.input || in_off >= spec.input->size())) kclose(in_w);
            PollFd pf[3];
            int n = 0, io = -1, ie = -1, ii = -1;
            if (out_r >= 0) { io = n; pf[n++] = PollFd{out_r, kPollIn, 0}; }
            if (err_r >= 0) { ie = n; pf[n++] = PollFd{err_r, kPollIn, 0}; }
            if (in_w >= 0) { ii = n; pf[n++] = PollFd{in_w, kPollOut, 0}; }
            bool exited = WaitForSingleObject(p->exited_event, 0) == WAIT_OBJECT_0;
            if (n == 0 && exited) break;
            i64 r = lkl(nr::ppoll, reinterpret_cast<i64>(pf), n, reinterpret_cast<i64>(&tick), 0, 8);
            bool data = false;
            auto pump_out = [&](int idx, int& fd, const std::function<void(std::string_view)>& sink) {
                if (idx < 0 || !(pf[idx].revents & (kPollIn | kPollHup | kPollErr))) return;
                i64 got = lkl(nr::read, fd, reinterpret_cast<i64>(buf.data()), static_cast<i64>(buf.size()));
                if (got > 0) {
                    data = true;
                    if (sink) sink(std::string_view(buf.data(), static_cast<std::size_t>(got)));
                } else if (got != -abi::EAGAIN && got != -abi::EINTR) {
                    kclose(fd);
                }
            };
            if (r > 0) {
                pump_out(io, out_r, spec.out);
                pump_out(ie, err_r, spec.err ? spec.err : spec.out);
                if (ii >= 0 && (pf[ii].revents & (kPollOut | kPollErr | kPollHup))) {
                    i64 w = lkl(nr::write, in_w, reinterpret_cast<i64>(spec.input->data() + in_off),
                                static_cast<i64>(std::min<std::size_t>(spec.input->size() - in_off, 65536)));
                    if (w > 0)
                        in_off += static_cast<std::size_t>(w);
                    else if (w != -abi::EAGAIN)
                        kclose(in_w);
                }
            }
            if (!sent_int && spec.interrupted && spec.interrupted()) {
                sent_int = true;
                lkl(nr::kill, p->pid, abi::SIGINT);
                p->lkl_signal_hint = true;
                ++g_sig_epoch;
            }
            if (exited) {
                // Background children may keep the pipes open: stop once the
                // program is gone and its output has gone quiet.
                ULONGLONG now = GetTickCount64();
                if (data) exited_at = now;
                else if (!exited_at) exited_at = now;
                else if (now - exited_at > 200) break;
            }
        }
    }

    WaitForSingleObject(p->exited_event, INFINITE);
    int st = p->exit_status;
    kclose(master);
    kclose(in_w);
    kclose(out_r);
    kclose(err_r);
    process_release(p);
    return shell_status(st);
}

}  // namespace lx
