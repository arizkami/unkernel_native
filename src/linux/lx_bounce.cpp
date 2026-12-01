// Blocking syscalls of fork-domain members.
//
// A process that shares its addresses with a forked parent or child must let
// go of residency while it blocks, or the other one could never run (think
// of a parent writing into a pipe that its forked child drains). But the
// kernel reads and writes the caller's buffers while the call is in
// progress, and once residency is let go those addresses may hold another
// member's memory. So these calls run on host copies: arguments are copied in
// while still resident, the call runs without residency, and results are
// copied back after it is regained.
#include <algorithm>
#include <cstring>
#include <vector>

#include "linux/lx.hpp"
#include "syscall_nr.hpp"

namespace lx {
namespace {

constexpr u64 kCap = 16u << 20;  // larger transfers are cut short, which the calls allow
constexpr u64 kMaxIov = 1024;
constexpr u64 kMaxPoll = 65536;

thread_local std::vector<std::uint8_t> tl_buf;

std::uint8_t* scratch(u64 n) {
    if (tl_buf.size() < n) tl_buf.resize(n);
    return tl_buf.data();
}

i64 ip(const void* p) { return reinterpret_cast<i64>(p); }
bool readable(u64 a, u64 n) { return n == 0 || (a && mm::is_mapped(a, n, abi::PROT_READ)); }
bool writable(u64 a, u64 n) { return n == 0 || (a && mm::is_mapped(a, n, abi::PROT_WRITE)); }

template <class F>
i64 unheld(Thread* t, F f) {
    dom::Unhold u(t);
    return f();
}

struct Iov {
    u64 base, len;
};

// Reads an iovec array; *total is capped at kCap.
bool get_iov(u64 iov, u64 cnt, std::vector<Iov>* out, u64* total) {
    if (cnt > kMaxIov || !readable(iov, cnt * 16)) return false;
    out->resize(cnt);
    std::memcpy(out->data(), reinterpret_cast<void*>(iov), cnt * 16);
    *total = 0;
    for (Iov& v : *out) {
        v.len = std::min(v.len, kCap - *total);
        *total += v.len;
    }
    return true;
}

void scatter(const std::vector<Iov>& iov, const std::uint8_t* src, u64 n) {
    for (const Iov& v : iov) {
        if (!n) break;
        u64 c = std::min(n, v.len);
        if (writable(v.base, c)) std::memcpy(reinterpret_cast<void*>(v.base), src, c);
        src += c;
        n -= c;
    }
}

bool gather(const std::vector<Iov>& iov, std::uint8_t* dst) {
    for (const Iov& v : iov) {
        if (!readable(v.base, v.len)) return false;
        std::memcpy(dst, reinterpret_cast<void*>(v.base), v.len);
        dst += v.len;
    }
    return true;
}

struct MsgHdr {  // struct msghdr / user_msghdr: the same on x86-64 and LKL
    u64 name;
    std::int32_t namelen, pad;
    u64 iov, iovlen, control, controllen;
    std::int32_t flags, pad2;
};
static_assert(sizeof(MsgHdr) == 56);

i64 msg_call(Thread* t, bool send, u64 fd, u64 umsg, u64 flags) {
    if (!readable(umsg, sizeof(MsgHdr)) || (!send && !writable(umsg, sizeof(MsgHdr)))) return -abi::EFAULT;
    MsgHdr m;
    std::memcpy(&m, reinterpret_cast<void*>(umsg), sizeof m);
    std::vector<Iov> iov;
    u64 total = 0;
    if (!get_iov(m.iov, m.iovlen, &iov, &total)) return -abi::EFAULT;
    u64 namelen = m.name ? std::min<u64>(static_cast<std::uint32_t>(m.namelen), 128) : 0;
    u64 ctllen = m.control ? std::min<u64>(m.controllen, 64 * 1024) : 0;
    std::vector<std::uint8_t> name(namelen), ctl(ctllen), data(total);
    if (send) {
        if (!gather(iov, data.data()) || !readable(m.name, namelen) || !readable(m.control, ctllen))
            return -abi::EFAULT;
        if (namelen) std::memcpy(name.data(), reinterpret_cast<void*>(m.name), namelen);
        if (ctllen) std::memcpy(ctl.data(), reinterpret_cast<void*>(m.control), ctllen);
    }
    Iov hv{reinterpret_cast<u64>(data.data()), total};
    MsgHdr h = m;
    h.name = namelen ? reinterpret_cast<u64>(name.data()) : 0;
    h.namelen = static_cast<std::int32_t>(namelen);
    h.iov = reinterpret_cast<u64>(&hv);
    h.iovlen = 1;
    h.control = ctllen ? reinterpret_cast<u64>(ctl.data()) : 0;
    h.controllen = ctllen;
    i64 r = unheld(t, [&] { return lkl(send ? nr::sendmsg : nr::recvmsg, static_cast<i64>(fd), ip(&h), static_cast<i64>(flags)); });
    if (send || r < 0) return r;
    scatter(iov, data.data(), static_cast<u64>(r));
    auto* um = reinterpret_cast<MsgHdr*>(umsg);
    if (m.name && h.namelen >= 0) {
        u64 n = std::min<u64>(static_cast<u64>(h.namelen), namelen);
        if (writable(m.name, n)) std::memcpy(reinterpret_cast<void*>(m.name), name.data(), n);
        um->namelen = h.namelen;
    }
    if (m.control) {
        u64 n = std::min<u64>(h.controllen, ctllen);
        if (writable(m.control, n)) std::memcpy(reinterpret_cast<void*>(m.control), ctl.data(), n);
        um->controllen = h.controllen;
    }
    um->flags = h.flags;
    return r;
}

// addr/addrlen pair filled by the kernel (accept, recvfrom).
struct AddrOut {
    u64 uaddr, ulen;
    std::uint8_t buf[128];
    std::int32_t len = 0;
    bool ok(bool) {
        if (!uaddr) return true;
        if (!writable(ulen, 4)) return false;
        std::memcpy(&len, reinterpret_cast<void*>(ulen), 4);
        if (len < 0) return false;
        len = std::min(len, 128);
        return writable(uaddr, static_cast<u64>(len));
    }
    i64 addr() { return uaddr ? ip(buf) : 0; }
    i64 lenp() { return uaddr ? ip(&len) : 0; }
    void put(std::int32_t orig) {
        if (!uaddr) return;
        std::memcpy(reinterpret_cast<void*>(uaddr), buf, static_cast<u64>(std::min(len, orig)));
        std::memcpy(reinterpret_cast<void*>(ulen), &len, 4);
    }
};

bool copy_in(void* dst, u64 src, u64 n) {
    if (!src) return true;
    if (!readable(src, n)) return false;
    std::memcpy(dst, reinterpret_cast<void*>(src), n);
    return true;
}

i64 epoll_call(Thread* t, u64 epfd, u64 events, i64 maxevents, i64 timeout, u64 ts, u64 sigmask, u64 sigsize) {
    if (maxevents <= 0) return -abi::EINVAL;
    int n = static_cast<int>(std::min<i64>(maxevents, 1024));
    if (!writable(events, static_cast<u64>(n) * sizeof(abi::epoll_event_x86))) return -abi::EFAULT;
    std::vector<abi::epoll_event_generic> ev(static_cast<std::size_t>(n));
    std::uint64_t mask = 0;
    abi::timespec hts{};
    if (sigmask && !copy_in(&mask, sigmask, 8)) return -abi::EFAULT;
    if (ts && !copy_in(&hts, ts, 16)) return -abi::EFAULT;
    i64 r = unheld(t, [&] {
        return ts ? lkl(nr::epoll_pwait2, static_cast<i64>(epfd), ip(ev.data()), n, ip(&hts), sigmask ? ip(&mask) : 0,
                        static_cast<i64>(sigsize))
                  : lkl(nr::epoll_pwait, static_cast<i64>(epfd), ip(ev.data()), n, timeout, sigmask ? ip(&mask) : 0,
                        static_cast<i64>(sigsize));
    });
    for (i64 i = 0; i < r; ++i) {
        abi::epoll_event_x86 x{ev[static_cast<std::size_t>(i)].events, ev[static_cast<std::size_t>(i)].data};
        std::memcpy(reinterpret_cast<abi::epoll_event_x86*>(events) + i, &x, sizeof x);
    }
    return r;
}

i64 select_call(Thread* t, i64 nfds, u64 r, u64 w, u64 e, const abi::timespec* ts, u64 sigdata) {
    if (nfds < 0 || nfds > 65536) return -abi::EINVAL;
    u64 bytes = (static_cast<u64>(nfds) + 63) / 64 * 8;
    std::vector<std::uint8_t> sets(bytes * 3);
    std::uint8_t* hs[3] = {sets.data(), sets.data() + bytes, sets.data() + 2 * bytes};
    u64 us[3] = {r, w, e};
    for (int i = 0; i < 3; ++i)
        if (us[i] && (!copy_in(hs[i], us[i], bytes) || !writable(us[i], bytes))) return -abi::EFAULT;
    std::uint64_t mask = 0;
    struct {
        u64 ss, len;
    } sd{0, 8};
    if (sigdata) {
        if (!copy_in(&sd, sigdata, 16)) return -abi::EFAULT;
        if (sd.ss && !copy_in(&mask, sd.ss, 8)) return -abi::EFAULT;
        if (sd.ss) sd.ss = reinterpret_cast<u64>(&mask);
    }
    i64 res = unheld(t, [&] {
        return lkl(nr::pselect6, nfds, us[0] ? ip(hs[0]) : 0, us[1] ? ip(hs[1]) : 0, us[2] ? ip(hs[2]) : 0, ip(ts),
                   sigdata ? ip(&sd) : 0);
    });
    if (res >= 0)
        for (int i = 0; i < 3; ++i)
            if (us[i]) std::memcpy(reinterpret_cast<void*>(us[i]), hs[i], bytes);
    return res;
}

}  // namespace

bool bounce_call(Thread* t, u64 nr, Frame* f, i64* ret) {
    const u64 a1 = f->rdi, a2 = f->rsi, a3 = f->rdx, a4 = f->r10, a5 = f->r8, a6 = f->r9;
    const i64 fd = static_cast<i64>(a1);
    switch (nr) {
        case 0:     // read
        case 17: {  // pread64
            u64 n = std::min(a3, kCap);
            if (!writable(a2, n)) return *ret = -abi::EFAULT, true;
            std::uint8_t* b = scratch(n);
            i64 r = unheld(t, [&] {
                return nr == 0 ? lkl(nr::read, fd, ip(b), static_cast<i64>(n))
                               : lkl(nr::pread64, fd, ip(b), static_cast<i64>(n), static_cast<i64>(a4));
            });
            if (r > 0) std::memcpy(reinterpret_cast<void*>(a2), b, static_cast<u64>(r));
            *ret = r;
            return true;
        }
        case 1:     // write
        case 18: {  // pwrite64
            u64 n = std::min(a3, kCap);
            if (!readable(a2, n)) return *ret = -abi::EFAULT, true;
            std::uint8_t* b = scratch(n);
            std::memcpy(b, reinterpret_cast<void*>(a2), n);
            *ret = unheld(t, [&] {
                return nr == 1 ? lkl(nr::write, fd, ip(b), static_cast<i64>(n))
                               : lkl(nr::pwrite64, fd, ip(b), static_cast<i64>(n), static_cast<i64>(a4));
            });
            return true;
        }
        case 19:     // readv
        case 295: {  // preadv
            std::vector<Iov> iov;
            u64 total;
            if (!get_iov(a2, a3, &iov, &total)) return *ret = -abi::EFAULT, true;
            std::uint8_t* b = scratch(total);
            i64 r = unheld(t, [&] {
                return nr == 19 ? lkl(nr::read, fd, ip(b), static_cast<i64>(total))
                                : lkl(nr::pread64, fd, ip(b), static_cast<i64>(total), static_cast<i64>(a4));
            });
            if (r > 0) scatter(iov, b, static_cast<u64>(r));
            *ret = r;
            return true;
        }
        case 20:     // writev
        case 296: {  // pwritev
            std::vector<Iov> iov;
            u64 total;
            if (!get_iov(a2, a3, &iov, &total)) return *ret = -abi::EFAULT, true;
            std::uint8_t* b = scratch(total);
            if (!gather(iov, b)) return *ret = -abi::EFAULT, true;
            *ret = unheld(t, [&] {
                return nr == 20 ? lkl(nr::write, fd, ip(b), static_cast<i64>(total))
                                : lkl(nr::pwrite64, fd, ip(b), static_cast<i64>(total), static_cast<i64>(a4));
            });
            return true;
        }
        case 44: {  // sendto
            u64 n = std::min(a3, kCap);
            std::uint8_t addr[128];
            u64 alen = std::min<u64>(a6, sizeof addr);
            if (!readable(a2, n) || (a5 && !copy_in(addr, a5, alen))) return *ret = -abi::EFAULT, true;
            std::uint8_t* b = scratch(n);
            std::memcpy(b, reinterpret_cast<void*>(a2), n);
            *ret = unheld(t, [&] {
                return lkl(nr::sendto, fd, ip(b), static_cast<i64>(n), static_cast<i64>(a4), a5 ? ip(addr) : 0,
                           static_cast<i64>(alen));
            });
            return true;
        }
        case 45: {  // recvfrom
            u64 n = std::min(a3, kCap);
            AddrOut ao{a5, a6, {}, 0};
            if (!writable(a2, n) || !ao.ok(true)) return *ret = -abi::EFAULT, true;
            std::int32_t orig = ao.len;
            std::uint8_t* b = scratch(n);
            i64 r = unheld(t, [&] {
                return lkl(nr::recvfrom, fd, ip(b), static_cast<i64>(n), static_cast<i64>(a4), ao.addr(), ao.lenp());
            });
            if (r >= 0) {
                std::memcpy(reinterpret_cast<void*>(a2), b, static_cast<u64>(r));
                ao.put(orig);
            }
            *ret = r;
            return true;
        }
        case 46: *ret = msg_call(t, true, a1, a2, a3); return true;   // sendmsg
        case 47: *ret = msg_call(t, false, a1, a2, a3); return true;  // recvmsg
        case 43:     // accept
        case 288: {  // accept4
            AddrOut ao{a2, a3, {}, 0};
            if (!ao.ok(true)) return *ret = -abi::EFAULT, true;
            std::int32_t orig = ao.len;
            i64 r = unheld(t, [&] {
                return lkl(nr::accept4, fd, ao.addr(), ao.lenp(), nr == 288 ? static_cast<i64>(a4) : 0);
            });
            if (r >= 0) ao.put(orig);
            *ret = r;
            return true;
        }
        case 42: {  // connect
            std::uint8_t addr[128];
            u64 alen = std::min<u64>(a3, sizeof addr);
            if (!copy_in(addr, a2, alen)) return *ret = -abi::EFAULT, true;
            *ret = unheld(t, [&] { return lkl(nr::connect, fd, ip(addr), static_cast<i64>(alen)); });
            return true;
        }
        case 7:      // poll
        case 271: {  // ppoll
            u64 n = a2;
            if (n > kMaxPoll) return *ret = -abi::EINVAL, true;
            std::vector<std::uint8_t> fds(n * 8);
            if (!copy_in(fds.data(), a1, n * 8) || !writable(a1, n * 8)) return *ret = -abi::EFAULT, true;
            abi::timespec ts{};
            bool has_ts;
            std::uint64_t mask = 0;
            if (nr == 7) {
                i64 ms = static_cast<std::int32_t>(a3);
                has_ts = ms >= 0;
                ts = abi::timespec{ms / 1000, (ms % 1000) * 1000000};
            } else {
                has_ts = a3 != 0;
                if (has_ts && !copy_in(&ts, a3, 16)) return *ret = -abi::EFAULT, true;
                if (a4 && !copy_in(&mask, a4, 8)) return *ret = -abi::EFAULT, true;
            }
            i64 r = unheld(t, [&] {
                return lkl(nr::ppoll, ip(fds.data()), static_cast<i64>(n), has_ts ? ip(&ts) : 0,
                           nr == 271 && a4 ? ip(&mask) : 0, 8);
            });
            if (r >= 0) std::memcpy(reinterpret_cast<void*>(a1), fds.data(), n * 8);
            *ret = r;
            return true;
        }
        case 23: {  // select
            abi::timespec ts{};
            if (a5) {
                abi::timeval tv;
                if (!copy_in(&tv, a5, 16)) return *ret = -abi::EFAULT, true;
                ts = abi::timespec{tv.tv_sec, tv.tv_usec * 1000};
            }
            *ret = select_call(t, static_cast<i64>(a1), a2, a3, a4, a5 ? &ts : nullptr, 0);
            return true;
        }
        case 270: {  // pselect6
            abi::timespec ts{};
            if (a5 && !copy_in(&ts, a5, 16)) return *ret = -abi::EFAULT, true;
            *ret = select_call(t, static_cast<i64>(a1), a2, a3, a4, a5 ? &ts : nullptr, a6);
            return true;
        }
        case 232: *ret = epoll_call(t, a1, a2, static_cast<std::int32_t>(a3), static_cast<std::int32_t>(a4), 0, 0, 8); return true;
        case 281: *ret = epoll_call(t, a1, a2, static_cast<std::int32_t>(a3), static_cast<std::int32_t>(a4), 0, a5, a6); return true;
        case 441:
            *ret = epoll_call(t, a1, a2, static_cast<std::int32_t>(a3), a4 ? 0 : -1, a4, a5, a6);
            return true;
        case 35:     // nanosleep
        case 230: {  // clock_nanosleep
            u64 req = nr == 35 ? a1 : a3, rem = nr == 35 ? a2 : a4;
            abi::timespec in{}, out{};
            if (!copy_in(&in, req, 16)) return *ret = -abi::EFAULT, true;
            i64 r = unheld(t, [&] {
                return nr == 35 ? lkl(nr::nanosleep, ip(&in), rem ? ip(&out) : 0)
                                : lkl(nr::clock_nanosleep, static_cast<i64>(a1), static_cast<i64>(a2), ip(&in),
                                      rem ? ip(&out) : 0);
            });
            if (rem && r == -abi::EINTR && writable(rem, 16)) std::memcpy(reinterpret_cast<void*>(rem), &out, 16);
            *ret = r;
            return true;
        }
        case 128: {  // rt_sigtimedwait (sigwaitinfo, sigtimedwait), when nothing is pending here already
            u64 set;
            abi::timespec ts{};
            if (a4 != 8 || !copy_in(&set, a1, 8) || (a3 && !copy_in(&ts, a3, 16))) return false;
            if ((t->pending.load() | t->proc->pending.load()) & set) return false;
            abi::siginfo info{};
            i64 r = unheld(t, [&] {
                return lkl(nr::rt_sigtimedwait, ip(&set), ip(&info), a3 ? ip(&ts) : 0, 8);
            });
            if (r > 0 && a2 && writable(a2, sizeof info)) std::memcpy(reinterpret_cast<void*>(a2), &info, sizeof info);
            *ret = r;
            return true;
        }
        case 73:  // flock
            *ret = unheld(t, [&] { return lkl(nr::flock, fd, static_cast<i64>(a2)); });
            return true;
        case 72: {  // fcntl: only the waiting lock commands block
            if (a2 != 7 /* F_SETLKW */ && a2 != 38 /* F_OFD_SETLKW */) return false;
            std::uint8_t fl[32];
            if (!copy_in(fl, a3, sizeof fl)) return *ret = -abi::EFAULT, true;
            *ret = unheld(t, [&] { return lkl(nr::fcntl, fd, static_cast<i64>(a2), ip(fl)); });
            return true;
        }
        case 2:      // open: a FIFO blocks until its other end opens
        case 257: {  // openat
            std::string path;
            if (!user_string(nr == 2 ? a1 : a2, &path)) return *ret = -abi::EFAULT, true;
            i64 dfd = nr == 2 ? abi::AT_FDCWD : fd;
            u64 flags = nr == 2 ? a2 : a3, mode = nr == 2 ? a3 : a4;
            *ret = unheld(t, [&] {
                return lkl(nr::openat, dfd, ip(path.c_str()), static_cast<i64>(flags), static_cast<i64>(mode));
            });
            return true;
        }
        default:
            return false;
    }
}

}  // namespace lx
