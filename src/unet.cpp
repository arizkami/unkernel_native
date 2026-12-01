// User-mode NAT for the virtio-net device. See unet.hpp.
//
// Everything except ICMP runs on one thread: frames from the guest are queued
// by from_guest() and handled here together with WSAPoll events on the host
// sockets, so the connection tables need no locks.
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

#include "unet.hpp"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

namespace unet {

const std::uint8_t kGuestMac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

namespace {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;

constexpr u8 kGatewayMac[6] = {0x52, 0x55, 0x0a, 0x00, 0x02, 0x02};
constexpr u32 ip4(int a, int b, int c, int d) { return u32(a) << 24 | u32(b) << 16 | u32(c) << 8 | u32(d); }
constexpr u32 kNet = ip4(10, 0, 2, 0), kMask = 0xffffff00;
constexpr u32 kGuestIp = ip4(10, 0, 2, 15), kGatewayIp = ip4(10, 0, 2, 2), kDnsIp = ip4(10, 0, 2, 3);
constexpr u32 kLoopback = ip4(127, 0, 0, 1);

constexpr u16 kEthIp = 0x0800, kEthArp = 0x0806;
constexpr u8 kProtoIcmp = 1, kProtoTcp = 6, kProtoUdp = 17;
constexpr u8 kFin = 1, kSyn = 2, kRst = 4, kPsh = 8, kAck = 16;

constexpr u16 kMss = 1460;
constexpr u32 kOurWindow = 65535;         // no window scaling: we never send the option
constexpr std::size_t kToGuestCap = 256 * 1024;
constexpr ULONGLONG kRetransmitMs = 400;
constexpr ULONGLONG kUdpIdleMs = 120000;

u16 rd16(const u8* p) { return u16(p[0] << 8 | p[1]); }
u32 rd32(const u8* p) { return u32(p[0]) << 24 | u32(p[1]) << 16 | u32(p[2]) << 8 | p[3]; }
void wr16(u8* p, u16 v) { p[0] = u8(v >> 8); p[1] = u8(v); }
void wr32(u8* p, u32 v) { p[0] = u8(v >> 24); p[1] = u8(v >> 16); p[2] = u8(v >> 8); p[3] = u8(v); }

u32 sum16(const u8* p, std::size_t n, u32 s = 0) {
    for (; n > 1; p += 2, n -= 2) s += rd16(p);
    if (n) s += u32(p[0]) << 8;
    return s;
}
u16 fold(u32 s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return u16(~s);
}

// Builds Ethernet + IPv4 around an L4 payload and computes the checksums.
// `l4` holds the transport header and data; its checksum field is filled in.
std::vector<u8> ip_frame(u8 proto, u32 src, u32 dst, std::vector<u8> l4) {
    static std::atomic<u16> ip_id{1};
    std::vector<u8> f(14 + 20 + l4.size());
    u8* e = f.data();
    std::memcpy(e, kGuestMac, 6);
    std::memcpy(e + 6, kGatewayMac, 6);
    wr16(e + 12, kEthIp);
    u8* ip = e + 14;
    ip[0] = 0x45;
    wr16(ip + 2, u16(20 + l4.size()));
    wr16(ip + 4, ip_id++);
    wr16(ip + 6, 0x4000);  // DF
    ip[8] = 64;
    ip[9] = proto;
    wr32(ip + 12, src);
    wr32(ip + 16, dst);
    wr16(ip + 10, fold(sum16(ip, 20)));
    u8* t = ip + 20;
    std::memcpy(t, l4.data(), l4.size());
    if (proto == kProtoTcp || proto == kProtoUdp) {
        std::size_t ck = proto == kProtoTcp ? 16 : 6;
        wr16(t + ck, 0);
        u8 pseudo[12];
        wr32(pseudo, src);
        wr32(pseudo + 4, dst);
        pseudo[8] = 0;
        pseudo[9] = proto;
        wr16(pseudo + 10, u16(l4.size()));
        u16 c = fold(sum16(t, l4.size(), sum16(pseudo, 12)));
        if (proto == kProtoUdp && c == 0) c = 0xffff;
        wr16(t + ck, c);
    } else if (proto == kProtoIcmp) {
        wr16(t + 2, 0);
        wr16(t + 2, fold(sum16(t, l4.size())));
    }
    return f;
}

sockaddr_in sa(u32 ip, u16 port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(ip);
    a.sin_port = htons(port);
    return a;
}

void set_nonblocking(SOCKET s) {
    u_long one = 1;
    ioctlsocket(s, FIONBIO, &one);
}

// ---- TCP -------------------------------------------------------------------

enum class St { Connecting, SynAckSent, SynToGuest, Established };

struct Tcp {
    SOCKET s = INVALID_SOCKET;
    St st = St::Connecting;
    u16 gport = 0;            // guest port
    u32 vip = 0;              // remote address as the guest sees it
    u16 vport = 0;
    u32 rcv_nxt = 0;          // next sequence number expected from the guest
    u32 iss = 0, snd_una = 0, snd_nxt = 0;
    u32 gwin = 0;             // guest's receive window
    u16 mss = 536;
    std::string to_host;      // guest data not yet written to the socket
    std::string to_guest;     // host data from snd_una on (unacked, then unsent)
    bool host_eof = false, fin_sent = false, fin_acked = false;
    bool guest_fin = false, host_shut = false;
    bool dead = false;
    u32 adv_win = kOurWindow;
    ULONGLONG last_tx = 0, progress = 0;
    int syn_tries = 0;
};

using TcpKey = std::uint64_t;  // gport | vport << 16 | vip << 32
TcpKey tcp_key(u16 gport, u32 vip, u16 vport) { return TcpKey(gport) | TcpKey(vport) << 16 | TcpKey(vip) << 32; }

struct Udp {
    SOCKET s = INVALID_SOCKET;
    u16 gport = 0;
    ULONGLONG last = 0;
    std::map<std::uint64_t, std::pair<u32, u16>> virt_of;  // real ip:port -> address the guest used
};

struct Listener {
    SOCKET s = INVALID_SOCKET;
    Forward f;
};

class Nat {
public:
    bool start(Sink sink, const std::vector<Forward>& fwd, std::string* err) {
        sink_ = std::move(sink);
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
            *err = "WSAStartup failed";
            return false;
        }
        wake_rx_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        wake_tx_ = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        sockaddr_in a = sa(kLoopback, 0);
        int alen = sizeof a;
        if (wake_rx_ == INVALID_SOCKET || wake_tx_ == INVALID_SOCKET ||
            bind(wake_rx_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
            getsockname(wake_rx_, reinterpret_cast<sockaddr*>(&a), &alen) != 0 ||
            connect(wake_tx_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
            *err = "cannot create the wake-up socket";
            return false;
        }
        set_nonblocking(wake_rx_);
        set_nonblocking(wake_tx_);
        for (const Forward& f : fwd) {
            SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            BOOL excl = TRUE;
            setsockopt(l, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&excl), sizeof excl);
            sockaddr_in la = sa(f.any ? INADDR_ANY : kLoopback, f.host_port);
            if (l == INVALID_SOCKET || bind(l, reinterpret_cast<sockaddr*>(&la), sizeof la) != 0 ||
                listen(l, SOMAXCONN) != 0) {
                *err = "cannot listen on port " + std::to_string(f.host_port);
                if (l != INVALID_SOCKET) closesocket(l);
                return false;
            }
            set_nonblocking(l);
            listeners_.push_back({l, f});
        }
        dns_ = host_dns();
        icmp_ = IcmpCreateFile();
        LARGE_INTEGER t;
        QueryPerformanceCounter(&t);
        seed_ = u32(t.QuadPart) ^ GetCurrentProcessId() * 2654435761u;
        thread_ = std::thread([this] { run(); });
        return true;
    }

    void stop() {
        if (!thread_.joinable()) return;
        stopping_ = true;
        wake();
        thread_.join();
    }

    void push(const u8* f, std::size_t n) {
        {
            std::lock_guard<std::mutex> g(in_mu_);
            if (in_.size() > 4096) return;  // the NAT thread is stuck; drop
            in_.emplace_back(f, f + n);
        }
        wake();
    }

    // Called by ICMP workers.
    void deliver(std::vector<u8> f) { sink_(f.data(), f.size()); }

private:
    void wake() {
        char c = 0;
        send(wake_tx_, &c, 1, 0);
    }

    u32 rand32() {
        seed_ = seed_ * 1103515245u + 12345u;
        return seed_ ^ (seed_ >> 13) * 2246822519u;
    }

    static u32 host_dns() {
        ULONG len = 0;
        GetNetworkParams(nullptr, &len);
        std::vector<char> buf(len ? len : sizeof(FIXED_INFO));
        auto* fi = reinterpret_cast<FIXED_INFO*>(buf.data());
        if (GetNetworkParams(fi, &len) == ERROR_SUCCESS) {
            for (IP_ADDR_STRING* s = &fi->DnsServerList; s; s = s->Next) {
                in_addr a{};
                if (inet_pton(AF_INET, s->IpAddress.String, &a) == 1 && a.s_addr != 0) return ntohl(a.s_addr);
            }
        }
        return ip4(1, 1, 1, 1);
    }

    // Where a guest-visible address really is; 0 if it is nowhere.
    u32 real_of(u32 vip) const {
        if (vip == kGatewayIp) return kLoopback;
        if (vip == kDnsIp) return dns_;
        if ((vip & kMask) == kNet) return 0;
        if ((vip >> 24) == 127 || (vip >> 28) >= 14 || vip == 0) return 0;  // loopback, multicast, broadcast
        return vip;
    }
    u32 virt_of(u32 real) const {
        if ((real >> 24) == 127) return kGatewayIp;
        return real;
    }

    void emit(std::vector<u8> f) { sink_(f.data(), f.size()); }

    // ---- main loop ---------------------------------------------------------

    void run() {
        std::vector<WSAPOLLFD> fds;
        std::vector<std::pair<int, std::uint64_t>> who;  // 0 wake, 1 tcp, 2 udp, 3 listener
        while (!stopping_) {
            fds.clear();
            who.clear();
            fds.push_back({wake_rx_, POLLRDNORM, 0});
            who.push_back({0, 0});
            for (auto& [k, c] : tcp_) {
                if (c->s == INVALID_SOCKET) continue;
                SHORT ev = 0;
                if (c->st == St::Connecting || !c->to_host.empty()) ev |= POLLWRNORM;
                if (c->st == St::Established && !c->host_eof && c->to_guest.size() < kToGuestCap) ev |= POLLRDNORM;
                if (c->st == St::SynToGuest) continue;
                fds.push_back({c->s, ev, 0});
                who.push_back({1, k});
            }
            for (auto& [port, u] : udp_) {
                fds.push_back({u->s, POLLRDNORM, 0});
                who.push_back({2, port});
            }
            for (std::size_t i = 0; i < listeners_.size(); ++i) {
                fds.push_back({listeners_[i].s, POLLRDNORM, 0});
                who.push_back({3, i});
            }
            int r = WSAPoll(fds.data(), static_cast<ULONG>(fds.size()), 100);
            if (r > 0) {
                for (std::size_t i = 0; i < fds.size(); ++i) {
                    if (!fds[i].revents) continue;
                    auto [kind, key] = who[i];
                    if (kind == 0) drain_wake();
                    else if (kind == 1) tcp_socket_event(key, fds[i].revents);
                    else if (kind == 2) udp_socket_event(u16(key));
                    else accept_forward(listeners_[key]);
                }
            }
            drain_guest();
            timers();
        }
        for (auto& [k, c] : tcp_)
            if (c->s != INVALID_SOCKET) closesocket(c->s);
        for (auto& [k, u] : udp_) closesocket(u->s);
        for (auto& l : listeners_) closesocket(l.s);
        if (icmp_ != INVALID_HANDLE_VALUE) IcmpCloseHandle(icmp_);
    }

    void drain_wake() {
        char buf[64];
        while (recv(wake_rx_, buf, sizeof buf, 0) > 0) {
        }
    }

    void drain_guest() {
        std::deque<std::vector<u8>> q;
        {
            std::lock_guard<std::mutex> g(in_mu_);
            q.swap(in_);
        }
        for (auto& f : q) guest_frame(f.data(), f.size());
    }

    void timers() {
        ULONGLONG now = GetTickCount64();
        for (auto it = tcp_.begin(); it != tcp_.end();) {
            Tcp& c = *it->second;
            if (!c.dead) {
                if (c.st == St::SynAckSent && now - c.last_tx > 1000) {
                    if (++c.syn_tries > 6) abort_tcp(c, true);
                    else send_synack(c);
                } else if (c.st == St::SynToGuest && now - c.last_tx > 1000) {
                    if (++c.syn_tries > 6) c.dead = true;
                    else send_syn(c);
                } else if (c.st == St::Established && c.snd_nxt != c.snd_una && now - c.last_tx > kRetransmitMs &&
                           now - c.progress > kRetransmitMs) {
                    c.snd_nxt = c.snd_una;  // go back: resend everything unacknowledged
                    if (c.fin_sent && !c.fin_acked) c.fin_sent = false;
                    pump_to_guest(c);
                }
            }
            if (c.dead) {
                if (c.s != INVALID_SOCKET) closesocket(c.s);
                it = tcp_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = udp_.begin(); it != udp_.end();) {
            if (now - it->second->last > kUdpIdleMs) {
                closesocket(it->second->s);
                it = udp_.erase(it);
            } else {
                ++it;
            }
        }
    }

    // ---- frames from the guest --------------------------------------------

    void guest_frame(const u8* f, std::size_t n) {
        if (n < 14) return;
        u16 type = rd16(f + 12);
        if (type == kEthArp) arp(f + 14, n - 14);
        else if (type == kEthIp) ipv4(f + 14, n - 14);
    }

    void arp(const u8* a, std::size_t n) {
        if (n < 28 || rd16(a) != 1 || rd16(a + 2) != kEthIp || rd16(a + 6) != 1) return;
        u32 target = rd32(a + 24);
        if ((target & kMask) != kNet || target == kGuestIp) return;
        std::vector<u8> f(14 + 28);
        u8* e = f.data();
        std::memcpy(e, a + 8, 6);
        std::memcpy(e + 6, kGatewayMac, 6);
        wr16(e + 12, kEthArp);
        u8* r = e + 14;
        wr16(r, 1);
        wr16(r + 2, kEthIp);
        r[4] = 6;
        r[5] = 4;
        wr16(r + 6, 2);
        std::memcpy(r + 8, kGatewayMac, 6);
        wr32(r + 14, target);
        std::memcpy(r + 18, a + 8, 6);
        std::memcpy(r + 24, a + 14, 4);
        emit(std::move(f));
    }

    void ipv4(const u8* ip, std::size_t n) {
        if (n < 20 || (ip[0] >> 4) != 4) return;
        std::size_t ihl = std::size_t(ip[0] & 15) * 4;
        std::size_t total = rd16(ip + 2);
        if (ihl < 20 || total < ihl || total > n) return;
        if (rd16(ip + 6) & 0x3fff) return;  // fragments: never sent with our MTU and DF
        u32 src = rd32(ip + 12), dst = rd32(ip + 16);
        const u8* l4 = ip + ihl;
        std::size_t len = total - ihl;
        switch (ip[9]) {
            case kProtoTcp: tcp_segment(src, dst, l4, len); break;
            case kProtoUdp: udp_datagram(src, dst, l4, len); break;
            case kProtoIcmp: icmp(src, dst, l4, len); break;
        }
    }

    // ---- ICMP --------------------------------------------------------------

    struct EchoJob {
        Nat* nat;
        u32 vdst, real;
        std::vector<u8> msg;  // the guest's echo request (ICMP header + data)
    };

    void icmp(u32 src, u32 dst, const u8* m, std::size_t n) {
        if (n < 8 || m[0] != 8) return;  // echo request only
        if (dst == kGatewayIp || dst == kDnsIp) {
            echo_reply(dst, m, n);
            return;
        }
        u32 real = real_of(dst);
        if (!real || icmp_ == INVALID_HANDLE_VALUE) return;
        auto* job = new EchoJob{this, dst, real, std::vector<u8>(m, m + n)};
        if (!QueueUserWorkItem(echo_worker, job, WT_EXECUTEDEFAULT)) delete job;
    }

    static DWORD WINAPI echo_worker(LPVOID p) {
        std::unique_ptr<EchoJob> job(static_cast<EchoJob*>(p));
        const std::vector<u8>& m = job->msg;
        std::vector<u8> reply(sizeof(ICMP_ECHO_REPLY) + m.size() + 64);
        HANDLE h = IcmpCreateFile();
        if (h == INVALID_HANDLE_VALUE) return 0;
        DWORD got = IcmpSendEcho(h, htonl(job->real), const_cast<u8*>(m.data() + 8), WORD(m.size() - 8), nullptr,
                                 reply.data(), DWORD(reply.size()), 2000);
        IcmpCloseHandle(h);
        auto* er = reinterpret_cast<ICMP_ECHO_REPLY*>(reply.data());
        if (got > 0 && er->Status == IP_SUCCESS) job->nat->echo_reply_async(job->vdst, m);
        return 0;
    }

    std::vector<u8> echo_l4(const u8* m, std::size_t n) {
        std::vector<u8> r(m, m + n);
        r[0] = 0;  // echo reply; same id, sequence and data
        r[1] = 0;
        return r;
    }
    void echo_reply(u32 from, const u8* m, std::size_t n) { emit(ip_frame(kProtoIcmp, from, kGuestIp, echo_l4(m, n))); }
    void echo_reply_async(u32 from, const std::vector<u8>& m) {
        deliver(ip_frame(kProtoIcmp, from, kGuestIp, echo_l4(m.data(), m.size())));
    }

    // ---- UDP ---------------------------------------------------------------

    void udp_datagram(u32 src, u32 dst, const u8* u, std::size_t n) {
        if (n < 8 || src != kGuestIp) return;
        u16 sport = rd16(u), dport = rd16(u + 2);
        std::size_t ulen = rd16(u + 4);
        if (ulen < 8 || ulen > n) return;
        u32 real = real_of(dst);
        if (!real) return;
        auto it = udp_.find(sport);
        if (it == udp_.end()) {
            auto x = std::make_unique<Udp>();
            x->s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (x->s == INVALID_SOCKET) return;
            sockaddr_in any = sa(INADDR_ANY, 0);
            bind(x->s, reinterpret_cast<sockaddr*>(&any), sizeof any);
            set_nonblocking(x->s);
            // A port unreachable reply must not make later recvfrom() calls fail.
            BOOL no = FALSE;
            DWORD ret = 0;
            WSAIoctl(x->s, SIO_UDP_CONNRESET, &no, sizeof no, nullptr, 0, &ret, nullptr, nullptr);
            x->gport = sport;
            it = udp_.emplace(sport, std::move(x)).first;
        }
        Udp& x = *it->second;
        x.last = GetTickCount64();
        x.virt_of[std::uint64_t(real) << 16 | dport] = {dst, dport};
        sockaddr_in to = sa(real, dport);
        sendto(x.s, reinterpret_cast<const char*>(u + 8), int(ulen - 8), 0, reinterpret_cast<sockaddr*>(&to),
               sizeof to);
    }

    void udp_socket_event(u16 gport) {
        auto it = udp_.find(gport);
        if (it == udp_.end()) return;
        Udp& x = *it->second;
        char buf[65536];
        for (;;) {
            sockaddr_in from{};
            int flen = sizeof from;
            int got = recvfrom(x.s, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &flen);
            if (got < 0) break;
            u32 rip = ntohl(from.sin_addr.s_addr);
            u16 rport = ntohs(from.sin_port);
            u32 vip = virt_of(rip);
            u16 vport = rport;
            auto m = x.virt_of.find(std::uint64_t(rip) << 16 | rport);
            if (m != x.virt_of.end()) {
                vip = m->second.first;
                vport = m->second.second;
            }
            if (got > 65507) continue;
            std::vector<u8> l4(8 + std::size_t(got));
            wr16(l4.data(), vport);
            wr16(l4.data() + 2, gport);
            wr16(l4.data() + 4, u16(l4.size()));
            std::memcpy(l4.data() + 8, buf, std::size_t(got));
            x.last = GetTickCount64();
            emit(ip_frame(kProtoUdp, vip, kGuestIp, std::move(l4)));
        }
    }

    // ---- TCP: segments to the guest ----------------------------------------

    void send_tcp(Tcp& c, u32 seq, u8 flags, const char* data = nullptr, std::size_t len = 0, bool mss = false) {
        std::size_t hl = mss ? 24 : 20;
        std::vector<u8> t(hl + len);
        wr16(t.data(), c.vport);
        wr16(t.data() + 2, c.gport);
        wr32(t.data() + 4, seq);
        wr32(t.data() + 8, (flags & kAck) ? c.rcv_nxt : 0);
        t[12] = u8(hl / 4 << 4);
        t[13] = flags;
        std::size_t free = c.to_host.size() < kOurWindow ? kOurWindow - c.to_host.size() : 0;
        c.adv_win = u32(free);
        wr16(t.data() + 14, u16(free));
        if (mss) {
            t[20] = 2;
            t[21] = 4;
            wr16(t.data() + 22, kMss);
        }
        if (len) std::memcpy(t.data() + hl, data, len);
        emit(ip_frame(kProtoTcp, c.vip, kGuestIp, std::move(t)));
    }

    void send_ack(Tcp& c) { send_tcp(c, c.snd_nxt, kAck); }

    void send_synack(Tcp& c) {
        c.snd_nxt = c.iss + 1;
        c.last_tx = GetTickCount64();
        send_tcp(c, c.iss, kSyn | kAck, nullptr, 0, true);
    }

    void send_syn(Tcp& c) {
        c.snd_nxt = c.iss + 1;
        c.last_tx = GetTickCount64();
        send_tcp(c, c.iss, kSyn, nullptr, 0, true);
    }

    // Sends what the guest's window allows, then our FIN once the host side
    // has closed and everything before it is out.
    void pump_to_guest(Tcp& c) {
        if (c.st != St::Established) return;
        for (;;) {
            u32 sent = c.snd_nxt - c.snd_una;
            if (c.fin_sent) break;
            if (sent < c.to_guest.size()) {
                u32 window_left = c.gwin > sent ? c.gwin - sent : 0;
                std::size_t n = std::min<std::size_t>({c.to_guest.size() - sent, c.mss, window_left});
                if (n == 0) break;
                send_tcp(c, c.snd_nxt, kAck | kPsh, c.to_guest.data() + sent, n);
                c.snd_nxt += u32(n);
                c.last_tx = GetTickCount64();
                continue;
            }
            if (c.host_eof) {
                send_tcp(c, c.snd_nxt, kFin | kAck);
                c.snd_nxt += 1;
                c.fin_sent = true;
                c.last_tx = GetTickCount64();
            }
            break;
        }
    }

    void abort_tcp(Tcp& c, bool rst_guest) {
        if (rst_guest) send_tcp(c, c.snd_nxt, kRst | kAck);
        if (c.s != INVALID_SOCKET) {
            linger lg{1, 0};  // abortive close: the host peer sees a reset too
            setsockopt(c.s, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&lg), sizeof lg);
        }
        c.dead = true;
    }

    void maybe_finish(Tcp& c) {
        if (c.guest_fin && c.to_host.empty() && !c.host_shut && c.s != INVALID_SOCKET) {
            shutdown(c.s, SD_SEND);
            c.host_shut = true;
        }
        if (c.guest_fin && c.host_shut && c.fin_acked) c.dead = true;
    }

    // ---- TCP: segments from the guest --------------------------------------

    void rst_reply(u32 src, u32 dst, const u8* t, std::size_t len, std::size_t payload) {
        u8 flags = t[13];
        if (flags & kRst) return;
        Tcp tmp;
        tmp.gport = rd16(t);
        tmp.vip = dst;
        tmp.vport = rd16(t + 2);
        u32 seq = rd32(t + 4);
        if (flags & kAck) {
            send_tcp(tmp, rd32(t + 8), kRst);
        } else {
            tmp.rcv_nxt = seq + u32(payload) + ((flags & kSyn) ? 1 : 0) + ((flags & kFin) ? 1 : 0);
            send_tcp(tmp, 0, kRst | kAck);
        }
        (void)src;
        (void)len;
    }

    void tcp_segment(u32 src, u32 dst, const u8* t, std::size_t len) {
        if (len < 20 || src != kGuestIp) return;
        std::size_t hl = std::size_t(t[12] >> 4) * 4;
        if (hl < 20 || hl > len) return;
        u16 gport = rd16(t), vport = rd16(t + 2);
        u32 seq = rd32(t + 4), ack = rd32(t + 8);
        u8 flags = t[13];
        u32 win = rd16(t + 14);
        const char* data = reinterpret_cast<const char*>(t + hl);
        std::size_t dlen = len - hl;

        TcpKey key = tcp_key(gport, dst, vport);
        auto it = tcp_.find(key);
        if (it == tcp_.end() || it->second->dead) {
            if ((flags & (kSyn | kAck | kRst)) == kSyn) open_from_guest(key, gport, dst, vport, seq, t, hl, win);
            else rst_reply(src, dst, t, len, dlen);
            return;
        }
        Tcp& c = *it->second;
        if (flags & kRst) {
            abort_tcp(c, false);
            return;
        }
        switch (c.st) {
            case St::Connecting:
                return;  // the SYN-ACK goes out once the host connection is up
            case St::SynToGuest:
                if ((flags & (kSyn | kAck)) == (kSyn | kAck) && ack == c.iss + 1) {
                    c.rcv_nxt = seq + 1;
                    c.snd_una = c.snd_nxt = c.iss + 1;
                    c.gwin = win;
                    c.mss = parse_mss(t, hl);
                    c.st = St::Established;
                    c.progress = GetTickCount64();
                    send_ack(c);
                }
                return;
            case St::SynAckSent:
                if (flags & kSyn) {  // the guest did not see our SYN-ACK
                    send_synack(c);
                    return;
                }
                if (!(flags & kAck) || ack != c.iss + 1) return;
                c.snd_una = c.iss + 1;
                c.st = St::Established;
                c.progress = GetTickCount64();
                break;
            case St::Established:
                break;
        }

        // ACK processing.
        if (flags & kAck) {
            u32 acked = ack - c.snd_una;
            u32 out = c.snd_nxt - c.snd_una;
            if (acked > 0 && acked <= out) {
                u32 data_acked = std::min<u32>(acked, u32(c.to_guest.size()));
                c.to_guest.erase(0, data_acked);
                c.snd_una = ack;
                if (c.fin_sent && ack == c.snd_nxt) c.fin_acked = true;
                c.progress = GetTickCount64();
            }
            c.gwin = win;
        }

        // Data and FIN.
        bool need_ack = false;
        if (dlen || (flags & kFin)) {
            if (seq == c.rcv_nxt && !c.guest_fin) {
                std::size_t room = c.to_host.size() < kOurWindow ? kOurWindow - c.to_host.size() : 0;
                std::size_t take = std::min(dlen, room);
                c.to_host.append(data, take);
                c.rcv_nxt += u32(take);
                if ((flags & kFin) && take == dlen) {
                    c.rcv_nxt += 1;
                    c.guest_fin = true;
                }
                if (take) flush_to_host(c);
            }
            need_ack = true;
        }
        if (need_ack) send_ack(c);
        pump_to_guest(c);
        maybe_finish(c);
    }

    static u16 parse_mss(const u8* t, std::size_t hl) {
        for (std::size_t i = 20; i < hl;) {
            u8 kind = t[i];
            if (kind == 0) break;
            if (kind == 1) {
                ++i;
                continue;
            }
            if (i + 1 >= hl) break;
            u8 l = t[i + 1];
            if (l < 2 || i + l > hl) break;
            if (kind == 2 && l == 4) return std::min<u16>(rd16(t + i + 2), kMss);
            i += l;
        }
        return 536;
    }

    void open_from_guest(TcpKey key, u16 gport, u32 vip, u16 vport, u32 seq, const u8* t, std::size_t hl, u32 win) {
        u32 real = real_of(vip);
        Tcp tmp;
        tmp.gport = gport;
        tmp.vip = vip;
        tmp.vport = vport;
        tmp.rcv_nxt = seq + 1;
        if (!real) {
            send_tcp(tmp, 0, kRst | kAck);
            return;
        }
        auto c = std::make_unique<Tcp>(tmp);
        c->s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (c->s == INVALID_SOCKET) {
            send_tcp(tmp, 0, kRst | kAck);
            return;
        }
        set_nonblocking(c->s);
        BOOL nodelay = TRUE;
        setsockopt(c->s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof nodelay);
        sockaddr_in to = sa(real, vport);
        int r = connect(c->s, reinterpret_cast<sockaddr*>(&to), sizeof to);
        if (r != 0 && WSAGetLastError() != WSAEWOULDBLOCK) {
            closesocket(c->s);
            send_tcp(tmp, 0, kRst | kAck);
            return;
        }
        c->iss = rand32();
        c->snd_una = c->snd_nxt = c->iss;
        c->gwin = win;
        c->mss = parse_mss(t, hl);
        c->st = St::Connecting;
        tcp_[key] = std::move(c);
    }

    void accept_forward(Listener& l) {
        for (;;) {
            SOCKET s = accept(l.s, nullptr, nullptr);
            if (s == INVALID_SOCKET) return;
            set_nonblocking(s);
            BOOL nodelay = TRUE;
            setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof nodelay);
            u16 vport = next_fwd_port_++;
            if (next_fwd_port_ < 40000) next_fwd_port_ = 40000;
            auto c = std::make_unique<Tcp>();
            c->s = s;
            c->gport = l.f.guest_port;
            c->vip = kGatewayIp;
            c->vport = vport;
            c->iss = rand32();
            c->snd_una = c->iss;
            c->st = St::SynToGuest;
            Tcp& ref = *c;
            tcp_[tcp_key(c->gport, c->vip, vport)] = std::move(c);
            send_syn(ref);
        }
    }

    // ---- TCP: host sockets -------------------------------------------------

    void flush_to_host(Tcp& c) {
        bool was_small = c.adv_win < c.mss;
        while (!c.to_host.empty()) {
            int n = send(c.s, c.to_host.data(), int(std::min<std::size_t>(c.to_host.size(), 1 << 20)), 0);
            if (n <= 0) {
                if (n < 0 && WSAGetLastError() != WSAEWOULDBLOCK) abort_tcp(c, true);
                break;
            }
            c.to_host.erase(0, std::size_t(n));
        }
        if (was_small && !c.dead && kOurWindow - c.to_host.size() >= c.mss) send_ack(c);  // window update
    }

    void tcp_socket_event(TcpKey key, SHORT rev) {
        auto it = tcp_.find(key);
        if (it == tcp_.end()) return;
        Tcp& c = *it->second;
        if (c.dead) return;
        if (c.st == St::Connecting) {
            if (rev & (POLLERR | POLLHUP)) {
                abort_tcp(c, true);
                return;
            }
            if (rev & POLLWRNORM) {
                c.st = St::SynAckSent;
                send_synack(c);
            }
            return;
        }
        if (rev & POLLWRNORM) flush_to_host(c);
        if (c.dead) return;
        if (rev & (POLLRDNORM | POLLHUP | POLLERR)) {
            char buf[65536];
            while (c.to_guest.size() < kToGuestCap && !c.host_eof) {
                int n = recv(c.s, buf, sizeof buf, 0);
                if (n > 0) {
                    c.to_guest.append(buf, std::size_t(n));
                } else if (n == 0) {
                    c.host_eof = true;
                } else {
                    if (WSAGetLastError() != WSAEWOULDBLOCK) {
                        abort_tcp(c, true);
                        return;
                    }
                    break;
                }
            }
            pump_to_guest(c);
        }
        maybe_finish(c);
    }

    Sink sink_;
    SOCKET wake_rx_ = INVALID_SOCKET, wake_tx_ = INVALID_SOCKET;
    std::mutex in_mu_;
    std::deque<std::vector<u8>> in_;
    std::map<TcpKey, std::unique_ptr<Tcp>> tcp_;
    std::map<u16, std::unique_ptr<Udp>> udp_;
    std::vector<Listener> listeners_;
    u16 next_fwd_port_ = 40000;
    u32 dns_ = 0;
    u32 seed_ = 1;
    HANDLE icmp_ = INVALID_HANDLE_VALUE;
    std::atomic<bool> stopping_{false};
    std::thread thread_;
};

Nat* g_nat = nullptr;

}  // namespace

bool start(Sink to_guest, const std::vector<Forward>& forwards, std::string* error) {
    auto* n = new Nat;
    if (!n->start(std::move(to_guest), forwards, error)) {
        delete n;
        return false;
    }
    g_nat = n;
    return true;
}

void from_guest(const std::uint8_t* frame, std::size_t len) {
    if (g_nat) g_nat->push(frame, len);
}

void stop() {
    if (!g_nat) return;
    g_nat->stop();
    // Left allocated: an ICMP worker may still hold a pointer to it.
}

std::string kernel_ip_arg() { return " ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off:10.0.2.3"; }

bool parse_forward(const std::string& spec, Forward* out) {
    Forward f;
    std::string s = spec;
    if (s.rfind("any:", 0) == 0) {
        f.any = true;
        s = s.substr(4);
    }
    if (s.rfind("tcp:", 0) == 0) s = s.substr(4);
    std::size_t c = s.find(':');
    if (c == std::string::npos) return false;
    int h = std::atoi(s.substr(0, c).c_str()), g = std::atoi(s.substr(c + 1).c_str());
    if (h <= 0 || h > 65535 || g <= 0 || g > 65535) return false;
    f.host_port = u16(h);
    f.guest_port = u16(g);
    *out = f;
    return true;
}

}  // namespace unet
