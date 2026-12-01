// User memory for Linux programs.
//
// One large address range (the arena) is reserved at startup; mmap hands
// out pieces of it with 4 KiB granularity. Mappings only *reserve* pages:
// the first touch raises an access violation and handle_fault() commits a
// 64 KiB chunk (clipped to the mapping) with the mapping's protection, so
// MAP_NORESERVE heaps, thread stacks and PROT_NONE guard areas cost nothing
// until used. Windows can commit, decommit and protect at 4 KiB inside a
// reservation, which is all Linux semantics need. MAP_FIXED requests
// outside the arena (non-PIE executables at 0x400000) reserve 64 KiB
// granules at the exact address.
//
// fork domains (see lx.hpp) live here too: the processes of a domain share
// address ranges, g_regions holds the resident member's mappings there, and
// writable pages in those ranges are kept read-only so that the first write
// after a swap can save the page for the members that still need it.
#include <algorithm>
#include <cstring>
#include <iterator>
#include <map>
#include <set>

#include "linux/lx.hpp"

namespace lx::mm {
namespace {

constexpr u64 kArenaSize = 1ull << 38;  // 256 GiB of address space
constexpr u64 kGranule = 64 * 1024;
constexpr u64 kNearRange = (1ull << 30) - (1ull << 20);  // within 1 GiB, what stub pools accept

struct Reg {
    u64 end;
    int prot;
    int flags;
    int kind;
    Process* owner;
};

CRITICAL_SECTION g_lock;
CONDITION_VARIABLE g_cv = CONDITION_VARIABLE_INIT;
std::map<u64, Reg> g_regions;
std::map<u64, std::pair<u64, Domain*>> g_cow;  // start -> (end, domain): ranges of domains with 2+ members
// Watched pages whose write-watch bit we reset: they may hold data although
// GetWriteWatch no longer reports them. Every other committed page of a
// watched range that it does not report was never written: it reads as zero.
std::set<u64> g_unwatched;
std::vector<Domain*> g_domains;
u64 g_arena = 0, g_arena_end = 0;
std::map<u64, u64> g_free;  // arena free ranges: start -> end
std::set<u64> g_outside;    // 64 KiB granules reserved outside the arena
// The low zone: placeholder reservations (start -> end) that keep Windows out
// of the addresses fixed-address executables are linked at. A chunk becomes
// granules in g_outside when a mapping first needs it.
constexpr u64 kLowStart = 0x10000, kLowEnd = 0x80000000, kLowChunk = 64ull << 20;
std::map<u64, u64> g_low;
std::atomic<u64> g_committed{0};

struct Lock {
    Lock() { EnterCriticalSection(&g_lock); }
    ~Lock() { LeaveCriticalSection(&g_lock); }
};

DWORD win_prot(int prot) {
    bool r = prot & abi::PROT_READ, w = prot & abi::PROT_WRITE, x = prot & abi::PROT_EXEC;
    if (x) return w ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    if (w) return PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

bool in_arena(u64 a, u64 b) { return a >= g_arena && b <= g_arena_end; }

// The copy-on-write domain covering a, or null; *seg_end is where that answer
// next changes (capped at b).
Domain* cow_at(u64 a, u64 b, u64* seg_end) {
    auto it = g_cow.upper_bound(a);
    if (it != g_cow.begin()) {
        auto prev = std::prev(it);
        if (prev->second.first > a) {
            *seg_end = std::min(b, prev->second.first);
            return prev->second.second;
        }
    }
    *seg_end = it == g_cow.end() ? b : std::min(b, it->first);
    return nullptr;
}

DWORD eff_prot(int prot, bool cow) { return win_prot(cow ? (prot & ~abi::PROT_WRITE) : prot); }

// f(start, end, cow) over [a, b) split where copy-on-write starts or stops.
template <class F>
void cow_segments(u64 a, u64 b, F f) {
    while (a < b) {
        u64 e;
        bool cow = cow_at(a, b, &e) != nullptr;
        f(a, e, cow);
        a = e;
    }
}

void arena_take(u64 a, u64 b) {
    auto it = g_free.upper_bound(a);
    if (it != g_free.begin()) --it;
    while (it != g_free.end() && it->first < b) {
        u64 s = it->first, e = it->second;
        if (e <= a) {
            ++it;
            continue;
        }
        it = g_free.erase(it);
        if (s < a) g_free[s] = a;
        if (e > b) g_free[b] = e;
    }
}

void arena_give(u64 a, u64 b) {
    if (a >= b) return;
    auto next = g_free.lower_bound(a);
    if (next != g_free.end() && next->first == b) {
        b = next->second;
        next = g_free.erase(next);
    }
    if (next != g_free.begin()) {
        auto prev = std::prev(next);
        if (prev->second == a) {
            prev->second = b;
            return;
        }
    }
    g_free[a] = b;
}

bool arena_is_free(u64 a, u64 b) {
    auto it = g_free.upper_bound(a);
    if (it == g_free.begin()) return false;
    --it;
    return it->first <= a && it->second >= b;
}

// Turns the low-zone chunk holding g (if any) into individually reserved,
// write-watched granules owned by g_outside.
bool take_low(u64 g) {
    auto it = g_low.upper_bound(g);
    if (it == g_low.begin()) return false;
    --it;
    if (g >= it->second) return false;
    u64 s = it->first, e = it->second;
    g_low.erase(it);
    VirtualFree(reinterpret_cast<void*>(s), 0, MEM_RELEASE);
    for (u64 x = s; x < e; x += kGranule)
        if (VirtualAlloc(reinterpret_cast<void*>(x), kGranule, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS))
            g_outside.insert(x);
    return g_outside.count(g) != 0;
}

bool reserve_outside(u64 a, u64 b) {
    for (u64 g = a & ~(kGranule - 1); g < b; g += kGranule) {
        if (g_outside.count(g)) continue;
        if (take_low(g)) continue;
        if (g < g_arena_end && g + kGranule > g_arena) return false;
        if (!VirtualAlloc(reinterpret_cast<void*>(g), kGranule, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS))
            return false;
        g_outside.insert(g);
    }
    return true;
}

// Splits the region containing `at` (if any) so that `at` is a boundary.
void split_at(u64 at) {
    auto it = g_regions.upper_bound(at);
    if (it == g_regions.begin()) return;
    --it;
    if (it->first < at && it->second.end > at) {
        Reg tail = it->second;
        it->second.end = at;
        g_regions[at] = tail;
    }
}

template <class F>
void for_each_committed(u64 a, u64 b, F f) {  // f(start, end) for committed sub-ranges
    while (a < b) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<void*>(a), &mbi, sizeof mbi)) return;
        u64 end = reinterpret_cast<u64>(mbi.BaseAddress) + mbi.RegionSize;
        if (end > b) end = b;
        if (mbi.State == MEM_COMMIT) f(a, end);
        a = end;
    }
}

template <class F>
void for_each_reserved(u64 a, u64 b, F f) {  // f(start, end) for reserved, uncommitted sub-ranges
    while (a < b) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(reinterpret_cast<void*>(a), &mbi, sizeof mbi)) return;
        u64 end = reinterpret_cast<u64>(mbi.BaseAddress) + mbi.RegionSize;
        if (end > b) end = b;
        if (mbi.State == MEM_RESERVE) f(a, end);
        a = end;
    }
}

bool commit(u64 a, u64 b, int prot) {
    bool ok = true;
    cow_segments(a, b, [&](u64 ca, u64 cb, bool cow) {
        for_each_reserved(ca, cb, [&](u64 s, u64 e) {
            if (VirtualAlloc(reinterpret_cast<void*>(s), e - s, MEM_COMMIT, eff_prot(prot, cow)))
                g_committed += e - s;
            else
                ok = false;
        });
    });
    return ok;
}

// Applies a mapping's protection to the committed pages of [a, b).
void set_prot(u64 a, u64 b, int prot) {
    cow_segments(a, b, [&](u64 ca, u64 cb, bool cow) {
        for_each_committed(ca, cb, [&](u64 s, u64 e) {
            DWORD old;
            VirtualProtect(reinterpret_cast<void*>(s), e - s, eff_prot(prot, cow), &old);
        });
    });
}

// ---- domain pages ----

Page read_page(u64 pg) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(reinterpret_cast<void*>(pg), &mbi, sizeof mbi) || mbi.State != MEM_COMMIT) return nullptr;
    DWORD old = 0, tmp;
    bool unreadable = (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0;
    if (unreadable) VirtualProtect(reinterpret_cast<void*>(pg), kPage, PAGE_READONLY, &old);
    const auto* src = reinterpret_cast<const std::uint64_t*>(pg);
    bool zero = true;
    for (u64 i = 0; i < kPage / 8; ++i)
        if (src[i]) {
            zero = false;
            break;
        }
    Page out;
    if (!zero) out = std::make_shared<const std::vector<std::uint8_t>>(reinterpret_cast<const std::uint8_t*>(pg),
                                                                       reinterpret_cast<const std::uint8_t*>(pg) + kPage);
    if (unreadable) VirtualProtect(reinterpret_cast<void*>(pg), kPage, old, &tmp);
    return out;
}

void write_page(u64 pg, const Page& data) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(reinterpret_cast<void*>(pg), &mbi, sizeof mbi)) return;
    if (mbi.State == MEM_RESERVE) {
        if (!data) return;  // reserved pages read as zero already
        if (!VirtualAlloc(reinterpret_cast<void*>(pg), kPage, MEM_COMMIT, PAGE_READWRITE)) return;
        g_committed += kPage;
    } else if (mbi.State == MEM_COMMIT) {
        DWORD old;
        VirtualProtect(reinterpret_cast<void*>(pg), kPage, PAGE_READWRITE, &old);
    } else {
        return;
    }
    if (data) std::memcpy(reinterpret_cast<void*>(pg), data->data(), kPage);
    else std::memset(reinterpret_cast<void*>(pg), 0, kPage);
}

// Before page pg changes: every non-resident member (but `except`) that still
// relies on memory for pg gets its own copy.
void save_for_others(Domain* d, u64 pg, Process* except) {
    Page copy;
    bool have = false;
    for (Process* m : d->members) {
        if (m == d->resident || m == except || m->view.pages.count(pg)) continue;
        if (!have) {
            copy = read_page(pg);
            have = true;
        }
        m->view.pages.emplace(pg, copy);
    }
}

// Saves every committed page of [a, b) that lies in a copy-on-write range.
void save_range(u64 a, u64 b) {
    cow_segments(a, b, [&](u64 ca, u64 cb, bool cow) {
        if (!cow) return;
        u64 e;
        Domain* d = cow_at(ca, cb, &e);
        for_each_committed(ca, cb, [&](u64 s, u64 t) {
            for (u64 pg = s; pg < t; pg += kPage) save_for_others(d, pg, nullptr);
        });
    });
}

bool in_cow(u64 a, u64 b) {
    u64 e;
    if (cow_at(a, b, &e)) return true;
    return e < b;
}

void decommit(u64 a, u64 b) {
    // One call per committed run: outside the arena every 64 KiB granule is a
    // reservation of its own, and VirtualFree fails on a range spanning two,
    // which would leave the old contents for the next mapping there.
    std::vector<std::pair<u64, u64>> runs;
    for_each_committed(a, b, [&](u64 s, u64 e) { runs.emplace_back(s, e); });
    for (Domain* d : g_domains)
        d->hot_mem.erase(d->hot_mem.lower_bound(a), d->hot_mem.lower_bound(b));
    g_unwatched.erase(g_unwatched.lower_bound(a), g_unwatched.lower_bound(b));
    for (auto [s, e] : runs)
        if (VirtualFree(reinterpret_cast<void*>(s), e - s, MEM_DECOMMIT)) g_committed -= e - s;
}

// Removes [a, b) from the region map: decommits and returns arena space.
void drop_range(u64 a, u64 b) {
    split_at(a);
    split_at(b);
    auto it = g_regions.lower_bound(a);
    while (it != g_regions.end() && it->first < b) {
        u64 s = it->first, e = it->second.end;
        if (in_cow(s, e)) {
            // Other members still map these addresses: keep them taken and
            // the trap sites known, and save the contents they rely on.
            save_range(s, e);
            decommit(s, e);
        } else {
            decommit(s, e);
            patch::forget(s, e);
            if (in_arena(s, e)) arena_give(s, e);
        }
        it = g_regions.erase(it);
    }
}

bool owned_by(const Reg& r, Process* p) { return r.owner == p; }

// Accessible anonymous memory is committed up front, not on first touch:
// Windows delivers an exception by writing a frame below the faulting rsp,
// so a fault taken while the Linux stack below rsp is uncommitted would kill
// the whole process. (Commit charge is not RAM; pages stay demand-zero.)
bool eager(int prot, int flags, int kind, u64 len) {
    if (!prot || kind == kFile) return false;
    return !((flags & abi::MAP_NORESERVE) && len > (256ull << 20));
}

// Calls f(page) for every page in [a, b) written since it was reserved or last reset.
template <class F>
void written_pages(u64 a, u64 b, F f, DWORD flags = 0) {
    std::vector<void*> buf(4096);
    while (a < b) {
        u64 end = b;
        if (!in_arena(a, b)) end = std::min(b, (a & ~(kGranule - 1)) + kGranule);  // one reservation per granule
        u64 cur = a;
        while (cur < end) {
            ULONG_PTR count = buf.size();
            ULONG gran = 0;
            if (GetWriteWatch(flags, reinterpret_cast<void*>(cur), end - cur, buf.data(), &count, &gran) != 0) {
                for (; cur < end; cur += kPage) f(cur);  // not watched: assume all written
                break;
            }
            for (ULONG_PTR i = 0; i < count; ++i) f(reinterpret_cast<u64>(buf[i]));
            if (count < buf.size()) break;
            cur = reinterpret_cast<u64>(buf[count - 1]) + kPage;
        }
        a = end;
    }
}

}  // namespace

void init() {
    InitializeCriticalSectionAndSpinCount(&g_lock, 4000);
    // Write watching tells fork snapshots which pages were ever written.
    void* a = VirtualAlloc(nullptr, kArenaSize, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS);
    if (!a) a = VirtualAlloc(nullptr, kArenaSize / 16, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS);
    g_arena = reinterpret_cast<u64>(a);
    g_arena_end = g_arena + (a ? kArenaSize : 0);
    MEMORY_BASIC_INFORMATION mbi;
    if (a && VirtualQuery(a, &mbi, sizeof mbi)) g_arena_end = g_arena + mbi.RegionSize;
    // Leave the first 64 KiB unused so that no mapping starts at the arena base.
    if (a) g_free[g_arena + kGranule] = g_arena_end;
}

u64 reserve(u64 len, u64 hint, u64 close_to, u64 align) {
    Lock l;
    len = page_up(len);
    if (align < kPage) align = kPage;
    if (hint && in_arena(hint, hint + len) && (hint & (align - 1)) == 0 && arena_is_free(hint, hint + len)) {
        arena_take(hint, hint + len);
        return hint;
    }
    u64 lo = g_arena, hi = g_arena_end;
    if (close_to) {
        lo = close_to > kNearRange ? close_to - kNearRange : 0;
        hi = close_to + kNearRange;
        // The free range nearest to close_to, so the next callers find room too.
        u64 best = 0, best_d = ~0ull;
        auto it = g_free.upper_bound(lo);
        if (it != g_free.begin()) --it;  // it may reach past lo
        for (; it != g_free.end() && it->first < hi; ++it) {
            u64 s = std::max(it->first, lo), e = std::min(it->second, hi);
            if (e <= s || e - s < len) continue;
            u64 want = close_to < s ? s : (close_to + len > e ? e - len : close_to);
            u64 a = want & ~(align - 1);
            if (a < s) a = (s + align - 1) & ~(align - 1);
            if (a + len > e) continue;
            u64 d = a > close_to ? a - close_to : close_to - a;
            if (d < best_d) {
                best_d = d;
                best = a;
            }
        }
        if (best) {
            arena_take(best, best + len);
            return best;
        }
        // Code in the low zone (a fixed-address executable): a free spot there.
        if (close_to < kLowEnd + kNearRange) {
            u64 g0 = close_to & ~(kGranule - 1);
            u64 n = (len + kGranule - 1) / kGranule;
            auto unmapped = [&](u64 x) {
                if (x < kLowStart || x + n * kGranule > kLowEnd) return false;
                auto r = g_regions.lower_bound(x);
                if (r != g_regions.end() && r->first < x + n * kGranule) return false;
                if (r != g_regions.begin() && std::prev(r)->second.end > x) return false;
                if (in_cow(x, x + n * kGranule)) return false;  // another member's addresses
                for (u64 k = 0; k < n; ++k) {
                    u64 g = x + k * kGranule;
                    if (!g_outside.count(g) && !take_low(g)) return false;
                }
                return true;
            };
            for (u64 d = 0; d < kNearRange; d += kGranule) {
                if (unmapped(g0 + d)) return g0 + d;
                if (d && g0 >= d && unmapped(g0 - d)) return g0 - d;
            }
        }
        return 0;
    }
    for (auto& [s, e] : g_free) {
        if (e <= lo) continue;
        if (s >= hi) break;
        u64 a = (std::max(s, lo) + align - 1) & ~(align - 1);
        if (a + len <= e && a + len <= hi) {
            arena_take(a, a + len);
            return a;
        }
    }
    return 0;
}

i64 map(Process* p, u64 addr, u64 len, int prot, int flags, int kind, bool populate) {
    if (len == 0) return -abi::EINVAL;
    len = page_up(len);
    bool fixed = (flags & (abi::MAP_FIXED | abi::MAP_FIXED_NOREPLACE)) != 0;
    if (fixed) {
        if (addr & (kPage - 1)) return -abi::EINVAL;
        Lock l;
        u64 a = addr, b = addr + len;
        if (flags & abi::MAP_FIXED_NOREPLACE) {
            auto it = g_regions.upper_bound(a);
            if (it != g_regions.begin() && std::prev(it)->second.end > a) return -abi::EEXIST;
            if (it != g_regions.end() && it->first < b) return -abi::EEXIST;
        }
        drop_range(a, b);
        if (in_cow(a, b)) {  // addresses of the domain this view had unmapped: start from zero
            save_range(a, b);
            decommit(a, b);
        }
        if (in_arena(a, b)) {
            arena_take(a, b);
        } else if (a < g_arena_end && b > g_arena) {
            return -abi::ENOMEM;  // straddles the arena edge
        } else if (!reserve_outside(a, b)) {
            return -abi::ENOMEM;
        }
        g_regions[a] = Reg{b, prot, flags, kind, p};
        if ((populate && prot) || eager(prot, flags, kind, len)) commit(a, b, prot);
        return static_cast<i64>(a);
    }
    u64 a = reserve(len, addr ? page_down(addr) : 0);
    if (!a) return -abi::ENOMEM;
    Lock l;
    g_regions[a] = Reg{a + len, prot, flags, kind, p};
    if ((populate && prot) || eager(prot, flags, kind, len)) commit(a, a + len, prot);
    return static_cast<i64>(a);
}

i64 unmap(Process* p, u64 addr, u64 len) {
    if ((addr & (kPage - 1)) || len == 0) return -abi::EINVAL;
    u64 a = addr, b = addr + page_up(len);
    Lock l;
    split_at(a);
    split_at(b);
    auto it = g_regions.lower_bound(a);
    while (it != g_regions.end() && it->first < b) {
        u64 s = it->first, e = it->second.end;
        if (p->lender && !owned_by(it->second, p)) {  // a vfork child unmapping its parent's memory: no-op
            ++it;
            continue;
        }
        if (in_cow(s, e)) {  // other members of the domain still map it: only this view loses it
            it = g_regions.erase(it);
            continue;
        }
        decommit(s, e);
        patch::forget(s, e);
        if (in_arena(s, e)) arena_give(s, e);
        it = g_regions.erase(it);
    }
    return 0;
}

i64 protect(Process* p, u64 addr, u64 len, int prot) {
    if (addr & (kPage - 1)) return -abi::EINVAL;
    u64 a = addr, b = addr + page_up(len);
    Lock l;
    // Linux requires the whole range to be mapped.
    for (u64 cur = a; cur < b;) {
        auto it = g_regions.upper_bound(cur);
        if (it == g_regions.begin()) return -abi::ENOMEM;
        --it;
        if (it->second.end <= cur) return -abi::ENOMEM;
        cur = it->second.end;
    }
    split_at(a);
    split_at(b);
    for (auto it = g_regions.lower_bound(a); it != g_regions.end() && it->first < b; ++it) {
        it->second.prot = prot;
        set_prot(it->first, it->second.end, prot);
        if (eager(prot, it->second.flags, it->second.kind, it->second.end - it->first))
            commit(it->first, it->second.end, prot);
    }
    return 0;
}

void unreserve(u64 a, u64 b) {
    Lock l;
    if (a < b && in_arena(a, b)) arena_give(a, b);
}

bool commit_for_host(u64 addr, u64 len) {
    u64 a = page_down(addr), b = page_up(addr + len);
    Lock l;
    bool ok = true;
    for (u64 cur = a; cur < b;) {
        auto it = g_regions.upper_bound(cur);
        if (it == g_regions.begin()) return false;
        --it;
        if (it->second.end <= cur) return false;
        u64 e = std::min(it->second.end, b);
        ok &= commit(cur, e, abi::PROT_READ | abi::PROT_WRITE);
        save_range(cur, e);  // the host is about to write here
        for_each_committed(cur, e, [&](u64 s, u64 t) {
            DWORD old;
            VirtualProtect(reinterpret_cast<void*>(s), t - s, PAGE_READWRITE, &old);
        });
        cur = e;
    }
    return ok;
}

void reapply_protection(u64 addr, u64 len) {
    u64 a = page_down(addr), b = page_up(addr + len);
    Lock l;
    for (auto it = g_regions.upper_bound(a); it != g_regions.begin();) {
        --it;
        if (it->second.end > a) a = it->first;
        break;
    }
    for (auto it = g_regions.lower_bound(a); it != g_regions.end() && it->first < b; ++it) {
        u64 s0 = std::max(it->first, page_down(addr)), e0 = std::min(it->second.end, b);
        set_prot(s0, e0, it->second.prot);
    }
}

bool is_mapped(u64 addr, u64 len, int need_prot) {
    u64 a = page_down(addr), b = page_up(addr + (len ? len : 1));
    Lock l;
    for (u64 cur = a; cur < b;) {
        auto it = g_regions.upper_bound(cur);
        if (it == g_regions.begin()) return false;
        --it;
        if (it->second.end <= cur) return false;
        if ((it->second.prot & need_prot) != need_prot) return false;
        cur = it->second.end;
    }
    return true;
}

bool handle_fault(u64 addr) {
    if (!g_arena) return false;
    Lock l;
    auto it = g_regions.upper_bound(addr);
    if (it == g_regions.begin()) return false;
    --it;
    if (addr >= it->second.end || it->second.prot == 0) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(reinterpret_cast<void*>(addr), &mbi, sizeof mbi) || mbi.State != MEM_RESERVE) return false;
    u64 s = std::max(it->first, addr & ~(kGranule - 1));
    u64 e = std::min(it->second.end, (addr & ~(kGranule - 1)) + kGranule);
    return commit(s, e, it->second.prot);
}

void release_all(Process* p) {
    Lock l;
    for (auto it = g_regions.begin(); it != g_regions.end();) {
        if (it->second.owner != p || in_cow(it->first, it->second.end)) {
            ++it;
            continue;
        }
        u64 s = it->first, e = it->second.end;
        decommit(s, e);
        patch::forget(s, e);
        if (in_arena(s, e)) arena_give(s, e);
        it = g_regions.erase(it);
    }
}

std::string maps_text(Process* p) {
    Lock l;
    std::string out;
    char line[160];
    for (auto& [a, r] : g_regions) {
        if (r.owner != p && !(p->lender && r.owner == p->lender)) continue;
        if (r.kind == kStubs) continue;
        const char* name = r.kind == kStack ? "[stack]" : r.kind == kBrk ? "[heap]" : "";
        if (r.kind == kImage && !p->exe.empty()) name = p->exe.c_str();
        int n = std::snprintf(line, sizeof line, "%08llx-%08llx %c%c%c%c 00000000 00:00 0", static_cast<unsigned long long>(a),
                              static_cast<unsigned long long>(r.end), (r.prot & abi::PROT_READ) ? 'r' : '-',
                              (r.prot & abi::PROT_WRITE) ? 'w' : '-', (r.prot & abi::PROT_EXEC) ? 'x' : '-',
                              (r.flags & abi::MAP_SHARED) ? 's' : 'p');
        out.append(line, static_cast<std::size_t>(n));
        if (*name) {
            out.append(n < 73 ? static_cast<std::size_t>(73 - n) : 1, ' ');
            out += name;
        }
        out += '\n';
    }
    return out;
}

bool region_info(u64 addr, Region* out) {
    Lock l;
    auto it = g_regions.upper_bound(addr);
    if (it == g_regions.begin()) return false;
    --it;
    if (addr >= it->second.end) return false;
    out->start = it->first;
    out->end = it->second.end;
    out->prot = it->second.prot;
    out->flags = it->second.flags;
    out->kind = it->second.kind;
    out->owner = it->second.owner;
    return true;
}

bool range_free(u64 a, u64 b) {
    Lock l;
    auto it = g_regions.lower_bound(a);
    if (it != g_regions.end() && it->first < b) return false;
    if (it != g_regions.begin() && std::prev(it)->second.end > a) return false;
    if (in_arena(a, b)) return arena_is_free(a, b);
    return !(a < g_arena_end && b > g_arena);
}

void zero(u64 addr, u64 len) {
    u64 a = page_up(addr), b = page_down(addr + len);
    if (a >= b) return;
    Lock l;
    // Only private anonymous memory may lose its contents.
    for (u64 cur = a; cur < b;) {
        auto it = g_regions.upper_bound(cur);
        if (it == g_regions.begin()) return;
        --it;
        if (it->second.end <= cur) return;
        u64 e = std::min(it->second.end, b);
        if (it->second.kind != kFile && !(it->second.flags & abi::MAP_SHARED)) {
            save_range(cur, e);
            decommit(cur, e);
            if (eager(it->second.prot, it->second.flags, it->second.kind, it->second.end - it->first))
                commit(cur, e, it->second.prot);
        }
        cur = e;
    }
}

u64 committed_bytes() { return g_committed.load(); }

// ---- fork domains ----------------------------------------------------------------

namespace {

void add_interval(std::map<u64, u64>& m, u64 a, u64 b) {
    auto it = m.upper_bound(a);
    if (it != m.begin()) {
        auto prev = std::prev(it);
        if (prev->second >= a) {
            a = prev->first;
            b = std::max(b, prev->second);
            m.erase(prev);
        }
    }
    it = m.lower_bound(a);
    while (it != m.end() && it->first <= b) {
        b = std::max(b, it->second);
        it = m.erase(it);
    }
    m[a] = b;
}

void add_range(Domain* d, u64 a, u64 b) { add_interval(d->ranges, a, b); }

// Copy-on-write covers the ranges minus the stacks.
void cow_update(Domain* d) {
    for (auto it = g_cow.begin(); it != g_cow.end();)
        it = it->second.second == d ? g_cow.erase(it) : std::next(it);
    if (d->members.size() < 2) return;
    for (auto& [a, b] : d->ranges) {
        u64 cur = a;
        auto h = d->hot.upper_bound(a);
        if (h != d->hot.begin()) --h;
        for (; h != d->hot.end() && h->first < b; ++h) {
            if (h->second <= cur) continue;
            if (h->first > cur) g_cow[cur] = {h->first, d};
            cur = h->second;
        }
        if (cur < b) g_cow[cur] = {b, d};
    }
}

// Brings hot_mem up to date: pages written since the last call are read again,
// as are committed stack pages it does not know yet. Stacks are committed
// whole but mostly never touched; those pages are recorded as zero without
// being read, which would fault each one in.
void refresh_hot(Domain* d) {
    for (auto& [a, b] : d->hot) {
        written_pages(a, b, [&](u64 pg) {
            d->hot_mem.erase(pg);
            g_unwatched.insert(pg);
        }, WRITE_WATCH_FLAG_RESET);
        for_each_committed(a, b, [&](u64 s, u64 e) {
            auto it = d->hot_mem.lower_bound(s);
            auto w = g_unwatched.lower_bound(s);
            for (u64 pg = s; pg < e; pg += kPage) {
                if (it != d->hot_mem.end() && it->first == pg) {
                    ++it;
                    continue;
                }
                while (w != g_unwatched.end() && *w < pg) ++w;
                bool data = w != g_unwatched.end() && *w == pg;
                it = std::next(d->hot_mem.emplace_hint(it, pg, data ? read_page(pg) : nullptr));
            }
        });
    }
}

void reset_hot_watch(Domain* d) {
    for (auto& [a, b] : d->hot) written_pages(a, b, [](u64 pg) { g_unwatched.insert(pg); }, WRITE_WATCH_FLAG_RESET);
}

// m gets its own copy of every committed stack page of the domain.
void save_hot(Domain* d, Process* m) {
    refresh_hot(d);
    for (auto& [pg, data] : d->hot_mem) m->view.pages.emplace(pg, data);
}

// The resident's mappings inside the domain ranges, removed from g_regions when `take`.
std::vector<SavedRegion> collect(Domain* d, bool take) {
    std::vector<SavedRegion> v;
    for (auto& [a, b] : d->ranges) {
        if (take) {
            split_at(a);
            split_at(b);
        }
        auto it = g_regions.lower_bound(a);
        if (!take && it != g_regions.begin() && std::prev(it)->second.end > a) --it;
        while (it != g_regions.end() && it->first < b) {
            const Reg& r = it->second;
            v.push_back({std::max(it->first, a), std::min(r.end, b), r.prot, r.flags, r.kind});
            it = take ? g_regions.erase(it) : std::next(it);
        }
    }
    return v;
}

void install(const std::vector<SavedRegion>& v, Process* owner) {
    for (const SavedRegion& r : v) g_regions[r.start] = Reg{r.end, r.prot, r.flags, r.kind, owner};
    for (const SavedRegion& r : v) set_prot(r.start, r.end, r.prot);
}

void dissolve(Domain* d) {
    Process* z = d->members.front();
    if (d->resident != z) dom_swap(z);
    cow_update(d);  // fewer than two members: no copy-on-write
    for (auto& [a, b] : d->ranges) {
        // What z does not map in the ranges goes back to the free arena.
        u64 cur = a;
        auto it = g_regions.lower_bound(a);
        if (it != g_regions.begin() && std::prev(it)->second.end > a) cur = std::prev(it)->second.end;
        auto give = [&](u64 s, u64 e) {
            if (s >= e) return;
            decommit(s, e);
            patch::forget(s, e);
            if (in_arena(s, e)) arena_give(s, e);
        };
        for (; it != g_regions.end() && it->first < b; ++it) {
            give(cur, it->first);
            cur = std::max(cur, it->second.end);
            set_prot(it->first, std::min(it->second.end, b), it->second.prot);
        }
        give(cur, b);
    }
    z->dom = nullptr;
    z->view = View{};
    g_domains.erase(std::remove(g_domains.begin(), g_domains.end(), d), g_domains.end());
    delete d;
}

}  // namespace

void lock() { EnterCriticalSection(&g_lock); }
void unlock() { LeaveCriticalSection(&g_lock); }
void wait_domain(DWORD ms) { SleepConditionVariableCS(&g_cv, &g_lock, ms); }
void wake_domain() { WakeAllConditionVariable(&g_cv); }

void dom_fork(Process* p, Process* c, const std::vector<std::pair<u64, u64>>& hot_stacks) {
    Lock l;
    Domain* d = p->dom;
    if (!d) {
        d = new Domain;
        d->members.push_back(p);
        d->resident = p;
        p->dom = d;
        g_domains.push_back(d);
    }
    // p's private mappings join the shared ranges; MAP_SHARED memory stays truly shared.
    std::vector<std::pair<u64, u64>> add;
    for (auto& [a, r] : g_regions)
        if (r.owner == p && !(r.flags & abi::MAP_SHARED)) add.emplace_back(a, r.end);
    for (auto& [a, b] : add) add_range(d, a, b);
    for (const auto& [a, b] : hot_stacks)
        if (a < b) add_interval(d->hot, a, b);
    c->view = View{};
    c->view.regions = collect(d, false);
    for (const SavedRegion& r : c->view.regions)
        if (r.kind == kStack || (r.flags & (abi::MAP_STACK | abi::MAP_GROWSDOWN))) add_interval(d->hot, r.start, r.end);
    c->dom = d;
    d->members.push_back(c);
    cow_update(d);
    save_hot(d, c);
    for (const SavedRegion& r : c->view.regions)
        if (r.prot & abi::PROT_WRITE) set_prot(r.start, r.end, r.prot);
}

bool dom_share(Process* p, u64 a, u64 b, const std::vector<std::pair<u64, u64>>& alt) {
    Lock l;
    if (p->lender || p->dom) return false;
    // Who is in the way: a live mapping of another process, or a domain's ranges.
    Process* q = nullptr;
    auto it = g_regions.upper_bound(a);
    if (it != g_regions.begin() && std::prev(it)->second.end > a) --it;
    for (; it != g_regions.end() && it->first < b; ++it) {
        if (it->second.owner == p) continue;
        if (q && it->second.owner != q) return false;
        q = it->second.owner;
    }
    Domain* d = nullptr;
    for (u64 cur = a, e; cur < b; cur = e) {
        Domain* x = cow_at(cur, b, &e);
        if (x && d && x != d) return false;
        if (x) d = x;
    }
    if (q && q->dom) {
        if (d && d != q->dom) return false;
        d = q->dom;
    }
    if (!q && !d) return false;
    if (!d) {
        d = new Domain;
        d->members.push_back(q);
        d->resident = q;
        q->dom = d;
        g_domains.push_back(d);
    }
    // The resident's private mappings outside the arena join the ranges: the
    // image, its brk and stub pools are what a second instance maps again.
    std::vector<std::pair<u64, u64>> add{{a, b}};
    for (auto& [s, r] : g_regions)
        if (r.owner != p && r.owner->dom == d && !(r.flags & abi::MAP_SHARED) && !in_arena(s, r.end))
            add.emplace_back(s, r.end);
    for (auto& [s, e] : add) add_range(d, s, e);
    for (auto [s, e] : alt) {
        s = page_down(s);
        e = page_up(e);
        for (auto& [rs, re] : d->ranges)
            if (s < re && e > rs) add_interval(d->hot, std::max(s, rs), std::min(e, re));
    }
    p->view = View{};
    p->dom = d;
    d->members.push_back(p);
    cow_update(d);
    refresh_hot(d);
    for (const SavedRegion& r : collect(d, false))
        if (r.prot & abi::PROT_WRITE) set_prot(r.start, r.end, r.prot);
    // Take over once the resident's threads are blocked (they bounce, see dom::in_domain).
    ++d->waiting;
    while (p->dom == d && d->resident != p) {
        if (!d->resident || d->resident->active == 0) {
            dom_swap(p);
            break;
        }
        wait_domain(50);
    }
    if (p->dom == d) --d->waiting;
    wake_domain();
    return true;
}

void dom_swap(Process* x) {
    Lock l;
    Domain* d = x->dom;
    if (!d || d->resident == x) return;
    Process* r = d->resident;
    d->resident = nullptr;  // from here on save_for_others covers the old resident too
    if (r) save_hot(d, r);
    else refresh_hot(d);
    for (auto& [pg, data] : x->view.pages) {
        auto h = d->hot_mem.find(pg);
        if (h != d->hot_mem.end()) {
            if (h->second == data) continue;  // the same copy: memory holds it already
            h->second = data;
        }
        save_for_others(d, pg, x);
        write_page(pg, data);
    }
    x->view.pages.clear();
    reset_hot_watch(d);  // our own writes above
    std::vector<SavedRegion> old = collect(d, true);
    if (r) r->view.regions = std::move(old);
    install(x->view.regions, x);
    x->view.regions.clear();
    d->resident = x;
}

void dom_leave(Process* p) {
    Lock l;
    Domain* d = p->dom;
    if (!d) return;
    if (d->resident == p) {
        collect(d, true);  // its mappings go; memory keeps its contents for the others
        d->resident = nullptr;
    }
    d->members.erase(std::remove(d->members.begin(), d->members.end(), p), d->members.end());
    p->view = View{};
    p->dom = nullptr;
    if (d->members.size() == 1) {
        dissolve(d);
    } else if (d->members.empty()) {
        cow_update(d);
        g_domains.erase(std::remove(g_domains.begin(), g_domains.end(), d), g_domains.end());
        delete d;
    }
    wake_domain();
}

bool cow_fault(u64 addr) {
    u64 pg = page_down(addr);
    Lock l;
    u64 e;
    Domain* d = cow_at(pg, pg + kPage, &e);
    if (!d || !d->resident) return false;
    auto it = g_regions.upper_bound(pg);
    if (it == g_regions.begin()) return false;
    --it;
    if (pg >= it->second.end || !(it->second.prot & abi::PROT_WRITE)) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(reinterpret_cast<void*>(pg), &mbi, sizeof mbi) || mbi.State != MEM_COMMIT) return false;
    save_for_others(d, pg, nullptr);
    DWORD old;
    VirtualProtect(reinterpret_cast<void*>(pg), kPage, win_prot(it->second.prot), &old);
    return true;
}

}  // namespace lx::mm

namespace lx {
void hold_low_zone() {
    // Each 64 MiB chunk, or the free parts of it where Windows already has
    // something (process parameters and the like sit at the very bottom).
    for (u64 c = 0; c < mm::kLowEnd; c += mm::kLowChunk) {
        u64 a = c < mm::kLowStart ? mm::kLowStart : c, end = c + mm::kLowChunk;
        while (a < end) {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQuery(reinterpret_cast<void*>(a), &mbi, sizeof mbi)) break;
            u64 re = std::min<u64>(reinterpret_cast<u64>(mbi.BaseAddress) + mbi.RegionSize, end);
            if (mbi.State == MEM_FREE) {
                u64 s = (a + mm::kGranule - 1) & ~(mm::kGranule - 1), e = re & ~(mm::kGranule - 1);
                if (s < e && VirtualAlloc(reinterpret_cast<void*>(s), e - s, MEM_RESERVE, PAGE_NOACCESS)) mm::g_low[s] = e;
            }
            a = re;
        }
    }
}
}  // namespace lx
