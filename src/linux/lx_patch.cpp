// Syscall patching.
//
// Every `syscall` (0F 05) in Linux code is found by decoding the executable
// sections of each module as it is mapped, before the code can run. Two
// rewrites are used:
//
//   jump  When the instruction in front of the syscall is at least 5 bytes
//         long and can run elsewhere (not a branch; rip-relative operands
//         are re-based), it is moved into a per-site stub and replaced by
//         `jmp stub`. The stub switches to the host stack and calls
//         lx_syscall_entry; on return it switches back and jumps to the
//         instruction after the syscall. The syscall itself becomes `ud2`,
//         so a branch that lands on it directly still works (see trap).
//   trap  Otherwise the syscall becomes `ud2`. The vectored exception
//         handler sends such a thread to a shared trap stub that does the
//         same as a site stub but resumes at an address stored in the TEB.
//         Windows' exception dispatch writes below the faulting rsp, so this
//         path clobbers the red zone; it is the rare fallback.
//
// Stubs live in 64 KiB pools within rel32 reach of the code they serve. A
// pool starts with an absolute jump to lx_syscall_entry, which the stubs
// call.
#include <intrin.h>

#include <cstring>
#include <set>

#include "linux/lx.hpp"
#include "linux/x86_decode.hpp"
#include "syscall_nr.hpp"

extern "C" {
std::uint64_t lx_slot_saved = 0, lx_slot_host = 0, lx_slot_resume = 0, lx_xsave_size = 0;
void* lx_exit_thunk = nullptr;
}

namespace lx::patch {
namespace {

constexpr u64 kPoolSize = 64 * 1024;
constexpr u64 kSlot = 64;
constexpr u64 kPoolHeader = 16;

CRITICAL_SECTION g_lock;
std::set<u64> g_traps;
u64 g_trap_stub = 0;
u64 g_trap_ret = 0;

struct Lock {
    Lock() { EnterCriticalSection(&g_lock); }
    ~Lock() { LeaveCriticalSection(&g_lock); }
};

u64 teb_slot() {
    DWORD idx = TlsAlloc();
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64) return 0;
    return 0x1480 + static_cast<u64>(idx) * 8;
}

void put32(std::uint8_t*& p, std::uint32_t v) {
    std::memcpy(p, &v, 4);
    p += 4;
}
void put64(std::uint8_t*& p, u64 v) {
    std::memcpy(p, &v, 8);
    p += 8;
}
// mov %rsp,%gs:slot / mov %gs:slot,%rsp
void mov_rsp_to_gs(std::uint8_t*& p, u64 slot) {
    const std::uint8_t op[] = {0x65, 0x48, 0x89, 0x24, 0x25};
    std::memcpy(p, op, 5);
    p += 5;
    put32(p, static_cast<std::uint32_t>(slot));
}
void mov_gs_to_rsp(std::uint8_t*& p, u64 slot) {
    const std::uint8_t op[] = {0x65, 0x48, 0x8b, 0x24, 0x25};
    std::memcpy(p, op, 5);
    p += 5;
    put32(p, static_cast<std::uint32_t>(slot));
}
void jmp_gs(std::uint8_t*& p, u64 slot) {
    const std::uint8_t op[] = {0x65, 0xff, 0x24, 0x25};
    std::memcpy(p, op, 4);
    p += 4;
    put32(p, static_cast<std::uint32_t>(slot));
}

bool fits32(i64 v) { return v >= INT32_MIN && v <= INT32_MAX; }

// Free 64 KiB-aligned address range near `code` outside the arena (code
// loaded at a fixed address far from it, like a non-PIE executable).
u64 find_free_near(u64 code) {
    constexpr u64 kGran = 64 * 1024;
    constexpr u64 kReach = 1ull << 30;
    for (int dir = 0; dir < 2; ++dir) {
        u64 a = (code & ~(kGran - 1)) + (dir == 0 ? kGran : 0);
        if (dir == 1) a -= kGran;
        for (int i = 0; i < 16384; ++i) {
            if (a < 0x10000 || (dir == 0 ? a - code : code - a) > kReach) break;
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQuery(reinterpret_cast<void*>(a), &mbi, sizeof mbi)) break;
            u64 rs = reinterpret_cast<u64>(mbi.BaseAddress), re = rs + mbi.RegionSize;
            if (mbi.State == MEM_FREE) {
                u64 c = dir == 0 ? (std::max(a, rs) + kGran - 1) & ~(kGran - 1) : (re - kPoolSize) & ~(kGran - 1);
                if (c >= rs && c + kPoolSize <= re && c >= 0x10000) return c;
            }
            // Whole regions at a time, not one granule per query.
            if (dir == 0) a = (re + kGran - 1) & ~(kGran - 1);
            else if (rs < kGran) break;
            else a = (rs - 1) & ~(kGran - 1);
        }
    }
    return 0;
}

// A 64-byte stub slot within rel32 reach of `code`, or 0.
u64 alloc_slot(Process* p, u64 code, u64* pool_base) {
    for (auto& [base, used] : p->stub_pools) {
        if (used + kSlot > kPoolSize) continue;
        i64 d = static_cast<i64>(base - code);
        if (d > -(1ll << 30) && d < (1ll << 30)) {
            u64 s = base + used;
            used += kSlot;
            *pool_base = base;
            return s;
        }
    }
    // A failed search costs a scan of the address space: remember it.
    for (u64 miss : p->stub_misses)
        if ((miss > code ? miss - code : code - miss) < (64ull << 20)) return 0;
    u64 base = mm::reserve(kPoolSize, 0, code, 64 * 1024);
    i64 m;
    if (base) {
        m = mm::map(p, base, kPoolSize, abi::PROT_READ | abi::PROT_WRITE | abi::PROT_EXEC,
                    abi::MAP_PRIVATE | abi::MAP_ANONYMOUS | abi::MAP_FIXED, mm::kStubs, true);
    } else {
        base = find_free_near(code);
        if (!base) {
            p->stub_misses.push_back(code);
            return 0;
        }
        m = mm::map(p, base, kPoolSize, abi::PROT_READ | abi::PROT_WRITE | abi::PROT_EXEC,
                    abi::MAP_PRIVATE | abi::MAP_ANONYMOUS | abi::MAP_FIXED, mm::kStubs, true);
    }
    if (m < 0) return 0;
    auto* q = reinterpret_cast<std::uint8_t*>(base);
    q[0] = 0xff;  // jmp *0(%rip)
    q[1] = 0x25;
    std::memset(q + 2, 0, 4);
    u64 target = reinterpret_cast<u64>(&lx_syscall_entry);
    std::memcpy(q + 6, &target, 8);
    p->stub_pools.emplace_back(base, kPoolHeader + kSlot);
    *pool_base = base;
    return base + kPoolHeader;
}

void add_trap(u64 site) {
    Lock l;
    g_traps.insert(site);
}

// Rewrites one syscall at `s` (0F 05); `prev`/`prev_len` is the instruction
// that ends exactly at s (prev_len 0 if none).
void patch_site(Process* p, u64 s, u64 prev, const x86::Insn& pi) {
    auto* site = reinterpret_cast<std::uint8_t*>(s);
    bool movable = pi.length >= 5 && !pi.branch && !pi.syscall;
    if (movable) {
        u64 pool = 0;
        u64 stub = alloc_slot(p, prev, &pool);
        if (stub) {
            std::uint8_t code[64];
            std::memcpy(code, reinterpret_cast<void*>(prev), pi.length);
            bool ok = true;
            if (pi.rip_relative) {
                std::int32_t disp;
                std::memcpy(&disp, code + pi.disp_offset, 4);
                i64 nd = static_cast<i64>(disp) + static_cast<i64>(prev - stub);
                if (fits32(nd)) {
                    std::int32_t d32 = static_cast<std::int32_t>(nd);
                    std::memcpy(code + pi.disp_offset, &d32, 4);
                } else {
                    ok = false;
                }
            }
            i64 to_stub = static_cast<i64>(stub) - static_cast<i64>(prev + 5);
            i64 to_thunk = static_cast<i64>(pool) - static_cast<i64>(stub + pi.length + 18 + 5);
            i64 back = static_cast<i64>(s + 2) - static_cast<i64>(stub + pi.length + 37);
            if (ok && fits32(to_stub) && fits32(to_thunk) && fits32(back)) {
                std::uint8_t* q = code + pi.length;
                mov_rsp_to_gs(q, lx_slot_saved);
                mov_gs_to_rsp(q, lx_slot_host);
                *q++ = 0xe8;
                put32(q, static_cast<std::uint32_t>(to_thunk));
                mov_gs_to_rsp(q, lx_slot_saved);
                *q++ = 0xe9;
                put32(q, static_cast<std::uint32_t>(back));
                std::memcpy(reinterpret_cast<void*>(stub), code, q - code);
                auto* pp = reinterpret_cast<std::uint8_t*>(prev);
                pp[0] = 0xe9;
                std::int32_t r = static_cast<std::int32_t>(to_stub);
                std::memcpy(pp + 1, &r, 4);
                for (u64 i = 5; i < static_cast<u64>(pi.length); ++i) pp[i] = 0xcc;
            }
        }
    }
    site[0] = 0x0f;  // ud2
    site[1] = 0x0b;
    add_trap(s);
}

int sweep(Process* p, u64 code, u64 len) {
    auto* b = reinterpret_cast<const std::uint8_t*>(code);
    u64 off = 0, prev = 0;
    x86::Insn prev_insn;
    int sites = 0;
    while (off < len) {
        x86::Insn in = x86::decode(b + off, static_cast<std::size_t>(len - off));
        if (in.length <= 0) {
            ++off;
            prev_insn = x86::Insn{};
            continue;
        }
        if (in.syscall && b[off] == 0x0f && b[off + 1] == 0x05) {
            x86::Insn pi = (prev_insn.length > 0 && prev + prev_insn.length == code + off) ? prev_insn : x86::Insn{};
            patch_site(p, code + off, prev, pi);
            ++sites;
            prev_insn = x86::Insn{};  // the bytes changed; never move a patched syscall
            off += 2;
            continue;
        }
        prev = code + off;
        prev_insn = in;
        off += in.length;
    }
    return sites;
}

i64 pread_all(int fd, void* buf, u64 len, u64 off) {
    u64 done = 0;
    while (done < len) {
        i64 r = lkl(nr::pread64, fd, reinterpret_cast<i64>(static_cast<char*>(buf) + done),
                    static_cast<i64>(len - done), static_cast<i64>(off + done));
        if (r < 0) return r;
        if (r == 0) break;
        done += r;
    }
    return static_cast<i64>(done);
}

}  // namespace

void init() {
    InitializeCriticalSectionAndSpinCount(&g_lock, 4000);
    lx_slot_saved = teb_slot();
    lx_slot_host = teb_slot();
    lx_slot_resume = teb_slot();
    int regs[4];
    __cpuidex(regs, 0xd, 0);
    lx_xsave_size = static_cast<u64>(regs[1]) + 64;  // EBX: size for the features enabled in XCR0
    if (lx_xsave_size < 576 + 64) lx_xsave_size = 1024;

    auto* page = static_cast<std::uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    std::uint8_t* q = page;
    lx_exit_thunk = q;
    mov_gs_to_rsp(q, lx_slot_saved);
    jmp_gs(q, lx_slot_resume);

    q = page + 64;
    g_trap_stub = reinterpret_cast<u64>(q);
    mov_rsp_to_gs(q, lx_slot_saved);
    mov_gs_to_rsp(q, lx_slot_host);
    const std::uint8_t call_abs[] = {0xff, 0x15, 0x02, 0x00, 0x00, 0x00, 0xeb, 0x08};
    std::memcpy(q, call_abs, sizeof call_abs);
    g_trap_ret = reinterpret_cast<u64>(q + 6);
    q += sizeof call_abs;
    put64(q, reinterpret_cast<u64>(&lx_syscall_entry));
    mov_gs_to_rsp(q, lx_slot_saved);
    jmp_gs(q, lx_slot_resume);
    DWORD old;
    VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &old);
}

bool ready() { return lx_slot_saved && lx_slot_host && lx_slot_resume; }

u64 trap_stub() { return g_trap_stub; }
u64 trap_ret() { return g_trap_ret; }

int code_range(Process* p, u64 code, u64 len) { return sweep(p, code, len); }

int file_mapping(Process* p, int fd, u64 off, u64 addr, u64 len) {
    abi::Ehdr eh{};
    if (pread_all(fd, &eh, sizeof eh, 0) != static_cast<i64>(sizeof eh) || std::memcmp(eh.ident, "\x7f" "ELF", 4) ||
        eh.shentsize != sizeof(abi::Shdr) || eh.shnum == 0 || eh.shnum > 4096)
        return sweep(p, addr, len);
    std::vector<abi::Shdr> sh(eh.shnum);
    u64 bytes = static_cast<u64>(eh.shnum) * sizeof(abi::Shdr);
    if (pread_all(fd, sh.data(), bytes, eh.shoff) != static_cast<i64>(bytes)) return sweep(p, addr, len);
    int sites = 0;
    for (const abi::Shdr& s : sh) {
        if (!(s.flags & abi::SHF_EXECINSTR) || s.type == 8 /* SHT_NOBITS */ || s.size == 0) continue;
        if (s.offset < off || s.offset + s.size > off + len) {
            // Partly outside this mapping: decode the part inside, from its start if possible.
            u64 a = std::max(s.offset, off), b = std::min(s.offset + s.size, off + len);
            if (a >= b) continue;
            sites += sweep(p, addr + (a - off), b - a);
            continue;
        }
        sites += sweep(p, addr + (s.offset - off), s.size);
    }
    return sites;
}

bool is_trap_site(u64 rip) {
    Lock l;
    return g_traps.count(rip) != 0;
}

void forget(u64 a, u64 b) {
    Lock l;
    g_traps.erase(g_traps.lower_bound(a), g_traps.lower_bound(b));
}

u64 resume_rip(u64 ret) {
    if (ret == g_trap_ret) {
        u64 v;
        asm volatile("movq %%gs:(%1), %0" : "=r"(v) : "r"(lx_slot_resume));
        return v;
    }
    std::int32_t rel;
    std::memcpy(&rel, reinterpret_cast<void*>(ret + 10), 4);
    return ret + 14 + static_cast<i64>(rel);
}

}  // namespace lx::patch
