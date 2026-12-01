// ELF loader: maps an x86-64 executable and its interpreter (ld.so) into a
// process, patches their syscalls and builds the initial stack (argc,
// argv, envp, auxv) the way the Linux kernel's binfmt_elf does.
#include <intrin.h>

#include <cstring>

#include "linux/lx.hpp"
#include "syscall_nr.hpp"

namespace lx {
namespace {

constexpr u64 kStackSize = 8ull << 20;
constexpr u64 kBrkGap = 1ull << 30;           // brk room after a position-independent executable
constexpr u64 kBrkGapOutside = 128ull << 20;  // ... and after one at a fixed address
// Left free after an image in the arena: the patcher's stub pools must sit
// within rel32 reach of the code, and the brk room would otherwise fill it.
constexpr u64 kStubRoom = 16ull << 20;
constexpr u64 kMaxArgBytes = 2ull << 20;

struct Loaded {
    u64 bias = 0;
    u64 entry = 0;
    u64 phdr = 0;
    u64 phnum = 0;
    u64 end = 0;  // page-aligned end of the highest segment
    std::string interp;
};

int prot_of(std::uint32_t pf) {
    return ((pf & abi::PF_R) ? abi::PROT_READ : 0) | ((pf & abi::PF_W) ? abi::PROT_WRITE : 0) |
           ((pf & abi::PF_X) ? abi::PROT_EXEC : 0);
}

int read_headers(int fd, abi::Ehdr* eh, std::vector<abi::Phdr>* ph) {
    if (pread_full(fd, eh, sizeof *eh, 0) != static_cast<i64>(sizeof *eh)) return -abi::ENOEXEC;
    if (std::memcmp(eh->ident, "\x7f" "ELF", 4) || eh->ident[4] != 2 /* ELFCLASS64 */ ||
        eh->ident[5] != 1 /* little endian */ || eh->machine != abi::EM_X86_64 ||
        (eh->type != abi::ET_EXEC && eh->type != abi::ET_DYN) || eh->phentsize != sizeof(abi::Phdr) ||
        eh->phnum == 0 || eh->phnum > 256)
        return -abi::ENOEXEC;
    ph->resize(eh->phnum);
    u64 bytes = static_cast<u64>(eh->phnum) * sizeof(abi::Phdr);
    if (pread_full(fd, ph->data(), bytes, eh->phoff) != static_cast<i64>(bytes)) return -abi::ENOEXEC;
    return 0;
}

int map_image(Process* p, int fd, const abi::Ehdr& eh, const std::vector<abi::Phdr>& ph, bool main_exe,
              Loaded* out) {
    u64 lo = ~0ull, hi = 0;
    for (const abi::Phdr& h : ph) {
        if (h.type != abi::PT_LOAD) continue;
        lo = std::min(lo, mm::page_down(h.vaddr));
        hi = std::max(hi, h.vaddr + h.memsz);
    }
    if (hi == 0 || lo >= hi) return -abi::ENOEXEC;
    hi = mm::page_up(hi);

    u64 bias = 0;
    bool in_arena = true;
    if (eh.type == abi::ET_DYN) {
        u64 room = (hi - lo) + kStubRoom + (main_exe ? kBrkGap : 0);
        u64 a = mm::reserve(room, 0, 0, 64 * 1024);
        if (!a) return -abi::ENOMEM;
        bias = a - lo;
        mm::unreserve(a + (hi - lo), a + (hi - lo) + kStubRoom);
        // The span is reserved; give the whole of it a mapping so that holes
        // between segments and the brk room are owned and released with p.
        i64 r = mm::map(p, a, hi - lo, 0, abi::MAP_PRIVATE | abi::MAP_FIXED | abi::MAP_ANONYMOUS, mm::kImage);
        if (r < 0) return static_cast<int>(r);
    } else {
        in_arena = false;
        if (main_exe) {
            p->fixed_image = true;
            share_fixed(p, lo, hi + kBrkGapOutside);
        }
    }

    for (const abi::Phdr& h : ph) {
        if (h.type != abi::PT_LOAD || h.memsz == 0) continue;
        if ((h.vaddr & (mm::kPage - 1)) != (h.offset & (mm::kPage - 1)) || h.filesz > h.memsz) return -abi::ENOEXEC;
        u64 seg = mm::page_down(h.vaddr + bias);
        u64 end = mm::page_up(h.vaddr + bias + h.memsz);
        u64 delta = (h.vaddr + bias) - seg;
        u64 file_off = h.offset - delta;
        u64 file_len = h.filesz + delta;
        int prot = prot_of(h.flags);
        i64 r = mm::map(p, seg, end - seg, prot, abi::MAP_PRIVATE | abi::MAP_FIXED, mm::kImage);
        if (r < 0) return static_cast<int>(r);
        if (h.filesz) {
            if (!mm::commit_for_host(seg, file_len)) return -abi::ENOMEM;
            i64 n = pread_full(fd, reinterpret_cast<void*>(seg), file_len, file_off);
            if (n < 0) return static_cast<int>(n);
            // Bytes after filesz on the last file page belong to .bss: zero them.
            u64 fend = h.vaddr + bias + h.filesz;
            u64 pend = mm::page_up(fend);
            if (pend > fend && pend <= end) std::memset(reinterpret_cast<void*>(fend), 0, pend - fend);
            if (h.flags & abi::PF_X) patch::file_mapping(p, fd, file_off, seg, file_len);
            mm::reapply_protection(seg, end - seg);
        }
    }

    out->bias = bias;
    out->entry = eh.entry + bias;
    out->phnum = eh.phnum;
    out->end = hi + bias;
    out->phdr = 0;
    for (const abi::Phdr& h : ph)
        if (h.type == abi::PT_PHDR) out->phdr = h.vaddr + bias;
    if (!out->phdr)
        for (const abi::Phdr& h : ph)
            if (h.type == abi::PT_LOAD && eh.phoff >= h.offset && eh.phoff < h.offset + h.filesz) {
                out->phdr = h.vaddr + (eh.phoff - h.offset) + bias;
                break;
            }
    for (const abi::Phdr& h : ph) {
        if (h.type != abi::PT_INTERP || h.filesz == 0 || h.filesz > 4096) continue;
        std::string s(h.filesz, '\0');
        if (pread_full(fd, s.data(), h.filesz, h.offset) != static_cast<i64>(h.filesz)) return -abi::ENOEXEC;
        s.resize(std::strlen(s.c_str()));
        out->interp = s;
    }

    if (main_exe) {
        u64 start = out->end + (in_arena ? kStubRoom : 0);
        p->brk_start = p->brk_cur = start;
        p->brk_limit = start;
        u64 gap = in_arena ? kBrkGap : kBrkGapOutside;
        if (mm::map(p, start, gap, 0, abi::MAP_PRIVATE | abi::MAP_FIXED | abi::MAP_ANONYMOUS, mm::kBrk) >= 0)
            p->brk_limit = start + gap;
    }
    return 0;
}

i64 open_exec(const std::string& path) {
    return lkl(nr::openat, abi::AT_FDCWD, reinterpret_cast<i64>(path.c_str()), abi::O_RDONLY | abi::O_CLOEXEC);
}

// "#!interp [arg]" -> {interp, arg}; false if the line is not a valid shebang.
bool parse_shebang(const char* buf, i64 n, std::string* interp, std::string* arg) {
    if (n < 3 || buf[0] != '#' || buf[1] != '!') return false;
    std::string line(buf + 2, static_cast<std::size_t>(n - 2));
    std::size_t nl = line.find('\n');
    if (nl == std::string::npos) return false;
    line.resize(nl);
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    std::size_t s = line.find_first_not_of(" \t");
    if (s == std::string::npos) return false;
    std::size_t e = line.find_first_of(" \t", s);
    *interp = line.substr(s, e == std::string::npos ? std::string::npos : e - s);
    arg->clear();
    if (e != std::string::npos) {
        std::size_t a = line.find_first_not_of(" \t", e);
        if (a != std::string::npos) *arg = line.substr(a);
    }
    return true;
}

std::string absolute(const std::string& path) {
    if (!path.empty() && path[0] == '/') return path;
    char cwd[4096];
    if (lkl(nr::getcwd, reinterpret_cast<i64>(cwd), sizeof cwd) < 0) return path;
    std::string s = cwd;
    if (s.back() != '/') s += '/';
    return s + (path.compare(0, 2, "./") == 0 ? path.substr(2) : path);
}

}  // namespace

i64 pread_full(int fd, void* buf, u64 len, u64 off) {
    u64 done = 0;
    while (done < len) {
        i64 r = lkl(nr::pread64, fd, reinterpret_cast<i64>(static_cast<char*>(buf) + done),
                    static_cast<i64>(std::min<u64>(len - done, 1u << 30)), static_cast<i64>(off + done));
        if (r < 0) return done ? static_cast<i64>(done) : r;
        if (r == 0) break;
        done += r;
    }
    return static_cast<i64>(done);
}

int check_exec(const std::string& path) {
    if (path.empty()) return -abi::ENOENT;
    i64 r = lkl(nr::faccessat, abi::AT_FDCWD, reinterpret_cast<i64>(path.c_str()), 1 /* X_OK */);
    if (r < 0) return static_cast<int>(r);
    i64 fd = open_exec(path);
    if (fd < 0) return static_cast<int>(fd);
    char buf[64];
    i64 n = lkl(nr::read, fd, reinterpret_cast<i64>(buf), sizeof buf);
    lkl(nr::close, fd);
    if (n == -abi::EISDIR) return -abi::EACCES;
    if (n < 0) return static_cast<int>(n);
    if (n >= 20 && std::memcmp(buf, "\x7f" "ELF", 4) == 0) {
        std::uint16_t machine;
        std::memcpy(&machine, buf + 18, 2);
        return buf[4] == 2 && machine == abi::EM_X86_64 ? 0 : -abi::ENOEXEC;
    }
    if (n >= 2 && buf[0] == '#' && buf[1] == '!') return 0;
    return -abi::ENOEXEC;
}

int load_program(Process* p, const std::string& path_in, const std::vector<std::string>& argv_in,
                 const std::vector<std::string>& envp, Image* img, std::string* err) {
    std::string path = path_in;
    std::vector<std::string> argv = argv_in;
    if (argv.empty()) argv.push_back(path);
    std::string execfn = path;

    i64 fd = -1;
    abi::Ehdr eh{};
    std::vector<abi::Phdr> ph;
    for (int depth = 0;; ++depth) {
        fd = open_exec(path);
        if (fd < 0) {
            if (err) *err = path;
            return static_cast<int>(fd);
        }
        char buf[256];
        i64 n = pread_full(static_cast<int>(fd), buf, sizeof buf, 0);
        std::string interp, arg;
        if (n >= 4 && std::memcmp(buf, "\x7f" "ELF", 4) == 0) break;
        lkl(nr::close, fd);
        if (depth >= 4 || !parse_shebang(buf, n, &interp, &arg)) {
            if (err) *err = path;
            return -abi::ENOEXEC;
        }
        std::vector<std::string> nargv{interp};
        if (!arg.empty()) nargv.push_back(arg);
        nargv.push_back(path);
        nargv.insert(nargv.end(), argv.begin() + 1, argv.end());
        argv = std::move(nargv);
        path = interp;
    }

    int r = read_headers(static_cast<int>(fd), &eh, &ph);
    Loaded exe;
    if (r == 0) r = map_image(p, static_cast<int>(fd), eh, ph, true, &exe);
    lkl(nr::close, fd);
    if (r < 0) {
        if (err) *err = path;
        return r;
    }

    Loaded interp;
    u64 entry = exe.entry;
    if (!exe.interp.empty()) {
        i64 ifd = open_exec(exe.interp);
        if (ifd < 0) {
            if (err) *err = exe.interp;
            return static_cast<int>(ifd);
        }
        abi::Ehdr ieh{};
        std::vector<abi::Phdr> iph;
        r = read_headers(static_cast<int>(ifd), &ieh, &iph);
        if (r == 0) r = map_image(p, static_cast<int>(ifd), ieh, iph, false, &interp);
        lkl(nr::close, ifd);
        if (r < 0) {
            if (err) *err = exe.interp;
            return r;
        }
        entry = interp.entry;
    }

    // ---- stack -------------------------------------------------------------
    u64 bytes = execfn.size() + 1 + 64;
    for (const std::string& s : argv) bytes += s.size() + 1 + 8;
    for (const std::string& s : envp) bytes += s.size() + 1 + 8;
    if (bytes > kMaxArgBytes) return -abi::E2BIG;

    i64 sb = mm::map(p, 0, kStackSize, abi::PROT_READ | abi::PROT_WRITE,
                     abi::MAP_PRIVATE | abi::MAP_ANONYMOUS | abi::MAP_GROWSDOWN, mm::kStack);
    if (sb < 0) return static_cast<int>(sb);
    u64 top = static_cast<u64>(sb) + kStackSize;
    u64 need = mm::page_up(bytes + 4096);
    mm::commit_for_host(top - need, need);

    u64 sp = top - 16;
    auto push_str = [&](const std::string& s) {
        sp -= s.size() + 1;
        std::memcpy(reinterpret_cast<void*>(sp), s.c_str(), s.size() + 1);
        return sp;
    };
    u64 execfn_at = push_str(execfn);
    std::vector<u64> envp_at, argv_at;
    for (auto it = envp.rbegin(); it != envp.rend(); ++it) envp_at.push_back(push_str(*it));
    for (auto it = argv.rbegin(); it != argv.rend(); ++it) argv_at.push_back(push_str(*it));
    u64 platform_at = push_str("x86_64");
    sp &= ~15ull;
    sp -= 16;
    u64 random_at = sp;
    if (lkl(nr::getrandom, static_cast<i64>(sp), 16, 1 /* GRND_NONBLOCK */) != 16) {
        u64 r[2] = {__rdtsc() * 0x9e3779b97f4a7c15ull, reinterpret_cast<u64>(p) ^ GetTickCount64()};
        std::memcpy(reinterpret_cast<void*>(sp), r, 16);
    }

    int cpu[4];
    __cpuid(cpu, 1);
    std::vector<u64> aux = {
        abi::AT_PHDR, exe.phdr, abi::AT_PHENT, sizeof(abi::Phdr), abi::AT_PHNUM, exe.phnum,
        abi::AT_PAGESZ, mm::kPage, abi::AT_BASE, exe.interp.empty() ? 0 : interp.bias,
        abi::AT_FLAGS, 0, abi::AT_ENTRY, exe.entry, abi::AT_UID, 0, abi::AT_EUID, 0, abi::AT_GID, 0,
        abi::AT_EGID, 0, abi::AT_SECURE, 0, abi::AT_RANDOM, random_at,
        abi::AT_HWCAP, static_cast<std::uint32_t>(cpu[3]), abi::AT_HWCAP2, 0, abi::AT_CLKTCK, 100,
        abi::AT_PLATFORM, platform_at, abi::AT_EXECFN, execfn_at,
        abi::AT_MINSIGSTKSZ, mm::page_up(lx_xsave_size + 1024), abi::AT_NULL, 0};

    p->auxv = aux;
    u64 words = 1 + argv_at.size() + 1 + envp_at.size() + 1 + aux.size();
    sp -= words * 8;
    sp &= ~15ull;
    auto* w = reinterpret_cast<u64*>(sp);
    *w++ = argv_at.size();
    for (auto it = argv_at.rbegin(); it != argv_at.rend(); ++it) *w++ = *it;
    *w++ = 0;
    for (auto it = envp_at.rbegin(); it != envp_at.rend(); ++it) *w++ = *it;
    *w++ = 0;
    for (u64 v : aux) *w++ = v;

    p->exe = absolute(path);  // the interpreter for a script, like /proc/PID/exe
    // Name the task after the program, as exec does (ps, /proc/PID/comm).
    std::string comm = path_in.substr(path_in.rfind('/') + 1).substr(0, 15);
    lkl(nr::prctl, 15 /* PR_SET_NAME */, reinterpret_cast<i64>(comm.c_str()));

    img->entry = entry;
    img->sp = sp;
    return 0;
}

}  // namespace lx
