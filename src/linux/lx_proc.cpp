// Threads, processes, signals, futexes and the vectored exception handler.
//
// Every Linux thread is a Windows thread with a fully committed stack (lkl.o
// has no stack probes). Its first syscall into LKL is
// new_thread_group_leader, which gives it an LKL task of its own; the
// unkernel syscall lkl_share_task then copies or shares the file table and
// fs context of the task that created it, so each Linux process has real
// file descriptors, cwd, pid, session and controlling tty in the kernel.
//
// fork() cannot give the child an address space of its own (one Windows
// process, no MMU in LKL). Parent and child instead form a fork domain (see
// lx.hpp and lx_mm.cpp): both keep running, taking turns at being resident
// in the shared addresses. A thread holds its process resident while it runs
// Linux code and lets go whenever it blocks (wait_until, and the bounced
// syscalls of lx_bounce.cpp), so a parent blocked on a pipe lets its child
// run. vfork (CLONE_VM) is still a real vfork in the parent's memory.
#include <intrin.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <mutex>

#include "host.hpp"
#include "linux/lx.hpp"
#include "lkl_abi.hpp"
#include "syscall_nr.hpp"

namespace lx {

std::atomic<u64> g_sig_epoch{0};

namespace {

constexpr SIZE_T kHostStack = 1u << 20;
constexpr int kJmpExit = 1, kJmpExec = 2;
constexpr unsigned kShareFiles = 1, kCopyFiles = 2, kShareFs = 4, kCopyFs = 8, kJoinPgrp = 16;
constexpr u64 kLklDummyHandler = 0x1000;

thread_local Thread* tl_thread = nullptr;

CRITICAL_SECTION g_plock;
std::vector<Process*> g_procs;

struct PLock {
    PLock() { EnterCriticalSection(&g_plock); }
    ~PLock() { LeaveCriticalSection(&g_plock); }
};

u64 sigbit(int sig) { return 1ull << (sig - 1); }
// A signal to send through LKL to interrupt a thread blocked there (see
// notify_exit), dropped when collected: one the thread does not block, and
// that LKL does not ignore, rarely used ones first. 0 if there is none.
int wake_sig(u64 mask) {
    static const int kOrder[] = {16 /* SIGSTKFLT */, 30 /* SIGPWR */, 31 /* SIGSYS */, 64, 63, 62, 61, 60,
                                 23 /* SIGURG */, 28 /* SIGWINCH */, 1, 2, 3, 10, 12, 13, 14, 15, 24, 25, 26, 27, 29};
    for (int sig : kOrder)
        if (!(mask & sigbit(sig))) return sig;
    return 0;
}
constexpr u64 kUnblockable = (1ull << (abi::SIGKILL - 1)) | (1ull << (abi::SIGSTOP - 1));

bool default_ignored(int sig) {
    switch (sig) {
        case abi::SIGCHLD: case abi::SIGURG: case abi::SIGWINCH: case abi::SIGCONT:
        case abi::SIGSTOP: case abi::SIGTSTP: case abi::SIGTTIN: case abi::SIGTTOU:
            return true;
        default:
            return false;
    }
}

bool ignored(Process* p, int sig) {
    const abi::k_sigaction& a = p->actions[sig];
    return a.handler == abi::SIG_IGN || (a.handler == abi::SIG_DFL && default_ignored(sig));
}

u64 get_fs_base() {
    u64 v;
    asm volatile("rdfsbase %0" : "=r"(v));
    return v;
}

void unref(Process* p) {
    if (--p->refs > 0) return;
    {
        PLock l;
        g_procs.erase(std::remove(g_procs.begin(), g_procs.end(), p), g_procs.end());
    }
    if (p->exited_event) CloseHandle(p->exited_event);
    if (p->child_event) CloseHandle(p->child_event);
    if (p->released_event) CloseHandle(p->released_event);
    delete p;
}

Process* new_process() {
    auto* p = new Process;
    p->exited_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    p->child_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    p->released_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    PLock l;
    g_procs.push_back(p);
    return p;
}

void clear_child_tid(Thread* t) {
    if (!t->clear_child_tid) return;
    u64 a = t->clear_child_tid;
    t->clear_child_tid = 0;
    if (!mm::is_mapped(a, 4, abi::PROT_WRITE)) return;
    *reinterpret_cast<volatile std::uint32_t*>(a) = 0;
    WakeByAddressAll(reinterpret_cast<void*>(a));
}

// ---- thread start ---------------------------------------------------------------

enum StartKind { kSpawn, kFork, kThread };

// A new task starts with the host's (root) credentials: a fork child or a
// thread takes its creator's uid, gid and groups as Linux's clone would.
struct Creds {
    bool valid = false;
    std::uint32_t uid[3] = {}, gid[3] = {};
    std::vector<std::uint32_t> groups;

    void capture() {  // on the creating thread
        valid = lkl(nr::getresuid, reinterpret_cast<i64>(&uid[0]), reinterpret_cast<i64>(&uid[1]),
                    reinterpret_cast<i64>(&uid[2])) == 0 &&
                lkl(nr::getresgid, reinterpret_cast<i64>(&gid[0]), reinterpret_cast<i64>(&gid[1]),
                    reinterpret_cast<i64>(&gid[2])) == 0;
        i64 n = lkl(nr::getgroups, 0, 0);
        if (n > 0) {
            groups.resize(static_cast<std::size_t>(n));
            n = lkl(nr::getgroups, n, reinterpret_cast<i64>(groups.data()));
            groups.resize(n > 0 ? static_cast<std::size_t>(n) : 0);
        }
    }
    void apply() const {  // on the new task, still root; uid last, which drops the right to change the rest
        if (!valid) return;
        lkl(nr::setgroups, static_cast<i64>(groups.size()), reinterpret_cast<i64>(groups.data()));
        lkl(nr::setresgid, gid[0], gid[1], gid[2]);
        lkl(nr::setresuid, uid[0], uid[1], uid[2]);
    }
};

struct Start {
    StartKind kind = kThread;
    Thread* t = nullptr;
    Frame frame{};
    int share_from = 0;
    unsigned share_flags = 0;
    const SpawnSpec* spawn = nullptr;
    Creds creds;
    u64 ptid = 0, ctid = 0;
    bool set_ptid = false, set_ctid = false;
    HANDLE ready = nullptr;
    i64 result = 0;
};

void finish_thread(Thread* t) {
    dom::release(t);
    Process* p = t->proc;
    {
        PLock l;
        p->threads.erase(std::remove(p->threads.begin(), p->threads.end(), t), p->threads.end());
    }
    if (t->handle) CloseHandle(t->handle);
    tl_thread = nullptr;
    delete t;
    unref(p);
}

void release_lender(Thread* t) {
    Process* c = t->proc;
    clear_child_tid(t);
    bool held = t->holding;
    dom::release(t);  // the hold was counted for the lender
    c->lender = nullptr;
    SetEvent(c->released_event);
    if (held) dom::acquire(t);
}

void close_cloexec_fds() {
    i64 dfd = lkl(nr::openat, abi::AT_FDCWD, reinterpret_cast<i64>("/proc/self/fd"),
                  abi::O_RDONLY | abi::O_DIRECTORY | abi::O_CLOEXEC);
    if (dfd < 0) return;
    std::vector<int> fds;
    alignas(8) char buf[4096];
    for (;;) {
        i64 n = lkl(nr::getdents64, dfd, reinterpret_cast<i64>(buf), sizeof buf);
        if (n <= 0) break;
        for (i64 off = 0; off < n;) {
            auto* d = reinterpret_cast<::lkl::dirent64*>(buf + off);
            const char* name = d->d_name;
            if (name[0] >= '0' && name[0] <= '9') fds.push_back(std::atoi(name));
            off += d->d_reclen;
        }
    }
    lkl(nr::close, dfd);
    for (int fd : fds) {
        if (fd == dfd) continue;
        i64 fl = lkl(nr::fcntl, fd, abi::F_GETFD);
        if (fl >= 0 && (fl & abi::FD_CLOEXEC)) lkl(nr::close, fd);
    }
}

// Signals the runtime sends on its own behalf (notify_exit) must not depend
// on the credentials of the task that happens to send them: an exiting child
// may have dropped root. A host thread whose LKL task keeps the host's root
// credentials sends them.
void kill_as_host(int tid, int sig) {
    static CRITICAL_SECTION cs;
    static HANDLE ev;
    static std::vector<std::pair<int, int>> queue;
    static std::once_flag once;
    std::call_once(once, [] {
        InitializeCriticalSection(&cs);
        ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        HANDLE h = CreateThread(nullptr, kHostStack, [](void*) -> DWORD {
            for (;;) {
                WaitForSingleObject(ev, INFINITE);
                std::vector<std::pair<int, int>> v;
                EnterCriticalSection(&cs);
                v.swap(queue);
                LeaveCriticalSection(&cs);
                for (auto [t, s] : v) lkl(nr::tgkill, t, t, s);
                if (!v.empty()) ++g_sig_epoch;
            }
        }, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
    });
    EnterCriticalSection(&cs);
    queue.emplace_back(tid, sig);
    LeaveCriticalSection(&cs);
    SetEvent(ev);
}

void notify_exit(Process* p) {
    bool drop_parent_ref = false;
    std::vector<Process*> orphans;
    int lkl_tid = 0, lkl_sig = abi::SIGCHLD;
    {
        PLock l;
        p->exited = true;
        for (Process* c : p->children) {
            c->parent = nullptr;
            if (c->exited) orphans.push_back(c);
        }
        p->children.clear();
        Process* par = p->parent;
        if (par) {
            const abi::k_sigaction& a = par->actions[abi::SIGCHLD];
            if (a.handler == abi::SIG_IGN || (a.flags & 1 /* SA_NOCLDWAIT */)) {
                par->children.erase(std::remove(par->children.begin(), par->children.end(), p),
                                    par->children.end());
                drop_parent_ref = true;
            } else if (!par->threads.empty() &&
                       std::all_of(par->threads.begin(), par->threads.end(),
                                   [](Thread* o) { return (o->sigmask & sigbit(abi::SIGCHLD)) != 0; })) {
                // Blocked everywhere: only signalfd, sigtimedwait or a later
                // unblock can take it, and those look in LKL.
                if (!par->chld_set) par->chld = {p->pid, p->exit_status};  // later ones merge, as in Linux
                par->chld_set = true;
                lkl_tid = par->threads.front()->tid;
                par->lkl_signal_hint = true;
            } else if (a.handler > abi::SIG_IGN) {
                // The thread to run the handler may sit in a blocking LKL call
                // (poll and the like), which only a signal there interrupts.
                // SIGCHLD cannot do it (LKL ignores it: its own tasks send it),
                // so another one does (wake_sig), and drain_lkl drops that.
                par->pending |= sigbit(abi::SIGCHLD);
                for (Thread* o : par->threads) {
                    int w = (o->sigmask & sigbit(abi::SIGCHLD)) ? 0 : wake_sig(o->sigmask);
                    if (!o->tid || !w) continue;
                    lkl_tid = o->tid;
                    lkl_sig = w;
                    ++par->wakes[w];
                    par->lkl_signal_hint = true;
                    break;
                }
            } else {
                par->pending |= sigbit(abi::SIGCHLD);
            }
            SetEvent(par->child_event);
        } else if (!p->spawned) {
            drop_parent_ref = true;
        }
    }
    for (Process* c : orphans) unref(c);
    if (lkl_tid) kill_as_host(lkl_tid, lkl_sig);
    SetEvent(p->exited_event);
    if (drop_parent_ref) unref(p);
}

[[noreturn]] void exit_trampoline() {
    Thread* t = current();
    t->in_host = true;
    clear_child_tid(t);
    lx_longjmp(&t->exit_jb, kJmpExit);
}

[[noreturn]] void kill_trampoline() {
    Thread* t = current();
    t->in_host = true;
    process_exit(t, abi::SIGKILL);
}

// Sends a thread that runs Linux code to fn on its host stack.
void force_out(Thread* o, void (*fn)()) {
    if (o->in_host || !o->handle) return;
    if (SuspendThread(o->handle) == static_cast<DWORD>(-1)) return;
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    if (!o->in_host && GetThreadContext(o->handle, &ctx)) {
        ctx.Rsp = (o->host_stack_top & ~15ull) - 8;
        ctx.Rip = reinterpret_cast<u64>(fn);
        o->in_host = true;
        SetThreadContext(o->handle, &ctx);
    }
    ResumeThread(o->handle);
}

void stop_other_threads(Process* p, Thread* self) {
    {
        PLock l;
        for (Thread* o : p->threads) {
            if (o == self) continue;
            o->exit_requested = true;
            if (o->tid) lkl(nr::tgkill, o->tid, o->tid, abi::SIGKILL);
            force_out(o, exit_trampoline);
        }
    }
    for (int i = 0; i < 1000; ++i) {
        {
            PLock l;
            if (p->threads.size() <= 1) return;
        }
        Sleep(5);
    }
}

void run_loop(Thread* t);

DWORD WINAPI thread_main(void* arg) {
    Start* s = static_cast<Start*>(arg);
    Thread* t = s->t;
    Process* p = t->proc;
    tl_thread = t;
    t->in_host = true;
    lkl(nr::new_thread_group_leader);
    t->tid = static_cast<int>(lkl(nr::gettid));
    i64 r = lkl(nr::lkl_share_task, s->share_from, s->share_flags);
    if (r < 0) {
        s->result = r;
        SetEvent(s->ready);
        finish_thread(t);
        return 0;
    }
    if (s->kind != kThread) p->pid = t->tid;
    s->creds.apply();
    u64 mask = t->sigmask & ~kUnblockable;
    lkl(nr::rt_sigprocmask, abi::SIG_SETMASK, reinterpret_cast<i64>(&mask), 0, 8);

    if (s->kind == kSpawn) {
        const SpawnSpec& sp = *s->spawn;
        // Lift the sources above 0..2 first: a source may itself sit on 0..2 (the pty slave is often
        // fd 1 in the copied table), where dup3 onto itself fails and would leave O_CLOEXEC set.
        constexpr i64 kF_DUPFD_CLOEXEC = 1030;
        i64 high[3];
        for (int i = 0; i < 3; ++i) high[i] = lkl(nr::fcntl, sp.stdio[i], kF_DUPFD_CLOEXEC, 3);
        for (int i = 0; i < 3; ++i)
            if (high[i] >= 0) lkl(nr::dup3, high[i], i, 0);
        lkl(nr::close_range, 3, 0x7fffffff, 0);
        lkl(nr::setsid);
        if (sp.ctty) lkl(nr::ioctl, 0, 0x540e /* TIOCSCTTY */, 0);
        Image img;
        std::string err;
        r = load_program(p, sp.path, sp.argv, sp.envp, &img, &err);
        if (r < 0) {
            mm::release_all(p);
            s->result = r;
            SetEvent(s->ready);
            finish_thread(t);
            return 0;
        }
        t->start_frame = Frame{};
        t->start_frame.rip = img.entry;
        t->start_frame.rsp = img.sp;
        t->start_frame.rflags = 0x202;
        s->result = p->pid;
    } else {
        t->start_frame = s->frame;
        if (s->set_ptid && mm::is_mapped(s->ptid, 4, abi::PROT_WRITE)) *reinterpret_cast<int*>(s->ptid) = t->tid;
        if (s->kind == kThread && s->set_ctid && mm::is_mapped(s->ctid, 4, abi::PROT_WRITE))
            *reinterpret_cast<int*>(s->ctid) = t->tid;
        s->result = s->kind == kThread ? t->tid : p->pid;
    }
    // A fork child writes its tid into its own copy of memory, once resident.
    u64 fork_ctid = s->kind == kFork && s->set_ctid ? s->ctid : 0;
    SetEvent(s->ready);  // s is gone after this
    dom::acquire(t);
    if (fork_ctid && mm::is_mapped(fork_ctid, 4, abi::PROT_WRITE)) *reinterpret_cast<int*>(fork_ctid) = t->tid;
    run_loop(t);
    finish_thread(t);
    return 0;
}

HANDLE start_thread(Start* s) {
    HANDLE h = CreateThread(nullptr, kHostStack, thread_main, s, CREATE_SUSPENDED, &s->t->win_tid);
    if (!h) return nullptr;
    s->t->handle = h;
    ResumeThread(h);
    return h;
}

i64 run_start(Start* s) {
    s->ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!start_thread(s)) {
        CloseHandle(s->ready);
        return -abi::EAGAIN;
    }
    WaitForSingleObject(s->ready, INFINITE);
    CloseHandle(s->ready);
    return s->result;
}

void do_exec(Thread* t) {
    Process* p = t->proc;
    std::string path = std::move(t->exec_path);
    std::vector<std::string> argv = std::move(t->exec_argv), envp = std::move(t->exec_envp);
    t->exec_pending = false;
    stop_other_threads(p, t);
    close_cloexec_fds();
    writeback_shared(p, 0, ~0ull, true);
    if (p->lender) release_lender(t);
    clear_child_tid(t);
    mm::dom_leave(p);
    mm::release_all(p);
    p->stub_pools.clear();
    p->stub_misses.clear();
    for (int s = 1; s <= abi::NSIG; ++s)
        if (p->actions[s].handler != abi::SIG_IGN) p->actions[s] = abi::k_sigaction{};
    t->altstack = abi::stack_t{0, abi::SS_DISABLE, 0, 0};
    t->fs_base = 0;
    p->brk_start = p->brk_cur = p->brk_limit = 0;
    p->fixed_image = false;
    Image img;
    std::string err;
    int r = load_program(p, path, argv, envp, &img, &err);
    if (r < 0) {
        std::string msg = "exec " + path + ": cannot load " + err + " (error " + std::to_string(-r) + ")\n";
        lkl(nr::write, 2, reinterpret_cast<i64>(msg.data()), static_cast<i64>(msg.size()));
        process_exit(t, 127 << 8);
    }
    t->start_frame = Frame{};
    t->start_frame.rip = img.entry;
    t->start_frame.rsp = img.sp;
    t->start_frame.rflags = 0x202;
}

void run_loop(Thread* t) {
    volatile char anchor[64];
    anchor[0] = 0;
    for (;;) {
        int code = lx_setjmp(&t->exit_jb);
        if (code == 0) {
            t->host_stack_top = reinterpret_cast<u64>(&anchor[0]) - 2048;
            t->in_host = false;
            set_fs_base(t->fs_base);
            lx_enter(&t->start_frame);
        }
        t->in_host = true;
        if (code == kJmpExec) {
            do_exec(t);
            continue;
        }
        return;
    }
}

}  // namespace

// ---- shared file mappings ----------------------------------------------------------

void writeback_shared(Process* p, u64 a, u64 b, bool drop) {
    for (auto it = p->shared_maps.begin(); it != p->shared_maps.end();) {
        SharedMap& m = *it;
        u64 s = std::max(a, m.addr), e = std::min(b, m.addr + m.len);
        if (s < e) {
            ::lkl::stat st{};
            u64 fsize = lkl(nr::fstat, m.fd, reinterpret_cast<i64>(&st)) == 0 ? static_cast<u64>(st.st_size) : 0;
            u64 limit = fsize > m.off ? m.addr + (fsize - m.off) : m.addr;
            e = std::min(e, limit);
            for (u64 cur = s; cur < e;) {
                MEMORY_BASIC_INFORMATION mbi;
                if (!VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof mbi)) break;
                u64 end = std::min<u64>(reinterpret_cast<u64>(mbi.BaseAddress) + mbi.RegionSize, e);
                if (mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_NOACCESS))
                    lkl(nr::pwrite64, m.fd, static_cast<i64>(cur), static_cast<i64>(end - cur),
                        static_cast<i64>(m.off + (cur - m.addr)));
                cur = end;
            }
        }
        if (drop && a <= m.addr && b >= m.addr + m.len) {
            lkl(nr::close, m.fd);
            it = p->shared_maps.erase(it);
        } else {
            ++it;
        }
    }
}

// ---- signals ---------------------------------------------------------------------

void mirror_mask(Thread* t) {
    u64 mask = t->sigmask & ~kUnblockable;
    lkl(nr::rt_sigprocmask, abi::SIG_SETMASK, reinterpret_cast<i64>(&mask), 0, 8);
}

// Drops pending signals whose disposition is to ignore them; returns what is
// left to deliver.
u64 pending_deliverable(Thread* t) {
    Process* p = t->proc;
    for (;;) {
        u64 pend = (t->pending.load() | p->pending.load()) & ~(t->sigmask & ~kUnblockable);
        if (!pend) return 0;
        u64 keep = 0;
        for (u64 m = pend; m; m &= m - 1) {
            int sig = static_cast<int>(_tzcnt_u64(m)) + 1;
            if (ignored(p, sig) && sig != abi::SIGKILL) {
                t->pending &= ~sigbit(sig);
                p->pending &= ~sigbit(sig);
            } else {
                keep |= sigbit(sig);
            }
        }
        return keep;
    }
}

namespace {
bool take_signal(Thread* t, int sig) {
    u64 b = sigbit(sig);
    if (t->pending.fetch_and(~b) & b) return true;
    return (t->proc->pending.fetch_and(~b) & b) != 0;
}

[[noreturn]] void fault_trampoline(int sig);
}  // namespace

Thread* current() { return tl_thread; }

void set_fs_base(u64 base) { asm volatile("wrfsbase %0" ::"r"(base)); }

i64 lkl(long nr, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    std::int64_t params[6] = {a, b, c, d, e, f};
    return lkl_syscall(nr, params);
}

int lkl_nr(const char* name) {
    for (const auto& e : nr::table)
        if (std::strcmp(e.name, name) == 0) return static_cast<int>(e.nr);
    return -1;
}

void drain_lkl(Thread* t) {
    u64 set = ~t->sigmask | kUnblockable;
    abi::timespec ts{0, 0};
    abi::siginfo info;
    for (int i = 0; i < 64; ++i) {
        i64 r = lkl(nr::rt_sigtimedwait, reinterpret_cast<i64>(&set), reinterpret_cast<i64>(&info),
                    reinterpret_cast<i64>(&ts), 8);
        if (r <= 0 || r > abi::NSIG) break;
        {  // ours from notify_exit? LKL keeps no siginfo to tell it from another
            std::atomic<int>& wk = t->proc->wakes[r];
            int w = wk.load();
            if (w > 0 && wk.compare_exchange_strong(w, w - 1)) continue;
        }
        if (r == abi::SIGCHLD) {  // unblocked: the handler gets it, not signalfd
            int c, pid, st;
            chld_info(t->proc, &c, &pid, &st);
        }
        t->pending |= sigbit(static_cast<int>(r));
    }
    t->seen_epoch = g_sig_epoch.load();
    t->last_drain = GetTickCount64();
    t->proc->lkl_signal_hint = false;
}

bool maybe_drain(Thread* t) {
    if (t->seen_epoch != g_sig_epoch.load() || t->proc->lkl_signal_hint || GetTickCount64() - t->last_drain > 50) {
        drain_lkl(t);
        return true;
    }
    return false;
}

bool signal_ready(Thread* t) {
    maybe_drain(t);
    return pending_deliverable(t) != 0;
}

i64 wait_until(Thread* t, u64 timeout_ms, const std::function<bool(DWORD)>& slice) {
    ULONGLONG start = GetTickCount64();
    dom::Unhold u(t);  // the checks below need no residency, so slices don't swap it back in
    for (;;) {
        if (t->exit_requested || t->proc->kill_pending) return -abi::EINTR;
        if (signal_ready(t)) return -abi::ERESTARTSYS;
        DWORD ms = 20;
        if (timeout_ms != ~0ull) {
            u64 el = GetTickCount64() - start;
            if (el >= timeout_ms) return -abi::ETIMEDOUT;
            ms = static_cast<DWORD>(std::min<u64>(ms, timeout_ms - el));
        }
        if (slice(ms)) return 0;
    }
}

int restart_disposition(Thread* t, i64 ret) {
    u64 pend = pending_deliverable(t);
    if (!pend) return 0;  // restart transparently
    int sig = static_cast<int>(_tzcnt_u64(pend)) + 1;
    const abi::k_sigaction& a = t->proc->actions[sig];
    if (a.handler == abi::SIG_DFL) return 1;  // the signal terminates the process
    if (ret == -abi::ERESTARTNOINTR || (ret == -abi::ERESTARTSYS && (a.flags & abi::SA_RESTART))) return 2;
    return 1;
}

static void setup_frame(Thread* t, Frame* f, const void* xsave, int sig, abi::k_sigaction& a, u64 fault_addr) {
    Process* p = t->proc;
    u64 sp = f->rsp;
    bool on_alt = !(t->altstack.ss_flags & abi::SS_DISABLE) && sp > t->altstack.ss_sp &&
                  sp <= t->altstack.ss_sp + t->altstack.ss_size;
    if ((a.flags & abi::SA_ONSTACK) && !(t->altstack.ss_flags & abi::SS_DISABLE) && !on_alt)
        sp = t->altstack.ss_sp + t->altstack.ss_size;
    else
        sp -= 128;  // red zone
    u64 xbytes = lx_xsave_size - 64;
    u64 fp = 0;
    if (xsave) {
        sp = (sp - xbytes) & ~63ull;
        fp = sp;
    }
    sp -= sizeof(abi::rt_sigframe);
    sp = (sp & ~15ull) - 8;
    if (!mm::is_mapped(sp, (fp ? fp + xbytes : sp + sizeof(abi::rt_sigframe)) - sp, abi::PROT_WRITE)) {
        process_exit(t, abi::SIGSEGV);
    }
    if (fp) std::memcpy(reinterpret_cast<void*>(fp), xsave, xbytes);
    auto* fr = reinterpret_cast<abi::rt_sigframe*>(sp);
    std::memset(fr, 0, sizeof *fr);
    fr->pretcode = a.restorer;
    fr->uc.uc_flags = xsave ? 1 /* UC_FP_XSTATE */ : 0;
    fr->uc.uc_stack.ss_sp = t->altstack.ss_sp;
    fr->uc.uc_stack.ss_size = t->altstack.ss_size;
    fr->uc.uc_stack.ss_flags = on_alt ? abi::SS_ONSTACK : t->altstack.ss_flags;
    abi::sigcontext& m = fr->uc.uc_mcontext;
    m.r8 = f->r8; m.r9 = f->r9; m.r10 = f->r10; m.r11 = f->r11; m.r12 = f->r12; m.r13 = f->r13;
    m.r14 = f->r14; m.r15 = f->r15; m.rdi = f->rdi; m.rsi = f->rsi; m.rbp = f->rbp; m.rbx = f->rbx;
    m.rdx = f->rdx; m.rax = f->rax; m.rcx = f->rcx; m.rsp = f->rsp; m.rip = f->rip; m.eflags = f->rflags;
    m.cs = 0x33;
    m.ss = 0x2b;
    m.cr2 = fault_addr;
    m.trapno = fault_addr ? 14 : 0;
    u64 restore_mask = t->saved_sigmask_valid ? t->saved_sigmask : t->sigmask;
    t->saved_sigmask_valid = false;
    m.oldmask = restore_mask;
    m.fpstate = fp;
    fr->uc.uc_sigmask = restore_mask;
    fr->info.si_signo = sig;
    fr->info.si_code = fault_addr ? 1 /* SEGV_MAPERR */ : 0 /* SI_USER */;
    if (fault_addr) fr->info.addr = fault_addr;
    if (sig == abi::SIGCHLD) fr->info.si_code = 1;  // CLD_EXITED

    f->rdi = static_cast<u64>(sig);
    f->rsi = reinterpret_cast<u64>(&fr->info);
    f->rdx = reinterpret_cast<u64>(&fr->uc);
    f->rax = 0;
    f->rip = a.handler;
    f->rsp = sp;
    f->rflags &= ~0x500ull;  // DF, TF
    t->sigmask |= a.mask | ((a.flags & abi::SA_NODEFER) ? 0 : sigbit(sig));
    t->sigmask &= ~kUnblockable;
    if (a.flags & abi::SA_RESETHAND) {
        a.handler = abi::SIG_DFL;
        a.flags &= ~abi::SA_SIGINFO;
    }
    mirror_mask(t);
    (void)p;
}

bool deliver_signals(Thread* t, Frame* f, void* xsave) {
    Process* p = t->proc;
    u64 pend = pending_deliverable(t);
    if (!pend) return false;
    int sig = static_cast<int>(_tzcnt_u64(pend)) + 1;
    if (!take_signal(t, sig)) return false;
    abi::k_sigaction& a = p->actions[sig];
    if (sig == abi::SIGKILL || a.handler == abi::SIG_DFL) process_exit(t, sig);
    setup_frame(t, f, xsave, sig, a, 0);
    return true;
}

i64 sigreturn(Thread* t, Frame* f, void* xsave) {
    auto* fr = reinterpret_cast<abi::rt_sigframe*>(f->rsp - 8);
    if (!mm::is_mapped(reinterpret_cast<u64>(fr), sizeof *fr, abi::PROT_READ)) process_exit(t, abi::SIGSEGV);
    const abi::sigcontext& m = fr->uc.uc_mcontext;
    f->r8 = m.r8; f->r9 = m.r9; f->r10 = m.r10; f->r11 = m.r11; f->r12 = m.r12; f->r13 = m.r13;
    f->r14 = m.r14; f->r15 = m.r15; f->rdi = m.rdi; f->rsi = m.rsi; f->rbp = m.rbp; f->rbx = m.rbx;
    f->rdx = m.rdx; f->rax = m.rax; f->rcx = m.rcx; f->rsp = m.rsp; f->rip = m.rip;
    f->rflags = (f->rflags & ~0xdd5ull) | (m.eflags & 0xdd5ull);
    t->sigmask = fr->uc.uc_sigmask & ~kUnblockable;
    mirror_mask(t);
    u64 xbytes = lx_xsave_size - 64;
    if (xsave && m.fpstate && mm::is_mapped(m.fpstate, xbytes, abi::PROT_READ)) {
        auto* x = static_cast<std::uint8_t*>(xsave);
        std::memcpy(x, reinterpret_cast<void*>(m.fpstate), xbytes);
        // Keep xrstor from faulting on a damaged image: no compaction, no
        // unknown components, no reserved MXCSR bits.
        u64 xcr0 = _xgetbv(0);
        u64 bv;
        std::memcpy(&bv, x + 512, 8);
        bv &= xcr0;
        std::memcpy(x + 512, &bv, 8);
        std::memset(x + 520, 0, 56);
        std::uint32_t mxcsr;
        std::memcpy(&mxcsr, x + 24, 4);
        mxcsr &= 0xffff;
        std::memcpy(x + 24, &mxcsr, 4);
    }
    return 0;
}

// ---- exit ------------------------------------------------------------------------

[[noreturn]] void thread_exit_now(Thread* t, int code) {
    Process* p = t->proc;
    bool last;
    {
        PLock l;
        int live = 0;
        for (Thread* o : p->threads)
            if (!o->exit_requested || o == t) ++live;
        last = live <= 1;
        t->exit_requested = true;
    }
    if (last) process_exit(t, (code & 0xff) << 8);
    clear_child_tid(t);
    lx_longjmp(&t->exit_jb, kJmpExit);
}

void process_exit(Thread* t, int status) {
    Process* p = t->proc;
    if (p->exiting.exchange(true)) {
        clear_child_tid(t);
        lx_longjmp(&t->exit_jb, kJmpExit);
    }
    p->exit_status = status;
    stop_other_threads(p, t);
    writeback_shared(p, 0, ~0ull, true);
    lkl(nr::close_range, 0, 0x7fffffff, 0);
    if (p->lender) release_lender(t);
    clear_child_tid(t);
    mm::dom_leave(p);
    mm::release_all(p);
    notify_exit(p);
    lx_longjmp(&t->exit_jb, kJmpExit);
}

// ---- fork-domain residency ---------------------------------------------------------

namespace dom {

namespace {
Process* holder_of(Thread* t) { return t->proc->lender ? t->proc->lender : t->proc; }
}  // namespace

void acquire(Thread* t) {
    if (t->holding) return;
    Process* p = holder_of(t);
    mm::lock();
    bool yielded = false;
    for (;;) {
        Domain* d = p->dom;
        if (!d) break;
        if (d->resident == p) {
            // Another member is waiting and nothing of p runs: let it in first,
            // or a process that blocks only briefly would never be swapped out.
            if (!yielded && p->active == 0 && d->waiting > 0) {
                yielded = true;
                mm::wake_domain();
                mm::wait_domain(1);
                continue;
            }
            break;
        }
        if (!d->resident || d->resident->active == 0) {
            mm::dom_swap(p);
            break;
        }
        ++d->waiting;
        mm::wait_domain(50);
        --d->waiting;
    }
    ++p->active;
    t->holding = true;
    mm::unlock();
}

void release(Thread* t) {
    if (!t->holding) return;
    Process* p = holder_of(t);
    mm::lock();
    --p->active;
    t->holding = false;
    if (p->dom) mm::wake_domain();
    mm::unlock();
}

}  // namespace dom

Process* find_process(int pid) {
    PLock l;
    for (Process* p : g_procs)
        if (p->pid == pid && !p->exited) return p;
    return nullptr;
}

// ---- clone / exec / wait ---------------------------------------------------------

i64 sys_clone(Thread* t, Frame* f, u64 flags, u64 newsp, u64 ptid, u64 ctid, u64 tls) {
    Process* p = t->proc;
    bool thread = (flags & abi::CLONE_THREAD) || ((flags & abi::CLONE_VM) && !(flags & abi::CLONE_VFORK));
    Start s;
    s.frame = *f;
    s.frame.rax = 0;
    if (newsp) s.frame.rsp = newsp;
    s.share_from = t->tid;
    s.creds.capture();
    s.ptid = ptid;
    s.ctid = ctid;
    s.set_ctid = (flags & abi::CLONE_CHILD_SETTID) != 0;

    auto* nt = new Thread;
    nt->fs_base = (flags & abi::CLONE_SETTLS) ? tls : t->fs_base;
    nt->sigmask = t->sigmask;
    if (flags & abi::CLONE_CHILD_CLEARTID) nt->clear_child_tid = ctid;
    s.t = nt;

    if (thread) {
        nt->proc = p;
        ++p->refs;
        p->threaded = true;
        {
            PLock l;
            p->threads.push_back(nt);
        }
        s.kind = kThread;
        s.share_flags = kShareFiles | kShareFs | kJoinPgrp;
        s.set_ptid = (flags & abi::CLONE_PARENT_SETTID) != 0;
        return run_start(&s);
    }

    const bool vfork = (flags & abi::CLONE_VM) != 0;
    Process* c = new_process();
    c->refs = 2;  // its thread + the parent until reaped
    c->parent = p;
    if (vfork) c->lender = p;
    c->brk_start = p->brk_start;
    c->brk_cur = p->brk_cur;
    c->brk_limit = p->brk_limit;
    c->exe = p->exe;
    c->fixed_image = p->fixed_image;
    std::memcpy(c->actions, p->actions, sizeof c->actions);
    if (!vfork) {
        std::vector<std::pair<u64, u64>> alt;
        {
            PLock l;
            for (Thread* o : p->threads) {
                if (o->altstack.ss_flags & abi::SS_DISABLE) continue;
                mm::Region r;
                if (mm::region_info(o->altstack.ss_sp, &r)) alt.emplace_back(r.start, r.end);
            }
        }
        mm::dom_fork(p, c, alt);
    }
    nt->proc = c;
    nt->altstack = t->altstack;
    {
        PLock l;
        p->children.push_back(c);
        c->threads.push_back(nt);
    }
    s.kind = kFork;
    s.share_flags = ((flags & abi::CLONE_FILES) ? kShareFiles : kCopyFiles) | kCopyFs | kJoinPgrp;
    i64 r = run_start(&s);
    if (r < 0) {
        {
            PLock l;
            p->children.erase(std::remove(p->children.begin(), p->children.end(), c), p->children.end());
            c->exited = true;
        }
        if (!vfork) mm::dom_leave(c);
        unref(c);  // the parent's reference; the thread dropped its own
        return r;
    }
    if (vfork) {
        dom::Unhold u(t);
        WaitForSingleObject(c->released_event, INFINITE);
    }
    if ((flags & abi::CLONE_PARENT_SETTID) && mm::is_mapped(ptid, 4, abi::PROT_WRITE))
        *reinterpret_cast<int*>(ptid) = static_cast<int>(r);
    return r;
}

bool user_string(u64 a, std::string* out) {
    out->clear();
    for (;;) {
        if (!mm::is_mapped(a, 1, abi::PROT_READ)) return false;
        u64 page_end = mm::page_down(a) + mm::kPage;
        const char* s = reinterpret_cast<const char*>(a);
        std::size_t n = strnlen(s, page_end - a);
        out->append(s, n);
        if (a + n < page_end) return true;
        a = page_end;
        if (out->size() > (1u << 20)) return false;
    }
}

static bool user_strings(u64 v, std::vector<std::string>* out) {
    out->clear();
    if (!v) return true;
    for (int i = 0; i < 1 << 17; ++i, v += 8) {
        if (!mm::is_mapped(v, 8, abi::PROT_READ)) return false;
        u64 s = *reinterpret_cast<u64*>(v);
        if (!s) return true;
        std::string str;
        if (!user_string(s, &str)) return false;
        out->push_back(std::move(str));
    }
    return false;
}

i64 sys_execve(Thread* t, Frame* f, u64 path, u64 argv, u64 envp) {
    std::string spath;
    if (!user_string(path, &spath)) return -abi::EFAULT;
    std::vector<std::string> a, e;
    if (!user_strings(argv, &a) || !user_strings(envp, &e)) return -abi::EFAULT;
    int r = check_exec(spath);
    if (r < 0) return r;
    t->exec_path = std::move(spath);
    t->exec_argv = std::move(a);
    t->exec_envp = std::move(e);
    t->exec_pending = true;
    lx_longjmp(&t->exit_jb, kJmpExec);
}

void share_fixed(Process* p, u64 a, u64 b) {
    std::vector<std::pair<u64, u64>> alt;
    {
        PLock l;
        for (Process* q : g_procs) {
            if (q == p || q->exited) continue;
            for (Thread* o : q->threads)
                if (!(o->altstack.ss_flags & abi::SS_DISABLE) && o->altstack.ss_size)
                    alt.emplace_back(o->altstack.ss_sp, o->altstack.ss_sp + o->altstack.ss_size);
        }
    }
    mm::dom_share(p, a, b, alt);
}

bool chld_info(Process* p, int* code, int* pid, int* status) {
    if (!p->chld_set.load()) return false;
    PLock l;
    if (!p->chld_set) return false;
    auto [cpid, st] = p->chld;
    p->chld_set = false;
    *pid = cpid;
    *code = (st & 0x7f) == 0 ? 1 /* CLD_EXITED */ : (st & 0x80) ? 3 /* CLD_DUMPED */ : 2 /* CLD_KILLED */;
    *status = (st & 0x7f) == 0 ? (st >> 8) & 0xff : st & 0x7f;
    return true;
}

static bool wait_match(Process* c, i64 pid) { return pid == -1 || pid == 0 || pid < -1 || c->pid == pid; }

i64 sys_wait4(Thread* t, i64 pid, u64 status, int options, u64 rusage) {
    Process* p = t->proc;
    for (;;) {
        ResetEvent(p->child_event);
        Process* found = nullptr;
        bool any = false;
        int st = 0, cpid = 0;
        {
            PLock l;
            for (Process* c : p->children) {
                if (!wait_match(c, pid)) continue;
                any = true;
                if (c->exited) {
                    found = c;
                    break;
                }
            }
            if (found) {
                st = found->exit_status;
                cpid = found->pid;
                if (!(options & abi::WNOWAIT))
                    p->children.erase(std::find(p->children.begin(), p->children.end(), found));
                else
                    found = nullptr;
            }
        }
        if (found || cpid) {
            if (found) unref(found);
            if (status && mm::is_mapped(status, 4, abi::PROT_WRITE)) *reinterpret_cast<int*>(status) = st;
            if (rusage && mm::is_mapped(rusage, 144, abi::PROT_WRITE)) std::memset(reinterpret_cast<void*>(rusage), 0, 144);
            return cpid;
        }
        if (!any) return -abi::ECHILD;
        if (options & abi::WNOHANG) return 0;
        i64 r = wait_until(t, ~0ull, [&](DWORD ms) { return WaitForSingleObject(p->child_event, ms) == WAIT_OBJECT_0; });
        if (r < 0) return r;
    }
}

i64 sys_waitid(Thread* t, int idtype, i64 id, u64 info, int options) {
    i64 pid = idtype == abi::P_PID ? id : -1;
    int st = 0;
    i64 r = sys_wait4(t, pid, reinterpret_cast<u64>(&st), options, 0);
    if (r < 0) return r;
    if (info && mm::is_mapped(info, sizeof(abi::siginfo), abi::PROT_WRITE)) {
        auto* si = reinterpret_cast<abi::siginfo*>(info);
        std::memset(si, 0, sizeof *si);
        if (r > 0) {
            si->si_signo = abi::SIGCHLD;
            bool killed = (st & 0x7f) != 0;
            si->si_code = killed ? 2 /* CLD_KILLED */ : 1 /* CLD_EXITED */;
            si->kill.pid = static_cast<std::int32_t>(r);
            si->kill.uid = 0;
            si->kill.status = killed ? (st & 0x7f) : ((st >> 8) & 0xff);
        }
    }
    return 0;
}

// ---- kill ------------------------------------------------------------------------

static void kill_process(Process* target) {
    PLock l;
    if (target->exited) return;
    target->kill_pending = true;
    for (Thread* o : target->threads) {
        if (o->tid) lkl(nr::tgkill, o->tid, o->tid, abi::SIGKILL);
    }
    if (!target->threads.empty()) force_out(target->threads.front(), kill_trampoline);
}

i64 sys_kill(Thread* t, i64 pid, int sig) {
    if (sig < 0 || sig > abi::NSIG) return -abi::EINVAL;
    Process* p = t->proc;
    if (pid == p->pid) {
        if (sig) p->pending |= sigbit(sig);
        if (sig == abi::SIGKILL) process_exit(t, abi::SIGKILL);
        return 0;
    }
    if (pid > 0) {
        if (Process* target = find_process(static_cast<int>(pid))) {
            if (!sig) return 0;
            if (sig == abi::SIGKILL) {
                kill_process(target);
                return 0;
            }
            if (lkl(nr::kill, pid, sig) < 0) target->pending |= sigbit(sig);
            target->lkl_signal_hint = true;
            ++g_sig_epoch;
            return 0;
        }
    }
    i64 r = lkl(nr::kill, pid, sig);
    ++g_sig_epoch;
    if (sig == abi::SIGKILL && pid != -1 && (pid <= 0)) {
        i64 pg = pid == 0 ? lkl(nr::getpgid, 0) : -pid;
        std::vector<Process*> victims;
        {
            PLock l;
            for (Process* q : g_procs)
                if (q != p && !q->exited && q->pid && lkl(nr::getpgid, q->pid) == pg) victims.push_back(q);
        }
        for (Process* q : victims) kill_process(q);
    }
    return r;
}

i64 sys_tgkill(Thread* t, i64 tgid, i64 tid, int sig) {
    if (sig < 0 || sig > abi::NSIG) return -abi::EINVAL;
    if (tid == t->tid) {
        if (sig) t->pending |= sigbit(sig);
        if (sig == abi::SIGKILL) process_exit(t, abi::SIGKILL);
        return 0;
    }
    {
        PLock l;
        for (Process* q : g_procs)
            for (Thread* o : q->threads)
                if (o->tid == tid) {
                    if (!sig) return 0;
                    if (sig == abi::SIGKILL) {
                        kill_process(q);
                        return 0;
                    }
                    o->pending |= sigbit(sig);
                    lkl(nr::tgkill, tid, tid, 0);
                    ++g_sig_epoch;
                    return 0;
                }
    }
    return lkl(nr::tgkill, tid, tid, sig);
}

// ---- futex -----------------------------------------------------------------------

static i64 clock_now_ns(bool realtime) {
    ::lkl::timespec ts{};
    lkl(nr::clock_gettime, realtime ? 0 : 1, reinterpret_cast<i64>(&ts));
    return ts.tv_sec * 1000000000ll + ts.tv_nsec;
}

i64 sys_futex(Thread* t, u64 uaddr, int op, std::uint32_t val, u64 timeout, u64 uaddr2, std::uint32_t val3) {
    int cmd = op & 127;
    bool realtime = (op & abi::FUTEX_CLOCK_REALTIME) != 0;
    if (uaddr & 3) return -abi::EINVAL;
    auto* word = reinterpret_cast<volatile std::uint32_t*>(uaddr);
    switch (cmd) {
        case abi::FUTEX_WAIT:
        case abi::FUTEX_WAIT_BITSET: {
            if (!mm::is_mapped(uaddr, 4, abi::PROT_READ)) return -abi::EFAULT;
            u64 ms = ~0ull;
            if (timeout) {
                if (!mm::is_mapped(timeout, 16, abi::PROT_READ)) return -abi::EFAULT;
                auto* ts = reinterpret_cast<const abi::timespec*>(timeout);
                i64 ns = ts->tv_sec * 1000000000ll + ts->tv_nsec;
                if (cmd == abi::FUTEX_WAIT_BITSET) ns -= clock_now_ns(realtime);
                ms = ns <= 0 ? 0 : static_cast<u64>((ns + 999999) / 1000000);
            }
            if (*word != val) return -abi::EAGAIN;
            std::uint32_t expect = val;
            // The slice runs without residency, so it trusts WaitOnAddress
            // (which returns early if the word changed) instead of reading
            // the word itself; a spurious wakeup is allowed for FUTEX_WAIT.
            i64 r = wait_until(t, ms, [&](DWORD slice) {
                return WaitOnAddress(const_cast<std::uint32_t*>(word), &expect, 4, slice) != FALSE;
            });
            if (r == -abi::ETIMEDOUT && ms != ~0ull) return -abi::ETIMEDOUT;
            return r == -abi::ERESTARTSYS && timeout ? -abi::EINTR : r;
        }
        case abi::FUTEX_WAKE:
        case abi::FUTEX_WAKE_BITSET:
            if (val == 1)
                WakeByAddressSingle(reinterpret_cast<void*>(uaddr));
            else if (val > 1)
                WakeByAddressAll(reinterpret_cast<void*>(uaddr));
            return val ? 1 : 0;
        case abi::FUTEX_REQUEUE:
        case abi::FUTEX_CMP_REQUEUE:
            if (cmd == abi::FUTEX_CMP_REQUEUE && *word != val3) return -abi::EAGAIN;
            WakeByAddressAll(reinterpret_cast<void*>(uaddr));
            return 1;
        case abi::FUTEX_WAKE_OP: {
            if (!mm::is_mapped(uaddr2, 4, abi::PROT_WRITE)) return -abi::EFAULT;
            int opk = (val3 >> 28) & 15, cmp = (val3 >> 24) & 15;
            std::int32_t oparg = static_cast<std::int32_t>(val3 << 8) >> 20;
            std::int32_t cmparg = static_cast<std::int32_t>(val3 << 20) >> 20;
            if (opk & 8) oparg = 1 << (oparg & 31);
            auto* w2 = reinterpret_cast<volatile long*>(uaddr2);
            long old, nv;
            do {
                old = *w2;
                switch (opk & 7) {
                    case 0: nv = oparg; break;
                    case 1: nv = old + oparg; break;
                    case 2: nv = old | oparg; break;
                    case 3: nv = old & ~oparg; break;
                    case 4: nv = old ^ oparg; break;
                    default: return -abi::ENOSYS;
                }
            } while (_InterlockedCompareExchange(w2, nv, old) != old);
            WakeByAddressAll(reinterpret_cast<void*>(uaddr));
            std::int32_t o = static_cast<std::int32_t>(old);
            bool hit = false;
            switch (cmp) {
                case 0: hit = o == cmparg; break;
                case 1: hit = o != cmparg; break;
                case 2: hit = o < cmparg; break;
                case 3: hit = o <= cmparg; break;
                case 4: hit = o > cmparg; break;
                case 5: hit = o >= cmparg; break;
            }
            if (hit) WakeByAddressAll(reinterpret_cast<void*>(uaddr2));
            return 1;
        }
        default:
            return -abi::ENOSYS;
    }
}

// ---- exceptions -------------------------------------------------------------------

namespace {

Frame frame_from(const CONTEXT& c) {
    Frame f{};
    f.rip = c.Rip; f.rsp = c.Rsp; f.rflags = c.EFlags;
    f.r15 = c.R15; f.r14 = c.R14; f.r13 = c.R13; f.r12 = c.R12; f.r11 = c.R11; f.r10 = c.R10;
    f.r9 = c.R9; f.r8 = c.R8; f.rdi = c.Rdi; f.rsi = c.Rsi; f.rbp = c.Rbp; f.rbx = c.Rbx;
    f.rdx = c.Rdx; f.rcx = c.Rcx; f.rax = c.Rax;
    return f;
}

const char* signame(int sig) {
    switch (sig) {
        case abi::SIGSEGV: return "SIGSEGV";
        case abi::SIGILL: return "SIGILL";
        case abi::SIGFPE: return "SIGFPE";
        case abi::SIGTRAP: return "SIGTRAP";
        case abi::SIGBUS: return "SIGBUS";
        default: return "signal";
    }
}

[[noreturn]] void fault_trampoline(int sig) {
    Thread* t = current();
    t->in_host = true;
    Process* p = t->proc;
    Frame fr = frame_from(t->fault_ctx);
    abi::k_sigaction& a = p->actions[sig];
    if (a.handler > abi::SIG_IGN && !(t->sigmask & sigbit(sig))) {
        setup_frame(t, &fr, nullptr, sig, a, t->fault_addr);
        t->in_host = false;
        set_fs_base(t->fs_base);
        lx_enter(&fr);
    }
    char msg[256];
    int n = std::snprintf(msg, sizeof msg, "%s[%d]: %s at %llx ip %llx sp %llx\n", p->exe.c_str(), p->pid,
                          signame(sig), static_cast<unsigned long long>(t->fault_addr),
                          static_cast<unsigned long long>(fr.rip), static_cast<unsigned long long>(fr.rsp));
    if (n > 0) host::console_write(msg, static_cast<std::size_t>(std::min(n, 255)));
    process_exit(t, sig);
}

LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    CONTEXT* ctx = ep->ContextRecord;
    DWORD code = er->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2 && er->ExceptionInformation[0] == 1 &&
        mm::cow_fault(er->ExceptionInformation[1])) {
        Thread* t = current();
        if (t && !t->in_host) set_fs_base(t->fs_base);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2 && mm::handle_fault(er->ExceptionInformation[1])) {
        Thread* t = current();
        if (t && !t->in_host) set_fs_base(t->fs_base);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    Thread* t = current();
    if (!t || t->in_host) return EXCEPTION_CONTINUE_SEARCH;
    t->in_host = true;
    if (code == EXCEPTION_ACCESS_VIOLATION && t->fs_base && get_fs_base() != t->fs_base) {
        set_fs_base(t->fs_base);  // Windows reset the FS base under us; retry
        t->in_host = false;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == EXCEPTION_ILLEGAL_INSTRUCTION) {
        auto* ip = reinterpret_cast<const std::uint8_t*>(ctx->Rip);
        if (ip[0] == 0x0f && ip[1] == 0x0b && patch::is_trap_site(ctx->Rip)) {
            asm volatile("movq %0, %%gs:(%1)" ::"r"(ctx->Rip + 2), "r"(lx_slot_resume) : "memory");
            ctx->Rip = patch::trap_stub();
            t->in_host = false;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    int sig;
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:
        case EXCEPTION_IN_PAGE_ERROR:
        case EXCEPTION_STACK_OVERFLOW: sig = abi::SIGSEGV; break;
        case EXCEPTION_ILLEGAL_INSTRUCTION:
        case EXCEPTION_PRIV_INSTRUCTION: sig = abi::SIGILL; break;
        case EXCEPTION_BREAKPOINT:
        case EXCEPTION_SINGLE_STEP: sig = abi::SIGTRAP; break;
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
        case EXCEPTION_INT_OVERFLOW:
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:
        case EXCEPTION_FLT_INVALID_OPERATION:
        case EXCEPTION_FLT_OVERFLOW:
        case EXCEPTION_FLT_UNDERFLOW:
        case EXCEPTION_FLT_INEXACT_RESULT: sig = abi::SIGFPE; break;
        case EXCEPTION_DATATYPE_MISALIGNMENT: sig = abi::SIGBUS; break;
        default:
            t->in_host = false;
            return EXCEPTION_CONTINUE_SEARCH;
    }
    t->fault_ctx = *ctx;
    t->fault_addr = code == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2 ? er->ExceptionInformation[1] : 0;
    ctx->Rcx = static_cast<DWORD64>(sig);
    ctx->Rsp = (t->host_stack_top & ~15ull) - 8;
    ctx->Rip = reinterpret_cast<DWORD64>(&fault_trampoline);
    return EXCEPTION_CONTINUE_EXECUTION;
}

// Last words for a fault in host code (the runtime or lkl.o): where it was,
// as an offset into unkernel.exe for llvm-symbolizer.
LONG WINAPI crash_report(EXCEPTION_POINTERS* ep) {
    EXCEPTION_RECORD* er = ep->ExceptionRecord;
    CONTEXT* c = ep->ContextRecord;
    u64 base = reinterpret_cast<u64>(GetModuleHandleW(nullptr));
    Thread* t = current();
    char msg[512];
    int n = std::snprintf(msg, sizeof msg,
                          "\nunkernel: fatal exception %08lx at %llx (unkernel.exe+%llx) addr %llx rsp %llx; "
                          "thread %s tid %d in_host %d\n",
                          er->ExceptionCode, static_cast<unsigned long long>(c->Rip),
                          static_cast<unsigned long long>(c->Rip - base),
                          static_cast<unsigned long long>(er->NumberParameters >= 2 ? er->ExceptionInformation[1] : 0),
                          static_cast<unsigned long long>(c->Rsp), t ? t->proc->exe.c_str() : "host", t ? t->tid : 0,
                          t ? static_cast<int>(t->in_host.load()) : -1);
    if (n > 0) host::console_write(msg, static_cast<std::size_t>(std::min(n, 511)));
    // Return addresses on the stack, for a rough backtrace.
    auto* sp = reinterpret_cast<u64*>(c->Rsp);
    MEMORY_BASIC_INFORMATION mbi;
    for (int i = 0, shown = 0; i < 512 && shown < 16; ++i) {
        if (!VirtualQuery(sp + i, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT) break;
        u64 v = sp[i];
        if (v > base && v < base + 0x4000000) {
            n = std::snprintf(msg, sizeof msg, "  [rsp+%x] unkernel.exe+%llx\n", i * 8, static_cast<unsigned long long>(v - base));
            host::console_write(msg, static_cast<std::size_t>(n));
            ++shown;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

}  // namespace

// ---- runtime init and spawning -----------------------------------------------------

void init_runtime() {
    static std::once_flag once;
    std::call_once(once, [] {
        InitializeCriticalSectionAndSpinCount(&g_plock, 4000);
        mm::init();
        patch::init();
        AddVectoredExceptionHandler(1, veh);
        SetUnhandledExceptionFilter(crash_report);
        // Every LKL task shares host0's signal handlers. LKL never runs
        // handlers (no user mode): a non-default disposition just keeps a
        // signal pending, where it interrupts blocking syscalls until the
        // runtime collects it with rt_sigtimedwait.
        struct {
            u64 handler, flags, mask;
        } act{};
        for (int s = 1; s <= abi::NSIG; ++s) {
            if (s == abi::SIGKILL || s == abi::SIGSTOP || s == abi::SIGCHLD) continue;
            bool ign = s == abi::SIGTTOU || s == abi::SIGTTIN || s == abi::SIGTSTP;
            act.handler = ign ? abi::SIG_IGN : kLklDummyHandler;
            lkl(nr::rt_sigaction, s, reinterpret_cast<i64>(&act), 0, 8);
        }
    });
}

Process* spawn(const SpawnSpec& spec, i64* result) {
    init_runtime();
    Process* p = new_process();
    p->refs = 2;  // the thread + the spawner
    p->spawned = true;
    auto* t = new Thread;
    t->proc = p;
    p->threads.push_back(t);
    Start s;
    s.kind = kSpawn;
    s.t = t;
    s.spawn = &spec;
    s.share_from = static_cast<int>(lkl(nr::gettid));
    s.share_flags = kCopyFiles | kCopyFs;
    *result = run_start(&s);
    if (*result < 0) {
        p->exited = true;
        SetEvent(p->exited_event);
    }
    return p;
}

void process_release(Process* p) { unref(p); }

}  // namespace lx
