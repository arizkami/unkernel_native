// Linux ELF runtime: runs x86-64 Linux programs (static or dynamic, PIE or
// not) natively inside unkernel.exe, with lkl.o as their kernel.
//
//   - Code runs on the CPU as is. Every `syscall` instruction is found with
//     an instruction decoder when a module is mapped and is patched into a
//     jump to a trampoline (or, where that is impossible, into `ud2`, which
//     traps to a vectored exception handler).
//   - Syscalls are translated from x86-64 numbering to LKL's asm-generic
//     numbering and run by lkl_syscall() in an LKL task that belongs to the
//     calling thread. File systems, pipes, ttys, sockets: all the kernel's.
//   - Memory (mmap/brk), threads, fork/exec/wait, futexes and signal frames
//     are done here, because LKL has no user address space.
//
// Internal header shared by src/linux/*.cpp.
#pragma once

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "linux/lx_abi.hpp"

namespace lx {

using u64 = std::uint64_t;
using i64 = std::int64_t;

// Saved user registers; layout fixed by lx_entry.S.
struct Frame {
    u64 rip, rsp, rflags;
    u64 r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rbx, rdx, rcx, rax;
    u64 ret;  // return address into the stub (0 on the trap path)
};

struct alignas(16) JmpBuf {
    u64 regs[30];
};

extern "C" {
void lx_enter(const Frame* f);
__attribute__((returns_twice)) int lx_setjmp(JmpBuf* jb);
[[noreturn]] void lx_longjmp(JmpBuf* jb, int value);
void lx_syscall_entry();
extern u64 lx_slot_saved, lx_slot_host, lx_slot_resume, lx_xsave_size;
extern void* lx_exit_thunk;
}

// ---- LKL ---------------------------------------------------------------------
i64 lkl(long nr, i64 a = 0, i64 b = 0, i64 c = 0, i64 d = 0, i64 e = 0, i64 f = 0);
int lkl_nr(const char* name);  // LKL number of a syscall by name, -1 if absent

// ---- memory ------------------------------------------------------------------
struct Process;

namespace mm {
constexpr u64 kPage = 4096;
inline u64 page_down(u64 a) { return a & ~(kPage - 1); }
inline u64 page_up(u64 a) { return (a + kPage - 1) & ~(kPage - 1); }

enum Kind : int { kAnon, kFile, kStack, kBrk, kImage, kStubs };

void init();
// Address space reservation for a new mapping: as near as possible to `close_to`, within 1 GiB, when
// non-zero, at `hint` if that range is free, anywhere otherwise. 0 on failure.
u64 reserve(u64 len, u64 hint = 0, u64 close_to = 0, u64 align = kPage);
// Gives back part of a reservation that will not be mapped.
void unreserve(u64 a, u64 b);
// Creates a mapping (MAP_FIXED semantics if `fixed`). The pages are reserved;
// they are committed on first touch, or now with `populate`. Returns the
// address or -errno.
i64 map(Process* p, u64 addr, u64 len, int prot, int flags, int kind, bool populate = false);
i64 unmap(Process* p, u64 addr, u64 len);
i64 protect(Process* p, u64 addr, u64 len, int prot);
// Makes [addr, addr+len) committed and writable for the host (loader,
// patcher); reapply_protection() puts the mappings' own protection back.
bool commit_for_host(u64 addr, u64 len);
void reapply_protection(u64 addr, u64 len);
bool is_mapped(u64 addr, u64 len, int need_prot);
// Vectored-exception hook: commits a page of a mapping on first touch.
bool handle_fault(u64 addr);
void release_all(Process* p);
void zero(u64 addr, u64 len);  // MADV_DONTNEED on private anonymous memory
u64 committed_bytes();

struct Region {
    u64 start = 0, end = 0;
    int prot = 0, flags = 0, kind = 0;
    Process* owner = nullptr;
};
bool region_info(u64 addr, Region* out);
// The text of /proc/PID/maps for p's mappings.
std::string maps_text(Process* p);
// True if nothing is mapped in [a, b) and the range can be mapped.
bool range_free(u64 a, u64 b);

// ---- fork domains ----
// fork() leaves parent and child at the same addresses in the one Windows
// address space. The processes that share addresses this way form a domain;
// one member at a time is resident (its contents are in memory), and the
// others keep copies of just the pages where they differ. While a domain has
// two or more members its writable pages are kept read-only: the first write
// after a swap saves the page for every member that still relied on it.
using Page = std::shared_ptr<const std::vector<std::uint8_t>>;  // null: a zero page

struct SavedRegion {
    u64 start, end;
    int prot, flags, kind;
};

struct View {                        // a non-resident member's part of the domain
    std::vector<SavedRegion> regions;  // its mappings inside the domain ranges
    std::map<u64, Page> pages;         // its contents where memory holds someone else's
};

// All of these take the memory lock themselves.
void lock();
void unlock();
// Waits on the domain condition variable; the memory lock must be held once.
void wait_domain(DWORD ms);
void wake_domain();
// p (resident, or in no domain) forks c: c joins p's domain, which is created
// if needed, with p's current mappings.
// hot_stacks: extra ranges that must stay writable (the threads' signal stacks).
void dom_fork(Process* p, Process* c, const std::vector<std::pair<u64, u64>>& hot_stacks);
// p (in no domain) maps [a, b) at a fixed address where another process has
// memory: a second instance of a fixed-address executable. p joins that
// process's domain, extended over [a, b) and its mappings outside the arena,
// and becomes resident once that process has no active threads. False if no
// other process is in the way, or two are. alt: the signal stacks of all
// threads, kept writable like the stacks of fork domains.
bool dom_share(Process* p, u64 a, u64 b, const std::vector<std::pair<u64, u64>>& alt);
// Makes p resident (memory lock held; the current resident has no active threads).
void dom_swap(Process* p);
// p leaves its domain (exec or exit); the domain dissolves at one member.
void dom_leave(Process* p);
// Vectored-exception hook for a write to a page kept read-only for a domain.
bool cow_fault(u64 addr);
}  // namespace mm

// ---- syscall patching --------------------------------------------------------
namespace patch {
void init();
// Patches every syscall instruction found by decoding [code, code+len),
// which is mapped at the same address it will run at.
int code_range(Process* p, u64 code, u64 len);
// Looks up the ELF section headers of `fd` and patches the executable
// sections that fall inside the file range [off, off+len) mapped at addr.
int file_mapping(Process* p, int fd, u64 off, u64 addr, u64 len);
bool is_trap_site(u64 rip);
void forget(u64 a, u64 b);  // code in [a, b) was unmapped
u64 resume_rip(u64 ret_to_stub);
u64 trap_stub();
}  // namespace patch

// ---- processes ---------------------------------------------------------------
struct Thread;

struct SharedMap {  // writable MAP_SHARED file mapping, written back on msync/munmap/exit
    u64 addr, len;
    int fd;         // private dup of the mapped file
    u64 off;
};

struct Process {
    std::atomic<int> refs{1};
    int pid = 0;            // LKL pid of the main task
    bool spawned = false;   // started by the host (ush), which reaps it
    int pgid_hint = 0;
    Process* parent = nullptr;
    std::vector<Process*> children;
    std::vector<Thread*> threads;
    std::atomic<bool> threaded{false};  // ever had a second thread
    bool fixed_image = false;           // its executable is linked at a fixed address
    std::atomic<bool> exiting{false};
    std::atomic<bool> kill_pending{false};
    int exit_status = 0;    // wait(2) encoding
    bool exited = false;
    HANDLE exited_event = nullptr;
    HANDLE child_event = nullptr;  // pulsed when a child exits (wait4)

    // memory
    u64 brk_start = 0, brk_cur = 0, brk_limit = 0;
    std::string exe;
    std::vector<u64> auxv;  // as passed to the program (prctl PR_GET_AUXV)
    std::vector<std::pair<u64, u64>> stub_pools;
    std::vector<u64> stub_misses;  // code addresses no stub pool could be placed near
    std::vector<SharedMap> shared_maps;

    // signals
    abi::k_sigaction actions[abi::NSIG + 1] = {};
    std::atomic<u64> pending{0};
    std::atomic<bool> lkl_signal_hint{false};
    // The exit (pid, wait status) behind a SIGCHLD that waits in LKL for
    // signalfd or sigtimedwait, which see no siginfo from LKL (see chld_info).
    std::pair<int, int> chld{0, 0};  // guarded by the process lock
    std::atomic<bool> chld_set{false};
    std::atomic<int> wakes[abi::NSIG + 1] = {};  // wake signals sent through LKL, not yet collected

    // vfork child (CLONE_VM) running in the parent's memory until exec or exit
    Process* lender = nullptr;
    HANDLE released_event = nullptr;  // lender waits on it
    u64 clear_tid_on_release = 0;

    // fork domain (see mm::View); guarded by the memory lock
    struct Domain* dom = nullptr;
    int active = 0;  // threads running Linux code or touching user memory
    mm::View view;   // valid while a member is not resident
};

struct Domain {
    std::vector<Process*> members;
    Process* resident = nullptr;
    std::map<u64, u64> ranges;  // start -> end: the addresses the members share
    // Stacks inside the ranges. Windows writes exception frames below rsp, so
    // these can never be read-only: instead every non-resident member keeps
    // a full copy of them, taken when it stops being resident.
    std::map<u64, u64> hot;
    // What memory holds at each committed stack page, valid for the pages
    // write watching has not seen written since. Members share these copies,
    // so a swap rewrites only the pages that differ.
    std::map<u64, mm::Page> hot_mem;
    int waiting = 0;            // threads waiting to make their process resident
};

struct Thread {
    Process* proc = nullptr;
    HANDLE handle = nullptr;
    DWORD win_tid = 0;
    int tid = 0;            // LKL tid of this thread's task
    u64 fs_base = 0;
    u64 clear_child_tid = 0;
    u64 sigmask = 0;
    abi::stack_t altstack{0, abi::SS_DISABLE, 0, 0};
    std::atomic<u64> pending{0};
    std::atomic<bool> in_host{false};
    std::atomic<bool> exit_requested{false};
    JmpBuf exit_jb;
    int exit_code = 0;
    // exec request handed from the syscall to the thread's host loop
    bool exec_pending = false;
    std::string exec_path;
    std::vector<std::string> exec_argv, exec_envp;
    std::string scratch;
    u64 host_stack_top = 0;
    Frame start_frame{};
    // signals collected from LKL
    u64 seen_epoch = 0;
    u64 last_drain = 0;
    u64 saved_sigmask = 0;          // sigsuspend: mask to restore after the handler
    bool saved_sigmask_valid = false;
    // synchronous exception being turned into a signal
    CONTEXT fault_ctx;
    u64 fault_addr = 0;
    bool holding = false;  // counted in active of its process (or of the vfork lender)
};

// Residency in a fork domain. A thread holds its process while it runs Linux
// code or touches user memory, and lets go around anything that blocks.
namespace dom {
void acquire(Thread* t);
void release(Thread* t);
struct Unhold {
    Thread* t;
    bool was;
    explicit Unhold(Thread* th) : t(th), was(th && th->holding) {
        if (was) release(t);
    }
    ~Unhold() {
        if (was) acquire(t);
    }
    Unhold(const Unhold&) = delete;
    Unhold& operator=(const Unhold&) = delete;
};
// Whether a syscall of t should let go of residency while it blocks.
inline bool in_domain(Thread* t);
}  // namespace dom

extern std::atomic<u64> g_sig_epoch;  // bumped when LKL may hold a new signal for some task

Thread* current();
void set_fs_base(u64 base);

// Builds the initial frame for a freshly loaded image.
struct Image {
    u64 entry = 0;   // where to jump (interpreter entry for dynamic programs)
    u64 sp = 0;
};
// Loads `path` into p's address space (after the old one was released) and
// builds argv/envp/auxv on a new stack. Returns 0 or -errno.
int load_program(Process* p, const std::string& path, const std::vector<std::string>& argv,
                 const std::vector<std::string>& envp, Image* out, std::string* err);
// Checks that `path` can be exec'd (exists, ELF x86-64 or #! script).
int check_exec(const std::string& path);
i64 pread_full(int fd, void* buf, u64 len, u64 off);
bool user_string(u64 addr, std::string* out);

enum : int { kReturnToStub = 0, kFullRestore = 1 };

// lx_proc.cpp
void init_runtime();
struct SpawnSpec {
    std::string path;
    std::vector<std::string> argv, envp;
    int stdio[3] = {0, 1, 2};  // fds of the spawning thread that become 0, 1, 2
    bool ctty = false;         // make stdin the controlling terminal of a new session
};
// Starts a process; *result is its pid or -errno. The caller owns one
// reference: wait on exited_event, then process_release().
Process* spawn(const SpawnSpec& spec, i64* result);
void process_release(Process* p);

[[noreturn]] void thread_exit_now(Thread* t, int code);
[[noreturn]] void process_exit(Thread* t, int status);  // status in wait() encoding
void writeback_shared(Process* p, u64 a, u64 b, bool drop);
void mirror_mask(Thread* t);
void drain_lkl(Thread* t);
bool maybe_drain(Thread* t);
bool signal_ready(Thread* t);
// Waits in short slices; slice(ms) returns true when done. Returns 0,
// -ETIMEDOUT, -ERESTARTSYS (a signal is ready) or -EINTR (exit requested).
i64 wait_until(Thread* t, u64 timeout_ms, const std::function<bool(DWORD)>& slice);
// For a call that returned -ERESTART*: 0 restart now, 1 fail with EINTR,
// 2 run the handler, then restart.
int restart_disposition(Thread* t, i64 ret);
i64 sys_clone(Thread* t, Frame* f, u64 flags, u64 newsp, u64 ptid, u64 ctid, u64 tls);
i64 sys_execve(Thread* t, Frame* f, u64 path, u64 argv, u64 envp);
// Before p maps its fixed-address executable over [a, b): shares the
// addresses with a process already there (mm::dom_share).
void share_fixed(Process* p, u64 a, u64 b);
i64 sys_wait4(Thread* t, i64 pid, u64 status, int options, u64 rusage);
i64 sys_waitid(Thread* t, int idtype, i64 id, u64 info, int options);
i64 sys_kill(Thread* t, i64 pid, int sig);
i64 sys_tgkill(Thread* t, i64 tgid, i64 tid, int sig);
i64 sys_futex(Thread* t, u64 uaddr, int op, std::uint32_t val, u64 timeout, u64 uaddr2, std::uint32_t val3);
// Delivers pending signals at syscall exit. Returns true if the frame was
// redirected to a handler (full restore needed).
bool deliver_signals(Thread* t, Frame* f, void* xsave);
i64 sigreturn(Thread* t, Frame* f, void* xsave);
// LKL queues no siginfo for signals (its tasks are kernel threads), so a
// SIGCHLD read from it says nothing about the child. Fills in what
// notify_exit recorded, once: CLD_* code, pid, status. False if nothing is.
bool chld_info(Process* p, int* code, int* pid, int* status);
Process* find_process(int pid);

// lx_bounce.cpp: blocking syscalls of fork-domain members run on host copies
// of their buffers, with residency released. False if nr is not one of them.
bool bounce_call(Thread* t, u64 nr, Frame* f, i64* ret);

inline bool dom::in_domain(Thread* t) {
    // A thread of a threaded process may block in a call when a sibling
    // forks: it must not keep residency then, so those always bounce too.
    // So do processes of a fixed-address executable, which another instance
    // of it may have to share addresses with while they wait for it.
    Process* p = t->proc->lender ? t->proc->lender : t->proc;
    return p->dom != nullptr || t->proc->threaded || t->proc->fixed_image;
}

}  // namespace lx
