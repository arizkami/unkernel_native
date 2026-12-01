// The x86-64 Linux user ABI as seen by ELF programs: constants and the
// structures whose layout differs from LKL's asm-generic ones (stat,
// epoll_event) or that only exist on the user side (signal frames, auxv).
#pragma once

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <fcntl.h>

// The Windows CRT defines some of these names as macros with Windows values.
#undef EPERM
#undef ENOENT
#undef ESRCH
#undef EINTR
#undef EIO
#undef ENXIO
#undef E2BIG
#undef ENOEXEC
#undef EBADF
#undef ECHILD
#undef EAGAIN
#undef ENOMEM
#undef EACCES
#undef EFAULT
#undef EBUSY
#undef EEXIST
#undef ENODEV
#undef ENOTDIR
#undef EISDIR
#undef EINVAL
#undef ENOTTY
#undef ESPIPE
#undef ERANGE
#undef ENOSYS
#undef ELOOP
#undef ENOTSUP
#undef ETIMEDOUT
#undef EPIPE
#undef O_RDONLY
#undef O_WRONLY
#undef O_RDWR
#undef O_CREAT
#undef O_TRUNC
#undef SIGINT
#undef SIGILL
#undef SIGFPE
#undef SIGSEGV
#undef SIGTERM
#undef SIGABRT
#undef SIG_DFL
#undef SIG_IGN
#undef NSIG

namespace lx::abi {

// errno
enum : int {
    EPERM = 1, ENOENT = 2, ESRCH = 3, EINTR = 4, EIO = 5, ENXIO = 6, E2BIG = 7, ENOEXEC = 8, EBADF = 9,
    ECHILD = 10, EAGAIN = 11, ENOMEM = 12, EACCES = 13, EFAULT = 14, EBUSY = 16, EEXIST = 17,
    ENODEV = 19, ENOTDIR = 20, EISDIR = 21, EINVAL = 22, ENOTTY = 25, ESPIPE = 29, EPIPE = 32, ERANGE = 34,
    ENOSYS = 38, ELOOP = 40, ENOTSUP = 95, ETIMEDOUT = 110,
    ERESTARTSYS = 512, ERESTARTNOINTR = 513, ERESTARTNOHAND = 514, ERESTART_RESTARTBLOCK = 516,
};

constexpr int AT_FDCWD = -100;
constexpr int AT_SYMLINK_NOFOLLOW = 0x100;
constexpr int AT_REMOVEDIR = 0x200;
constexpr int AT_EMPTY_PATH = 0x1000;
constexpr int O_RDONLY = 0, O_WRONLY = 1, O_RDWR = 2, O_CREAT = 0100, O_TRUNC = 01000,
              O_DIRECTORY = 0200000, O_CLOEXEC = 02000000;
constexpr int F_GETFD = 1, F_SETFD = 2, FD_CLOEXEC = 1;

// mmap
constexpr int PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4;
constexpr int MAP_SHARED = 0x01, MAP_PRIVATE = 0x02, MAP_SHARED_VALIDATE = 0x03, MAP_FIXED = 0x10,
              MAP_ANONYMOUS = 0x20, MAP_GROWSDOWN = 0x100, MAP_NORESERVE = 0x4000, MAP_POPULATE = 0x8000,
              MAP_STACK = 0x20000, MAP_FIXED_NOREPLACE = 0x100000;
constexpr int MREMAP_MAYMOVE = 1, MREMAP_FIXED = 2;
constexpr int MADV_DONTNEED = 4, MADV_FREE = 8;

// clone
constexpr std::uint64_t CLONE_VM = 0x100, CLONE_FS = 0x200, CLONE_FILES = 0x400, CLONE_SIGHAND = 0x800,
                        CLONE_PIDFD = 0x1000, CLONE_PTRACE = 0x2000, CLONE_VFORK = 0x4000,
                        CLONE_PARENT = 0x8000, CLONE_THREAD = 0x10000, CLONE_NEWNS = 0x20000,
                        CLONE_SYSVSEM = 0x40000, CLONE_SETTLS = 0x80000, CLONE_PARENT_SETTID = 0x100000,
                        CLONE_CHILD_CLEARTID = 0x200000, CLONE_DETACHED = 0x400000,
                        CLONE_CHILD_SETTID = 0x1000000;

// futex
constexpr int FUTEX_WAIT = 0, FUTEX_WAKE = 1, FUTEX_REQUEUE = 3, FUTEX_CMP_REQUEUE = 4, FUTEX_WAKE_OP = 5,
              FUTEX_WAIT_BITSET = 9, FUTEX_WAKE_BITSET = 10, FUTEX_PRIVATE_FLAG = 128,
              FUTEX_CLOCK_REALTIME = 256;

// wait
constexpr int WNOHANG = 1, WUNTRACED = 2, WEXITED = 4, WCONTINUED = 8, WNOWAIT = 0x01000000;
constexpr int P_ALL = 0, P_PID = 1, P_PGID = 2;

// signals
constexpr int SIGHUP = 1, SIGINT = 2, SIGQUIT = 3, SIGILL = 4, SIGTRAP = 5, SIGABRT = 6, SIGBUS = 7,
              SIGFPE = 8, SIGKILL = 9, SIGUSR1 = 10, SIGSEGV = 11, SIGUSR2 = 12, SIGPIPE = 13,
              SIGALRM = 14, SIGTERM = 15, SIGCHLD = 17, SIGCONT = 18, SIGSTOP = 19, SIGTSTP = 20,
              SIGTTIN = 21, SIGTTOU = 22, SIGURG = 23, SIGWINCH = 28, NSIG = 64;
constexpr std::uint64_t SIG_DFL = 0, SIG_IGN = 1;
constexpr std::uint64_t SA_SIGINFO = 4, SA_ONSTACK = 0x08000000, SA_RESTART = 0x10000000,
                        SA_NODEFER = 0x40000000, SA_RESETHAND = 0x80000000, SA_RESTORER = 0x04000000;
constexpr int SIG_BLOCK = 0, SIG_UNBLOCK = 1, SIG_SETMASK = 2;
constexpr int SS_ONSTACK = 1, SS_DISABLE = 2;

struct k_sigaction {  // rt_sigaction's kernel struct on x86-64
    std::uint64_t handler;
    std::uint64_t flags;
    std::uint64_t restorer;
    std::uint64_t mask;
};

struct stack_t {
    std::uint64_t ss_sp;
    std::int32_t ss_flags;
    std::int32_t pad;
    std::uint64_t ss_size;
};

struct siginfo {
    std::int32_t si_signo, si_errno, si_code, pad;
    union {
        struct {
            std::int32_t pid;
            std::uint32_t uid;
            std::int32_t status;
        } kill;
        std::uint64_t addr;
        std::uint8_t raw[112];
    };
};
static_assert(sizeof(siginfo) == 128);

struct sigcontext {
    std::uint64_t r8, r9, r10, r11, r12, r13, r14, r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip, eflags;
    std::uint16_t cs, gs, fs, ss;
    std::uint64_t err, trapno, oldmask, cr2, fpstate, reserved[8];
};

struct ucontext {
    std::uint64_t uc_flags;
    std::uint64_t uc_link;
    stack_t uc_stack;
    sigcontext uc_mcontext;
    std::uint64_t uc_sigmask;
    std::uint8_t pad[120];  // the rest of glibc's 128-byte sigset_t
};

struct rt_sigframe {
    std::uint64_t pretcode;
    ucontext uc;
    siginfo info;
};

// x86-64 struct stat (LKL's asm-generic one is laid out differently).
struct stat {
    std::uint64_t st_dev, st_ino, st_nlink;
    std::uint32_t st_mode, st_uid, st_gid, pad0;
    std::uint64_t st_rdev;
    std::int64_t st_size, st_blksize, st_blocks;
    std::int64_t st_atime, st_atime_nsec, st_mtime, st_mtime_nsec, st_ctime, st_ctime_nsec;
    std::int64_t unused[3];
};
static_assert(sizeof(stat) == 144);

// asm-generic struct stat, what LKL writes.
struct generic_stat {
    std::uint64_t st_dev, st_ino;
    std::uint32_t st_mode, st_nlink, st_uid, st_gid;
    std::uint64_t st_rdev, pad1;
    std::int64_t st_size;
    std::int32_t st_blksize, pad2;
    std::int64_t st_blocks;
    std::int64_t st_atime, st_atime_nsec, st_mtime, st_mtime_nsec, st_ctime, st_ctime_nsec;
    std::uint32_t unused4, unused5;
};
static_assert(sizeof(generic_stat) == 128);

#pragma pack(push, 4)
struct epoll_event_x86 {  // packed on x86-64
    std::uint32_t events;
    std::uint64_t data;
};
#pragma pack(pop)
static_assert(sizeof(epoll_event_x86) == 12);
// LKL is compiled by an x86-64 compiler, so its uapi EPOLL_PACKED (keyed on
// __x86_64__) applies too: the kernel's layout is the packed one. A padded
// struct here would cut epoll data to its low 32 bits (Bun keeps pointers there).
using epoll_event_generic = epoll_event_x86;

struct timespec {
    std::int64_t tv_sec, tv_nsec;
};
struct timeval {
    std::int64_t tv_sec, tv_usec;
};

// ELF
constexpr std::uint16_t ET_EXEC = 2, ET_DYN = 3, EM_X86_64 = 62;
constexpr std::uint32_t PT_LOAD = 1, PT_INTERP = 3, PT_PHDR = 6, PT_GNU_STACK = 0x6474e551;
constexpr std::uint32_t PF_X = 1, PF_W = 2, PF_R = 4;
constexpr std::uint32_t SHT_PROGBITS = 1;
constexpr std::uint64_t SHF_EXECINSTR = 4;

struct Ehdr {
    unsigned char ident[16];
    std::uint16_t type, machine;
    std::uint32_t version;
    std::uint64_t entry, phoff, shoff;
    std::uint32_t flags;
    std::uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct Phdr {
    std::uint32_t type, flags;
    std::uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
struct Shdr {
    std::uint32_t name, type;
    std::uint64_t flags, addr, offset, size;
    std::uint32_t link, info;
    std::uint64_t addralign, entsize;
};

enum : std::uint64_t {
    AT_NULL = 0, AT_PHDR = 3, AT_PHENT = 4, AT_PHNUM = 5, AT_PAGESZ = 6, AT_BASE = 7, AT_FLAGS = 8,
    AT_ENTRY = 9, AT_UID = 11, AT_EUID = 12, AT_GID = 13, AT_EGID = 14, AT_PLATFORM = 15, AT_HWCAP = 16,
    AT_CLKTCK = 17, AT_SECURE = 23, AT_RANDOM = 25, AT_HWCAP2 = 26, AT_EXECFN = 31, AT_MINSIGSTKSZ = 51,
};

}  // namespace lx::abi
