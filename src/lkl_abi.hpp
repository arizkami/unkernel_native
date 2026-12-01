// ABI between the Windows host (LLP64, MSVC/clang) and lkl.o (LP64).
//
// lkl.o was compiled for x86_64-pc-cygwin: same Microsoft x64 calling
// convention as this host, but `long` is 64-bit there and 32-bit here. The
// stock LKL headers use `long`, so this file restates every type the host
// shares with the kernel using fixed-width integers.
#pragma once

#include <cstddef>
#include <cstdint>

namespace lkl {

using klong = std::int64_t;    // kernel `long`
using kulong = std::uint64_t;  // kernel `unsigned long`
using thread_t = kulong;       // lkl_thread_t

struct mutex;
struct sem;
struct tls_key;

struct jmp_buf {
    kulong buf[128];
};

enum prot : int { PROT_NONE = 0, PROT_READ = 1, PROT_WRITE = 2, PROT_EXEC = 4 };

// Mirror of struct lkl_host_operations (arch/lkl/include/uapi/asm/host_ops.h).
// Field order and widths must match exactly.
struct host_operations {
    const char* virtio_devices;
    void (*print)(const char* str, int len);
    void (*panic)();
    sem* (*sem_alloc)(int count);
    void (*sem_free)(sem* s);
    void (*sem_up)(sem* s);
    void (*sem_down)(sem* s);
    mutex* (*mutex_alloc)(int recursive);
    void (*mutex_free)(mutex* m);
    void (*mutex_lock)(mutex* m);
    void (*mutex_unlock)(mutex* m);
    thread_t (*thread_create)(void (*f)(void*), void* arg);
    void (*thread_detach)();
    void (*thread_exit)();
    int (*thread_join)(thread_t tid);
    thread_t (*thread_self)();
    int (*thread_equal)(thread_t a, thread_t b);
    void* (*thread_stack)(kulong* size);
    tls_key* (*tls_alloc)(void (*destructor)(void*));
    void (*tls_free)(tls_key* key);
    int (*tls_set)(tls_key* key, void* data);
    void* (*tls_get)(tls_key* key);
    void* (*mem_alloc)(kulong size);
    void (*mem_free)(void* p);
    void* (*page_alloc)(kulong size);
    void (*page_free)(void* addr, kulong size);
    std::uint64_t (*time)();
    void* (*timer_alloc)(void (*fn)());
    int (*timer_set_oneshot)(void* timer, kulong delta_ns);
    void (*timer_free)(void* timer);
    void* (*ioremap)(klong addr, int size);
    int (*iomem_access)(const volatile void* addr, void* val, int size, int write);
    void (*jmp_buf_set)(jmp_buf* jmpb, void (*f)());
    void (*jmp_buf_longjmp)(jmp_buf* jmpb, int val);
    void* (*memcpy)(void* dest, const void* src, kulong count);
    void* (*memset)(void* s, int c, kulong count);
    void* (*memmove)(void* dest, const void* src, kulong count);
    void* (*mmap)(void* addr, kulong size, prot p);
    int (*munmap)(void* addr, kulong size);
    void (*shmem_init)(kulong size);
    void* (*shmem_mmap)(void* addr, kulong pg_off, kulong size, prot p);
    void* pci_ops;
};
static_assert(sizeof(host_operations) == 42 * 8, "host_operations layout drifted");

// ---- kernel UAPI structures (asm-generic, 64-bit) -------------------------

struct stat {
    kulong st_dev;
    kulong st_ino;
    std::uint32_t st_mode;
    std::uint32_t st_nlink;
    std::uint32_t st_uid;
    std::uint32_t st_gid;
    kulong st_rdev;
    kulong pad1;
    klong st_size;
    std::int32_t st_blksize;
    std::int32_t pad2;
    klong st_blocks;
    klong st_atime;
    kulong st_atime_nsec;
    klong st_mtime;
    kulong st_mtime_nsec;
    klong st_ctime;
    kulong st_ctime_nsec;
    std::uint32_t unused4;
    std::uint32_t unused5;
};
static_assert(sizeof(stat) == 128, "struct stat layout drifted");

struct dirent64 {
    std::uint64_t d_ino;
    std::int64_t d_off;
    std::uint16_t d_reclen;
    std::uint8_t d_type;
    char d_name[1];
};

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct sysinfo {
    klong uptime;
    kulong loads[3];
    kulong totalram;
    kulong freeram;
    kulong sharedram;
    kulong bufferram;
    kulong totalswap;
    kulong freeswap;
    std::uint16_t procs;
    std::uint16_t pad;
    kulong totalhigh;
    kulong freehigh;
    std::uint32_t mem_unit;
    char f[20 - 2 * 8 - 4];
};
static_assert(sizeof(sysinfo) == 112, "struct sysinfo layout drifted");

struct timespec {
    klong tv_sec;
    klong tv_nsec;
};

struct statfs {
    klong f_type;
    klong f_bsize;
    std::uint64_t f_blocks;
    std::uint64_t f_bfree;
    std::uint64_t f_bavail;
    std::uint64_t f_files;
    std::uint64_t f_ffree;
    std::int32_t f_fsid[2];
    klong f_namelen;
    klong f_frsize;
    klong f_flags;
    klong f_spare[4];
};
static_assert(sizeof(statfs) == 120, "struct statfs layout drifted");

// ---- constants ------------------------------------------------------------

constexpr int kAT_FDCWD = -100;
constexpr int kAT_SYMLINK_NOFOLLOW = 0x100;
constexpr int kAT_REMOVEDIR = 0x200;

constexpr int kO_RDONLY = 0;
constexpr int kO_WRONLY = 1;
constexpr int kO_RDWR = 2;
constexpr int kO_CREAT = 0100;
constexpr int kO_EXCL = 0200;
constexpr int kO_TRUNC = 01000;
constexpr int kO_APPEND = 02000;
constexpr int kO_DIRECTORY = 0200000;
constexpr int kO_NOFOLLOW = 0400000;
constexpr int kO_CLOEXEC = 02000000;

constexpr unsigned kS_IFMT = 0170000;
constexpr unsigned kS_IFSOCK = 0140000;
constexpr unsigned kS_IFLNK = 0120000;
constexpr unsigned kS_IFREG = 0100000;
constexpr unsigned kS_IFBLK = 0060000;
constexpr unsigned kS_IFDIR = 0040000;
constexpr unsigned kS_IFCHR = 0020000;
constexpr unsigned kS_IFIFO = 0010000;

constexpr int kSEEK_SET = 0;
constexpr int kSEEK_END = 2;

constexpr unsigned long kMS_RDONLY = 1;
constexpr unsigned long kMS_REMOUNT = 32;
constexpr unsigned long kMS_BIND = 4096;
constexpr unsigned long kMS_MOVE = 8192;

constexpr int kMNT_DETACH = 2;
constexpr int kSYSLOG_ACTION_READ_ALL = 3;
constexpr int kSYSLOG_ACTION_SIZE_BUFFER = 10;

constexpr unsigned kREBOOT_MAGIC1 = 0xfee1dead;
constexpr unsigned kREBOOT_MAGIC2 = 672274793;
constexpr unsigned kREBOOT_CMD_POWER_OFF = 0x4321fedc;

constexpr int kCLOCK_REALTIME = 0;
constexpr int kCLOCK_MONOTONIC = 1;

constexpr int kSIGKILL = 9;
constexpr int kSIGTERM = 15;

inline std::uint64_t makedev(std::uint32_t major, std::uint32_t minor) {
    // new_encode_dev(): the encoding the kernel's mknod expects.
    return (minor & 0xffu) | (major << 8) | ((minor & ~0xffu) << 12);
}

}  // namespace lkl

// ---- entry points exported by lkl.o ---------------------------------------
extern "C" {
int lkl_init(lkl::host_operations* ops);
int lkl_start_kernel(const char* fmt, ...);
void lkl_cleanup();
int lkl_is_running();
lkl::klong lkl_sys_halt();
lkl::klong lkl_syscall(lkl::klong no, lkl::klong* params);
// Interrupt lines for host devices. lkl_trigger_irq may be called from any
// host thread and from inside the kernel (an MMIO write handler).
int lkl_get_free_irq(const char* user);
void lkl_put_irq(int irq, const char* user);
int lkl_trigger_irq(int irq);

// Provided by the host, called by the kernel.
int lkl_printf(const char* fmt, ...);
void lkl_bug(const char* fmt, ...);
}
