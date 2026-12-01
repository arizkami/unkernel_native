// Windows implementation of lkl_host_operations: the "hardware" the Linux
// kernel runs on. Kernel threads are Win32 threads, kernel locks are Win32
// synchronization objects, the clock event device is a high-resolution
// waitable timer, and kernel RAM is one reserved region that is committed
// on first touch.
#include "host.hpp"

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <unordered_map>

extern "C" void unk_jmp_buf_set(lkl::jmp_buf* jmpb, void (*f)());
extern "C" void unk_jmp_buf_longjmp(lkl::jmp_buf* jmpb, int val);

namespace host {
namespace {

// lkl.o is built without stack probes (-mno-stack-arg-probe), so a frame
// must never jump past a stack guard page. Kernel threads therefore get
// their whole stack committed up front.
constexpr SIZE_T kKernelThreadStack = 256 * 1024;

std::mutex g_console_lock;
HANDLE g_out = INVALID_HANDLE_VALUE;
bool g_kernel_log_to_console = true;

// ---- semaphores and mutexes ------------------------------------------------

struct Sem {
    HANDLE h;
};

lkl::sem* sem_alloc(int count) {
    auto* s = new (std::nothrow) Sem{CreateSemaphoreW(nullptr, count, MAXLONG, nullptr)};
    if (s && !s->h) {
        delete s;
        return nullptr;
    }
    return reinterpret_cast<lkl::sem*>(s);
}
void sem_free(lkl::sem* s) {
    auto* p = reinterpret_cast<Sem*>(s);
    CloseHandle(p->h);
    delete p;
}
void sem_up(lkl::sem* s) { ReleaseSemaphore(reinterpret_cast<Sem*>(s)->h, 1, nullptr); }
void sem_down(lkl::sem* s) { WaitForSingleObject(reinterpret_cast<Sem*>(s)->h, INFINITE); }

// Recursive mutexes are owner-unlocked, so a critical section fits. LKL may
// release a non-recursive mutex from a different thread than the one that
// took it (CPU ownership hand-off), which only a semaphore allows.
struct Mutex {
    bool recursive;
    CRITICAL_SECTION cs;
    HANDLE sem;
};

lkl::mutex* mutex_alloc(int recursive) {
    auto* m = new (std::nothrow) Mutex{};
    if (!m) return nullptr;
    m->recursive = recursive != 0;
    if (m->recursive) {
        InitializeCriticalSection(&m->cs);
    } else {
        m->sem = CreateSemaphoreW(nullptr, 1, 1, nullptr);
        if (!m->sem) {
            delete m;
            return nullptr;
        }
    }
    return reinterpret_cast<lkl::mutex*>(m);
}
void mutex_free(lkl::mutex* mm) {
    auto* m = reinterpret_cast<Mutex*>(mm);
    if (m->recursive)
        DeleteCriticalSection(&m->cs);
    else
        CloseHandle(m->sem);
    delete m;
}
void mutex_lock(lkl::mutex* mm) {
    auto* m = reinterpret_cast<Mutex*>(mm);
    if (m->recursive)
        EnterCriticalSection(&m->cs);
    else
        WaitForSingleObject(m->sem, INFINITE);
}
void mutex_unlock(lkl::mutex* mm) {
    auto* m = reinterpret_cast<Mutex*>(mm);
    if (m->recursive)
        LeaveCriticalSection(&m->cs);
    else
        ReleaseSemaphore(m->sem, 1, nullptr);
}

// ---- threads ---------------------------------------------------------------

std::mutex g_threads_lock;
std::unordered_map<DWORD, HANDLE> g_threads;  // joinable kernel threads

struct ThreadStart {
    void (*fn)(void*);
    void* arg;
};

DWORD WINAPI thread_trampoline(LPVOID p) {
    ThreadStart start = *static_cast<ThreadStart*>(p);
    delete static_cast<ThreadStart*>(p);
    start.fn(start.arg);
    return 0;
}

lkl::thread_t thread_create(void (*fn)(void*), void* arg) {
    auto* start = new (std::nothrow) ThreadStart{fn, arg};
    if (!start) return 0;
    std::lock_guard<std::mutex> lock(g_threads_lock);
    DWORD id = 0;
    HANDLE h = CreateThread(nullptr, kKernelThreadStack, thread_trampoline, start, 0, &id);
    if (!h) {
        delete start;
        return 0;
    }
    g_threads[id] = h;
    return id;
}

HANDLE take_thread_handle(DWORD id) {
    std::lock_guard<std::mutex> lock(g_threads_lock);
    auto it = g_threads.find(id);
    if (it == g_threads.end()) return nullptr;
    HANDLE h = it->second;
    g_threads.erase(it);
    return h;
}

void thread_detach() {
    if (HANDLE h = take_thread_handle(GetCurrentThreadId())) CloseHandle(h);
}

void thread_exit() { ExitThread(0); }

int thread_join(lkl::thread_t tid) {
    const DWORD id = static_cast<DWORD>(tid);
    if (id == GetCurrentThreadId()) return 0;
    HANDLE h = take_thread_handle(id);
    if (!h) h = OpenThread(SYNCHRONIZE, FALSE, id);
    if (!h) return -1;
    DWORD r = WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return r == WAIT_OBJECT_0 ? 0 : -1;
}

lkl::thread_t thread_self() { return GetCurrentThreadId(); }
int thread_equal(lkl::thread_t a, lkl::thread_t b) { return a == b; }

// ---- thread-local storage --------------------------------------------------

struct TlsKey {
    DWORD index;
};

lkl::tls_key* tls_alloc(void (*destructor)(void*)) {
    DWORD index = FlsAlloc(reinterpret_cast<PFLS_CALLBACK_FUNCTION>(destructor));
    if (index == FLS_OUT_OF_INDEXES) return nullptr;
    return reinterpret_cast<lkl::tls_key*>(new TlsKey{index});
}
void tls_free(lkl::tls_key* k) {
    auto* key = reinterpret_cast<TlsKey*>(k);
    FlsSetValue(key->index, nullptr);  // keep FlsFree from running the destructor
    FlsFree(key->index);
    delete key;
}
int tls_set(lkl::tls_key* k, void* data) {
    return FlsSetValue(reinterpret_cast<TlsKey*>(k)->index, data) ? 0 : -1;
}
void* tls_get(lkl::tls_key* k) { return FlsGetValue(reinterpret_cast<TlsKey*>(k)->index); }

// ---- memory ----------------------------------------------------------------

void* mem_alloc(lkl::kulong size) { return std::malloc(size); }
void mem_free(void* p) { std::free(p); }

// Kernel RAM is reserved address space, not committed memory. The first
// touch of a chunk raises an access violation; a vectored handler commits
// that chunk and resumes the faulting instruction. "mem=" can therefore be
// as large as the host's RAM (or larger) while the process only pays for
// what the kernel has actually used. The struct page array (64 bytes per
// 4 KiB page, ~1.6%) is touched at boot and committed right away.
constexpr std::size_t kCommitChunk = 1 << 20;

struct Ram {
    char* base = nullptr;
    std::size_t size = 0;
    std::atomic<std::uint64_t>* chunk_bits = nullptr;  // 1 bit per committed chunk
    std::atomic<std::size_t> committed{0};
    PVOID handler = nullptr;
} g_ram;

[[noreturn]] void out_of_host_memory(const void* addr) {
    char msg[160];
    int n = std::snprintf(msg, sizeof msg,
                          "\r\n[unkernel] host refused to commit kernel RAM at %p "
                          "(%zu MiB in use): out of memory\r\n",
                          addr, g_ram.committed.load() >> 20);
    console_write(msg, n > 0 ? static_cast<std::size_t>(n) : 0);
    ExitProcess(252);
}

bool commit_chunks(std::uintptr_t first, std::uintptr_t last) {
    auto base = reinterpret_cast<std::uintptr_t>(g_ram.base);
    std::size_t lo = (first - base) / kCommitChunk;
    std::size_t hi = (last - base) / kCommitChunk;
    for (std::size_t i = lo; i <= hi; ++i) {
        std::uint64_t bit = 1ULL << (i % 64);
        if (g_ram.chunk_bits[i / 64].load(std::memory_order_acquire) & bit) continue;
        std::size_t len = (std::min)(kCommitChunk, g_ram.size - i * kCommitChunk);
        if (!VirtualAlloc(g_ram.base + i * kCommitChunk, len, MEM_COMMIT, PAGE_READWRITE))
            return false;
        if (!(g_ram.chunk_bits[i / 64].fetch_or(bit, std::memory_order_acq_rel) & bit))
            g_ram.committed += len;
    }
    return true;
}

LONG CALLBACK commit_on_fault(EXCEPTION_POINTERS* ep) {
    const EXCEPTION_RECORD* rec = ep->ExceptionRecord;
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || rec->NumberParameters < 2)
        return EXCEPTION_CONTINUE_SEARCH;
    auto addr = static_cast<std::uintptr_t>(rec->ExceptionInformation[1]);
    auto base = reinterpret_cast<std::uintptr_t>(g_ram.base);
    if (addr < base || addr - base >= g_ram.size) return EXCEPTION_CONTINUE_SEARCH;
    if (!commit_chunks(addr, addr)) out_of_host_memory(reinterpret_cast<void*>(addr));
    return EXCEPTION_CONTINUE_EXECUTION;
}

void* page_alloc(lkl::kulong size) {
    if (g_ram.base) return nullptr;  // LKL asks once, at boot
    void* p = VirtualAlloc(nullptr, size, MEM_RESERVE, PAGE_READWRITE);
    if (!p) return nullptr;
    std::size_t words = (size / kCommitChunk + 64) / 64;
    g_ram.chunk_bits = new (std::nothrow) std::atomic<std::uint64_t>[words]();
    if (!g_ram.chunk_bits) {
        VirtualFree(p, 0, MEM_RELEASE);
        return nullptr;
    }
    g_ram.base = static_cast<char*>(p);
    g_ram.size = size;
    g_ram.handler = AddVectoredExceptionHandler(1, commit_on_fault);
    return p;
}

void page_free(void* addr, lkl::kulong) {
    // Leave the handler and bitmap alone: other threads may still be
    // unwinding out of the kernel. Freeing the reservation is enough.
    VirtualFree(addr, 0, MEM_RELEASE);
    g_ram.committed = 0;
}
void* host_memcpy(void* d, const void* s, lkl::kulong n) { return std::memcpy(d, s, n); }
void* host_memset(void* d, int c, lkl::kulong n) { return std::memset(d, c, n); }
void* host_memmove(void* d, const void* s, lkl::kulong n) { return std::memmove(d, s, n); }

// ---- time and timers -------------------------------------------------------

// Wall-clock nanoseconds since the Unix epoch. LKL uses this both as the
// clocksource and as the persistent (RTC) clock.
std::uint64_t time_ns() {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER t;
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    constexpr std::uint64_t kEpochDelta100ns = 116444736000000000ULL;  // 1601 -> 1970
    return (t.QuadPart - kEpochDelta100ns) * 100;
}

// One thread per timer, blocked on a high-resolution waitable timer. The
// callback runs kernel interrupt code, so the thread gets a committed stack
// like every other thread that enters lkl.o.
struct Timer {
    void (*fn)();
    HANDLE timer;
    HANDLE quit;
    HANDLE thread;
};

DWORD WINAPI timer_thread(LPVOID p) {
    auto* t = static_cast<Timer*>(p);
    HANDLE handles[2] = {t->quit, t->timer};
    for (;;) {
        DWORD r = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0 + 1)
            t->fn();
        else
            return 0;
    }
}

void* timer_alloc(void (*fn)()) {
    auto* t = new (std::nothrow) Timer{fn, nullptr, nullptr, nullptr};
    if (!t) return nullptr;
    t->timer = CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                      TIMER_ALL_ACCESS);
    if (!t->timer)  // pre-1803 Windows: fall back to a normal timer
        t->timer = CreateWaitableTimerExW(nullptr, nullptr, 0, TIMER_ALL_ACCESS);
    t->quit = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (t->timer && t->quit)
        t->thread = CreateThread(nullptr, kKernelThreadStack, timer_thread, t, 0, nullptr);
    if (!t->thread) {
        if (t->timer) CloseHandle(t->timer);
        if (t->quit) CloseHandle(t->quit);
        delete t;
        return nullptr;
    }
    return t;
}

int timer_set_oneshot(void* timer, lkl::kulong ns) {
    auto* t = static_cast<Timer*>(timer);
    LARGE_INTEGER due;
    due.QuadPart = -static_cast<LONGLONG>(ns / 100 ? ns / 100 : 1);  // relative, 100 ns units
    return SetWaitableTimer(t->timer, &due, 0, nullptr, nullptr, FALSE) ? 0 : -1;
}

void timer_free(void* timer) {
    auto* t = static_cast<Timer*>(timer);
    CancelWaitableTimer(t->timer);
    SetEvent(t->quit);
    if (GetThreadId(t->thread) != GetCurrentThreadId()) WaitForSingleObject(t->thread, INFINITE);
    CloseHandle(t->thread);
    CloseHandle(t->timer);
    CloseHandle(t->quit);
    delete t;
}

// ---- console and failure ---------------------------------------------------

void print(const char* str, int len) {
    if (!g_kernel_log_to_console || len <= 0) return;
    console_write(str, static_cast<std::size_t>(len));
}

[[noreturn]] void panic() {
    console_write("\r\n[unkernel] kernel panic, stopping\r\n", 37);
    ExitProcess(253);
}

lkl::host_operations g_ops = [] {
    lkl::host_operations ops{};
    ops.print = print;
    ops.panic = panic;
    ops.sem_alloc = sem_alloc;
    ops.sem_free = sem_free;
    ops.sem_up = sem_up;
    ops.sem_down = sem_down;
    ops.mutex_alloc = mutex_alloc;
    ops.mutex_free = mutex_free;
    ops.mutex_lock = mutex_lock;
    ops.mutex_unlock = mutex_unlock;
    ops.thread_create = thread_create;
    ops.thread_detach = thread_detach;
    ops.thread_exit = thread_exit;
    ops.thread_join = thread_join;
    ops.thread_self = thread_self;
    ops.thread_equal = thread_equal;
    ops.tls_alloc = tls_alloc;
    ops.tls_free = tls_free;
    ops.tls_set = tls_set;
    ops.tls_get = tls_get;
    ops.mem_alloc = mem_alloc;
    ops.mem_free = mem_free;
    ops.page_alloc = page_alloc;
    ops.page_free = page_free;
    ops.time = time_ns;
    ops.timer_alloc = timer_alloc;
    ops.timer_set_oneshot = timer_set_oneshot;
    ops.timer_free = timer_free;
    ops.jmp_buf_set = unk_jmp_buf_set;
    ops.jmp_buf_longjmp = unk_jmp_buf_longjmp;
    ops.memcpy = host_memcpy;
    ops.memset = host_memset;
    ops.memmove = host_memmove;
    return ops;
}();

}  // namespace

lkl::host_operations* operations() { return &g_ops; }

bool commit_kernel_ram(const void* p, std::size_t len) {
    auto a = reinterpret_cast<std::uintptr_t>(p);
    auto base = reinterpret_cast<std::uintptr_t>(g_ram.base);
    if (len == 0 || !g_ram.base || a < base || a - base >= g_ram.size) return true;
    std::uintptr_t last = a + len - 1;
    if (last - base >= g_ram.size) last = base + g_ram.size - 1;
    return commit_chunks(a, last);
}

std::size_t kernel_ram_committed() { return g_ram.committed.load(); }

std::uint64_t host_physical_ram() {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof ms;
    return GlobalMemoryStatusEx(&ms) ? ms.ullTotalPhys : 0;
}

void console_init() {
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    DWORD mode = 0;
    if (GetConsoleMode(g_out, &mode))
        SetConsoleMode(g_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT);
}

void console_write(const char* data, std::size_t len) {
    std::lock_guard<std::mutex> lock(g_console_lock);
    while (len > 0) {
        DWORD chunk = len > 0x10000 ? 0x10000 : static_cast<DWORD>(len);
        DWORD written = 0;
        if (!WriteFile(g_out, data, chunk, &written, nullptr) || written == 0) return;
        data += written;
        len -= written;
    }
}

void set_kernel_log_to_console(bool on) { g_kernel_log_to_console = on; }

bool console_is_tty() {
    DWORD mode = 0;
    return GetConsoleMode(g_out, &mode) != 0;
}

bool run_on_kernel_stack(void (*fn)(void*), void* arg, std::size_t stack_bytes) {
    auto* start = new ThreadStart{fn, arg};
    HANDLE h = CreateThread(nullptr, stack_bytes, thread_trampoline, start, 0, nullptr);
    if (!h) {
        delete start;
        return false;
    }
    WaitForSingleObject(h, INFINITE);
    CloseHandle(h);
    return true;
}

}  // namespace host

// ---- callbacks the kernel imports by name ----------------------------------

extern "C" int lkl_printf(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) host::console_write(buf, n < static_cast<int>(sizeof buf) ? n : sizeof buf - 1);
    return n;
}

extern "C" void lkl_bug(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) host::console_write(buf, n < static_cast<int>(sizeof buf) ? n : sizeof buf - 1);
    host::operations()->panic();
}
