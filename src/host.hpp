// Windows host layer for lkl.o.
#pragma once

#include <cstddef>
#include <cstdint>

#include "lkl_abi.hpp"

namespace host {

// The lkl_host_operations table handed to lkl_init().
lkl::host_operations* operations();

// Kernel RAM is reserved address space committed on first touch. Win32 I/O
// (ReadFile into a page-cache page, say) does not fault, it fails, so host
// devices commit a kernel buffer explicitly before handing it to Windows.
bool commit_kernel_ram(const void* p, std::size_t len);
std::size_t kernel_ram_committed();
std::uint64_t host_physical_ram();

// UTF-8 + VT console; serialized between kernel printk and the shell.
void console_init();
void console_write(const char* data, std::size_t len);
void set_kernel_log_to_console(bool on);
// True when stdout is a real console (ANSI colors wanted), false when redirected.
bool console_is_tty();

// Runs fn on a fresh thread whose stack is fully committed (lkl.o has no
// stack probes) and waits for it to finish.
bool run_on_kernel_stack(void (*fn)(void*), void* arg, std::size_t stack_bytes);

}  // namespace host
