// Running Linux ELF programs from the host side (ush).
#pragma once

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace lx {

struct RunSpec {
    std::string path;  // program path in the kernel's file system
    std::vector<std::string> argv, envp;
    // Console mode: the program gets a pseudo terminal wired to the Windows
    // console (raw VT input, window size, ^C as SIGINT through the tty).
    bool console = false;
    // Otherwise stdin is `input` (or /dev/null) and output goes to the sinks;
    // with no `err` sink stderr is merged into `out`.
    const std::string* input = nullptr;
    std::function<void(std::string_view)> out, err;
    std::function<bool()> interrupted;  // polled; true sends SIGINT
};

// Runs a program to completion. Returns its shell status (exit code, or
// 128 + signal) or -errno when it could not be started; *what then names
// the file at fault (the program or its interpreter).
int run(const RunSpec& spec, std::string* what);

// True if the first bytes of a file are an x86-64 ELF executable header.
bool is_elf(std::string_view head);

// Call first thing in main: keeps the low 2 GiB of the address space free
// of Windows allocations (kernel RAM, heaps, thread stacks), so executables
// linked at a fixed address (non-PIE, such as bun at 0x200000) can load.
void hold_low_zone();

}  // namespace lx
