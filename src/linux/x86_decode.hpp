// x86-64 instruction length decoder: just enough of the encoding to walk
// compiled code instruction by instruction (prefixes, REX, VEX, EVEX,
// ModRM/SIB/displacement, immediates). Used to find `syscall` instructions
// in Linux ELF code and to move the instruction in front of one into a
// trampoline.
#pragma once

#include <cstddef>
#include <cstdint>

namespace lx::x86 {

struct Insn {
    int length = 0;           // 0: could not decode
    bool syscall = false;     // 0F 05
    bool branch = false;      // jmp/jcc/call/ret/loop/jrcxz/int: not relocatable
    bool rip_relative = false;
    int disp_offset = -1;     // offset of the disp32 when rip_relative
    int imm_size = 0;         // bytes of immediate after the displacement
};

Insn decode(const std::uint8_t* p, std::size_t avail);

}  // namespace lx::x86
