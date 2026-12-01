#include "x86_decode.hpp"

namespace lx::x86 {
namespace {

// Immediate kinds.
enum Imm : int { kNone = 0, kB = 1, kW = 2, kZ = 3 /* 16/32 by operand size */, kV = 4 /* 16/32/64 */, kEnter = 5 };

struct Op {
    bool valid = true;
    bool modrm = false;
    int imm = kNone;
    bool branch = false;
};

Op one_byte(std::uint8_t op) {
    Op o;
    if (op < 0x40) {
        switch (op & 7) {
            case 0: case 1: case 2: case 3: o.modrm = true; break;
            case 4: o.imm = kB; break;
            case 5: o.imm = kZ; break;
            default: o.valid = false;  // push/pop seg, daa, das, aaa, aas (and prefixes, handled earlier)
        }
        return o;
    }
    if (op >= 0x50 && op <= 0x5f) return o;
    if (op >= 0x70 && op <= 0x7f) { o.imm = kB; o.branch = true; return o; }
    if (op >= 0x84 && op <= 0x8f) { o.modrm = true; return o; }
    if (op >= 0x90 && op <= 0x99) return o;
    if (op >= 0xb0 && op <= 0xb7) { o.imm = kB; return o; }
    if (op >= 0xb8 && op <= 0xbf) { o.imm = kV; return o; }
    if (op >= 0xd8 && op <= 0xdf) { o.modrm = true; return o; }
    switch (op) {
        case 0x63: o.modrm = true; break;
        case 0x68: o.imm = kZ; break;
        case 0x69: o.modrm = true; o.imm = kZ; break;
        case 0x6a: o.imm = kB; break;
        case 0x6b: o.modrm = true; o.imm = kB; break;
        case 0x6c: case 0x6d: case 0x6e: case 0x6f: break;
        case 0x80: case 0x83: o.modrm = true; o.imm = kB; break;
        case 0x81: o.modrm = true; o.imm = kZ; break;
        case 0x9b: case 0x9c: case 0x9d: case 0x9e: case 0x9f: break;
        case 0xa0: case 0xa1: case 0xa2: case 0xa3: o.imm = 8; break;  // moffs (64-bit address)
        case 0xa4: case 0xa5: case 0xa6: case 0xa7: break;
        case 0xa8: o.imm = kB; break;
        case 0xa9: o.imm = kZ; break;
        case 0xaa: case 0xab: case 0xac: case 0xad: case 0xae: case 0xaf: break;
        case 0xc0: case 0xc1: o.modrm = true; o.imm = kB; break;
        case 0xc2: o.imm = kW; o.branch = true; break;
        case 0xc3: o.branch = true; break;
        case 0xc6: o.modrm = true; o.imm = kB; break;
        case 0xc7: o.modrm = true; o.imm = kZ; break;
        case 0xc8: o.imm = kEnter; break;
        case 0xc9: break;
        case 0xca: o.imm = kW; o.branch = true; break;
        case 0xcb: o.branch = true; break;
        case 0xcc: case 0xf1: o.branch = true; break;
        case 0xcd: o.imm = kB; o.branch = true; break;
        case 0xcf: o.branch = true; break;
        case 0xd0: case 0xd1: case 0xd2: case 0xd3: o.modrm = true; break;
        case 0xd7: break;
        case 0xe0: case 0xe1: case 0xe2: case 0xe3: case 0xeb: o.imm = kB; o.branch = true; break;
        case 0xe4: case 0xe5: case 0xe6: case 0xe7: o.imm = kB; break;
        case 0xe8: case 0xe9: o.imm = 4; o.branch = true; break;  // rel32 even with 66 (Intel)
        case 0xec: case 0xed: case 0xee: case 0xef: break;
        case 0xf4: case 0xf5: case 0xf8: case 0xf9: case 0xfa: case 0xfb: case 0xfc: case 0xfd: break;
        case 0xf6: case 0xf7: case 0xfe: o.modrm = true; break;  // F6/F7 imm depends on ModRM.reg
        case 0xff: o.modrm = true; break;                        // call/jmp forms: see reg
        default: o.valid = false;
    }
    return o;
}

Op two_byte(std::uint8_t op) {  // 0F xx
    Op o;
    o.modrm = true;
    if (op >= 0x80 && op <= 0x8f) { o.modrm = false; o.imm = 4; o.branch = true; return o; }
    if (op >= 0xc8 && op <= 0xcf) { o.modrm = false; return o; }
    switch (op) {
        case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: case 0x0b: case 0x0e:
        case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: case 0x37:
        case 0x77: case 0xa0: case 0xa1: case 0xa2: case 0xa8: case 0xa9: case 0xaa:
            o.modrm = false;
            if (op == 0x05 || op == 0x07 || op == 0x0b || op == 0x34 || op == 0x35) o.branch = true;
            break;
        case 0x0f: o.imm = kB; break;  // 3DNow!
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0xa4: case 0xac: case 0xba: case 0xc2: case 0xc4: case 0xc5: case 0xc6:
            o.imm = kB;
            break;
        case 0x04: case 0x0a: case 0x0c: case 0x24: case 0x25: case 0x26: case 0x27:
        case 0x36: case 0x39: case 0x3b: case 0x3c: case 0x3d: case 0x3e: case 0x3f:
        case 0x7a: case 0x7b: case 0xa6: case 0xa7:
            o.valid = false;
            break;
        default: break;  // everything else in the 0F map takes a ModRM and no immediate
    }
    return o;
}

// VEX/EVEX map 1 (0F) opcodes that carry an imm8.
bool vex_map1_imm8(std::uint8_t op) {
    return (op >= 0x70 && op <= 0x73) || op == 0xc2 || op == 0xc4 || op == 0xc5 || op == 0xc6;
}

struct Cursor {
    const std::uint8_t* p;
    std::size_t avail;
    std::size_t i = 0;
    bool ok() const { return i <= avail; }
    bool has(std::size_t n) const { return i + n <= avail; }
};

// Parses ModRM (+SIB +displacement) at c.i. Returns false if truncated.
bool modrm(Cursor& c, Insn& out, bool addr32, std::uint8_t* reg_out) {
    if (!c.has(1)) return false;
    std::uint8_t m = c.p[c.i++];
    std::uint8_t mod = m >> 6, rm = m & 7;
    if (reg_out) *reg_out = (m >> 3) & 7;
    (void)addr32;  // 32-bit addressing in long mode uses the same ModRM/SIB layout
    if (mod == 3) return true;
    if (rm == 4) {
        if (!c.has(1)) return false;
        std::uint8_t sib = c.p[c.i++];
        if (mod == 0 && (sib & 7) == 5) {
            c.i += 4;
            return c.ok();
        }
    } else if (mod == 0 && rm == 5) {
        out.rip_relative = true;
        out.disp_offset = static_cast<int>(c.i);
        c.i += 4;
        return c.ok();
    }
    if (mod == 1) c.i += 1;
    if (mod == 2) c.i += 4;
    return c.ok();
}

}  // namespace

Insn decode(const std::uint8_t* p, std::size_t avail) {
    Insn out;
    Cursor c{p, avail};
    bool opsize16 = false, addr32 = false, rexw = false;
    int prefixes = 0;

    // Legacy prefixes.
    for (;;) {
        if (!c.has(1)) return {};
        std::uint8_t b = p[c.i];
        if (b == 0x66) opsize16 = true;
        else if (b == 0x67) addr32 = true;
        else if (b == 0xf0 || b == 0xf2 || b == 0xf3 || b == 0x2e || b == 0x36 || b == 0x3e ||
                 b == 0x26 || b == 0x64 || b == 0x65) {
        } else {
            break;
        }
        ++c.i;
        if (++prefixes > 14) return {};
    }
    // REX (must immediately precede the opcode).
    if (c.has(1) && (p[c.i] & 0xf0) == 0x40) {
        rexw = (p[c.i] & 8) != 0;
        ++c.i;
    }
    if (!c.has(1)) return {};
    std::uint8_t op = p[c.i++];

    // VEX / EVEX: always ModRM, imm8 by map.
    if (op == 0xc5 || op == 0xc4 || op == 0x62) {
        int map = 1;
        if (op == 0xc5) {
            if (!c.has(1)) return {};
            c.i += 1;
        } else if (op == 0xc4) {
            if (!c.has(2)) return {};
            map = p[c.i] & 0x1f;
            c.i += 2;
        } else {
            if (!c.has(3)) return {};
            map = p[c.i] & 0x07;
            c.i += 3;
        }
        if (!c.has(1)) return {};
        std::uint8_t vop = p[c.i++];
        if (map == 1 && vop == 0x77) {  // vzeroupper / vzeroall
            out.length = static_cast<int>(c.i);
            return out;
        }
        if (!modrm(c, out, addr32, nullptr)) return {};
        if (map == 3 || (map == 1 && vex_map1_imm8(vop))) {
            out.imm_size = 1;
            c.i += 1;
        }
        if (!c.ok()) return {};
        out.length = static_cast<int>(c.i);
        return out;
    }
    // XOP (AMD): 8F with ModRM.reg != 0.
    if (op == 0x8f && c.has(1) && ((p[c.i] >> 3) & 7) != 0) {
        if (!c.has(3)) return {};
        int map = p[c.i] & 0x1f;
        c.i += 2;
        c.i += 1;  // opcode
        if (!modrm(c, out, addr32, nullptr)) return {};
        if (map == 8) c.i += 1;
        if (map == 10) c.i += 4;
        if (!c.ok()) return {};
        out.length = static_cast<int>(c.i);
        return out;
    }

    Op o;
    int imm = kNone;
    if (op == 0x0f) {
        if (!c.has(1)) return {};
        std::uint8_t op2 = p[c.i++];
        if (op2 == 0x38 || op2 == 0x3a) {
            if (!c.has(1)) return {};
            c.i += 1;
            o.modrm = true;
            o.imm = op2 == 0x3a ? kB : kNone;
        } else {
            o = two_byte(op2);
            if (op2 == 0x05) out.syscall = true;
        }
    } else {
        o = one_byte(op);
    }
    if (!o.valid) return {};
    out.branch = o.branch;
    imm = o.imm;

    if (o.modrm) {
        std::uint8_t reg = 0;
        if (!modrm(c, out, addr32, &reg)) return {};
        if (op == 0xf6 && reg <= 1) imm = kB;
        if (op == 0xf7 && reg <= 1) imm = kZ;
        if (op == 0xff && reg >= 2 && reg <= 5) out.branch = true;
    }
    int n = 0;
    switch (imm) {
        case kNone: n = 0; break;
        case kB: n = 1; break;
        case kW: n = 2; break;
        case kZ: n = opsize16 ? 2 : 4; break;
        case kV: n = rexw ? 8 : (opsize16 ? 2 : 4); break;
        case kEnter: n = 3; break;
        default: n = imm; break;  // explicit byte counts (rel32, moffs64)
    }
    if (op == 0xa0 || op == 0xa1 || op == 0xa2 || op == 0xa3) n = addr32 ? 4 : 8;
    out.imm_size = n;
    c.i += n;
    if (!c.ok()) return {};
    out.length = static_cast<int>(c.i);
    return out;
}

}  // namespace lx::x86
