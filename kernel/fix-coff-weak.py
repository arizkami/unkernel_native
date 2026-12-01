#!/usr/bin/env python3
"""Repair weak externals in a COFF object produced by GNU `ld -r`.

A COFF weak external (storage class 105) carries an aux record whose TagIndex
names the symbol to use when no strong definition exists. GNU ld -r copies
TagIndex from the *input* object without remapping it to the merged symbol
table, so in lkl.o every weak default points at an unrelated symbol and
lld-link reports the weak names as undefined.

The intended default is recoverable by name:
  * weak definitions   -> the `.weak.<name>.default[.<suffix>]` symbol that
                          the compiler emitted next to the body;
  * cond_syscall()     -> sys_ni_syscall (the kernel aliases unimplemented
                          sys_* / compat_sys_* entry points to it).
Anything else is a weak *reference* with no definition anywhere (ELF would
resolve it to NULL). Those are pointed at a zero-valued absolute symbol.

Usage: fix-coff-weak.py lkl.o
"""
import re
import struct
import sys

IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_STATIC = 3
IMAGE_SYM_CLASS_WEAK_EXTERNAL = 105
IMAGE_SYM_ABSOLUTE = -1

SYSCALL_RE = re.compile(r"^(__\w+_)?(compat_)?sys_\w+$")


def main(path):
    data = bytearray(open(path, "rb").read())
    machine, nsect, _, symptr, nsyms, opthdr, _ = struct.unpack_from("<HHIIIHH", data, 0)
    if machine != 0x8664:
        sys.exit(f"{path}: not an x86-64 COFF object (machine {machine:#x})")
    strtab = symptr + nsyms * 18

    def name_of(i):
        raw = data[symptr + i * 18: symptr + i * 18 + 8]
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            end = data.index(b"\0", strtab + off)
            return data[strtab + off:end].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")

    # Pass 1: index every symbol by name.
    defined = {}       # name -> index, symbols with a section (or absolute)
    weak = []          # indexes of weak externals
    i = 0
    while i < nsyms:
        off = symptr + i * 18
        value, secnum, typ, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        name = name_of(i)
        if sclass == IMAGE_SYM_CLASS_WEAK_EXTERNAL and naux >= 1:
            weak.append(i)
        elif secnum != 0 and sclass in (IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC):
            defined.setdefault(name, i)
        i += 1 + naux

    defaults = {}
    for name, idx in defined.items():
        if name.startswith(".weak."):
            m = re.match(r"^\.weak\.(.+?)\.default(\..*)?$", name)
            if m:
                defaults.setdefault(m.group(1), idx)

    ni = defined.get("sys_ni_syscall")
    null_index = None
    fixed = {"default": 0, "sys_ni_syscall": 0, "null": 0}
    nulls = []

    for idx in weak:
        name = name_of(idx)
        aux = symptr + (idx + 1) * 18
        if name in defaults:
            target = defaults[name]
            # A static default is legal COFF, but some linkers only follow
            # external ones; promote it (its name is unique by construction).
            toff = symptr + target * 18
            if data[toff + 16] == IMAGE_SYM_CLASS_STATIC:
                data[toff + 16] = IMAGE_SYM_CLASS_EXTERNAL
            fixed["default"] += 1
        elif SYSCALL_RE.match(name) and ni is not None:
            target = ni
            fixed["sys_ni_syscall"] += 1
        else:
            if null_index is None:
                null_index = add_null_symbol(data, symptr, nsyms)
                nsyms += 1
                strtab += 18
            target = null_index
            fixed["null"] += 1
            nulls.append(name)
        struct.pack_into("<I", data, aux, target)

    moved = rebase_empty_section_symbols(data, nsect, opthdr, symptr, nsyms, name_of)

    open(path, "wb").write(data)
    print(f"symbols moved out of empty sections: {', '.join(moved) or 'none'}")
    print(f"weak externals: {len(weak)}  -> .weak default {fixed['default']}, "
          f"sys_ni_syscall {fixed['sys_ni_syscall']}, NULL {fixed['null']}")
    for n in nulls:
        print(f"  NULL: {n}")


def rebase_empty_section_symbols(data, nsect, opthdr, symptr, nsyms, name_of):
    """lld-link discards zero-size sections and then rejects relocations
    against symbols defined in them (e.g. __start___ex_table/__stop___ex_table
    when the table is empty). Move such symbols to offset 0 of the first
    non-empty section: start == stop still describes an empty table."""
    sec_size = {}
    target = None
    for s in range(nsect):
        off = 20 + opthdr + s * 40
        sname = data[off:off + 8].rstrip(b"\0").decode("latin-1")
        raw_size = struct.unpack_from("<I", data, off + 16)[0]
        sec_size[s + 1] = raw_size
        if target is None and raw_size > 0 and sname in (".rodata", ".rdata", ".data"):
            target = s + 1
    moved = []
    i = 0
    while i < nsyms:
        off = symptr + i * 18
        value, secnum, typ, sclass, naux = struct.unpack_from("<IhHBB", data, off + 8)
        if secnum > 0 and sec_size.get(secnum, 1) == 0 and naux == 0:
            struct.pack_into("<Ih", data, off + 8, 0, target)
            moved.append(name_of(i))
        i += 1 + naux
    return moved


def add_null_symbol(data, symptr, nsyms):
    """Insert an absolute, zero-valued external symbol at the end of the
    symbol table (shifting the string table) and return its index."""
    name = b"__unkernel_weak_null"
    strtab = symptr + nsyms * 18
    strsize = struct.unpack_from("<I", data, strtab)[0]
    # Append the name to the string table.
    str_off = strsize
    data[strtab + strsize:strtab + strsize] = name + b"\0"
    struct.pack_into("<I", data, strtab, strsize + len(name) + 1)
    # Insert the symbol record before the string table.
    rec = struct.pack("<II", 0, str_off) + struct.pack("<IhHBB", 0, IMAGE_SYM_ABSOLUTE, 0,
                                                          IMAGE_SYM_CLASS_EXTERNAL, 0)
    data[strtab:strtab] = rec
    struct.pack_into("<I", data, 12, nsyms + 1)
    return nsyms


if __name__ == "__main__":
    main(sys.argv[1])
