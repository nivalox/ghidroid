#!/usr/bin/env python3
"""Hand-assemble tiny stripped arm64 / armv7 .so files: one export calling strlen through the PLT."""
import struct, sys

def build(is64):
    W = 'Q' if is64 else 'I'
    PLT, TEXT, RO, GOT, DYNSTR, DYNSYM, REL = 0x400, 0x500, 0x600, 0x1000, 0x200, 0x240, 0x2c0
    dynstr = b'\0strlen\0Java_t_T_len\0'
    def sym(name, value, size, info, shndx):
        return (struct.pack('<IBBHQQ', name, info, 0, shndx, value, size) if is64
                else struct.pack('<IIIBBH', name, value, size, info, 0, shndx))
    if is64:
        plt = [0xb0000010, 0xf9400211, 0x91000210, 0xd61f0220]  # adrp x16; ldr x17,[x16]; add; br x17
        code = [0xa9bf7bfd, 0x910003fd,                         # stp x29,x30; mov x29,sp
                0x90000000, 0x91000000 | (RO << 10),            # adrp x0; add x0,x0,#RO
                0x94000000 | (((PLT - (TEXT + 16)) >> 2) & 0x3ffffff),  # bl strlen@plt
                0xa8c17bfd, 0xd65f03c0]                         # ldp; ret
        text, tsize, tval = struct.pack('<7I', *code), 28, TEXT
    else:
        plt = [0xe28fc600, 0xe28cca00, 0xe5bcf000 | (GOT - (PLT + 8))]
        off = (PLT - ((TEXT + 6 + 4) & ~3)) & 0x1ffffff         # blx strlen@plt
        s, i1, i2 = (off >> 24) & 1, (off >> 23) & 1, (off >> 22) & 1
        hi = 0xf000 | (s << 10) | ((off >> 12) & 0x3ff)
        lo = 0xc000 | ((i1 ^ s ^ 1) << 13) | ((i2 ^ s ^ 1) << 11) | (((off >> 2) & 0x3ff) << 1)
        # push {r7,lr}; ldr r0,[pc,#8]; add r0,pc; blx; pop {r7,pc}; literal
        text = struct.pack('<6HI', 0xb580, 0x4802, 0x4478, hi, lo, 0xbd80,
                           RO - (TEXT + 4 + 4))
        tsize, tval = 12, TEXT | 1
    syms = sym(0, 0, 0, 0, 0) + sym(1, 0, 0, 0x12, 0) + sym(8, tval, tsize, 0x12, 2)
    rel = (struct.pack('<QQq', GOT, (1 << 32) | 1026, 0) if is64 else struct.pack('<II', GOT, (1 << 8) | 22))
    names = ['', '.plt', '.text', '.rodata', '.got.plt', '.dynstr', '.dynsym', '.rel', '.shstrtab']
    shstr = b''.join(n.encode() + b'\0' for n in names)
    img = bytearray(0x1200)
    def put(o, b): img[o:o + len(b)] = b
    put(PLT, struct.pack('<%dI' % len(plt), *plt)); put(TEXT, text); put(RO, b'hello android\0')
    put(DYNSTR, dynstr); put(DYNSYM, syms); put(REL, rel); put(0x1100, shstr)
    # name, type, flags, addr, offset, size, link
    secs = [(0, 0, 0, 0, 0, 0, 0), (1, 1, 6, PLT, PLT, len(plt) * 4, 0), (2, 1, 6, TEXT, TEXT, len(text), 0),
            (3, 1, 2, RO, RO, 14, 0), (4, 1, 3, GOT, GOT, 8, 0), (5, 3, 2, DYNSTR, DYNSTR, len(dynstr), 0),
            (6, 11, 2, DYNSYM, DYNSYM, len(syms), 5), (7, 4 if is64 else 9, 2, REL, REL, len(rel), 6),
            (8, 3, 0, 0, 0x1100, len(shstr), 0)]
    shoff = len(img)
    for n, t, fl, ad, of, sz, ln in secs:
        img += struct.pack('<II' + W * 4 + 'II' + W * 2,
                           sum(len(x) + 1 for x in names[:n]), t, fl, ad, of, sz, ln, 0, 4, 0)
    ident = b'\x7fELF' + bytes([2 if is64 else 1, 1, 1]) + bytes(9)
    eh = ident + struct.pack('<HHI' + W * 3 + 'IHHHHHH', 3, 183 if is64 else 40, 1, 0, 64 if is64 else 52, shoff,
                             0, 64 if is64 else 52, 56 if is64 else 32, 1, 64 if is64 else 40, len(secs), 8)
    ph = (struct.pack('<IIQQQQQQ', 1, 7, 0, 0, 0, 0x1100, 0x1100, 0x1000) if is64
          else struct.pack('<IIIIIIII', 1, 0, 0, 0, 0x1100, 0x1100, 7, 0x1000))
    put(0, eh + ph)
    return bytes(img)

out = sys.argv[1] if len(sys.argv) > 1 else '.'
open(out + '/lib_arm64.so', 'wb').write(build(True))
open(out + '/lib_armv7.so', 'wb').write(build(False))
