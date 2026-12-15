#!/usr/bin/env python3
"""Writes keccak_bio.S, Keccak-f[1600] for a BIO core, and checks it: `python3 keccak_bio.py`
(`--check` only checks).

A BIO core is a PicoRV32 at 700 MHz with 15 registers and 4 KiB of memory for code and data:
4 clocks for an instruction, 7 for a load or store, half a clock less for most 16-bit ones.

Memory: two states of 200 bytes, at 16 and 2064, each followed by theta's D words (40 bytes); the
round constants at 256; the last job at 456, and after it what later steps of a chain need; code around them. A round reads one state and writes the other. Round i has
x2 = 16 + 2048 * k with k = 24 - i: the memory repeats every 4 KiB, so x2 is the state to read,
x2 - 2048 the one to write, and x2 / 256 = 8 * k finds the constant. Round k = 1 writes to 16.
Six lanes are kept complemented (the XKCP's "lane complementing"), so chi needs one NOT a plane.

Errata (libs/bio-lib/erratum_check.py): a jal or lui may read a FIFO, and any instruction but R, S and
B types with 20 in bits 24:20 stops the core. So: branches for jumps, no lui, no shift by 20 and no
immediate of 20 modulo 32.
"""
import os
import random
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keccak_bio.S")

RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
COMPLEMENTED = (1, 2, 8, 12, 17, 20)
# chi with complemented lanes: per plane, (xor this, operand, operation, operand); "~3" is lane 3 complemented
CHI = [
    [("0", "1", "|", "2"), ("1", "~2", "|", "3"), ("2", "3", "&", "4"), ("3", "4", "|", "0"), ("4", "0", "&", "1")],
    [("0", "1", "|", "2"), ("1", "2", "&", "3"), ("2", "3", "|", "~4"), ("3", "4", "|", "0"), ("4", "0", "&", "1")],
    [("0", "1", "|", "2"), ("1", "2", "&", "3"), ("2", "~3", "&", "4"), ("~3", "4", "|", "0"), ("4", "0", "&", "1")],
    [("0", "1", "&", "2"), ("1", "2", "|", "3"), ("2", "~3", "|", "4"), ("~3", "4", "&", "0"), ("4", "0", "|", "1")],
    [("0", "~1", "&", "2"), ("~1", "2", "|", "3"), ("2", "3", "&", "4"), ("3", "4", "|", "0"), ("4", "0", "&", "1")],
]
# lanes' order in chi: where a lane is complemented in place, after its last use as it is;
# plane 0 ends with lane 0, whose round constant goes into a register free by then
ORDER = [[1, 2, 3, 4, 0], [0, 1, 2, 3, 4], [0, 1, 2, 3, 4], [0, 1, 2, 3, 4], [4, 0, 1, 2, 3]]

STATE, D, RC_AT, JOB, STEPS = 16, 200, 256, 456, 656
# a later step of a chain: its lanes 4 to 10
STEP = 56
# where the core keeps how many words to give back, its event, and how many steps chains have after the first
COUNT, EVENT, MORE = 4, 8, 12
# and, while on a job, where the next step is and how many are left
NEXT, LEFT = STEPS + 3 * STEP, STEPS + 3 * STEP + 4
# whether chains are of 20-byte nodes (see HEAD)
WIDE = LEFT + 4
CODE = WIDE + 4
# x2: see above. D[0] stays in registers, the other D words are in memory.
T, U = "x8", "x9"
D0 = ("x1", "x3")
L = [("x10", "x11"), ("x12", "x13"), ("x14", "x15"), ("x4", "x5"), ("x6", "x7")]

code = []


def e(op, *args):
    code.append((op,) + args)


def theta():
    """The column parities into L, then D."""
    for x in range(5):
        for h in range(2):
            e("lw", L[x][h], 8 * x + 4 * h, "x2")
            for k in range(1, 5):
                e("lw", T, 8 * (x + 5 * k) + 4 * h, "x2")
                e("xor", L[x][h], L[x][h], T)
    for x in range(5):
        p, q = L[(x + 4) % 5], L[(x + 1) % 5]
        for h in range(2):
            d, t = (D0[h], T) if x == 0 else (T, U)
            e("slli", d, q[h], 1)
            e("srli", t, q[1 - h], 31)
            e("xor", d, d, p[h])
            e("xor", d, d, t)
            if x:
                e("sw", d, D + 8 * x + 4 * h, "x2")


def shift(op, d, s, n):
    if n == 20:
        e(op, d, s, 10)
        e(op, d, d, 10)
    else:
        e(op, d, s, n)


def rotate(lo, hi, r):
    """Rotates a lane in place: its (lo, hi) after that."""
    if r >= 32:
        lo, hi, r = hi, lo, r - 32
    if r:
        shift("srli", T, hi, 32 - r)
        shift("srli", U, lo, 32 - r)
        shift("slli", lo, lo, r)
        shift("slli", hi, hi, r)
        e("or", lo, lo, T)
        e("or", hi, hi, U)
    return lo, hi


def plane(y):
    # output lane (x, y) is B[x][y]; B[y'][2x'+3y'] = rot(A[x'][y'])
    b = []
    for x in range(5):
        xx = next(i for i in range(5) if (2 * i + 3 * x) % 5 == y)
        for h in range(2):
            e("lw", L[x][h], 8 * (xx + 5 * x) + 4 * h, "x2")
            if xx:
                e("lw", T, D + 8 * xx + 4 * h, "x2")
            e("xor", L[x][h], L[x][h], T if xx else D0[h])
        b.append(rotate(*L[x], ROT[xx][x]))
    if y == 0:
        e("srli", U, "x2", 8)
    for h in range(2):
        reg = lambda s: b[int(s[-1])][h]
        turned = False
        for x in ORDER[y]:
            base, p, op, q = CHI[y][x]
            op = "or" if op == "|" else "and"
            neg = next((s for s in (base, p, q) if s[0] == "~"), None)
            if neg and y < 2:
                e("xori", T, reg(neg), -1)
                e(op, T, T, reg(q if p == neg else p))
            else:
                if neg and not turned:
                    e("xori", reg(neg), reg(neg), -1)
                    turned = True
                e(op, T, reg(p), reg(q))
            e("xor", T, T, reg(base))
            if y == 0 and x == 0:
                e("lw", b[3][h], RC_AT + 4 * h, U)
                e("xor", T, T, b[3][h])
            e("sw", T, 8 * (x + 5 * y) + 4 * h - 2048, "x2")


def later():
    """A later step of a chain, its lanes into the state at x2 from the step at x9, with the result before
    in x4 to x7 and x12 (its first five words, as the state had them): the 16-byte layout, then the 20-byte one."""
    for i in range(14):
        lane, at = 4 + i // 2, 32 + 4 * i
        e("lw", "x10", 4 * i, "x9")
        if lane in (6, 7):
            e("xor", "x10", "x10", f"x{i}")
        elif lane in (4, 5):
            e("lw", "x11", at, "x2")
            e("xor", "x10", "x10", "x11")
        e("sw", "x10", at, "x2")
    narrow = taken()
    # lanes 1 and 2 of the result are complemented, 5 to 7 of the state aren't
    w = ["x4", "x5", "x6", "x7", "x12"]
    for r in w[2:]:
        e("xori", r, r, -1)
    for i in range(4):  # lanes 3 and 4: XORed with the job's
        e("lw", "x10", 4 * i, "x9")
        e("lw", "x11", 24 + 4 * i, "x2")
        e("xor", "x10", "x10", "x11")
        e("sw", "x10", 24 + 4 * i, "x2")
    for k in range(6):  # lanes 5 to 7: XORed with the result's 20 bytes from byte 42 (2 into lane 5) on
        e("lw", "x10", 16 + 4 * k, "x9")
        if k < 5:
            e("slli", "x11", w[k], 16)
            e("xor", "x10", "x10", "x11")
        if k > 0:
            e("srli", "x11", w[k - 1], 16)
            e("xor", "x10", "x10", "x11")
        e("sw", "x10", 40 + 4 * k, "x2")
    return narrow, taken()


def taken():
    out = code[:]
    code.clear()
    return out


def build():
    theta()
    plane(0)
    first = taken()
    for y in range(1, 5):
        plane(y)
    return first, taken()


def show(i):
    if i[0] in ("lw", "sw"):
        return f"    {i[0]} {i[1]}, {i[2]}({i[3]})"
    return f"    {i[0]} " + ", ".join(map(str, i[1:]))


HEAD = """# Keccak-f[1600] for a BIO core. Written by keccak_bio.py: change that, not this.
#
# Three cores run this, 0 to 2, and share FIFO1. Over and over, core k
#   - waits for event 8 + k, then puts the last job's result into the FIFO (at first there is none)
#   - waits for event 11 + k, then takes a job from it: a word with how many words of the result are
#     wanted (bits 30:25) and which lanes of the state differ from its last job's (24:0), then
#     two words for each of those
#   - if that first word's bit 31 is set, takes a word with how many hashes each job is after the first
#     (30:29), whether its nodes are of 20 bytes (28) and which lanes of those steps differ from what it has
#     (20:0), then two words for each of those
# A job is a chain of up to four hashes. A step after the first has seven lanes, for lanes 4 to 10 of its
# state: 4 and 5 are XORed with the job's, 6 and 7 with the result so far (lanes 0 and 1, the second of
# them complemented). Its other lanes are the job's. With 20-byte nodes a step has five, for lanes 3 to 7:
# 3 and 4 are XORed with the job's, and the result's first 20 bytes into bytes 42 to 61.
# The host sets and clears the events (a core that set one could miss another's), so it decides
# which core uses the FIFO. Six lanes of states and results are complemented (1 2 8 12 17 20).
"""


def text(first, rest, narrow, wide):
    out = [HEAD + "    .option push", "    .option norelax", "    .option norvc", "keccak_bio:", "    beq x0, x0, .Linit",
           f"    .org keccak_bio + {RC_AT + 8}"]
    for c in reversed(RC):  # k = 1 is the last round
        out.append(f"    .word 0x{c & 0xFFFFFFFF:08x}, 0x{c >> 32:08x}")
    out.append(f"    .org keccak_bio + {CODE}")
    out += f"""
.Lstep:
    addi x8, x8, -1
    sw x8, {LEFT}(x0)
    lw x3, {NEXT}(x0)
    addi x4, x3, {STEP}
    sw x4, {NEXT}(x0)
    li x7, {STATE}
    lw x4, 0(x7)
    lw x5, 4(x7)
    lw x6, 8(x7)
    lw x12, 16(x7)
    lw x7, 12(x7)
    beq x0, x0, .Lcopy
.Llast:
    lw x8, {LEFT}(x0)
    bne x8, x0, .Lstep
    # plane 0 is all that's needed for up to ten words
    lw x8, {COUNT}(x0)
    li x9, 11
    bltu x8, x9, .Lnext
.Lrest:
    .option rvc
""".strip("\n").split("\n")
    out += [show(i) for i in rest]
    out += f"""
    .option norvc
    addi x2, x2, -2048
    srli x8, x2, 11
    bne x8, x0, .Lround
    beq x0, x0, .Lnext
    .org keccak_bio + {2048 + STATE}
    .org keccak_bio + {2048 + STATE + D + 40}
.Lround:
    .option rvc
""".strip("\n").split("\n")
    out += [show(i) for i in first]
    out += f"""
    .option norvc
    addi {U}, {U}, -8               # 8 * k, from plane 0
    beq {U}, x0, .Llast
    beq x0, x0, .Lrest
.Lcopy:
    li x8, {JOB}
    li x9, {JOB + 100}
    li x2, 24
    slli x2, x2, 11
    addi x2, x2, {STATE}
    .option rvc
""".strip("\n").split("\n")
    for i in range(25):
        out += [f"    lw x10, {4 * i}(x8)", f"    lw x11, {4 * i}(x9)", f"    sw x10, {4 * i}(x2)", f"    sw x11, {100 + 4 * i}(x2)"]
    out += ["    .option norvc", "    beq x3, x0, .Lround", "    mv x9, x3", f"    lw x8, {WIDE}(x0)",
            "    bne x8, x0, .Lwide", "    .option rvc"]
    out += [show(i) for i in narrow]
    out += ["    .option norvc", "    beq x0, x0, .Lround", ".Lwide:", "    .option rvc"]
    out += [show(i) for i in wide]
    out += ["    .option norvc", "    beq x0, x0, .Lround"]
    out += f"""
.Linit:
    sw x0, {COUNT}(x0)
    sw x0, {MORE}(x0)
    sw x0, {WIDE}(x0)
    srli x5, x31, 30            # the core's number
    li x6, 256
    sll x6, x6, x5
    sw x6, {EVENT}(x0)
.Lnext:
    lw x5, {COUNT}(x0)
    lw x6, {EVENT}(x0)
    li x7, {STATE}
    slli x5, x5, 2
    add x5, x5, x7
    mv x27, x6
    mv x0, x30                  # wait for event 8 + k
    beq x5, x7, 2f
1:
    lw x17, 0(x7)
    addi x7, x7, 4
    bne x7, x5, 1b
2:
    slli x6, x6, 3
    mv x27, x6
    mv x0, x30                  # wait for event 11 + k
    mv x5, x17
    mv x4, x5                   # negative: another word comes
    slli x6, x5, 1
    srli x6, x6, 26
    sw x6, {COUNT}(x0)
    slli x5, x5, 7
    srli x5, x5, 7
    li x7, {JOB}
3:
    beq x5, x0, 5f
    andi x6, x5, 1
    beq x6, x0, 4f
    sw x17, 0(x7)
    sw x17, 4(x7)
4:
    addi x7, x7, 8
    srli x5, x5, 1
    beq x0, x0, 3b
5:
    bge x4, x0, 6f
    mv x5, x17
    srli x4, x5, 29
    sw x4, {MORE}(x0)
    slli x4, x5, 3
    srli x4, x4, 31
    sw x4, {WIDE}(x0)
    slli x5, x5, 11
    srli x5, x5, 11
    li x7, {STEPS}
    beq x0, x0, 3b
6:
    lw x8, {MORE}(x0)
    li x3, {STEPS}
    sw x8, {LEFT}(x0)
    sw x3, {NEXT}(x0)
    li x3, 0                    # the first step
    beq x0, x0, .Lcopy
""".strip("\n").split("\n")
    out.append("    .option pop")
    return "\n".join(out) + "\n"


def run(block, regs, mem):
    M = 0xFFFFFFFF
    for i in block:
        op, d, a, b = i
        if op == "lw":
            regs[d] = mem[((regs[b] + a) & 4095) // 4]
        elif op == "sw":
            assert 0 <= regs[b] + a < 1 << 28
            mem[((regs[b] + a) & 4095) // 4] = regs[d]
        else:
            x, y = regs[a], b if isinstance(b, int) else regs[b]
            do = {"xor": int.__xor__, "xori": int.__xor__, "or": int.__or__, "and": int.__and__,
                  "slli": int.__lshift__, "srli": int.__rshift__}[op]
            regs[d] = do(x, y) & M


def reference(a):
    rol = lambda v, r: ((v << r) | (v >> (64 - r))) & (2**64 - 1) if r else v
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rol(a[x + 5 * y] ^ d[x], ROT[x][y])
        a = [b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y] & (2**64 - 1)) for y in range(5) for x in range(5)]
        a[0] ^= rc
    return a


def check(first, rest):
    for i in first + rest:
        if i[0] in ("slli", "srli"):
            assert i[3] != 20, i
        if i[0] == "lw":  # the 16-bit form has no such field
            assert i[3] == "x2" and 0 <= i[2] < 256 or i[2] % 32 != 20, i
    random.seed(1)
    flip = lambda s: [v ^ (2**64 - 1) if i in COMPLEMENTED else v for i, v in enumerate(s)]
    for _ in range(5):
        a = [random.getrandbits(64) for _ in range(25)]
        mem = [random.getrandbits(32) for _ in range(1024)]
        regs = {f"x{i}": random.getrandbits(32) for i in range(16)}
        words = [w for v in flip(a) for w in (v & 0xFFFFFFFF, v >> 32)]
        mem[STATE // 4:STATE // 4 + 50] = words
        for i, v in enumerate(RC):
            at = RC_AT // 4 + 2 * (24 - i)
            mem[at], mem[at + 1] = v & 0xFFFFFFFF, v >> 32
        for k in range(24, 0, -1):
            regs["x2"] = STATE + 2048 * k
            run(first, regs, mem)
            assert regs[U] == 8 * k
            plane0 = mem[STATE // 4:STATE // 4 + 10]
            run(rest, regs, mem)
        got = mem[STATE // 4:STATE // 4 + 50]
        assert flip([got[2 * i] | got[2 * i + 1] << 32 for i in range(25)]) == reference(a), "wrong result"
        assert plane0 == got[:10]
    clocks = lambda b: sum(7 if i[0] in ("lw", "sw") else 4 for i in b)
    print(f"ok: {len(first)} and {len(rest)} instructions a round, at most {24 * (clocks(first) + clocks(rest) + 34)} clocks a permutation")


def check_later(narrow, wide):
    """The later steps against what the Keccak server says they are (`keccak.rs`, `Batch::lane`)."""
    for i in narrow + wide:
        if i[0] in ("slli", "srli", "xori"):
            assert i[3] % 32 != 20, i
        if i[0] == "lw":  # compressed for x8 to x15 and offsets to 124, else the erratum's field
            assert i[1] in ("x10", "x11") and i[3] == "x9" and i[2] < 128 or i[2] % 32 != 20, i
    random.seed(2)
    M = 2**64 - 1
    flip = lambda s: [v ^ M if i in COMPLEMENTED else v for i, v in enumerate(s)]
    lane = lambda mem, at: mem[at // 4] | mem[at // 4 + 1] << 32
    for block, own in ((narrow, range(4, 11)), (wide, range(3, 8))):
        for _ in range(20):
            job = [random.getrandbits(64) for _ in range(25)]  # the first step's state
            step = [random.getrandbits(64) for _ in range(7)]  # as the server sends it
            result = [random.getrandbits(64) for _ in range(25)]
            mem = [random.getrandbits(32) for _ in range(1024)]
            state = flip(job)
            mem[STATE // 4:STATE // 4 + 50] = [w for v in state for w in (v & 0xFFFFFFFF, v >> 32)]
            mem[STEPS // 4:STEPS // 4 + 14] = [w for v in step for w in (v & 0xFFFFFFFF, v >> 32)]
            got = [w for v in flip(result) for w in (v & 0xFFFFFFFF, v >> 32)]
            regs = {f"x{i}": random.getrandbits(32) for i in range(16)}
            regs.update(x2=STATE + 2048 * 24, x9=STEPS, x4=got[0], x5=got[1], x6=got[2], x7=got[3], x12=got[4])
            run(block, regs, mem)
            want = state[:]
            if block is narrow:
                # the server sends 4 and 5 XORed with the job's first lanes, 7 and 8 complemented (keccak_bio.rs)
                for n in own:
                    want[n] = step[n - 4] ^ {4: job[4], 5: job[5], 6: result[0], 7: result[1] ^ M}.get(n, 0)
            else:
                node = int.from_bytes((result[0] | result[1] << 64 | result[2] << 128).to_bytes(24, "little")[:20], "little")
                placed = node << 16
                for n in own:
                    want[n] = step[n - 3] ^ (job[n] if n < 5 else placed >> (64 * (n - 5)) & M)
            assert [lane(mem, STATE + 8 * n) for n in range(25)] == want, "wrong later step"


if __name__ == "__main__":
    first, rest = build()
    check(first, rest)
    narrow, wide = later()
    check_later(narrow, wide)
    if "--check" in sys.argv:
        assert open(OUT).read() == text(first, rest, narrow, wide), "keccak_bio.S isn't what keccak_bio.py writes"
    else:
        with open(OUT, "w") as f:
            f.write(text(first, rest, narrow, wide))
