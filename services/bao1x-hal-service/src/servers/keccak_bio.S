# Keccak-f[1600] for a BIO core. Written by keccak_bio.py: change that, not this.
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
    .option push
    .option norelax
    .option norvc
keccak_bio:
    beq x0, x0, .Linit
    .org keccak_bio + 264
    .word 0x80008008, 0x80000000
    .word 0x80000001, 0x00000000
    .word 0x00008080, 0x80000000
    .word 0x80008081, 0x80000000
    .word 0x8000000a, 0x80000000
    .word 0x0000800a, 0x00000000
    .word 0x00000080, 0x80000000
    .word 0x00008002, 0x80000000
    .word 0x00008003, 0x80000000
    .word 0x00008089, 0x80000000
    .word 0x0000008b, 0x80000000
    .word 0x8000808b, 0x00000000
    .word 0x8000000a, 0x00000000
    .word 0x80008009, 0x00000000
    .word 0x00000088, 0x00000000
    .word 0x0000008a, 0x00000000
    .word 0x00008009, 0x80000000
    .word 0x80008081, 0x80000000
    .word 0x80000001, 0x00000000
    .word 0x0000808b, 0x00000000
    .word 0x80008000, 0x80000000
    .word 0x0000808a, 0x80000000
    .word 0x00008082, 0x00000000
    .word 0x00000001, 0x00000000
    .org keccak_bio + 836
.Lstep:
    addi x8, x8, -1
    sw x8, 828(x0)
    lw x3, 824(x0)
    addi x4, x3, 56
    sw x4, 824(x0)
    li x7, 16
    lw x4, 0(x7)
    lw x5, 4(x7)
    lw x6, 8(x7)
    lw x12, 16(x7)
    lw x7, 12(x7)
    beq x0, x0, .Lcopy
.Llast:
    lw x8, 828(x0)
    bne x8, x0, .Lstep
    # plane 0 is all that's needed for up to ten words
    lw x8, 4(x0)
    li x9, 11
    bltu x8, x9, .Lnext
.Lrest:
    .option rvc
    lw x10, 24(x2)
    lw x8, 224(x2)
    xor x10, x10, x8
    lw x11, 28(x2)
    lw x8, 228(x2)
    xor x11, x11, x8
    srli x8, x11, 4
    srli x9, x10, 4
    slli x10, x10, 28
    slli x11, x11, 28
    or x10, x10, x8
    or x11, x11, x9
    lw x12, 72(x2)
    lw x8, 232(x2)
    xor x12, x12, x8
    lw x13, 76(x2)
    lw x8, 236(x2)
    xor x13, x13, x8
    srli x8, x13, 12
    srli x9, x12, 12
    slli x12, x12, 10
    slli x12, x12, 10
    slli x13, x13, 10
    slli x13, x13, 10
    or x12, x12, x8
    or x13, x13, x9
    lw x14, 80(x2)
    xor x14, x14, x1
    lw x15, 84(x2)
    xor x15, x15, x3
    srli x8, x15, 29
    srli x9, x14, 29
    slli x14, x14, 3
    slli x15, x15, 3
    or x14, x14, x8
    or x15, x15, x9
    lw x4, 128(x2)
    lw x8, 208(x2)
    xor x4, x4, x8
    lw x5, 132(x2)
    lw x8, 212(x2)
    xor x5, x5, x8
    srli x8, x4, 19
    srli x9, x5, 19
    slli x5, x5, 13
    slli x4, x4, 13
    or x5, x5, x8
    or x4, x4, x9
    lw x6, 176(x2)
    lw x8, 216(x2)
    xor x6, x6, x8
    lw x7, 180(x2)
    lw x8, 220(x2)
    xor x7, x7, x8
    srli x8, x6, 3
    srli x9, x7, 3
    slli x7, x7, 29
    slli x6, x6, 29
    or x7, x7, x8
    or x6, x6, x9
    or x8, x12, x14
    xor x8, x8, x10
    sw x8, -2008(x2)
    and x8, x14, x5
    xor x8, x8, x12
    sw x8, -2000(x2)
    xori x8, x7, -1
    or x8, x8, x5
    xor x8, x8, x14
    sw x8, -1992(x2)
    or x8, x7, x10
    xor x8, x8, x5
    sw x8, -1984(x2)
    and x8, x10, x12
    xor x8, x8, x7
    sw x8, -1976(x2)
    or x8, x13, x15
    xor x8, x8, x11
    sw x8, -2004(x2)
    and x8, x15, x4
    xor x8, x8, x13
    sw x8, -1996(x2)
    xori x8, x6, -1
    or x8, x8, x4
    xor x8, x8, x15
    sw x8, -1988(x2)
    or x8, x6, x11
    xor x8, x8, x4
    sw x8, -1980(x2)
    and x8, x11, x13
    xor x8, x8, x6
    sw x8, -1972(x2)
    lw x10, 8(x2)
    lw x8, 208(x2)
    xor x10, x10, x8
    lw x11, 12(x2)
    lw x8, 212(x2)
    xor x11, x11, x8
    srli x8, x11, 31
    srli x9, x10, 31
    slli x10, x10, 1
    slli x11, x11, 1
    or x10, x10, x8
    or x11, x11, x9
    lw x12, 56(x2)
    lw x8, 216(x2)
    xor x12, x12, x8
    lw x13, 60(x2)
    lw x8, 220(x2)
    xor x13, x13, x8
    srli x8, x13, 26
    srli x9, x12, 26
    slli x12, x12, 6
    slli x13, x13, 6
    or x12, x12, x8
    or x13, x13, x9
    lw x14, 104(x2)
    lw x8, 224(x2)
    xor x14, x14, x8
    lw x15, 108(x2)
    lw x8, 228(x2)
    xor x15, x15, x8
    srli x8, x15, 7
    srli x9, x14, 7
    slli x14, x14, 25
    slli x15, x15, 25
    or x14, x14, x8
    or x15, x15, x9
    lw x4, 152(x2)
    lw x8, 232(x2)
    xor x4, x4, x8
    lw x5, 156(x2)
    lw x8, 236(x2)
    xor x5, x5, x8
    srli x8, x5, 24
    srli x9, x4, 24
    slli x4, x4, 8
    slli x5, x5, 8
    or x4, x4, x8
    or x5, x5, x9
    lw x6, 160(x2)
    xor x6, x6, x1
    lw x7, 164(x2)
    xor x7, x7, x3
    srli x8, x7, 14
    srli x9, x6, 14
    slli x6, x6, 18
    slli x7, x7, 18
    or x6, x6, x8
    or x7, x7, x9
    or x8, x12, x14
    xor x8, x8, x10
    sw x8, -1968(x2)
    and x8, x14, x4
    xor x8, x8, x12
    sw x8, -1960(x2)
    xori x4, x4, -1
    and x8, x4, x6
    xor x8, x8, x14
    sw x8, -1952(x2)
    or x8, x6, x10
    xor x8, x8, x4
    sw x8, -1944(x2)
    and x8, x10, x12
    xor x8, x8, x6
    sw x8, -1936(x2)
    or x8, x13, x15
    xor x8, x8, x11
    sw x8, -1964(x2)
    and x8, x15, x5
    xor x8, x8, x13
    sw x8, -1956(x2)
    xori x5, x5, -1
    and x8, x5, x7
    xor x8, x8, x15
    sw x8, -1948(x2)
    or x8, x7, x11
    xor x8, x8, x5
    sw x8, -1940(x2)
    and x8, x11, x13
    xor x8, x8, x7
    sw x8, -1932(x2)
    lw x10, 32(x2)
    lw x8, 232(x2)
    xor x10, x10, x8
    lw x11, 36(x2)
    lw x8, 236(x2)
    xor x11, x11, x8
    srli x8, x11, 5
    srli x9, x10, 5
    slli x10, x10, 27
    slli x11, x11, 27
    or x10, x10, x8
    or x11, x11, x9
    lw x12, 40(x2)
    xor x12, x12, x1
    lw x13, 44(x2)
    xor x13, x13, x3
    srli x8, x12, 28
    srli x9, x13, 28
    slli x13, x13, 4
    slli x12, x12, 4
    or x13, x13, x8
    or x12, x12, x9
    lw x14, 88(x2)
    lw x8, 208(x2)
    xor x14, x14, x8
    lw x15, 92(x2)
    lw x8, 212(x2)
    xor x15, x15, x8
    srli x8, x15, 22
    srli x9, x14, 22
    slli x14, x14, 10
    slli x15, x15, 10
    or x14, x14, x8
    or x15, x15, x9
    lw x4, 136(x2)
    lw x8, 216(x2)
    xor x4, x4, x8
    lw x5, 140(x2)
    lw x8, 220(x2)
    xor x5, x5, x8
    srli x8, x5, 17
    srli x9, x4, 17
    slli x4, x4, 15
    slli x5, x5, 15
    or x4, x4, x8
    or x5, x5, x9
    lw x6, 184(x2)
    lw x8, 224(x2)
    xor x6, x6, x8
    lw x7, 188(x2)
    lw x8, 228(x2)
    xor x7, x7, x8
    srli x8, x6, 8
    srli x9, x7, 8
    slli x7, x7, 24
    slli x6, x6, 24
    or x7, x7, x8
    or x6, x6, x9
    and x8, x13, x14
    xor x8, x8, x10
    sw x8, -1928(x2)
    or x8, x14, x4
    xor x8, x8, x13
    sw x8, -1920(x2)
    xori x4, x4, -1
    or x8, x4, x7
    xor x8, x8, x14
    sw x8, -1912(x2)
    and x8, x7, x10
    xor x8, x8, x4
    sw x8, -1904(x2)
    or x8, x10, x13
    xor x8, x8, x7
    sw x8, -1896(x2)
    and x8, x12, x15
    xor x8, x8, x11
    sw x8, -1924(x2)
    or x8, x15, x5
    xor x8, x8, x12
    sw x8, -1916(x2)
    xori x5, x5, -1
    or x8, x5, x6
    xor x8, x8, x15
    sw x8, -1908(x2)
    and x8, x6, x11
    xor x8, x8, x5
    sw x8, -1900(x2)
    or x8, x11, x12
    xor x8, x8, x6
    sw x8, -1892(x2)
    lw x10, 16(x2)
    lw x8, 216(x2)
    xor x10, x10, x8
    lw x11, 20(x2)
    lw x8, 220(x2)
    xor x11, x11, x8
    srli x8, x10, 2
    srli x9, x11, 2
    slli x11, x11, 30
    slli x10, x10, 30
    or x11, x11, x8
    or x10, x10, x9
    lw x12, 64(x2)
    lw x8, 224(x2)
    xor x12, x12, x8
    lw x13, 68(x2)
    lw x8, 228(x2)
    xor x13, x13, x8
    srli x8, x12, 9
    srli x9, x13, 9
    slli x13, x13, 23
    slli x12, x12, 23
    or x13, x13, x8
    or x12, x12, x9
    lw x14, 112(x2)
    lw x8, 232(x2)
    xor x14, x14, x8
    lw x15, 116(x2)
    lw x8, 236(x2)
    xor x15, x15, x8
    srli x8, x14, 25
    srli x9, x15, 25
    slli x15, x15, 7
    slli x14, x14, 7
    or x15, x15, x8
    or x14, x14, x9
    lw x4, 120(x2)
    xor x4, x4, x1
    lw x5, 124(x2)
    xor x5, x5, x3
    srli x8, x4, 23
    srli x9, x5, 23
    slli x5, x5, 9
    slli x4, x4, 9
    or x5, x5, x8
    or x4, x4, x9
    lw x6, 168(x2)
    lw x8, 208(x2)
    xor x6, x6, x8
    lw x7, 172(x2)
    lw x8, 212(x2)
    xor x7, x7, x8
    srli x8, x7, 30
    srli x9, x6, 30
    slli x6, x6, 2
    slli x7, x7, 2
    or x6, x6, x8
    or x7, x7, x9
    and x8, x11, x13
    xor x8, x8, x6
    sw x8, -1856(x2)
    xori x13, x13, -1
    and x8, x13, x15
    xor x8, x8, x11
    sw x8, -1888(x2)
    or x8, x15, x5
    xor x8, x8, x13
    sw x8, -1880(x2)
    and x8, x5, x6
    xor x8, x8, x15
    sw x8, -1872(x2)
    or x8, x6, x11
    xor x8, x8, x5
    sw x8, -1864(x2)
    and x8, x10, x12
    xor x8, x8, x7
    sw x8, -1852(x2)
    xori x12, x12, -1
    and x8, x12, x14
    xor x8, x8, x10
    sw x8, -1884(x2)
    or x8, x14, x4
    xor x8, x8, x12
    sw x8, -1876(x2)
    and x8, x4, x7
    xor x8, x8, x14
    sw x8, -1868(x2)
    or x8, x7, x10
    xor x8, x8, x4
    sw x8, -1860(x2)
    .option norvc
    addi x2, x2, -2048
    srli x8, x2, 11
    bne x8, x0, .Lround
    beq x0, x0, .Lnext
    .org keccak_bio + 2064
    .org keccak_bio + 2304
.Lround:
    .option rvc
    lw x10, 0(x2)
    lw x8, 40(x2)
    xor x10, x10, x8
    lw x8, 80(x2)
    xor x10, x10, x8
    lw x8, 120(x2)
    xor x10, x10, x8
    lw x8, 160(x2)
    xor x10, x10, x8
    lw x11, 4(x2)
    lw x8, 44(x2)
    xor x11, x11, x8
    lw x8, 84(x2)
    xor x11, x11, x8
    lw x8, 124(x2)
    xor x11, x11, x8
    lw x8, 164(x2)
    xor x11, x11, x8
    lw x12, 8(x2)
    lw x8, 48(x2)
    xor x12, x12, x8
    lw x8, 88(x2)
    xor x12, x12, x8
    lw x8, 128(x2)
    xor x12, x12, x8
    lw x8, 168(x2)
    xor x12, x12, x8
    lw x13, 12(x2)
    lw x8, 52(x2)
    xor x13, x13, x8
    lw x8, 92(x2)
    xor x13, x13, x8
    lw x8, 132(x2)
    xor x13, x13, x8
    lw x8, 172(x2)
    xor x13, x13, x8
    lw x14, 16(x2)
    lw x8, 56(x2)
    xor x14, x14, x8
    lw x8, 96(x2)
    xor x14, x14, x8
    lw x8, 136(x2)
    xor x14, x14, x8
    lw x8, 176(x2)
    xor x14, x14, x8
    lw x15, 20(x2)
    lw x8, 60(x2)
    xor x15, x15, x8
    lw x8, 100(x2)
    xor x15, x15, x8
    lw x8, 140(x2)
    xor x15, x15, x8
    lw x8, 180(x2)
    xor x15, x15, x8
    lw x4, 24(x2)
    lw x8, 64(x2)
    xor x4, x4, x8
    lw x8, 104(x2)
    xor x4, x4, x8
    lw x8, 144(x2)
    xor x4, x4, x8
    lw x8, 184(x2)
    xor x4, x4, x8
    lw x5, 28(x2)
    lw x8, 68(x2)
    xor x5, x5, x8
    lw x8, 108(x2)
    xor x5, x5, x8
    lw x8, 148(x2)
    xor x5, x5, x8
    lw x8, 188(x2)
    xor x5, x5, x8
    lw x6, 32(x2)
    lw x8, 72(x2)
    xor x6, x6, x8
    lw x8, 112(x2)
    xor x6, x6, x8
    lw x8, 152(x2)
    xor x6, x6, x8
    lw x8, 192(x2)
    xor x6, x6, x8
    lw x7, 36(x2)
    lw x8, 76(x2)
    xor x7, x7, x8
    lw x8, 116(x2)
    xor x7, x7, x8
    lw x8, 156(x2)
    xor x7, x7, x8
    lw x8, 196(x2)
    xor x7, x7, x8
    slli x1, x12, 1
    srli x8, x13, 31
    xor x1, x1, x6
    xor x1, x1, x8
    slli x3, x13, 1
    srli x8, x12, 31
    xor x3, x3, x7
    xor x3, x3, x8
    slli x8, x14, 1
    srli x9, x15, 31
    xor x8, x8, x10
    xor x8, x8, x9
    sw x8, 208(x2)
    slli x8, x15, 1
    srli x9, x14, 31
    xor x8, x8, x11
    xor x8, x8, x9
    sw x8, 212(x2)
    slli x8, x4, 1
    srli x9, x5, 31
    xor x8, x8, x12
    xor x8, x8, x9
    sw x8, 216(x2)
    slli x8, x5, 1
    srli x9, x4, 31
    xor x8, x8, x13
    xor x8, x8, x9
    sw x8, 220(x2)
    slli x8, x6, 1
    srli x9, x7, 31
    xor x8, x8, x14
    xor x8, x8, x9
    sw x8, 224(x2)
    slli x8, x7, 1
    srli x9, x6, 31
    xor x8, x8, x15
    xor x8, x8, x9
    sw x8, 228(x2)
    slli x8, x10, 1
    srli x9, x11, 31
    xor x8, x8, x4
    xor x8, x8, x9
    sw x8, 232(x2)
    slli x8, x11, 1
    srli x9, x10, 31
    xor x8, x8, x5
    xor x8, x8, x9
    sw x8, 236(x2)
    lw x10, 0(x2)
    xor x10, x10, x1
    lw x11, 4(x2)
    xor x11, x11, x3
    lw x12, 48(x2)
    lw x8, 208(x2)
    xor x12, x12, x8
    lw x13, 52(x2)
    lw x8, 212(x2)
    xor x13, x13, x8
    srli x8, x12, 10
    srli x8, x8, 10
    srli x9, x13, 10
    srli x9, x9, 10
    slli x13, x13, 12
    slli x12, x12, 12
    or x13, x13, x8
    or x12, x12, x9
    lw x14, 96(x2)
    lw x8, 216(x2)
    xor x14, x14, x8
    lw x15, 100(x2)
    lw x8, 220(x2)
    xor x15, x15, x8
    srli x8, x14, 21
    srli x9, x15, 21
    slli x15, x15, 11
    slli x14, x14, 11
    or x15, x15, x8
    or x14, x14, x9
    lw x4, 144(x2)
    lw x8, 224(x2)
    xor x4, x4, x8
    lw x5, 148(x2)
    lw x8, 228(x2)
    xor x5, x5, x8
    srli x8, x5, 11
    srli x9, x4, 11
    slli x4, x4, 21
    slli x5, x5, 21
    or x4, x4, x8
    or x5, x5, x9
    lw x6, 192(x2)
    lw x8, 232(x2)
    xor x6, x6, x8
    lw x7, 196(x2)
    lw x8, 236(x2)
    xor x7, x7, x8
    srli x8, x7, 18
    srli x9, x6, 18
    slli x6, x6, 14
    slli x7, x7, 14
    or x6, x6, x8
    or x7, x7, x9
    srli x9, x2, 8
    xori x8, x15, -1
    or x8, x8, x4
    xor x8, x8, x13
    sw x8, -2040(x2)
    and x8, x4, x6
    xor x8, x8, x15
    sw x8, -2032(x2)
    or x8, x6, x10
    xor x8, x8, x4
    sw x8, -2024(x2)
    and x8, x10, x13
    xor x8, x8, x6
    sw x8, -2016(x2)
    or x8, x13, x15
    xor x8, x8, x10
    lw x4, 256(x9)
    xor x8, x8, x4
    sw x8, -2048(x2)
    xori x8, x14, -1
    or x8, x8, x5
    xor x8, x8, x12
    sw x8, -2036(x2)
    and x8, x5, x7
    xor x8, x8, x14
    sw x8, -2028(x2)
    or x8, x7, x11
    xor x8, x8, x5
    sw x8, -2020(x2)
    and x8, x11, x12
    xor x8, x8, x7
    sw x8, -2012(x2)
    or x8, x12, x14
    xor x8, x8, x11
    lw x5, 260(x9)
    xor x8, x8, x5
    sw x8, -2044(x2)
    .option norvc
    addi x9, x9, -8               # 8 * k, from plane 0
    beq x9, x0, .Llast
    beq x0, x0, .Lrest
.Lcopy:
    li x8, 456
    li x9, 556
    li x2, 24
    slli x2, x2, 11
    addi x2, x2, 16
    .option rvc
    lw x10, 0(x8)
    lw x11, 0(x9)
    sw x10, 0(x2)
    sw x11, 100(x2)
    lw x10, 4(x8)
    lw x11, 4(x9)
    sw x10, 4(x2)
    sw x11, 104(x2)
    lw x10, 8(x8)
    lw x11, 8(x9)
    sw x10, 8(x2)
    sw x11, 108(x2)
    lw x10, 12(x8)
    lw x11, 12(x9)
    sw x10, 12(x2)
    sw x11, 112(x2)
    lw x10, 16(x8)
    lw x11, 16(x9)
    sw x10, 16(x2)
    sw x11, 116(x2)
    lw x10, 20(x8)
    lw x11, 20(x9)
    sw x10, 20(x2)
    sw x11, 120(x2)
    lw x10, 24(x8)
    lw x11, 24(x9)
    sw x10, 24(x2)
    sw x11, 124(x2)
    lw x10, 28(x8)
    lw x11, 28(x9)
    sw x10, 28(x2)
    sw x11, 128(x2)
    lw x10, 32(x8)
    lw x11, 32(x9)
    sw x10, 32(x2)
    sw x11, 132(x2)
    lw x10, 36(x8)
    lw x11, 36(x9)
    sw x10, 36(x2)
    sw x11, 136(x2)
    lw x10, 40(x8)
    lw x11, 40(x9)
    sw x10, 40(x2)
    sw x11, 140(x2)
    lw x10, 44(x8)
    lw x11, 44(x9)
    sw x10, 44(x2)
    sw x11, 144(x2)
    lw x10, 48(x8)
    lw x11, 48(x9)
    sw x10, 48(x2)
    sw x11, 148(x2)
    lw x10, 52(x8)
    lw x11, 52(x9)
    sw x10, 52(x2)
    sw x11, 152(x2)
    lw x10, 56(x8)
    lw x11, 56(x9)
    sw x10, 56(x2)
    sw x11, 156(x2)
    lw x10, 60(x8)
    lw x11, 60(x9)
    sw x10, 60(x2)
    sw x11, 160(x2)
    lw x10, 64(x8)
    lw x11, 64(x9)
    sw x10, 64(x2)
    sw x11, 164(x2)
    lw x10, 68(x8)
    lw x11, 68(x9)
    sw x10, 68(x2)
    sw x11, 168(x2)
    lw x10, 72(x8)
    lw x11, 72(x9)
    sw x10, 72(x2)
    sw x11, 172(x2)
    lw x10, 76(x8)
    lw x11, 76(x9)
    sw x10, 76(x2)
    sw x11, 176(x2)
    lw x10, 80(x8)
    lw x11, 80(x9)
    sw x10, 80(x2)
    sw x11, 180(x2)
    lw x10, 84(x8)
    lw x11, 84(x9)
    sw x10, 84(x2)
    sw x11, 184(x2)
    lw x10, 88(x8)
    lw x11, 88(x9)
    sw x10, 88(x2)
    sw x11, 188(x2)
    lw x10, 92(x8)
    lw x11, 92(x9)
    sw x10, 92(x2)
    sw x11, 192(x2)
    lw x10, 96(x8)
    lw x11, 96(x9)
    sw x10, 96(x2)
    sw x11, 196(x2)
    .option norvc
    beq x3, x0, .Lround
    mv x9, x3
    lw x8, 832(x0)
    bne x8, x0, .Lwide
    .option rvc
    lw x10, 0(x9)
    lw x11, 32(x2)
    xor x10, x10, x11
    sw x10, 32(x2)
    lw x10, 4(x9)
    lw x11, 36(x2)
    xor x10, x10, x11
    sw x10, 36(x2)
    lw x10, 8(x9)
    lw x11, 40(x2)
    xor x10, x10, x11
    sw x10, 40(x2)
    lw x10, 12(x9)
    lw x11, 44(x2)
    xor x10, x10, x11
    sw x10, 44(x2)
    lw x10, 16(x9)
    xor x10, x10, x4
    sw x10, 48(x2)
    lw x10, 20(x9)
    xor x10, x10, x5
    sw x10, 52(x2)
    lw x10, 24(x9)
    xor x10, x10, x6
    sw x10, 56(x2)
    lw x10, 28(x9)
    xor x10, x10, x7
    sw x10, 60(x2)
    lw x10, 32(x9)
    sw x10, 64(x2)
    lw x10, 36(x9)
    sw x10, 68(x2)
    lw x10, 40(x9)
    sw x10, 72(x2)
    lw x10, 44(x9)
    sw x10, 76(x2)
    lw x10, 48(x9)
    sw x10, 80(x2)
    lw x10, 52(x9)
    sw x10, 84(x2)
    .option norvc
    beq x0, x0, .Lround
.Lwide:
    .option rvc
    xori x6, x6, -1
    xori x7, x7, -1
    xori x12, x12, -1
    lw x10, 0(x9)
    lw x11, 24(x2)
    xor x10, x10, x11
    sw x10, 24(x2)
    lw x10, 4(x9)
    lw x11, 28(x2)
    xor x10, x10, x11
    sw x10, 28(x2)
    lw x10, 8(x9)
    lw x11, 32(x2)
    xor x10, x10, x11
    sw x10, 32(x2)
    lw x10, 12(x9)
    lw x11, 36(x2)
    xor x10, x10, x11
    sw x10, 36(x2)
    lw x10, 16(x9)
    slli x11, x4, 16
    xor x10, x10, x11
    sw x10, 40(x2)
    lw x10, 20(x9)
    slli x11, x5, 16
    xor x10, x10, x11
    srli x11, x4, 16
    xor x10, x10, x11
    sw x10, 44(x2)
    lw x10, 24(x9)
    slli x11, x6, 16
    xor x10, x10, x11
    srli x11, x5, 16
    xor x10, x10, x11
    sw x10, 48(x2)
    lw x10, 28(x9)
    slli x11, x7, 16
    xor x10, x10, x11
    srli x11, x6, 16
    xor x10, x10, x11
    sw x10, 52(x2)
    lw x10, 32(x9)
    slli x11, x12, 16
    xor x10, x10, x11
    srli x11, x7, 16
    xor x10, x10, x11
    sw x10, 56(x2)
    lw x10, 36(x9)
    srli x11, x12, 16
    xor x10, x10, x11
    sw x10, 60(x2)
    .option norvc
    beq x0, x0, .Lround
.Linit:
    sw x0, 4(x0)
    sw x0, 12(x0)
    sw x0, 832(x0)
    srli x5, x31, 30            # the core's number
    li x6, 256
    sll x6, x6, x5
    sw x6, 8(x0)
.Lnext:
    lw x5, 4(x0)
    lw x6, 8(x0)
    li x7, 16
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
    sw x6, 4(x0)
    slli x5, x5, 7
    srli x5, x5, 7
    li x7, 456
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
    sw x4, 12(x0)
    slli x4, x5, 3
    srli x4, x4, 31
    sw x4, 832(x0)
    slli x5, x5, 11
    srli x5, x5, 11
    li x7, 656
    beq x0, x0, 3b
6:
    lw x8, 12(x0)
    li x3, 656
    sw x8, 828(x0)
    sw x3, 824(x0)
    li x3, 0                    # the first step
    beq x0, x0, .Lcopy
    .option pop
