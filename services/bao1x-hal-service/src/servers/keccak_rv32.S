# Keccak-f[1600] rounds for RV32I, written by tiffin-apps libs/tiffin-leansphincs/asm/gen.py.
#
# tiffin_keccak_rv32(a0: state, a1: buffer, a2: first round constant, a3: end of the round constants)
# state and buffer are 25 lanes, six of them complemented (1 2 8 12 17 20). Every round reads one and
# writes the other: an even number of rounds ends in state, an odd one in buffer.
    .section .text.tiffin_keccak_rv32, "ax", @progbits
    .globl tiffin_keccak_rv32
    .type tiffin_keccak_rv32, @function
    .p2align 5
tiffin_keccak_rv32:
    addi sp, sp, -64
    sw ra, 0(sp)
    sw s0, 4(sp)
    sw s1, 8(sp)
    sw s2, 12(sp)
    sw s3, 16(sp)
    sw s4, 20(sp)
    sw s5, 24(sp)
    sw s6, 28(sp)
    sw s7, 32(sp)
    sw s8, 36(sp)
    sw s9, 40(sp)
    sw s10, 44(sp)
    sw s11, 48(sp)
    sw a2, 52(sp)
    sw a3, 56(sp)
1:
    lw a2, 0(a0)
    lw t3, 40(a0)
    lw t4, 80(a0)
    lw t5, 120(a0)
    lw t6, 160(a0)
    xor a2, a2, t3
    xor a2, a2, t4
    xor a2, a2, t5
    xor a2, a2, t6
    lw a4, 8(a0)
    lw t3, 48(a0)
    lw t4, 88(a0)
    lw t5, 128(a0)
    lw t6, 168(a0)
    xor a4, a4, t3
    xor a4, a4, t4
    xor a4, a4, t5
    xor a4, a4, t6
    lw a6, 16(a0)
    lw t3, 56(a0)
    lw t4, 96(a0)
    lw t5, 136(a0)
    lw t6, 176(a0)
    xor a6, a6, t3
    xor a6, a6, t4
    xor a6, a6, t5
    xor a6, a6, t6
    lw s10, 24(a0)
    lw t3, 64(a0)
    lw t4, 104(a0)
    lw t5, 144(a0)
    lw t6, 184(a0)
    xor s10, s10, t3
    xor s10, s10, t4
    xor s10, s10, t5
    xor s10, s10, t6
    lw t0, 32(a0)
    lw t3, 72(a0)
    lw t4, 112(a0)
    lw t5, 152(a0)
    lw t6, 192(a0)
    xor t0, t0, t3
    xor t0, t0, t4
    xor t0, t0, t5
    xor t0, t0, t6
    lw a3, 4(a0)
    lw t3, 44(a0)
    lw t4, 84(a0)
    lw t5, 124(a0)
    lw t6, 164(a0)
    xor a3, a3, t3
    xor a3, a3, t4
    xor a3, a3, t5
    xor a3, a3, t6
    lw a5, 12(a0)
    lw t3, 52(a0)
    lw t4, 92(a0)
    lw t5, 132(a0)
    lw t6, 172(a0)
    xor a5, a5, t3
    xor a5, a5, t4
    xor a5, a5, t5
    xor a5, a5, t6
    lw a7, 20(a0)
    lw t3, 60(a0)
    lw t4, 100(a0)
    lw t5, 140(a0)
    lw t6, 180(a0)
    xor a7, a7, t3
    xor a7, a7, t4
    xor a7, a7, t5
    xor a7, a7, t6
    lw s11, 28(a0)
    lw t3, 68(a0)
    lw t4, 108(a0)
    lw t5, 148(a0)
    lw t6, 188(a0)
    xor s11, s11, t3
    xor s11, s11, t4
    xor s11, s11, t5
    xor s11, s11, t6
    lw t1, 36(a0)
    lw t3, 76(a0)
    lw t4, 116(a0)
    lw t5, 156(a0)
    lw t6, 196(a0)
    xor t1, t1, t3
    xor t1, t1, t4
    xor t1, t1, t5
    xor t1, t1, t6
    slli s0, a4, 1
    slli s1, a5, 1
    srli t2, a5, 31
    srli t3, a4, 31
    xor s0, s0, t0
    xor s1, s1, t1
    xor s0, s0, t2
    xor s1, s1, t3
    slli s2, a6, 1
    slli s3, a7, 1
    srli t2, a7, 31
    srli t3, a6, 31
    xor s2, s2, a2
    xor s3, s3, a3
    xor s2, s2, t2
    xor s3, s3, t3
    slli s4, s10, 1
    slli s5, s11, 1
    srli t2, s11, 31
    srli t3, s10, 31
    xor s4, s4, a4
    xor s5, s5, a5
    xor s4, s4, t2
    xor s5, s5, t3
    slli s6, t0, 1
    slli s7, t1, 1
    srli t2, t1, 31
    srli t3, t0, 31
    xor s6, s6, a6
    xor s7, s7, a7
    xor s6, s6, t2
    xor s7, s7, t3
    slli s8, a2, 1
    slli s9, a3, 1
    srli t2, a3, 31
    srli t3, a2, 31
    xor s8, s8, s10
    xor s9, s9, s11
    xor s8, s8, t2
    xor s9, s9, t3
    lw a2, 0(a0)
    lw a3, 4(a0)
    lw a4, 48(a0)
    lw a5, 52(a0)
    lw a6, 96(a0)
    lw a7, 100(a0)
    lw s10, 144(a0)
    lw s11, 148(a0)
    lw t0, 192(a0)
    lw t1, 196(a0)
    xor a2, a2, s0
    xor a3, a3, s1
    xor a4, a4, s2
    xor a5, a5, s3
    xor a6, a6, s4
    xor a7, a7, s5
    xor s10, s10, s6
    xor s11, s11, s7
    xor t0, t0, s8
    xor t1, t1, s9
    srli t2, a4, 20
    srli t3, a5, 20
    slli a5, a5, 12
    slli a4, a4, 12
    srli t4, a6, 21
    srli t5, a7, 21
    slli a7, a7, 11
    slli a6, a6, 11
    or a5, a5, t2
    or a4, a4, t3
    or a7, a7, t4
    or a6, a6, t5
    srli t2, s11, 11
    srli t3, s10, 11
    slli s10, s10, 21
    slli s11, s11, 21
    srli t4, t1, 18
    srli t5, t0, 18
    slli t0, t0, 14
    slli t1, t1, 14
    or s10, s10, t2
    or s11, s11, t3
    or t0, t0, t4
    or t1, t1, t5
    xori ra, a7, -1
    or t2, a5, a7
    xor t2, t2, a2
    or t3, ra, s10
    xor t3, t3, a5
    and t4, s10, t0
    xor t4, t4, a7
    or t5, t0, a2
    xor t5, t5, s10
    and t6, a2, a5
    xor t6, t6, t0
    lw ra, 52(sp)
    sw t3, 8(a1)
    sw t4, 16(a1)
    sw t5, 24(a1)
    sw t6, 32(a1)
    lw ra, 0(ra)
    xor t2, t2, ra
    sw t2, 0(a1)
    xori ra, a6, -1
    or t2, a4, a6
    xor t2, t2, a3
    or t3, ra, s11
    xor t3, t3, a4
    and t4, s11, t1
    xor t4, t4, a6
    or t5, t1, a3
    xor t5, t5, s11
    and t6, a3, a4
    xor t6, t6, t1
    lw ra, 52(sp)
    sw t3, 12(a1)
    sw t4, 20(a1)
    sw t5, 28(a1)
    sw t6, 36(a1)
    lw ra, 4(ra)
    xor t2, t2, ra
    sw t2, 4(a1)
    lw a2, 24(a0)
    lw a3, 28(a0)
    lw a4, 72(a0)
    lw a5, 76(a0)
    lw a6, 80(a0)
    lw a7, 84(a0)
    lw s10, 128(a0)
    lw s11, 132(a0)
    lw t0, 176(a0)
    lw t1, 180(a0)
    xor a2, a2, s6
    xor a3, a3, s7
    xor a4, a4, s8
    xor a5, a5, s9
    xor a6, a6, s0
    xor a7, a7, s1
    xor s10, s10, s2
    xor s11, s11, s3
    xor t0, t0, s4
    xor t1, t1, s5
    srli t2, a3, 4
    srli t3, a2, 4
    slli a2, a2, 28
    slli a3, a3, 28
    srli t4, a5, 12
    srli t5, a4, 12
    slli a4, a4, 20
    slli a5, a5, 20
    or a2, a2, t2
    or a3, a3, t3
    or a4, a4, t4
    or a5, a5, t5
    srli t2, a7, 29
    srli t3, a6, 29
    slli a6, a6, 3
    slli a7, a7, 3
    srli t4, s10, 19
    srli t5, s11, 19
    slli s11, s11, 13
    slli s10, s10, 13
    or a6, a6, t2
    or a7, a7, t3
    or s11, s11, t4
    or s10, s10, t5
    srli t2, t0, 3
    srli t3, t1, 3
    slli t1, t1, 29
    slli t0, t0, 29
    or t1, t1, t2
    or t0, t0, t3
    xori ra, t1, -1
    or t2, a4, a6
    xor t2, t2, a2
    and t3, a6, s11
    xor t3, t3, a4
    or t4, s11, ra
    xor t4, t4, a6
    or t5, t1, a2
    xor t5, t5, s11
    and t6, a2, a4
    xor t6, t6, t1
    sw t2, 40(a1)
    sw t3, 48(a1)
    sw t4, 56(a1)
    sw t5, 64(a1)
    sw t6, 72(a1)
    xori ra, t0, -1
    or t2, a5, a7
    xor t2, t2, a3
    and t3, a7, s10
    xor t3, t3, a5
    or t4, s10, ra
    xor t4, t4, a7
    or t5, t0, a3
    xor t5, t5, s10
    and t6, a3, a5
    xor t6, t6, t0
    sw t2, 44(a1)
    sw t3, 52(a1)
    sw t4, 60(a1)
    sw t5, 68(a1)
    sw t6, 76(a1)
    lw a2, 8(a0)
    lw a3, 12(a0)
    lw a4, 56(a0)
    lw a5, 60(a0)
    lw a6, 104(a0)
    lw a7, 108(a0)
    lw s10, 152(a0)
    lw s11, 156(a0)
    lw t0, 160(a0)
    lw t1, 164(a0)
    xor a2, a2, s2
    xor a3, a3, s3
    xor a4, a4, s4
    xor a5, a5, s5
    xor a6, a6, s6
    xor a7, a7, s7
    xor s10, s10, s8
    xor s11, s11, s9
    xor t0, t0, s0
    xor t1, t1, s1
    srli t2, a3, 31
    srli t3, a2, 31
    slli a2, a2, 1
    slli a3, a3, 1
    srli t4, a5, 26
    srli t5, a4, 26
    slli a4, a4, 6
    slli a5, a5, 6
    or a2, a2, t2
    or a3, a3, t3
    or a4, a4, t4
    or a5, a5, t5
    srli t2, a7, 7
    srli t3, a6, 7
    slli a6, a6, 25
    slli a7, a7, 25
    srli t4, s11, 24
    srli t5, s10, 24
    slli s10, s10, 8
    slli s11, s11, 8
    or a6, a6, t2
    or a7, a7, t3
    or s10, s10, t4
    or s11, s11, t5
    srli t2, t1, 14
    srli t3, t0, 14
    slli t0, t0, 18
    slli t1, t1, 18
    or t0, t0, t2
    or t1, t1, t3
    xori ra, s10, -1
    or t2, a4, a6
    xor t2, t2, a2
    and t3, a6, s10
    xor t3, t3, a4
    and t4, ra, t0
    xor t4, t4, a6
    or t5, t0, a2
    xor t5, t5, ra
    and t6, a2, a4
    xor t6, t6, t0
    sw t2, 80(a1)
    sw t3, 88(a1)
    sw t4, 96(a1)
    sw t5, 104(a1)
    sw t6, 112(a1)
    xori ra, s11, -1
    or t2, a5, a7
    xor t2, t2, a3
    and t3, a7, s11
    xor t3, t3, a5
    and t4, ra, t1
    xor t4, t4, a7
    or t5, t1, a3
    xor t5, t5, ra
    and t6, a3, a5
    xor t6, t6, t1
    sw t2, 84(a1)
    sw t3, 92(a1)
    sw t4, 100(a1)
    sw t5, 108(a1)
    sw t6, 116(a1)
    lw a2, 32(a0)
    lw a3, 36(a0)
    lw a4, 40(a0)
    lw a5, 44(a0)
    lw a6, 88(a0)
    lw a7, 92(a0)
    lw s10, 136(a0)
    lw s11, 140(a0)
    lw t0, 184(a0)
    lw t1, 188(a0)
    xor a2, a2, s8
    xor a3, a3, s9
    xor a4, a4, s0
    xor a5, a5, s1
    xor a6, a6, s2
    xor a7, a7, s3
    xor s10, s10, s4
    xor s11, s11, s5
    xor t0, t0, s6
    xor t1, t1, s7
    srli t2, a3, 5
    srli t3, a2, 5
    slli a2, a2, 27
    slli a3, a3, 27
    srli t4, a4, 28
    srli t5, a5, 28
    slli a5, a5, 4
    slli a4, a4, 4
    or a2, a2, t2
    or a3, a3, t3
    or a5, a5, t4
    or a4, a4, t5
    srli t2, a7, 22
    srli t3, a6, 22
    slli a6, a6, 10
    slli a7, a7, 10
    srli t4, s11, 17
    srli t5, s10, 17
    slli s10, s10, 15
    slli s11, s11, 15
    or a6, a6, t2
    or a7, a7, t3
    or s10, s10, t4
    or s11, s11, t5
    srli t2, t0, 8
    srli t3, t1, 8
    slli t1, t1, 24
    slli t0, t0, 24
    or t1, t1, t2
    or t0, t0, t3
    xori ra, s10, -1
    and t2, a5, a6
    xor t2, t2, a2
    or t3, a6, s10
    xor t3, t3, a5
    or t4, ra, t1
    xor t4, t4, a6
    and t5, t1, a2
    xor t5, t5, ra
    or t6, a2, a5
    xor t6, t6, t1
    sw t2, 120(a1)
    sw t3, 128(a1)
    sw t4, 136(a1)
    sw t5, 144(a1)
    sw t6, 152(a1)
    xori ra, s11, -1
    and t2, a4, a7
    xor t2, t2, a3
    or t3, a7, s11
    xor t3, t3, a4
    or t4, ra, t0
    xor t4, t4, a7
    and t5, t0, a3
    xor t5, t5, ra
    or t6, a3, a4
    xor t6, t6, t0
    sw t2, 124(a1)
    sw t3, 132(a1)
    sw t4, 140(a1)
    sw t5, 148(a1)
    sw t6, 156(a1)
    lw a2, 16(a0)
    lw a3, 20(a0)
    lw a4, 64(a0)
    lw a5, 68(a0)
    lw a6, 112(a0)
    lw a7, 116(a0)
    lw s10, 120(a0)
    lw s11, 124(a0)
    lw t0, 168(a0)
    lw t1, 172(a0)
    xor a2, a2, s4
    xor a3, a3, s5
    xor a4, a4, s6
    xor a5, a5, s7
    xor a6, a6, s8
    xor a7, a7, s9
    xor s10, s10, s0
    xor s11, s11, s1
    xor t0, t0, s2
    xor t1, t1, s3
    srli t2, a2, 2
    srli t3, a3, 2
    slli a3, a3, 30
    slli a2, a2, 30
    srli t4, a4, 9
    srli t5, a5, 9
    slli a5, a5, 23
    slli a4, a4, 23
    or a3, a3, t2
    or a2, a2, t3
    or a5, a5, t4
    or a4, a4, t5
    srli t2, a6, 25
    srli t3, a7, 25
    slli a7, a7, 7
    slli a6, a6, 7
    srli t4, s10, 23
    srli t5, s11, 23
    slli s11, s11, 9
    slli s10, s10, 9
    or a7, a7, t2
    or a6, a6, t3
    or s11, s11, t4
    or s10, s10, t5
    srli t2, t1, 30
    srli t3, t0, 30
    slli t0, t0, 2
    slli t1, t1, 2
    or t0, t0, t2
    or t1, t1, t3
    xori ra, a5, -1
    and t2, ra, a7
    xor t2, t2, a3
    or t3, a7, s11
    xor t3, t3, ra
    and t4, s11, t0
    xor t4, t4, a7
    or t5, t0, a3
    xor t5, t5, s11
    and t6, a3, a5
    xor t6, t6, t0
    sw t2, 160(a1)
    sw t3, 168(a1)
    sw t4, 176(a1)
    sw t5, 184(a1)
    sw t6, 192(a1)
    xori ra, a4, -1
    and t2, ra, a6
    xor t2, t2, a2
    or t3, a6, s10
    xor t3, t3, ra
    and t4, s10, t1
    xor t4, t4, a6
    or t5, t1, a2
    xor t5, t5, s10
    and t6, a2, a4
    xor t6, t6, t1
    sw t2, 164(a1)
    sw t3, 172(a1)
    sw t4, 180(a1)
    sw t5, 188(a1)
    sw t6, 196(a1)
    lw t2, 52(sp)
    lw t3, 56(sp)
    mv t4, a0
    mv a0, a1
    addi t2, t2, 8
    mv a1, t4
    sw t2, 52(sp)
    bne t2, t3, 1b
    lw ra, 0(sp)
    lw s0, 4(sp)
    lw s1, 8(sp)
    lw s2, 12(sp)
    lw s3, 16(sp)
    lw s4, 20(sp)
    lw s5, 24(sp)
    lw s6, 28(sp)
    lw s7, 32(sp)
    lw s8, 36(sp)
    lw s9, 40(sp)
    lw s10, 44(sp)
    lw s11, 48(sp)
    addi sp, sp, 64
    ret 
    .size tiffin_keccak_rv32, . - tiffin_keccak_rv32
