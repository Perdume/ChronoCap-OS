//! RISC-V S-mode / U-mode trap boundary and entry assembly.
//!
//! Provides a single safe function `run_user(&mut TrapFrame, satp)` that enters U-mode
//! via `sret` and returns cleanly to Safe Rust on any U-mode trap (ecall, timer, page fault).

use core::arch::global_asm;
use crate::mmu::{kernel_satp, sfence_vma};

/// Saved U-mode register context. Layout must match offsets in global_asm! below.
#[repr(C)]
#[derive(Clone)]
pub struct TrapFrame {
    pub regs: [u64; 32],   // offset 0..256  (regs[0] unused, regs[1]=ra, regs[2]=sp, ...)
    pub sepc: u64,         // offset 256
    pub sstatus: u64,      // offset 264
    pub scause: u64,       // offset 272
    pub stval: u64,        // offset 280
    pub kernel_sp: u64,    // offset 288
    pub kernel_satp: u64,  // offset 296
    pub user_satp: u64,    // offset 304
}

impl TrapFrame {
    pub fn new(entry_pc: u64, user_sp: u64) -> Self {
        let mut tf = Self {
            regs: [0; 32],
            sepc: entry_pc,
            // SPP = 0 (User), SPIE = 1 (enable interrupts on sret)
            sstatus: 1 << 5,
            scause: 0,
            stval: 0,
            kernel_sp: 0,
            kernel_satp: 0,
            user_satp: 0,
        };
        tf.regs[2] = user_sp;
        tf
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TrapReason {
    Syscall,
    TimerInterrupt,
    PageFault { cause: u64, addr: u64, pc: u64 },
    IllegalInstruction { inst: u64, pc: u64 },
    Other { cause: u64, tval: u64, pc: u64 },
}

global_asm!(
    r#"
.section .text.entry
.globl _start
_start:
    la sp, __boot_stack_top
    # Zero .bss
    la t0, __bss_start
    la t1, __bss_end
1:
    bgeu t0, t1, 2f
    sd zero, 0(t0)
    addi t0, t0, 8
    j 1b
2:
    # Set default S-mode trap vector
    la t0, __kernel_trap_panic
    csrw stvec, t0
    call chronocap_tcb_boot
3:
    wfi
    j 3b

.section .text
.align 4
.globl __enter_user_asm
# a0 = *mut TrapFrame
__enter_user_asm:
    # Save kernel callee-saved registers onto kernel stack (14 * 8 = 112 bytes)
    addi sp, sp, -112
    sd ra,   0(sp)
    sd s0,   8(sp)
    sd s1,  16(sp)
    sd s2,  24(sp)
    sd s3,  32(sp)
    sd s4,  40(sp)
    sd s5,  48(sp)
    sd s6,  56(sp)
    sd s7,  64(sp)
    sd s8,  72(sp)
    sd s9,  80(sp)
    sd s10, 88(sp)
    sd s11, 96(sp)
    sd a0, 104(sp)

    # Save kernel sp inside TrapFrame
    sd sp, 288(a0)

    # Install U-mode trap handler in stvec and TrapFrame ptr in sscratch
    la t0, __user_trap_return
    csrw stvec, t0
    csrw sscratch, a0

    # Enable supervisor timer interrupts (SIE.STIE = bit 5)
    li t0, 32
    csrw sie, t0

    # Load user sepc, sstatus, satp
    ld t0, 256(a0)
    csrw sepc, t0
    ld t0, 264(a0)
    csrw sstatus, t0
    ld t0, 304(a0)
    csrw satp, t0
    sfence.vma zero, zero

    # Restore all user GPRs (a0 last)
    mv t6, a0
    ld x1,    8(t6)
    ld x2,   16(t6)
    ld x3,   24(t6)
    ld x4,   32(t6)
    ld x5,   40(t6)
    ld x6,   48(t6)
    ld x7,   56(t6)
    ld x8,   64(t6)
    ld x9,   72(t6)
    ld x10,  80(t6)
    ld x11,  88(t6)
    ld x12,  96(t6)
    ld x13, 104(t6)
    ld x14, 112(t6)
    ld x15, 120(t6)
    ld x16, 128(t6)
    ld x17, 136(t6)
    ld x18, 144(t6)
    ld x19, 152(t6)
    ld x20, 160(t6)
    ld x21, 168(t6)
    ld x22, 176(t6)
    ld x23, 184(t6)
    ld x24, 192(t6)
    ld x25, 200(t6)
    ld x26, 208(t6)
    ld x27, 216(t6)
    ld x28, 224(t6)
    ld x29, 232(t6)
    ld x30, 240(t6)
    ld x31, 248(t6)
    sret

.align 4
.globl __user_trap_return
__user_trap_return:
    # Swap t6 with sscratch (which holds *mut TrapFrame)
    csrrw t6, sscratch, t6

    # Save user x1..x30
    sd x1,    8(t6)
    sd x2,   16(t6)
    sd x3,   24(t6)
    sd x4,   32(t6)
    sd x5,   40(t6)
    sd x6,   48(t6)
    sd x7,   56(t6)
    sd x8,   64(t6)
    sd x9,   72(t6)
    sd x10,  80(t6)
    sd x11,  88(t6)
    sd x12,  96(t6)
    sd x13, 104(t6)
    sd x14, 112(t6)
    sd x15, 120(t6)
    sd x16, 128(t6)
    sd x17, 136(t6)
    sd x18, 144(t6)
    sd x19, 152(t6)
    sd x20, 160(t6)
    sd x21, 168(t6)
    sd x22, 176(t6)
    sd x23, 184(t6)
    sd x24, 192(t6)
    sd x25, 200(t6)
    sd x26, 208(t6)
    sd x27, 216(t6)
    sd x28, 224(t6)
    sd x29, 232(t6)
    sd x30, 240(t6)

    # Save original user t6 (currently in sscratch)
    csrr t0, sscratch
    sd t0, 248(t6)

    # Save trap CSRs
    csrr t0, sepc
    sd t0, 256(t6)
    csrr t0, sstatus
    sd t0, 264(t6)
    csrr t0, scause
    sd t0, 272(t6)
    csrr t0, stval
    sd t0, 280(t6)

    # Switch back to kernel satp and kernel trap vector
    ld t0, 296(t6)
    csrw satp, t0
    sfence.vma zero, zero
    la t0, __kernel_trap_panic
    csrw stvec, t0

    # Restore kernel stack and callee-saved registers
    ld sp, 288(t6)
    ld ra,   0(sp)
    ld s0,   8(sp)
    ld s1,  16(sp)
    ld s2,  24(sp)
    ld s3,  32(sp)
    ld s4,  40(sp)
    ld s5,  48(sp)
    ld s6,  56(sp)
    ld s7,  64(sp)
    ld s8,  72(sp)
    ld s9,  80(sp)
    ld s10, 88(sp)
    ld s11, 96(sp)
    addi sp, sp, 112
    ret

.align 4
.globl __kernel_trap_panic
__kernel_trap_panic:
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    call chronocap_tcb_kernel_trap
1:
    wfi
    j 1b
"#
);

extern "C" {
    fn __enter_user_asm(tf: *mut TrapFrame);
}

/// Run a U-mode process until it traps (syscall, timer interrupt, or hardware fault).
pub fn run_user(tf: &mut TrapFrame, user_satp: u64) -> TrapReason {
    tf.kernel_satp = kernel_satp();
    tf.user_satp = user_satp;
    // Enforce SPP = 0 (User) and SPIE = 1
    tf.sstatus = (tf.sstatus & !(1 << 8)) | (1 << 5);

    unsafe {
        __enter_user_asm(tf as *mut TrapFrame);
    }
    sfence_vma();

    match tf.scause {
        8 => {
            // Advance sepc past 4-byte `ecall` instruction
            tf.sepc = tf.sepc.wrapping_add(4);
            TrapReason::Syscall
        }
        0x8000_0000_0000_0005 => TrapReason::TimerInterrupt,
        12 | 13 | 15 => TrapReason::PageFault {
            cause: tf.scause,
            addr: tf.stval,
            pc: tf.sepc,
        },
        2 => TrapReason::IllegalInstruction {
            inst: tf.stval,
            pc: tf.sepc,
        },
        _ => TrapReason::Other {
            cause: tf.scause,
            tval: tf.stval,
            pc: tf.sepc,
        },
    }
}
