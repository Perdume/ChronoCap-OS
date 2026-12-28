//! RV64IMAC + Zicsr + Privileged (S-mode / U-mode) CPU core.
//!
//! 100% deterministic: time advances strictly by executed instructions (`mtime`),
//! never by wall-clock host time.

use crate::memory::CowRam;
use crate::mmu::{AccessType, PrivMode, Sv39Mmu};
use crate::rvc::expand_rvc;
use crate::sha256::Sha256;

pub const SSTATUS_SIE: u64 = 1 << 1;
pub const SSTATUS_SPIE: u64 = 1 << 5;
pub const SSTATUS_SPP: u64 = 1 << 8;
pub const SSTATUS_SUM: u64 = 1 << 18;
pub const SSTATUS_MXR: u64 = 1 << 19;
pub const SSTATUS_MASK: u64 = SSTATUS_SIE | SSTATUS_SPIE | SSTATUS_SPP | SSTATUS_SUM | SSTATUS_MXR;

pub const SIE_STIE: u64 = 1 << 5;
pub const SCAUSE_SUPERVISOR_TIMER: u64 = (1u64 << 63) | 5;

#[derive(Clone)]
pub struct CpuState {
    pub regs: [u64; 32],
    pub pc: u64,
    pub priv_mode: PrivMode,

    // Supervisor CSRs
    pub sstatus: u64,
    pub sie: u64,
    pub stvec: u64,
    pub scounteren: u64,
    pub sscratch: u64,
    pub sepc: u64,
    pub scause: u64,
    pub stval: u64,
    pub satp: u64,

    // LR/SC atomic reservation
    pub reservation: Option<u64>,
}

impl CpuState {
    pub fn new(entry_pc: u64) -> Self {
        Self {
            regs: [0; 32],
            pc: entry_pc,
            priv_mode: PrivMode::Supervisor,
            sstatus: 0,
            sie: 0,
            stvec: 0,
            scounteren: 0,
            sscratch: 0,
            sepc: 0,
            scause: 0,
            stval: 0,
            satp: 0,
            reservation: None,
        }
    }

    pub fn hash_into(&self, hasher: &mut Sha256) {
        for &r in &self.regs {
            hasher.update_u64(r);
        }
        hasher.update_u64(self.pc);
        hasher.update_u64(self.priv_mode as u64);
        hasher.update_u64(self.sstatus);
        hasher.update_u64(self.sie);
        hasher.update_u64(self.stvec);
        hasher.update_u64(self.sscratch);
        hasher.update_u64(self.sepc);
        hasher.update_u64(self.scause);
        hasher.update_u64(self.stval);
        hasher.update_u64(self.satp);
    }

    pub fn raise_trap(&mut self, cause: u64, tval: u64, trap_pc: u64) {
        self.sepc = trap_pc;
        self.scause = cause;
        self.stval = tval;
        let prev_sie = (self.sstatus & SSTATUS_SIE) != 0;
        if prev_sie {
            self.sstatus |= SSTATUS_SPIE;
        } else {
            self.sstatus &= !SSTATUS_SPIE;
        }
        self.sstatus &= !SSTATUS_SIE;
        if self.priv_mode == PrivMode::Supervisor {
            self.sstatus |= SSTATUS_SPP;
        } else {
            self.sstatus &= !SSTATUS_SPP;
        }
        self.priv_mode = PrivMode::Supervisor;
        self.reservation = None;

        let base = self.stvec & !0b11;
        let mode = self.stvec & 0b11;
        if mode == 1 && (cause & (1u64 << 63)) != 0 {
            let code = cause & !(1u64 << 63);
            self.pc = base.wrapping_add(code.wrapping_mul(4));
        } else {
            self.pc = base;
        }
    }
}

/// Callback interface for MMIO devices attached to the physical bus.
pub trait MmioBus {
    fn is_mmio(&self, pa: u64) -> bool;
    fn read(&mut self, pa: u64, size: u8) -> u64;
    /// Write to MMIO. Returns `true` if a timeline rewind already restored CPU/RAM/PC.
    fn write(&mut self, pa: u64, size: u8, val: u64, next_pc: u64) -> MmioWriteEffect;
    fn mtime(&self) -> u64;
    fn timer_pending(&self) -> bool;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MmioWriteEffect {
    Normal,
    Rewound,
    PowerOff,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecResult {
    Continue,
    Wfi,
    PowerOff,
    Rewound,
}

#[inline]
fn sext(val: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    (((val << shift) as i64) >> shift) as u64
}

pub fn step_cpu<B: MmioBus>(
    cpu: &mut CpuState,
    ram: &mut CowRam,
    mmu: &mut Sv39Mmu,
    bus: &mut B,
) -> ExecResult {
    // 1. Check deterministic supervisor timer interrupt
    if bus.timer_pending() && (cpu.sie & SIE_STIE) != 0 {
        let can_take = cpu.priv_mode == PrivMode::User || (cpu.sstatus & SSTATUS_SIE) != 0;
        if can_take {
            let pc = cpu.pc;
            cpu.raise_trap(SCAUSE_SUPERVISOR_TIMER, 0, pc);
            return ExecResult::Continue;
        }
    }

    let inst_pc = cpu.pc;

    // 2. Fetch instruction (handling 16-bit RVC and page-crossing 32-bit instructions)
    let lo16 = match fetch_u16(cpu, ram, mmu, inst_pc) {
        Ok(v) => v,
        Err(cause) => {
            cpu.raise_trap(cause, inst_pc, inst_pc);
            return ExecResult::Continue;
        }
    };

    let (inst, inst_len): (u32, u64) = if (lo16 & 0b11) != 0b11 {
        match expand_rvc(lo16) {
            Some(expanded) => (expanded, 2),
            None => {
                cpu.raise_trap(2, lo16 as u64, inst_pc); // Illegal instruction
                return ExecResult::Continue;
            }
        }
    } else {
        let hi16 = match fetch_u16(cpu, ram, mmu, inst_pc.wrapping_add(2)) {
            Ok(v) => v,
            Err(cause) => {
                cpu.raise_trap(cause, inst_pc.wrapping_add(2), inst_pc);
                return ExecResult::Continue;
            }
        };
        (((hi16 as u32) << 16) | (lo16 as u32), 4)
    };

    let next_pc = inst_pc.wrapping_add(inst_len);
    let opcode = inst & 0x7f;
    let rd = ((inst >> 7) & 0x1f) as usize;
    let funct3 = (inst >> 12) & 0x7;
    let rs1 = ((inst >> 15) & 0x1f) as usize;
    let rs2 = ((inst >> 20) & 0x1f) as usize;
    let funct7 = (inst >> 25) & 0x7f;

    let mut set_pc = next_pc;

    match opcode {
        // LUI
        0x37 => {
            let imm = ((inst & 0xffff_f000) as i32) as i64 as u64;
            write_reg(cpu, rd, imm);
        }
        // AUIPC
        0x17 => {
            let imm = ((inst & 0xffff_f000) as i32) as i64 as u64;
            write_reg(cpu, rd, inst_pc.wrapping_add(imm));
        }
        // JAL
        0x6f => {
            let imm = (((inst >> 31) & 1) << 20)
                | (((inst >> 12) & 0xff) << 12)
                | (((inst >> 20) & 1) << 11)
                | (((inst >> 21) & 0x3ff) << 1);
            let off = sext(imm as u64, 21);
            write_reg(cpu, rd, next_pc);
            set_pc = inst_pc.wrapping_add(off);
        }
        // JALR
        0x67 => {
            if funct3 != 0 {
                cpu.raise_trap(2, inst as u64, inst_pc);
                return ExecResult::Continue;
            }
            let imm = sext(((inst >> 20) & 0xfff) as u64, 12);
            let target = cpu.regs[rs1].wrapping_add(imm) & !1;
            write_reg(cpu, rd, next_pc);
            set_pc = target;
        }
        // BRANCH
        0x63 => {
            let imm = (((inst >> 31) & 1) << 12)
                | (((inst >> 7) & 1) << 11)
                | (((inst >> 25) & 0x3f) << 5)
                | (((inst >> 8) & 0xf) << 1);
            let off = sext(imm as u64, 13);
            let a = cpu.regs[rs1];
            let b = cpu.regs[rs2];
            let take = match funct3 {
                0b000 => a == b,
                0b001 => a != b,
                0b100 => (a as i64) < (b as i64),
                0b101 => (a as i64) >= (b as i64),
                0b110 => a < b,
                0b111 => a >= b,
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            if take {
                set_pc = inst_pc.wrapping_add(off);
            }
        }
        // LOAD
        0x03 => {
            let imm = sext(((inst >> 20) & 0xfff) as u64, 12);
            let va = cpu.regs[rs1].wrapping_add(imm);
            let (size, signed) = match funct3 {
                0b000 => (1, true),
                0b001 => (2, true),
                0b010 => (4, true),
                0b011 => (8, false),
                0b100 => (1, false),
                0b101 => (2, false),
                0b110 => (4, false),
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            match load_mem(cpu, ram, mmu, bus, va, size) {
                Ok(raw) => {
                    let val = if signed {
                        match size {
                            1 => (raw as i8) as i64 as u64,
                            2 => (raw as i16) as i64 as u64,
                            4 => (raw as i32) as i64 as u64,
                            _ => raw,
                        }
                    } else {
                        raw
                    };
                    write_reg(cpu, rd, val);
                }
                Err((cause, bad_va)) => {
                    cpu.raise_trap(cause, bad_va, inst_pc);
                    return ExecResult::Continue;
                }
            }
        }
        // STORE
        0x23 => {
            let imm = (((inst >> 25) & 0x7f) << 5) | ((inst >> 7) & 0x1f);
            let va = cpu.regs[rs1].wrapping_add(sext(imm as u64, 12));
            let size = match funct3 {
                0b000 => 1,
                0b001 => 2,
                0b010 => 4,
                0b011 => 8,
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            let val = cpu.regs[rs2];
            match store_mem(cpu, ram, mmu, bus, va, size, val, next_pc) {
                Ok(MmioWriteEffect::Normal) => {}
                Ok(MmioWriteEffect::Rewound) => return ExecResult::Rewound,
                Ok(MmioWriteEffect::PowerOff) => {
                    cpu.pc = next_pc;
                    return ExecResult::PowerOff;
                }
                Err((cause, bad_va)) => {
                    cpu.raise_trap(cause, bad_va, inst_pc);
                    return ExecResult::Continue;
                }
            }
        }
        // OP-IMM (64-bit)
        0x13 => {
            let imm = sext(((inst >> 20) & 0xfff) as u64, 12);
            let shamt = ((inst >> 20) & 0x3f) as u32;
            let a = cpu.regs[rs1];
            let res = match funct3 {
                0b000 => a.wrapping_add(imm),
                0b010 => ((a as i64) < (imm as i64)) as u64,
                0b011 => (a < imm) as u64,
                0b100 => a ^ imm,
                0b110 => a | imm,
                0b111 => a & imm,
                0b001 => {
                    if (inst >> 26) != 0 {
                        cpu.raise_trap(2, inst as u64, inst_pc);
                        return ExecResult::Continue;
                    }
                    a << shamt
                }
                0b101 => match inst >> 26 {
                    0x00 => a >> shamt,
                    0x10 => ((a as i64) >> shamt) as u64,
                    _ => {
                        cpu.raise_trap(2, inst as u64, inst_pc);
                        return ExecResult::Continue;
                    }
                },
                _ => unreachable!(),
            };
            write_reg(cpu, rd, res);
        }
        // OP-IMM-32
        0x1b => {
            let imm = sext(((inst >> 20) & 0xfff) as u64, 12);
            let shamt = ((inst >> 20) & 0x1f) as u32;
            let a = cpu.regs[rs1] as u32;
            let res32: u32 = match funct3 {
                0b000 => a.wrapping_add(imm as u32),
                0b001 => {
                    if funct7 != 0 {
                        cpu.raise_trap(2, inst as u64, inst_pc);
                        return ExecResult::Continue;
                    }
                    a << shamt
                }
                0b101 => match funct7 {
                    0x00 => a >> shamt,
                    0x20 => ((a as i32) >> shamt) as u32,
                    _ => {
                        cpu.raise_trap(2, inst as u64, inst_pc);
                        return ExecResult::Continue;
                    }
                },
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            write_reg(cpu, rd, (res32 as i32) as i64 as u64);
        }
        // OP (64-bit I + M)
        0x33 => {
            let a = cpu.regs[rs1];
            let b = cpu.regs[rs2];
            let res = match (funct7, funct3) {
                (0x00, 0b000) => a.wrapping_add(b),
                (0x20, 0b000) => a.wrapping_sub(b),
                (0x00, 0b001) => a << ((b & 0x3f) as u32),
                (0x00, 0b010) => ((a as i64) < (b as i64)) as u64,
                (0x00, 0b011) => (a < b) as u64,
                (0x00, 0b100) => a ^ b,
                (0x00, 0b101) => a >> ((b & 0x3f) as u32),
                (0x20, 0b101) => ((a as i64) >> ((b & 0x3f) as u32)) as u64,
                (0x00, 0b110) => a | b,
                (0x00, 0b111) => a & b,
                // M extension (64-bit)
                (0x01, 0b000) => a.wrapping_mul(b),
                (0x01, 0b001) => (((a as i64 as i128).wrapping_mul(b as i64 as i128)) >> 64) as u64,
                (0x01, 0b010) => (((a as i64 as i128).wrapping_mul(b as u128 as i128)) >> 64) as u64,
                (0x01, 0b011) => (((a as u128).wrapping_mul(b as u128)) >> 64) as u64,
                (0x01, 0b100) => {
                    let ai = a as i64;
                    let bi = b as i64;
                    if bi == 0 {
                        u64::MAX
                    } else if ai == i64::MIN && bi == -1 {
                        i64::MIN as u64
                    } else {
                        ai.wrapping_div(bi) as u64
                    }
                }
                (0x01, 0b101) => {
                    if b == 0 {
                        u64::MAX
                    } else {
                        a / b
                    }
                }
                (0x01, 0b110) => {
                    let ai = a as i64;
                    let bi = b as i64;
                    if bi == 0 {
                        a
                    } else if ai == i64::MIN && bi == -1 {
                        0
                    } else {
                        ai.wrapping_rem(bi) as u64
                    }
                }
                (0x01, 0b111) => {
                    if b == 0 {
                        a
                    } else {
                        a % b
                    }
                }
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            write_reg(cpu, rd, res);
        }
        // OP-32 (32-bit I + M)
        0x3b => {
            let a = cpu.regs[rs1] as u32;
            let b = cpu.regs[rs2] as u32;
            let res32: u32 = match (funct7, funct3) {
                (0x00, 0b000) => a.wrapping_add(b),
                (0x20, 0b000) => a.wrapping_sub(b),
                (0x00, 0b001) => a << (b & 0x1f),
                (0x00, 0b101) => a >> (b & 0x1f),
                (0x20, 0b101) => ((a as i32) >> (b & 0x1f)) as u32,
                // M extension (32-bit)
                (0x01, 0b000) => a.wrapping_mul(b),
                (0x01, 0b100) => {
                    let ai = a as i32;
                    let bi = b as i32;
                    if bi == 0 {
                        u32::MAX
                    } else if ai == i32::MIN && bi == -1 {
                        i32::MIN as u32
                    } else {
                        ai.wrapping_div(bi) as u32
                    }
                }
                (0x01, 0b101) => {
                    if b == 0 {
                        u32::MAX
                    } else {
                        a / b
                    }
                }
                (0x01, 0b110) => {
                    let ai = a as i32;
                    let bi = b as i32;
                    if bi == 0 {
                        a
                    } else if ai == i32::MIN && bi == -1 {
                        0
                    } else {
                        ai.wrapping_rem(bi) as u32
                    }
                }
                (0x01, 0b111) => {
                    if b == 0 {
                        a
                    } else {
                        a % b
                    }
                }
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            write_reg(cpu, rd, (res32 as i32) as i64 as u64);
        }
        // MISC-MEM (FENCE / FENCE.I)
        0x0f => {}
        // AMO (A extension: 32-bit & 64-bit)
        0x2f => {
            let va = cpu.regs[rs1];
            let amo_op = funct7 >> 2;
            let size = match funct3 {
                0b010 => 4u8,
                0b011 => 8u8,
                _ => {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
            };
            match amo_op {
                // LR
                0x02 => {
                    match load_mem(cpu, ram, mmu, bus, va, size) {
                        Ok(raw) => {
                            let val = if size == 4 { (raw as i32) as i64 as u64 } else { raw };
                            cpu.reservation = Some(va);
                            write_reg(cpu, rd, val);
                        }
                        Err((cause, bad_va)) => {
                            cpu.raise_trap(cause, bad_va, inst_pc);
                            return ExecResult::Continue;
                        }
                    }
                }
                // SC
                0x03 => {
                    if cpu.reservation == Some(va) {
                        cpu.reservation = None;
                        match store_mem(cpu, ram, mmu, bus, va, size, cpu.regs[rs2], next_pc) {
                            Ok(_) => write_reg(cpu, rd, 0),
                            Err((cause, bad_va)) => {
                                cpu.raise_trap(cause, bad_va, inst_pc);
                                return ExecResult::Continue;
                            }
                        }
                    } else {
                        cpu.reservation = None;
                        write_reg(cpu, rd, 1);
                    }
                }
                // Atomic Read-Modify-Write
                _ => {
                    // Check store permission too via store_mem after load
                    let old_raw = match load_mem(cpu, ram, mmu, bus, va, size) {
                        Ok(v) => v,
                        Err((cause, bad_va)) => {
                            // AMO page fault reports Store/AMO page fault (15)
                            let mapped = if cause == 13 { 15 } else { cause };
                            cpu.raise_trap(mapped, bad_va, inst_pc);
                            return ExecResult::Continue;
                        }
                    };
                    let old_val = if size == 4 { (old_raw as i32) as i64 as u64 } else { old_raw };
                    let src = if size == 4 {
                        (cpu.regs[rs2] as i32) as i64 as u64
                    } else {
                        cpu.regs[rs2]
                    };
                    let new_val = match amo_op {
                        0x01 => src,                                                // AMOSWAP
                        0x00 => old_val.wrapping_add(src),                          // AMOADD
                        0x04 => old_val ^ src,                                      // AMOXOR
                        0x0c => old_val & src,                                      // AMOAND
                        0x08 => old_val | src,                                      // AMOOR
                        0x10 => ((old_val as i64).min(src as i64)) as u64,          // AMOMIN
                        0x14 => ((old_val as i64).max(src as i64)) as u64,          // AMOMAX
                        0x18 => {
                            if size == 4 {
                                (old_raw as u32).min(cpu.regs[rs2] as u32) as u64
                            } else {
                                old_raw.min(cpu.regs[rs2])
                            }
                        }
                        0x1c => {
                            if size == 4 {
                                (old_raw as u32).max(cpu.regs[rs2] as u32) as u64
                            } else {
                                old_raw.max(cpu.regs[rs2])
                            }
                        }
                        _ => {
                            cpu.raise_trap(2, inst as u64, inst_pc);
                            return ExecResult::Continue;
                        }
                    };
                    match store_mem(cpu, ram, mmu, bus, va, size, new_val, next_pc) {
                        Ok(_) => write_reg(cpu, rd, old_val),
                        Err((cause, bad_va)) => {
                            cpu.raise_trap(cause, bad_va, inst_pc);
                            return ExecResult::Continue;
                        }
                    }
                }
            }
        }
        // SYSTEM (ECALL, EBREAK, SRET, WFI, SFENCE.VMA, CSR*)
        0x73 => {
            if funct3 == 0 {
                match inst {
                    // ECALL
                    0x0000_0073 => {
                        let cause = match cpu.priv_mode {
                            PrivMode::User => 8,       // Environment call from U-mode
                            PrivMode::Supervisor => 9, // Environment call from S-mode
                        };
                        cpu.raise_trap(cause, 0, inst_pc);
                        return ExecResult::Continue;
                    }
                    // EBREAK
                    0x0010_0073 => {
                        cpu.raise_trap(3, inst_pc, inst_pc);
                        return ExecResult::Continue;
                    }
                    // SRET
                    0x1020_0073 => {
                        if cpu.priv_mode != PrivMode::Supervisor {
                            cpu.raise_trap(2, inst as u64, inst_pc);
                            return ExecResult::Continue;
                        }
                        let spp = (cpu.sstatus & SSTATUS_SPP) != 0;
                        let spie = (cpu.sstatus & SSTATUS_SPIE) != 0;
                        cpu.priv_mode = if spp { PrivMode::Supervisor } else { PrivMode::User };
                        if spie {
                            cpu.sstatus |= SSTATUS_SIE;
                        } else {
                            cpu.sstatus &= !SSTATUS_SIE;
                        }
                        cpu.sstatus |= SSTATUS_SPIE;
                        cpu.sstatus &= !SSTATUS_SPP;
                        cpu.reservation = None;
                        cpu.pc = cpu.sepc;
                        return ExecResult::Continue;
                    }
                    // WFI
                    0x1050_0073 => {
                        if cpu.priv_mode != PrivMode::Supervisor {
                            cpu.raise_trap(2, inst as u64, inst_pc);
                            return ExecResult::Continue;
                        }
                        cpu.pc = next_pc;
                        return ExecResult::Wfi;
                    }
                    _ => {
                        // SFENCE.VMA: funct7 == 0b0001001 (0x09)
                        if funct7 == 0x09 {
                            if cpu.priv_mode != PrivMode::Supervisor {
                                cpu.raise_trap(2, inst as u64, inst_pc);
                                return ExecResult::Continue;
                            }
                            mmu.flush();
                        } else {
                            cpu.raise_trap(2, inst as u64, inst_pc);
                            return ExecResult::Continue;
                        }
                    }
                }
            } else {
                // CSR instructions
                let csr = (inst >> 20) & 0xfff;
                let csr_priv = (csr >> 8) & 0b11;
                if (cpu.priv_mode as u32) < csr_priv {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }
                let is_imm = (funct3 & 0b100) != 0;
                let src_val = if is_imm { rs1 as u64 } else { cpu.regs[rs1] };
                let op = funct3 & 0b011;
                let write_csr_flag = op == 1 || rs1 != 0;
                let read_only = ((csr >> 10) & 0b11) == 0b11;
                if write_csr_flag && read_only {
                    cpu.raise_trap(2, inst as u64, inst_pc);
                    return ExecResult::Continue;
                }

                let old = match read_csr(cpu, bus, csr) {
                    Some(v) => v,
                    None => {
                        cpu.raise_trap(2, inst as u64, inst_pc);
                        return ExecResult::Continue;
                    }
                };
                if write_csr_flag {
                    let new_val = match op {
                        1 => src_val,
                        2 => old | src_val,
                        3 => old & !src_val,
                        _ => {
                            cpu.raise_trap(2, inst as u64, inst_pc);
                            return ExecResult::Continue;
                        }
                    };
                    if !write_csr(cpu, mmu, csr, new_val) {
                        cpu.raise_trap(2, inst as u64, inst_pc);
                        return ExecResult::Continue;
                    }
                }
                write_reg(cpu, rd, old);
            }
        }
        _ => {
            cpu.raise_trap(2, inst as u64, inst_pc);
            return ExecResult::Continue;
        }
    }

    cpu.pc = set_pc;
    ExecResult::Continue
}

#[inline]
fn write_reg(cpu: &mut CpuState, rd: usize, val: u64) {
    if rd != 0 {
        cpu.regs[rd] = val;
    }
}

fn read_csr<B: MmioBus>(cpu: &CpuState, bus: &B, csr: u32) -> Option<u64> {
    match csr {
        0x100 => Some(cpu.sstatus & SSTATUS_MASK),
        0x104 => Some(cpu.sie),
        0x105 => Some(cpu.stvec),
        0x106 => Some(cpu.scounteren),
        0x140 => Some(cpu.sscratch),
        0x141 => Some(cpu.sepc),
        0x142 => Some(cpu.scause),
        0x143 => Some(cpu.stval),
        0x144 => Some(if bus.timer_pending() { SIE_STIE } else { 0 }), // sip
        0x180 => Some(cpu.satp),
        // Deterministic cycle / time / instret counters (all equal to mtime!)
        0xc00 | 0xc01 | 0xc02 => Some(bus.mtime()),
        _ => None,
    }
}

fn write_csr(cpu: &mut CpuState, mmu: &mut Sv39Mmu, csr: u32, val: u64) -> bool {
    match csr {
        0x100 => {
            let old = cpu.sstatus;
            cpu.sstatus = val & SSTATUS_MASK;
            if ((old ^ cpu.sstatus) & (SSTATUS_SUM | SSTATUS_MXR)) != 0 {
                mmu.flush();
            }
            true
        }
        0x104 => {
            cpu.sie = val & SIE_STIE;
            true
        }
        0x105 => {
            cpu.stvec = val;
            true
        }
        0x106 => {
            cpu.scounteren = val;
            true
        }
        0x140 => {
            cpu.sscratch = val;
            true
        }
        0x141 => {
            cpu.sepc = val & !1;
            true
        }
        0x142 => {
            cpu.scause = val;
            true
        }
        0x143 => {
            cpu.stval = val;
            true
        }
        0x144 => true, // sip writes ignored (STIP controlled by timer)
        0x180 => {
            cpu.satp = val;
            mmu.flush();
            true
        }
        _ => false,
    }
}

#[inline]
fn fetch_u16(cpu: &CpuState, ram: &mut CowRam, mmu: &mut Sv39Mmu, va: u64) -> Result<u16, u64> {
    let pa = mmu.translate(ram, cpu.satp, cpu.sstatus, cpu.priv_mode, va, AccessType::Fetch)?;
    ram.read_u16(pa).ok_or_else(|| AccessType::Fetch.access_fault_cause())
}

fn load_mem<B: MmioBus>(
    cpu: &CpuState,
    ram: &mut CowRam,
    mmu: &mut Sv39Mmu,
    bus: &mut B,
    va: u64,
    size: u8,
) -> Result<u64, (u64, u64)> {
    // Fast path: doesn't cross 4 KiB page boundary
    if (va & 0xfff) + (size as u64) <= 4096 {
        let pa = mmu
            .translate(ram, cpu.satp, cpu.sstatus, cpu.priv_mode, va, AccessType::Load)
            .map_err(|c| (c, va))?;
        if bus.is_mmio(pa) {
            return Ok(bus.read(pa, size));
        }
        let res = match size {
            1 => ram.read_u8(pa).map(|v| v as u64),
            2 => ram.read_u16(pa).map(|v| v as u64),
            4 => ram.read_u32(pa).map(|v| v as u64),
            8 => ram.read_u64(pa),
            _ => None,
        };
        res.ok_or((AccessType::Load.access_fault_cause(), va))
    } else {
        // Page-crossing unaligned load
        let mut out = 0u64;
        for i in 0..size {
            let bva = va.wrapping_add(i as u64);
            let pa = mmu
                .translate(ram, cpu.satp, cpu.sstatus, cpu.priv_mode, bva, AccessType::Load)
                .map_err(|c| (c, bva))?;
            let b = if bus.is_mmio(pa) {
                bus.read(pa, 1) as u8
            } else {
                ram.read_u8(pa).ok_or((AccessType::Load.access_fault_cause(), bva))?
            };
            out |= (b as u64) << (i * 8);
        }
        Ok(out)
    }
}

fn store_mem<B: MmioBus>(
    cpu: &CpuState,
    ram: &mut CowRam,
    mmu: &mut Sv39Mmu,
    bus: &mut B,
    va: u64,
    size: u8,
    val: u64,
    next_pc: u64,
) -> Result<MmioWriteEffect, (u64, u64)> {
    if (va & 0xfff) + (size as u64) <= 4096 {
        let pa = mmu
            .translate(ram, cpu.satp, cpu.sstatus, cpu.priv_mode, va, AccessType::Store)
            .map_err(|c| (c, va))?;
        if bus.is_mmio(pa) {
            return Ok(bus.write(pa, size, val, next_pc));
        }
        let ok = match size {
            1 => ram.write_u8(pa, val as u8),
            2 => ram.write_u16(pa, val as u16),
            4 => ram.write_u32(pa, val as u32),
            8 => ram.write_u64(pa, val),
            _ => false,
        };
        if ok {
            Ok(MmioWriteEffect::Normal)
        } else {
            Err((AccessType::Store.access_fault_cause(), va))
        }
    } else {
        for i in 0..size {
            let bva = va.wrapping_add(i as u64);
            let pa = mmu
                .translate(ram, cpu.satp, cpu.sstatus, cpu.priv_mode, bva, AccessType::Store)
                .map_err(|c| (c, bva))?;
            let byte = ((val >> (i * 8)) & 0xff) as u8;
            if bus.is_mmio(pa) {
                let eff = bus.write(pa, 1, byte as u64, next_pc);
                if eff != MmioWriteEffect::Normal {
                    return Ok(eff);
                }
            } else if !ram.write_u8(pa, byte) {
                return Err((AccessType::Store.access_fault_cause(), bva));
            }
        }
        Ok(MmioWriteEffect::Normal)
    }
}
