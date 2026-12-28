//! Genuine RISC-V Sv39 3-level hardware MMU with software TLB cache.
//!
//! Enforces V, R, W, X, U, SUM, MXR bits and raises exact RISC-V page faults
//! (cause 12 = Instruction Page Fault, 13 = Load Page Fault, 15 = Store/AMO Page Fault).

use crate::memory::CowRam;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PrivMode {
    User = 0,
    Supervisor = 1,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccessType {
    Fetch,
    Load,
    Store,
}

impl AccessType {
    pub fn page_fault_cause(self) -> u64 {
        match self {
            AccessType::Fetch => 12,
            AccessType::Load => 13,
            AccessType::Store => 15,
        }
    }

    pub fn access_fault_cause(self) -> u64 {
        match self {
            AccessType::Fetch => 1,
            AccessType::Load => 5,
            AccessType::Store => 7,
        }
    }
}

const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_U: u64 = 1 << 4;
const PTE_A: u64 = 1 << 6;
const PTE_D: u64 = 1 << 7;

const SSTATUS_SUM: u64 = 1 << 18;
const SSTATUS_MXR: u64 = 1 << 19;

const TLB_SIZE: usize = 256;

#[derive(Copy, Clone)]
struct TlbEntry {
    tag: u64, // (vpn << 6) | (priv << 4) | (sum << 3) | (mxr << 2) | access_bits
    ppn: u64,
    valid: bool,
}

impl Default for TlbEntry {
    fn default() -> Self {
        Self {
            tag: 0,
            ppn: 0,
            valid: false,
        }
    }
}

#[derive(Clone)]
pub struct Sv39Mmu {
    tlb: [TlbEntry; TLB_SIZE],
}

impl Sv39Mmu {
    pub fn new() -> Self {
        Self {
            tlb: [TlbEntry::default(); TLB_SIZE],
        }
    }

    #[inline]
    pub fn flush(&mut self) {
        for e in &mut self.tlb {
            e.valid = false;
        }
    }

    #[inline]
    pub fn translate(
        &mut self,
        ram: &mut CowRam,
        satp: u64,
        sstatus: u64,
        priv_mode: PrivMode,
        va: u64,
        access: AccessType,
    ) -> Result<u64, u64> {
        let mode = (satp >> 60) & 0xf;
        if mode == 0 {
            // Bare mode: VA == PA
            return Ok(va);
        }
        if mode != 8 {
            return Err(access.page_fault_cause());
        }

        // Check canonical Sv39 address: bits 63..39 must match bit 38.
        let top = (va as i64) >> 38;
        if top != 0 && top != -1 {
            return Err(access.page_fault_cause());
        }

        let sum = ((sstatus & SSTATUS_SUM) != 0) as u64;
        let mxr = ((sstatus & SSTATUS_MXR) != 0) as u64;
        let acc_id = match access {
            AccessType::Fetch => 0u64,
            AccessType::Load => 1u64,
            AccessType::Store => 2u64,
        };
        let vpn = (va >> 12) & 0x7ff_ffff; // 27-bit VPN
        let tag = (vpn << 5) | ((priv_mode as u64) << 4) | (sum << 3) | (mxr << 2) | acc_id;
        let slot = (vpn as usize) & (TLB_SIZE - 1);

        let entry = self.tlb[slot];
        if entry.valid && entry.tag == tag {
            return Ok((entry.ppn << 12) | (va & 0xfff));
        }

        let pa = self.walk(ram, satp, sum != 0, mxr != 0, priv_mode, va, access)?;
        self.tlb[slot] = TlbEntry {
            tag,
            ppn: pa >> 12,
            valid: true,
        };
        Ok(pa)
    }

    fn walk(
        &self,
        ram: &mut CowRam,
        satp: u64,
        sum: bool,
        mxr: bool,
        priv_mode: PrivMode,
        va: u64,
        access: AccessType,
    ) -> Result<u64, u64> {
        let fault = access.page_fault_cause();
        let mut table_pa = (satp & 0x0fff_ffff_ffff) << 12;

        let vpns = [
            (va >> 12) & 0x1ff,
            (va >> 21) & 0x1ff,
            (va >> 30) & 0x1ff,
        ];

        for level in (0..=2).rev() {
            let pte_pa = table_pa + vpns[level] * 8;
            let pte = ram.read_u64(pte_pa).ok_or(fault)?;

            // Valid bit and reserved W=1, R=0 encoding check
            if (pte & PTE_V) == 0 || ((pte & PTE_R) == 0 && (pte & PTE_W) != 0) {
                return Err(fault);
            }

            let is_leaf = (pte & (PTE_R | PTE_X)) != 0;
            if !is_leaf {
                if level == 0 {
                    return Err(fault);
                }
                let next_ppn = (pte >> 10) & 0x0fff_ffff_ffff;
                table_pa = next_ppn << 12;
                continue;
            }

            // Leaf PTE permission checks
            let pte_u = (pte & PTE_U) != 0;
            match priv_mode {
                PrivMode::User => {
                    if !pte_u {
                        return Err(fault);
                    }
                }
                PrivMode::Supervisor => {
                    if pte_u {
                        if matches!(access, AccessType::Fetch) || !sum {
                            return Err(fault);
                        }
                    }
                }
            }

            let allowed = match access {
                AccessType::Fetch => (pte & PTE_X) != 0,
                AccessType::Load => (pte & PTE_R) != 0 || (mxr && (pte & PTE_X) != 0),
                AccessType::Store => (pte & PTE_W) != 0,
            };
            if !allowed {
                return Err(fault);
            }

            // Superpage alignment check
            let pte_ppn = (pte >> 10) & 0x0fff_ffff_ffff;
            if level > 0 {
                let low_mask = (1u64 << (level * 9)) - 1;
                if (pte_ppn & low_mask) != 0 {
                    return Err(fault);
                }
            }

            // Hardware A/D bit update
            let need_d = matches!(access, AccessType::Store);
            let mut new_pte = pte | PTE_A;
            if need_d {
                new_pte |= PTE_D;
            }
            if new_pte != pte {
                ram.write_u64(pte_pa, new_pte);
            }

            let pa = match level {
                0 => (pte_ppn << 12) | (va & 0xfff),
                1 => ((pte_ppn & !0x1ff) << 12) | (vpns[0] << 12) | (va & 0xfff),
                2 => ((pte_ppn & !0x3_ffff) << 12) | (vpns[1] << 21) | (vpns[0] << 12) | (va & 0xfff),
                _ => unreachable!(),
            };
            return Ok(pa);
        }

        Err(fault)
    }
}
