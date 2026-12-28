//! Sv39 3-level hardware page table manager with strict W^X enforcement
//! and safe page-table-walking copy_from_user / copy_to_user.

extern crate alloc;

use alloc::vec::Vec;
use core::ptr;
use chronocap_abi::{MMIO_WINDOW_BASE, MMIO_WINDOW_PAGES, PAGE_SIZE, RAM_BASE};
use crate::frame::PhysFrame;

pub const PTE_V: u64 = 1 << 0;
pub const PTE_R: u64 = 1 << 1;
pub const PTE_W: u64 = 1 << 2;
pub const PTE_X: u64 = 1 << 3;
pub const PTE_U: u64 = 1 << 4;
pub const PTE_A: u64 = 1 << 6;
pub const PTE_D: u64 = 1 << 7;

pub const SATP_MODE_SV39: u64 = 8u64 << 60;

/// User virtual address range: 4 GiB .. 256 GiB (L2 indices 4..255).
/// L2[0] (MMIO) and L2[2] (Kernel + Phys RAM) are kernel-only (PTE_U = 0).
pub const USER_VA_MIN: u64 = 0x0000_0001_0000_0000;
pub const USER_VA_MAX: u64 = 0x0000_0040_0000_0000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PagePerms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl PagePerms {
    pub const R: Self = Self { read: true, write: false, exec: false };
    pub const RW: Self = Self { read: true, write: true, exec: false };
    pub const RX: Self = Self { read: true, write: false, exec: true };
}

static mut KERNEL_ROOT_PA: u64 = 0;

pub fn kernel_satp() -> u64 {
    let pa = unsafe { ptr::read(ptr::addr_of!(KERNEL_ROOT_PA)) };
    SATP_MODE_SV39 | (pa >> 12)
}

#[inline]
pub fn sfence_vma() {
    unsafe {
        core::arch::asm!("sfence.vma zero, zero", options(nostack));
    }
}

#[inline]
pub fn write_satp(satp: u64) {
    unsafe {
        core::arch::asm!("csrw satp, {}", in(reg) satp, options(nostack));
    }
    sfence_vma();
}

fn pte_entry_mut(table_pa: u64, idx: usize) -> &'static mut u64 {
    unsafe { &mut *((table_pa as *mut u64).add(idx)) }
}

fn pte_entry(table_pa: u64, idx: usize) -> u64 {
    unsafe { ptr::read((table_pa as *const u64).add(idx)) }
}

/// Build the kernel Sv39 page table with strict kernel W^X and activate it!
/// - MMIO window (`MMIO_WINDOW_BASE..+MMIO_WINDOW_SIZE`): R | W (supervisor only)
/// - Kernel `.text` (`text_start..text_end`): 4 KiB R | X (supervisor only)
/// - Kernel `.rodata` (`text_end..rodata_end`): 4 KiB R (supervisor only)
/// - Rest of RAM (`RAM_BASE..RAM_BASE + ram_size`): R | W, using 2 MiB L1 megapages
///   beyond `round_up(rodata_end, 2 MiB)` so 1 GiB RAM boots in microseconds.
pub fn init_kernel_mmu(text_start: u64, text_end: u64, rodata_end: u64, ram_size: u64) {
    let root = PhysFrame::alloc_zeroed().expect("OOM kernel root PT");
    let root_pa = root.phys_addr();
    // Leak the kernel root & intermediate tables intentionally (live for entire OS uptime)
    core::mem::forget(root);

    let ensure_l1 = |va: u64| -> u64 {
        let vpn2 = ((va >> 30) & 0x1ff) as usize;
        let e2 = pte_entry_mut(root_pa, vpn2);
        if (*e2 & PTE_V) == 0 {
            let f = PhysFrame::alloc_zeroed().expect("OOM kernel L1 PT");
            let p = f.phys_addr();
            core::mem::forget(f);
            *e2 = ((p >> 12) << 10) | PTE_V;
            p
        } else {
            ((*e2 >> 10) & 0x0fff_ffff_ffff) << 12
        }
    };

    let map_kern_4k = |va: u64, pa: u64, flags: u64| {
        let l1_pa = ensure_l1(va);
        let vpn1 = ((va >> 21) & 0x1ff) as usize;
        let vpn0 = ((va >> 12) & 0x1ff) as usize;

        let e1 = pte_entry_mut(l1_pa, vpn1);
        let l0_pa = if (*e1 & PTE_V) == 0 {
            let f = PhysFrame::alloc_zeroed().expect("OOM kernel L0 PT");
            let p = f.phys_addr();
            core::mem::forget(f);
            *e1 = ((p >> 12) << 10) | PTE_V;
            p
        } else {
            ((*e1 >> 10) & 0x0fff_ffff_ffff) << 12
        };

        let e0 = pte_entry_mut(l0_pa, vpn0);
        *e0 = ((pa >> 12) << 10) | flags | PTE_V | PTE_A | PTE_D;
    };

    let map_kern_2m = |va: u64, pa: u64, flags: u64| {
        let l1_pa = ensure_l1(va);
        let vpn1 = ((va >> 21) & 0x1ff) as usize;
        let e1 = pte_entry_mut(l1_pa, vpn1);
        *e1 = ((pa >> 12) << 10) | flags | PTE_V | PTE_A | PTE_D;
    };

    // Map entire MMIO window (built-in devices + Device Table + pluggable devices)
    for page in 0..MMIO_WINDOW_PAGES {
        let addr = MMIO_WINDOW_BASE + page * PAGE_SIZE;
        map_kern_4k(addr, addr, PTE_R | PTE_W);
    }

    // Map physical RAM: 4 KiB pages across kernel .text/.rodata for exact W^X boundaries,
    // then 2 MiB Sv39 megapages across the remaining RAM (up to 1 GiB in L2[2]).
    const MEGA: u64 = 2 * 1024 * 1024;
    let ram_end = RAM_BASE + ram_size;
    let mega_start = ((rodata_end + MEGA - 1) & !(MEGA - 1)).min(ram_end);

    let mut addr = RAM_BASE;
    while addr < mega_start {
        let flags = if addr >= text_start && addr < text_end {
            PTE_R | PTE_X
        } else if addr >= text_end && addr < rodata_end {
            PTE_R
        } else {
            PTE_R | PTE_W
        };
        map_kern_4k(addr, addr, flags);
        addr += PAGE_SIZE;
    }

    while addr + MEGA <= ram_end {
        map_kern_2m(addr, addr, PTE_R | PTE_W);
        addr += MEGA;
    }

    while addr < ram_end {
        map_kern_4k(addr, addr, PTE_R | PTE_W);
        addr += PAGE_SIZE;
    }

    unsafe {
        ptr::write(ptr::addr_of_mut!(KERNEL_ROOT_PA), root_pa);
    }
    write_satp(kernel_satp());
}

/// Isolated Sv39 virtual address space for a single U-mode process.
/// Owns all its page-table frames and mapped user data frames via RAII (`Drop`).
pub struct UserSpace {
    root: PhysFrame,
    pt_frames: Vec<PhysFrame>,
    user_frames: Vec<PhysFrame>,
}

impl UserSpace {
    pub fn new() -> Option<Self> {
        let root = PhysFrame::alloc_zeroed()?;
        let root_pa = root.phys_addr();
        let kern_root_pa = unsafe { ptr::read(ptr::addr_of!(KERNEL_ROOT_PA)) };

        // Share kernel L2 entries (L2[0] = MMIO, L2[2] = Kernel+RAM).
        // None of those PTEs have PTE_U set, so U-mode hardware MMU strictly denies access!
        *pte_entry_mut(root_pa, 0) = pte_entry(kern_root_pa, 0);
        *pte_entry_mut(root_pa, 2) = pte_entry(kern_root_pa, 2);

        Some(Self {
            root,
            pt_frames: Vec::new(),
            user_frames: Vec::new(),
        })
    }

    pub fn satp(&self) -> u64 {
        SATP_MODE_SV39 | self.root.ppn()
    }

    pub fn mapped_user_pages(&self) -> usize {
        self.user_frames.len()
    }

    /// Map a single 4 KiB page at `va` with strict W^X enforcement.
    /// Returns mutable reference to the newly allocated zeroed frame's bytes.
    pub fn map_page(&mut self, va: u64, perms: PagePerms) -> Result<&mut [u8; PAGE_SIZE as usize], i64> {
        if (va & 0xfff) != 0 || va < USER_VA_MIN || va >= USER_VA_MAX {
            return Err(chronocap_abi::ERR_BAD_ADDR);
        }
        // Strict hardware W^X enforcement!
        if perms.write && perms.exec {
            return Err(chronocap_abi::ERR_WX_VIOLATION);
        }

        let vpn2 = ((va >> 30) & 0x1ff) as usize;
        let vpn1 = ((va >> 21) & 0x1ff) as usize;
        let vpn0 = ((va >> 12) & 0x1ff) as usize;

        let root_pa = self.root.phys_addr();

        let l1_pa = {
            let e2 = pte_entry_mut(root_pa, vpn2);
            if (*e2 & PTE_V) == 0 {
                let f = PhysFrame::alloc_zeroed().ok_or(chronocap_abi::ERR_NO_MEM)?;
                let p = f.phys_addr();
                *e2 = ((p >> 12) << 10) | PTE_V;
                self.pt_frames.push(f);
                p
            } else {
                ((*e2 >> 10) & 0x0fff_ffff_ffff) << 12
            }
        };

        let l0_pa = {
            let e1 = pte_entry_mut(l1_pa, vpn1);
            if (*e1 & PTE_V) == 0 {
                let f = PhysFrame::alloc_zeroed().ok_or(chronocap_abi::ERR_NO_MEM)?;
                let p = f.phys_addr();
                *e1 = ((p >> 12) << 10) | PTE_V;
                self.pt_frames.push(f);
                p
            } else {
                ((*e1 >> 10) & 0x0fff_ffff_ffff) << 12
            }
        };

        let e0 = pte_entry_mut(l0_pa, vpn0);
        if (*e0 & PTE_V) != 0 {
            return Err(chronocap_abi::ERR_EXISTS);
        }

        let frame = PhysFrame::alloc_zeroed().ok_or(chronocap_abi::ERR_NO_MEM)?;
        let mut flags = PTE_V | PTE_U | PTE_A;
        if perms.read {
            flags |= PTE_R;
        }
        if perms.write {
            flags |= PTE_W | PTE_D;
        }
        if perms.exec {
            flags |= PTE_X;
        }
        *e0 = (frame.ppn() << 10) | flags;
        self.user_frames.push(frame);
        Ok(self.user_frames.last_mut().unwrap().as_bytes_mut())
    }

    /// Look up user VA in this process's Sv39 page table, verifying PTE_V | PTE_U and required R/W bit.
    fn translate_user(&self, va: u64, require_write: bool) -> Option<u64> {
        if va < USER_VA_MIN || va >= USER_VA_MAX {
            return None;
        }
        let vpn2 = ((va >> 30) & 0x1ff) as usize;
        let vpn1 = ((va >> 21) & 0x1ff) as usize;
        let vpn0 = ((va >> 12) & 0x1ff) as usize;

        let e2 = pte_entry(self.root.phys_addr(), vpn2);
        if (e2 & PTE_V) == 0 {
            return None;
        }
        let l1_pa = ((e2 >> 10) & 0x0fff_ffff_ffff) << 12;
        let e1 = pte_entry(l1_pa, vpn1);
        if (e1 & PTE_V) == 0 {
            return None;
        }
        let l0_pa = ((e1 >> 10) & 0x0fff_ffff_ffff) << 12;
        let e0 = pte_entry(l0_pa, vpn0);
        if (e0 & (PTE_V | PTE_U)) != (PTE_V | PTE_U) {
            return None;
        }
        if require_write {
            if (e0 & PTE_W) == 0 {
                return None;
            }
        } else if (e0 & PTE_R) == 0 {
            return None;
        }
        let ppn = (e0 >> 10) & 0x0fff_ffff_ffff;
        Some((ppn << 12) | (va & 0xfff))
    }

    /// Safely copy bytes from U-mode memory by walking page tables (never dereferences raw user pointers).
    pub fn copy_from_user(&self, mut va: u64, dst: &mut [u8]) -> Result<(), i64> {
        let mut offset = 0usize;
        while offset < dst.len() {
            let pa = self.translate_user(va, false).ok_or(chronocap_abi::ERR_BAD_ADDR)?;
            let page_rem = (PAGE_SIZE - (va & 0xfff)) as usize;
            let take = page_rem.min(dst.len() - offset);
            unsafe {
                ptr::copy_nonoverlapping(pa as *const u8, dst.as_mut_ptr().add(offset), take);
            }
            va = va.checked_add(take as u64).ok_or(chronocap_abi::ERR_BAD_ADDR)?;
            offset += take;
        }
        Ok(())
    }

    /// Safely copy bytes into U-mode memory by walking page tables.
    pub fn copy_to_user(&self, mut va: u64, src: &[u8]) -> Result<(), i64> {
        let mut offset = 0usize;
        while offset < src.len() {
            let pa = self.translate_user(va, true).ok_or(chronocap_abi::ERR_BAD_ADDR)?;
            let page_rem = (PAGE_SIZE - (va & 0xfff)) as usize;
            let take = page_rem.min(src.len() - offset);
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr().add(offset), pa as *mut u8, take);
            }
            va = va.checked_add(take as u64).ok_or(chronocap_abi::ERR_BAD_ADDR)?;
            offset += take;
        }
        Ok(())
    }

    /// Safely copy bytes into a newly mapped user page even if it's read-only/RX (used by ELF loader).
    pub fn write_mapped_bytes(&self, mut va: u64, src: &[u8]) -> Result<(), i64> {
        let mut offset = 0usize;
        while offset < src.len() {
            // Translate checking V|U only (allows ELF loader to populate RX / R pages before execution)
            let vpn2 = ((va >> 30) & 0x1ff) as usize;
            let vpn1 = ((va >> 21) & 0x1ff) as usize;
            let vpn0 = ((va >> 12) & 0x1ff) as usize;
            let e2 = pte_entry(self.root.phys_addr(), vpn2);
            if (e2 & PTE_V) == 0 {
                return Err(chronocap_abi::ERR_BAD_ADDR);
            }
            let e1 = pte_entry(((e2 >> 10) & 0x0fff_ffff_ffff) << 12, vpn1);
            if (e1 & PTE_V) == 0 {
                return Err(chronocap_abi::ERR_BAD_ADDR);
            }
            let e0 = pte_entry(((e1 >> 10) & 0x0fff_ffff_ffff) << 12, vpn0);
            if (e0 & (PTE_V | PTE_U)) != (PTE_V | PTE_U) {
                return Err(chronocap_abi::ERR_BAD_ADDR);
            }
            let pa = (((e0 >> 10) & 0x0fff_ffff_ffff) << 12) | (va & 0xfff);
            let page_rem = (PAGE_SIZE - (va & 0xfff)) as usize;
            let take = page_rem.min(src.len() - offset);
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr().add(offset), pa as *mut u8, take);
            }
            va += take as u64;
            offset += take;
        }
        Ok(())
    }
}
