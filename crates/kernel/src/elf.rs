//! Safe RISC-V ELF64 loader with strict hardware W^X enforcement and guarded user stack.

use chronocap_abi::*;
use chronocap_tcb::mmu::{PagePerms, UserSpace, USER_VA_MAX, USER_VA_MIN};

pub struct LoadedElf {
    pub space: UserSpace,
    pub entry_pc: u64,
    pub user_sp: u64,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
    ]))
}

fn read_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes([
        *b.get(off)?,
        *b.get(off + 1)?,
        *b.get(off + 2)?,
        *b.get(off + 3)?,
        *b.get(off + 4)?,
        *b.get(off + 5)?,
        *b.get(off + 6)?,
        *b.get(off + 7)?,
    ]))
}

pub fn load_user_elf(elf: &[u8]) -> Result<LoadedElf, i64> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
        return Err(ERR_BAD_ELF);
    }
    if read_u16(elf, 18) != Some(243) {
        return Err(ERR_BAD_ELF);
    }
    let entry_pc = read_u64(elf, 24).ok_or(ERR_BAD_ELF)?;
    let phoff = read_u64(elf, 32).ok_or(ERR_BAD_ELF)? as usize;
    let phentsize = read_u16(elf, 54).ok_or(ERR_BAD_ELF)? as usize;
    let phnum = read_u16(elf, 56).ok_or(ERR_BAD_ELF)? as usize;

    let mut space = UserSpace::new().ok_or(ERR_NO_MEM)?;
    const MAX_ELF_MEMSZ: u64 = 64 * 1024 * 1024;
    let mut total_memsz: u64 = 0;

    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize).ok_or(ERR_BAD_ELF)?).ok_or(ERR_BAD_ELF)?;
        let p_type = read_u32(elf, off).ok_or(ERR_BAD_ELF)?;
        if p_type != 1 {
            continue; // PT_LOAD only
        }
        let p_flags = read_u32(elf, off + 4).ok_or(ERR_BAD_ELF)?;
        let p_offset = read_u64(elf, off + 8).ok_or(ERR_BAD_ELF)? as usize;
        let p_vaddr = read_u64(elf, off + 16).ok_or(ERR_BAD_ELF)?;
        let p_filesz = read_u64(elf, off + 32).ok_or(ERR_BAD_ELF)? as usize;
        let p_memsz = read_u64(elf, off + 40).ok_or(ERR_BAD_ELF)? as usize;

        if p_memsz == 0 {
            continue;
        }
        total_memsz = total_memsz.checked_add(p_memsz as u64).ok_or(ERR_BAD_ELF)?;
        if total_memsz > MAX_ELF_MEMSZ {
            return Err(ERR_NO_MEM);
        }
        if p_filesz > p_memsz || p_offset.checked_add(p_filesz).map_or(true, |e| e > elf.len()) {
            return Err(ERR_BAD_ELF);
        }

        let exec = (p_flags & 1) != 0;
        let write = (p_flags & 2) != 0;
        let read = (p_flags & 4) != 0 || exec || write;
        if write && exec {
            return Err(ERR_WX_VIOLATION);
        }
        let perms = PagePerms { read, write, exec };

        let va_start = p_vaddr & !(PAGE_SIZE - 1);
        let va_end = p_vaddr
            .checked_add(p_memsz as u64)
            .ok_or(ERR_BAD_ELF)?
            .checked_add(PAGE_SIZE - 1)
            .ok_or(ERR_BAD_ELF)?
            & !(PAGE_SIZE - 1);
        if va_start < USER_VA_MIN || va_end > USER_VA_MAX {
            return Err(ERR_BAD_ADDR);
        }

        let mut page_va = va_start;
        while page_va < va_end {
            match space.map_page(page_va, perms) {
                Ok(_) => {}
                Err(ERR_EXISTS) => {} // adjacent segment shares page
                Err(e) => return Err(e),
            }
            page_va += PAGE_SIZE;
        }

        if p_filesz > 0 {
            space.write_mapped_bytes(p_vaddr, &elf[p_offset..p_offset + p_filesz])?;
        }
    }

    // Map user stack (RW only — strictly non-executable!).
    // The page immediately below stack_bottom is intentionally left unmapped as a guard page.
    let stack_bottom = USER_STACK_TOP - USER_STACK_PAGES * PAGE_SIZE;
    let mut sp_va = stack_bottom;
    while sp_va < USER_STACK_TOP {
        space.map_page(sp_va, PagePerms::RW)?;
        sp_va += PAGE_SIZE;
    }

    Ok(LoadedElf {
        space,
        entry_pc,
        user_sp: USER_STACK_TOP - 16,
    })
}
