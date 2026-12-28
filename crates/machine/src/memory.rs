//! Copy-on-Write 4 KiB page-backed physical RAM for instant O(pages) snapshots,
//! zero-copy branching, fast dirty-page diffing, and ELF64 kernel loading.

use std::sync::Arc;
use chronocap_abi::{PAGE_SIZE, RAM_BASE};
use crate::sha256::Sha256;

const PAGE_USIZE: usize = PAGE_SIZE as usize;

#[derive(Clone)]
pub struct CowRam {
    pages: Vec<Arc<[u8; PAGE_USIZE]>>,
    zero_page: Arc<[u8; PAGE_USIZE]>,
    /// RAM size in bytes (runtime-configurable, page aligned).
    size: u64,
}

impl CowRam {
    pub fn new(size_bytes: u64) -> Self {
        let size = size_bytes & !(PAGE_SIZE - 1);
        let num_pages = (size / PAGE_SIZE) as usize;
        let zero_page = Arc::new([0u8; PAGE_USIZE]);
        let mut pages = Vec::with_capacity(num_pages);
        for _ in 0..num_pages {
            pages.push(Arc::clone(&zero_page));
        }
        Self { pages, zero_page, size }
    }

    /// Size of physical RAM in bytes.
    #[inline]
    pub fn size(&self) -> u64 {
        self.size
    }

    #[inline]
    pub fn in_range(&self, pa: u64, len: u64) -> bool {
        pa >= RAM_BASE && pa.checked_add(len).map_or(false, |end| end <= RAM_BASE + self.size)
    }

    #[inline]
    pub fn read_u8(&self, pa: u64) -> Option<u8> {
        let off = pa.checked_sub(RAM_BASE)?;
        if off >= self.size {
            return None;
        }
        let p = (off / PAGE_SIZE) as usize;
        let i = (off % PAGE_SIZE) as usize;
        Some(self.pages[p][i])
    }

    #[inline]
    pub fn read_u16(&self, pa: u64) -> Option<u16> {
        if !self.in_range(pa, 2) {
            return None;
        }
        let off = (pa - RAM_BASE) as usize;
        let p = off / PAGE_USIZE;
        let i = off % PAGE_USIZE;
        if i + 2 <= PAGE_USIZE {
            let s = &self.pages[p][i..i + 2];
            Some(u16::from_le_bytes([s[0], s[1]]))
        } else {
            Some(u16::from_le_bytes([self.read_u8(pa)?, self.read_u8(pa + 1)?]))
        }
    }

    #[inline]
    pub fn read_u32(&self, pa: u64) -> Option<u32> {
        if !self.in_range(pa, 4) {
            return None;
        }
        let off = (pa - RAM_BASE) as usize;
        let p = off / PAGE_USIZE;
        let i = off % PAGE_USIZE;
        if i + 4 <= PAGE_USIZE {
            let s = &self.pages[p][i..i + 4];
            Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        } else {
            let mut b = [0u8; 4];
            for k in 0..4 {
                b[k] = self.read_u8(pa + k as u64)?;
            }
            Some(u32::from_le_bytes(b))
        }
    }

    #[inline]
    pub fn read_u64(&self, pa: u64) -> Option<u64> {
        if !self.in_range(pa, 8) {
            return None;
        }
        let off = (pa - RAM_BASE) as usize;
        let p = off / PAGE_USIZE;
        let i = off % PAGE_USIZE;
        if i + 8 <= PAGE_USIZE {
            let s = &self.pages[p][i..i + 8];
            Some(u64::from_le_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        } else {
            let mut b = [0u8; 8];
            for k in 0..8 {
                b[k] = self.read_u8(pa + k as u64)?;
            }
            Some(u64::from_le_bytes(b))
        }
    }

    #[inline]
    pub fn write_u8(&mut self, pa: u64, val: u8) -> bool {
        let Some(off) = pa.checked_sub(RAM_BASE) else {
            return false;
        };
        if off >= self.size {
            return false;
        }
        let p = (off / PAGE_SIZE) as usize;
        let i = (off % PAGE_SIZE) as usize;
        if self.pages[p][i] == val {
            return true; // avoid breaking CoW sharing on identical write
        }
        let page = Arc::make_mut(&mut self.pages[p]);
        page[i] = val;
        true
    }

    #[inline]
    pub fn write_u16(&mut self, pa: u64, val: u16) -> bool {
        if !self.in_range(pa, 2) {
            return false;
        }
        let bytes = val.to_le_bytes();
        let off = (pa - RAM_BASE) as usize;
        let p = off / PAGE_USIZE;
        let i = off % PAGE_USIZE;
        if i + 2 <= PAGE_USIZE {
            if self.pages[p][i..i + 2] == bytes {
                return true;
            }
            let page = Arc::make_mut(&mut self.pages[p]);
            page[i..i + 2].copy_from_slice(&bytes);
            true
        } else {
            self.write_u8(pa, bytes[0]) && self.write_u8(pa + 1, bytes[1])
        }
    }

    #[inline]
    pub fn write_u32(&mut self, pa: u64, val: u32) -> bool {
        if !self.in_range(pa, 4) {
            return false;
        }
        let bytes = val.to_le_bytes();
        let off = (pa - RAM_BASE) as usize;
        let p = off / PAGE_USIZE;
        let i = off % PAGE_USIZE;
        if i + 4 <= PAGE_USIZE {
            if self.pages[p][i..i + 4] == bytes {
                return true;
            }
            let page = Arc::make_mut(&mut self.pages[p]);
            page[i..i + 4].copy_from_slice(&bytes);
            true
        } else {
            for k in 0..4 {
                if !self.write_u8(pa + k as u64, bytes[k]) {
                    return false;
                }
            }
            true
        }
    }

    #[inline]
    pub fn write_u64(&mut self, pa: u64, val: u64) -> bool {
        if !self.in_range(pa, 8) {
            return false;
        }
        let bytes = val.to_le_bytes();
        let off = (pa - RAM_BASE) as usize;
        let p = off / PAGE_USIZE;
        let i = off % PAGE_USIZE;
        if i + 8 <= PAGE_USIZE {
            if self.pages[p][i..i + 8] == bytes {
                return true;
            }
            let page = Arc::make_mut(&mut self.pages[p]);
            page[i..i + 8].copy_from_slice(&bytes);
            true
        } else {
            for k in 0..8 {
                if !self.write_u8(pa + k as u64, bytes[k]) {
                    return false;
                }
            }
            true
        }
    }

    pub fn read_slice(&self, pa: u64, len: usize) -> Option<Vec<u8>> {
        if !self.in_range(pa, len as u64) {
            return None;
        }
        let mut out = Vec::with_capacity(len);
        let mut cur = (pa - RAM_BASE) as usize;
        let mut rem = len;
        while rem > 0 {
            let p = cur / PAGE_USIZE;
            let i = cur % PAGE_USIZE;
            let take = (PAGE_USIZE - i).min(rem);
            out.extend_from_slice(&self.pages[p][i..i + take]);
            cur += take;
            rem -= take;
        }
        Some(out)
    }

    pub fn write_slice(&mut self, pa: u64, data: &[u8]) -> bool {
        if !self.in_range(pa, data.len() as u64) {
            return false;
        }
        let mut cur = (pa - RAM_BASE) as usize;
        let mut src = data;
        while !src.is_empty() {
            let p = cur / PAGE_USIZE;
            let i = cur % PAGE_USIZE;
            let take = (PAGE_USIZE - i).min(src.len());
            if self.pages[p][i..i + take] != src[..take] {
                let page = Arc::make_mut(&mut self.pages[p]);
                page[i..i + take].copy_from_slice(&src[..take]);
            }
            cur += take;
            src = &src[take..];
        }
        true
    }

    pub fn zero_range(&mut self, pa: u64, len: usize) -> bool {
        if !self.in_range(pa, len as u64) {
            return false;
        }
        let zeros = [0u8; PAGE_USIZE];
        let mut cur = (pa - RAM_BASE) as usize;
        let mut rem = len;
        while rem > 0 {
            let p = cur / PAGE_USIZE;
            let i = cur % PAGE_USIZE;
            let take = (PAGE_USIZE - i).min(rem);
            if i == 0 && take == PAGE_USIZE {
                self.pages[p] = Arc::clone(&self.zero_page);
            } else if self.pages[p][i..i + take] != zeros[..take] {
                let page = Arc::make_mut(&mut self.pages[p]);
                page[i..i + take].fill(0);
            }
            cur += take;
            rem -= take;
        }
        true
    }

    /// Count non-zero allocated physical pages.
    pub fn non_zero_pages(&self) -> usize {
        self.pages.iter().filter(|p| !Arc::ptr_eq(p, &self.zero_page)).count()
    }

    /// Count how many 4 KiB pages differ between two CoW RAM snapshots.
    pub fn diff_pages(&self, other: &CowRam) -> usize {
        let mut diff = 0usize;
        for (a, b) in self.pages.iter().zip(other.pages.iter()) {
            if !Arc::ptr_eq(a, b) && a.as_ref() != b.as_ref() {
                diff += 1;
            }
        }
        diff
    }

    /// Hash all non-zero pages (with their page index) deterministically into SHA-256.
    pub fn hash_into(&self, hasher: &mut Sha256) {
        for (idx, p) in self.pages.iter().enumerate() {
            if !Arc::ptr_eq(p, &self.zero_page) && p.iter().any(|&b| b != 0) {
                hasher.update_u64(idx as u64);
                hasher.update(p.as_ref());
            }
        }
    }

    /// Load a RISC-V 64-bit ELF image into physical RAM. Returns `(entry_pc, highest_end_pa)`.
    pub fn load_elf(&mut self, elf: &[u8]) -> Result<(u64, u64), String> {
        if elf.len() < 64 || &elf[0..4] != b"\x7fELF" {
            return Err("not a valid ELF binary".into());
        }
        if elf[4] != 2 || elf[5] != 1 {
            return Err("expected 64-bit little-endian ELF".into());
        }
        let e_machine = u16::from_le_bytes([elf[18], elf[19]]);
        if e_machine != 243 {
            return Err(format!("expected RISC-V ELF (243), got {e_machine}"));
        }
        let e_entry = u64::from_le_bytes(elf[24..32].try_into().unwrap());
        let e_phoff = u64::from_le_bytes(elf[32..40].try_into().unwrap()) as usize;
        let e_phentsize = u16::from_le_bytes([elf[54], elf[55]]) as usize;
        let e_phnum = u16::from_le_bytes([elf[56], elf[57]]) as usize;

        let mut max_end = RAM_BASE;
        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            if off + 56 > elf.len() {
                return Err("truncated ELF program header".into());
            }
            let p_type = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap());
            if p_type != 1 {
                continue; // PT_LOAD only
            }
            let p_offset = u64::from_le_bytes(elf[off + 8..off + 16].try_into().unwrap()) as usize;
            let p_vaddr = u64::from_le_bytes(elf[off + 16..off + 24].try_into().unwrap());
            let p_paddr = u64::from_le_bytes(elf[off + 24..off + 32].try_into().unwrap());
            let p_filesz = u64::from_le_bytes(elf[off + 32..off + 40].try_into().unwrap()) as usize;
            let p_memsz = u64::from_le_bytes(elf[off + 40..off + 48].try_into().unwrap()) as usize;

            let load_addr = if p_paddr != 0 { p_paddr } else { p_vaddr };
            if p_offset + p_filesz > elf.len() {
                return Err("ELF segment exceeds file size".into());
            }
            if !self.in_range(load_addr, p_memsz as u64) {
                return Err(format!("ELF segment 0x{load_addr:x}..+0x{p_memsz:x} out of RAM"));
            }
            if p_filesz > 0 {
                self.write_slice(load_addr, &elf[p_offset..p_offset + p_filesz]);
            }
            if p_memsz > p_filesz {
                self.zero_range(load_addr + p_filesz as u64, p_memsz - p_filesz);
            }
            let end = load_addr + p_memsz as u64;
            if end > max_end {
                max_end = end;
            }
        }
        Ok((e_entry, max_end))
    }
}
