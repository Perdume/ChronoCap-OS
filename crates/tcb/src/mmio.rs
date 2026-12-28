//! Safe MMIO wrappers for ChronoCap virtual hardware
//! (UART, Deterministic Timer, Timeline, Device Table, and pluggable HostFS).

use core::ptr::{read_volatile, write_volatile};
use chronocap_abi::*;

#[derive(Copy, Clone, Debug)]
pub struct DevTabEntry {
    pub kind: u32,
    pub version: u32,
    pub base: u64,
    pub size: u64,
    pub flags: u64,
}

#[inline]
fn valid_mmio_addr(addr: u64) -> bool {
    addr >= MMIO_WINDOW_BASE && addr + 8 <= MMIO_WINDOW_BASE + MMIO_WINDOW_SIZE && (addr & 7) == 0
}

/// Safe bounds-checked 64-bit MMIO read inside the virtual MMIO window.
pub fn mmio_read64(addr: u64) -> u64 {
    if !valid_mmio_addr(addr) {
        return 0;
    }
    unsafe { read_volatile(addr as *const u64) }
}

/// Safe bounds-checked 64-bit MMIO write inside the virtual MMIO window.
pub fn mmio_write64(addr: u64, val: u64) {
    if !valid_mmio_addr(addr) {
        return;
    }
    unsafe { write_volatile(addr as *mut u64, val) }
}

/// Number of devices advertised by the machine's read-only Device Table.
pub fn devtab_count() -> usize {
    let magic = mmio_read64(DEVTAB_BASE);
    if magic != DEVTAB_MAGIC {
        return 0;
    }
    let count = mmio_read64(DEVTAB_BASE + 8);
    (count as usize).min(DEVTAB_MAX_ENTRIES as usize)
}

/// Read the `idx`-th entry from the hardware Device Table.
pub fn devtab_entry(idx: usize) -> Option<DevTabEntry> {
    if idx >= devtab_count() {
        return None;
    }
    let base = DEVTAB_BASE + 16 + (idx as u64) * DEVTAB_ENTRY_SIZE;
    let kv = mmio_read64(base);
    Some(DevTabEntry {
        kind: (kv & 0xffff_ffff) as u32,
        version: (kv >> 32) as u32,
        base: mmio_read64(base + 8),
        size: mmio_read64(base + 16),
        flags: mmio_read64(base + 24),
    })
}

/// Discover physical RAM size from the Device Table (runs in bare mode before MMU init).
pub fn discover_ram_size() -> u64 {
    let n = devtab_count();
    for i in 0..n {
        if let Some(e) = devtab_entry(i) {
            if e.kind == DEV_RAM {
                let min = MIN_RAM_MIB * 1024 * 1024;
                let max = MAX_RAM_MIB * 1024 * 1024;
                return e.size.clamp(min, max) & !(PAGE_SIZE - 1);
            }
        }
    }
    RAM_SIZE
}

pub fn uart_putc(b: u8) {
    unsafe {
        write_volatile(UART_TX_DATA as *mut u8, b);
    }
}

pub fn uart_puts(s: &str) {
    for &b in s.as_bytes() {
        uart_putc(b);
    }
}

pub fn uart_try_getc() -> Option<u8> {
    let v = unsafe { read_volatile(UART_RX_DATA as *const u32) };
    if v == 0xFFFF_FFFF {
        None
    } else {
        Some(v as u8)
    }
}

pub fn mtime() -> u64 {
    unsafe { read_volatile(TIMER_MTIME as *const u64) }
}

pub fn set_timer_cmp(val: u64) {
    unsafe {
        write_volatile(TIMER_MTIMECMP as *mut u64, val);
    }
}

pub fn epoch() -> u64 {
    unsafe { read_volatile(TIMER_EPOCH as *const u64) }
}

pub fn wfi() {
    unsafe {
        core::arch::asm!("wfi", options(nomem, nostack));
    }
}

pub fn poweroff() -> ! {
    unsafe {
        write_volatile(TL_CMD as *mut u64, TL_OP_POWEROFF);
    }
    loop {
        wfi();
    }
}

/// Invoke a Timeline MMIO command with kernel-owned byte buffers (identity-mapped PA == VA).
pub fn timeline_cmd(op: u64, arg_a: &[u8], arg_b: &[u8], out: &mut [u8]) -> i64 {
    unsafe {
        match op {
            TL_OP_SNAP | TL_OP_REWIND => {
                write_volatile(TL_ARG0 as *mut u64, arg_a.as_ptr() as u64);
                write_volatile(TL_ARG1 as *mut u64, arg_a.len() as u64);
                write_volatile(TL_CMD as *mut u64, op);
            }
            TL_OP_BRANCH => {
                write_volatile(TL_ARG0 as *mut u64, arg_a.as_ptr() as u64);
                write_volatile(TL_ARG1 as *mut u64, arg_a.len() as u64);
                write_volatile(TL_ARG2 as *mut u64, arg_b.as_ptr() as u64);
                write_volatile(TL_ARG3 as *mut u64, arg_b.len() as u64);
                write_volatile(TL_CMD as *mut u64, op);
            }
            TL_OP_LIST | TL_OP_HASH | TL_OP_STATS => {
                write_volatile(TL_ARG2 as *mut u64, out.as_mut_ptr() as u64);
                write_volatile(TL_ARG3 as *mut u64, out.len() as u64);
                write_volatile(TL_CMD as *mut u64, op);
            }
            TL_OP_DIFF => {
                write_volatile(TL_ARG0 as *mut u64, arg_a.as_ptr() as u64);
                write_volatile(TL_ARG1 as *mut u64, arg_a.len() as u64);
                write_volatile(TL_ARG2 as *mut u64, arg_b.as_ptr() as u64);
                write_volatile(TL_ARG3 as *mut u64, arg_b.len() as u64);
                write_volatile(TL_ARG4 as *mut u64, out.as_mut_ptr() as u64);
                write_volatile(TL_ARG5 as *mut u64, out.len() as u64);
                write_volatile(TL_CMD as *mut u64, op);
            }
            _ => return ERR_INVALID,
        }
        read_volatile(TL_RESULT as *const i64)
    }
}

// ---------------------------------------------------------------------------
// Safe HostFS MMIO Wrappers (kernel buffers are identity-mapped: PA == VA)
// ---------------------------------------------------------------------------

#[inline]
fn valid_hostfs_base(base: u64) -> bool {
    base >= DEVTAB_BASE + PAGE_SIZE
        && base + PAGE_SIZE <= MMIO_WINDOW_BASE + MMIO_WINDOW_SIZE
        && (base & (PAGE_SIZE - 1)) == 0
}

pub fn hostfs_lookup(base: u64, dir_handle: u64, name: &[u8], flags: u64) -> i64 {
    if !valid_hostfs_base(base) {
        return ERR_NO_DEVICE;
    }
    mmio_write64(base + HFS_ARG0, dir_handle);
    mmio_write64(base + HFS_ARG1, name.as_ptr() as u64);
    mmio_write64(base + HFS_ARG2, name.len() as u64);
    mmio_write64(base + HFS_ARG3, flags);
    mmio_write64(base + HFS_CMD, HFS_OP_LOOKUP);
    mmio_read64(base + HFS_RESULT) as i64
}

pub fn hostfs_list(base: u64, dir_handle: u64, out: &mut [u8]) -> i64 {
    if !valid_hostfs_base(base) {
        return ERR_NO_DEVICE;
    }
    mmio_write64(base + HFS_ARG0, dir_handle);
    mmio_write64(base + HFS_ARG1, out.as_mut_ptr() as u64);
    mmio_write64(base + HFS_ARG2, out.len() as u64);
    mmio_write64(base + HFS_CMD, HFS_OP_LIST);
    mmio_read64(base + HFS_RESULT) as i64
}

pub fn hostfs_read(base: u64, file_handle: u64, offset: u64, out: &mut [u8]) -> i64 {
    if !valid_hostfs_base(base) {
        return ERR_NO_DEVICE;
    }
    mmio_write64(base + HFS_ARG0, file_handle);
    mmio_write64(base + HFS_ARG1, offset);
    mmio_write64(base + HFS_ARG2, out.as_mut_ptr() as u64);
    mmio_write64(base + HFS_ARG3, out.len() as u64);
    mmio_write64(base + HFS_CMD, HFS_OP_READ);
    mmio_read64(base + HFS_RESULT) as i64
}

pub fn hostfs_write(base: u64, file_handle: u64, data: &[u8], mode: u64) -> i64 {
    if !valid_hostfs_base(base) {
        return ERR_NO_DEVICE;
    }
    mmio_write64(base + HFS_ARG0, file_handle);
    mmio_write64(base + HFS_ARG1, data.as_ptr() as u64);
    mmio_write64(base + HFS_ARG2, data.len() as u64);
    mmio_write64(base + HFS_ARG3, mode);
    mmio_write64(base + HFS_CMD, HFS_OP_WRITE);
    mmio_read64(base + HFS_RESULT) as i64
}

pub fn hostfs_remove(base: u64, dir_handle: u64, name: &[u8]) -> i64 {
    if !valid_hostfs_base(base) {
        return ERR_NO_DEVICE;
    }
    mmio_write64(base + HFS_ARG0, dir_handle);
    mmio_write64(base + HFS_ARG1, name.as_ptr() as u64);
    mmio_write64(base + HFS_ARG2, name.len() as u64);
    mmio_write64(base + HFS_CMD, HFS_OP_REMOVE);
    mmio_read64(base + HFS_RESULT) as i64
}

pub fn hostfs_close(base: u64, handle: u64) -> i64 {
    if !valid_hostfs_base(base) {
        return ERR_NO_DEVICE;
    }
    mmio_write64(base + HFS_ARG0, handle);
    mmio_write64(base + HFS_CMD, HFS_OP_CLOSE);
    mmio_read64(base + HFS_RESULT) as i64
}
