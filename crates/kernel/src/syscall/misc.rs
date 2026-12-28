//! Miscellaneous syscalls: `time_now`, `rng_fill`, `sys_info`, `timeline_op`, `mmap_anon`.

use alloc::vec;
use alloc::vec::Vec;
use chronocap_abi::*;
use chronocap_tcb::mmio;
use chronocap_tcb::mmu::PagePerms;

use crate::kernel::{Kernel, MAX_MMAP_PAGES_PER_PROC};
use crate::syscall::SysRet;

pub fn sys_time_now(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let clock_handle = args[0] as u32;
    match k.lookup_cap(pid, clock_handle, Some(ObjKind::Clock), Rights::TIME) {
        Ok(_) => SysRet::Ret(mmio::mtime() as i64),
        Err(e) => SysRet::Ret(e),
    }
}

pub fn sys_rng_fill(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let rng_handle = args[0] as u32;
    let buf_va = args[1];
    let len = (args[2] as usize).min(4096);
    match k.lookup_cap(pid, rng_handle, Some(ObjKind::Rng), Rights::RNG) {
        Ok(_) => {
            let mut tmp = vec![0u8; len];
            k.rng.fill_bytes(&mut tmp);
            match k.write_user_bytes(pid, buf_va, &tmp) {
                Ok(()) => SysRet::Ret(len as i64),
                Err(e) => SysRet::Ret(e),
            }
        }
        Err(e) => SysRet::Ret(e),
    }
}

pub fn sys_sys_info(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let info_handle = args[0] as u32;
    let query = args[1];
    let buf_va = args[2];
    let max_len = args[3] as usize;
    match k.lookup_cap(pid, info_handle, Some(ObjKind::SysInfo), Rights::SYS_INFO) {
        Ok(_) => {
            let text = k.format_sysinfo(query);
            let bytes = text.as_bytes();
            let n = bytes.len().min(max_len);
            match k.write_user_bytes(pid, buf_va, &bytes[..n]) {
                Ok(()) => SysRet::Ret(n as i64),
                Err(e) => SysRet::Ret(e),
            }
        }
        Err(e) => SysRet::Ret(e),
    }
}

pub fn sys_timeline_op(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let tl_handle = args[0] as u32;
    let op = args[1];
    let in_va = args[2];
    let in_len = args[3] as usize;
    let out_va = args[4];
    let out_len = (args[5] as usize).min(4096);

    if let Err(e) = k.lookup_cap(pid, tl_handle, Some(ObjKind::Timeline), Rights::SNAPSHOT) {
        return SysRet::Ret(e);
    }
    if op == TL_OP_POWEROFF {
        mmio::poweroff();
    }
    let input = if in_len > 0 {
        match k.read_user_bytes(pid, in_va, in_len) {
            Ok(v) => v,
            Err(e) => return SysRet::Ret(e),
        }
    } else {
        Vec::new()
    };

    let (arg_a, arg_b): (&[u8], &[u8]) = if let Some(sep) = input.iter().position(|&b| b == b'|') {
        (&input[..sep], &input[sep + 1..])
    } else {
        (&input[..], &[])
    };

    let mut out_buf = vec![0u8; out_len];
    let res = mmio::timeline_cmd(op, arg_a, arg_b, &mut out_buf);
    if res > 0 && matches!(op, TL_OP_LIST | TL_OP_HASH | TL_OP_DIFF | TL_OP_STATS) {
        let n = (res as usize).min(out_len);
        match k.write_user_bytes(pid, out_va, &out_buf[..n]) {
            Ok(()) => SysRet::Ret(n as i64),
            Err(e) => SysRet::Ret(e),
        }
    } else {
        SysRet::Ret(res)
    }
}

pub fn sys_mmap_anon(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let pages = args[0];
    let prot = args[1];
    if pages == 0 || pages > 256 {
        return SysRet::Ret(ERR_INVALID);
    }
    let read = (prot & PROT_READ) != 0;
    let write = (prot & PROT_WRITE) != 0;
    let exec = (prot & PROT_EXEC) != 0;
    if write && exec {
        return SysRet::Ret(ERR_WX_VIOLATION);
    }
    let perms = PagePerms { read, write, exec };
    let p = k.procs.get_mut(&pid).unwrap();
    if p.mmap_pages.saturating_add(pages) > MAX_MMAP_PAGES_PER_PROC {
        return SysRet::Ret(ERR_NO_MEM);
    }
    let base = p.next_mmap_va;
    let mut ok = Ok(());
    if let Some(sp) = p.space.as_mut() {
        for i in 0..pages {
            if let Err(e) = sp.map_page(base + i * PAGE_SIZE, perms) {
                ok = Err(e);
                break;
            }
        }
    } else {
        ok = Err(ERR_NO_MEM);
    }
    match ok {
        Ok(()) => {
            p.next_mmap_va = base + (pages + 1) * PAGE_SIZE; // +1 unmapped guard page
            p.mmap_pages += pages;
            SysRet::Ret(base as i64)
        }
        Err(e) => SysRet::Ret(e),
    }
}
