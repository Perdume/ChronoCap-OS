//! Capability syscalls: `cap_list`, `cap_derive`, `cap_revoke`, `cap_drop`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;

use crate::cap::format_rights;
use crate::kernel::Kernel;
use crate::syscall::SysRet;

pub fn sys_cap_list(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let buf_va = args[0];
    let max_len = args[1] as usize;
    let entries: Vec<(u32, u32)> = k
        .procs
        .get(&pid)
        .map(|p| p.cspace.iter().map(|(&h, &n)| (h, n)).collect())
        .unwrap_or_default();
    let mut text = String::from("HANDLE  KIND      RIGHTS         NODE  PARENT  STATUS   LABEL\n");
    for (handle, node_id) in entries {
        if let Some(n) = k.caps.get(node_id) {
            let rights_s = format_rights(n.rights);
            let parent_s = match n.parent {
                Some(p) => format!("#{}", p),
                None => String::from("root"),
            };
            let status = if n.revoked { "REVOKED" } else { "active" };
            text.push_str(&format!(
                "{:<7} {:<9} {:<14} #{:<4} {:<7} {:<8} {}\n",
                handle,
                n.kind.as_str(),
                rights_s,
                n.id,
                parent_s,
                status,
                n.label
            ));
        }
    }
    let bytes = text.as_bytes();
    let n = bytes.len().min(max_len);
    match k.write_user_bytes(pid, buf_va, &bytes[..n]) {
        Ok(()) => SysRet::Ret(n as i64),
        Err(e) => SysRet::Ret(e),
    }
}

pub fn sys_cap_derive(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let src_handle = args[0] as u32;
    let new_rights = Rights(args[1] as u32);
    let ret = match k.lookup_cap(pid, src_handle, None, Rights::NONE) {
        Ok((node_id, _, _, _)) => match k.caps.derive(node_id, new_rights, None) {
            Ok(new_node) => k.insert_cap_next(pid, new_node) as i64,
            Err(e) => e,
        },
        Err(e) => e,
    };
    SysRet::Ret(ret)
}

pub fn sys_cap_revoke(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let handle = args[0] as u32;
    let ret = match k.lookup_cap(pid, handle, None, Rights::REVOKE) {
        Ok((node_id, _, _, _)) => match k.caps.revoke(node_id) {
            Ok(cnt) => cnt as i64,
            Err(e) => e,
        },
        Err(e) => e,
    };
    SysRet::Ret(ret)
}

pub fn sys_cap_drop(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let handle = args[0] as u32;
    match k.drop_cap_handle(pid, handle) {
        Ok(()) => SysRet::Ret(0),
        Err(e) => SysRet::Ret(e),
    }
}
