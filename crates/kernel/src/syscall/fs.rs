//! Console & VFS syscalls: `read`, `write`, `dir_list`, `dir_open`, `dir_remove`.

use alloc::vec;
use alloc::vec::Vec;
use chronocap_abi::*;
use chronocap_tcb::mmio;

use crate::kernel::Kernel;
use crate::proc::WaitKey;
use crate::syscall::SysRet;

pub fn sys_write(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let handle = args[0] as u32;
    let buf_va = args[1];
    let len = args[2] as usize;
    let mode = args[3];
    let ret = match k.lookup_cap(pid, handle, None, Rights::WRITE) {
        Ok((_, _, ObjKind::Console, _)) => match k.read_user_bytes(pid, buf_va, len) {
            Ok(bytes) => {
                for &b in &bytes {
                    mmio::uart_putc(b);
                }
                bytes.len() as i64
            }
            Err(e) => e,
        },
        Ok((_, obj_id, ObjKind::File, _)) => match k.read_user_bytes(pid, buf_va, len) {
            Ok(bytes) => {
                let append = mode == WRITE_APPEND;
                match k.vfs.write_file(obj_id, &bytes, append) {
                    Ok(n) => n as i64,
                    Err(e) => e,
                }
            }
            Err(e) => e,
        },
        Ok(_) => ERR_WRONG_KIND,
        Err(e) => e,
    };
    SysRet::Ret(ret)
}

pub fn sys_read(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let handle = args[0] as u32;
    let buf_va = args[1];
    let max_len = (args[2] as usize).min(65536);
    let offset = args[3];
    match k.lookup_cap(pid, handle, None, Rights::READ) {
        Ok((_, _, ObjKind::Console, _)) => {
            k.drain_uart();
            if k.console_rx.is_empty() {
                return SysRet::Block(WaitKey::Console);
            }
            let mut chunk = Vec::new();
            while chunk.len() < max_len {
                if let Some(b) = k.console_rx.pop_front() {
                    chunk.push(b);
                    if b == b'\n' || b == b'\r' {
                        break;
                    }
                } else {
                    break;
                }
            }
            match k.write_user_bytes(pid, buf_va, &chunk) {
                Ok(()) => SysRet::Ret(chunk.len() as i64),
                Err(e) => SysRet::Ret(e),
            }
        }
        Ok((_, obj_id, ObjKind::File, _)) => {
            let mut tmp = vec![0u8; max_len];
            match k.vfs.read_file(obj_id, offset, &mut tmp) {
                Ok(n) => match k.write_user_bytes(pid, buf_va, &tmp[..n]) {
                    Ok(()) => SysRet::Ret(n as i64),
                    Err(e) => SysRet::Ret(e),
                },
                Err(e) => SysRet::Ret(e),
            }
        }
        Ok(_) => SysRet::Ret(ERR_WRONG_KIND),
        Err(e) => SysRet::Ret(e),
    }
}

pub fn sys_dir_list(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let dir_handle = args[0] as u32;
    let buf_va = args[1];
    let max_len = args[2] as usize;
    let ret = match k.lookup_cap(pid, dir_handle, Some(ObjKind::Dir), Rights::LIST) {
        Ok((_, dir_id, _, _)) => match k.vfs.list_dir(dir_id) {
            Ok(listing) => {
                let b = listing.as_bytes();
                let n = b.len().min(max_len);
                match k.write_user_bytes(pid, buf_va, &b[..n]) {
                    Ok(()) => n as i64,
                    Err(e) => e,
                }
            }
            Err(e) => e,
        },
        Err(e) => e,
    };
    SysRet::Ret(ret)
}

pub fn sys_dir_open(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let dir_handle = args[0] as u32;
    let name_va = args[1];
    let name_len = args[2] as usize;
    let req_rights = Rights(args[3] as u32);
    let flags = args[4];

    let create_file = (flags & OPEN_CREATE_FILE) != 0;
    let create_dir = (flags & OPEN_CREATE_DIR) != 0;
    let truncate = (flags & OPEN_TRUNCATE) != 0;
    let mark_exec = (flags & OPEN_MARK_EXEC) != 0;

    let mut needed = Rights::NONE;
    if create_file || create_dir {
        needed = needed.union(Rights::CREATE);
    }
    if req_rights.contains(Rights::READ) {
        needed = needed.union(Rights::READ);
    }
    if req_rights.contains(Rights::WRITE) || truncate {
        needed = needed.union(Rights::WRITE);
    }
    if req_rights.contains(Rights::EXEC) {
        needed = needed.union(Rights::EXEC);
    }
    if mark_exec {
        needed = needed.union(Rights::CREATE).union(Rights::EXEC);
    }

    let ret = match k.lookup_cap(pid, dir_handle, Some(ObjKind::Dir), needed) {
        Ok((dir_node_id, dir_id, _, dir_rights)) => match k.read_user_bytes(pid, name_va, name_len) {
            Ok(name_bytes) => match core::str::from_utf8(&name_bytes) {
                Ok(name) => match k.vfs.open(dir_id, name, flags) {
                    Ok((child_id, child_kind)) => {
                        let mut granted = req_rights.intersect(dir_rights);
                        if child_kind == ObjKind::File
                            && granted.contains(Rights::EXEC)
                            && !k.vfs.is_exec(child_id)
                        {
                            granted = Rights(granted.0 & !Rights::EXEC.0);
                        }
                        match k.caps.derive_sub_object(
                            dir_node_id,
                            child_id,
                            child_kind,
                            granted,
                            name,
                        ) {
                            Ok(new_node) => k.insert_cap_next(pid, new_node) as i64,
                            Err(e) => {
                                // Ensure backend handle isn't leaked if cap derivation failed
                                if k.caps.obj_ref_count(child_kind, child_id) == 0 {
                                    k.vfs.release_obj(child_kind, child_id);
                                }
                                e
                            }
                        }
                    }
                    Err(e) => e,
                },
                Err(_) => ERR_INVALID,
            },
            Err(e) => e,
        },
        Err(e) => e,
    };
    SysRet::Ret(ret)
}

pub fn sys_dir_remove(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let dir_handle = args[0] as u32;
    let name_va = args[1];
    let name_len = args[2] as usize;
    let ret = match k.lookup_cap(pid, dir_handle, Some(ObjKind::Dir), Rights::DELETE) {
        Ok((_, dir_id, _, _)) => match k.read_user_bytes(pid, name_va, name_len) {
            Ok(name_bytes) => match core::str::from_utf8(&name_bytes) {
                Ok(name) => match k.vfs.remove(dir_id, name) {
                    Ok(()) => 0,
                    Err(e) => e,
                },
                Err(_) => ERR_INVALID,
            },
            Err(e) => e,
        },
        Err(e) => e,
    };
    SysRet::Ret(ret)
}
