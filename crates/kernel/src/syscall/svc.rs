//! Service Registry syscalls: `svc_register`, `svc_connect`, `svc_list`.

use alloc::format;
use alloc::vec::Vec;
use chronocap_abi::*;

use crate::kernel::Kernel;
use crate::proc::WaitKey;
use crate::syscall::SysRet;

pub fn sys_svc_register(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let reg_handle = args[0] as u32;
    let name_va = args[1];
    let name_len = args[2] as usize;
    let chan_handle = args[3] as u32;

    if let Err(e) = k.lookup_cap(pid, reg_handle, Some(ObjKind::Registry), Rights::CREATE) {
        return SysRet::Ret(e);
    }
    let (chan_node, ep_id, _, _) = match k.lookup_cap(
        pid,
        chan_handle,
        Some(ObjKind::Channel),
        Rights::WRITE.union(Rights::GRANT),
    ) {
        Ok(v) => v,
        Err(e) => return SysRet::Ret(e),
    };
    let name_bytes = match k.read_user_bytes(pid, name_va, name_len) {
        Ok(b) => b,
        Err(e) => return SysRet::Ret(e),
    };
    let Ok(name) = core::str::from_utf8(&name_bytes) else {
        return SysRet::Ret(ERR_INVALID);
    };

    // Derive a dedicated WRITE-only endpoint capability held by the registry
    let held_node = match k.caps.derive(chan_node, Rights::WRITE, Some(name)) {
        Ok(n) => n,
        Err(e) => return SysRet::Ret(e),
    };
    k.caps.retain(held_node);

    match k.svc.register(name, ep_id, held_node, pid) {
        Ok(()) => SysRet::Ret(0),
        Err(e) => {
            k.caps.release(held_node);
            k.process_released_objects();
            SysRet::Ret(e)
        }
    }
}

pub fn sys_svc_connect(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let reg_handle = args[0] as u32;
    let name_va = args[1];
    let name_len = args[2] as usize;

    if let Err(e) = k.lookup_cap(pid, reg_handle, Some(ObjKind::Registry), Rights::READ) {
        return SysRet::Ret(e);
    }
    let name_bytes = match k.read_user_bytes(pid, name_va, name_len) {
        Ok(b) => b,
        Err(e) => return SysRet::Ret(e),
    };
    let Ok(name) = core::str::from_utf8(&name_bytes) else {
        return SysRet::Ret(ERR_INVALID);
    };

    let (svc_ep, svc_cap_node) = match k.svc.get(name) {
        Some(e) => (e.ep_id, e.cap_node),
        None => return SysRet::Ret(ERR_NOT_FOUND),
    };
    if let Err(e) = k.caps.check(svc_cap_node, Some(ObjKind::Channel), Rights::WRITE) {
        if let Some(stale) = k.svc.remove(name) {
            k.caps.release(stale.cap_node);
            k.process_released_objects();
        }
        return SysRet::Ret(e);
    }

    // Create isolated per-session channel pair (client end <-> server end)
    let (client_ep, server_ep) = k.ipc.create_pair();
    let sess_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::GRANT)
        .union(Rights::REVOKE);
    let client_node = k.caps.mint_root(
        client_ep,
        ObjKind::Channel,
        sess_rights,
        &format!("svc:{name}"),
    );
    let server_node = k.caps.mint_root(
        server_ep,
        ObjKind::Channel,
        sess_rights,
        &format!("sess:{name}"),
    );
    k.caps.retain(server_node); // held in-flight until server calls chan_recv

    let msg = Vec::from(b"CONNECT".as_slice());
    match k.ipc.send(svc_ep, msg, Some(server_node)) {
        Ok(listener_ep) => {
            k.svc.inc_connects(name);
            k.wake(WaitKey::Chan(listener_ep));
            let client_h = k.insert_cap_next(pid, client_node);
            SysRet::Ret(client_h as i64)
        }
        Err(e) => {
            // Roll back unused session endpoints
            k.caps.discard_unretained(client_node);
            k.caps.release(server_node);
            if e == ERR_CLOSED {
                if let Some(stale) = k.svc.remove(name) {
                    k.caps.release(stale.cap_node);
                }
            }
            k.process_released_objects();
            SysRet::Ret(if e == ERR_CLOSED { ERR_NOT_FOUND } else { e })
        }
    }
}

pub fn sys_svc_list(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let reg_handle = args[0] as u32;
    let buf_va = args[1];
    let max_len = args[2] as usize;

    if let Err(e) = k.lookup_cap(pid, reg_handle, Some(ObjKind::Registry), Rights::LIST) {
        return SysRet::Ret(e);
    }
    let text = k.svc.format_list();
    let bytes = text.as_bytes();
    let n = bytes.len().min(max_len);
    match k.write_user_bytes(pid, buf_va, &bytes[..n]) {
        Ok(()) => SysRet::Ret(n as i64),
        Err(e) => SysRet::Ret(e),
    }
}
