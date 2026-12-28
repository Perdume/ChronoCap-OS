//! IPC channel syscalls: `chan_create`, `chan_send`, `chan_recv`.

use chronocap_abi::*;

use crate::kernel::Kernel;
use crate::proc::WaitKey;
use crate::syscall::SysRet;

pub fn sys_chan_create(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let out_pair_va = args[0];
    let (ep_a, ep_b) = k.ipc.create_pair();
    let chan_rights = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::GRANT)
        .union(Rights::REVOKE);
    let node_a = k.caps.mint_root(ep_a, ObjKind::Channel, chan_rights, "chan-A");
    let node_b = k.caps.mint_root(ep_b, ObjKind::Channel, chan_rights, "chan-B");
    let ha = k.insert_cap_next(pid, node_a);
    let hb = k.insert_cap_next(pid, node_b);

    let mut pair = [0u8; 8];
    pair[0..4].copy_from_slice(&ha.to_le_bytes());
    pair[4..8].copy_from_slice(&hb.to_le_bytes());
    match k.write_user_bytes(pid, out_pair_va, &pair) {
        Ok(()) => SysRet::Ret(0),
        Err(e) => {
            let _ = k.drop_cap_handle(pid, ha);
            let _ = k.drop_cap_handle(pid, hb);
            SysRet::Ret(e)
        }
    }
}

pub fn sys_chan_send(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let chan_handle = args[0] as u32;
    let data_va = args[1];
    let data_len = args[2] as usize;
    let pass_handle = args[3];

    let (_, ep_id, _, _) = match k.lookup_cap(pid, chan_handle, Some(ObjKind::Channel), Rights::WRITE) {
        Ok(v) => v,
        Err(e) => return SysRet::Ret(e),
    };

    let data = match k.read_user_bytes(pid, data_va, data_len) {
        Ok(d) => d,
        Err(e) => return SysRet::Ret(e),
    };

    let cap_opt = if pass_handle == CAP_NONE {
        None
    } else {
        match k.lookup_cap(pid, pass_handle as u32, None, Rights::GRANT) {
            Ok((src_node, _, _, src_rights)) => match k.caps.derive(src_node, src_rights, None) {
                Ok(derived) => {
                    k.caps.retain(derived); // held in-flight by IPC message
                    Some(derived)
                }
                Err(e) => return SysRet::Ret(e),
            },
            Err(e) => return SysRet::Ret(e),
        }
    };

    match k.ipc.send(ep_id, data, cap_opt) {
        Ok(peer_id) => {
            k.wake(WaitKey::Chan(peer_id));
            SysRet::Ret(0)
        }
        Err(e) => {
            if let Some(node) = cap_opt {
                k.caps.release(node);
                k.process_released_objects();
            }
            SysRet::Ret(e)
        }
    }
}

pub fn sys_chan_recv(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let chan_handle = args[0] as u32;
    let buf_va = args[1];
    let max_len = args[2] as usize;
    let out_cap_va = args[3];
    let flags = args[4];

    let (_, ep_id, _, _) = match k.lookup_cap(pid, chan_handle, Some(ObjKind::Channel), Rights::READ) {
        Ok(v) => v,
        Err(e) => return SysRet::Ret(e),
    };

    match k.ipc.try_recv(ep_id) {
        Ok(Some(msg)) => {
            let n = msg.data.len().min(max_len);
            if let Err(e) = k.write_user_bytes(pid, buf_va, &msg.data[..n]) {
                if let Some(node_id) = msg.transferred_cap_node {
                    k.caps.release(node_id);
                    k.process_released_objects();
                }
                return SysRet::Ret(e);
            }
            // Ownership of the in-flight holder reference transfers directly to receiver's CSpace.
            let cap_handle = match msg.transferred_cap_node {
                Some(node_id) => k.procs.get_mut(&pid).unwrap().cspace.insert_next(node_id) as u64,
                None => CAP_NONE,
            };
            if out_cap_va != 0 {
                let _ = k.write_user_bytes(pid, out_cap_va, &cap_handle.to_le_bytes());
            }
            SysRet::Ret(n as i64)
        }
        Ok(None) => {
            if (flags & RECV_NONBLOCK) != 0 {
                SysRet::Ret(ERR_WOULD_BLOCK)
            } else {
                SysRet::Block(WaitKey::Chan(ep_id))
            }
        }
        Err(e) => SysRet::Ret(e),
    }
}
