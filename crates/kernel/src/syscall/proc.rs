//! Process lifecycle syscalls: `exit`, `yield`, `get_args`, `spawn`, `wait`, `kill`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;
use chronocap_tcb::trap::TrapFrame;

use crate::cap::CSpace;
use crate::elf::load_user_elf;
use crate::kernel::{Kernel, MAX_PROCS};
use crate::proc::{ProcState, Process, WaitKey};
use crate::syscall::SysRet;

pub fn sys_exit(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    k.terminate_process(pid, args[0] as i64, None);
    SysRet::Exited
}

pub fn sys_yield(_k: &mut Kernel, _pid: u32, _args: &[u64; 6]) -> SysRet {
    SysRet::Ret(0)
}

pub fn sys_get_args(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let buf_va = args[0];
    let max_len = args[1] as usize;
    let proc_args = k.procs.get(&pid).map(|p| p.args.clone()).unwrap_or_default();
    let n = proc_args.len().min(max_len);
    match k.write_user_bytes(pid, buf_va, &proc_args[..n]) {
        Ok(()) => SysRet::Ret(n as i64),
        Err(e) => SysRet::Ret(e),
    }
}

pub fn sys_spawn(k: &mut Kernel, parent_pid: u32, args: &[u64; 6]) -> SysRet {
    let bin_handle = args[0] as u32;
    let transfers_va = args[1];
    let transfers_count = args[2] as usize;
    let args_va = args[3];
    let args_len = args[4] as usize;

    if k.procs.len() >= MAX_PROCS {
        return SysRet::Ret(ERR_FULL);
    }
    if transfers_count > 32 || args_len > 1024 {
        return SysRet::Ret(ERR_INVALID);
    }

    let (bin_node_id, file_id, _, _) =
        match k.lookup_cap(parent_pid, bin_handle, Some(ObjKind::File), Rights::EXEC) {
            Ok(v) => v,
            Err(e) => return SysRet::Ret(e),
        };
    let bin_label = k
        .caps
        .get(bin_node_id)
        .map(|n| n.label.clone())
        .unwrap_or_else(|| String::from("proc"));

    // Read ELF image (up to 8 MiB)
    let elf_bytes = match k.vfs.read_whole_file(file_id, 8 * 1024 * 1024) {
        Ok(b) => b,
        Err(e) => return SysRet::Ret(e),
    };

    let proc_args = if args_len > 0 {
        match k.read_user_bytes(parent_pid, args_va, args_len) {
            Ok(a) => a,
            Err(e) => return SysRet::Ret(e),
        }
    } else {
        Vec::new()
    };

    let t_size = core::mem::size_of::<CapTransfer>();
    let raw_transfers = if transfers_count > 0 {
        match k.read_user_bytes(parent_pid, transfers_va, transfers_count * t_size) {
            Ok(b) => b,
            Err(e) => return SysRet::Ret(e),
        }
    } else {
        Vec::new()
    };

    let mut child_cspace = CSpace::new();
    let rollback = |k: &mut Kernel, mut cs: CSpace| {
        for node in cs.drain_all() {
            k.caps.release(node);
        }
        k.process_released_objects();
    };

    for i in 0..transfers_count {
        let base = i * t_size;
        let parent_h = u32::from_le_bytes(raw_transfers[base..base + 4].try_into().unwrap());
        let req_rights = Rights(u32::from_le_bytes(raw_transfers[base + 4..base + 8].try_into().unwrap()));
        let child_h = u32::from_le_bytes(raw_transfers[base + 8..base + 12].try_into().unwrap());
        let ct_flags = u32::from_le_bytes(raw_transfers[base + 12..base + 16].try_into().unwrap());

        let (parent_node, _, _, _) = match k.lookup_cap(parent_pid, parent_h, None, Rights::GRANT) {
            Ok(v) => v,
            Err(ERR_NO_CAP) if (ct_flags & CT_OPTIONAL) != 0 => continue,
            Err(e) => {
                rollback(k, child_cspace);
                return SysRet::Ret(e);
            }
        };
        let derived = match k.caps.derive(parent_node, req_rights, None) {
            Ok(n) => n,
            Err(e) => {
                rollback(k, child_cspace);
                return SysRet::Ret(e);
            }
        };
        k.caps.retain(derived);
        if let Some(old) = child_cspace.insert_at(child_h, derived) {
            k.caps.release(old);
        }
    }

    let loaded = match load_user_elf(&elf_bytes) {
        Ok(l) => l,
        Err(e) => {
            rollback(k, child_cspace);
            return SysRet::Ret(e);
        }
    };

    let child_pid = k.next_pid;
    k.next_pid += 1;

    let proc = Process {
        pid: child_pid,
        parent_pid,
        name: bin_label,
        args: proc_args,
        state: ProcState::Runnable,
        trap_frame: TrapFrame::new(loaded.entry_pc, loaded.user_sp),
        space: Some(loaded.space),
        cspace: child_cspace,
        next_mmap_va: USER_MMAP_BASE,
        mmap_pages: 0,
        ticks_run: 0,
        fault_info: None,
    };
    k.procs.insert(child_pid, proc);
    k.run_queue.push_back(child_pid);

    let pnode = k.caps.mint_root(
        child_pid,
        ObjKind::Process,
        Rights::WAIT
            .union(Rights::KILL)
            .union(Rights::GRANT)
            .union(Rights::REVOKE),
        &format!("pid:{}", child_pid),
    );
    let ph = k.insert_cap_next(parent_pid, pnode);
    SysRet::Ret(ph as i64)
}

pub fn sys_wait(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let proc_handle = args[0] as u32;
    let code_va = args[1];
    let flags = args[2];

    let (_, child_pid, _, _) = match k.lookup_cap(pid, proc_handle, Some(ObjKind::Process), Rights::WAIT) {
        Ok(v) => v,
        Err(e) => return SysRet::Ret(e),
    };

    let state = k.procs.get(&child_pid).map(|c| c.state);
    match state {
        Some(ProcState::Exited(code)) => {
            k.procs.remove(&child_pid);
            if code_va != 0 {
                let _ = k.write_user_bytes(pid, code_va, &code.to_le_bytes());
            }
            SysRet::Ret(child_pid as i64)
        }
        Some(_) => {
            if (flags & WAIT_NOHANG) != 0 {
                SysRet::Ret(ERR_WOULD_BLOCK)
            } else {
                SysRet::Block(WaitKey::Child(child_pid))
            }
        }
        None => SysRet::Ret(ERR_NOT_FOUND),
    }
}

pub fn sys_kill(k: &mut Kernel, pid: u32, args: &[u64; 6]) -> SysRet {
    let proc_handle = args[0] as u32;
    let (_, target_pid, _, _) =
        match k.lookup_cap(pid, proc_handle, Some(ObjKind::Process), Rights::KILL) {
            Ok(v) => v,
            Err(e) => return SysRet::Ret(e),
        };

    match k.procs.get(&target_pid).map(|p| p.state) {
        None | Some(ProcState::Exited(_)) => SysRet::Ret(ERR_NOT_FOUND),
        Some(_) => {
            k.terminate_process(target_pid, -9, Some(String::from("KILLED")));
            if target_pid == pid {
                SysRet::Exited
            } else {
                SysRet::Ret(0)
            }
        }
    }
}
