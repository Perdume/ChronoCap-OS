//! Table-Driven Syscall Dispatcher (100% Safe Rust).
//!
//! Adding a new syscall is a single entry in [`SYSCALL_TABLE`] plus its handler
//! function — no giant monolithic match statement. The live table is also
//! introspectable via `SYSINFO_SYSCALLS` (`syscalls` command in shell).

pub mod cap;
pub mod fs;
pub mod ipc;
pub mod misc;
pub mod proc;
pub mod svc;

use alloc::format;
use alloc::string::String;
use chronocap_abi::*;

use crate::kernel::Kernel;
use crate::proc::WaitKey;

pub enum SysRet {
    Ret(i64),
    Block(WaitKey),
    Exited,
}

pub struct SyscallDesc {
    pub num: u64,
    pub name: &'static str,
    pub handler: fn(&mut Kernel, u32, &[u64; 6]) -> SysRet,
}

pub static SYSCALL_TABLE: &[SyscallDesc] = &[
    SyscallDesc { num: SYS_EXIT, name: "exit", handler: proc::sys_exit },
    SyscallDesc { num: SYS_YIELD, name: "yield", handler: proc::sys_yield },
    SyscallDesc { num: SYS_CAP_LIST, name: "cap_list", handler: cap::sys_cap_list },
    SyscallDesc { num: SYS_CAP_DERIVE, name: "cap_derive", handler: cap::sys_cap_derive },
    SyscallDesc { num: SYS_CAP_REVOKE, name: "cap_revoke", handler: cap::sys_cap_revoke },
    SyscallDesc { num: SYS_CAP_DROP, name: "cap_drop", handler: cap::sys_cap_drop },
    SyscallDesc { num: SYS_READ, name: "read", handler: fs::sys_read },
    SyscallDesc { num: SYS_WRITE, name: "write", handler: fs::sys_write },
    SyscallDesc { num: SYS_DIR_LIST, name: "dir_list", handler: fs::sys_dir_list },
    SyscallDesc { num: SYS_DIR_OPEN, name: "dir_open", handler: fs::sys_dir_open },
    SyscallDesc { num: SYS_DIR_REMOVE, name: "dir_remove", handler: fs::sys_dir_remove },
    SyscallDesc { num: SYS_CHAN_CREATE, name: "chan_create", handler: ipc::sys_chan_create },
    SyscallDesc { num: SYS_CHAN_SEND, name: "chan_send", handler: ipc::sys_chan_send },
    SyscallDesc { num: SYS_CHAN_RECV, name: "chan_recv", handler: ipc::sys_chan_recv },
    SyscallDesc { num: SYS_SPAWN, name: "spawn", handler: proc::sys_spawn },
    SyscallDesc { num: SYS_WAIT, name: "wait", handler: proc::sys_wait },
    SyscallDesc { num: SYS_KILL, name: "kill", handler: proc::sys_kill },
    SyscallDesc { num: SYS_TIME_NOW, name: "time_now", handler: misc::sys_time_now },
    SyscallDesc { num: SYS_RNG_FILL, name: "rng_fill", handler: misc::sys_rng_fill },
    SyscallDesc { num: SYS_SYS_INFO, name: "sys_info", handler: misc::sys_sys_info },
    SyscallDesc { num: SYS_TIMELINE_OP, name: "timeline_op", handler: misc::sys_timeline_op },
    SyscallDesc { num: SYS_MMAP_ANON, name: "mmap_anon", handler: misc::sys_mmap_anon },
    SyscallDesc { num: SYS_GET_ARGS, name: "get_args", handler: proc::sys_get_args },
    SyscallDesc { num: SYS_SVC_REGISTER, name: "svc_register", handler: svc::sys_svc_register },
    SyscallDesc { num: SYS_SVC_CONNECT, name: "svc_connect", handler: svc::sys_svc_connect },
    SyscallDesc { num: SYS_SVC_LIST, name: "svc_list", handler: svc::sys_svc_list },
];

pub fn dispatch(k: &mut Kernel, pid: u32, num: u64, args: &[u64; 6]) -> SysRet {
    for desc in SYSCALL_TABLE {
        if desc.num == num {
            return (desc.handler)(k, pid, args);
        }
    }
    SysRet::Ret(ERR_INVALID)
}

pub fn format_syscall_table() -> String {
    let mut out = format!("Registered Syscalls ({} total):\n", SYSCALL_TABLE.len());
    out.push_str("NUM   NAME\n");
    for d in SYSCALL_TABLE {
        out.push_str(&format!("{:<5} {}\n", d.num, d.name));
    }
    out
}
