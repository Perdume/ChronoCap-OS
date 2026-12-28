//! Process Representation and Event-Driven Wait Keys (100% Safe Rust).

use alloc::string::String;
use alloc::vec::Vec;
use chronocap_tcb::mmu::UserSpace;
use chronocap_tcb::trap::TrapFrame;

use crate::cap::CSpace;

/// Deterministic wait event key used to index the kernel's wait queues.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WaitKey {
    Console,
    Chan(u32),
    Child(u32),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcState {
    Runnable,
    Blocked(WaitKey),
    Exited(i64),
}

pub struct Process {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub args: Vec<u8>,
    pub state: ProcState,
    pub trap_frame: TrapFrame,
    pub space: Option<UserSpace>,
    pub cspace: CSpace,
    pub next_mmap_va: u64,
    pub mmap_pages: u64,
    pub ticks_run: u64,
    pub fault_info: Option<String>,
}
