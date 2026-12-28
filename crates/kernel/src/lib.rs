#![no_std]
#![forbid(unsafe_code)]

//! ChronoCap OS Safe Framekernel Core (`#![forbid(unsafe_code)]`).
//!
//! 100% of kernel policy, capability enforcement & GC, pluggable VFS, ELF64 loading,
//! IPC capability transfer, userspace service registry, device discovery,
//! event-driven scheduling, and table-driven syscall dispatch compile with
//! `#![forbid(unsafe_code)]`. All hardware/MMU/trap `unsafe` code is isolated
//! inside `chronocap-tcb`.

extern crate alloc;

pub mod cap;
pub mod det;
pub mod devices;
pub mod elf;
pub mod fs;
pub mod hostfs;
pub mod ipc;
pub mod kernel;
pub mod proc;
pub mod svc;
pub mod syscall;
pub mod vfs;

use alloc::format;
use chronocap_tcb::frame::{frame_stats, heap_stats};
use chronocap_tcb::mmio;

use crate::kernel::Kernel;

pub fn kernel_main() -> ! {
    mmio::uart_puts("\n");
    mmio::uart_puts("================================================================\n");
    mmio::uart_puts("  ChronoCap OS v0.2 (RV64IMAC Bare-Metal Rust Framekernel)\n");
    mmio::uart_puts("  Zero-Trust Capabilities | Pluggable VFS/Devices | Time-Travel\n");
    mmio::uart_puts("================================================================\n");
    let (uf, tf) = frame_stats();
    let (_, heap_total) = heap_stats();
    let mut kernel = Kernel::new();
    let msg = format!(
        "[kernel] Sv39 MMU active (kernel W^X + 2MiB megapages) | Safe core: #![forbid(unsafe_code)]\n\
         [kernel] Physical frames: {} free ({} KiB) | Dynamic heap: {} KiB | Devices: {} | Syscalls: {}\n\
         [kernel] Deterministic tick: {}\n",
        tf - uf,
        (tf - uf) * 4,
        heap_total / 1024,
        kernel.devices.devices.len(),
        syscall::SYSCALL_TABLE.len(),
        mmio::mtime()
    );
    mmio::uart_puts(&msg);

    kernel.boot_init();
    kernel.run_loop()
}
