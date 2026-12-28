#![no_std]

//! ChronoCap Framekernel TCB (Trusted Computing Base).
//!
//! This crate isolates 100% of the kernel's `unsafe` hardware code:
//! boot assembly, Sv39 MMU, physical frame allocator, kernel heap, MMIO, and U-mode traps.
//! The entire rest of the OS (`chronocap-kernel`) compiles with `#![forbid(unsafe_code)]`.

extern crate alloc;

pub mod frame;
pub mod mmio;
pub mod mmu;
pub mod trap;

use core::panic::PanicInfo;

extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __kernel_end: u8;
    fn chronocap_kernel_main() -> !;
}

#[no_mangle]
pub extern "C" fn chronocap_tcb_boot() -> ! {
    let text_start = core::ptr::addr_of!(__text_start) as u64;
    let text_end = core::ptr::addr_of!(__text_end) as u64;
    let rodata_end = core::ptr::addr_of!(__rodata_end) as u64;
    let kernel_end = core::ptr::addr_of!(__kernel_end) as u64;

    // Discover physical RAM size from the hardware Device Table (bare mode)
    let ram_size = mmio::discover_ram_size();
    let heap_start = (kernel_end + chronocap_abi::PAGE_SIZE - 1) & !(chronocap_abi::PAGE_SIZE - 1);
    let min_heap = if ram_size >= 32 * 1024 * 1024 {
        6 * 1024 * 1024
    } else {
        4 * 1024 * 1024
    };
    let max_heap = if ram_size >= 512 * 1024 * 1024 {
        32 * 1024 * 1024
    } else {
        16 * 1024 * 1024
    };
    let heap_size = (((ram_size / 16) as usize).clamp(min_heap, max_heap))
        & !(chronocap_abi::PAGE_SIZE as usize - 1);
    let frames_start = heap_start + heap_size as u64;

    frame::init_heap(heap_start, heap_size);
    frame::init_frames(frames_start, ram_size);
    mmu::init_kernel_mmu(text_start, text_end, rodata_end, ram_size);

    unsafe { chronocap_kernel_main() }
}

#[no_mangle]
pub extern "C" fn chronocap_tcb_kernel_trap(scause: u64, sepc: u64, stval: u64) -> ! {
    mmio::uart_puts("\n[TCB FATAL KERNEL TRAP] scause=0x");
    print_hex(scause);
    mmio::uart_puts(" sepc=0x");
    print_hex(sepc);
    mmio::uart_puts(" stval=0x");
    print_hex(stval);
    mmio::uart_puts("\n");
    mmio::poweroff()
}

fn print_hex(mut v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [b'0'; 16];
    for i in (0..16).rev() {
        buf[i] = HEX[(v & 0xf) as usize];
        v >>= 4;
    }
    for &b in &buf {
        mmio::uart_putc(b);
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    mmio::uart_puts("\n[KERNEL PANIC] ");
    if let Some(loc) = info.location() {
        mmio::uart_puts(loc.file());
        mmio::uart_puts("\n");
    }
    mmio::poweroff()
}
