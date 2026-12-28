#![no_std]
#![no_main]

use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    let mut arg_buf = [0u8; 64];
    let n = get_args(&mut arg_buf);
    let mode = if n > 0 {
        core::str::from_utf8(&arg_buf[..n as usize]).unwrap_or("")
    } else {
        ""
    };

    match mode {
        "wx_mmap" => {
            println("[faulttest] Requesting RWX page via SYS_MMAP_ANON...");
            let r = mmap_anon(1, PROT_READ | PROT_WRITE | PROT_EXEC);
            if r == ERR_WX_VIOLATION {
                println("[PASS] Kernel rejected RWX mapping (EWXVIOL)");
                0
            } else {
                println("[FAIL] Kernel allowed RWX mapping!");
                1
            }
        }
        "kernel_read" => {
            println("[faulttest] Attempting illegal U-mode read of S-mode kernel memory (0x80200000)...");
            let ptr = 0x8020_0000 as *const u64;
            let val = unsafe { core::ptr::read_volatile(ptr) };
            print("[FAIL] Read kernel memory?! val=");
            print_hex_u64(val);
            println("");
            1
        }
        "wx_write" => {
            println("[faulttest] Attempting illegal write to own RX .text page (0x100000000)...");
            let ptr = 0x0000_0001_0000_0000 as *mut u32;
            unsafe { core::ptr::write_volatile(ptr, 0xdead_beef) };
            println("[FAIL] Overwrote RX code page?!");
            1
        }
        "nx_exec" => {
            println("[faulttest] Attempting to execute code placed on non-executable RW stack...");
            // RISC-V `ret` instruction = 0x0000_8067
            let mut stack_code: [u32; 2] = [0x0000_8067, 0x0000_0013];
            let fn_ptr: extern "C" fn() = unsafe { core::mem::transmute(stack_code.as_mut_ptr()) };
            fn_ptr();
            println("[FAIL] Executed RW stack page?!");
            1
        }
        _ => {
            println("usage: run faulttest <wx_mmap|kernel_read|wx_write|nx_exec>");
            0
        }
    }
}
