#![no_std]
#![no_main]

extern crate chronocap_tcb;

#[no_mangle]
pub extern "C" fn chronocap_kernel_main() -> ! {
    chronocap_kernel::kernel_main()
}
