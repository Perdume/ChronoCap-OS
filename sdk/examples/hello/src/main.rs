#![no_std]
#![no_main]

//! External ChronoCap OS SDK Example App.
//!
//! Compiled independently of the kernel and InitFS, then installed at runtime
//! from a mounted host directory (`--mount <dir>`) via `cd @host; install hello`.

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    let args = args_string();
    let nums: Vec<u64> = (1..=10).map(|x| x * x).collect();
    let sum: u64 = nums.iter().sum();
    let line = format!(
        "Hello from an external SDK app! args=[{}] heap_squares_sum={}",
        args.trim(),
        sum
    );
    println(&line);
    0
}
