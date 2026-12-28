#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use chronocap_userlib::*;

fn run_child() -> i64 {
    // 1. Open and write a file, intentionally leaking the file capability handle
    let fh = dir_open(
        CAP_WORKDIR,
        "stress_tmp",
        Rights::READ.union(Rights::WRITE),
        OPEN_CREATE_FILE | OPEN_TRUNCATE,
    );
    if fh >= 0 {
        let _ = write(fh as u32, b"stress-child-payload");
    }

    // 2. Create an IPC channel pair and send an in-flight capability to ourselves,
    //    intentionally leaving it unread and unclosed on exit!
    if let Ok((a, _b)) = chan_create() {
        let _ = chan_send(a, b"orphan-msg", Some(a));
    }

    // 3. Allocate 4 anonymous pages and dirty every page
    let va = mmap_anon(4, PROT_READ | PROT_WRITE);
    if va > 0 {
        for p in 0..4u64 {
            let ptr = (va as u64 + p * PAGE_SIZE) as *mut u8;
            unsafe {
                core::ptr::write_volatile(ptr, (0xA0 + p) as u8);
            }
        }
    }

    // 4. Derive extra capabilities without dropping them
    let _ = cap_derive(CAP_WORKDIR, Rights::READ.union(Rights::LIST));
    let _ = cap_derive(CAP_WORKDIR, Rights::READ);
    0
}

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    let args = args_string();
    let trimmed = args.trim();
    if trimmed == "child" {
        return run_child();
    }

    let mut rounds: u32 = 40;
    let mut conc: u32 = 8;
    let mut it = trimmed.split_whitespace();
    if let Some(r) = it.next().and_then(parse_u32) {
        if r > 0 {
            rounds = r;
        }
    }
    if let Some(c) = it.next().and_then(parse_u32) {
        if c > 0 {
            conc = c.min(64);
        }
    }

    let self_bin = dir_open(CAP_BINDIR, "stress", Rights::READ.union(Rights::EXEC), 0);
    if self_bin < 0 {
        uprintln!("[stress] FAIL: could not open self binary ({})", err_name(self_bin));
        return 1;
    }

    let transfers = [
        CapTransfer {
            parent_handle: CAP_CONSOLE,
            rights: Rights::WRITE.0,
            child_handle: CAP_CONSOLE,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_WORKDIR,
            rights: Rights::READ
                .union(Rights::WRITE)
                .union(Rights::CREATE)
                .union(Rights::DELETE)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE)
                .0,
            child_handle: CAP_WORKDIR,
            flags: 0,
        },
    ];

    let mut total_spawned: u32 = 0;
    let mut handles: Vec<u32> = Vec::with_capacity(conc as usize);

    for _ in 0..rounds {
        handles.clear();
        for _ in 0..conc {
            let ph = spawn(self_bin as u32, &transfers, "child");
            if ph < 0 {
                uprintln!("[stress] FAIL: spawn failed at #{} ({})", total_spawned, err_name(ph));
                for &h in &handles {
                    let _ = wait(h);
                    let _ = cap_drop(h);
                }
                let _ = cap_drop(self_bin as u32);
                return 1;
            }
            handles.push(ph as u32);
            total_spawned += 1;
        }
        for &h in &handles {
            if let Err(e) = wait(h) {
                uprintln!("[stress] FAIL: wait failed ({})", err_name(e));
                let _ = cap_drop(h);
                let _ = cap_drop(self_bin as u32);
                return 1;
            }
            let _ = cap_drop(h);
        }
    }

    let _ = cap_drop(self_bin as u32);
    let _ = dir_remove(CAP_WORKDIR, "stress_tmp");

    uprintln!("STRESS_OK spawned={}", total_spawned);
    0
}
