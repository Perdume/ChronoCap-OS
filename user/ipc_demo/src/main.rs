#![no_std]
#![no_main]

use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    println("=== [ipc_demo] Cross-Process Capability Transfer & Live Revocation ===");

    // 1. Create a secret file in workdir
    let secret_h = dir_open(
        CAP_WORKDIR,
        "ipc_secret.txt",
        Rights::READ.union(Rights::WRITE).union(Rights::GRANT).union(Rights::REVOKE),
        OPEN_CREATE_FILE | OPEN_TRUNCATE,
    );
    if secret_h < 0 {
        print("[FAIL] create secret file: ");
        println(err_name(secret_h));
        return 1;
    }
    let _ = write(secret_h as u32, b"CHRONOCAP-TOP-SECRET-42");

    // 2. Derive a read-only + grantable + revocable handle to pass to worker
    let ro_share = cap_derive(
        secret_h as u32,
        Rights::READ.union(Rights::GRANT).union(Rights::REVOKE),
    );
    if ro_share < 0 {
        println("[FAIL] derive ro_share");
        return 1;
    }

    // 3. Create IPC channel pair
    let (chan_a, chan_b) = match chan_create() {
        Ok(p) => p,
        Err(e) => {
            print("[FAIL] chan_create: ");
            println(err_name(e));
            return 1;
        }
    };

    // 4. Spawn ipc_worker with ZERO filesystem capabilities (only console + chan_b!)
    let worker_bin = dir_open(CAP_BINDIR, "ipc_worker", Rights::READ.union(Rights::EXEC), 0);
    if worker_bin < 0 {
        println("[FAIL] open ipc_worker");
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
            parent_handle: chan_b,
            rights: Rights::READ.union(Rights::WRITE).0,
            child_handle: CAP_EXTRA0,
            flags: 0,
        },
    ];
    let worker_proc = spawn(worker_bin as u32, &transfers, "");
    let _ = cap_drop(worker_bin as u32);
    if worker_proc < 0 {
        print("[FAIL] spawn ipc_worker: ");
        println(err_name(worker_proc));
        return 1;
    }
    println("[ipc_demo] Spawned ipc_worker with ZERO filesystem capabilities.");

    // 5. Transfer read-only file capability over IPC channel
    let s1 = chan_send(chan_a, b"READ_NOW", Some(ro_share as u32));
    if s1 < 0 {
        println("[FAIL] chan_send capability");
        return 1;
    }
    let mut reply = [0u8; 128];
    match chan_recv(chan_a, &mut reply) {
        Ok((n, _)) => {
            let txt = core::str::from_utf8(&reply[..n]).unwrap_or("");
            print("[ipc_demo] Worker replied: ");
            println(txt);
            if txt != "READ_OK:CHRONOCAP-TOP-SECRET-42" {
                println("[FAIL] Unexpected worker read response");
                return 1;
            }
            println("[PASS] 1. Sandboxed worker read secret ONLY via IPC-transferred RO capability");
        }
        Err(_) => return 1,
    }

    // 6. Revoke `ro_share` in parent -> worker's derived handle is IMMEDIATELY invalidated!
    let rev = cap_revoke(ro_share as u32);
    print("[ipc_demo] Parent revoked ro_share (");
    print_i64(rev);
    println(" nodes invalidated). Asking worker to read again...");

    let _ = chan_send(chan_a, b"READ_AGAIN", None);
    match chan_recv(chan_a, &mut reply) {
        Ok((n, _)) => {
            let txt = core::str::from_utf8(&reply[..n]).unwrap_or("");
            print("[ipc_demo] Worker replied: ");
            println(txt);
            if txt == "REVOKED_OK" {
                println("[PASS] 2. Live cross-process revocation blocked worker immediately (EREVOKED)");
            } else {
                println("[FAIL] Worker was still able to read after revocation!");
                return 1;
            }
        }
        Err(_) => return 1,
    }

    let _ = wait(worker_proc as u32);
    let _ = dir_remove(CAP_WORKDIR, "ipc_secret.txt");
    println("=== [ipc_demo] ALL PASSED ===");
    0
}
