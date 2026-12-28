#![no_std]
#![no_main]

use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    println("[init] PID 1 running in RV64 U-mode (Sv39 isolated, zero ambient authority).");
    println("[init] Delegating explicit capabilities to /bin/sh...");

    let sh_cap = dir_open(CAP_BINDIR, "sh", Rights::READ.union(Rights::EXEC), 0);
    if sh_cap < 0 {
        print("[init] ERROR: failed to open /bin/sh: ");
        println(err_name(sh_cap));
        let _ = timeline_op(CAP_TIMELINE, TL_OP_POWEROFF, "", &mut []);
        return -1;
    }

    let dir_rw = Rights::READ
        .union(Rights::WRITE)
        .union(Rights::CREATE)
        .union(Rights::DELETE)
        .union(Rights::LIST)
        .union(Rights::GRANT)
        .union(Rights::REVOKE);

    let transfers = [
        CapTransfer {
            parent_handle: CAP_CONSOLE,
            rights: Rights::READ.union(Rights::WRITE).union(Rights::GRANT).0,
            child_handle: CAP_CONSOLE,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_WORKDIR,
            rights: dir_rw.0,
            child_handle: CAP_WORKDIR,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_BINDIR,
            rights: Rights::READ
                .union(Rights::EXEC)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .0,
            child_handle: CAP_BINDIR,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_CLOCK,
            rights: Rights::TIME.union(Rights::GRANT).0,
            child_handle: CAP_CLOCK,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_RNG,
            rights: Rights::RNG.union(Rights::GRANT).0,
            child_handle: CAP_RNG,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_TIMELINE,
            rights: Rights::SNAPSHOT.union(Rights::GRANT).0,
            child_handle: CAP_TIMELINE,
            flags: 0,
        },
        CapTransfer {
            parent_handle: CAP_SYSINFO,
            rights: Rights::SYS_INFO.union(Rights::GRANT).0,
            child_handle: CAP_SYSINFO,
            flags: 0,
        },
        // Optional host directory (present only when machine booted with --mount)
        CapTransfer {
            parent_handle: CAP_HOSTDIR,
            rights: dir_rw.0,
            child_handle: CAP_HOSTDIR,
            flags: CT_OPTIONAL,
        },
        // Userspace service registry
        CapTransfer {
            parent_handle: CAP_REGISTRY,
            rights: Rights::READ
                .union(Rights::CREATE)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE)
                .0,
            child_handle: CAP_REGISTRY,
            flags: 0,
        },
        // Writable @apps directory for externally installed SDK binaries
        CapTransfer {
            parent_handle: CAP_APPSDIR,
            rights: dir_rw.union(Rights::EXEC).0,
            child_handle: CAP_APPSDIR,
            flags: 0,
        },
    ];

    let proc_cap = spawn(sh_cap as u32, &transfers, "");
    let _ = cap_drop(sh_cap as u32);
    if proc_cap < 0 {
        print("[init] ERROR: failed to spawn sh: ");
        println(err_name(proc_cap));
        let _ = timeline_op(CAP_TIMELINE, TL_OP_POWEROFF, "", &mut []);
        return -1;
    }

    let _ = wait(proc_cap as u32);
    let _ = cap_drop(proc_cap as u32);
    println("[init] Shell exited. Shutting down ChronoCap OS cleanly.");
    let _ = timeline_op(CAP_TIMELINE, TL_OP_POWEROFF, "", &mut []);
    0
}
