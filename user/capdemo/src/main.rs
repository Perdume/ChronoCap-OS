#![no_std]
#![no_main]

use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    println("=== [capdemo] Zero-Trust Capability Security Suite ===");
    let mut pass = 0u64;
    let mut fail = 0u64;

    // 1. Forged handle must fail with ENOCAP
    let r1 = dir_list(99, &mut [0u8; 64]);
    if r1 == ERR_NO_CAP {
        println("[PASS] 1. Forged handle #99 rejected (ENOCAP)");
        pass += 1;
    } else {
        print("[FAIL] 1. Expected ENOCAP, got ");
        println(err_name(r1));
        fail += 1;
    }

    // 2. Path traversal escape ("../bin") must fail with EESCAPE
    let r2 = dir_open(CAP_WORKDIR, "../bin", Rights::READ, 0);
    if r2 == ERR_PATH_ESCAPE {
        println("[PASS] 2. Upward path traversal '../bin' blocked (EESCAPE)");
        pass += 1;
    } else {
        print("[FAIL] 2. Expected EESCAPE, got ");
        println(err_name(r2));
        fail += 1;
    }

    // 3. No ambient Timeline capability (shell did not grant CAP_TIMELINE to child!)
    let r3 = timeline_op(CAP_TIMELINE, TL_OP_SNAP, "rogue", &mut []);
    if r3 == ERR_NO_CAP {
        println("[PASS] 3. Unprivileged child blocked from Timeline snapshot (ENOCAP)");
        pass += 1;
    } else {
        print("[FAIL] 3. Expected ENOCAP on timeline, got ");
        println(err_name(r3));
        fail += 1;
    }

    // 4. Monotonic attenuation: derive read-only workdir, try to escalate to WRITE -> EDENIED
    let ro_dir = cap_derive(CAP_WORKDIR, Rights::READ.union(Rights::LIST).union(Rights::REVOKE));
    if ro_dir >= 0 {
        let esc = cap_derive(ro_dir as u32, Rights::READ.union(Rights::WRITE));
        let create_attempt = dir_open(ro_dir as u32, "evil.txt", Rights::WRITE, OPEN_CREATE_FILE);
        if esc == ERR_DENIED && create_attempt == ERR_DENIED {
            println("[PASS] 4. Monotonic attenuation enforced (escalation & write -> EDENIED)");
            pass += 1;
        } else {
            println("[FAIL] 4. Attenuation check failed");
            fail += 1;
        }

        // 5. Cascading revocation: derive grandchild from ro_dir, revoke ro_dir -> both revoked!
        let grandchild = cap_derive(ro_dir as u32, Rights::LIST);
        if grandchild >= 0 {
            let revoked_cnt = cap_revoke(ro_dir as u32);
            let use_child = dir_list(ro_dir as u32, &mut [0u8; 64]);
            let use_grand = dir_list(grandchild as u32, &mut [0u8; 64]);
            if revoked_cnt == 2 && use_child == ERR_REVOKED && use_grand == ERR_REVOKED {
                println("[PASS] 5. Cascading revocation invalidated parent + grandchild (EREVOKED)");
                pass += 1;
            } else {
                println("[FAIL] 5. Cascading revocation failed");
                fail += 1;
            }
            let _ = cap_drop(grandchild as u32);
        } else {
            fail += 1;
        }
        let _ = cap_drop(ro_dir as u32);
    } else {
        println("[FAIL] 4-5. Could not derive ro_dir");
        fail += 2;
    }

    print("=== [capdemo] Result: ");
    print_u64(pass);
    print(" passed, ");
    print_u64(fail);
    println(" failed ===");
    if fail == 0 { 0 } else { 1 }
}
