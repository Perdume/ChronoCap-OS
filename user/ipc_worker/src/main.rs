#![no_std]
#![no_main]

use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    // Verify we have zero workdir capability
    if dir_list(CAP_WORKDIR, &mut [0u8; 32]) != ERR_NO_CAP {
        println("[ipc_worker] ERROR: unexpectedly has workdir!");
        return 1;
    }

    let mut msg = [0u8; 64];
    let (_, cap_opt) = match chan_recv(CAP_EXTRA0, &mut msg) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let Some(file_h) = cap_opt else {
        let _ = chan_send(CAP_EXTRA0, b"NO_CAP_RECEIVED", None);
        return 1;
    };

    // Read transferred file capability
    let mut fbuf = [0u8; 64];
    let n = read(file_h, &mut fbuf);
    if n > 0 {
        let mut out = [0u8; 96];
        let prefix = b"READ_OK:";
        out[..prefix.len()].copy_from_slice(prefix);
        out[prefix.len()..prefix.len() + n as usize].copy_from_slice(&fbuf[..n as usize]);
        let _ = chan_send(CAP_EXTRA0, &out[..prefix.len() + n as usize], None);
    } else {
        let _ = chan_send(CAP_EXTRA0, b"READ_FAILED", None);
        return 1;
    }

    // Wait for parent to revoke and ask us to read again
    let _ = chan_recv(CAP_EXTRA0, &mut msg);
    let n2 = read(file_h, &mut fbuf);
    if n2 == ERR_REVOKED {
        let _ = chan_send(CAP_EXTRA0, b"REVOKED_OK", None);
        0
    } else {
        let _ = chan_send(CAP_EXTRA0, b"STILL_READABLE", None);
        1
    }
}
