#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    let (listen_h, reg_h) = match chan_create() {
        Ok(p) => p,
        Err(e) => {
            uprintln!("[kvd] chan_create failed: {}", err_name(e));
            return 1;
        }
    };

    let r = svc_register(CAP_REGISTRY, "kv", reg_h);
    let _ = cap_drop(reg_h);
    if r < 0 {
        uprintln!("[kvd] svc_register('kv') failed: {}", err_name(r));
        let _ = cap_drop(listen_h);
        return 1;
    }

    uprintln!("[kvd] Userspace key-value service 'kv' registered and listening.");

    let mut store: BTreeMap<String, String> = BTreeMap::new();
    let mut ctrl_buf = [0u8; 64];
    let mut req_buf = [0u8; 2048];

    loop {
        let (_n, sess_opt) = match chan_recv(listen_h, &mut ctrl_buf) {
            Ok(v) => v,
            Err(_) => break,
        };
        let Some(sess_h) = sess_opt else {
            continue;
        };

        if let Ok((rn, _)) = chan_recv(sess_h, &mut req_buf) {
            let req = core::str::from_utf8(&req_buf[..rn]).unwrap_or("").trim();
            let reply = handle_request(&mut store, req);
            let _ = chan_send(sess_h, reply.as_bytes(), None);
        }
        let _ = cap_drop(sess_h);
    }

    let _ = cap_drop(listen_h);
    0
}

fn handle_request(store: &mut BTreeMap<String, String>, req: &str) -> String {
    let mut parts = req.splitn(3, ' ');
    let op = parts.next().unwrap_or("");
    match op {
        "SET" => {
            let k = parts.next().unwrap_or("");
            let v = parts.next().unwrap_or("");
            if k.is_empty() {
                String::from("ERR empty key")
            } else {
                store.insert(String::from(k), String::from(v));
                String::from("OK")
            }
        }
        "GET" => {
            let k = parts.next().unwrap_or("");
            match store.get(k) {
                Some(v) => v.clone(),
                None => String::from("NOT_FOUND"),
            }
        }
        "DEL" => {
            let k = parts.next().unwrap_or("");
            if store.remove(k).is_some() {
                String::from("OK")
            } else {
                String::from("NOT_FOUND")
            }
        }
        "LIST" => {
            if store.is_empty() {
                String::from("(empty)")
            } else {
                let mut out = String::new();
                for (k, v) in store.iter() {
                    out.push_str(&format!("{k}={v}\n"));
                }
                if out.ends_with('\n') {
                    out.pop();
                }
                out
            }
        }
        _ => format!("ERR unknown op '{}'", op),
    }
}
