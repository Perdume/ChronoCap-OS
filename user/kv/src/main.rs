#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    let args = args_string();
    let trimmed = args.trim();
    if trimmed.is_empty() {
        println("usage: kv <set <k> <v> | get <k> | del <k> | list>");
        return 1;
    }

    let mut parts = trimmed.splitn(3, ' ');
    let cmd = parts.next().unwrap_or("");
    let k = parts.next().unwrap_or("");
    let v = parts.next().unwrap_or("");

    let wire = match cmd {
        "set" | "SET" => {
            if k.is_empty() {
                println("usage: kv set <key> <value>");
                return 1;
            }
            format!("SET {} {}", k, v)
        }
        "get" | "GET" => {
            if k.is_empty() {
                println("usage: kv get <key>");
                return 1;
            }
            format!("GET {}", k)
        }
        "del" | "DEL" => {
            if k.is_empty() {
                println("usage: kv del <key>");
                return 1;
            }
            format!("DEL {}", k)
        }
        "list" | "LIST" => format!("LIST"),
        _ => {
            uprintln!("unknown kv subcommand '{}'", cmd);
            return 1;
        }
    };

    let sess = svc_connect(CAP_REGISTRY, "kv");
    if sess < 0 {
        uprintln!("kv connect failed: {}", err_name(sess));
        return 1;
    }
    let sess_h = sess as u32;

    let sr = chan_send(sess_h, wire.as_bytes(), None);
    if sr < 0 {
        uprintln!("kv send failed: {}", err_name(sr));
        let _ = cap_drop(sess_h);
        return 1;
    }

    let mut buf = [0u8; 2048];
    match chan_recv(sess_h, &mut buf) {
        Ok((n, _)) => {
            let reply = core::str::from_utf8(&buf[..n]).unwrap_or("");
            println(reply);
            let _ = cap_drop(sess_h);
            0
        }
        Err(e) => {
            uprintln!("kv recv failed: {}", err_name(e));
            let _ = cap_drop(sess_h);
            1
        }
    }
}
