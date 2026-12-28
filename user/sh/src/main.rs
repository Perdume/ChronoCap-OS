#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use chronocap_userlib::*;

struct BgJob {
    id: u32,
    handle: u32,
    name: String,
}

fn trim(s: &str) -> &str {
    let b = s.as_bytes();
    let mut start = 0;
    let mut end = b.len();
    while start < end && matches!(b[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(b[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    core::str::from_utf8(&b[start..end]).unwrap_or("")
}

fn split_first_word(s: &str) -> (&str, &str) {
    let s = trim(s);
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b' ' || b[i] == b'\t' {
            let head = core::str::from_utf8(&b[..i]).unwrap_or("");
            let tail = trim(core::str::from_utf8(&b[i + 1..]).unwrap_or(""));
            return (head, tail);
        }
    }
    (s, "")
}

fn parse_rights_str(s: &str) -> Rights {
    let mut r = Rights::NONE;
    for &b in s.as_bytes() {
        match b.to_ascii_lowercase() {
            b'r' => r = r.union(Rights::READ),
            b'w' => r = r.union(Rights::WRITE),
            b'x' => r = r.union(Rights::EXEC),
            b'c' => r = r.union(Rights::CREATE),
            b'd' => r = r.union(Rights::DELETE),
            b'l' => r = r.union(Rights::LIST),
            b'g' => r = r.union(Rights::GRANT),
            b'v' => r = r.union(Rights::REVOKE),
            b't' => r = r.union(Rights::TIME),
            b'n' => r = r.union(Rights::RNG),
            b's' => r = r.union(Rights::SNAPSHOT),
            b'i' => r = r.union(Rights::SYS_INFO),
            b'k' => r = r.union(Rights::KILL),
            _ => {}
        }
    }
    r
}

fn is_builtin_dir(h: u32) -> bool {
    matches!(h, CAP_WORKDIR | CAP_BINDIR | CAP_HOSTDIR | CAP_APPSDIR)
}

fn dir_label(h: u32) -> &'static str {
    match h {
        CAP_WORKDIR => "@work",
        CAP_BINDIR => "@bin",
        CAP_HOSTDIR => "@host",
        CAP_APPSDIR => "@apps",
        _ => "sub",
    }
}

fn read_line(buf: &mut [u8]) -> usize {
    let mut len = 0usize;
    let mut ch = [0u8; 1];
    loop {
        let n = read(CAP_CONSOLE, &mut ch);
        if n <= 0 {
            continue;
        }
        let c = ch[0];
        if c == b'\r' || c == b'\n' {
            print("\n");
            break;
        } else if c == 0x7f || c == 0x08 {
            if len > 0 {
                len -= 1;
                print("\x08 \x08");
            }
        } else if c >= 0x20 && c < 0x7f {
            if len < buf.len() {
                buf[len] = c;
                len += 1;
                let _ = write(CAP_CONSOLE, &ch);
            }
        }
    }
    len
}

fn print_help() {
    println("ChronoCap OS v0.2 Shell Commands:");
    println("  Capability Zero-Trust:");
    println("    caps                          List this process's capability table");
    println("    derive <handle> <rights>      Attenuate cap (r,w,x,c,d,l,g,v,t,n,s,i,k)");
    println("    revoke <handle>               Cascading revoke handle + all descendants");
    println("    run [--caps 0,1,..] <bin> [a] Spawn ELF from @bin or @apps with explicit caps");
    println("  Background Jobs & Userspace Services:");
    println("    start <prog> [args]           Start background service (grants Registry CREATE)");
    println("    jobs                          List background jobs & reap finished ones");
    println("    kill <job#>                   Terminate background job via KILL capability");
    println("    svc                           List registered userspace services");
    println("  VFS & External App Management (strictly confined to Dir capabilities):");
    println("    ls [handle|@work|@bin|@apps|@host]  List directory entries");
    println("    cat <file>                    Read file in current dir cap");
    println("    write <file> <text>           Create/overwrite file in current dir cap");
    println("    mkdir <name> / rm <name>      Create subdir or delete entry");
    println("    cd [@work|@apps|@host|sub]    Switch dir cap (no '..' upward escape!)");
    println("    install <file> [name]         Copy binary from cur_dir into @apps (executable)");
    println("    import <file> / export <file> Copy file between @host and cur_dir");
    println("  Deterministic Time-Travel:");
    println("    snap <name> / rewind <name>   Instant CoW snapshot & full-OS rewind");
    println("    branch <name> [from_snap]     Fork/switch parallel timeline branch");
    println("    timelines | diff <a> <b> | hash");
    println("  System & Introspection:");
    println("    ps | mem | tcb | devices | syscalls | tick");
    println("    Built-ins: capdemo, faulttest, ipc_demo, detbench, stress, kvd, kv");
    println("    poweroff | exit               Shut down ChronoCap OS");
}

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    println("Type 'help' for commands. Try: devices, syscalls, caps, start kvd, run stress");
    let mut cur_dir: u32 = CAP_WORKDIR;
    let mut jobs: Vec<BgJob> = Vec::new();
    let mut next_job_id: u32 = 1;
    let mut line_buf = [0u8; 256];
    let mut out_buf = [0u8; 8192];

    loop {
        uprint!("chronocap[{}:{}]> ", dir_label(cur_dir), cur_dir);

        let len = read_line(&mut line_buf);
        let line = trim(core::str::from_utf8(&line_buf[..len]).unwrap_or(""));
        if line.is_empty() {
            continue;
        }

        let (cmd, rest) = split_first_word(line);
        match cmd {
            "help" | "?" => print_help(),
            "exit" | "poweroff" => {
                let _ = timeline_op(CAP_TIMELINE, TL_OP_POWEROFF, "", &mut []);
                return 0;
            }
            "caps" => {
                let n = cap_list(&mut out_buf);
                if n > 0 {
                    let _ = write(CAP_CONSOLE, &out_buf[..n as usize]);
                } else {
                    uprintln!("caps error: {}", err_name(n));
                }
            }
            "derive" => {
                let (h_str, r_str) = split_first_word(rest);
                if let Some(h) = parse_u32(h_str) {
                    let rights = parse_rights_str(r_str);
                    let res = cap_derive(h, rights);
                    if res >= 0 {
                        uprintln!("Derived new handle {} from handle {}", res, h);
                    } else {
                        uprintln!("derive failed: {}", err_name(res));
                    }
                } else {
                    println("usage: derive <handle> <rights: r,w,x,c,d,l,g,v>");
                }
            }
            "revoke" => {
                if let Some(h) = parse_u32(rest) {
                    let res = cap_revoke(h);
                    if res >= 0 {
                        uprintln!(
                            "Revoked handle {} ({} capability node(s) invalidated across all processes).",
                            h,
                            res
                        );
                    } else {
                        uprintln!("revoke failed: {}", err_name(res));
                    }
                } else {
                    println("usage: revoke <handle>");
                }
            }
            "ls" => {
                let target = if rest.is_empty() {
                    cur_dir
                } else {
                    match parse_u32(rest) {
                        Some(h) => h,
                        None => match rest {
                            "bin" | "@bin" => CAP_BINDIR,
                            "work" | "@work" => CAP_WORKDIR,
                            "apps" | "@apps" => CAP_APPSDIR,
                            "host" | "@host" => CAP_HOSTDIR,
                            _ => {
                                println("usage: ls [dir_handle|@work|@bin|@apps|@host]");
                                continue;
                            }
                        },
                    }
                };
                let n = dir_list(target, &mut out_buf);
                if n >= 0 {
                    if n == 0 {
                        println("(empty)");
                    } else {
                        let _ = write(CAP_CONSOLE, &out_buf[..n as usize]);
                    }
                } else {
                    uprintln!("ls failed: {}", err_name(n));
                }
            }
            "cat" => {
                if rest.is_empty() {
                    println("usage: cat <filename>");
                    continue;
                }
                let fh = dir_open(cur_dir, rest, Rights::READ, 0);
                if fh < 0 {
                    uprintln!("cat open failed: {}", err_name(fh));
                    continue;
                }
                let mut offset = 0u64;
                let mut last_byte = b'\n';
                let mut any = false;
                loop {
                    let n = read_at(fh as u32, offset, &mut out_buf);
                    if n < 0 {
                        uprintln!("cat read failed: {}", err_name(n));
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                    let slice = &out_buf[..n as usize];
                    let _ = write(CAP_CONSOLE, slice);
                    last_byte = slice[slice.len() - 1];
                    any = true;
                    offset += n as u64;
                }
                if !any || last_byte != b'\n' {
                    println("");
                }
                let _ = cap_drop(fh as u32);
            }
            "write" => {
                let (fname, content) = split_first_word(rest);
                if fname.is_empty() {
                    println("usage: write <filename> <text>");
                    continue;
                }
                let fh = dir_open(
                    cur_dir,
                    fname,
                    Rights::READ.union(Rights::WRITE),
                    OPEN_CREATE_FILE | OPEN_TRUNCATE,
                );
                if fh < 0 {
                    uprintln!("write open failed: {}", err_name(fh));
                    continue;
                }
                let n = write(fh as u32, content.as_bytes());
                if n >= 0 {
                    uprintln!("Wrote {} bytes to '{}'", n, fname);
                } else {
                    uprintln!("write failed: {}", err_name(n));
                }
                let _ = cap_drop(fh as u32);
            }
            "mkdir" => {
                if rest.is_empty() {
                    println("usage: mkdir <name>");
                    continue;
                }
                let dh = dir_open(
                    cur_dir,
                    rest,
                    Rights::READ
                        .union(Rights::WRITE)
                        .union(Rights::CREATE)
                        .union(Rights::DELETE)
                        .union(Rights::LIST)
                        .union(Rights::GRANT)
                        .union(Rights::REVOKE),
                    OPEN_CREATE_DIR,
                );
                if dh >= 0 {
                    uprintln!("Created dir '{}' (handle={})", rest, dh);
                    let _ = cap_drop(dh as u32);
                } else {
                    uprintln!("mkdir failed: {}", err_name(dh));
                }
            }
            "rm" => {
                if rest.is_empty() {
                    println("usage: rm <name>");
                    continue;
                }
                let r = dir_remove(cur_dir, rest);
                if r == 0 {
                    uprintln!("Removed '{}'", rest);
                } else {
                    uprintln!("rm failed: {}", err_name(r));
                }
            }
            "cd" => {
                let switch_to = |old: u32, new_h: u32| -> u32 {
                    if old != new_h && !is_builtin_dir(old) {
                        let _ = cap_drop(old);
                    }
                    new_h
                };
                if rest.is_empty() || rest == "@work" {
                    cur_dir = switch_to(cur_dir, CAP_WORKDIR);
                    println("Switched to @work (handle 1).");
                } else if rest == "@apps" {
                    cur_dir = switch_to(cur_dir, CAP_APPSDIR);
                    println("Switched to @apps (handle 10).");
                } else if rest == "@bin" {
                    cur_dir = switch_to(cur_dir, CAP_BINDIR);
                    println("Switched to @bin (handle 2).");
                } else if rest == "@host" {
                    let mut probe = [0u8; 1];
                    let r = dir_list(CAP_HOSTDIR, &mut probe);
                    if r >= 0 {
                        cur_dir = switch_to(cur_dir, CAP_HOSTDIR);
                        println("Switched to @host (handle 8).");
                    } else {
                        uprintln!("cd @host failed: {} (boot with --mount <dir>)", err_name(r));
                    }
                } else if rest == ".." {
                    println("Denied (EESCAPE): ChronoCap has no upward '..' path escape; only granted Dir capabilities.");
                } else {
                    let dh = dir_open(
                        cur_dir,
                        rest,
                        Rights::READ
                            .union(Rights::WRITE)
                            .union(Rights::CREATE)
                            .union(Rights::DELETE)
                            .union(Rights::LIST)
                            .union(Rights::GRANT)
                            .union(Rights::REVOKE),
                        0,
                    );
                    if dh >= 0 {
                        cur_dir = switch_to(cur_dir, dh as u32);
                        uprintln!("Switched to dir capability handle {}", cur_dir);
                    } else {
                        uprintln!("cd failed: {}", err_name(dh));
                    }
                }
            }
            "install" => {
                let (src, dst_opt) = split_first_word(rest);
                if src.is_empty() {
                    println("usage: install <file> [name]");
                    continue;
                }
                let dst = if dst_opt.is_empty() { src } else { dst_opt };
                match copy_file(cur_dir, src, CAP_APPSDIR, dst, true) {
                    Ok(bytes) => uprintln!("Installed '{}' ({} B, executable) into @apps", dst, bytes),
                    Err(e) => uprintln!("install failed: {}", err_name(e)),
                }
            }
            "import" => {
                let (name, _) = split_first_word(rest);
                if name.is_empty() {
                    println("usage: import <file>");
                    continue;
                }
                match copy_file(CAP_HOSTDIR, name, cur_dir, name, false) {
                    Ok(bytes) => uprintln!("Imported '{}' ({} B) from @host", name, bytes),
                    Err(e) => uprintln!("import failed: {}", err_name(e)),
                }
            }
            "export" => {
                let (name, _) = split_first_word(rest);
                if name.is_empty() {
                    println("usage: export <file>");
                    continue;
                }
                match copy_file(cur_dir, name, CAP_HOSTDIR, name, false) {
                    Ok(bytes) => uprintln!("Exported '{}' ({} B) to @host", name, bytes),
                    Err(e) => uprintln!("export failed: {}", err_name(e)),
                }
            }
            "start" => {
                let (prog, prog_args) = split_first_word(rest);
                if prog.is_empty() {
                    println("usage: start <program> [args]");
                    continue;
                }
                match spawn_program(cur_dir, prog, prog_args, None, true) {
                    Ok(proc_cap) => {
                        let id = next_job_id;
                        next_job_id += 1;
                        jobs.push(BgJob {
                            id,
                            handle: proc_cap,
                            name: String::from(prog),
                        });
                        // Yield twice so newly started services complete registration before next command
                        yield_now();
                        yield_now();
                        uprintln!("[job #{}] started '{}' (proc_cap={})", id, prog, proc_cap);
                    }
                    Err(e) => uprintln!("start '{}' failed: {}", prog, err_name(e)),
                }
            }
            "jobs" => {
                if jobs.is_empty() {
                    println("(no background jobs)");
                } else {
                    let mut i = 0;
                    while i < jobs.len() {
                        match wait_nohang(jobs[i].handle) {
                            Ok(Some((pid, code))) => {
                                uprintln!(
                                    "[#{}] DONE    pid={} code={} {}",
                                    jobs[i].id,
                                    pid,
                                    code,
                                    jobs[i].name
                                );
                                let _ = cap_drop(jobs[i].handle);
                                jobs.remove(i);
                            }
                            Ok(None) => {
                                uprintln!("[#{}] RUNNING cap={} {}", jobs[i].id, jobs[i].handle, jobs[i].name);
                                i += 1;
                            }
                            Err(_) => {
                                let _ = cap_drop(jobs[i].handle);
                                jobs.remove(i);
                            }
                        }
                    }
                }
            }
            "kill" => {
                let Some(jid) = parse_u32(rest) else {
                    println("usage: kill <job#>");
                    continue;
                };
                if let Some(pos) = jobs.iter().position(|j| j.id == jid) {
                    let job = jobs.remove(pos);
                    let kr = kill(job.handle);
                    if kr < 0 {
                        uprintln!("kill failed: {}", err_name(kr));
                    } else {
                        let pid = wait(job.handle).map(|(p, _)| p).unwrap_or(0);
                        uprintln!("Killed job #{} ('{}', pid={})", job.id, job.name, pid);
                    }
                    let _ = cap_drop(job.handle);
                } else {
                    uprintln!("kill: no such job #{}", jid);
                }
            }
            "svc" => {
                let n = svc_list(CAP_REGISTRY, &mut out_buf);
                if n > 0 {
                    let _ = write(CAP_CONSOLE, &out_buf[..n as usize]);
                } else {
                    uprintln!("svc failed: {}", err_name(n));
                }
            }
            "snap" => {
                if rest.is_empty() {
                    println("usage: snap <name>");
                    continue;
                }
                let r = timeline_op(CAP_TIMELINE, TL_OP_SNAP, rest, &mut []);
                if r == 0 {
                    uprintln!(
                        "[timeline] Snapshot '{}' saved at deterministic tick {}",
                        rest,
                        time_now(CAP_CLOCK)
                    );
                } else if r == 1 {
                    uprintln!(
                        "[timeline] <<< REWOUND entire OS to snapshot '{}' (tick={}) >>>",
                        rest,
                        time_now(CAP_CLOCK)
                    );
                } else {
                    uprintln!("snap failed: {}", err_name(r));
                }
            }
            "rewind" => {
                if rest.is_empty() {
                    println("usage: rewind <name>");
                    continue;
                }
                let r = timeline_op(CAP_TIMELINE, TL_OP_REWIND, rest, &mut []);
                uprintln!("rewind failed: {}", err_name(r));
            }
            "branch" => {
                let (bname, from_snap) = split_first_word(rest);
                if bname.is_empty() {
                    println("usage: branch <new_branch> [from_snap]");
                    continue;
                }
                let mut arg = String::from(bname);
                if !from_snap.is_empty() {
                    arg.push('|');
                    arg.push_str(from_snap);
                }
                let r = timeline_op(CAP_TIMELINE, TL_OP_BRANCH, &arg, &mut []);
                if r == 0 {
                    uprintln!("[timeline] Forked new branch '{}' from current state.", bname);
                } else if r == 1 {
                    uprintln!("[timeline] <<< Switched to new branch '{}' >>>", bname);
                } else {
                    uprintln!("branch failed: {}", err_name(r));
                }
            }
            "timelines" => {
                let n = timeline_op(CAP_TIMELINE, TL_OP_LIST, "", &mut out_buf);
                if n > 0 {
                    let _ = write(CAP_CONSOLE, &out_buf[..n as usize]);
                } else {
                    uprintln!("timelines failed: {}", err_name(n));
                }
            }
            "diff" => {
                let (a, b) = split_first_word(rest);
                if a.is_empty() || b.is_empty() {
                    println("usage: diff <snapA> <snapB>");
                    continue;
                }
                let mut arg = String::from(a);
                arg.push('|');
                arg.push_str(b);
                let n = timeline_op(CAP_TIMELINE, TL_OP_DIFF, &arg, &mut out_buf);
                if n > 0 {
                    let _ = write(CAP_CONSOLE, &out_buf[..n as usize]);
                } else {
                    uprintln!("diff failed: {}", err_name(n));
                }
            }
            "hash" => {
                let n = timeline_op(CAP_TIMELINE, TL_OP_HASH, "", &mut out_buf);
                if n > 0 {
                    let _ = write(CAP_CONSOLE, &out_buf[..n as usize]);
                } else {
                    uprintln!("hash failed: {}", err_name(n));
                }
            }
            "tick" => {
                uprintln!("Deterministic instruction tick: {}", time_now(CAP_CLOCK));
            }
            "ps" => {
                let n = sys_info(CAP_SYSINFO, SYSINFO_PS, &mut out_buf);
                if n > 0 { let _ = write(CAP_CONSOLE, &out_buf[..n as usize]); }
            }
            "mem" => {
                let n = sys_info(CAP_SYSINFO, SYSINFO_MEM, &mut out_buf);
                if n > 0 { let _ = write(CAP_CONSOLE, &out_buf[..n as usize]); }
            }
            "tcb" => {
                let n = sys_info(CAP_SYSINFO, SYSINFO_TCB, &mut out_buf);
                if n > 0 { let _ = write(CAP_CONSOLE, &out_buf[..n as usize]); }
            }
            "devices" => {
                let n = sys_info(CAP_SYSINFO, SYSINFO_DEVICES, &mut out_buf);
                if n > 0 { let _ = write(CAP_CONSOLE, &out_buf[..n as usize]); }
            }
            "syscalls" => {
                let n = sys_info(CAP_SYSINFO, SYSINFO_SYSCALLS, &mut out_buf);
                if n > 0 { let _ = write(CAP_CONSOLE, &out_buf[..n as usize]); }
            }
            "run" => {
                run_command(cur_dir, rest);
            }
            _ => {
                run_command(cur_dir, line);
            }
        }
    }
}

fn open_program(prog: &str) -> i64 {
    let h = dir_open(CAP_BINDIR, prog, Rights::READ.union(Rights::EXEC), 0);
    if h >= 0 {
        return h;
    }
    dir_open(CAP_APPSDIR, prog, Rights::READ.union(Rights::EXEC), 0)
}

fn spawn_program(
    cur_dir: u32,
    prog: &str,
    prog_args: &str,
    custom_caps: Option<&[u32]>,
    is_service: bool,
) -> Result<u32, i64> {
    let bin_cap = open_program(prog);
    if bin_cap < 0 {
        return Err(bin_cap);
    }

    let mut transfers = [CapTransfer {
        parent_handle: 0,
        rights: 0,
        child_handle: 0,
        flags: 0,
    }; 16];

    let t_count = if let Some(custom) = custom_caps {
        let n = custom.len().min(transfers.len());
        for i in 0..n {
            let h = custom[i];
            transfers[i] = CapTransfer {
                parent_handle: h,
                rights: default_grant_rights(h).0,
                child_handle: h,
                flags: 0,
            };
        }
        n
    } else {
        let work_rights = if cur_dir == CAP_BINDIR {
            Rights::READ.union(Rights::EXEC).union(Rights::LIST)
        } else {
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::CREATE)
                .union(Rights::DELETE)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE)
        };
        let reg_rights = if is_service {
            Rights::READ.union(Rights::LIST).union(Rights::CREATE)
        } else {
            Rights::READ.union(Rights::LIST)
        };

        // Least-privilege defaults: never grants Timeline or SysInfo!
        transfers[0] = CapTransfer {
            parent_handle: CAP_CONSOLE,
            rights: Rights::READ.union(Rights::WRITE).union(Rights::GRANT).0,
            child_handle: CAP_CONSOLE,
            flags: 0,
        };
        transfers[1] = CapTransfer {
            parent_handle: cur_dir,
            rights: work_rights.0,
            child_handle: CAP_WORKDIR,
            flags: 0,
        };
        transfers[2] = CapTransfer {
            parent_handle: CAP_BINDIR,
            rights: Rights::READ.union(Rights::EXEC).union(Rights::LIST).0,
            child_handle: CAP_BINDIR,
            flags: 0,
        };
        transfers[3] = CapTransfer {
            parent_handle: CAP_CLOCK,
            rights: Rights::TIME.0,
            child_handle: CAP_CLOCK,
            flags: 0,
        };
        transfers[4] = CapTransfer {
            parent_handle: CAP_RNG,
            rights: Rights::RNG.0,
            child_handle: CAP_RNG,
            flags: 0,
        };
        transfers[5] = CapTransfer {
            parent_handle: CAP_REGISTRY,
            rights: reg_rights.0,
            child_handle: CAP_REGISTRY,
            flags: CT_OPTIONAL,
        };
        6
    };

    let proc_cap = spawn(bin_cap as u32, &transfers[..t_count], prog_args);
    let _ = cap_drop(bin_cap as u32);
    if proc_cap < 0 {
        Err(proc_cap)
    } else {
        Ok(proc_cap as u32)
    }
}

fn run_command(cur_dir: u32, input: &str) {
    let mut custom_caps = [0u32; 16];
    let mut custom_count = 0usize;
    let mut use_custom = false;

    let (first, after_first) = split_first_word(input);
    let (prog, prog_args) = if first == "--caps" {
        use_custom = true;
        let (cap_list_s, rest2) = split_first_word(after_first);
        for part in cap_list_s.split(',') {
            if let Some(h) = parse_u32(part) {
                if custom_count < custom_caps.len() {
                    custom_caps[custom_count] = h;
                    custom_count += 1;
                }
            }
        }
        split_first_word(rest2)
    } else {
        (first, after_first)
    };

    if prog.is_empty() {
        println("usage: run [--caps h1,h2,...] <program> [args]");
        return;
    }

    let custom_opt = if use_custom {
        Some(&custom_caps[..custom_count])
    } else {
        None
    };

    let proc_cap = match spawn_program(cur_dir, prog, prog_args, custom_opt, false) {
        Ok(h) => h,
        Err(ERR_NOT_FOUND) => {
            uprintln!(
                "unknown command or program '{}' (ENOENT). Type 'help' for commands.",
                prog
            );
            return;
        }
        Err(e) => {
            uprintln!("spawn '{}' failed: {}", prog, err_name(e));
            return;
        }
    };

    match wait(proc_cap) {
        Ok((pid, code)) => {
            if code != 0 {
                uprintln!("[sh] process {} (pid={}) exited with code {}", prog, pid, code);
            }
        }
        Err(e) => uprintln!("wait failed: {}", err_name(e)),
    }
    let _ = cap_drop(proc_cap);
}

fn default_grant_rights(h: u32) -> Rights {
    match h {
        CAP_CONSOLE => Rights::READ.union(Rights::WRITE).union(Rights::GRANT),
        CAP_WORKDIR | CAP_HOSTDIR => Rights::READ
            .union(Rights::WRITE)
            .union(Rights::CREATE)
            .union(Rights::DELETE)
            .union(Rights::LIST)
            .union(Rights::GRANT)
            .union(Rights::REVOKE),
        CAP_BINDIR => Rights::READ.union(Rights::EXEC).union(Rights::LIST),
        CAP_APPSDIR => Rights::READ
            .union(Rights::WRITE)
            .union(Rights::EXEC)
            .union(Rights::CREATE)
            .union(Rights::DELETE)
            .union(Rights::LIST),
        CAP_CLOCK => Rights::TIME,
        CAP_RNG => Rights::RNG,
        CAP_TIMELINE => Rights::SNAPSHOT,
        CAP_SYSINFO => Rights::SYS_INFO,
        CAP_REGISTRY => Rights::READ.union(Rights::LIST),
        _ => Rights::READ.union(Rights::LIST),
    }
}
