//! ChronoCap OS Portable Runner (Zero QEMU, Zero KVM/Virtualization, Zero Install).
//!
//! Embeds the bare-metal RV64IMAC Rust Framekernel + U-mode userland ELF images
//! inside a single self-contained host executable, with runtime `--mem <MiB>`
//! scaling and pluggable `--mount <dir>` sandboxed HostFS support.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chronocap_abi::{DEFAULT_RAM_MIB, HOSTFS_DEFAULT_BASE, MAX_RAM_MIB, MIN_RAM_MIB};
use chronocap_machine::hostfs::HostFsDevice;
use chronocap_machine::{Machine, MachineConfig, RunStop};

static EMBEDDED_KERNEL: &[u8] = include_bytes!("../kernel.elf");
static EMBEDDED_HELLO_APP: &[u8] = include_bytes!("../apps/hello.elf");

fn print_usage() {
    eprintln!(
        "ChronoCap OS v0.2 — Portable Capability Zero-Trust & Deterministic Time-Travel OS\n\
         (Bare-metal RV64IMAC Rust Framekernel; no QEMU, no KVM/virtualization, no install)\n\n\
         Usage:\n\
           chronocap [options] [boot]               Boot interactive ChronoCap OS shell\n\
           chronocap [options] run \"<c1>; <c2>\"     Boot, execute commands, print output & SHA-256\n\
           chronocap [--mem N] record <trace_file>  Record deterministic input trace\n\
           chronocap [--mem N] replay <trace_file>  Replay trace from cold boot & verify SHA-256\n\
           chronocap selftest                       Run full 10-gate OS verification suite\n\n\
         Options:\n\
           --kernel <elf>    Boot an external kernel ELF instead of embedded one\n\
           --mem <MiB>       Configure guest physical RAM ({}..={} MiB, default {})\n\
           --mount <dir>     Attach sandboxed HostFS directory at @host (disallowed in record/replay)",
        MIN_RAM_MIB, MAX_RAM_MIB, DEFAULT_RAM_MIB
    );
}

fn load_kernel(kernel_override: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(path) = kernel_override {
        fs::read(path).map_err(|e| format!("failed to read kernel '{}': {}", path, e))
    } else {
        Ok(EMBEDDED_KERNEL.to_vec())
    }
}

fn build_config(ram_mib: u64, mount_dir: Option<&Path>) -> Result<MachineConfig, String> {
    let mut cfg = MachineConfig {
        ram_mib,
        devices: Vec::new(),
    };
    if let Some(dir) = mount_dir {
        let hfs = HostFsDevice::new(dir, HOSTFS_DEFAULT_BASE)?;
        cfg.devices.push(Box::new(hfs));
    }
    Ok(cfg)
}

fn flush_guest_output(m: &mut Machine, capture: Option<&mut String>) {
    let out = m.take_output();
    if !out.is_empty() {
        let s = String::from_utf8_lossy(&out);
        if let Some(buf) = capture {
            buf.push_str(&s);
        } else {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(&out);
            let _ = stdout.flush();
        }
    }
}

fn run_interactive(
    kernel: &[u8],
    cfg: MachineConfig,
    record_path: Option<&str>,
) -> Result<(), String> {
    let ram_mib = cfg.ram_mib;
    let mut m = Machine::new(kernel, cfg)?;
    if record_path.is_some() {
        m.set_recording(true);
    }

    let stdin = io::stdin();
    let mut line = String::new();

    loop {
        let stop = m.run(50_000_000);
        flush_guest_output(&mut m, None);
        match stop {
            RunStop::PowerOff => break,
            RunStop::BudgetExhausted => continue,
            RunStop::WaitingForInput => {
                line.clear();
                match stdin.read_line(&mut line) {
                    Ok(0) => {
                        m.feed_input(b"poweroff\n");
                    }
                    Ok(_) => {
                        m.feed_input(line.as_bytes());
                    }
                    Err(e) => return Err(format!("stdin error: {e}")),
                }
            }
        }
    }

    let hash = m.state_hash_hex();
    if let Some(path) = record_path {
        let mut trace = format!(
            "CHRONOCAP-TRACE-V1\nRAM_MIB={}\nHASH={}\nTICKS={}\n",
            ram_mib,
            hash,
            m.mtime()
        );
        for ev in m.recorded_inputs() {
            trace.push_str(&format!("{}:{}\n", ev.mtime, ev.byte));
        }
        fs::write(path, trace).map_err(|e| format!("failed to write trace '{}': {e}", path))?;
        eprintln!(
            "[chronocap] Recorded {} deterministic input events to '{}' (ram={}MiB, ticks={}, sha256={})",
            m.recorded_inputs().len(),
            path,
            ram_mib,
            m.mtime(),
            hash
        );
    }
    Ok(())
}

fn run_replay(kernel: &[u8], ram_mib_override: Option<u64>, trace_path: &str) -> Result<(), String> {
    let content = fs::read_to_string(trace_path)
        .map_err(|e| format!("failed to read trace '{}': {e}", trace_path))?;
    let mut expected_hash = String::new();
    let mut expected_ticks: u64 = 0;
    let mut trace_ram_mib: u64 = DEFAULT_RAM_MIB;
    let mut inputs: Vec<u8> = Vec::new();

    for line in content.lines() {
        if let Some(r) = line.strip_prefix("RAM_MIB=") {
            trace_ram_mib = r.parse().unwrap_or(DEFAULT_RAM_MIB);
        } else if let Some(h) = line.strip_prefix("HASH=") {
            expected_hash = h.to_string();
        } else if let Some(t) = line.strip_prefix("TICKS=") {
            expected_ticks = t.parse().unwrap_or(0);
        } else if let Some((_tick, byte_s)) = line.split_once(':') {
            if let Ok(b) = byte_s.parse::<u8>() {
                inputs.push(b);
            }
        }
    }

    let cfg = MachineConfig {
        ram_mib: ram_mib_override.unwrap_or(trace_ram_mib),
        devices: Vec::new(),
    };
    let mut m = Machine::new(kernel, cfg)?;
    let mut cursor = 0usize;

    loop {
        let stop = m.run(50_000_000);
        flush_guest_output(&mut m, None);
        match stop {
            RunStop::PowerOff => break,
            RunStop::BudgetExhausted => continue,
            RunStop::WaitingForInput => {
                if cursor < inputs.len() {
                    let start = cursor;
                    while cursor < inputs.len() {
                        let b = inputs[cursor];
                        cursor += 1;
                        if b == b'\n' || b == b'\r' {
                            break;
                        }
                    }
                    m.feed_input(&inputs[start..cursor]);
                } else {
                    break;
                }
            }
        }
    }

    let actual_hash = m.state_hash_hex();
    eprintln!("[replay] Expected ticks={} sha256={}", expected_ticks, expected_hash);
    eprintln!("[replay] Actual   ticks={} sha256={}", m.mtime(), actual_hash);
    if !expected_hash.is_empty() && actual_hash == expected_hash && m.mtime() == expected_ticks {
        eprintln!("[replay] PASS: 100% bit-for-bit deterministic replay verified!");
        Ok(())
    } else {
        Err("deterministic replay hash or tick mismatch!".into())
    }
}

/// Boot a fresh machine with `cfg` and execute shell commands, returning (console_output, ticks, sha256_hex).
fn run_script_capture(
    kernel: &[u8],
    cfg: MachineConfig,
    cmds: &[&str],
) -> Result<(String, u64, String), String> {
    let mut m = Machine::new(kernel, cfg)?;
    let mut output = String::new();
    let mut idx = 0usize;
    let mut steps_total = 0u64;
    let max_total = 1_500_000_000u64;

    loop {
        if steps_total >= max_total {
            return Err(format!(
                "script timed out after {} steps; partial output:\n{}",
                steps_total, output
            ));
        }
        let stop = m.run(5_000_000);
        steps_total += 5_000_000;
        flush_guest_output(&mut m, Some(&mut output));
        match stop {
            RunStop::PowerOff => break,
            RunStop::BudgetExhausted => continue,
            RunStop::WaitingForInput => {
                if idx < cmds.len() {
                    let mut line = String::from(cmds[idx]);
                    line.push('\n');
                    m.feed_input(line.as_bytes());
                    idx += 1;
                } else {
                    m.feed_input(b"poweroff\n");
                }
            }
        }
    }

    Ok((output, m.mtime(), m.state_hash_hex()))
}

struct MemMetrics {
    frames_used: usize,
    frames_total: usize,
    cap_nodes_total: usize,
    ipc_endpoints: usize,
}

fn parse_mem_snapshots(output: &str) -> Vec<MemMetrics> {
    let mut snaps = Vec::new();
    let mut cur_frames: Option<(usize, usize)> = None;
    let mut cur_caps: Option<usize> = None;

    for line in output.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("Guest Physical Frames :") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "/" {
                if let (Ok(u), Ok(t)) = (parts[0].parse::<usize>(), parts[2].parse::<usize>()) {
                    cur_frames = Some((u, t));
                }
            }
        } else if let Some(rest) = l.strip_prefix("Capability Nodes") {
            if let Some((_, rhs)) = rest.split_once(':') {
                if let Some(num) = rhs.split_whitespace().next() {
                    if let Ok(c) = num.parse::<usize>() {
                        cur_caps = Some(c);
                    }
                }
            }
        } else if let Some(rest) = l.strip_prefix("IPC Endpoints") {
            if let Some((_, rhs)) = rest.split_once(':') {
                if let Some(num) = rhs.split_whitespace().next() {
                    if let Ok(e) = num.parse::<usize>() {
                        if let (Some((fu, ft)), Some(cn)) = (cur_frames.take(), cur_caps.take()) {
                            snaps.push(MemMetrics {
                                frames_used: fu,
                                frames_total: ft,
                                cap_nodes_total: cn,
                                ipc_endpoints: e,
                            });
                        }
                    }
                }
            }
        }
    }
    snaps
}

fn run_selftest(kernel: &[u8]) -> Result<(), String> {
    println!("================================================================");
    println!("  ChronoCap OS v0.2 End-to-End Self-Test Suite (10 Gates)");
    println!("================================================================");

    // Gate 1: Boot, Framekernel TCB, Capability Table, Object FS, Devices & Syscall Table
    print!("[Gate  1] Bare-metal boot, Sv39 MMU, Devices & Syscalls... ");
    let (out1, ticks1, _) = run_script_capture(
        kernel,
        MachineConfig::default(),
        &["tcb", "caps", "devices", "syscalls", "ls bin", "ps", "mem", "poweroff"],
    )?;
    assert_contains(&out1, "#![forbid(unsafe_code)]", "Gate 1")?;
    assert_contains(&out1, "Console", "Gate 1")?;
    assert_contains(&out1, "tcb-ram", "Gate 1")?;
    assert_contains(&out1, "svc_register", "Gate 1")?;
    assert_contains(&out1, "capdemo", "Gate 1")?;
    assert_contains(&out1, "stress", "Gate 1")?;
    println!("PASS ({} instructions)", ticks1);

    // Gate 2: Zero-Trust Capabilities (Forgery, Path Escape, Attenuation, Cascading Revocation)
    print!("[Gate  2] Zero-Trust Capabilities & Cascading Revocation... ");
    let (out2, _, _) = run_script_capture(kernel, MachineConfig::default(), &["run capdemo", "poweroff"])?;
    assert_contains(&out2, "[PASS] 1. Forged handle #99 rejected (ENOCAP)", "Gate 2")?;
    assert_contains(&out2, "[PASS] 2. Upward path traversal '../bin' blocked (EESCAPE)", "Gate 2")?;
    assert_contains(&out2, "[PASS] 3. Unprivileged child blocked from Timeline snapshot (ENOCAP)", "Gate 2")?;
    assert_contains(&out2, "[PASS] 4. Monotonic attenuation enforced", "Gate 2")?;
    assert_contains(&out2, "[PASS] 5. Cascading revocation invalidated parent + grandchild", "Gate 2")?;
    assert_contains(&out2, "5 passed, 0 failed", "Gate 2")?;
    println!("PASS (5/5 capability checks)");

    // Gate 3: Hardware Sv39 W^X & Kernel Isolation against hostile U-mode processes
    print!("[Gate  3] Hardware Sv39 W^X & Kernel Memory Isolation... ");
    let (out3, _, _) = run_script_capture(
        kernel,
        MachineConfig::default(),
        &[
            "run faulttest wx_mmap",
            "run faulttest kernel_read",
            "run faulttest wx_write",
            "run faulttest nx_exec",
            "tcb",
            "poweroff",
        ],
    )?;
    assert_contains(&out3, "[PASS] Kernel rejected RWX mapping (EWXVIOL)", "Gate 3")?;
    assert_contains(&out3, "LOAD_PAGE_FAULT (Kernel/Unmapped)", "Gate 3")?;
    assert_contains(&out3, "STORE_PAGE_FAULT (W^X/RO/Kernel)", "Gate 3")?;
    assert_contains(&out3, "INSTRUCTION_PAGE_FAULT (NX/Unmapped)", "Gate 3")?;
    assert_contains(&out3, "3 hostile U-mode faults caught without kernel panic", "Gate 3")?;
    println!("PASS (RWX rejected + 3 hardware page faults contained)");

    // Gate 4: Cross-Process IPC Capability Transfer & Live Revocation
    print!("[Gate  4] Cross-Process IPC Capability Transfer & Live Revoke... ");
    let (out4, _, _) = run_script_capture(kernel, MachineConfig::default(), &["run ipc_demo", "poweroff"])?;
    assert_contains(&out4, "[PASS] 1. Sandboxed worker read secret ONLY via IPC-transferred RO capability", "Gate 4")?;
    assert_contains(&out4, "[PASS] 2. Live cross-process revocation blocked worker immediately (EREVOKED)", "Gate 4")?;
    assert_contains(&out4, "=== [ipc_demo] ALL PASSED ===", "Gate 4")?;
    println!("PASS");

    // Gate 5: Whole-Machine CoW Snapshot, Mutation, Diff, Rewind, and Parallel Branching
    print!("[Gate  5] Whole-Machine CoW Snapshot, Rewind, Diff & Branch... ");
    let (out5, _, _) = run_script_capture(
        kernel,
        MachineConfig::default(),
        &[
            "write note.txt ORIGINAL_TIMELINE_DATA",
            "snap s1",
            "write note.txt CORRUPTED_DATA",
            "write temp.txt EPHEMERAL",
            "snap s2",
            "diff s1 s2",
            "rewind s1",
            "cat note.txt",
            "cat temp.txt",
            "branch alt s1",
            "write alt.txt PARALLEL_UNIVERSE",
            "timelines",
            "poweroff",
        ],
    )?;
    assert_contains(&out5, "Snapshot 's1' saved", "Gate 5")?;
    assert_contains(&out5, "diff s1 -> s2:", "Gate 5")?;
    assert_contains(&out5, "REWOUND entire OS to snapshot 's1'", "Gate 5")?;
    assert_contains(&out5, "ORIGINAL_TIMELINE_DATA", "Gate 5")?;
    assert_contains(&out5, "cat open failed: ENOENT", "Gate 5")?;
    assert_contains(&out5, "Active branch: alt", "Gate 5")?;
    println!("PASS (live whole-OS rewind + parallel branch verified)");

    // Gate 6: 100% Bit-for-Bit Determinism across two independent cold boots
    print!("[Gate  6] 100% Bit-for-Bit Deterministic Cold-Boot Replay... ");
    let workload = [
        "run detbench",
        "write det.txt hello",
        "snap cp1",
        "run capdemo",
        "run ipc_demo",
        "write det.txt mutated",
        "rewind cp1",
        "cat det.txt",
        "run detbench",
        "hash",
        "poweroff",
    ];
    let (run_a_out, run_a_ticks, run_a_hash) =
        run_script_capture(kernel, MachineConfig::default(), &workload)?;
    let (run_b_out, run_b_ticks, run_b_hash) =
        run_script_capture(kernel, MachineConfig::default(), &workload)?;

    if run_a_out != run_b_out {
        return Err("Gate 6 FAILED: console outputs differ between two cold boots!".into());
    }
    if run_a_ticks != run_b_ticks {
        return Err(format!(
            "Gate 6 FAILED: instruction ticks differ ({} vs {})!",
            run_a_ticks, run_b_ticks
        ));
    }
    if run_a_hash != run_b_hash {
        return Err(format!(
            "Gate 6 FAILED: full-machine SHA-256 hashes differ ({} vs {})!",
            run_a_hash, run_b_hash
        ));
    }
    println!(
        "PASS (ticks={}, sha256={}...)",
        run_a_ticks,
        &run_a_hash[..24]
    );

    // Gate 7: Userspace Services (kvd/kv), Background Jobs & Automatic Cleanup on Kill
    print!("[Gate  7] Userspace Service Registry, Background Jobs & Kill... ");
    let (out7, _, _) = run_script_capture(
        kernel,
        MachineConfig::default(),
        &[
            "start kvd",
            "kv set lang rust",
            "kv get lang",
            "kv list",
            "svc",
            "jobs",
            "kill 1",
            "svc",
            "kv get lang",
            "poweroff",
        ],
    )?;
    assert_contains(&out7, "service 'kv' registered", "Gate 7")?;
    assert_contains(&out7, "rust", "Gate 7")?;
    assert_contains(&out7, "lang=rust", "Gate 7")?;
    assert_contains(&out7, "RUNNING", "Gate 7")?;
    assert_contains(&out7, "Killed job #1", "Gate 7")?;
    assert_contains(&out7, "(no services registered)", "Gate 7")?;
    assert_contains(&out7, "kv connect failed: ENOENT", "Gate 7")?;
    println!("PASS (kvd/kv + auto registry/IPC cleanup)");

    // Gate 8: Scalability & Zero-Leak Reclamation (320 leaking children)
    print!("[Gate  8] Zero-Leak Cap/Frame/IPC Reclamation (320 procs)... ");
    let (out8, ticks8, _) = run_script_capture(
        kernel,
        MachineConfig::default(),
        &["mem", "run stress", "mem", "poweroff"],
    )?;
    assert_contains(&out8, "STRESS_OK spawned=320", "Gate 8")?;
    let snaps8 = parse_mem_snapshots(&out8);
    if snaps8.len() < 2 {
        return Err(format!("Gate 8 FAILED: could not parse 2 mem snapshots:\n{out8}"));
    }
    let before = &snaps8[0];
    let after = &snaps8[1];
    if before.frames_used != after.frames_used
        || before.cap_nodes_total != after.cap_nodes_total
        || before.ipc_endpoints != after.ipc_endpoints
    {
        return Err(format!(
            "Gate 8 FAILED: resource leak detected!\n  before: frames={} caps={} ipc={}\n  after : frames={} caps={} ipc={}\n{}",
            before.frames_used,
            before.cap_nodes_total,
            before.ipc_endpoints,
            after.frames_used,
            after.cap_nodes_total,
            after.ipc_endpoints,
            out8
        ));
    }
    println!(
        "PASS (frames={}, caps={}, ipc={} unchanged after 320 procs, {}M ticks)",
        after.frames_used,
        after.cap_nodes_total,
        after.ipc_endpoints,
        ticks8 / 1_000_000
    );

    // Gate 9: Pluggable HostFS Sandbox + External SDK App Install & Execution
    print!("[Gate  9] Pluggable HostFS Sandbox & External SDK App... ");
    let tmp_dir = env::temp_dir().join(format!("chronocap_gate9_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("Gate 9 temp dir error: {e}"))?;
    let gate9_res = (|| -> Result<(), String> {
        fs::write(tmp_dir.join("hello"), EMBEDDED_HELLO_APP)
            .map_err(|e| format!("write hello: {e}"))?;
        fs::write(tmp_dir.join("note.txt"), b"HOST_NOTE_CONTENT")
            .map_err(|e| format!("write note.txt: {e}"))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", tmp_dir.join("escape"))
            .map_err(|e| format!("symlink: {e}"))?;

        let cfg9 = build_config(DEFAULT_RAM_MIB, Some(&tmp_dir))?;
        let (out9, _, _) = run_script_capture(
            kernel,
            cfg9,
            &[
                "devices",
                "cd @host",
                "ls",
                "cat note.txt",
                "cat escape",
                "cat ../etc/passwd",
                "install hello",
                "run hello alpha beta",
                "cd @work",
                "write report.txt FROM_GUEST",
                "export report.txt",
                "poweroff",
            ],
        )?;
        assert_contains(&out9, "vfs-hostfs", "Gate 9")?;
        assert_contains(&out9, "HOST_NOTE_CONTENT", "Gate 9")?;
        #[cfg(unix)]
        assert_contains(&out9, "cat open failed: EDENIED", "Gate 9")?;
        assert_contains(&out9, "cat open failed: EESCAPE", "Gate 9")?;
        assert_contains(&out9, "Installed 'hello'", "Gate 9")?;
        assert_contains(
            &out9,
            "Hello from an external SDK app! args=[alpha beta] heap_squares_sum=385",
            "Gate 9",
        )?;
        let exported = fs::read_to_string(tmp_dir.join("report.txt"))
            .map_err(|e| format!("Gate 9 FAILED: exported report.txt missing: {e}"))?;
        if exported != "FROM_GUEST" {
            return Err(format!(
                "Gate 9 FAILED: exported report.txt mismatch: got {:?}",
                exported
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&tmp_dir);
    gate9_res?;
    println!("PASS (symlink/escape blocked, external SDK app installed & run)");

    // Gate 10: Large RAM Scalability (--mem 256 with 2 MiB Sv39 megapages)
    print!("[Gate 10] Large RAM Scalability (--mem 256 MiB megapages)... ");
    let cfg10 = MachineConfig {
        ram_mib: 256,
        devices: Vec::new(),
    };
    let (out10, ticks10, _) = run_script_capture(kernel, cfg10, &["devices", "mem", "poweroff"])?;
    assert_contains(&out10, "256 MiB", "Gate 10")?;
    let snaps10 = parse_mem_snapshots(&out10);
    let total_frames10 = snaps10.first().map(|m| m.frames_total).unwrap_or(0);
    if total_frames10 <= 60_000 {
        return Err(format!(
            "Gate 10 FAILED: expected > 60000 managed frames for 256 MiB RAM, got {}\n{}",
            total_frames10, out10
        ));
    }
    println!(
        "PASS ({} managed 4KiB frames, boot+mem in {} ticks)",
        total_frames10, ticks10
    );

    println!("================================================================");
    println!("  ALL 10 GATES PASSED! ChronoCap OS v0.2 is verified and ready.");
    println!("================================================================");
    Ok(())
}

fn assert_contains(haystack: &str, needle: &str, gate: &str) -> Result<(), String> {
    if haystack.contains(needle) {
        Ok(())
    } else {
        Err(format!(
            "{} FAILED: expected output to contain {:?}\n--- Actual Output ---\n{}",
            gate, needle, haystack
        ))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut kernel_override: Option<String> = None;
    let mut ram_mib_override: Option<u64> = None;
    let mut mount_dir: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--kernel" if i + 1 < args.len() => {
                kernel_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--mem" if i + 1 < args.len() => {
                match args[i + 1].parse::<u64>() {
                    Ok(v) if (MIN_RAM_MIB..=MAX_RAM_MIB).contains(&v) => ram_mib_override = Some(v),
                    _ => {
                        eprintln!(
                            "error: --mem must be an integer between {} and {} MiB",
                            MIN_RAM_MIB, MAX_RAM_MIB
                        );
                        return ExitCode::FAILURE;
                    }
                }
                i += 2;
            }
            "--mount" if i + 1 < args.len() => {
                mount_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            _ => {
                rest.push(args[i].clone());
                i += 1;
            }
        }
    }

    let kernel = match load_kernel(kernel_override.as_deref()) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let ram_mib = ram_mib_override.unwrap_or(DEFAULT_RAM_MIB);
    let cmd = rest.first().map(|s| s.as_str()).unwrap_or("boot");
    let res = match cmd {
        "boot" => build_config(ram_mib, mount_dir.as_deref())
            .and_then(|cfg| run_interactive(&kernel, cfg, None)),
        "record" => {
            if mount_dir.is_some() {
                Err("--mount is disallowed with 'record' (host filesystem I/O is external and non-deterministic)".into())
            } else {
                let path = rest.get(1).map(|s| s.as_str()).unwrap_or("chronocap.trace");
                build_config(ram_mib, None).and_then(|cfg| run_interactive(&kernel, cfg, Some(path)))
            }
        }
        "replay" => {
            if mount_dir.is_some() {
                Err("--mount is disallowed with 'replay' (host filesystem I/O is external and non-deterministic)".into())
            } else if let Some(path) = rest.get(1) {
                run_replay(&kernel, ram_mib_override, path)
            } else {
                Err("usage: chronocap replay <trace_file>".into())
            }
        }
        "run" => {
            let script = rest.get(1).map(|s| s.as_str()).unwrap_or("help");
            let cmds: Vec<&str> = script
                .split(';')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            build_config(ram_mib, mount_dir.as_deref()).and_then(|cfg| {
                let (out, ticks, hash) = run_script_capture(&kernel, cfg, &cmds)?;
                print!("{out}");
                eprintln!("[chronocap] Halted cleanly. ticks={} sha256={}", ticks, hash);
                Ok(())
            })
        }
        "selftest" => run_selftest(&kernel),
        _ => {
            print_usage();
            Err(format!("unknown subcommand '{cmd}'"))
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
