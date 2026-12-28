# ChronoCap OS v0.2

A bare-metal **RISC-V 64-bit (`RV64IMAC`)** operating system written from scratch in Rust — built to address structural limitations of Linux with **first-class extensibility and scalability**, while running **portably in a single self-contained executable with zero QEMU, zero KVM/Hyper-V virtualization, and zero installation**.

## Why ChronoCap OS? (Addressing Linux's Structural Limits)

| Linux Structural Limit | ChronoCap OS v0.2 Design |
|---|---|
| 30M+ lines of C monolithic kernel (memory bugs) | **Modular Rust Framekernel**: minimal isolated `unsafe` TCB (`crates/tcb`); **100% of kernel logic (`crates/kernel`) compiles with `#![forbid(unsafe_code)]`** |
| Ambient authority (`root`, global `/`, layered `seccomp`/`SELinux`) | **Native Zero-Trust Capabilities + Automatic GC**: no `root`, no UID, no global `/`, no `..` escape; monotonic `derive`, cascading `revoke`, and reference-counted reclamation of capability nodes, IPC endpoints, host handles, and processes |
| Non-deterministic execution & unreproducible bugs | **100% Deterministic Execution**: instruction-count virtual clock (`mtime`), deterministic Xoshiro256++ PRNG, deterministic event-driven wait queues, and bit-for-bit verifiable **record/replay** |
| Slow/heavy VM snapshots & coarse rollback | **Whole-Machine CoW Time-Travel**: 4 KiB `Arc`-backed Copy-on-Write RAM enables sub-millisecond full-OS `snap`, `rewind`, parallel `branch`, and exact dirty-page `diff` |
| Heavy external hypervisors (QEMU/KVM/Docker) | **Self-Contained Portable Engine**: built-in zero-dependency RV64IMAC + Sv39 MMU machine engine embeds the bare-metal kernel + U-mode ELFs into a single ~1.3 MB executable |

## Extensibility & Scalability Architecture (v0.2)

- **Pluggable Hardware Device Bus & Device Table (`DEVTAB_BASE`)**: Any host device implementing `chronocap_machine::device::Device` can be attached via `MachineConfig::devices`. The machine exposes all hardware dynamically in a read-only MMIO Device Table, and the kernel discovers RAM size and devices (such as `DEV_HOSTFS`) at boot without hardcoding.
- **Pluggable VFS Layer (`FsBackend`)**: Capabilities multiplex across multiple filesystem backends (`RamFs` + sandboxed `HostFsBackend` via `--mount <dir>`). HostFS enforces strict component validation, refuses symlinks (`EDENIED`), blocks path escapes (`EESCAPE`), and never allows direct execution from `@host` — external binaries must be explicitly installed into `@apps`.
- **Table-Driven Syscall Dispatcher**: All 26 syscalls are registered declaratively in `SYSCALL_TABLE` (`crates/kernel/src/syscall/`) and introspectable via the `syscalls` shell command.
- **Capability-Gated Userspace Service Registry (`kvd` / `kv`)**: Daemons register named IPC endpoints with `Rights::CREATE` on `CAP_REGISTRY`; clients establish isolated per-session channels via `svc_connect`. Killing or exiting a daemon automatically unregisters its service and reclaims its endpoints.
- **Standalone Userland SDK (`crates/userlib` + `sdk/examples/hello`)**: Includes a lazy `mmap_anon`-backed `alloc` global heap allocator (`Vec`, `String`, `BTreeMap`, `format!`), `uprint!`/`uprintln!` macros, and `copy_file`. External apps compile independently and install at runtime without rebuilding the kernel.
- **Scalability & Zero-Leak Reclamation**:
  - Runtime-configurable RAM (`--mem 16..=1024` MiB) mapped with 2 MiB Sv39 megapages + dynamic kernel heap outside `.bss` (4.5x faster boot, ~847K ticks even at 256 MiB).
  - Event-driven `WaitKey` queues (no O(N) blocked-process polling), next-fit 1 GiB frame bitmap, and transitive reference-counted GC verified leak-free across 320 intentionally leaking child processes.

```
Host Binary (`chronocap`, ~1.3 MB portable executable, zero external crates)
 └── Portable RV64IMAC + Sv39 Machine Engine (`crates/machine`)
      ├── RV64IMAC + Zicsr + Privileged (S/U-mode) CPU & Sv39 3-level MMU (4K + 2M superpages)
      ├── Configurable 16 MiB .. 1 GiB Copy-on-Write RAM (`Vec<Arc<[u8; 4096]>>`)
      ├── Dynamic Hardware Device Table (`DEVTAB_BASE`) + Pluggable `Device` Bus (`HostFsDevice`)
      ├── Deterministic UART, Instruction-Tick Timer, SHA-256 State Hash & Timeline MMIO
      └── Runs Embedded Bare-Metal Kernel (`kernel.elf`):
           ├── `crates/tcb` (Minimal `unsafe` TCB: boot asm, Sv39 PT+megapages, dynamic heap, RAII frames, MMIO)
           ├── `crates/kernel` (`#![forbid(unsafe_code)]`: CapManager+GC, VFS/RamFs/HostFs, IPC, ServiceRegistry, DeviceRegistry, Event Scheduler, Table Syscalls)
           └── U-Mode RISC-V ELF64 Userland (`user/*` + external `sdk/examples/*`):
                ├── `init`, `sh`           — PID 1 delegator & interactive capability/service/time-travel shell
                ├── `kvd`, `kv`            — Userspace key-value daemon (`BTreeMap`) & client via ServiceRegistry
                ├── `stress`               — 320-process zero-leak reclamation benchmark
                ├── `capdemo`, `faulttest`, `ipc_demo`, `ipc_worker`, `detbench`
                └── `sdk/examples/hello`   — External SDK app (built outside InitFS, installed via `@host`)
```

## Quick Start

### Build from scratch
Requires Rust with `riscv64imac-unknown-none-elf` target (`rustup target add riscv64imac-unknown-none-elf`) and Python 3. Zero crates.io network dependencies!

```sh
./build.sh
```

### Run (Portable, No QEMU, No Virtualization)

```sh
cd dist/chronocap-portable

# 1. Run full 10-gate automated security, isolation, service, zero-leak, hostfs & large-RAM suite
./chronocap selftest

# 2. Boot interactive ChronoCap OS shell (optionally with 256 MiB RAM and mounted host dir)
./chronocap --mem 256 --mount ./apps

# 3. Install & run an external SDK app without rebuilding the kernel
./chronocap --mount ./apps run "cd @host; install hello; run hello world 2026; poweroff"

# 4. Run a userspace service daemon and query it
./chronocap run "start kvd; kv set lang rust; kv get lang; svc; jobs; kill 1; poweroff"

# 5. Record an interactive session and replay it bit-for-bit
./chronocap record session.trace
./chronocap replay session.trace
```

> **Determinism Note for `--mount` / HostFS:** Host filesystem contents live outside the CoW guest RAM image. Whole-machine `snap`/`rewind` rolls back guest CPU/RAM state (not host files), and `--mount` is intentionally rejected during `record`/`replay` so deterministic trace verification stays 100% reproducible.

## Inside the ChronoCap Shell

- **Capabilities**: `caps`, `derive <h> <rights>`, `revoke <h>`, `run [--caps 0,1,...] <prog> [args]`
- **Services & Jobs**: `start <prog> [args]`, `jobs`, `kill <job#>`, `svc`
- **VFS & External Apps**: `ls [@work|@bin|@apps|@host|h]`, `cat <f>`, `write <f> <txt>`, `mkdir <d>`, `rm <name>`, `cd [@work|@apps|@host|sub]`, `install <file> [name]`, `import <file>`, `export <file>`
- **Time-Travel**: `snap <name>`, `rewind <name>`, `branch <bname> [from_snap]`, `timelines`, `diff <a> <b>`, `hash`
- **Introspection**: `ps`, `mem`, `tcb`, `devices`, `syscalls`, `tick`, `poweroff`
