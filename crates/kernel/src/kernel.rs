//! Core Kernel State Machine, Event-Driven Scheduler, and Resource Reclamation (100% Safe Rust).

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use chronocap_abi::*;
use chronocap_tcb::frame::{frame_stats, heap_stats};
use chronocap_tcb::mmio;
use chronocap_tcb::trap::{run_user, TrapFrame, TrapReason};

use crate::cap::{CSpace, CapManager};
use crate::det::DetRng;
use crate::devices::DeviceRegistry;
use crate::elf::load_user_elf;
use crate::fs::RamFs;
use crate::hostfs::HostFsBackend;
use crate::ipc::IpcManager;
use crate::proc::{ProcState, Process, WaitKey};
use crate::svc::ServiceRegistry;
use crate::syscall::{self, SysRet};
use crate::vfs::{encode_vfs_id, Vfs};

/// Embedded initial filesystem containing compiled U-mode ELF64 binaries & docs.
static INITFS_BYTES: &[u8] = include_bytes!("../initfs.bin");

const TIME_SLICE_TICKS: u64 = 80_000;
pub const MAX_PROCS: usize = 256;
pub const MAX_MMAP_PAGES_PER_PROC: u64 = 4096;

pub struct Kernel {
    pub(crate) next_pid: u32,
    pub(crate) procs: BTreeMap<u32, Process>,
    pub(crate) run_queue: VecDeque<u32>,
    pub(crate) waiters: BTreeMap<WaitKey, VecDeque<u32>>,
    pub(crate) caps: CapManager,
    pub(crate) vfs: Vfs,
    pub(crate) ipc: IpcManager,
    pub(crate) svc: ServiceRegistry,
    pub(crate) devices: DeviceRegistry,
    pub(crate) rng: DetRng,
    pub(crate) console_rx: VecDeque<u8>,
    pub(crate) total_syscalls: u64,
    pub(crate) total_faults_contained: u64,
    ram_bin_vfs_id: u32,
    ram_work_vfs_id: u32,
    ram_apps_vfs_id: u32,
    init_file_vfs_id: Option<u32>,
    host_root_vfs_id: Option<u32>,
}

impl Kernel {
    pub fn new() -> Self {
        let devices = DeviceRegistry::probe();

        let mut ramfs = RamFs::new();
        ramfs.load_initfs(INITFS_BYTES);
        let bin_local = ramfs.bin_id;
        let work_local = ramfs.work_id;
        let apps_local = ramfs.apps_id;
        let init_local = ramfs.lookup_in_dir(bin_local, "init");

        let mut vfs = Vfs::new();
        let (ram_backend_id, _ram_root) = vfs.register(Box::new(ramfs));

        let mut host_root_vfs_id = None;
        for base in devices.hostfs_bases() {
            let (_bid, vfs_root) = vfs.register(Box::new(HostFsBackend::new(base)));
            if host_root_vfs_id.is_none() {
                host_root_vfs_id = Some(vfs_root);
            }
        }

        Self {
            next_pid: 1,
            procs: BTreeMap::new(),
            run_queue: VecDeque::new(),
            waiters: BTreeMap::new(),
            caps: CapManager::new(),
            vfs,
            ipc: IpcManager::new(),
            svc: ServiceRegistry::new(),
            devices,
            rng: DetRng::new(0xC4A0_C0A9_2026_0001),
            console_rx: VecDeque::new(),
            total_syscalls: 0,
            total_faults_contained: 0,
            ram_bin_vfs_id: encode_vfs_id(ram_backend_id, bin_local),
            ram_work_vfs_id: encode_vfs_id(ram_backend_id, work_local),
            ram_apps_vfs_id: encode_vfs_id(ram_backend_id, apps_local),
            init_file_vfs_id: init_local.map(|id| encode_vfs_id(ram_backend_id, id)),
            host_root_vfs_id,
        }
    }

    pub fn boot_init(&mut self) {
        let Some(init_fid) = self.init_file_vfs_id else {
            mmio::uart_puts("[kernel] FATAL: /bin/init missing from initfs\n");
            mmio::poweroff();
        };
        let elf_bytes = match self.vfs.read_whole_file(init_fid, 8 * 1024 * 1024) {
            Ok(b) => b,
            Err(e) => {
                let msg = format!("[kernel] FATAL: failed to read init: {}\n", err_name(e));
                mmio::uart_puts(&msg);
                mmio::poweroff();
            }
        };
        let loaded = match load_user_elf(&elf_bytes) {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("[kernel] FATAL: failed to load init ELF: {}\n", err_name(e));
                mmio::uart_puts(&msg);
                mmio::poweroff();
            }
        };

        // Mint root capabilities ONLY for PID 1 (`init`).
        // There is no `root` UID or ambient authority anywhere in the kernel.
        let mut cspace = CSpace::new();
        let mut give = |slot: u32, obj_id: u32, kind: ObjKind, rights: Rights, label: &str| {
            let node = self.caps.mint_root(obj_id, kind, rights, label);
            self.caps.retain(node);
            cspace.insert_at(slot, node);
        };

        give(
            CAP_CONSOLE,
            0,
            ObjKind::Console,
            Rights::READ.union(Rights::WRITE).union(Rights::GRANT).union(Rights::REVOKE),
            "console",
        );
        give(
            CAP_WORKDIR,
            self.ram_work_vfs_id,
            ObjKind::Dir,
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::CREATE)
                .union(Rights::DELETE)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE),
            "work",
        );
        give(
            CAP_BINDIR,
            self.ram_bin_vfs_id,
            ObjKind::Dir,
            Rights::READ
                .union(Rights::EXEC)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE),
            "bin",
        );
        give(
            CAP_CLOCK,
            0,
            ObjKind::Clock,
            Rights::TIME.union(Rights::GRANT).union(Rights::REVOKE),
            "det-clock",
        );
        give(
            CAP_RNG,
            0,
            ObjKind::Rng,
            Rights::RNG.union(Rights::GRANT).union(Rights::REVOKE),
            "det-rng",
        );
        give(
            CAP_TIMELINE,
            0,
            ObjKind::Timeline,
            Rights::SNAPSHOT.union(Rights::GRANT).union(Rights::REVOKE),
            "timeline",
        );
        give(
            CAP_SYSINFO,
            0,
            ObjKind::SysInfo,
            Rights::SYS_INFO.union(Rights::GRANT).union(Rights::REVOKE),
            "sysinfo",
        );
        if let Some(host_root) = self.host_root_vfs_id {
            give(
                CAP_HOSTDIR,
                host_root,
                ObjKind::Dir,
                Rights::READ
                    .union(Rights::WRITE)
                    .union(Rights::CREATE)
                    .union(Rights::DELETE)
                    .union(Rights::LIST)
                    .union(Rights::GRANT)
                    .union(Rights::REVOKE),
                "host",
            );
        }
        give(
            CAP_REGISTRY,
            0,
            ObjKind::Registry,
            Rights::READ
                .union(Rights::CREATE)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE),
            "registry",
        );
        give(
            CAP_APPSDIR,
            self.ram_apps_vfs_id,
            ObjKind::Dir,
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::EXEC)
                .union(Rights::CREATE)
                .union(Rights::DELETE)
                .union(Rights::LIST)
                .union(Rights::GRANT)
                .union(Rights::REVOKE),
            "apps",
        );

        let pid = self.next_pid;
        self.next_pid += 1;
        let proc = Process {
            pid,
            parent_pid: 0,
            name: String::from("init"),
            args: Vec::new(),
            state: ProcState::Runnable,
            trap_frame: TrapFrame::new(loaded.entry_pc, loaded.user_sp),
            space: Some(loaded.space),
            cspace,
            next_mmap_va: USER_MMAP_BASE,
            mmap_pages: 0,
            ticks_run: 0,
            fault_info: None,
        };
        self.procs.insert(pid, proc);
        self.run_queue.push_back(pid);
    }

    pub(crate) fn drain_uart(&mut self) -> bool {
        let mut got = false;
        while let Some(b) = mmio::uart_try_getc() {
            self.console_rx.push_back(b);
            got = true;
        }
        got
    }

    pub(crate) fn wake(&mut self, key: WaitKey) {
        if let Some(queue) = self.waiters.remove(&key) {
            for pid in queue {
                if let Some(p) = self.procs.get_mut(&pid) {
                    if p.state == ProcState::Blocked(key) {
                        p.state = ProcState::Runnable;
                        self.run_queue.push_back(pid);
                    }
                }
            }
        }
    }

    pub(crate) fn insert_cap_next(&mut self, pid: u32, node_id: u32) -> u32 {
        self.caps.retain(node_id);
        self.procs.get_mut(&pid).unwrap().cspace.insert_next(node_id)
    }

    pub(crate) fn drop_cap_handle(&mut self, pid: u32, handle: u32) -> Result<(), i64> {
        let p = self.procs.get_mut(&pid).ok_or(ERR_INVALID)?;
        let node_id = p.cspace.remove(handle).ok_or(ERR_NO_CAP)?;
        self.caps.release(node_id);
        self.process_released_objects();
        Ok(())
    }

    /// Reclaim kernel objects whose final capability node was garbage-collected.
    /// Loops to a fixed point because closing an IPC endpoint may release in-flight
    /// capability nodes referencing further channels, files, or processes.
    pub(crate) fn process_released_objects(&mut self) {
        loop {
            let released = self.caps.take_released();
            if released.is_empty() {
                break;
            }
            for (kind, obj_id) in released {
                match kind {
                    ObjKind::Channel => {
                        let (peer_opt, orphan_caps) = self.ipc.close(obj_id);
                        self.wake(WaitKey::Chan(obj_id));
                        if let Some(peer_id) = peer_opt {
                            self.wake(WaitKey::Chan(peer_id));
                            for svc_node in self.svc.remove_by_ep(peer_id) {
                                self.caps.release(svc_node);
                            }
                        }
                        for svc_node in self.svc.remove_by_ep(obj_id) {
                            self.caps.release(svc_node);
                        }
                        for cap_node in orphan_caps {
                            self.caps.release(cap_node);
                        }
                    }
                    ObjKind::File | ObjKind::Dir => {
                        self.vfs.release_obj(kind, obj_id);
                    }
                    ObjKind::Process => {
                        if matches!(
                            self.procs.get(&obj_id).map(|p| p.state),
                            Some(ProcState::Exited(_))
                        ) {
                            self.procs.remove(&obj_id);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub(crate) fn terminate_process(&mut self, pid: u32, exit_code: i64, fault_msg: Option<String>) {
        let drained_caps = if let Some(p) = self.procs.get_mut(&pid) {
            // Drop UserSpace immediately -> RAII frees all physical user frames and page tables!
            p.space = None;
            p.state = ProcState::Exited(exit_code);
            p.fault_info = fault_msg;
            p.cspace.drain_all()
        } else {
            return;
        };

        for node_id in drained_caps {
            self.caps.release(node_id);
        }
        self.process_released_objects();
        self.wake(WaitKey::Child(pid));

        // If no Process capability references this exited process, reap it immediately.
        if self.caps.obj_ref_count(ObjKind::Process, pid) == 0 {
            self.procs.remove(&pid);
        }
    }

    pub(crate) fn read_user_bytes(&self, pid: u32, va: u64, len: usize) -> Result<Vec<u8>, i64> {
        if len > 65536 {
            return Err(ERR_INVALID);
        }
        let mut buf = vec![0u8; len];
        let p = self.procs.get(&pid).ok_or(ERR_INVALID)?;
        let sp = p.space.as_ref().ok_or(ERR_BAD_ADDR)?;
        sp.copy_from_user(va, &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn write_user_bytes(&self, pid: u32, va: u64, data: &[u8]) -> Result<(), i64> {
        let p = self.procs.get(&pid).ok_or(ERR_INVALID)?;
        let sp = p.space.as_ref().ok_or(ERR_BAD_ADDR)?;
        sp.copy_to_user(va, data)
    }

    pub(crate) fn lookup_cap(
        &self,
        pid: u32,
        handle: u32,
        expected: Option<ObjKind>,
        req: Rights,
    ) -> Result<(u32, u32, ObjKind, Rights), i64> {
        let p = self.procs.get(&pid).ok_or(ERR_INVALID)?;
        let node_id = p.cspace.get(handle).ok_or(ERR_NO_CAP)?;
        let node = self.caps.check(node_id, expected, req)?;
        Ok((node_id, node.obj_id, node.kind, node.rights))
    }

    pub fn run_loop(&mut self) -> ! {
        loop {
            if self.drain_uart() {
                self.wake(WaitKey::Console);
            }

            let Some(pid) = self.run_queue.pop_front() else {
                let any_alive = self
                    .procs
                    .values()
                    .any(|p| !matches!(p.state, ProcState::Exited(_)));
                if !any_alive {
                    mmio::uart_puts("[kernel] All processes exited. Powering off.\n");
                    mmio::poweroff();
                }
                // Wait cleanly for UART input without burning deterministic ticks
                mmio::set_timer_cmp(u64::MAX);
                mmio::wfi();
                continue;
            };

            let is_runnable = matches!(
                self.procs.get(&pid).map(|p| p.state),
                Some(ProcState::Runnable)
            );
            if !is_runnable {
                continue;
            }

            let start_tick = mmio::mtime();
            mmio::set_timer_cmp(start_tick.saturating_add(TIME_SLICE_TICKS));

            let reason = {
                let proc = self.procs.get_mut(&pid).unwrap();
                let satp = proc.space.as_ref().unwrap().satp();
                run_user(&mut proc.trap_frame, satp)
            };

            let elapsed = mmio::mtime().saturating_sub(start_tick);
            if let Some(p) = self.procs.get_mut(&pid) {
                p.ticks_run = p.ticks_run.saturating_add(elapsed);
            }

            match reason {
                TrapReason::TimerInterrupt => {
                    self.run_queue.push_back(pid);
                }
                TrapReason::Syscall => {
                    self.total_syscalls += 1;
                    self.handle_syscall(pid);
                }
                TrapReason::PageFault { cause, addr, pc } => {
                    self.total_faults_contained += 1;
                    let kind = match cause {
                        12 => "INSTRUCTION_PAGE_FAULT (NX/Unmapped)",
                        13 => "LOAD_PAGE_FAULT (Kernel/Unmapped)",
                        15 => "STORE_PAGE_FAULT (W^X/RO/Kernel)",
                        _ => "PAGE_FAULT",
                    };
                    let pname = self.procs.get(&pid).map(|p| p.name.clone()).unwrap_or_default();
                    let msg = format!(
                        "\n[Sv39 HARDWARE ISOLATION] Caught {} in pid={} ('{}') at pc=0x{:x}, fault_va=0x{:x}\n[Sv39 HARDWARE ISOLATION] Process terminated; kernel & all other processes unaffected.\n",
                        kind, pid, pname, pc, addr
                    );
                    mmio::uart_puts(&msg);
                    self.terminate_process(pid, -(128 + cause as i64), Some(String::from(kind)));
                }
                TrapReason::IllegalInstruction { inst, pc } => {
                    self.total_faults_contained += 1;
                    let pname = self.procs.get(&pid).map(|p| p.name.clone()).unwrap_or_default();
                    let msg = format!(
                        "\n[HW ISOLATION] Illegal instruction 0x{:x} in pid={} ('{}') at pc=0x{:x}. Process terminated.\n",
                        inst, pid, pname, pc
                    );
                    mmio::uart_puts(&msg);
                    self.terminate_process(pid, -130, Some(String::from("ILLEGAL_INST")));
                }
                TrapReason::Other { cause, tval, pc } => {
                    self.total_faults_contained += 1;
                    let msg = format!(
                        "\n[HW ISOLATION] Trap cause={} tval=0x{:x} pc=0x{:x} in pid={}. Process terminated.\n",
                        cause, tval, pc, pid
                    );
                    mmio::uart_puts(&msg);
                    self.terminate_process(pid, -131, Some(String::from("TRAP")));
                }
            }
        }
    }

    fn handle_syscall(&mut self, pid: u32) {
        let (num, args) = {
            let p = self.procs.get(&pid).unwrap();
            let r = &p.trap_frame.regs;
            (r[17], [r[10], r[11], r[12], r[13], r[14], r[15]])
        };

        match syscall::dispatch(self, pid, num, &args) {
            SysRet::Ret(ret) => {
                if let Some(p) = self.procs.get_mut(&pid) {
                    p.trap_frame.regs[10] = ret as u64;
                }
                self.run_queue.push_back(pid);
            }
            SysRet::Block(key) => {
                if let Some(p) = self.procs.get_mut(&pid) {
                    // Rewind sepc back onto the 32-bit `ecall` instruction so the
                    // syscall is cleanly retried when the wait event fires.
                    p.trap_frame.sepc = p.trap_frame.sepc.wrapping_sub(4);
                    p.state = ProcState::Blocked(key);
                }
                self.waiters.entry(key).or_default().push_back(pid);
            }
            SysRet::Exited => {}
        }
    }

    pub(crate) fn format_sysinfo(&self, query: u64) -> String {
        match query {
            SYSINFO_PS => {
                let mut out = String::from("PID  PPID  STATE        PAGES  CAPS  TICKS      NAME\n");
                for p in self.procs.values() {
                    let st = match p.state {
                        ProcState::Runnable => "RUNNABLE",
                        ProcState::Blocked(WaitKey::Console) => "WAIT_TTY",
                        ProcState::Blocked(WaitKey::Chan(_)) => "WAIT_IPC",
                        ProcState::Blocked(WaitKey::Child(_)) => "WAIT_CHILD",
                        ProcState::Exited(_) => "ZOMBIE",
                    };
                    let pages = p.space.as_ref().map(|s| s.mapped_user_pages()).unwrap_or(0);
                    let caps = p.cspace.iter().count();
                    out.push_str(&format!(
                        "{:<4} {:<5} {:<12} {:<6} {:<5} {:<10} {}\n",
                        p.pid, p.parent_pid, st, pages, caps, p.ticks_run, p.name
                    ));
                }
                out
            }
            SYSINFO_MEM => {
                let (used_frames, total_frames) = frame_stats();
                let (heap_used, heap_total) = heap_stats();
                let (cap_total, cap_active, cap_revoked) = self.caps.stats();
                let zombies = self
                    .procs
                    .values()
                    .filter(|p| matches!(p.state, ProcState::Exited(_)))
                    .count();
                let mut host_buf = [0u8; 256];
                let hn = mmio::timeline_cmd(TL_OP_STATS, &[], &[], &mut host_buf).max(0) as usize;
                let host_str = core::str::from_utf8(&host_buf[..hn]).unwrap_or("");
                format!(
                    "Guest Physical Frames : {} / {} used ({} KiB / {} KiB)\n\
                     Kernel Heap           : {} / {} KiB used\n\
                     Capability Nodes      : {} total ({} active, {} revoked)\n\
                     IPC Endpoints         : {}\n\
                     Processes / Services  : {} procs ({} zombie), {} services, {} VFS backends\n\
                     Syscalls / Faults     : {} syscalls, {} hardware faults contained\n\
                     {}",
                    used_frames,
                    total_frames,
                    used_frames * 4,
                    total_frames * 4,
                    heap_used / 1024,
                    heap_total / 1024,
                    cap_total,
                    cap_active,
                    cap_revoked,
                    self.ipc.endpoint_count(),
                    self.procs.len(),
                    zombies,
                    self.svc.count(),
                    self.vfs.backend_count(),
                    self.total_syscalls,
                    self.total_faults_contained,
                    host_str
                )
            }
            SYSINFO_TCB => {
                format!(
                    "ChronoCap OS Framekernel TCB Architecture:\n\
                     - chronocap-abi    : #![forbid(unsafe_code)] (shared ABI, zero unsafe)\n\
                     - chronocap-kernel : #![forbid(unsafe_code)] (Capabilities+GC, VFS, IPC, Services, Scheduler, Table Syscalls)\n\
                     - chronocap-tcb    : Isolated minimal unsafe TCB (Sv39 MMU + 2MiB megapages, Dynamic Heap, RAII Frames, Trap asm, MMIO)\n\
                     - Hardware Checks  : RV64IMAC Sv39 3-level PT, W^X enforced, PTE_U kernel isolation\n\
                     - Determinism      : Instruction-tick clock (tick={}), epoch={}, zero host jitter\n\
                     - Faults Contained : {} hostile U-mode faults caught without kernel panic\n",
                    mmio::mtime(),
                    mmio::epoch(),
                    self.total_faults_contained
                )
            }
            SYSINFO_DEVICES => self.devices.format_table(),
            SYSINFO_SYSCALLS => syscall::format_syscall_table(),
            _ => String::from("unknown sysinfo query\n"),
        }
    }
}
