//! ChronoCap Portable RV64 Machine Engine.
//!
//! Combines the RV64IMAC CPU, Sv39 MMU, Copy-on-Write RAM, deterministic UART/Timer MMIO,
//! and whole-machine Snapshot / Rewind / Branching / Replay engine with zero QEMU or KVM.

pub mod cpu;
pub mod device;
pub mod hostfs;
pub mod memory;
pub mod mmu;
pub mod rvc;
pub mod sha256;

use std::collections::{BTreeMap, VecDeque};
use chronocap_abi::*;
use cpu::{CpuState, ExecResult, MmioBus, MmioWriteEffect};
use device::Device;
use memory::CowRam;
use mmu::Sv39Mmu;
use sha256::{hex_encode, Sha256};

/// Runtime configuration for constructing a [`Machine`].
pub struct MachineConfig {
    /// Physical RAM size in MiB (`MIN_RAM_MIB..=MAX_RAM_MIB`).
    pub ram_mib: u64,
    /// Additional pluggable MMIO devices exposed in the hardware Device Table.
    pub devices: Vec<Box<dyn Device>>,
}

impl Default for MachineConfig {
    fn default() -> Self {
        Self {
            ram_mib: DEFAULT_RAM_MIB,
            devices: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct MachineSnapshot {
    pub name: String,
    pub branch: String,
    pub parent: Option<String>,
    pub mtime: u64,
    pub mtimecmp: u64,
    pub epoch: u64,
    pub cpu: CpuState,
    pub ram: CowRam,
    pub state_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct InputEvent {
    pub mtime: u64,
    pub byte: u8,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RunStop {
    WaitingForInput,
    PowerOff,
    BudgetExhausted,
}

pub struct Devices {
    // Configured RAM size in bytes (advertised via Device Table)
    pub ram_size: u64,

    // Deterministic virtual clock
    pub mtime: u64,
    pub mtimecmp: u64,
    pub epoch: u64,

    // UART console queues
    pub uart_rx: VecDeque<u8>,
    pub uart_tx: Vec<u8>,

    // Deterministic input recorder
    pub recording: bool,
    pub recorded_inputs: Vec<InputEvent>,

    // Timeline & snapshot state
    pub current_branch: String,
    pub last_snapshot: Option<String>,
    pub snapshots: BTreeMap<String, MachineSnapshot>,
    pub branches: BTreeMap<String, String>,

    // Timeline MMIO registers
    tl_args: [u64; 6],
    tl_result: i64,
    pending_rewind: Option<String>,
    pending_snap: Option<String>,
    pending_branch: Option<(String, Option<String>)>,
    pending_poweroff: bool,

    // Attached pluggable MMIO devices
    pub extra: Vec<Box<dyn Device>>,
}

impl Devices {
    /// Read a 64-bit aligned word from the dynamically generated Device Table.
    fn read_devtab_word(&self, word_off: u64) -> u64 {
        let builtin_count: u64 = 4;
        let total = (builtin_count + self.extra.len() as u64).min(DEVTAB_MAX_ENTRIES);
        if word_off == 0 {
            return DEVTAB_MAGIC;
        }
        if word_off == 8 {
            return total;
        }
        if word_off < 16 {
            return 0;
        }
        let rel = word_off - 16;
        let idx = rel / DEVTAB_ENTRY_SIZE;
        let field = rel % DEVTAB_ENTRY_SIZE;
        if idx >= total {
            return 0;
        }
        let (kind, version, base, size, flags) = match idx {
            0 => (DEV_RAM, 1u32, RAM_BASE, self.ram_size, 0u64),
            1 => (DEV_UART, 1, UART_BASE, PAGE_SIZE, 0),
            2 => (DEV_TIMER, 1, TIMER_BASE, PAGE_SIZE, 0),
            3 => (DEV_TIMELINE, 1, TIMELINE_BASE, PAGE_SIZE, 0),
            k => {
                let d = &self.extra[(k - builtin_count) as usize];
                (d.kind(), d.version(), d.base(), d.size(), d.flags())
            }
        };
        match field {
            0 => (kind as u64) | ((version as u64) << 32),
            8 => base,
            16 => size,
            24 => flags,
            _ => 0,
        }
    }

    fn read_devtab(&self, off: u64) -> u64 {
        let aligned = off & !7;
        let shift = (off & 7) * 8;
        self.read_devtab_word(aligned) >> shift
    }
}

pub struct Machine {
    pub cpu: CpuState,
    pub ram: CowRam,
    pub mmu: Sv39Mmu,
    pub dev: Devices,
}

impl Machine {
    pub fn from_kernel_elf(elf: &[u8]) -> Result<Self, String> {
        Self::new(elf, MachineConfig::default())
    }

    pub fn new(elf: &[u8], cfg: MachineConfig) -> Result<Self, String> {
        if cfg.ram_mib < MIN_RAM_MIB || cfg.ram_mib > MAX_RAM_MIB {
            return Err(format!(
                "RAM size {} MiB out of range ({}..={} MiB)",
                cfg.ram_mib, MIN_RAM_MIB, MAX_RAM_MIB
            ));
        }
        let mmio_end = MMIO_WINDOW_BASE + MMIO_WINDOW_SIZE;
        let builtin_end = DEVTAB_BASE + PAGE_SIZE;
        for d in &cfg.devices {
            let b = d.base();
            let s = d.size();
            if s == 0 || b < builtin_end || b.saturating_add(s) > mmio_end {
                return Err(format!(
                    "device kind={} range 0x{b:x}..+0x{s:x} outside pluggable MMIO window",
                    d.kind()
                ));
            }
        }
        let ram_size = cfg.ram_mib * 1024 * 1024;
        let mut ram = CowRam::new(ram_size);
        let (entry_pc, _end) = ram.load_elf(elf)?;
        let cpu = CpuState::new(entry_pc);
        let mut branches = BTreeMap::new();
        branches.insert("main".to_string(), "boot".to_string());
        Ok(Self {
            cpu,
            ram,
            mmu: Sv39Mmu::new(),
            dev: Devices {
                ram_size,
                mtime: 0,
                mtimecmp: u64::MAX,
                epoch: 0,
                uart_rx: VecDeque::new(),
                uart_tx: Vec::new(),
                recording: false,
                recorded_inputs: Vec::new(),
                current_branch: "main".to_string(),
                last_snapshot: None,
                snapshots: BTreeMap::new(),
                branches,
                tl_args: [0; 6],
                tl_result: 0,
                pending_rewind: None,
                pending_snap: None,
                pending_branch: None,
                pending_poweroff: false,
                extra: cfg.devices,
            },
        })
    }

    pub fn mtime(&self) -> u64 {
        self.dev.mtime
    }

    pub fn set_recording(&mut self, on: bool) {
        self.dev.recording = on;
    }

    pub fn recorded_inputs(&self) -> &[InputEvent] {
        &self.dev.recorded_inputs
    }

    pub fn feed_input(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.dev.uart_rx.push_back(b);
        }
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.dev.uart_tx)
    }

    /// Compute full cryptographic SHA-256 hash of CPU registers, CSRs, deterministic clock, and RAM.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"CHRONOCAP-STATE-V1");
        h.update_u64(self.dev.mtime);
        h.update_u64(self.dev.mtimecmp);
        h.update_u64(self.dev.epoch);
        self.cpu.hash_into(&mut h);
        self.ram.hash_into(&mut h);
        h.finalize()
    }

    pub fn state_hash_hex(&self) -> String {
        hex_encode(&self.state_hash())
    }

    /// Run up to `max_instructions` steps or until PowerOff / WaitingForInput.
    pub fn run(&mut self, max_instructions: u64) -> RunStop {
        for _ in 0..max_instructions {
            let res = self.step_one();
            match res {
                ExecResult::Continue | ExecResult::Rewound => {}
                ExecResult::Wfi => {
                    if self.dev.uart_rx.is_empty() && !(self.dev.mtime >= self.dev.mtimecmp) {
                        return RunStop::WaitingForInput;
                    }
                }
                ExecResult::PowerOff => return RunStop::PowerOff,
            }
        }
        RunStop::BudgetExhausted
    }

    #[inline(always)]
    fn step_one(&mut self) -> ExecResult {
        let ram_ptr = &mut self.ram as *mut CowRam;
        let mut bus = BusProxy {
            dev: &mut self.dev,
            ram_ptr,
        };
        let res = cpu::step_cpu(&mut self.cpu, &mut self.ram, &mut self.mmu, &mut bus);

        // Fast path: 99.9999% of instructions have no deferred timeline op
        if !self.dev.pending_poweroff
            && self.dev.pending_snap.is_none()
            && self.dev.pending_rewind.is_none()
            && self.dev.pending_branch.is_none()
        {
            if res != ExecResult::Wfi {
                self.dev.mtime = self.dev.mtime.wrapping_add(1);
            }
            return res;
        }

        self.handle_deferred_timeline()
    }

    #[cold]
    fn handle_deferred_timeline(&mut self) -> ExecResult {
        if self.dev.pending_poweroff {
            self.dev.pending_poweroff = false;
            return ExecResult::PowerOff;
        }

        if let Some(snap_name) = self.dev.pending_snap.take() {
            self.dev.mtime = self.dev.mtime.wrapping_add(1);
            let hash = self.state_hash();
            let snap = MachineSnapshot {
                name: snap_name.clone(),
                branch: self.dev.current_branch.clone(),
                parent: self.dev.last_snapshot.clone(),
                mtime: self.dev.mtime,
                mtimecmp: self.dev.mtimecmp,
                epoch: self.dev.epoch,
                cpu: self.cpu.clone(),
                ram: self.ram.clone(), // O(pages) Arc clone!
                state_hash: hash,
            };
            self.dev.snapshots.insert(snap_name.clone(), snap);
            self.dev.last_snapshot = Some(snap_name);
            self.dev.tl_result = 0; // 0 = freshly snapped
            return ExecResult::Continue;
        }

        if let Some((branch_name, from_snap)) = self.dev.pending_branch.take() {
            self.dev.mtime = self.dev.mtime.wrapping_add(1);
            if let Some(target_snap) = from_snap {
                if let Some(snap) = self.dev.snapshots.get(&target_snap).cloned() {
                    self.dev.epoch = self.dev.epoch.wrapping_add(1);
                    self.dev.current_branch = branch_name.clone();
                    self.dev.branches.insert(branch_name, target_snap.clone());
                    self.cpu = snap.cpu;
                    self.ram = snap.ram;
                    self.mmu.flush();
                    self.dev.mtime = snap.mtime;
                    self.dev.mtimecmp = snap.mtimecmp;
                    self.dev.last_snapshot = Some(target_snap);
                    self.dev.tl_result = 1; // resumed in new branch from snapshot!
                    return ExecResult::Rewound;
                } else {
                    self.dev.tl_result = ERR_NOT_FOUND;
                    return ExecResult::Continue;
                }
            } else {
                let auto_snap = format!("{branch_name}@base");
                self.dev.epoch = self.dev.epoch.wrapping_add(1);
                self.dev.current_branch = branch_name.clone();
                let hash = self.state_hash();
                let snap = MachineSnapshot {
                    name: auto_snap.clone(),
                    branch: self.dev.current_branch.clone(),
                    parent: self.dev.last_snapshot.clone(),
                    mtime: self.dev.mtime,
                    mtimecmp: self.dev.mtimecmp,
                    epoch: self.dev.epoch,
                    cpu: self.cpu.clone(),
                    ram: self.ram.clone(),
                    state_hash: hash,
                };
                self.dev.snapshots.insert(auto_snap.clone(), snap);
                self.dev.branches.insert(branch_name, auto_snap.clone());
                self.dev.last_snapshot = Some(auto_snap);
                self.dev.tl_result = 0;
                return ExecResult::Continue;
            }
        }

        if let Some(target_name) = self.dev.pending_rewind.take() {
            if let Some(snap) = self.dev.snapshots.get(&target_name).cloned() {
                self.cpu = snap.cpu;
                self.ram = snap.ram;
                self.mmu.flush();
                self.dev.mtime = snap.mtime;
                self.dev.mtimecmp = snap.mtimecmp;
                self.dev.epoch = self.dev.epoch.wrapping_add(1);
                self.dev.current_branch = snap.branch;
                self.dev.last_snapshot = Some(target_name);
                self.dev.tl_result = 1; // 1 = returned via rewind!
                return ExecResult::Rewound;
            } else {
                self.dev.tl_result = ERR_NOT_FOUND;
                self.dev.mtime = self.dev.mtime.wrapping_add(1);
                return ExecResult::Continue;
            }
        }

        ExecResult::Continue
    }

    fn read_guest_str(ram: &CowRam, pa: u64, len: u64) -> Option<String> {
        if len > 256 {
            return None;
        }
        let bytes = ram.read_slice(pa, len as usize)?;
        String::from_utf8(bytes).ok()
    }
}

struct BusProxy<'a> {
    dev: &'a mut Devices,
    ram_ptr: *mut CowRam,
}

impl<'a> MmioBus for BusProxy<'a> {
    #[inline(always)]
    fn is_mmio(&self, pa: u64) -> bool {
        (MMIO_WINDOW_BASE..MMIO_WINDOW_BASE + MMIO_WINDOW_SIZE).contains(&pa)
    }

    fn read(&mut self, pa: u64, size: u8) -> u64 {
        match pa {
            UART_RX_DATA => {
                if let Some(b) = self.dev.uart_rx.pop_front() {
                    if self.dev.recording {
                        self.dev.recorded_inputs.push(InputEvent {
                            mtime: self.dev.mtime,
                            byte: b,
                        });
                    }
                    b as u64
                } else {
                    0xFFFF_FFFF
                }
            }
            UART_STATUS => {
                let rx_ready = (!self.dev.uart_rx.is_empty()) as u64;
                let tx_ready = 1u64 << 1;
                rx_ready | tx_ready
            }
            TIMER_MTIME => self.dev.mtime,
            TIMER_MTIMECMP => self.dev.mtimecmp,
            TIMER_EPOCH => self.dev.epoch,
            TL_RESULT => self.dev.tl_result as u64,
            _ if (DEVTAB_BASE..DEVTAB_BASE + PAGE_SIZE).contains(&pa) => {
                self.dev.read_devtab(pa - DEVTAB_BASE)
            }
            _ => {
                for d in &mut self.dev.extra {
                    let b = d.base();
                    if pa >= b && pa < b + d.size() {
                        return d.read(pa - b, size);
                    }
                }
                0
            }
        }
    }

    fn write(&mut self, pa: u64, size: u8, val: u64, _next_pc: u64) -> MmioWriteEffect {
        // SAFETY: bus.write() is only called when step_cpu does not hold a live reference to ram.
        let ram = unsafe { &mut *self.ram_ptr };
        match pa {
            UART_TX_DATA => {
                self.dev.uart_tx.push(val as u8);
                MmioWriteEffect::Normal
            }
            TIMER_MTIMECMP => {
                self.dev.mtimecmp = val;
                MmioWriteEffect::Normal
            }
            TL_ARG0 => {
                self.dev.tl_args[0] = val;
                MmioWriteEffect::Normal
            }
            TL_ARG1 => {
                self.dev.tl_args[1] = val;
                MmioWriteEffect::Normal
            }
            TL_ARG2 => {
                self.dev.tl_args[2] = val;
                MmioWriteEffect::Normal
            }
            TL_ARG3 => {
                self.dev.tl_args[3] = val;
                MmioWriteEffect::Normal
            }
            TL_ARG4 => {
                self.dev.tl_args[4] = val;
                MmioWriteEffect::Normal
            }
            TL_ARG5 => {
                self.dev.tl_args[5] = val;
                MmioWriteEffect::Normal
            }
            TL_CMD => match val {
                TL_OP_POWEROFF => {
                    self.dev.pending_poweroff = true;
                    MmioWriteEffect::PowerOff
                }
                TL_OP_SNAP => {
                    let name = Machine::read_guest_str(ram, self.dev.tl_args[0], self.dev.tl_args[1]);
                    if let Some(name) = name.filter(|s| !s.is_empty()) {
                        self.dev.pending_snap = Some(name);
                        self.dev.tl_result = 0;
                    } else {
                        self.dev.tl_result = ERR_INVALID;
                    }
                    MmioWriteEffect::Normal
                }
                TL_OP_REWIND => {
                    let name = Machine::read_guest_str(ram, self.dev.tl_args[0], self.dev.tl_args[1]);
                    if let Some(name) = name.filter(|s| !s.is_empty()) {
                        if self.dev.snapshots.contains_key(&name) {
                            self.dev.pending_rewind = Some(name);
                            return MmioWriteEffect::Rewound;
                        } else {
                            self.dev.tl_result = ERR_NOT_FOUND;
                        }
                    } else {
                        self.dev.tl_result = ERR_INVALID;
                    }
                    MmioWriteEffect::Normal
                }
                TL_OP_BRANCH => {
                    let bname = Machine::read_guest_str(ram, self.dev.tl_args[0], self.dev.tl_args[1]);
                    let from = if self.dev.tl_args[3] > 0 {
                        Machine::read_guest_str(ram, self.dev.tl_args[2], self.dev.tl_args[3])
                    } else {
                        None
                    };
                    if let Some(bname) = bname.filter(|s| !s.is_empty()) {
                        if let Some(ref f) = from {
                            if !self.dev.snapshots.contains_key(f) {
                                self.dev.tl_result = ERR_NOT_FOUND;
                                return MmioWriteEffect::Normal;
                            }
                        }
                        self.dev.pending_branch = Some((bname, from));
                        self.dev.tl_result = 0;
                    } else {
                        self.dev.tl_result = ERR_INVALID;
                    }
                    MmioWriteEffect::Normal
                }
                TL_OP_LIST => {
                    let out_pa = self.dev.tl_args[2];
                    let out_len = self.dev.tl_args[3] as usize;
                    let mut text = format!(
                        "Active branch: {} (epoch={}, tick={})\n",
                        self.dev.current_branch, self.dev.epoch, self.dev.mtime
                    );
                    text.push_str("Snapshots:\n");
                    if self.dev.snapshots.is_empty() {
                        text.push_str("  (none)\n");
                    } else {
                        for snap in self.dev.snapshots.values() {
                            let dirty = ram.diff_pages(&snap.ram);
                            let short_hash = &hex_encode(&snap.state_hash)[..16];
                            let parent = snap.parent.as_deref().unwrap_or("boot");
                            text.push_str(&format!(
                                "  - {:<14} branch={:<10} parent={:<12} tick={:<10} hash={} diff_from_now={}p\n",
                                snap.name, snap.branch, parent, snap.mtime, short_hash, dirty
                            ));
                        }
                    }
                    let bytes = text.as_bytes();
                    let n = bytes.len().min(out_len);
                    if ram.write_slice(out_pa, &bytes[..n]) {
                        self.dev.tl_result = n as i64;
                    } else {
                        self.dev.tl_result = ERR_BAD_ADDR;
                    }
                    MmioWriteEffect::Normal
                }
                TL_OP_HASH => {
                    let out_pa = self.dev.tl_args[2];
                    let out_len = self.dev.tl_args[3] as usize;
                    let mut h = Sha256::new();
                    h.update(b"CHRONOCAP-STATE-V1");
                    h.update_u64(self.dev.mtime);
                    h.update_u64(self.dev.epoch);
                    ram.hash_into(&mut h);
                    let digest = hex_encode(&h.finalize());
                    let text = format!(
                        "branch={} epoch={} tick={} sha256={}\n",
                        self.dev.current_branch, self.dev.epoch, self.dev.mtime, digest
                    );
                    let bytes = text.as_bytes();
                    let n = bytes.len().min(out_len);
                    if ram.write_slice(out_pa, &bytes[..n]) {
                        self.dev.tl_result = n as i64;
                    } else {
                        self.dev.tl_result = ERR_BAD_ADDR;
                    }
                    MmioWriteEffect::Normal
                }
                TL_OP_DIFF => {
                    let a_name = Machine::read_guest_str(ram, self.dev.tl_args[0], self.dev.tl_args[1]);
                    let b_name = Machine::read_guest_str(ram, self.dev.tl_args[2], self.dev.tl_args[3]);
                    let out_pa = self.dev.tl_args[4];
                    let out_len = self.dev.tl_args[5] as usize;
                    if let (Some(a), Some(b)) = (a_name, b_name) {
                        if let (Some(sa), Some(sb)) = (
                            self.dev.snapshots.get(&a),
                            self.dev.snapshots.get(&b),
                        ) {
                            let pages = sa.ram.diff_pages(&sb.ram);
                            let dtick = sb.mtime as i128 - sa.mtime as i128;
                            let text = format!(
                                "diff {} -> {}: {} changed 4KiB pages ({} KiB), delta_ticks={}\n",
                                a,
                                b,
                                pages,
                                pages * 4,
                                dtick
                            );
                            let bytes = text.as_bytes();
                            let n = bytes.len().min(out_len);
                            if ram.write_slice(out_pa, &bytes[..n]) {
                                self.dev.tl_result = n as i64;
                            } else {
                                self.dev.tl_result = ERR_BAD_ADDR;
                            }
                        } else {
                            self.dev.tl_result = ERR_NOT_FOUND;
                        }
                    } else {
                        self.dev.tl_result = ERR_INVALID;
                    }
                    MmioWriteEffect::Normal
                }
                TL_OP_STATS => {
                    let out_pa = self.dev.tl_args[2];
                    let out_len = self.dev.tl_args[3] as usize;
                    let nz = ram.non_zero_pages();
                    let text = format!(
                        "CoW Host RAM: {} active 4KiB pages ({} KiB / {} MiB), {} snapshots, branch='{}'\n",
                        nz,
                        nz * 4,
                        self.dev.ram_size / (1024 * 1024),
                        self.dev.snapshots.len(),
                        self.dev.current_branch
                    );
                    let bytes = text.as_bytes();
                    let n = bytes.len().min(out_len);
                    if ram.write_slice(out_pa, &bytes[..n]) {
                        self.dev.tl_result = n as i64;
                    } else {
                        self.dev.tl_result = ERR_BAD_ADDR;
                    }
                    MmioWriteEffect::Normal
                }
                _ => {
                    self.dev.tl_result = ERR_INVALID;
                    MmioWriteEffect::Normal
                }
            },
            _ => {
                for d in &mut self.dev.extra {
                    let b = d.base();
                    if pa >= b && pa < b + d.size() {
                        d.write(pa - b, size, val, ram);
                        break;
                    }
                }
                MmioWriteEffect::Normal
            }
        }
    }

    #[inline(always)]
    fn mtime(&self) -> u64 {
        self.dev.mtime
    }

    #[inline(always)]
    fn timer_pending(&self) -> bool {
        self.dev.mtime >= self.dev.mtimecmp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            hex_encode(&h.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_cow_ram_snapshot_and_diff() {
        let mut ram = CowRam::new(RAM_SIZE);
        ram.write_u64(RAM_BASE + 0x1000, 0x1122_3344_5566_7788);
        let snap = ram.clone();
        assert_eq!(ram.diff_pages(&snap), 0);
        ram.write_u64(RAM_BASE + 0x2000, 0xdead_beef);
        assert_eq!(ram.diff_pages(&snap), 1);
        assert_eq!(snap.read_u64(RAM_BASE + 0x2000), Some(0));
    }

    #[test]
    fn test_rvc_expansion_basics() {
        assert_eq!(rvc::expand_rvc(0x0001), Some(0x0000_0013));
        assert_eq!(rvc::expand_rvc(0x4515), Some((5 << 20) | (10 << 7) | 0x13));
    }

    #[test]
    fn test_hostfs_sandbox_refuses_escape_and_symlink() {
        use hostfs::HostFsDevice;
        let tmp = std::env::temp_dir().join(format!("chronocap_hfs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("ok.txt"), b"hello").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc", tmp.join("sym")).unwrap();

        let mut dev = HostFsDevice::new(&tmp, HOSTFS_DEFAULT_BASE).unwrap();
        let mut ram = CowRam::new(16 * 1024 * 1024);

        // Escape attempt
        let esc = b"../etc";
        ram.write_slice(RAM_BASE, esc);
        dev.write(HFS_ARG0, 8, HFS_ROOT_HANDLE, &mut ram);
        dev.write(HFS_ARG1, 8, RAM_BASE, &mut ram);
        dev.write(HFS_ARG2, 8, esc.len() as u64, &mut ram);
        dev.write(HFS_ARG3, 8, 0, &mut ram);
        dev.write(HFS_CMD, 8, HFS_OP_LOOKUP, &mut ram);
        assert_eq!(dev.read(HFS_RESULT, 8) as i64, ERR_PATH_ESCAPE);

        // Symlink refusal
        #[cfg(unix)]
        {
            let sym = b"sym";
            ram.write_slice(RAM_BASE, sym);
            dev.write(HFS_ARG0, 8, HFS_ROOT_HANDLE, &mut ram);
            dev.write(HFS_ARG1, 8, RAM_BASE, &mut ram);
            dev.write(HFS_ARG2, 8, sym.len() as u64, &mut ram);
            dev.write(HFS_ARG3, 8, 0, &mut ram);
            dev.write(HFS_CMD, 8, HFS_OP_LOOKUP, &mut ram);
            assert_eq!(dev.read(HFS_RESULT, 8) as i64, ERR_DENIED);
        }

        // Valid open + read
        let ok = b"ok.txt";
        ram.write_slice(RAM_BASE, ok);
        dev.write(HFS_ARG0, 8, HFS_ROOT_HANDLE, &mut ram);
        dev.write(HFS_ARG1, 8, RAM_BASE, &mut ram);
        dev.write(HFS_ARG2, 8, ok.len() as u64, &mut ram);
        dev.write(HFS_ARG3, 8, 0, &mut ram);
        dev.write(HFS_CMD, 8, HFS_OP_LOOKUP, &mut ram);
        let h = dev.read(HFS_RESULT, 8);
        assert!(h > 0 && (h & HFS_IS_DIR_BIT) == 0);

        dev.write(HFS_ARG0, 8, h, &mut ram);
        dev.write(HFS_ARG1, 8, 0, &mut ram);
        dev.write(HFS_ARG2, 8, RAM_BASE + 0x100, &mut ram);
        dev.write(HFS_ARG3, 8, 64, &mut ram);
        dev.write(HFS_CMD, 8, HFS_OP_READ, &mut ram);
        assert_eq!(dev.read(HFS_RESULT, 8) as i64, 5);
        assert_eq!(ram.read_slice(RAM_BASE + 0x100, 5).unwrap(), b"hello");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
