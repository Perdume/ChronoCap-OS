//! Hardware Device Discovery via the Machine Device Table (100% Safe Rust).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;
use chronocap_tcb::mmio::{self, DevTabEntry};

pub struct DiscoveredDevice {
    pub entry: DevTabEntry,
    pub driver: &'static str,
}

pub struct DeviceRegistry {
    pub devices: Vec<DiscoveredDevice>,
}

impl DeviceRegistry {
    /// Probe the read-only hardware Device Table exposed by the machine engine.
    pub fn probe() -> Self {
        let mut devices = Vec::new();
        let count = mmio::devtab_count();
        for i in 0..count {
            if let Some(entry) = mmio::devtab_entry(i) {
                let driver = match entry.kind {
                    DEV_RAM => "tcb-ram",
                    DEV_UART => "tcb-uart",
                    DEV_TIMER => "tcb-timer",
                    DEV_TIMELINE => "tcb-timeline",
                    DEV_HOSTFS => "vfs-hostfs",
                    _ => "unbound",
                };
                devices.push(DiscoveredDevice { entry, driver });
            }
        }
        Self { devices }
    }

    pub fn hostfs_bases(&self) -> Vec<u64> {
        self.devices
            .iter()
            .filter(|d| d.entry.kind == DEV_HOSTFS)
            .map(|d| d.entry.base)
            .collect()
    }

    pub fn format_table(&self) -> String {
        let mut out = String::from("IDX  KIND       VER  BASE                SIZE         DRIVER\n");
        for (i, d) in self.devices.iter().enumerate() {
            let e = d.entry;
            let size_str = if e.size >= 1024 * 1024 {
                format!("{} MiB", e.size / (1024 * 1024))
            } else if e.size >= 1024 {
                format!("{} KiB", e.size / 1024)
            } else {
                format!("{} B", e.size)
            };
            out.push_str(&format!(
                "{:<4} {:<10} v{:<3} 0x{:016x}  {:<12} {}\n",
                i,
                dev_kind_name(e.kind),
                e.version,
                e.base,
                size_str,
                d.driver
            ));
        }
        out
    }
}
