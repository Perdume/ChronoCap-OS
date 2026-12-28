//! Pluggable MMIO device interface for the ChronoCap RV64 Machine Engine.
//!
//! Any host-side device implementing [`Device`] can be attached via
//! [`crate::MachineConfig::devices`]. Attached devices are automatically
//! advertised in the read-only hardware Device Table (`DEVTAB_BASE`), enabling
//! the guest kernel to discover hardware dynamically at boot.

use crate::memory::CowRam;

pub trait Device: Send {
    /// Device kind constant from `chronocap_abi` (e.g. `DEV_HOSTFS`).
    fn kind(&self) -> u32;

    /// Device interface version (defaults to 1).
    fn version(&self) -> u32 {
        1
    }

    /// Physical MMIO base address (must lie inside `MMIO_WINDOW_BASE..+MMIO_WINDOW_SIZE`
    /// and be page-aligned).
    fn base(&self) -> u64;

    /// MMIO region size in bytes.
    fn size(&self) -> u64;

    /// Optional device-specific capability/feature flags advertised in the device table.
    fn flags(&self) -> u64 {
        0
    }

    /// Handle an MMIO register read at `offset` (relative to `base()`).
    fn read(&mut self, offset: u64, size: u8) -> u64;

    /// Handle an MMIO register write at `offset` (relative to `base()`).
    /// Mutable access to guest physical RAM allows DMA-style buffer transfers.
    fn write(&mut self, offset: u64, size: u8, val: u64, ram: &mut CowRam);
}
