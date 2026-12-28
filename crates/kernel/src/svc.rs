//! Capability-Gated Userspace Service Registry (100% Safe Rust).
//!
//! Allows userspace servers (such as `kvd`) to publish named IPC endpoints and
//! clients (`kv`) to establish isolated per-session channels without ambient
//! authority: registration requires `Rights::CREATE`, lookup/connect requires
//! `Rights::READ`, and enumeration requires `Rights::LIST` on a `Registry` cap.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;

pub struct ServiceEntry {
    pub ep_id: u32,
    /// Retained capability node keeping the service's registration endpoint alive.
    pub cap_node: u32,
    pub owner_pid: u32,
    pub connects: u64,
}

pub struct ServiceRegistry {
    entries: BTreeMap<String, ServiceEntry>,
}

impl ServiceRegistry {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn validate_name(name: &str) -> Result<(), i64> {
        if name.is_empty() || name.len() > 32 {
            return Err(ERR_INVALID);
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(ERR_INVALID);
        }
        Ok(())
    }

    pub fn register(
        &mut self,
        name: &str,
        ep_id: u32,
        cap_node: u32,
        owner_pid: u32,
    ) -> Result<(), i64> {
        Self::validate_name(name)?;
        if self.entries.contains_key(name) {
            return Err(ERR_EXISTS);
        }
        self.entries.insert(
            String::from(name),
            ServiceEntry {
                ep_id,
                cap_node,
                owner_pid,
                connects: 0,
            },
        );
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&ServiceEntry> {
        self.entries.get(name)
    }

    pub fn inc_connects(&mut self, name: &str) {
        if let Some(e) = self.entries.get_mut(name) {
            e.connects += 1;
        }
    }

    pub fn remove(&mut self, name: &str) -> Option<ServiceEntry> {
        self.entries.remove(name)
    }

    /// Remove any services backed by `ep_id` (called when a server endpoint closes)
    /// and return their retained capability nodes for release.
    pub fn remove_by_ep(&mut self, ep_id: u32) -> Vec<u32> {
        let doomed: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| e.ep_id == ep_id)
            .map(|(k, _)| k.clone())
            .collect();
        let mut nodes = Vec::new();
        for name in doomed {
            if let Some(e) = self.entries.remove(&name) {
                nodes.push(e.cap_node);
            }
        }
        nodes
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn format_list(&self) -> String {
        let mut out = String::from("NAME              OWNER_PID  EP    CONNECTS\n");
        if self.entries.is_empty() {
            out.push_str("(no services registered)\n");
        } else {
            for (name, e) in &self.entries {
                out.push_str(&format!(
                    "{:<17} {:<10} #{:<4} {}\n",
                    name, e.owner_pid, e.ep_id, e.connects
                ));
            }
        }
        out
    }
}
