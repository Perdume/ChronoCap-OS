//! Native Zero-Trust Capability System with Automatic Reference-Counted GC (100% Safe Rust).
//!
//! No `root`, no UID, no ambient authority. Every resource access requires an
//! unforgeable capability handle in the process's CSpace. Supports monotonic
//! attenuation (`derive`), immediate cascading revocation (`revoke`), and
//! automatic reclamation of unreferenced capability nodes and underlying objects.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;

#[derive(Clone, Debug)]
pub struct CapNode {
    pub id: u32,
    pub parent: Option<u32>,
    pub children: Vec<u32>,
    pub obj_id: u32,
    pub kind: ObjKind,
    pub rights: Rights,
    pub revoked: bool,
    /// Number of active holders (CSpace slots, in-flight IPC messages, service registry entries).
    pub holders: u32,
    pub label: String,
}

pub struct CapManager {
    next_id: u32,
    nodes: BTreeMap<u32, CapNode>,
    /// Live CapNode count per `(kind as u32, obj_id)`. When this hits 0, the object is queued in `released`.
    obj_refs: BTreeMap<(u32, u32), u32>,
    /// Objects whose last capability node was collected and now need subsystem cleanup.
    released: Vec<(ObjKind, u32)>,
}

impl CapManager {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            nodes: BTreeMap::new(),
            obj_refs: BTreeMap::new(),
            released: Vec::new(),
        }
    }

    fn inc_obj_ref(&mut self, kind: ObjKind, obj_id: u32) {
        let entry = self.obj_refs.entry((kind as u32, obj_id)).or_insert(0);
        *entry += 1;
    }

    fn dec_obj_ref(&mut self, kind: ObjKind, obj_id: u32) {
        let key = (kind as u32, obj_id);
        if let Some(cnt) = self.obj_refs.get_mut(&key) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.obj_refs.remove(&key);
                self.released.push((kind, obj_id));
            }
        }
    }

    pub fn obj_ref_count(&self, kind: ObjKind, obj_id: u32) -> u32 {
        self.obj_refs.get(&(kind as u32, obj_id)).copied().unwrap_or(0)
    }

    /// Drain all `(ObjKind, obj_id)` pairs whose final capability was just collected.
    pub fn take_released(&mut self) -> Vec<(ObjKind, u32)> {
        core::mem::take(&mut self.released)
    }

    pub fn mint_root(&mut self, obj_id: u32, kind: ObjKind, rights: Rights, label: &str) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.nodes.insert(
            id,
            CapNode {
                id,
                parent: None,
                children: Vec::new(),
                obj_id,
                kind,
                rights,
                revoked: false,
                holders: 0,
                label: String::from(label),
            },
        );
        self.inc_obj_ref(kind, obj_id);
        id
    }

    /// Monotonically derive a child capability (can only keep or reduce rights, never escalate).
    pub fn derive(&mut self, parent_id: u32, new_rights: Rights, label_override: Option<&str>) -> Result<u32, i64> {
        let (obj_id, kind, parent_rights, revoked, parent_label) = {
            let p = self.nodes.get(&parent_id).ok_or(ERR_NO_CAP)?;
            (p.obj_id, p.kind, p.rights, p.revoked, p.label.clone())
        };
        if revoked {
            return Err(ERR_REVOKED);
        }
        if !new_rights.is_subset_of(parent_rights) {
            return Err(ERR_DENIED);
        }
        let id = self.next_id;
        self.next_id += 1;
        let label = label_override.map(String::from).unwrap_or(parent_label);
        self.nodes.insert(
            id,
            CapNode {
                id,
                parent: Some(parent_id),
                children: Vec::new(),
                obj_id,
                kind,
                rights: new_rights,
                revoked: false,
                holders: 0,
                label,
            },
        );
        self.inc_obj_ref(kind, obj_id);
        if let Some(p) = self.nodes.get_mut(&parent_id) {
            p.children.push(id);
        }
        Ok(id)
    }

    /// Derive a new capability for a child object (e.g., opening a file inside a Dir cap),
    /// linked under `parent_dir_node_id` so revoking the Dir cap ALSO revokes opened file caps!
    pub fn derive_sub_object(
        &mut self,
        parent_dir_node_id: u32,
        child_obj_id: u32,
        child_kind: ObjKind,
        rights: Rights,
        label: &str,
    ) -> Result<u32, i64> {
        let p = self.nodes.get(&parent_dir_node_id).ok_or(ERR_NO_CAP)?;
        if p.revoked {
            return Err(ERR_REVOKED);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.nodes.insert(
            id,
            CapNode {
                id,
                parent: Some(parent_dir_node_id),
                children: Vec::new(),
                obj_id: child_obj_id,
                kind: child_kind,
                rights,
                revoked: false,
                holders: 0,
                label: String::from(label),
            },
        );
        self.inc_obj_ref(child_kind, child_obj_id);
        if let Some(p) = self.nodes.get_mut(&parent_dir_node_id) {
            p.children.push(id);
        }
        Ok(id)
    }

    /// Increment holder count when placing a node in a CSpace, IPC inbox, or service registry.
    pub fn retain(&mut self, node_id: u32) {
        if let Some(n) = self.nodes.get_mut(&node_id) {
            n.holders = n.holders.saturating_add(1);
        }
    }

    /// Decrement holder count and automatically garbage-collect the node (and any now-empty
    /// unheld ancestors) when `holders == 0 && children.is_empty()`.
    pub fn release(&mut self, node_id: u32) {
        if let Some(n) = self.nodes.get_mut(&node_id) {
            n.holders = n.holders.saturating_sub(1);
        }
        self.try_collect(node_id);
    }

    /// Clean up a freshly minted/derived node that was never retained (error rollback path).
    pub fn discard_unretained(&mut self, node_id: u32) {
        self.try_collect(node_id);
    }

    fn try_collect(&mut self, start_id: u32) {
        let mut cur = Some(start_id);
        while let Some(id) = cur {
            let can_collect = match self.nodes.get(&id) {
                Some(n) => n.holders == 0 && n.children.is_empty(),
                None => false,
            };
            if !can_collect {
                break;
            }
            let removed = self.nodes.remove(&id).unwrap();
            self.dec_obj_ref(removed.kind, removed.obj_id);
            if let Some(parent_id) = removed.parent {
                if let Some(parent) = self.nodes.get_mut(&parent_id) {
                    parent.children.retain(|&c| c != id);
                }
                cur = Some(parent_id);
            } else {
                cur = None;
            }
        }
    }

    /// Cascading revocation: immediately invalidates `node_id` and its ENTIRE derivation subtree
    /// across all processes in the system!
    pub fn revoke(&mut self, node_id: u32) -> Result<usize, i64> {
        let node = self.nodes.get(&node_id).ok_or(ERR_NO_CAP)?;
        if node.revoked {
            return Err(ERR_REVOKED);
        }
        if !node.rights.contains(Rights::REVOKE) {
            return Err(ERR_DENIED);
        }

        let mut stack = Vec::new();
        stack.push(node_id);
        let mut count = 0usize;
        while let Some(cur) = stack.pop() {
            if let Some(n) = self.nodes.get_mut(&cur) {
                if !n.revoked {
                    n.revoked = true;
                    count += 1;
                }
                for &ch in &n.children {
                    stack.push(ch);
                }
            }
        }
        Ok(count)
    }

    pub fn check(&self, node_id: u32, expected_kind: Option<ObjKind>, req: Rights) -> Result<&CapNode, i64> {
        let node = self.nodes.get(&node_id).ok_or(ERR_NO_CAP)?;
        if node.revoked {
            return Err(ERR_REVOKED);
        }
        if let Some(k) = expected_kind {
            if node.kind != k {
                return Err(ERR_WRONG_KIND);
            }
        }
        if !node.rights.contains(req) {
            return Err(ERR_DENIED);
        }
        Ok(node)
    }

    pub fn get(&self, node_id: u32) -> Option<&CapNode> {
        self.nodes.get(&node_id)
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        let total = self.nodes.len();
        let revoked = self.nodes.values().filter(|n| n.revoked).count();
        (total, total - revoked, revoked)
    }
}

/// Per-process Capability Space mapping small integer handles to kernel CapNode IDs.
pub struct CSpace {
    slots: BTreeMap<u32, u32>,
}

impl CSpace {
    pub fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    pub fn insert_at(&mut self, handle: u32, node_id: u32) -> Option<u32> {
        self.slots.insert(handle, node_id)
    }

    pub fn insert_next(&mut self, node_id: u32) -> u32 {
        let mut h = 0u32;
        while self.slots.contains_key(&h) {
            h += 1;
        }
        self.slots.insert(h, node_id);
        h
    }

    pub fn get(&self, handle: u32) -> Option<u32> {
        self.slots.get(&handle).copied()
    }

    pub fn remove(&mut self, handle: u32) -> Option<u32> {
        self.slots.remove(&handle)
    }

    pub fn drain_all(&mut self) -> Vec<u32> {
        let nodes: Vec<u32> = self.slots.values().copied().collect();
        self.slots.clear();
        nodes
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u32, &u32)> {
        self.slots.iter()
    }
}

pub fn format_rights(r: Rights) -> String {
    let mut s = String::new();
    if r.contains(Rights::READ) { s.push('R'); }
    if r.contains(Rights::WRITE) { s.push('W'); }
    if r.contains(Rights::EXEC) { s.push('X'); }
    if r.contains(Rights::CREATE) { s.push('C'); }
    if r.contains(Rights::DELETE) { s.push('D'); }
    if r.contains(Rights::LIST) { s.push('L'); }
    if r.contains(Rights::GRANT) { s.push('G'); }
    if r.contains(Rights::REVOKE) { s.push('V'); }
    if r.contains(Rights::SPAWN) { s.push('P'); }
    if r.contains(Rights::TIME) { s.push('T'); }
    if r.contains(Rights::RNG) { s.push('N'); }
    if r.contains(Rights::SNAPSHOT) { s.push('S'); }
    if r.contains(Rights::SYS_INFO) { s.push('I'); }
    if r.contains(Rights::WAIT) { s.push('A'); }
    if r.contains(Rights::KILL) { s.push('K'); }
    if s.is_empty() { s.push('-'); }
    s
}
