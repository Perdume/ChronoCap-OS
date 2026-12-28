//! Capability-Passing Bounded IPC Channels with Automatic Reclamation (100% Safe Rust).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use chronocap_abi::*;

const MAX_QUEUE: usize = 16;
const MAX_MSG_BYTES: usize = 4096;

pub struct IpcMessage {
    pub data: Vec<u8>,
    pub transferred_cap_node: Option<u32>,
}

struct Endpoint {
    peer_id: u32,
    peer_closed: bool,
    inbox: VecDeque<IpcMessage>,
}

pub struct IpcManager {
    next_id: u32,
    endpoints: BTreeMap<u32, Endpoint>,
}

impl IpcManager {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            endpoints: BTreeMap::new(),
        }
    }

    pub fn create_pair(&mut self) -> (u32, u32) {
        let a = self.next_id;
        let b = self.next_id + 1;
        self.next_id += 2;
        self.endpoints.insert(
            a,
            Endpoint {
                peer_id: b,
                peer_closed: false,
                inbox: VecDeque::new(),
            },
        );
        self.endpoints.insert(
            b,
            Endpoint {
                peer_id: a,
                peer_closed: false,
                inbox: VecDeque::new(),
            },
        );
        (a, b)
    }

    pub fn send(&mut self, ep_id: u32, data: Vec<u8>, cap_node: Option<u32>) -> Result<u32, i64> {
        if data.len() > MAX_MSG_BYTES {
            return Err(ERR_INVALID);
        }
        let ep = self.endpoints.get(&ep_id).ok_or(ERR_CLOSED)?;
        if ep.peer_closed {
            return Err(ERR_CLOSED);
        }
        let peer_id = ep.peer_id;
        let peer = self.endpoints.get_mut(&peer_id).ok_or(ERR_CLOSED)?;
        if peer.inbox.len() >= MAX_QUEUE {
            return Err(ERR_FULL);
        }
        peer.inbox.push_back(IpcMessage {
            data,
            transferred_cap_node: cap_node,
        });
        Ok(peer_id)
    }

    pub fn try_recv(&mut self, ep_id: u32) -> Result<Option<IpcMessage>, i64> {
        let ep = self.endpoints.get_mut(&ep_id).ok_or(ERR_CLOSED)?;
        if let Some(msg) = ep.inbox.pop_front() {
            return Ok(Some(msg));
        }
        if ep.peer_closed {
            return Err(ERR_CLOSED);
        }
        Ok(None)
    }

    /// Close an endpoint when its final capability is collected.
    /// Returns `(peer_id_if_still_open, orphan_in_flight_cap_nodes)` so the kernel
    /// can wake blocked peers and release any undelivered transferred capabilities.
    pub fn close(&mut self, ep_id: u32) -> (Option<u32>, Vec<u32>) {
        let Some(mut ep) = self.endpoints.remove(&ep_id) else {
            return (None, Vec::new());
        };
        let mut orphan_caps = Vec::new();
        while let Some(msg) = ep.inbox.pop_front() {
            if let Some(node) = msg.transferred_cap_node {
                orphan_caps.push(node);
            }
        }
        let peer_id = if let Some(peer) = self.endpoints.get_mut(&ep.peer_id) {
            peer.peer_closed = true;
            Some(ep.peer_id)
        } else {
            None
        };
        (peer_id, orphan_caps)
    }

    pub fn peer_of(&self, ep_id: u32) -> Option<u32> {
        self.endpoints.get(&ep_id).map(|e| e.peer_id)
    }

    pub fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }
}
