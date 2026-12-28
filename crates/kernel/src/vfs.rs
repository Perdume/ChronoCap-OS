//! Pluggable Capability-Oriented Virtual Filesystem Layer (100% Safe Rust).
//!
//! Multiplexes multiple [`FsBackend`] implementations (in-memory `RamFs`,
//! host-mounted `HostFsBackend`, or future backends) behind uniform capability
//! `obj_id`s encoded as `(backend_id << 28) | local_id`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;

pub const VFS_LOCAL_MASK: u32 = 0x0FFF_FFFF;

#[inline]
pub const fn encode_vfs_id(backend: u8, local: u32) -> u32 {
    ((backend as u32) << 28) | (local & VFS_LOCAL_MASK)
}

#[inline]
pub const fn decode_vfs_id(vfs_id: u32) -> (u8, u32) {
    ((vfs_id >> 28) as u8, vfs_id & VFS_LOCAL_MASK)
}

/// Trait implemented by any pluggable filesystem backend.
pub trait FsBackend {
    fn name(&self) -> &str;
    fn root_id(&self) -> u32;
    fn list_dir(&self, dir_id: u32) -> Result<String, i64>;
    fn open(&mut self, dir_id: u32, name: &str, flags: u64) -> Result<(u32, ObjKind), i64>;
    fn read_file(&self, file_id: u32, offset: u64, out: &mut [u8]) -> Result<usize, i64>;
    fn write_file(&mut self, file_id: u32, data: &[u8], append: bool) -> Result<usize, i64>;
    fn remove(&mut self, dir_id: u32, name: &str) -> Result<(), i64>;
    fn is_exec(&self, file_id: u32) -> bool;
    fn set_exec(&mut self, file_id: u32, exec: bool) -> Result<(), i64>;
    fn release_obj(&mut self, kind: ObjKind, local_id: u32);
    fn read_whole_file(&self, file_id: u32, max_bytes: usize) -> Result<Vec<u8>, i64>;
}

pub struct Vfs {
    backends: Vec<Box<dyn FsBackend>>,
}

impl Vfs {
    pub fn new() -> Self {
        Self {
            backends: Vec::new(),
        }
    }

    /// Mount a new filesystem backend and return its `(backend_id, root_vfs_id)`.
    pub fn register(&mut self, backend: Box<dyn FsBackend>) -> (u8, u32) {
        let id = self.backends.len() as u8;
        let root_local = backend.root_id();
        self.backends.push(backend);
        (id, encode_vfs_id(id, root_local))
    }

    pub fn backend_count(&self) -> usize {
        self.backends.len()
    }

    fn get(&self, backend: u8) -> Result<&dyn FsBackend, i64> {
        self.backends
            .get(backend as usize)
            .map(|b| b.as_ref())
            .ok_or(ERR_NO_DEVICE)
    }

    fn get_mut(&mut self, backend: u8) -> Result<&mut (dyn FsBackend + 'static), i64> {
        self.backends
            .get_mut(backend as usize)
            .map(|b| b.as_mut())
            .ok_or(ERR_NO_DEVICE)
    }

    pub fn list_dir(&self, vfs_dir_id: u32) -> Result<String, i64> {
        let (b, local) = decode_vfs_id(vfs_dir_id);
        self.get(b)?.list_dir(local)
    }

    pub fn open(&mut self, vfs_dir_id: u32, name: &str, flags: u64) -> Result<(u32, ObjKind), i64> {
        let (b, local) = decode_vfs_id(vfs_dir_id);
        let (child_local, kind) = self.get_mut(b)?.open(local, name, flags)?;
        Ok((encode_vfs_id(b, child_local), kind))
    }

    pub fn read_file(&self, vfs_file_id: u32, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        let (b, local) = decode_vfs_id(vfs_file_id);
        self.get(b)?.read_file(local, offset, out)
    }

    pub fn write_file(&mut self, vfs_file_id: u32, data: &[u8], append: bool) -> Result<usize, i64> {
        let (b, local) = decode_vfs_id(vfs_file_id);
        self.get_mut(b)?.write_file(local, data, append)
    }

    pub fn remove(&mut self, vfs_dir_id: u32, name: &str) -> Result<(), i64> {
        let (b, local) = decode_vfs_id(vfs_dir_id);
        self.get_mut(b)?.remove(local, name)
    }

    pub fn is_exec(&self, vfs_file_id: u32) -> bool {
        let (b, local) = decode_vfs_id(vfs_file_id);
        self.get(b).map(|bk| bk.is_exec(local)).unwrap_or(false)
    }

    pub fn set_exec(&mut self, vfs_file_id: u32, exec: bool) -> Result<(), i64> {
        let (b, local) = decode_vfs_id(vfs_file_id);
        self.get_mut(b)?.set_exec(local, exec)
    }

    pub fn release_obj(&mut self, kind: ObjKind, vfs_id: u32) {
        let (b, local) = decode_vfs_id(vfs_id);
        if let Ok(bk) = self.get_mut(b) {
            bk.release_obj(kind, local);
        }
    }

    pub fn read_whole_file(&self, vfs_file_id: u32, max_bytes: usize) -> Result<Vec<u8>, i64> {
        let (b, local) = decode_vfs_id(vfs_file_id);
        self.get(b)?.read_whole_file(local, max_bytes)
    }
}
