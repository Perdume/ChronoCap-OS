//! Host Filesystem VFS Backend (`HostFsBackend`, 100% Safe Rust).
//!
//! Bridges the pluggable `DEV_HOSTFS` MMIO device discovered from the Device Table
//! into the uniform capability VFS. Host files cannot be directly marked executable;
//! users must explicitly copy/install them into `@apps` to execute them.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use chronocap_abi::*;
use chronocap_tcb::mmio;

use crate::fs::RamFs;
use crate::vfs::FsBackend;

pub struct HostFsBackend {
    base: u64,
    name: String,
}

impl HostFsBackend {
    pub fn new(base: u64) -> Self {
        Self {
            base,
            name: String::from("hostfs"),
        }
    }
}

impl FsBackend for HostFsBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn root_id(&self) -> u32 {
        HFS_ROOT_HANDLE as u32
    }

    fn list_dir(&self, dir_id: u32) -> Result<String, i64> {
        let mut buf = vec![0u8; 16384];
        let res = mmio::hostfs_list(self.base, dir_id as u64, &mut buf);
        if res < 0 {
            return Err(res);
        }
        let n = (res as usize).min(buf.len());
        Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    fn open(&mut self, dir_id: u32, name: &str, flags: u64) -> Result<(u32, ObjKind), i64> {
        RamFs::validate_component(name)?;
        if (flags & OPEN_MARK_EXEC) != 0 {
            return Err(ERR_DENIED);
        }
        let res = mmio::hostfs_lookup(self.base, dir_id as u64, name.as_bytes(), flags);
        if res < 0 {
            return Err(res);
        }
        let raw = res as u64;
        let is_dir = (raw & HFS_IS_DIR_BIT) != 0;
        let handle = (raw & 0x0FFF_FFFF) as u32;
        Ok((handle, if is_dir { ObjKind::Dir } else { ObjKind::File }))
    }

    fn read_file(&self, file_id: u32, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        let res = mmio::hostfs_read(self.base, file_id as u64, offset, out);
        if res < 0 {
            Err(res)
        } else {
            Ok(res as usize)
        }
    }

    fn write_file(&mut self, file_id: u32, data: &[u8], append: bool) -> Result<usize, i64> {
        let mode = if append { WRITE_APPEND } else { WRITE_REPLACE };
        let res = mmio::hostfs_write(self.base, file_id as u64, data, mode);
        if res < 0 {
            Err(res)
        } else {
            Ok(res as usize)
        }
    }

    fn remove(&mut self, dir_id: u32, name: &str) -> Result<(), i64> {
        RamFs::validate_component(name)?;
        let res = mmio::hostfs_remove(self.base, dir_id as u64, name.as_bytes());
        if res < 0 {
            Err(res)
        } else {
            Ok(())
        }
    }

    fn is_exec(&self, _file_id: u32) -> bool {
        false
    }

    fn set_exec(&mut self, _file_id: u32, _exec: bool) -> Result<(), i64> {
        Err(ERR_DENIED)
    }

    fn release_obj(&mut self, _kind: ObjKind, local_id: u32) {
        if local_id != HFS_ROOT_HANDLE as u32 {
            let _ = mmio::hostfs_close(self.base, local_id as u64);
        }
    }

    fn read_whole_file(&self, file_id: u32, max_bytes: usize) -> Result<Vec<u8>, i64> {
        let mut out = Vec::new();
        let mut chunk = vec![0u8; 32768];
        let mut offset = 0u64;
        loop {
            let n = self.read_file(file_id, offset, &mut chunk)?;
            if n == 0 {
                break;
            }
            if out.len() + n > max_bytes {
                return Err(ERR_NO_MEM);
            }
            out.extend_from_slice(&chunk[..n]);
            offset += n as u64;
        }
        Ok(out)
    }
}
