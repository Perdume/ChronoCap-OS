//! Sandboxed Host Filesystem MMIO Device (`DEV_HOSTFS`).
//!
//! Exposes a single host directory to the guest OS without ambient host access:
//! - Every path component is strictly validated (no `/`, `\`, `..`, `.`, NUL).
//! - Symlinks are refused (`EDENIED`) and canonical paths are verified to stay
//!   inside the mounted root directory (`EESCAPE`).
//! - Handles are allocated in a bounded table (max 4096) and reclaimed when the
//!   guest kernel drops the last capability referencing a file or directory.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chronocap_abi::*;

use crate::device::Device;
use crate::memory::CowRam;

const MAX_HANDLES: usize = 4096;
const MAX_IO_BYTES: usize = 1024 * 1024; // 1 MiB per MMIO transfer
const MAX_NAME_LEN: usize = 255;

pub struct HostFsDevice {
    base: u64,
    root: PathBuf,
    handles: Vec<Option<PathBuf>>,
    args: [u64; 6],
    result: i64,
}

impl HostFsDevice {
    pub fn new(root_dir: &Path, base: u64) -> Result<Self, String> {
        let canonical = fs::canonicalize(root_dir)
            .map_err(|e| format!("failed to canonicalize mount dir '{}': {e}", root_dir.display()))?;
        if !canonical.is_dir() {
            return Err(format!("mount path '{}' is not a directory", canonical.display()));
        }
        let mut handles = Vec::with_capacity(64);
        handles.push(Some(canonical.clone())); // handle 0 = mounted root
        Ok(Self {
            base,
            root: canonical,
            handles,
            args: [0; 6],
            result: 0,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn validate_component(name: &str) -> Result<(), i64> {
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(ERR_INVALID);
        }
        if name == ".." || name.contains('/') || name.contains('\\') {
            return Err(ERR_PATH_ESCAPE);
        }
        if name == "." || name.contains('\0') {
            return Err(ERR_INVALID);
        }
        Ok(())
    }

    fn read_name(ram: &CowRam, pa: u64, len: u64) -> Result<String, i64> {
        if len == 0 || len as usize > MAX_NAME_LEN {
            return Err(ERR_INVALID);
        }
        let bytes = ram.read_slice(pa, len as usize).ok_or(ERR_BAD_ADDR)?;
        let s = String::from_utf8(bytes).map_err(|_| ERR_INVALID)?;
        Self::validate_component(&s)?;
        Ok(s)
    }

    fn get_handle(&self, h: u64) -> Result<&PathBuf, i64> {
        let idx = usize::try_from(h).map_err(|_| ERR_INVALID)?;
        self.handles
            .get(idx)
            .and_then(|o| o.as_ref())
            .ok_or(ERR_NOT_FOUND)
    }

    fn alloc_handle(&mut self, path: PathBuf) -> Result<u64, i64> {
        for (idx, slot) in self.handles.iter_mut().enumerate().skip(1) {
            if slot.is_none() {
                *slot = Some(path);
                return Ok(idx as u64);
            }
        }
        if self.handles.len() >= MAX_HANDLES {
            return Err(ERR_FULL);
        }
        let idx = self.handles.len();
        self.handles.push(Some(path));
        Ok(idx as u64)
    }

    fn verify_inside_root(&self, path: &Path) -> Result<PathBuf, i64> {
        let meta = fs::symlink_metadata(path).map_err(map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(ERR_DENIED);
        }
        let canon = fs::canonicalize(path).map_err(map_io_err)?;
        if !canon.starts_with(&self.root) {
            return Err(ERR_PATH_ESCAPE);
        }
        Ok(canon)
    }

    fn op_lookup(&mut self, ram: &CowRam) -> Result<i64, i64> {
        let dir_h = self.args[0];
        let name_pa = self.args[1];
        let name_len = self.args[2];
        let flags = self.args[3];

        let parent = self.get_handle(dir_h)?.clone();
        let parent_canon = self.verify_inside_root(&parent)?;
        if !parent_canon.is_dir() {
            return Err(ERR_WRONG_KIND);
        }

        let name = Self::read_name(ram, name_pa, name_len)?;
        let candidate = parent_canon.join(&name);

        let create_file = (flags & OPEN_CREATE_FILE) != 0;
        let create_dir = (flags & OPEN_CREATE_DIR) != 0;
        let truncate = (flags & OPEN_TRUNCATE) != 0;

        let existed = match fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ERR_DENIED);
                }
                Some(meta)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(map_io_err(e)),
        };

        let is_dir = match existed {
            Some(meta) => {
                if create_dir {
                    return Err(ERR_EXISTS);
                }
                let canon = self.verify_inside_root(&candidate)?;
                let dir = meta.is_dir();
                if !dir && truncate {
                    OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&canon)
                        .map_err(map_io_err)?;
                }
                dir
            }
            None => {
                if create_dir {
                    fs::create_dir(&candidate).map_err(map_io_err)?;
                    true
                } else if create_file {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&candidate)
                        .map_err(map_io_err)?;
                    false
                } else {
                    return Err(ERR_NOT_FOUND);
                }
            }
        };

        let final_canon = self.verify_inside_root(&candidate)?;
        let handle = self.alloc_handle(final_canon)?;
        let encoded = handle | if is_dir { HFS_IS_DIR_BIT } else { 0 };
        Ok(encoded as i64)
    }

    fn op_list(&mut self, ram: &mut CowRam) -> Result<i64, i64> {
        let dir_h = self.args[0];
        let out_pa = self.args[1];
        let out_len = self.args[2] as usize;

        let dir_path = self.get_handle(dir_h)?.clone();
        let canon = self.verify_inside_root(&dir_path)?;
        if !canon.is_dir() {
            return Err(ERR_WRONG_KIND);
        }

        let mut entries: Vec<(String, char, u64)> = Vec::new();
        for entry in fs::read_dir(&canon).map_err(map_io_err)? {
            let Ok(entry) = entry else { continue };
            let Ok(name) = entry.file_name().into_string() else { continue };
            let Ok(meta) = fs::symlink_metadata(entry.path()) else { continue };
            let ft = meta.file_type();
            if ft.is_symlink() {
                entries.push((name, 'l', 0));
            } else if ft.is_dir() {
                entries.push((name, 'd', 0));
            } else {
                entries.push((name, 'f', meta.len()));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut text = String::new();
        for (name, kind, sz) in entries {
            match kind {
                'd' => text.push_str(&format!("d  {name}/\n")),
                'l' => text.push_str(&format!("l  {name} (symlink)\n")),
                _ => text.push_str(&format!("f  {name} ({sz} B)\n")),
            }
        }

        let bytes = text.as_bytes();
        let n = bytes.len().min(out_len);
        if !ram.write_slice(out_pa, &bytes[..n]) {
            return Err(ERR_BAD_ADDR);
        }
        Ok(n as i64)
    }

    fn op_read(&mut self, ram: &mut CowRam) -> Result<i64, i64> {
        let file_h = self.args[0];
        let offset = self.args[1];
        let out_pa = self.args[2];
        let out_len = (self.args[3] as usize).min(MAX_IO_BYTES);

        let path = self.get_handle(file_h)?.clone();
        let canon = self.verify_inside_root(&path)?;
        if !canon.is_file() {
            return Err(ERR_WRONG_KIND);
        }

        let mut f = fs::File::open(&canon).map_err(map_io_err)?;
        let file_len = f.metadata().map_err(map_io_err)?.len();
        if offset >= file_len || out_len == 0 {
            return Ok(0);
        }
        f.seek(SeekFrom::Start(offset)).map_err(map_io_err)?;
        let to_read = out_len.min((file_len - offset) as usize);
        let mut buf = vec![0u8; to_read];
        let n = f.read(&mut buf).map_err(map_io_err)?;
        if !ram.write_slice(out_pa, &buf[..n]) {
            return Err(ERR_BAD_ADDR);
        }
        Ok(n as i64)
    }

    fn op_write(&mut self, ram: &CowRam) -> Result<i64, i64> {
        let file_h = self.args[0];
        let data_pa = self.args[1];
        let data_len = self.args[2] as usize;
        let mode = self.args[3];

        if data_len > MAX_IO_BYTES {
            return Err(ERR_INVALID);
        }
        let path = self.get_handle(file_h)?.clone();
        let canon = self.verify_inside_root(&path)?;
        if !canon.is_file() {
            return Err(ERR_WRONG_KIND);
        }

        let data = ram.read_slice(data_pa, data_len).ok_or(ERR_BAD_ADDR)?;
        let mut opts = OpenOptions::new();
        opts.write(true);
        if mode == WRITE_APPEND {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        let mut f = opts.open(&canon).map_err(map_io_err)?;
        f.write_all(&data).map_err(map_io_err)?;
        Ok(data.len() as i64)
    }

    fn op_remove(&mut self, ram: &CowRam) -> Result<i64, i64> {
        let dir_h = self.args[0];
        let name_pa = self.args[1];
        let name_len = self.args[2];

        let parent = self.get_handle(dir_h)?.clone();
        let parent_canon = self.verify_inside_root(&parent)?;
        if !parent_canon.is_dir() {
            return Err(ERR_WRONG_KIND);
        }
        let name = Self::read_name(ram, name_pa, name_len)?;
        let target = parent_canon.join(&name);

        let meta = fs::symlink_metadata(&target).map_err(map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(ERR_DENIED);
        }
        let canon = fs::canonicalize(&target).map_err(map_io_err)?;
        if !canon.starts_with(&self.root) || canon == self.root {
            return Err(ERR_PATH_ESCAPE);
        }
        if meta.is_dir() {
            fs::remove_dir(&canon).map_err(map_io_err)?;
        } else {
            fs::remove_file(&canon).map_err(map_io_err)?;
        }
        Ok(0)
    }

    fn op_close(&mut self) -> Result<i64, i64> {
        let h = usize::try_from(self.args[0]).map_err(|_| ERR_INVALID)?;
        if h == 0 {
            return Ok(0); // root handle stays pinned
        }
        if h < self.handles.len() {
            self.handles[h] = None;
            Ok(0)
        } else {
            Err(ERR_INVALID)
        }
    }
}

fn map_io_err(e: std::io::Error) -> i64 {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => ERR_NOT_FOUND,
        ErrorKind::PermissionDenied => ERR_DENIED,
        ErrorKind::AlreadyExists => ERR_EXISTS,
        ErrorKind::InvalidInput => ERR_INVALID,
        _ => ERR_DENIED,
    }
}

impl Device for HostFsDevice {
    fn kind(&self) -> u32 {
        DEV_HOSTFS
    }

    fn base(&self) -> u64 {
        self.base
    }

    fn size(&self) -> u64 {
        PAGE_SIZE
    }

    fn read(&mut self, offset: u64, _size: u8) -> u64 {
        match offset {
            HFS_RESULT => self.result as u64,
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _size: u8, val: u64, ram: &mut CowRam) {
        match offset {
            HFS_ARG0 => self.args[0] = val,
            HFS_ARG1 => self.args[1] = val,
            HFS_ARG2 => self.args[2] = val,
            HFS_ARG3 => self.args[3] = val,
            HFS_ARG4 => self.args[4] = val,
            HFS_ARG5 => self.args[5] = val,
            HFS_CMD => {
                let res = match val {
                    HFS_OP_LOOKUP => self.op_lookup(ram),
                    HFS_OP_LIST => self.op_list(ram),
                    HFS_OP_READ => self.op_read(ram),
                    HFS_OP_WRITE => self.op_write(ram),
                    HFS_OP_REMOVE => self.op_remove(ram),
                    HFS_OP_CLOSE => self.op_close(),
                    _ => Err(ERR_INVALID),
                };
                self.result = match res {
                    Ok(v) => v,
                    Err(e) => e,
                };
            }
            _ => {}
        }
    }
}
