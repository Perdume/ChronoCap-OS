//! In-Memory Capability Object Filesystem (`RamFs`, implementing `FsBackend`).
//!
//! No global root `/` traversal and no `..` escape: every operation acts strictly
//! on a single component inside a caller-supplied Directory capability handle.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use chronocap_abi::*;

use crate::vfs::FsBackend;

pub enum FsNode {
    Dir {
        name: String,
        entries: BTreeMap<String, u32>,
    },
    File {
        name: String,
        data: Vec<u8>,
        executable: bool,
    },
}

pub struct RamFs {
    next_id: u32,
    nodes: BTreeMap<u32, FsNode>,
    pub root_id: u32,
    pub bin_id: u32,
    pub work_id: u32,
    pub apps_id: u32,
}

impl RamFs {
    pub fn new() -> Self {
        let mut s = Self {
            next_id: 1,
            nodes: BTreeMap::new(),
            root_id: 0,
            bin_id: 0,
            work_id: 0,
            apps_id: 0,
        };
        s.root_id = s.alloc_dir("root");
        s.bin_id = s.create_subdir(s.root_id, "bin").unwrap();
        s.work_id = s.create_subdir(s.root_id, "work").unwrap();
        s.apps_id = s.create_subdir(s.root_id, "apps").unwrap();
        s
    }

    fn alloc_dir(&mut self, name: &str) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.nodes.insert(
            id,
            FsNode::Dir {
                name: String::from(name),
                entries: BTreeMap::new(),
            },
        );
        id
    }

    fn alloc_file(&mut self, name: &str, data: Vec<u8>, executable: bool) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.nodes.insert(
            id,
            FsNode::File {
                name: String::from(name),
                data,
                executable,
            },
        );
        id
    }

    pub fn validate_component(name: &str) -> Result<(), i64> {
        if name.is_empty() || name.len() > 255 {
            return Err(ERR_INVALID);
        }
        if name == "." || name == ".." || name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(ERR_PATH_ESCAPE);
        }
        Ok(())
    }

    pub fn create_subdir(&mut self, dir_id: u32, name: &str) -> Result<u32, i64> {
        Self::validate_component(name)?;
        if let Some(FsNode::Dir { entries, .. }) = self.nodes.get(&dir_id) {
            if let Some(&existing) = entries.get(name) {
                return match self.nodes.get(&existing) {
                    Some(FsNode::Dir { .. }) => Ok(existing),
                    _ => Err(ERR_EXISTS),
                };
            }
        } else {
            return Err(ERR_WRONG_KIND);
        }
        let new_id = self.alloc_dir(name);
        if let Some(FsNode::Dir { entries, .. }) = self.nodes.get_mut(&dir_id) {
            entries.insert(String::from(name), new_id);
        }
        Ok(new_id)
    }

    pub fn create_or_open_file(
        &mut self,
        dir_id: u32,
        name: &str,
        create: bool,
        truncate: bool,
        mark_exec: bool,
    ) -> Result<(u32, ObjKind), i64> {
        Self::validate_component(name)?;
        let existing = match self.nodes.get(&dir_id) {
            Some(FsNode::Dir { entries, .. }) => entries.get(name).copied(),
            _ => return Err(ERR_WRONG_KIND),
        };

        if let Some(id) = existing {
            match self.nodes.get_mut(&id) {
                Some(FsNode::Dir { .. }) => return Ok((id, ObjKind::Dir)),
                Some(FsNode::File { data, executable, .. }) => {
                    if truncate {
                        data.clear();
                    }
                    if mark_exec {
                        *executable = true;
                    }
                    return Ok((id, ObjKind::File));
                }
                None => return Err(ERR_NOT_FOUND),
            }
        }

        if !create {
            return Err(ERR_NOT_FOUND);
        }
        let new_id = self.alloc_file(name, Vec::new(), mark_exec);
        if let Some(FsNode::Dir { entries, .. }) = self.nodes.get_mut(&dir_id) {
            entries.insert(String::from(name), new_id);
        }
        Ok((new_id, ObjKind::File))
    }

    pub fn lookup_in_dir(&self, dir_id: u32, name: &str) -> Option<u32> {
        match self.nodes.get(&dir_id) {
            Some(FsNode::Dir { entries, .. }) => entries.get(name).copied(),
            _ => None,
        }
    }

    /// Populate from embedded `CCAPFS01` binary archive.
    pub fn load_initfs(&mut self, archive: &[u8]) {
        if archive.len() < 12 || &archive[0..8] != INITFS_MAGIC {
            return;
        }
        let count = u32::from_le_bytes([archive[8], archive[9], archive[10], archive[11]]) as usize;
        let mut pos = 12usize;
        for _ in 0..count {
            if pos + 8 > archive.len() {
                break;
            }
            let is_dir = archive[pos] != 0;
            let exec = archive[pos + 1] != 0;
            let path_len = u16::from_le_bytes([archive[pos + 2], archive[pos + 3]]) as usize;
            let data_len = u32::from_le_bytes([
                archive[pos + 4],
                archive[pos + 5],
                archive[pos + 6],
                archive[pos + 7],
            ]) as usize;
            pos += 8;
            if pos + path_len + data_len > archive.len() {
                break;
            }
            let path = core::str::from_utf8(&archive[pos..pos + path_len]).unwrap_or("");
            pos += path_len;
            let data = &archive[pos..pos + data_len];
            pos += data_len;

            self.insert_initfs_path(path, is_dir, exec, data);
        }
    }

    fn insert_initfs_path(&mut self, path: &str, is_dir: bool, exec: bool, data: &[u8]) {
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return;
        }
        let mut cur_dir = self.root_id;
        for &part in &parts[..parts.len() - 1] {
            if let Ok(next) = self.create_subdir(cur_dir, part) {
                cur_dir = next;
            } else {
                return;
            }
        }
        let leaf = parts[parts.len() - 1];
        if is_dir {
            let _ = self.create_subdir(cur_dir, leaf);
        } else {
            let fid = self.alloc_file(leaf, data.to_vec(), exec);
            if let Some(FsNode::Dir { entries, .. }) = self.nodes.get_mut(&cur_dir) {
                entries.insert(String::from(leaf), fid);
            }
        }
    }
}

impl FsBackend for RamFs {
    fn name(&self) -> &str {
        "ramfs"
    }

    fn root_id(&self) -> u32 {
        self.root_id
    }

    fn list_dir(&self, dir_id: u32) -> Result<String, i64> {
        let entries = match self.nodes.get(&dir_id) {
            Some(FsNode::Dir { entries, .. }) => entries,
            _ => return Err(ERR_WRONG_KIND),
        };
        let mut out = String::new();
        for (name, &id) in entries {
            match self.nodes.get(&id) {
                Some(FsNode::Dir { entries: sub, .. }) => {
                    out.push_str("d  ");
                    out.push_str(name);
                    out.push_str("/ (");
                    push_usize(&mut out, sub.len());
                    out.push_str(" items)\n");
                }
                Some(FsNode::File { data, executable, .. }) => {
                    out.push_str(if *executable { "x  " } else { "f  " });
                    out.push_str(name);
                    out.push_str(" (");
                    push_usize(&mut out, data.len());
                    out.push_str(" B)\n");
                }
                None => {}
            }
        }
        Ok(out)
    }

    fn open(&mut self, dir_id: u32, name: &str, flags: u64) -> Result<(u32, ObjKind), i64> {
        let create_dir = (flags & OPEN_CREATE_DIR) != 0;
        let create_file = (flags & OPEN_CREATE_FILE) != 0;
        let truncate = (flags & OPEN_TRUNCATE) != 0;
        let mark_exec = (flags & OPEN_MARK_EXEC) != 0;
        if create_dir {
            self.create_subdir(dir_id, name).map(|id| (id, ObjKind::Dir))
        } else {
            self.create_or_open_file(dir_id, name, create_file, truncate, mark_exec)
        }
    }

    fn read_file(&self, file_id: u32, offset: u64, out: &mut [u8]) -> Result<usize, i64> {
        match self.nodes.get(&file_id) {
            Some(FsNode::File { data, .. }) => {
                let off = offset as usize;
                if off >= data.len() || out.is_empty() {
                    return Ok(0);
                }
                let n = (data.len() - off).min(out.len());
                out[..n].copy_from_slice(&data[off..off + n]);
                Ok(n)
            }
            Some(FsNode::Dir { .. }) => Err(ERR_WRONG_KIND),
            None => Err(ERR_NOT_FOUND),
        }
    }

    fn write_file(&mut self, file_id: u32, bytes: &[u8], append: bool) -> Result<usize, i64> {
        match self.nodes.get_mut(&file_id) {
            Some(FsNode::File { data, .. }) => {
                if !append {
                    data.clear();
                }
                data.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            Some(FsNode::Dir { .. }) => Err(ERR_WRONG_KIND),
            None => Err(ERR_NOT_FOUND),
        }
    }

    fn remove(&mut self, dir_id: u32, name: &str) -> Result<(), i64> {
        Self::validate_component(name)?;
        let target = match self.nodes.get_mut(&dir_id) {
            Some(FsNode::Dir { entries, .. }) => entries.remove(name).ok_or(ERR_NOT_FOUND)?,
            _ => return Err(ERR_WRONG_KIND),
        };
        self.nodes.remove(&target);
        Ok(())
    }

    fn is_exec(&self, file_id: u32) -> bool {
        matches!(self.nodes.get(&file_id), Some(FsNode::File { executable: true, .. }))
    }

    fn set_exec(&mut self, file_id: u32, exec: bool) -> Result<(), i64> {
        match self.nodes.get_mut(&file_id) {
            Some(FsNode::File { executable, .. }) => {
                *executable = exec;
                Ok(())
            }
            Some(FsNode::Dir { .. }) => Err(ERR_WRONG_KIND),
            None => Err(ERR_NOT_FOUND),
        }
    }

    fn release_obj(&mut self, _kind: ObjKind, _local_id: u32) {}

    fn read_whole_file(&self, file_id: u32, max_bytes: usize) -> Result<Vec<u8>, i64> {
        match self.nodes.get(&file_id) {
            Some(FsNode::File { data, .. }) => {
                if data.len() > max_bytes {
                    return Err(ERR_NO_MEM);
                }
                Ok(data.clone())
            }
            Some(FsNode::Dir { .. }) => Err(ERR_WRONG_KIND),
            None => Err(ERR_NOT_FOUND),
        }
    }
}

pub fn push_usize(out: &mut String, mut n: usize) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while n > 0 {
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        out.push(buf[i] as char);
    }
}
