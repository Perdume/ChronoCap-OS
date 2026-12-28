#![no_std]

//! ChronoCap OS U-mode Userland SDK (`#![no_std]` + `alloc` heap, formatting macros,
//! and typed capability/service/VFS syscall wrappers).

pub extern crate alloc;
pub use chronocap_abi::*;

use alloc::string::String;
use alloc::vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt;
use core::panic::PanicInfo;
use core::ptr;

global_asm!(
    r#"
.section .text.entry
.globl _start
_start:
    call user_main
    # Pass return value in a0 to SYS_EXIT (1)
    li a7, 1
    ecall
1:
    j 1b
"#
);

// ---------------------------------------------------------------------------
// Lazy mmap_anon-backed U-mode Global Heap Allocator (first-fit + coalescing)
// ---------------------------------------------------------------------------

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

const MIN_BLOCK: usize = core::mem::size_of::<FreeNode>();
const MIN_ARENA_PAGES: u64 = 16; // 64 KiB per growth

struct UserHeapInner {
    head: *mut FreeNode,
}

pub struct UserHeap {
    inner: UnsafeCell<UserHeapInner>,
}

unsafe impl Sync for UserHeap {}

#[global_allocator]
static USER_HEAP: UserHeap = UserHeap {
    inner: UnsafeCell::new(UserHeapInner {
        head: ptr::null_mut(),
    }),
};

#[inline]
fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

impl UserHeap {
    unsafe fn insert_free(inner: &mut UserHeapInner, block_start: usize, block_size: usize) {
        let node = block_start as *mut FreeNode;
        (*node).size = block_size;

        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut cur = inner.head;
        while !cur.is_null() && (cur as usize) < block_start {
            prev = cur;
            cur = (*cur).next;
        }
        (*node).next = cur;
        if prev.is_null() {
            inner.head = node;
        } else {
            (*prev).next = node;
        }
        if !cur.is_null() && block_start + (*node).size == cur as usize {
            (*node).size += (*cur).size;
            (*node).next = (*cur).next;
        }
        if !prev.is_null() && (prev as usize) + (*prev).size == node as usize {
            (*prev).size += (*node).size;
            (*prev).next = (*node).next;
        }
    }

    unsafe fn try_alloc(inner: &mut UserHeapInner, layout: Layout) -> *mut u8 {
        let align = layout.align().max(core::mem::align_of::<FreeNode>());
        let req_size = align_up(layout.size().max(MIN_BLOCK), align);
        let hdr_size = 16usize;

        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut cur = inner.head;
        while !cur.is_null() {
            let block_start = cur as usize;
            let block_size = (*cur).size;
            let block_end = block_start + block_size;

            let user_ptr = align_up(block_start + hdr_size, align);
            let alloc_end = align_up(user_ptr + req_size, core::mem::align_of::<FreeNode>());

            if alloc_end <= block_end {
                let rem = block_end - alloc_end;
                let next_node = (*cur).next;
                let new_next = if rem >= MIN_BLOCK {
                    let split = alloc_end as *mut FreeNode;
                    (*split).size = rem;
                    (*split).next = next_node;
                    split
                } else {
                    next_node
                };
                let total_taken = if rem >= MIN_BLOCK {
                    alloc_end - block_start
                } else {
                    block_size
                };
                if prev.is_null() {
                    inner.head = new_next;
                } else {
                    (*prev).next = new_next;
                }
                let meta = (user_ptr - hdr_size) as *mut usize;
                *meta = block_start;
                *meta.add(1) = total_taken;
                return user_ptr as *mut u8;
            }

            prev = cur;
            cur = (*cur).next;
        }
        ptr::null_mut()
    }
}

unsafe impl GlobalAlloc for UserHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let inner = &mut *self.inner.get();
        let p = Self::try_alloc(inner, layout);
        if !p.is_null() {
            return p;
        }
        // Grow heap via SYS_MMAP_ANON (strictly RW, never executable)
        let need_bytes = layout.size().saturating_add(layout.align()).saturating_add(64);
        let need_pages = ((need_bytes as u64 + PAGE_SIZE - 1) / PAGE_SIZE).max(MIN_ARENA_PAGES);
        let addr = mmap_anon(need_pages, PROT_READ | PROT_WRITE);
        if addr <= 0 {
            return ptr::null_mut();
        }
        Self::insert_free(inner, addr as usize, (need_pages * PAGE_SIZE) as usize);
        Self::try_alloc(inner, layout)
    }

    unsafe fn dealloc(&self, ptr_raw: *mut u8, _layout: Layout) {
        if ptr_raw.is_null() {
            return;
        }
        let inner = &mut *self.inner.get();
        let meta = (ptr_raw as usize - 16) as *const usize;
        let block_start = *meta;
        let block_size = *meta.add(1);
        Self::insert_free(inner, block_start, block_size);
    }
}

// ---------------------------------------------------------------------------
// Raw Syscall ABI & Typed Wrappers
// ---------------------------------------------------------------------------

#[inline(always)]
pub fn syscall6(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "ecall",
            in("a7") num,
            inout("a0") a0 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            options(nostack)
        );
    }
    ret
}

pub fn exit(code: i64) -> ! {
    syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0);
    loop {}
}

pub fn yield_now() {
    syscall6(SYS_YIELD, 0, 0, 0, 0, 0, 0);
}

pub fn get_args(buf: &mut [u8]) -> i64 {
    syscall6(SYS_GET_ARGS, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0, 0)
}

pub fn args_string() -> String {
    let mut buf = [0u8; 1024];
    let n = get_args(&mut buf);
    if n <= 0 {
        String::new()
    } else {
        String::from(core::str::from_utf8(&buf[..n as usize]).unwrap_or(""))
    }
}

pub fn cap_list(buf: &mut [u8]) -> i64 {
    syscall6(SYS_CAP_LIST, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0, 0)
}

pub fn cap_derive(src_handle: u32, new_rights: Rights) -> i64 {
    syscall6(SYS_CAP_DERIVE, src_handle as u64, new_rights.0 as u64, 0, 0, 0, 0)
}

pub fn cap_revoke(handle: u32) -> i64 {
    syscall6(SYS_CAP_REVOKE, handle as u64, 0, 0, 0, 0, 0)
}

pub fn cap_drop(handle: u32) -> i64 {
    syscall6(SYS_CAP_DROP, handle as u64, 0, 0, 0, 0, 0)
}

pub fn read(handle: u32, buf: &mut [u8]) -> i64 {
    read_at(handle, 0, buf)
}

pub fn read_at(handle: u32, offset: u64, buf: &mut [u8]) -> i64 {
    syscall6(
        SYS_READ,
        handle as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        offset,
        0,
        0,
    )
}

pub fn write(handle: u32, buf: &[u8]) -> i64 {
    write_mode(handle, buf, WRITE_REPLACE)
}

pub fn write_mode(handle: u32, buf: &[u8], mode: u64) -> i64 {
    syscall6(
        SYS_WRITE,
        handle as u64,
        buf.as_ptr() as u64,
        buf.len() as u64,
        mode,
        0,
        0,
    )
}

pub fn dir_list(dir_handle: u32, buf: &mut [u8]) -> i64 {
    syscall6(SYS_DIR_LIST, dir_handle as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0)
}

pub fn dir_open(dir_handle: u32, name: &str, rights: Rights, flags: u64) -> i64 {
    syscall6(
        SYS_DIR_OPEN,
        dir_handle as u64,
        name.as_ptr() as u64,
        name.len() as u64,
        rights.0 as u64,
        flags,
        0,
    )
}

pub fn dir_remove(dir_handle: u32, name: &str) -> i64 {
    syscall6(
        SYS_DIR_REMOVE,
        dir_handle as u64,
        name.as_ptr() as u64,
        name.len() as u64,
        0,
        0,
        0,
    )
}

pub fn chan_create() -> Result<(u32, u32), i64> {
    let mut pair = [0u32; 2];
    let r = syscall6(SYS_CHAN_CREATE, pair.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
    if r < 0 {
        Err(r)
    } else {
        Ok((pair[0], pair[1]))
    }
}

pub fn chan_send(chan_handle: u32, data: &[u8], pass_cap: Option<u32>) -> i64 {
    let cap_arg = pass_cap.map(|h| h as u64).unwrap_or(CAP_NONE);
    syscall6(
        SYS_CHAN_SEND,
        chan_handle as u64,
        data.as_ptr() as u64,
        data.len() as u64,
        cap_arg,
        0,
        0,
    )
}

pub fn chan_recv(chan_handle: u32, buf: &mut [u8]) -> Result<(usize, Option<u32>), i64> {
    let mut out_cap: u64 = CAP_NONE;
    let r = syscall6(
        SYS_CHAN_RECV,
        chan_handle as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        (&mut out_cap as *mut u64) as u64,
        0,
        0,
    );
    if r < 0 {
        Err(r)
    } else {
        let cap = if out_cap == CAP_NONE { None } else { Some(out_cap as u32) };
        Ok((r as usize, cap))
    }
}

pub fn chan_recv_nonblock(chan_handle: u32, buf: &mut [u8]) -> Result<Option<(usize, Option<u32>)>, i64> {
    let mut out_cap: u64 = CAP_NONE;
    let r = syscall6(
        SYS_CHAN_RECV,
        chan_handle as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        (&mut out_cap as *mut u64) as u64,
        RECV_NONBLOCK,
        0,
    );
    if r == ERR_WOULD_BLOCK {
        Ok(None)
    } else if r < 0 {
        Err(r)
    } else {
        let cap = if out_cap == CAP_NONE { None } else { Some(out_cap as u32) };
        Ok(Some((r as usize, cap)))
    }
}

pub fn spawn(bin_handle: u32, transfers: &[CapTransfer], args: &str) -> i64 {
    syscall6(
        SYS_SPAWN,
        bin_handle as u64,
        transfers.as_ptr() as u64,
        transfers.len() as u64,
        args.as_ptr() as u64,
        args.len() as u64,
        0,
    )
}

pub fn wait(proc_handle: u32) -> Result<(u32, i64), i64> {
    let mut code: i64 = 0;
    let r = syscall6(SYS_WAIT, proc_handle as u64, (&mut code as *mut i64) as u64, 0, 0, 0, 0);
    if r < 0 {
        Err(r)
    } else {
        Ok((r as u32, code))
    }
}

pub fn wait_nohang(proc_handle: u32) -> Result<Option<(u32, i64)>, i64> {
    let mut code: i64 = 0;
    let r = syscall6(
        SYS_WAIT,
        proc_handle as u64,
        (&mut code as *mut i64) as u64,
        WAIT_NOHANG,
        0,
        0,
        0,
    );
    if r == ERR_WOULD_BLOCK {
        Ok(None)
    } else if r < 0 {
        Err(r)
    } else {
        Ok(Some((r as u32, code)))
    }
}

pub fn kill(proc_handle: u32) -> i64 {
    syscall6(SYS_KILL, proc_handle as u64, 0, 0, 0, 0, 0)
}

pub fn time_now(clock_handle: u32) -> i64 {
    syscall6(SYS_TIME_NOW, clock_handle as u64, 0, 0, 0, 0, 0)
}

pub fn rng_fill(rng_handle: u32, buf: &mut [u8]) -> i64 {
    syscall6(SYS_RNG_FILL, rng_handle as u64, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0)
}

pub fn sys_info(info_handle: u32, query: u64, buf: &mut [u8]) -> i64 {
    syscall6(
        SYS_SYS_INFO,
        info_handle as u64,
        query,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
        0,
    )
}

pub fn timeline_op(tl_handle: u32, op: u64, arg: &str, out: &mut [u8]) -> i64 {
    syscall6(
        SYS_TIMELINE_OP,
        tl_handle as u64,
        op,
        arg.as_ptr() as u64,
        arg.len() as u64,
        out.as_mut_ptr() as u64,
        out.len() as u64,
    )
}

pub fn mmap_anon(pages: u64, prot: u64) -> i64 {
    syscall6(SYS_MMAP_ANON, pages, prot, 0, 0, 0, 0)
}

pub fn svc_register(reg_handle: u32, name: &str, chan_handle: u32) -> i64 {
    syscall6(
        SYS_SVC_REGISTER,
        reg_handle as u64,
        name.as_ptr() as u64,
        name.len() as u64,
        chan_handle as u64,
        0,
        0,
    )
}

pub fn svc_connect(reg_handle: u32, name: &str) -> i64 {
    syscall6(
        SYS_SVC_CONNECT,
        reg_handle as u64,
        name.as_ptr() as u64,
        name.len() as u64,
        0,
        0,
        0,
    )
}

pub fn svc_list(reg_handle: u32, buf: &mut [u8]) -> i64 {
    syscall6(
        SYS_SVC_LIST,
        reg_handle as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
        0,
        0,
    )
}

/// Stream-copy a file across any two directory capabilities (e.g. `@host` -> `@apps`)
/// in 32 KiB chunks, optionally marking the destination executable (`mark_exec`).
pub fn copy_file(
    src_dir: u32,
    src_name: &str,
    dst_dir: u32,
    dst_name: &str,
    mark_exec: bool,
) -> Result<usize, i64> {
    let src_h = dir_open(src_dir, src_name, Rights::READ, 0);
    if src_h < 0 {
        return Err(src_h);
    }
    let flags = OPEN_CREATE_FILE | OPEN_TRUNCATE | if mark_exec { OPEN_MARK_EXEC } else { 0 };
    let dst_h = dir_open(dst_dir, dst_name, Rights::READ.union(Rights::WRITE), flags);
    if dst_h < 0 {
        let _ = cap_drop(src_h as u32);
        return Err(dst_h);
    }

    let mut chunk = vec![0u8; 32768];
    let mut offset = 0u64;
    let mut total = 0usize;
    let res = loop {
        let n = read_at(src_h as u32, offset, &mut chunk);
        if n < 0 {
            break Err(n);
        }
        if n == 0 {
            break Ok(total);
        }
        let w = write_mode(dst_h as u32, &chunk[..n as usize], WRITE_APPEND);
        if w < 0 {
            break Err(w);
        }
        offset += n as u64;
        total += n as usize;
    };

    let _ = cap_drop(src_h as u32);
    let _ = cap_drop(dst_h as u32);
    res
}

// ---------------------------------------------------------------------------
// Console formatting helpers & macros (using CAP_CONSOLE = 0)
// ---------------------------------------------------------------------------

pub struct ConsoleWriter;

impl fmt::Write for ConsoleWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        print(s);
        Ok(())
    }
}

pub fn _print_fmt(args: fmt::Arguments<'_>) {
    let _ = fmt::write(&mut ConsoleWriter, args);
}

#[macro_export]
macro_rules! uprint {
    ($($arg:tt)*) => {
        $crate::_print_fmt(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! uprintln {
    () => { $crate::println("") };
    ($($arg:tt)*) => {{
        $crate::_print_fmt(core::format_args!($($arg)*));
        $crate::print("\n");
    }};
}

pub fn print(s: &str) {
    let _ = write(CAP_CONSOLE, s.as_bytes());
}

pub fn println(s: &str) {
    print(s);
    print("\n");
}

pub fn print_u64(mut n: u64) {
    if n == 0 {
        print("0");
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
        let ch = [buf[i]];
        let _ = write(CAP_CONSOLE, &ch);
    }
}

pub fn print_i64(n: i64) {
    if n < 0 {
        print("-");
        print_u64(n.wrapping_neg() as u64);
    } else {
        print_u64(n as u64);
    }
}

pub fn print_hex_bytes(bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let pair = [HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]];
        let _ = write(CAP_CONSOLE, &pair);
    }
}

pub fn print_hex_u64(v: u64) {
    print("0x");
    print_hex_bytes(&v.to_be_bytes());
}

pub fn parse_u32(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut v: u32 = 0;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(v)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    println("[user panic]");
    exit(-1)
}
