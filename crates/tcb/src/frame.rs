//! Dynamic kernel heap allocator (placed after `__kernel_end` rather than in
//! `.bss`, eliminating multi-megabyte zero-fill during boot) and RAII physical
//! 4 KiB frame allocator scaled up to 1 GiB RAM with a next-fit cursor.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use chronocap_abi::{MAX_RAM_MIB, PAGE_SIZE, RAM_BASE};

// ---------------------------------------------------------------------------
// Kernel Heap Allocator (linked-list first-fit with coalescing)
// ---------------------------------------------------------------------------

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

struct HeapInner {
    initialized: bool,
    head: *mut FreeNode,
    used_bytes: usize,
    total_bytes: usize,
}

pub struct KernelHeap {
    inner: UnsafeCell<HeapInner>,
}

unsafe impl Sync for KernelHeap {}

#[global_allocator]
static GLOBAL_HEAP: KernelHeap = KernelHeap {
    inner: UnsafeCell::new(HeapInner {
        initialized: false,
        head: ptr::null_mut(),
        used_bytes: 0,
        total_bytes: 0,
    }),
};

const MIN_BLOCK: usize = core::mem::size_of::<FreeNode>();

#[inline]
fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

/// Initialize the dynamic kernel heap over `[start_pa, start_pa + size)`.
/// Must be called once during TCB boot before any `alloc` usage.
pub fn init_heap(start_pa: u64, size: usize) {
    let aligned_start = align_up(start_pa as usize, 16);
    let lost = aligned_start.saturating_sub(start_pa as usize);
    let usable = size.saturating_sub(lost) & !15;
    unsafe {
        let inner = &mut *GLOBAL_HEAP.inner.get();
        let base = aligned_start as *mut FreeNode;
        (*base).size = usable;
        (*base).next = ptr::null_mut();
        inner.head = base;
        inner.used_bytes = 0;
        inner.total_bytes = usable;
        inner.initialized = true;
    }
}

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let inner = &mut *self.inner.get();
        if !inner.initialized {
            return ptr::null_mut();
        }

        let align = layout.align().max(core::mem::align_of::<FreeNode>());
        let req_size = align_up(layout.size().max(MIN_BLOCK), align);
        // Header stores (orig_block_start, orig_block_size) immediately before returned ptr.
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

                // Store allocation metadata immediately before user_ptr
                let meta = (user_ptr - hdr_size) as *mut usize;
                *meta = block_start;
                *meta.add(1) = total_taken;
                inner.used_bytes += total_taken;
                return user_ptr as *mut u8;
            }

            prev = cur;
            cur = (*cur).next;
        }

        ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr_raw: *mut u8, _layout: Layout) {
        if ptr_raw.is_null() {
            return;
        }
        let inner = &mut *self.inner.get();
        let meta = (ptr_raw as usize - 16) as *const usize;
        let block_start = *meta;
        let block_size = *meta.add(1);
        inner.used_bytes = inner.used_bytes.saturating_sub(block_size);

        // Insert into address-ordered free list and coalesce adjacent blocks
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

        // Coalesce with next
        if !cur.is_null() && block_start + (*node).size == cur as usize {
            (*node).size += (*cur).size;
            (*node).next = (*cur).next;
        }
        // Coalesce with prev
        if !prev.is_null() && (prev as usize) + (*prev).size == node as usize {
            (*prev).size += (*node).size;
            (*prev).next = (*node).next;
        }
    }
}

pub fn heap_stats() -> (usize, usize) {
    let inner = unsafe { &*GLOBAL_HEAP.inner.get() };
    (inner.used_bytes, inner.total_bytes)
}

// ---------------------------------------------------------------------------
// Physical 4 KiB Frame Allocator with RAII PhysFrame (scales up to 1 GiB)
// ---------------------------------------------------------------------------

const MAX_FRAMES: usize = (MAX_RAM_MIB * 1024 * 1024 / PAGE_SIZE) as usize; // 262,144 frames
const BITMAP_WORDS: usize = MAX_FRAMES / 64; // 4,096 words = 32 KiB

struct FrameAllocator {
    initialized: bool,
    start_frame: usize,
    total_frames: usize,
    active_words: usize,
    total_managed: usize,
    used_frames: usize,
    next_hint: usize,
    bitmap: [u64; BITMAP_WORDS], // 1 = allocated, 0 = free
}

static mut FRAME_ALLOC: FrameAllocator = FrameAllocator {
    initialized: false,
    start_frame: 0,
    total_frames: 0,
    active_words: 0,
    total_managed: 0,
    used_frames: 0,
    next_hint: 0,
    bitmap: [0; BITMAP_WORDS],
};

pub fn init_frames(start_pa: u64, ram_size: u64) {
    let total_frames = ((ram_size / PAGE_SIZE) as usize).min(MAX_FRAMES);
    let active_words = (total_frames + 63) / 64;
    let aligned = ((start_pa + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)).max(RAM_BASE);
    let start_idx = (((aligned - RAM_BASE) / PAGE_SIZE) as usize).min(total_frames);
    unsafe {
        let fa = &mut *ptr::addr_of_mut!(FRAME_ALLOC);
        fa.initialized = true;
        fa.start_frame = start_idx;
        fa.total_frames = total_frames;
        fa.active_words = active_words;
        fa.total_managed = total_frames.saturating_sub(start_idx);
        fa.used_frames = 0;
        fa.next_hint = start_idx / 64;

        // Clear only active bitmap words (rest of .bss is already zeroed)
        for w in &mut fa.bitmap[..active_words] {
            *w = 0;
        }
        // Mark frames below start_idx as allocated
        let full_words = start_idx / 64;
        for w in &mut fa.bitmap[..full_words] {
            *w = u64::MAX;
        }
        let rem = start_idx % 64;
        if rem > 0 && full_words < active_words {
            fa.bitmap[full_words] |= (1u64 << rem) - 1;
        }
        // Mark trailing bits past total_frames in the last active word as allocated
        let tail = total_frames % 64;
        if tail > 0 && active_words > 0 {
            fa.bitmap[active_words - 1] |= !((1u64 << tail) - 1);
        }
    }
}

pub fn frame_stats() -> (usize, usize) {
    unsafe {
        let fa = &*ptr::addr_of!(FRAME_ALLOC);
        (fa.used_frames, fa.total_managed)
    }
}

/// Owned 4 KiB physical memory frame. Automatically returned to the allocator on Drop!
pub struct PhysFrame {
    pa: u64,
}

impl PhysFrame {
    pub fn alloc_zeroed() -> Option<Self> {
        unsafe {
            let fa = &mut *ptr::addr_of_mut!(FRAME_ALLOC);
            if !fa.initialized || fa.active_words == 0 {
                return None;
            }
            let nwords = fa.active_words;
            let start_w = fa.next_hint.min(nwords - 1);
            for offset in 0..nwords {
                let word_idx = (start_w + offset) % nwords;
                let w = fa.bitmap[word_idx];
                if w != u64::MAX {
                    let bit = (!w).trailing_zeros() as usize;
                    let idx = word_idx * 64 + bit;
                    if idx >= fa.total_frames {
                        continue;
                    }
                    fa.bitmap[word_idx] |= 1u64 << bit;
                    fa.used_frames += 1;
                    fa.next_hint = word_idx;
                    let pa = RAM_BASE + (idx as u64) * PAGE_SIZE;
                    ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE as usize);
                    return Some(Self { pa });
                }
            }
            None
        }
    }

    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.pa
    }

    #[inline]
    pub fn ppn(&self) -> u64 {
        self.pa >> 12
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; PAGE_SIZE as usize] {
        unsafe { &*(self.pa as *const [u8; PAGE_SIZE as usize]) }
    }

    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8; PAGE_SIZE as usize] {
        unsafe { &mut *(self.pa as *mut [u8; PAGE_SIZE as usize]) }
    }
}

impl Drop for PhysFrame {
    fn drop(&mut self) {
        let idx = ((self.pa - RAM_BASE) / PAGE_SIZE) as usize;
        unsafe {
            let fa = &mut *ptr::addr_of_mut!(FRAME_ALLOC);
            if idx >= fa.start_frame && idx < fa.total_frames {
                let word_idx = idx / 64;
                let mask = 1u64 << (idx % 64);
                if (fa.bitmap[word_idx] & mask) != 0 {
                    fa.bitmap[word_idx] &= !mask;
                    fa.used_frames = fa.used_frames.saturating_sub(1);
                    if word_idx < fa.next_hint {
                        fa.next_hint = word_idx;
                    }
                }
            }
        }
    }
}
