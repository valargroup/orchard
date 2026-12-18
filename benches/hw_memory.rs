//! Heap accounting for the key-binding and recovery provers.
//!
//! A counting allocator separates the compiled key, which stays live between
//! proofs, from what one proof allocates on top of it. The process footprint
//! cannot show that split, since proving reuses memory that key compilation freed.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use orchard::circuit::{KeyBindingBenchmarkFixture, RecoveryBenchmarkFixture};

/// Wraps the system allocator, tracking live heap bytes and their peak.
struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(live, Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let new = System.realloc(ptr, layout, size);
        if !new.is_null() {
            if size > layout.size() {
                let live = LIVE.fetch_add(size - layout.size(), Relaxed) + size - layout.size();
                PEAK.fetch_max(live, Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Print the peak heap while compiling the key, the live heap the compiled key
/// keeps, and the peak heap that one proof adds above it (a warm-up proof, then
/// one measured proof).
fn report(label: &str, build: impl FnOnce() -> Box<dyn Fn() -> usize>) {
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let prove = build();
    let compile = PEAK.load(Relaxed) - before;
    let key = LIVE.load(Relaxed) - before;
    for run in 0..2 {
        let base = LIVE.load(Relaxed);
        PEAK.store(base, Relaxed);
        let bytes = prove();
        let transient = PEAK.load(Relaxed) - base;
        println!(
            "{label} run={run} compile_peak_bytes={compile} key_live_bytes={key} proof_transient_peak_bytes={transient} proof_bytes={bytes}"
        );
    }
}

fn main() {
    std::env::set_var("RAYON_NUM_THREADS", "1");
    report("binding", || {
        let fixture = KeyBindingBenchmarkFixture::build();
        Box::new(move || fixture.prove().unwrap().to_bytes().len())
    });
    report("recovery", || {
        let fixture = RecoveryBenchmarkFixture::build();
        Box::new(move || fixture.prove().unwrap().to_bytes().len())
    });
}
