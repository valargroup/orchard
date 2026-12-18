//! Heap by Hinoki stage, for the key-binding and recovery provers.
//!
//! A counting allocator tracks live heap bytes. Hinoki's stage hook (added in
//! the probe copy of Halo 2) prints the live heap at each key-build and prover
//! stage, and the peak since the previous stage.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use halo2_proofs::plonk::hinoki::{
    CARRYLESS_MULS, F128_PRODUCTS, F128_REDUCTIONS, INTEGER_MULS, STAGE_HOOK,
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
            PEAK.fetch_max(LIVE.fetch_add(layout.size(), Relaxed) + layout.size(), Relaxed);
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
                let grow = size - layout.size();
                PEAK.fetch_max(LIVE.fetch_add(grow, Relaxed) + grow, Relaxed);
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Bytes as megabytes, for the report.
fn mb(bytes: usize) -> f64 {
    bytes as f64 / 1e6
}

/// Print the live heap now and the peak since the last stage, then reset the peak.
fn mark(name: &str) {
    let live = LIVE.load(Relaxed);
    let peak = PEAK.swap(live, Relaxed);
    let clmul = CARRYLESS_MULS.swap(0, Relaxed);
    let imul = INTEGER_MULS.swap(0, Relaxed);
    let products = F128_PRODUCTS.swap(0, Relaxed);
    let reductions = F128_REDUCTIONS.swap(0, Relaxed);
    println!(
        "  {name:<52} live {:>7.2} MB  peak since last {:>7.2} MB  clmul64 {clmul:>10}  f128prod {products:>9}  f128red {reductions:>9}  mul64 {imul:>9}",
        mb(live),
        mb(peak)
    );
}

/// Build a fixture and prove twice, marking every stage.
fn run(label: &str, build: impl FnOnce() -> Box<dyn Fn() -> usize>) {
    println!("{label}: build");
    mark("start");
    let prove = build();
    mark("fixture ready");
    for run in 0..2 {
        println!("{label}: proof {run}");
        let bytes = prove();
        mark(&format!("proof done ({bytes} bytes)"));
    }
}

fn main() {
    std::env::set_var("RAYON_NUM_THREADS", "1");
    STAGE_HOOK.set(mark).expect("hook set once");
    let fixture = KeyBindingBenchmarkFixture::build();
    println!("binding key parts (entries, MB):");
    let mut parts = fixture.hinoki_key().memory_report();
    parts.sort_by_key(|p| std::cmp::Reverse(p.2));
    let total: usize = parts.iter().map(|p| p.2).sum();
    for (name, entries, bytes) in parts.iter().filter(|p| p.2 > 10_000) {
        println!("  {name:<32} {entries:>10} {:>8.2}", mb(*bytes));
    }
    println!("  {:<32} {:>10} {:>8.2}", "sum of listed and unlisted", "", mb(total));
    drop(fixture);
    run("binding", || {
        let fixture = KeyBindingBenchmarkFixture::build();
        Box::new(move || fixture.prove().unwrap().to_bytes().len())
    });
    run("recovery", || {
        let fixture = RecoveryBenchmarkFixture::build();
        Box::new(move || fixture.prove().unwrap().to_bytes().len())
    });
}
