//! Prove the key-binding statement under a hard heap cap, with the peak heap
//! of every Hinoki stage and the allocations live at each stage's peak.
//!
//! The key is compiled before the cap is armed. The cap then covers everything
//! the prover allocates, including any key it keeps. `HINOKI_CAP_MB` sets the
//! cap, `HINOKI_CAP_MODE=hard` makes an allocation above it fail (the process
//! aborts), and the default `soft` mode records the overshoot and continues.
//! `HINOKI_PROVER=stock|lowmem|both` picks the prover. Both use fixed
//! randomness, so their proofs can be compared byte for byte.
//! `HINOKI_DEVICE_PROFILE` selects the device opening profile,
//! `HINOKI_NO_STACKS` skips call stacks so stage times are not inflated, and
//! `HINOKI_TRACK_ALL` also lists the allocations held by the device state.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};

use halo2_proofs::plonk::hinoki::{
    BLAKE3_BYTES, BLAKE3_LEAVES, BLAKE3_NODES, CARRYLESS_MULS, F128_PRODUCTS, F128_REDUCTIONS,
    FIXED_RANDOMNESS, GRIND_TRIES, INTEGER_MULS, KEY_BYTES_DECODED, STAGE_HOOK,
};
use orchard::circuit::KeyBindingBenchmarkFixture;

/// Operation totals of the armed run: F128 products, reductions, 64-bit
/// integer multiplies, BLAKE3 leaves, nodes, other bytes, grinding tries, and
/// key bytes decompressed.
static TOTALS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

/// Allocations at least this large are recorded with a call stack.
const TRACK_MIN: usize = 8 * 1024;
const FRAMES: usize = 20;
const SLOTS: usize = 8192;
const SNAP: usize = 2048;
const STAGES: usize = 96;

#[derive(Clone, Copy)]
struct Entry {
    ptr: usize,
    size: usize,
    ips: [usize; FRAMES],
}

const EMPTY: Entry = Entry {
    ptr: 0,
    size: 0,
    ips: [0; FRAMES],
};

struct Table {
    live: [Entry; SLOTS],
    len: usize,
}

struct Stage {
    name: [u8; 64],
    name_len: usize,
    peak: usize,
    live_at_end: usize,
    snap: [Entry; SNAP],
    snap_len: usize,
    snap_live: usize,
}

static mut TABLE: Table = Table {
    live: [EMPTY; SLOTS],
    len: 0,
};
static mut STAGE_LOG: [Stage; STAGES] = [const {
    Stage {
        name: [0; 64],
        name_len: 0,
        peak: 0,
        live_at_end: 0,
        snap: [EMPTY; SNAP],
        snap_len: 0,
        snap_live: 0,
    }
}; STAGES];
static STAGE_COUNT: AtomicUsize = AtomicUsize::new(0);
static LOCK: AtomicBool = AtomicBool::new(false);

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static RUN_PEAK: AtomicUsize = AtomicUsize::new(0);
static CAP: AtomicUsize = AtomicUsize::new(usize::MAX);
static HARD: AtomicBool = AtomicBool::new(false);
static TRACKING: AtomicBool = AtomicBool::new(false);
static OVERSHOOT: AtomicUsize = AtomicUsize::new(0);
/// Skip call stacks, so stage times are not inflated by the tracker.
static NO_STACKS: AtomicBool = AtomicBool::new(false);
static STAGE_START: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

thread_local! {
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

fn lock() {
    while LOCK
        .compare_exchange_weak(false, true, Relaxed, Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
}

fn unlock() {
    LOCK.store(false, std::sync::atomic::Ordering::Release);
}

/// Record a large allocation with its call stack, and snapshot the large
/// allocations when it sets a new peak for the current stage.
fn track(ptr: *mut u8, size: usize, new_peak: bool) {
    if !TRACKING.load(Relaxed)
        || NO_STACKS.load(Relaxed)
        || INSIDE.with(|inside| inside.replace(true))
    {
        return;
    }
    let mut entry = Entry {
        ptr: ptr as usize,
        size,
        ips: [0; FRAMES],
    };
    if size >= TRACK_MIN {
        let mut i = 0;
        unsafe {
            backtrace::trace_unsynchronized(|frame| {
                entry.ips[i] = frame.ip() as usize;
                i += 1;
                i < FRAMES
            });
        }
    }
    lock();
    unsafe {
        let table = &mut *std::ptr::addr_of_mut!(TABLE);
        if size >= TRACK_MIN && table.len < SLOTS {
            table.live[table.len] = entry;
            table.len += 1;
        }
        if new_peak {
            let stage = STAGE_COUNT.load(Relaxed);
            if stage < STAGES {
                let log = &mut (*std::ptr::addr_of_mut!(STAGE_LOG))[stage];
                let n = table.len.min(SNAP);
                log.snap[..n].copy_from_slice(&table.live[..n]);
                log.snap_len = n;
                log.snap_live = LIVE.load(Relaxed);
            }
        }
    }
    unlock();
    INSIDE.with(|inside| inside.set(false));
}

fn untrack(ptr: *mut u8) {
    if !TRACKING.load(Relaxed) {
        return;
    }
    lock();
    unsafe {
        let table = &mut *std::ptr::addr_of_mut!(TABLE);
        if let Some(i) = table.live[..table.len]
            .iter()
            .position(|e| e.ptr == ptr as usize)
        {
            table.len -= 1;
            table.live[i] = table.live[table.len];
        }
    }
    unlock();
}

/// Count `grow` more live bytes. Returns false if the cap refuses them.
fn grow(grow: usize) -> Option<bool> {
    let live = LIVE.fetch_add(grow, Relaxed) + grow;
    let cap = CAP.load(Relaxed);
    if live > cap {
        if HARD.load(Relaxed) {
            LIVE.fetch_sub(grow, Relaxed);
            refuse(live, cap);
            return None;
        }
        OVERSHOOT.fetch_max(live - cap, Relaxed);
    }
    RUN_PEAK.fetch_max(live, Relaxed);
    Some(PEAK.fetch_max(live, Relaxed) < live)
}

/// Print the refused allocation without allocating, before the abort.
fn refuse(live: usize, cap: usize) {
    let mut buf = [0u8; 160];
    let mut n = 0;
    let mut put = |bytes: &[u8]| {
        for &b in bytes {
            if n < buf.len() {
                buf[n] = b;
                n += 1;
            }
        }
    };
    put(b"\nHEAP CAP REFUSED: would be live ");
    let mut digits = [0u8; 20];
    let mut d = 0;
    let mut v = live;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits[..d].reverse();
    put(&digits[..d]);
    put(b" bytes, cap ");
    let mut digits = [0u8; 20];
    let mut d = 0;
    let mut v = cap;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits[..d].reverse();
    put(&digits[..d]);
    put(b" bytes, in stage ");
    let stage = STAGE_COUNT.load(Relaxed).min(STAGES - 1);
    unsafe {
        let log = &(*std::ptr::addr_of!(STAGE_LOG))[stage];
        put(&log.name[..log.name_len]);
    }
    put(b"\n");
    unsafe {
        libc::write(2, buf.as_ptr().cast(), n);
    }
}

struct Capped;

unsafe impl GlobalAlloc for Capped {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(new_peak) = grow(layout.size()) else {
            return std::ptr::null_mut();
        };
        let ptr = System.alloc(layout);
        if ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
        } else {
            track(ptr, layout.size(), new_peak);
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let Some(new_peak) = grow(layout.size()) else {
            return std::ptr::null_mut();
        };
        let ptr = System.alloc_zeroed(layout);
        if ptr.is_null() {
            LIVE.fetch_sub(layout.size(), Relaxed);
        } else {
            track(ptr, layout.size(), new_peak);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        untrack(ptr);
        System.dealloc(ptr, layout);
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let new_peak = if size > layout.size() {
            match grow(size - layout.size()) {
                Some(new_peak) => new_peak,
                None => return std::ptr::null_mut(),
            }
        } else {
            false
        };
        let new = System.realloc(ptr, layout, size);
        if new.is_null() {
            if size > layout.size() {
                LIVE.fetch_sub(size - layout.size(), Relaxed);
            }
        } else {
            untrack(ptr);
            if size < layout.size() {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
            track(new, size, new_peak);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Capped = Capped;

fn mb(bytes: usize) -> f64 {
    bytes as f64 / 1e6
}

/// Close the current stage under `name`, logging its peak and operation counts.
fn mark(name: &str) {
    let now = std::time::Instant::now();
    let elapsed = STAGE_START
        .lock()
        .unwrap()
        .replace(now)
        .map_or(0.0, |start| (now - start).as_secs_f64() * 1e3);
    let live = LIVE.load(Relaxed);
    let peak = PEAK.swap(live, Relaxed);
    let clmul = CARRYLESS_MULS.swap(0, Relaxed);
    let imul = INTEGER_MULS.swap(0, Relaxed);
    let products = F128_PRODUCTS.swap(0, Relaxed);
    let reductions = F128_REDUCTIONS.swap(0, Relaxed);
    let leaves = BLAKE3_LEAVES.swap(0, Relaxed);
    let nodes = BLAKE3_NODES.swap(0, Relaxed);
    let hashed = BLAKE3_BYTES.swap(0, Relaxed);
    let tries = GRIND_TRIES.swap(0, Relaxed);
    let decoded = KEY_BYTES_DECODED.swap(0, Relaxed);
    if TRACKING.load(Relaxed) {
        for (total, n) in TOTALS
            .iter()
            .zip([products, reductions, imul, leaves, nodes, hashed, tries, decoded])
        {
            total.fetch_add(n as usize, Relaxed);
        }
    }
    let stage = STAGE_COUNT.load(Relaxed);
    if stage < STAGES {
        unsafe {
            let log = &mut (*std::ptr::addr_of_mut!(STAGE_LOG))[stage];
            log.peak = peak;
            log.live_at_end = live;
            let bytes = name.as_bytes();
            let n = bytes.len().min(64);
            log.name[..n].copy_from_slice(&bytes[..n]);
            log.name_len = n;
        }
    }
    println!(
        "  {name:<52} {elapsed:>8.1} ms  peak {:>7.3} MB  live after {:>7.3} MB  f128prod {products:>9}  f128red {reductions:>9}  clmul64 {clmul:>10}  mul64 {imul:>9}  leaves {leaves:>6}  nodes {nodes:>6}  b3bytes {hashed:>8}  grind {tries:>8}  unzstd {decoded:>9}",
        mb(peak),
        mb(live)
    );
    let next = stage + 1;
    if next < STAGES {
        unsafe {
            (*std::ptr::addr_of_mut!(STAGE_LOG))[next].snap_len = 0;
        }
    }
    STAGE_COUNT.store(next, Relaxed);
}

/// The first frame of a stack inside Hinoki or Orchard code, as `function file:line`.
fn site(ips: &[usize]) -> String {
    let mut found = Vec::new();
    for &ip in ips.iter().take_while(|&&ip| ip != 0) {
        backtrace::resolve(ip as *mut _, |symbol| {
            let name = symbol
                .name()
                .map(|n| format!("{n:#}"))
                .unwrap_or_default();
            let file = symbol
                .filename()
                .map(|f| f.display().to_string())
                .unwrap_or_default();
            if (file.contains("hinoki") || file.contains("orchard-hinoki-lowmem/src"))
                && !file.contains("benches")
            {
                let short = file
                    .rsplit_once("plonk/hinoki/")
                    .map(|(_, s)| s.to_string())
                    .or_else(|| file.rsplit_once("src/").map(|(_, s)| s.to_string()))
                    .unwrap_or(file);
                found.push(format!(
                    "{} {}:{}",
                    name.rsplit("::").nth(0).unwrap_or(&name),
                    short,
                    symbol.lineno().unwrap_or(0)
                ));
            }
        });
        if found.len() >= 2 {
            break;
        }
    }
    if found.is_empty() {
        "(outside hinoki)".into()
    } else {
        found.join(" <- ")
    }
}

/// Print the large allocations live now, grouped by site.
fn report_live(title: &str) {
    let table = unsafe { &*std::ptr::addr_of!(TABLE) };
    let entries: Vec<Entry> = table.live[..table.len].to_vec();
    let mut groups: Vec<(String, usize, usize)> = Vec::new();
    for entry in &entries {
        let key = site(&entry.ips);
        if let Some(g) = groups.iter_mut().find(|g| g.0 == key) {
            g.1 += entry.size;
            g.2 += 1;
        } else {
            groups.push((key, entry.size, 1));
        }
    }
    groups.sort_by_key(|g| std::cmp::Reverse(g.1));
    let tracked: usize = groups.iter().map(|g| g.1).sum();
    println!(
        "\n[{title}] live {:.3} MB, tracked (>= {} KB) {:.3} MB",
        mb(LIVE.load(Relaxed)),
        TRACK_MIN / 1024,
        mb(tracked)
    );
    for (key, bytes, count) in groups.iter().filter(|g| g.1 >= 16 * 1024) {
        println!("    {:>8.3} MB  x{count:<4} {key}", mb(*bytes));
    }
}

/// Print the large allocations live at each stage's peak, grouped by site.
fn report_snapshots(min_mb: f64) {
    let stages = STAGE_COUNT.load(Relaxed).min(STAGES);
    for stage in 0..stages {
        let log = unsafe { &(*std::ptr::addr_of!(STAGE_LOG))[stage] };
        if log.snap_len == 0 || mb(log.peak) < min_mb {
            continue;
        }
        let name = String::from_utf8_lossy(&log.name[..log.name_len]);
        let mut groups: Vec<(String, usize, usize)> = Vec::new();
        for entry in &log.snap[..log.snap_len] {
            let key = site(&entry.ips);
            if let Some(g) = groups.iter_mut().find(|g| g.0 == key) {
                g.1 += entry.size;
                g.2 += 1;
            } else {
                groups.push((key, entry.size, 1));
            }
        }
        groups.sort_by_key(|g| std::cmp::Reverse(g.1));
        let tracked: usize = groups.iter().map(|g| g.1).sum();
        println!(
            "\n[{name}] peak {:.3} MB; at snapshot live {:.3} MB, tracked (>= {} KB) {:.3} MB",
            mb(log.peak),
            mb(log.snap_live),
            TRACK_MIN / 1024,
            mb(tracked)
        );
        for (key, bytes, count) in groups.iter().filter(|g| g.1 >= 32 * 1024) {
            println!("    {:>8.3} MB  x{count:<4} {key}", mb(*bytes));
        }
    }
}

fn arm(cap: usize, hard: bool) {
    if std::env::var_os("HINOKI_TRACK_ALL").is_none() {
        unsafe {
            (*std::ptr::addr_of_mut!(TABLE)).len = 0;
        }
    }
    OVERSHOOT.store(0, Relaxed);
    RUN_PEAK.store(LIVE.load(Relaxed), Relaxed);
    // Count only the armed run's operations.
    for counter in [
        &CARRYLESS_MULS,
        &INTEGER_MULS,
        &F128_PRODUCTS,
        &F128_REDUCTIONS,
        &BLAKE3_LEAVES,
        &BLAKE3_NODES,
        &BLAKE3_BYTES,
        &GRIND_TRIES,
        &KEY_BYTES_DECODED,
    ] {
        counter.store(0, Relaxed);
    }
    for total in &TOTALS {
        total.store(0, Relaxed);
    }
    HARD.store(hard, Relaxed);
    TRACKING.store(true, Relaxed);
    CAP.store(cap, Relaxed);
}

fn disarm() {
    CAP.store(usize::MAX, Relaxed);
    TRACKING.store(false, Relaxed);
}

fn main() {
    std::env::set_var("RAYON_NUM_THREADS", "1");
    let cap_mb: f64 = std::env::var("HINOKI_CAP_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7.0);
    let hard = std::env::var("HINOKI_CAP_MODE").as_deref() == Ok("hard");
    let which = std::env::var("HINOKI_PROVER").unwrap_or_else(|_| "stock".into());
    let snap_min: f64 = std::env::var("HINOKI_SNAP_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0.5);
    let cap = (cap_mb * 1e6) as usize;
    STAGE_HOOK.set(mark).expect("hook set once");
    NO_STACKS.store(std::env::var_os("HINOKI_NO_STACKS").is_some(), Relaxed);
    if std::env::var_os("HINOKI_TRACK_ALL").is_some() {
        TRACKING.store(true, Relaxed);
    }
    let seed = [0x17; 32];

    let mut proofs = Vec::new();
    for prover in ["stock", "lowmem"] {
        if which != prover && which != "both" {
            continue;
        }
        let fixture = KeyBindingBenchmarkFixture::build();
        let baseline = LIVE.load(Relaxed);
        *FIXED_RANDOMNESS.lock().unwrap() = Some((seed, 0));
        STAGE_COUNT.store(0, Relaxed);
        println!(
            "\n=== {prover} prover, cap {cap_mb} MB ({}), live before arming {:.3} MB",
            if hard { "hard" } else { "soft" },
            mb(baseline)
        );
        let bytes = if prover == "stock" {
            // The stock prover reads the full compiled key, so it counts.
            arm(cap.saturating_sub(0), hard);
            mark("prove start");
            let proof = fixture.prove().expect("stock proof");
            mark("prove done");
            disarm();
            proof.to_bytes()
        } else {
            let device = fixture.lowmem_prover();
            let before = LIVE.load(Relaxed);
            println!("  device state built; live {:.3} MB", mb(before));
            if std::env::var_os("HINOKI_TRACK_ALL").is_some() {
                report_live("device state");
            }
            arm(cap, hard);
            mark("prove start");
            let proof = device.prove().expect("low-memory proof");
            mark("prove done");
            disarm();
            drop(device);
            proof
        };
        let run_peak = RUN_PEAK.load(Relaxed);
        let [products, reductions, imul, leaves, nodes, hashed, tries, decoded] =
            TOTALS.each_ref().map(|t| t.swap(0, Relaxed));
        println!(
            "  TOTAL f128prod {products} f128red {reductions} mul64 {imul} leaves {leaves} nodes {nodes} b3bytes {hashed} grind {tries} unzstd {decoded}"
        );
        // FNV-1a, to compare proofs across runs.
        let digest = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
        println!("  proof fnv64 {digest:016x}");
        println!(
            "  RUN PEAK {:.3} MB (cap {cap_mb} MB, overshoot {:.3} MB), proof {} bytes",
            mb(run_peak),
            mb(OVERSHOOT.load(Relaxed)),
            bytes.len()
        );
        report_snapshots(snap_min);
        *FIXED_RANDOMNESS.lock().unwrap() = None;
        let fixture = KeyBindingBenchmarkFixture::build();
        println!(
            "  unmodified verifier accepts: {}",
            fixture.decode_and_verify(&bytes)
        );
        proofs.push((prover, bytes));
    }
    if let [(_, a), (_, b)] = proofs.as_slice() {
        println!(
            "\nbyte-identical stock vs lowmem: {} ({} vs {} bytes)",
            a == b,
            a.len(),
            b.len()
        );
    }
}
