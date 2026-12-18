use std::time::{Instant, SystemTime, UNIX_EPOCH};

use orchard::circuit::KeyBindingBenchmarkFixture;

/// Default to one Rayon worker, as the recovery benchmark does.
const DEFAULT_RAYON_THREADS: &str = "1";
/// Number of measured proofs after one warm-up.
const BENCHMARK_SAMPLES: usize = 10;

/// The process's peak resident set size in bytes, as `getrusage` reports it.
#[cfg(target_os = "macos")]
fn peak_rss_bytes() -> Option<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // `getrusage` initializes `usage` on success, before it is read below.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    u64::try_from(unsafe { usage.assume_init() }.ru_maxrss).ok()
}

/// Nanoseconds since the Unix epoch, for an external memory sampler.
fn clock() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn main() {
    if std::env::var_os("RAYON_NUM_THREADS").is_none() {
        std::env::set_var("RAYON_NUM_THREADS", DEFAULT_RAYON_THREADS);
    }
    let fixture = KeyBindingBenchmarkFixture::build();
    let (arithmetic, total) = fixture.opening_columns();
    println!(
        "fp64 Binding layout packed_words={} arithmetic_columns={arithmetic}/{total} binary_inputs={}",
        fixture.packed_words(),
        fixture.binary_inputs(),
    );
    println!("rss-key-ready {}", clock());
    for run in 0..=BENCHMARK_SAMPLES {
        let begin = clock();
        let start = Instant::now();
        let proof = fixture.prove().expect("prove key binding").to_bytes();
        let synthesis_prove_ms = start.elapsed().as_secs_f64() * 1_000.0;
        println!("rss-proof-window {begin} {}", clock());

        let start = Instant::now();
        assert!(
            fixture.decode_and_verify(&proof),
            "binding proof must verify"
        );
        let decode_verify_ms = start.elapsed().as_secs_f64() * 1_000.0;
        println!(
            "binding run={run} bytes={} synthesis_prove_ms={synthesis_prove_ms:.3} decode_verify_ms={decode_verify_ms:.3}",
            proof.len(),
        );
    }
    #[cfg(target_os = "macos")]
    if let Some(peak) = peak_rss_bytes() {
        println!("binding process peak RSS bytes={peak}");
    }
}
