///This code is for Sphincs+ SLH-DSA's all 12 variants Benchmarking. These 12 variants are: Sha2_128s, Sha2_128f, Sha2_192s, Sha2_192f, Sha2_256s, Sha2_256f, Shake_128s, Shake_128f, Shake_192s, Shake_192f, Shake_256s, and Shake_256f. A fixed base seed of 32 Byte and a message of 50KiB is supplied. 
// Each operation uses deterministic, iteration-specific inputs.
// Warm-up iterations are excluded from the reported averages.

use purecrypto::slhdsa::{ParamSet, PrivateKey};
use sha2::{Digest, Sha256};
use std::time::Instant;

// Fixed deterministic base seed: 32 bytes.
const BASE_SEED: [u8; 32] = *b"01234567890123456789012345678901";

// Number of warm-up and measured iterations. 10 warmup iterations to avoid bias 
const WARMUP_ITERATIONS: usize = 10;
const ITERATIONS: usize = 1000;

// Fixed message size: 50 KiB.
const MESSAGE_SIZE: usize = 50 * 1024;

/// Derive a deterministic seed for a specific variant, iteration, and purpose.
///
/// label:
///   0 = secret-key seed
///   1 = secret-key PRF seed
///   2 = public-key seed
fn derive_seed(
    base: &[u8; 32],
    variant_id: u8,
    iteration: usize,
    label: u8,
    out_len: usize,
) -> Vec<u8> {
    let mut h = Sha256::new();

    h.update(base);
    h.update([variant_id]);
    h.update((iteration as u64).to_le_bytes());
    h.update([label]);

    let digest = h.finalize();

    assert!(out_len <= digest.len(), "Requested seed is too long");

    digest[..out_len].to_vec()
}

/// Security parameter n for each SLH-DSA parameter set.
fn get_n(set: ParamSet) -> usize {
    match set {
        ParamSet::Sha2_128s
        | ParamSet::Sha2_128f
        | ParamSet::Shake_128s
        | ParamSet::Shake_128f => 16,

        ParamSet::Sha2_192s
        | ParamSet::Sha2_192f
        | ParamSet::Shake_192s
        | ParamSet::Shake_192f => 24,

        ParamSet::Sha2_256s
        | ParamSet::Sha2_256f
        | ParamSet::Shake_256s
        | ParamSet::Shake_256f => 32,
    }
}

/// Create a deterministic, variant-specific and iteration-specific message.
/// Every message is exactly 50 KiB. SHA-256 is used here to generate. This message generation latency is not recorded.
fn create_message(variant_id: u8, iteration: usize) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MESSAGE_SIZE);
    let mut counter: u64 = 0;

    while msg.len() < MESSAGE_SIZE {
        let mut h = Sha256::new();

        h.update(BASE_SEED);
        h.update(b"SLH-DSA-benchmark-message");
        h.update([variant_id]);
        h.update((iteration as u64).to_le_bytes());
        h.update(counter.to_le_bytes());

        let block = h.finalize();
        let remaining = MESSAGE_SIZE - msg.len();
        let bytes_to_copy = remaining.min(block.len());

        msg.extend_from_slice(&block[..bytes_to_copy]);
        counter += 1;
    }

    msg
}

/// Benchmark one SLH-DSA parameter set.
fn run_variant(set: ParamSet, variant_id: u8) {
    let n = get_n(set);

    let mut keygen_total = 0u128;
    let mut sign_total = 0u128;
    let mut verify_total = 0u128;

    let mut pk_size = 0usize;
    let mut sig_size = 0usize;

    let mut verify_ok = true;

    let total_iterations = WARMUP_ITERATIONS + ITERATIONS;

    println!("---------------------------------------------------------");
    println!("Starting variant: {:?}", set);
    println!("Warm-up iterations: {}", WARMUP_ITERATIONS);
    println!("Measured iterations: {}", ITERATIONS);

    for iteration in 0..total_iterations {
        // Use a unique deterministic input index for every operation.
        // The first 10 indices are warm-ups; the remaining 100 are measured.
        let sk_seed =
            derive_seed(&BASE_SEED, variant_id, iteration, 0, n);
        let sk_prf =
            derive_seed(&BASE_SEED, variant_id, iteration, 1, n);
        let pk_seed =
            derive_seed(&BASE_SEED, variant_id, iteration, 2, n);

        let msg = create_message(variant_id, iteration);

        let is_measured = iteration >= WARMUP_ITERATIONS;

        // Key generation.
        let t0 = Instant::now();
        let (sk, pk) =
            PrivateKey::from_seeds(set, &sk_seed, &sk_prf, &pk_seed);
        let keygen_ns = t0.elapsed().as_nanos();

        // Signing.
        let t1 = Instant::now();
        let sig = sk.sign_deterministic(&msg, b"").unwrap();
        let sign_ns = t1.elapsed().as_nanos();

        // Verification.
        let t2 = Instant::now();
        let valid = pk.verify(&sig, &msg, b"");
        let verify_ns = t2.elapsed().as_nanos();

        // Record only measured iterations.
        if is_measured {
            keygen_total += keygen_ns;
            sign_total += sign_ns;
            verify_total += verify_ns;

            pk_size = pk.to_bytes().len();
            sig_size = sig.len();

            verify_ok &= valid;
        }

	if is_measured {
    		let measured_iteration = iteration - WARMUP_ITERATIONS + 1;

    		if measured_iteration % 10 == 0 {
        		println!(
            			"{:?}: Iteration {}/{}",
            			set, measured_iteration, ITERATIONS
        		);
    		}
	}
    }

    println!("--------------------------------------------------------");
    println!("SLH-DSA Variant                  : {:?}", set);

    println!(
        "Average Keygen Latency          : {:.3} ms",
        keygen_total as f64 / ITERATIONS as f64 / 1_000_000.0
    );

    println!(
        "Average Signing Latency         : {:.3} ms",
        sign_total as f64 / ITERATIONS as f64 / 1_000_000.0
    );

    println!(
        "Average Verify Latency          : {:.3} ms",
        verify_total as f64 / ITERATIONS as f64 / 1_000_000.0
    );

    println!("Public Key Size                 : {} bytes", pk_size);
    println!("Signature Size                  : {} bytes", sig_size);
    println!("Verification OK                 : {}", verify_ok);
}

// Main function to benchmark all 12 variants.
fn main() {
    println!("SLH-DSA Benchmark");
    println!("Warm-up iterations per variant: {}", WARMUP_ITERATIONS);
    println!("Actual iterations per variant: {}", ITERATIONS);
    println!("Message size: {} bytes\n", MESSAGE_SIZE);

    let variants = [
        ParamSet::Sha2_128s,
        ParamSet::Sha2_128f,
        ParamSet::Sha2_192s,
        ParamSet::Sha2_192f,
        ParamSet::Sha2_256s,
        ParamSet::Sha2_256f,
        ParamSet::Shake_128s,
        ParamSet::Shake_128f,
        ParamSet::Shake_192s,
        ParamSet::Shake_192f,
        ParamSet::Shake_256s,
        ParamSet::Shake_256f,
    ];

    for (index, variant) in variants.into_iter().enumerate() {
        run_variant(variant, index as u8);
    }

    println!("\nAll SLH-DSA benchmarks completed.");
}
