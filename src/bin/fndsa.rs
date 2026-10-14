//This code is for FN-DSA-512 and FN-DSA-1024 Benchmarking. A seed of 32 Bytes and a message of 50 KiB are supplied. 
// Warm-up iterations are excluded from the reported averages.

use falcon::prelude::*;
use sha2::{Digest, Sha256};
use std::time::Instant;

// Fixed deterministic 32-byte base seed.
const BASE_SEED: [u8; 32] = *b"01234567890123456789012345678901";

const WARMUP_ITERATIONS: usize = 10;  //10 warmup ietrations to avoid bias
const ITERATIONS: usize = 1000;
const MESSAGE_SIZE: usize = 50 * 1024;

// Derive a deterministic 32-byte seed for a given variant and iteration.
fn derive_seed(variant_id: u8, iteration: usize) -> [u8; 32] {
    let mut h = Sha256::new();

    h.update(BASE_SEED);
    h.update(b"FN-DSA-benchmark-seed");
    h.update([variant_id]);
    h.update((iteration as u64).to_le_bytes());

    h.finalize().into()
}

// Expand the derived 32-byte seed to 48 bytes by zero-padding.
fn seed48(variant_id: u8, iteration: usize) -> [u8; 48] {
    let seed32 = derive_seed(variant_id, iteration);

    let mut seed = [0u8; 48];
    seed[..32].copy_from_slice(&seed32);
    seed
}

/// Generate a deterministic 50 KiB message that varies by variant and iteration. This message generation latency is not recorded.
fn create_message(variant_id: u8, iteration: usize) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MESSAGE_SIZE);
    let mut counter: u64 = 0;

    while msg.len() < MESSAGE_SIZE {
        let mut h = Sha256::new();

        h.update(BASE_SEED);
        h.update(b"FN-DSA-benchmark-message");
        h.update([variant_id]);
        h.update((iteration as u64).to_le_bytes());
        h.update(counter.to_le_bytes());

        let block = h.finalize();
        let remaining = MESSAGE_SIZE - msg.len();
        let count = remaining.min(block.len());

        msg.extend_from_slice(&block[..count]);
        counter += 1;
    }

    msg
}

// Benchmark one FN-DSA parameter set.
fn bench_falcon(logn: u32, label: &str, variant_id: u8) {
    let mut total_keygen = 0.0f64;
    let mut total_sign = 0.0f64;
    let mut total_verify = 0.0f64;

    let mut pk_size = 0usize;
    let mut sig_size = 0usize;
    let mut verify_ok = true;

    let total_iterations = WARMUP_ITERATIONS + ITERATIONS;

    println!("\nStarting {} benchmark", label);
    println!("Warm-up iterations: {}", WARMUP_ITERATIONS);
    println!("Measured iterations: {}", ITERATIONS);

    for iteration in 0..total_iterations {
        let seed = seed48(variant_id, iteration);
        let msg = create_message(variant_id, iteration);

        let measured = iteration >= WARMUP_ITERATIONS;

        // Keypair generation.
        let t0 = Instant::now();
        let kp = FnDsaKeyPair::generate_deterministic(&seed, logn.into())
            .expect("keygen failed");
        let keygen_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let pk = kp.public_key().to_vec();

        // Signing.
        let t1 = Instant::now();
        let sig = kp
            .sign(&msg, &DomainSeparation::None)
            .expect("sign failed");
        let sign_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let sig_bytes = sig.to_bytes();

        // Verification.
        let t2 = Instant::now();
        let verification_result = FnDsaSignature::verify(
            sig_bytes.clone(),
            kp.public_key(),
            &msg,
            &DomainSeparation::None,
        );

        let verify_ms = t2.elapsed().as_secs_f64() * 1000.0;
        let valid = verification_result.is_ok();

        if measured {
            total_keygen += keygen_ms;
            total_sign += sign_ms;
            total_verify += verify_ms;

            pk_size = pk.len();
            sig_size = sig_bytes.len();

            verify_ok &= valid;

            if !valid {
                eprintln!(
                    "{}: verification failed at measured iteration {}",
                    label,
                    iteration - WARMUP_ITERATIONS + 1
                );
            }

            let measured_iteration = iteration - WARMUP_ITERATIONS + 1;
            if measured_iteration % 10 == 0 {
                println!(
                    "{}: measured iteration {}/{}",
                    label, measured_iteration, ITERATIONS
                );
            }
        } else {
            // Warm-up verification is checked too, but not timed in the averages.
            if !valid {
                eprintln!(
                    "{}: verification failed during warm-up iteration {}",
                    label,
                    iteration + 1
                );
            }
        }
    }

    println!("\n--------------------- {} Variant ---------------------", label);

    println!(
        "Average Keygen Latency : {:.3} ms",
        total_keygen / ITERATIONS as f64
    );
    println!(
        "Average Sign Latency   : {:.3} ms",
        total_sign / ITERATIONS as f64
    );
    println!(
        "Average Verify Latency : {:.3} ms",
        total_verify / ITERATIONS as f64
    );
    println!("Public Key Size         : {} bytes", pk_size);
    println!("Signature Size          : {} bytes", sig_size);
    println!("Verification OK         : {}", verify_ok);
}

fn main() {
    println!("FN-DSA Benchmark");
    println!("Warm-up iterations per variant: {}", WARMUP_ITERATIONS);
    println!("Measured iterations per variant: {}", ITERATIONS);
    println!("Message size: {} bytes\n", MESSAGE_SIZE);

    bench_falcon(9, "FN-DSA-512", 0);
    bench_falcon(10, "FN-DSA-1024", 1);

    println!("\nAll FN-DSA benchmarks completed.");
}

