///This code is for ML-DSA-44, ML-DSA-65 and ML-DSA-87 Benchmarking. A seed of 32 Bytes and a message of 50 KiB are supplied. 

use dilithium::{
    MlDsaKeyPair,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    DilithiumMode,
};

use sha2::{Digest, Sha256};
use std::time::Instant;

// Fixed deterministic 32-byte base seed.
const BASE_SEED: [u8; 32] = *b"01234567890123456789012345678901";

const WARMUP_ITERATIONS: usize = 10;   // 10 warmup iterations to avoid bias
const ITERATIONS: usize = 1000;
const MESSAGE_SIZE: usize = 50 * 1024;

/// Derive a deterministic 32-byte seed for a variant and iteration.
fn derive_seed(variant_id: u8, iteration: usize) -> [u8; 32] {
    let mut h = Sha256::new();

    h.update(BASE_SEED);
    h.update(b"ML-DSA-benchmark-seed");
    h.update([variant_id]);
    h.update((iteration as u64).to_le_bytes());

    h.finalize().into()
}

/// Generate a deterministic 50 KiB message that varies by variant and iteration. Yhis message generation latency is not recorded.
fn create_message(variant_id: u8, iteration: usize) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MESSAGE_SIZE);
    let mut counter: u64 = 0;

    while msg.len() < MESSAGE_SIZE {
        let mut h = Sha256::new();

        h.update(BASE_SEED);
        h.update(b"ML-DSA-benchmark-message");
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

/// Benchmark one ML-DSA variant.
fn benchmark(name: &str, mode: DilithiumMode, variant_id: u8) {
    println!("\n--------------------------------------------------");
    println!("ML-DSA Variant: {}", name);
    println!("Warm-up iterations: {}", WARMUP_ITERATIONS);
    println!("Measured iterations: {}", ITERATIONS);

    let mut keygen_total: u128 = 0;
    let mut sign_total: u128 = 0;
    let mut verify_total: u128 = 0;

    let mut pk_size = 0usize;
    let mut sig_size = 0usize;
    let mut verify_ok = true;

    let total_iterations = WARMUP_ITERATIONS + ITERATIONS;

    for iteration in 0..total_iterations {
        let seed = derive_seed(variant_id, iteration);
        let msg = create_message(variant_id, iteration);

        let measured = iteration >= WARMUP_ITERATIONS;

        // Keypair generation.
        let t0 = Instant::now();
        let kp = MlDsaKeyPair::generate_deterministic(mode, &seed);
        let keygen_ns = t0.elapsed().as_nanos();

        let pk = kp.public_key();

        // Signing.
        let t1 = Instant::now();
        let sig = kp.sign(&msg, b"").expect("sign failed");
        let sign_ns = t1.elapsed().as_nanos();

        // Verification.
        let t2 = Instant::now();
        let ok = MlDsaKeyPair::verify(pk, &sig, &msg, b"", mode);
        let verify_ns = t2.elapsed().as_nanos();

        if measured {
            keygen_total += keygen_ns;
            sign_total += sign_ns;
            verify_total += verify_ns;

            pk_size = kp.public_key_bytes().len();
            sig_size = sig.as_bytes().len();

            verify_ok &= ok;

            if !ok {
                eprintln!(
                    "{}: verification failed at measured iteration {}",
                    name,
                    iteration - WARMUP_ITERATIONS + 1
                );
            }

            let measured_iteration = iteration - WARMUP_ITERATIONS + 1;
            if measured_iteration % 10 == 0 {
                println!(
                    "{}: measured iteration {}/{}",
                    name, measured_iteration, ITERATIONS
                );
            }
        } else if !ok {
            eprintln!(
                "{}: verification failed during warm-up iteration {}",
                name,
                iteration + 1
            );
        }
    }

    println!("\n------------------------------------------------------");

    println!(
        "Average Keygen Latency : {:.3} ms",
        keygen_total as f64 / ITERATIONS as f64 / 1_000_000.0
    );

    println!(
        "Average Signing Latency: {:.3} ms",
        sign_total as f64 / ITERATIONS as f64 / 1_000_000.0
    );

    println!(
        "Average Verify Latency : {:.3} ms",
        verify_total as f64 / ITERATIONS as f64 / 1_000_000.0
    );

    println!("Public Key Size         : {} bytes", pk_size);
    println!("Signature Size          : {} bytes", sig_size);
    println!("Verification OK          : {}", verify_ok);
}

// Main function to benchmark all three variants.
fn main() {
    println!("ML-DSA Benchmark");
    println!("Warm-up iterations per variant: {}", WARMUP_ITERATIONS);
    println!("Measured iterations per variant: {}", ITERATIONS);
    println!("Message size: {} bytes\n", MESSAGE_SIZE);

    benchmark("ML-DSA-44", ML_DSA_44, 0);
    benchmark("ML-DSA-65", ML_DSA_65, 1);
    benchmark("ML-DSA-87", ML_DSA_87, 2);

    println!("\nAll ML-DSA benchmarks completed.");
}
