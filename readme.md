# PQ-DSA Benchmarking

This project compares three Post-Quantum Digital Signature Algorithms (PQ-DSA): ML-DSA, FN-DSA and SLH-DSA based on various parameters like key generation latency, signing latency, verification latency, public key size and signature size. Three variants of ML-DSA, two variants of FN-DSA and twelve variants of SLH-DSA are compared. To minimise any bias, the average value after 1000 iterations is computed. A 32-byte seed is fixed, and a message of 50 KiB is generated for experiments. 

---

## Usage


2. **Clone the Repository**:

Open the terminal and run:

*git clone https://github.com/singhraman84/pqdsa-benchmarking*


2. **Build the project**:

In the root directory (sphincs-dsa-demo), open the terminal and run:

*cargo build --release*


3. **Run the benchmarking algorithms**:

To run the ML-DSA 

*cargo run --release --bin mldsa*


To run the FN-DSA 

*cargo run --release --bin fndsa*


To run the SLH-DSA 

*cargo run --release --bin slhdsa*


## Dependencies

purecrypto = "0.6.18"

falcon-rs = "0.2.4"

dilithium-rs = "0.2.0"

sha2 = "0.10"

## Disclaimer
This project is for educational and research purposes only.

It has not been audited and should not be used in production systems.

## License
This project is licensed under the Apache License 2.0.

