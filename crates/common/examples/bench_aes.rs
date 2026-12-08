//! AES-256-GCM performance benchmark for 1 MB, 10 MB, and 50 MB payloads (Owner: Person 2, T2.5).
//!
//! Run with:
//!   cargo run -p common --example bench_aes --release

use std::time::Instant;

use common::aes::{decrypt_note, encrypt_note, generate_key};

const SIZES_MB: &[usize] = &[1, 10, 50];
const ITERATIONS: usize = 3;

fn main() {
    println!("=== Invisible Ink — AES-256-GCM Benchmark (T2.5) ===");
    println!(
        "{:<10} {:<16} {:<16} {:<16} {:<16}",
        "Size", "Enc Time (ms)", "Enc Speed (MB/s)", "Dec Time (ms)", "Dec Speed (MB/s)"
    );
    println!("{}", "-".repeat(78));

    let key = generate_key();

    for &mb in SIZES_MB {
        let size_bytes = mb * 1024 * 1024;
        let payload: Vec<u8> = (0..size_bytes).map(|i| (i % 251) as u8).collect();

        let mut total_enc_secs = 0.0f64;
        let mut total_dec_secs = 0.0f64;

        for _ in 0..ITERATIONS {
            let t0 = Instant::now();
            let (ciphertext, nonce) = encrypt_note(&key, &payload).expect("encrypt failed");
            total_enc_secs += t0.elapsed().as_secs_f64();

            let t1 = Instant::now();
            let decrypted = decrypt_note(&key, &nonce, &ciphertext).expect("decrypt failed");
            total_dec_secs += t1.elapsed().as_secs_f64();

            assert_eq!(decrypted.len(), payload.len());
            assert_eq!(decrypted[0], payload[0]);
            assert_eq!(decrypted[size_bytes - 1], payload[size_bytes - 1]);
        }

        let avg_enc_secs = total_enc_secs / ITERATIONS as f64;
        let avg_dec_secs = total_dec_secs / ITERATIONS as f64;

        let enc_ms = avg_enc_secs * 1000.0;
        let dec_ms = avg_dec_secs * 1000.0;
        let enc_mb_s = mb as f64 / avg_enc_secs;
        let dec_mb_s = mb as f64 / avg_dec_secs;

        println!(
            "{:<10} {:<16.2} {:<16.2} {:<16.2} {:<16.2}",
            format!("{mb} MB"),
            enc_ms,
            enc_mb_s,
            dec_ms,
            dec_mb_s
        );
    }
}
