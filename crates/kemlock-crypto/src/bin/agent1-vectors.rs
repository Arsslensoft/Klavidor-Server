//! Generates deterministic `test-vectors/agent1/*.json` files from fixed seeds.
//!
//! ```text
//! cargo run -p kemlock-crypto --features vectors --bin agent1-vectors -- --out test-vectors/agent1
//! ```

use std::{env, path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let mut out = PathBuf::from("test-vectors/agent1");
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--out" {
            match args.next() {
                Some(dir) => out = PathBuf::from(dir),
                None => {
                    eprintln!("--out requires a directory path");
                    return ExitCode::from(2);
                }
            }
        }
    }
    match kemlock_crypto::agent1::vectors::write_all(&out) {
        Ok(()) => {
            println!("wrote agent1 test vectors to {}", out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
