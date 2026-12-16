//! List a Hotline tracker (`docs/hotline-protocol.md` §11.1):
//!
//! ```text
//! cargo run -p hotline-net --example tracker -- HOST[:PORT]
//! ```
//!
//! Prints one line per server: address, port, users, name — description.
//! A directory is somebody else's machine: this asks once and prints; it
//! connects to nothing it lists.

use std::process::ExitCode;

use hotline_net::tracker::{listing, DEFAULT_PORT};

fn main() -> ExitCode {
    let Some(host) = std::env::args().nth(1) else {
        eprintln!("usage: tracker HOST[:PORT]");
        return ExitCode::from(1);
    };
    let addr = if host.contains(':') { host } else { format!("{host}:{DEFAULT_PORT}") };
    match listing(addr.as_str()) {
        Ok(list) => {
            println!("{} servers listed by {addr}", list.len());
            for e in &list {
                println!(
                    "{:<15} {:<5} {:>4}  {} — {}",
                    e.address,
                    e.port,
                    e.users,
                    e.name(),
                    e.description()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{addr}: {e}");
            ExitCode::from(1)
        }
    }
}
