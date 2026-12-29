//! Entry point for the `engram` (Engram) binary.
//!
//! Commands such as `engram serve` (standalone memory and workspace docs server)
//! are implemented in follow-up issues.

fn main() {
    println!(
        "{} {} (Engram)",
        engram::SERVICE_NAME,
        env!("CARGO_PKG_VERSION")
    );
}
