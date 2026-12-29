//! Entry point for the `soma` (Soma Node) binary (internal crate: `somad`).
//!
//! Commands such as `soma up` and `soma serve` (embedding/managing `engram` by
//! default) are implemented in follow-up issues.

fn main() {
    println!(
        "{} {} (Soma Node)",
        somad::SERVICE_NAME,
        env!("CARGO_PKG_VERSION")
    );
}
