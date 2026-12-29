fn main() {
    println!(
        "somad {} ({} v{})",
        env!("CARGO_PKG_VERSION"),
        synapse::PROTOCOL_NAME,
        synapse::PROTOCOL_VERSION
    );
}
