fn main() {
    println!(
        "pulse {} ({} v{}, sockets: {}, {})",
        env!("CARGO_PKG_VERSION"),
        soma_client::PROTOCOL_NAME,
        soma_client::PROTOCOL_VERSION,
        soma_client::DEFAULT_SOCKET_NAME,
        engram_client::DEFAULT_SOCKET_NAME
    );
}
