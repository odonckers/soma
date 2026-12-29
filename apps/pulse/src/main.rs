const APP_NAME: &str = "pulse";

fn main() {
    println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
}

#[cfg(test)]
mod tests {
    use super::APP_NAME;

    #[test]
    fn app_name_matches_package() {
        assert_eq!(APP_NAME, "pulse");
    }
}
