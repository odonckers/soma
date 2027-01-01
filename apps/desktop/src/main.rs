//! Entry point for Soma Desktop (`soma-desktop`).

mod app;
mod bridge;
mod node;
mod profiles_spaces;
mod state;
mod tokens;

use std::path::PathBuf;
use std::time::Duration;

use bridge::SomaBridge;
use node::{attach_or_spawn, default_runtime_dir, default_state_dir, socket_path_for};
use state::DesktopState;
use tokens::ThemeMode;

const APP_NAME: &str = "soma-desktop";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut state_dir_override: Option<PathBuf> = std::env::var_os("SOMA_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mut socket_override: Option<PathBuf> = None;
    let mut no_engram = false;
    let mut probe_only = false;
    let mut theme = ThemeMode::Light;
    let mut initial_width = 1440.0_f32;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-V" | "--version" => {
                println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--state-dir" if i + 1 < args.len() => {
                state_dir_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                socket_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--no-engram" => {
                no_engram = true;
                i += 1;
            }
            "--probe-only" => {
                probe_only = true;
                i += 1;
            }
            "--theme" if i + 1 < args.len() => {
                theme = if args[i + 1].eq_ignore_ascii_case("dark") {
                    ThemeMode::Dark
                } else {
                    ThemeMode::Light
                };
                i += 2;
            }
            "--width" if i + 1 < args.len() => {
                if let Ok(w) = args[i + 1].parse::<f32>() {
                    initial_width = w;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    let state_dir = state_dir_override.clone().unwrap_or_else(default_state_dir);
    let socket_path = socket_override.unwrap_or_else(|| {
        if let Some(dir) = &state_dir_override {
            socket_path_for(dir)
        } else {
            default_runtime_dir().join("somad.sock")
        }
    });

    if probe_only {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        let (lifecycle, conn, proc) = rt.block_on(attach_or_spawn(
            &state_dir,
            &socket_path,
            no_engram,
            Duration::from_secs(3),
        ));
        println!("{}", lifecycle.pill_label());
        if let Some(c) = conn {
            c.close();
        }
        if let Some(p) = proc {
            p.detach();
        }
        return;
    }

    let state = DesktopState {
        theme,
        window_width_pt: initial_width,
        ..DesktopState::default()
    };

    let bridge = SomaBridge::start(state_dir, socket_path, no_engram).ok();
    app::run_window(state, bridge);
}

#[cfg(test)]
mod tests {
    use super::APP_NAME;

    #[test]
    fn app_name_matches_package() {
        assert_eq!(APP_NAME, "soma-desktop");
    }
}
