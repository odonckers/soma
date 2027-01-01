//! Entry point for Soma Desktop (`soma-desktop`).

mod app;
mod bridge;
mod node;
mod profiles_spaces;
mod showcase;
mod state;
mod tokens;
mod ui;

use std::path::PathBuf;
use std::time::Duration;

use bridge::SomaBridge;
use node::{attach_or_spawn, default_runtime_dir, default_state_dir, socket_path_for};
use state::DesktopState;
use tokens::ThemeMode;

const APP_NAME: &str = "soma-desktop";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LaunchMode {
    #[default]
    Normal,
    Version,
    ProbeOnly,
    Showcase,
}

#[derive(Debug, Clone, PartialEq)]
struct CliOptions {
    mode: LaunchMode,
    state_dir_override: Option<PathBuf>,
    socket_override: Option<PathBuf>,
    no_engram: bool,
    theme: ThemeMode,
    initial_width: f32,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            mode: LaunchMode::Normal,
            state_dir_override: None,
            socket_override: None,
            no_engram: false,
            theme: ThemeMode::Light,
            initial_width: 1440.0,
        }
    }
}

fn parse_args(args: &[String], env_state_dir: Option<PathBuf>) -> CliOptions {
    let mut opts = CliOptions {
        state_dir_override: env_state_dir,
        ..CliOptions::default()
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-V" | "--version" => {
                opts.mode = LaunchMode::Version;
                return opts;
            }
            "--state-dir" if i + 1 < args.len() => {
                opts.state_dir_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                opts.socket_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--no-engram" => {
                opts.no_engram = true;
                i += 1;
            }
            "--probe-only" => {
                opts.mode = LaunchMode::ProbeOnly;
                i += 1;
            }
            "--showcase" => {
                opts.mode = LaunchMode::Showcase;
                i += 1;
            }
            "--theme" if i + 1 < args.len() => {
                opts.theme = if args[i + 1].eq_ignore_ascii_case("dark") {
                    ThemeMode::Dark
                } else {
                    ThemeMode::Light
                };
                i += 2;
            }
            "--width" if i + 1 < args.len() => {
                if let Ok(w) = args[i + 1].parse::<f32>()
                    && w.is_finite()
                    && w > 0.0
                {
                    opts.initial_width = w;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    opts
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env_state_dir = std::env::var_os("SOMA_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let opts = parse_args(&args, env_state_dir);

    if opts.mode == LaunchMode::Version {
        println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if opts.mode == LaunchMode::Showcase {
        showcase::run_showcase_window(opts.theme, opts.initial_width);
        return;
    }

    let state_dir = opts
        .state_dir_override
        .clone()
        .unwrap_or_else(default_state_dir);
    let socket_path = opts.socket_override.unwrap_or_else(|| {
        if let Some(dir) = &opts.state_dir_override {
            socket_path_for(dir)
        } else {
            default_runtime_dir().join("somad.sock")
        }
    });

    if opts.mode == LaunchMode::ProbeOnly {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        let (lifecycle, conn, proc) = rt.block_on(attach_or_spawn(
            &state_dir,
            &socket_path,
            opts.no_engram,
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
        theme: opts.theme,
        window_width_pt: opts.initial_width,
        ..DesktopState::default()
    };

    let bridge = SomaBridge::start(state_dir, socket_path, opts.no_engram).ok();
    app::run_window(state, bridge);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn app_name_matches_package() {
        assert_eq!(APP_NAME, "soma-desktop");
    }

    #[test]
    fn parse_args_normal_defaults() {
        let opts = parse_args(&[], Some(PathBuf::from("/tmp/env-state")));
        assert_eq!(opts.mode, LaunchMode::Normal);
        assert_eq!(opts.theme, ThemeMode::Light);
        assert_eq!(opts.initial_width, 1440.0);
        assert_eq!(
            opts.state_dir_override,
            Some(PathBuf::from("/tmp/env-state"))
        );
    }

    #[test]
    fn parse_args_probe_mode_and_flags() {
        let opts = parse_args(
            &vec_s(&[
                "--state-dir",
                "/tmp/s1",
                "--socket",
                "/tmp/s1.sock",
                "--no-engram",
                "--probe-only",
            ]),
            None,
        );
        assert_eq!(opts.mode, LaunchMode::ProbeOnly);
        assert!(opts.no_engram);
        assert_eq!(opts.state_dir_override, Some(PathBuf::from("/tmp/s1")));
        assert_eq!(opts.socket_override, Some(PathBuf::from("/tmp/s1.sock")));
    }

    #[test]
    fn parse_args_showcase_theme_and_width() {
        let opts = parse_args(
            &vec_s(&["--showcase", "--theme", "dark", "--width", "800"]),
            None,
        );
        assert_eq!(opts.mode, LaunchMode::Showcase);
        assert_eq!(opts.theme, ThemeMode::Dark);
        assert_eq!(opts.initial_width, 800.0);
    }
}
