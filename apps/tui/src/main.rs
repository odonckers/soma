use std::io;
use std::time::Duration;

use clap::Parser;
use crossterm::event::{self, Event};
use tokio::sync::mpsc;

use soma_tui::apply_backend_msg;
use soma_tui::cli::Cli;
use soma_tui::client::{BackendMsg, spawn_backend};
use soma_tui::input::{handle_key, handle_paste};
use soma_tui::render::render;
use soma_tui::state::App;
use soma_tui::terminal::TerminalGuard;
use soma_tui::theme::Theme;

const APP_NAME: &str = "soma-tui";

fn main() -> io::Result<()> {
    let cli = Cli::parse();
    let endpoint = match cli.build_endpoint() {
        Ok(ep) => ep,
        Err(msg) => {
            eprintln!("{APP_NAME}: {msg}");
            std::process::exit(2);
        }
    };
    let transport_label = if cli.tcp.is_some() {
        if cli.tls_pin_sha256.is_some() || cli.tls_ca_pem.is_some() || cli.tls_pairing {
            "tcp+tls"
        } else {
            "tcp"
        }
    } else {
        "unix"
    };
    let theme = Theme::from_env(cli.no_color, cli.ascii);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let mut guard = TerminalGuard::enter()?;
        let (msg_tx, mut msg_rx) = mpsc::unbounded_channel::<BackendMsg>();
        let cmd_tx = spawn_backend(endpoint, cli.workspace.clone(), msg_tx);

        let mut app = App::new(
            cli.account.clone(),
            cli.host_label.clone(),
            transport_label,
            cli.max_log_lines,
        );

        let res = run_loop(&mut guard, &mut app, theme, &cmd_tx, &mut msg_rx);
        let _ = guard.restore();
        res
    })
}

fn run_loop(
    guard: &mut TerminalGuard,
    app: &mut App,
    theme: Theme,
    cmd_tx: &mpsc::UnboundedSender<soma_tui::client::BackendCmd>,
    msg_rx: &mut mpsc::UnboundedReceiver<BackendMsg>,
) -> io::Result<()> {
    let tick = Duration::from_millis(16);
    while app.running {
        // Flush deferred inbox archive once its 10-second undo window elapses.
        if let Some(cmd) = app.flush_pending_archive() {
            let _ = cmd_tx.send(cmd);
        }

        // Coalesce bursty backend events into one frame-aligned redraw (§8.1).
        while let Ok(msg) = msg_rx.try_recv() {
            for follow in apply_backend_msg(app, msg) {
                let _ = cmd_tx.send(follow);
            }
        }

        guard.terminal.draw(|frame| {
            render(frame, app, theme);
        })?;

        if event::poll(tick)? {
            match event::read()? {
                Event::Key(key) => {
                    for cmd in handle_key(app, key) {
                        let _ = cmd_tx.send(cmd);
                    }
                }
                Event::Paste(text) => {
                    handle_paste(app, &text);
                }
                Event::Resize(cols, rows) => {
                    app.cols = cols;
                    app.rows = rows;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::APP_NAME;

    #[test]
    fn app_name_matches_package() {
        assert_eq!(APP_NAME, "soma-tui");
    }
}
