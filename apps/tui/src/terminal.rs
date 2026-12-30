//! RAII terminal lifecycle guard ensuring cursor, alternate screen, paste, and raw mode restore.

use std::io::{self, Stdout, Write};

use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

pub struct TerminalGuard {
    pub terminal: Terminal<CrosstermBackend<Stdout>>,
    restored: bool,
}

impl TerminalGuard {
    pub fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableBracketedPaste) {
            let _ = restore_stdout();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(mut terminal) => {
                if let Err(err) = terminal.hide_cursor() {
                    let _ = terminal.show_cursor();
                    let _ = restore_stdout();
                    return Err(err);
                }
                install_panic_hook();
                Ok(Self {
                    terminal,
                    restored: false,
                })
            }
            Err(err) => {
                let _ = restore_stdout();
                Err(err)
            }
        }
    }

    pub fn restore(&mut self) -> io::Result<()> {
        if self.restored {
            return Ok(());
        }
        self.restored = true;
        let _ = self.terminal.show_cursor();
        restore_stdout()
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn restore_stdout() -> io::Result<()> {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let res = execute!(stdout, DisableBracketedPaste, LeaveAlternateScreen);
    let _ = stdout.flush();
    res
}

fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = restore_stdout();
        let _ = io::stdout().write_all(b"\x1b[?25h");
        let _ = io::stdout().flush();
        prev(info);
    }));
}
