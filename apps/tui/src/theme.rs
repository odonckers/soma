//! Visual theme, `NO_COLOR` / `ASCII` fallbacks, Unicode width clipping, and inert text helpers.

use ratatui::style::{Color, Modifier, Style};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Rendering capabilities honoring `NO_COLOR`, `TERM=dumb`, `--no-color`, and `--ascii`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    pub color: bool,
    pub ascii: bool,
}

impl Theme {
    /// Detects theme settings from CLI overrides and environment variables.
    pub fn from_env(no_color_flag: bool, ascii_flag: bool) -> Self {
        let env_no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let term_dumb = std::env::var("TERM").is_ok_and(|t| t.eq_ignore_ascii_case("dumb"));
        Self {
            color: !(no_color_flag || env_no_color || term_dumb),
            ascii: ascii_flag || term_dumb,
        }
    }

    pub const fn color_unicode() -> Self {
        Self {
            color: true,
            ascii: false,
        }
    }

    pub const fn no_color_ascii() -> Self {
        Self {
            color: false,
            ascii: true,
        }
    }

    // ---- Glyphs (§4.3 & §4.4) ----

    pub const fn v_div(self) -> &'static str {
        if self.ascii { "|" } else { "│" }
    }

    pub const fn h_div(self) -> &'static str {
        if self.ascii { "-" } else { "─" }
    }

    pub const fn cross(self) -> &'static str {
        if self.ascii { "+" } else { "┼" }
    }

    pub const fn left_arrow(self) -> &'static str {
        if self.ascii { "<" } else { "←" }
    }

    pub const fn right_arrow(self) -> &'static str {
        if self.ascii { ">" } else { "→" }
    }

    pub const fn ellipsis(self) -> &'static str {
        if self.ascii { "..." } else { "…" }
    }

    pub const fn selected_marker(self) -> char {
        if self.ascii { '*' } else { '●' }
    }

    pub const fn unread_marker(self) -> &'static str {
        if self.ascii { "*" } else { "●" }
    }

    pub fn focus_select_prefix(self, focused: bool, selected: bool) -> String {
        let f = if focused { '>' } else { ' ' };
        let s = if selected {
            self.selected_marker()
        } else {
            ' '
        };
        let mut out = String::with_capacity(6);
        out.push(f);
        out.push(s);
        out
    }

    pub fn divider_row(self, cols: usize, dividers: &[usize]) -> String {
        let mut out = String::with_capacity(cols);
        let h = self.h_div();
        let x = self.cross();
        for c in 0..cols {
            if dividers.contains(&c) {
                out.push_str(x);
            } else {
                out.push_str(h);
            }
        }
        out
    }

    // ---- Styles ----

    pub fn base(self) -> Style {
        Style::default()
    }

    pub fn header(self) -> Style {
        if self.color {
            Style::default()
                .fg(Color::Rgb(245, 246, 248))
                .bg(Color::Rgb(36, 39, 46))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    pub fn keybar(self) -> Style {
        if self.color {
            Style::default()
                .fg(Color::Rgb(186, 194, 205))
                .bg(Color::Rgb(36, 39, 46))
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }

    pub fn divider(self, focused_adjacent: bool) -> Style {
        if self.color {
            if focused_adjacent {
                Style::default()
                    .fg(Color::Rgb(132, 190, 255))
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Rgb(58, 64, 75))
            }
        } else if focused_adjacent {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    }

    pub fn row(self, focused: bool, selected: bool) -> Style {
        if !self.color {
            return if focused {
                Style::default().add_modifier(Modifier::REVERSED)
            } else if selected {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
        }
        match (focused, selected) {
            (true, true) => Style::default()
                .fg(Color::Rgb(245, 246, 248))
                .bg(Color::Rgb(37, 62, 97))
                .add_modifier(Modifier::BOLD),
            (true, false) => Style::default()
                .fg(Color::Rgb(245, 246, 248))
                .bg(Color::Rgb(49, 54, 64))
                .add_modifier(Modifier::BOLD),
            (false, true) => Style::default()
                .fg(Color::Rgb(245, 246, 248))
                .bg(Color::Rgb(37, 62, 97)),
            (false, false) => Style::default(),
        }
    }

    pub fn accent(self) -> Style {
        if self.color {
            Style::default()
                .fg(Color::Rgb(132, 190, 255))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    pub fn muted(self) -> Style {
        if self.color {
            Style::default().fg(Color::Rgb(186, 194, 205))
        } else {
            Style::default()
        }
    }

    pub fn success(self) -> Style {
        if self.color {
            Style::default().fg(Color::Rgb(99, 208, 149))
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    pub fn warning(self) -> Style {
        if self.color {
            Style::default()
                .fg(Color::Rgb(242, 184, 87))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    pub fn danger(self) -> Style {
        if self.color {
            Style::default()
                .fg(Color::Rgb(255, 137, 128))
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().add_modifier(Modifier::BOLD)
        }
    }

    // ---- Unicode-safe clipping & wrapping ----

    /// Truncates `text` to fit within `max_cols` display cells using grapheme boundaries.
    pub fn truncate(self, text: &str, max_cols: usize) -> String {
        if max_cols == 0 {
            return String::new();
        }
        let clean = sanitize_inert(text);
        if display_width(&clean) <= max_cols {
            return clean;
        }
        let ell = self.ellipsis();
        let ell_w = display_width(ell);
        if max_cols <= ell_w {
            return ell.chars().take(max_cols).collect::<String>();
        }
        let target = max_cols - ell_w;
        let mut out = String::new();
        let mut used = 0usize;
        for g in clean.graphemes(true) {
            let gw = display_width(g);
            if used + gw > target {
                break;
            }
            out.push_str(g);
            used += gw;
        }
        out.push_str(ell);
        out
    }

    /// Truncates while keeping an `id` prefix intact whenever space permits.
    pub fn truncate_with_id(self, id: &str, title: &str, max_cols: usize) -> String {
        if max_cols == 0 {
            return String::new();
        }
        let clean_id = sanitize_inert(id);
        let id_w = display_width(&clean_id);
        if id_w >= max_cols {
            return self.truncate(&clean_id, max_cols);
        }
        let remaining = max_cols.saturating_sub(id_w);
        if remaining <= 2 {
            return clean_id;
        }
        let tail = self.truncate(title, remaining - 1);
        format!("{clean_id} {tail}")
    }

    /// Pads or truncates `text` to exactly `width` display cells.
    pub fn fit_exact(self, text: &str, width: usize) -> String {
        let mut out = self.truncate(text, width);
        let used = display_width(&out);
        if used < width {
            out.extend(std::iter::repeat_n(' ', width - used));
        }
        out
    }
}

/// Computes terminal display width of a string.
pub fn display_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Wraps text into lines fitting `max_cols` display cells without splitting graphemes.
pub fn wrap_lines(text: &str, max_cols: usize) -> Vec<String> {
    if max_cols == 0 {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for raw_line in text.split('\n') {
        let clean = sanitize_inert(raw_line);
        if clean.is_empty() {
            lines.push(String::new());
            continue;
        }
        let mut current = String::new();
        let mut cur_w = 0usize;
        for word in clean.split_inclusive(' ') {
            let ww = display_width(word);
            if (cur_w == 0 && ww <= max_cols) || cur_w + ww <= max_cols {
                current.push_str(word);
                cur_w += ww;
            } else {
                if !current.is_empty() {
                    lines.push(current.trim_end().to_owned());
                    current.clear();
                    cur_w = 0;
                }
                if ww <= max_cols {
                    current.push_str(word);
                    cur_w = ww;
                } else {
                    for g in word.graphemes(true) {
                        let gw = display_width(g);
                        if cur_w + gw > max_cols && !current.is_empty() {
                            lines.push(std::mem::take(&mut current));
                            cur_w = 0;
                        }
                        current.push_str(g);
                        cur_w += gw;
                    }
                }
            }
        }
        if !current.is_empty() {
            lines.push(current.trim_end().to_owned());
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Renders arbitrary text inertly by escaping ANSI CSI/OSC sequences and control characters.
///
/// Ensures untrusted run logs, comments, or chat payloads cannot inject terminal
/// escape sequences into the user's PTY.
pub fn sanitize_inert(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\x1b' => out.push_str("^["),
            '\r' => {}
            '\t' => out.push_str("  "),
            '\n' => out.push('\n'),
            c if c.is_control() => {
                out.push('^');
                out.push(char::from(b'@' + (c as u8).min(31)));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_neutralizes_ansi_escape_sequences() {
        let evil = "\x1b[31mRED\x1b]0;title\x07\x1b[0m";
        let clean = sanitize_inert(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(clean.contains("^[[31mRED"));
    }

    #[test]
    fn unicode_truncate_and_fit_preserve_graphemes() {
        let t = Theme::color_unicode();
        let sample = "東京 e\u{0301} 👨‍👩‍👧‍👦 ok";
        let clipped = t.truncate(sample, 8);
        assert!(display_width(&clipped) <= 8);
        assert!(clipped.ends_with('…'));

        let exact = t.fit_exact("OOS-12", 10);
        assert_eq!(display_width(&exact), 10);

        let ascii = Theme::no_color_ascii();
        let ascii_clipped = ascii.truncate("abcdefghi", 6);
        assert_eq!(ascii_clipped, "abc...");
    }

    #[test]
    fn truncate_with_id_keeps_prefix_intact() {
        let t = Theme::color_unicode();
        let s = t.truncate_with_id("OOS-12", "Very long issue title here", 14);
        assert!(s.starts_with("OOS-12 "));
        assert!(display_width(&s) <= 14);
    }
}
