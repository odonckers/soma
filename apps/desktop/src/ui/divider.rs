//! Hairline divider primitive matching Soma Desktop's 1 pt layout token.

use gpui::{Div, Styled, div, px};

use crate::ui::theme::{DIVIDER_WIDTH_PT, ThemePalette, color};

/// Orientation for `divider`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DividerOrientation {
    #[default]
    Horizontal,
    Vertical,
}

/// Renders a 1 pt hairline divider.
pub fn divider(orientation: DividerOrientation, strong: bool, p: ThemePalette) -> Div {
    let hex = if strong { p.border_strong } else { p.border };
    match orientation {
        DividerOrientation::Horizontal => div().w_full().h(px(DIVIDER_WIDTH_PT)).bg(color(hex)),
        DividerOrientation::Vertical => div().h_full().w(px(DIVIDER_WIDTH_PT)).bg(color(hex)),
    }
}
