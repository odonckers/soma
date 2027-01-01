//! Adaptive horizontal split-pane primitive.

use gpui::{Div, IntoElement, ParentElement, Styled, div, px};

use crate::ui::divider::{DividerOrientation, divider};
use crate::ui::theme::{PaneLayout, ThemePalette};

/// Renders a two-column split pane separated by a 1 pt vertical divider,
/// collapsing cleanly when `layout == PaneLayout::OnePane`.
pub fn split_pane<L: IntoElement, R: IntoElement>(
    left: L,
    right: R,
    left_width_pt: f32,
    layout: PaneLayout,
    p: ThemePalette,
) -> Div {
    if layout == PaneLayout::OnePane {
        return div().w_full().min_w_0().flex().flex_col().child(right);
    }

    div()
        .w_full()
        .min_w_0()
        .flex()
        .flex_row()
        .child(
            div()
                .w(px(left_width_pt))
                .flex_shrink_0()
                .min_w_0()
                .child(left),
        )
        .child(divider(DividerOrientation::Vertical, false, p))
        .child(div().flex_1().min_w_0().child(right))
}
