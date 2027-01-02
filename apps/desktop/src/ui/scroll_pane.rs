//! Scrollable container primitive with predictable flex-shrink behavior.

use gpui::{
    Div, InteractiveElement, SharedString, Stateful, StatefulInteractiveElement, Styled, div,
};

/// Renders a vertical scroll pane that fills its parent flex slot without clipping siblings.
pub fn scroll_pane(id: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id.into())
        .flex_1()
        .min_h_0()
        .w_full()
        .overflow_y_scroll()
}

/// Renders a horizontal scroll pane for wide strips such as filter chips or board lanes.
pub fn horizontal_scroll_pane(id: impl Into<SharedString>) -> Stateful<Div> {
    div().id(id.into()).w_full().min_w_0().overflow_x_scroll()
}
