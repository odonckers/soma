//! Vertical Space switcher rail primitive.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, SPACE_4, SPACE_8, TYPE_META_PT, ThemePalette, color, scaled_pt,
};

/// Renders a single item tile in a `space_rail`.
pub fn space_rail_item(
    id: impl Into<SharedString>,
    monogram: &str,
    active: bool,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    let bg = if active { p.selection } else { p.elevated };
    let border = if active { p.accent } else { p.border };
    let fg = if active { p.accent } else { p.text };

    div()
        .id(id.into())
        .size(px(34.0))
        .rounded(px(CONTROL_RADIUS_PT + 2.0))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |style| style.bg(color(if active { p.selection } else { p.hover })))
        .active(move |style| style.bg(color(p.pressed)))
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(fg))
        .child(monogram.to_owned())
}

/// Renders the vertical rail container holding Space switcher tiles.
pub fn space_rail<I: gpui::IntoElement>(
    items: impl IntoIterator<Item = I>,
    p: ThemePalette,
) -> Div {
    let mut rail = div()
        .w(px(48.0))
        .flex_shrink_0()
        .py(px(SPACE_8))
        .px(px(SPACE_4))
        .bg(color(p.panel))
        .border_r_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .items_center()
        .gap(px(SPACE_8));
    for item in items {
        rail = rail.child(item);
    }
    rail
}
