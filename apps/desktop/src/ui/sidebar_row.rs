//! Sidebar navigation row primitive with optional count badge and active/hover states.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, ROW_HEIGHT_PT, SPACE_4, SPACE_8, TYPE_BODY_PT, TYPE_META_PT, ThemePalette,
    color, scaled_pt,
};

/// Renders a sidebar navigation row with optional badge count.
pub fn sidebar_row(
    id: &str,
    label: &str,
    badge: Option<usize>,
    active: bool,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    let mut row = div()
        .id(SharedString::from(id.to_owned()))
        .min_h(px(ROW_HEIGHT_PT))
        .px(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(if active { p.selection } else { p.panel }))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(SPACE_8))
        .cursor_pointer()
        .hover(move |style| style.bg(color(if active { p.selection } else { p.hover })))
        .active(move |style| style.bg(color(p.pressed)))
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(if active { p.accent } else { p.text }))
                .child(label.to_owned()),
        );
    if let Some(count) = badge {
        row = row.child(
            div()
                .px(px(SPACE_4))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(p.info_bg))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.info))
                .child(count.to_string()),
        );
    }
    row
}
