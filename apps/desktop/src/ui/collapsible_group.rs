//! Collapsible group primitive with caller-owned expanded state.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, MIN_HIT_AREA_PT, SPACE_4, SPACE_8, TYPE_META_PT, ThemePalette, color,
    scaled_pt,
};

/// Renders the clickable header for a collapsible group.
pub fn collapsible_group_header(
    id: impl Into<SharedString>,
    title: &str,
    expanded: bool,
    count: Option<usize>,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    let chevron = if expanded { "▾" } else { "▸" };
    let mut header = div()
        .id(id.into())
        .w_full()
        .min_h(px(MIN_HIT_AREA_PT))
        .px(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .flex()
        .items_center()
        .justify_between()
        .cursor_pointer()
        .hover(move |style| style.bg(color(p.hover)))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(SPACE_4))
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(chevron)
                .child(title.to_owned()),
        );
    if let Some(n) = count {
        header = header.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(n.to_string()),
        );
    }
    header
}

/// Renders a collapsible group container with a caller-supplied header and optional children.
pub fn collapsible_group<H, C>(
    header: H,
    expanded: bool,
    children: impl IntoIterator<Item = C>,
) -> Div
where
    H: gpui::IntoElement,
    C: gpui::IntoElement,
{
    let mut root = div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(header);
    if expanded {
        let mut body = div()
            .w_full()
            .pl(px(SPACE_8))
            .flex()
            .flex_col()
            .gap(px(SPACE_4));
        for child in children {
            body = body.child(child);
        }
        root = root.child(body);
    }
    root
}
