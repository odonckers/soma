//! Badge, selectable chip, and status dot primitives.

use gpui::{
    Div, InteractiveElement, IntoElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, MIN_HIT_AREA_PT, SPACE_4, SPACE_8, SemanticTone, TYPE_META_PT, ThemePalette,
    color, scaled_pt,
};

/// Renders a compact non-interactive semantic badge.
pub fn badge(
    label: impl Into<SharedString>,
    tone: SemanticTone,
    p: ThemePalette,
    scale: f32,
) -> impl IntoElement {
    let (fg, bg, _border) = tone.colors(p);
    div()
        .px(px(SPACE_8 - 2.0))
        .py(px(2.0))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(fg))
        .child(label.into())
}

/// Renders a small circular status dot indicator.
pub fn status_dot(tone: SemanticTone, size_pt: f32, p: ThemePalette) -> impl IntoElement {
    let (fg, _, _) = tone.colors(p);
    div().size(px(size_pt)).rounded_full().bg(color(fg))
}

/// Renders an interactive filter or tab chip with active/inactive states.
pub fn chip(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    active: bool,
    disabled: bool,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    let bg = if active { p.selection } else { p.panel };
    let border = if active { p.accent } else { p.border };
    let fg = if disabled {
        p.disabled
    } else if active {
        p.accent
    } else {
        p.text
    };

    let mut el = div()
        .id(id.into())
        .min_h(px(MIN_HIT_AREA_PT))
        .px(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .gap(px(SPACE_4))
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(fg))
        .child(label.into());

    if disabled {
        el = el.opacity(0.65);
    } else {
        el = el
            .cursor_pointer()
            .hover(move |style| style.bg(color(if active { p.selection } else { p.hover })))
            .active(move |style| style.bg(color(p.pressed)));
    }
    el
}

/// Convenience helper preserving the signature of the legacy `app.rs` `tab_chip`.
pub fn tab_chip(
    id: impl Into<SharedString>,
    label: &str,
    active: bool,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    chip(id, label.to_owned(), active, false, p, scale)
}
