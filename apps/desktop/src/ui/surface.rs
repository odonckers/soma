//! Foundation surface, card, heading, and section-label primitives.

use gpui::{Div, IntoElement, ParentElement, Styled, div, px};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, SPACE_4, SPACE_8, SPACE_12, SPACE_16, TYPE_BODY_PT, TYPE_HEADING_PT,
    TYPE_META_PT, ThemePalette, color, scaled_pt,
};

/// Background elevation tone for `Surface` and `Card`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurfaceTone {
    Canvas,
    #[default]
    Panel,
    Elevated,
    Selection,
}

impl SurfaceTone {
    #[must_use]
    pub const fn background(self, p: ThemePalette) -> u32 {
        match self {
            Self::Canvas => p.canvas,
            Self::Panel => p.panel,
            Self::Elevated => p.elevated,
            Self::Selection => p.selection,
        }
    }
}

/// Renders a generic surface container with consistent border and radius tokens.
pub fn surface(tone: SurfaceTone, p: ThemePalette) -> Div {
    div()
        .bg(color(tone.background(p)))
        .border_1()
        .border_color(color(p.border))
        .rounded(px(CONTROL_RADIUS_PT))
}

/// Renders a padded card container for grouping related controls or metadata.
pub fn card(tone: SurfaceTone, p: ThemePalette) -> Div {
    surface(tone, p)
        .p(px(SPACE_12))
        .flex()
        .flex_col()
        .gap(px(SPACE_8))
}

/// Renders a prominent card container with extra breathing room.
pub fn card_lg(tone: SurfaceTone, p: ThemePalette) -> Div {
    surface(tone, p)
        .p(px(SPACE_16))
        .flex()
        .flex_col()
        .gap(px(SPACE_12))
}

/// Renders a primary section heading.
pub fn heading(text: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .text_size(px(scaled_pt(TYPE_HEADING_PT, scale)))
        .text_color(color(p.text))
        .child(text.to_owned())
}

/// Renders a subtle section label above a list or group.
pub fn section_label(text: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .px(px(SPACE_8))
        .py(px(SPACE_4))
        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
        .text_color(color(p.secondary))
        .child(text.to_owned())
}

/// Renders a compact key/detail information card.
pub fn info_card(title: &str, detail: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .p(px(SPACE_12))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.panel))
        .border_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.text))
                .child(detail.to_owned()),
        )
}
