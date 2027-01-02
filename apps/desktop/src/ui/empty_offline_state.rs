//! Empty and offline placeholder state primitives.

use gpui::{Div, IntoElement, ParentElement, Styled, div, px};

use crate::ui::badge::status_dot;
use crate::ui::theme::{
    CONTROL_RADIUS_PT, SPACE_4, SPACE_8, SPACE_16, SemanticTone, TYPE_BODY_PT, TYPE_META_PT,
    ThemePalette, color, scaled_pt,
};

/// Visual tone for `empty_offline_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EmptyStateKind {
    #[default]
    Empty,
    Offline,
    Error,
}

impl EmptyStateKind {
    #[must_use]
    pub const fn tone(self) -> SemanticTone {
        match self {
            Self::Empty => SemanticTone::Neutral,
            Self::Offline => SemanticTone::Warning,
            Self::Error => SemanticTone::Danger,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Offline => "Offline",
            Self::Error => "Unavailable",
        }
    }
}

/// Renders an empty, offline, or unavailable state card with an optional trailing action slot.
pub fn empty_offline_state<A: IntoElement>(
    kind: EmptyStateKind,
    title: &str,
    subtitle: &str,
    action: Option<A>,
    p: ThemePalette,
    scale: f32,
) -> Div {
    let mut root = div()
        .p(px(SPACE_16))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.panel))
        .border_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .gap(px(SPACE_8))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(SPACE_8))
                .child(status_dot(kind.tone(), 8.0, p))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child(kind.label()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(SPACE_4))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                        .text_color(color(p.text))
                        .child(title.to_owned()),
                )
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child(subtitle.to_owned()),
                ),
        );
    if let Some(act) = action {
        root = root.child(div().flex().items_center().child(act));
    }
    root
}

/// Convenience helper preserving the signature of the legacy `app.rs` `empty_state`.
pub fn empty_state(title: &str, subtitle: &str, p: ThemePalette, scale: f32) -> impl IntoElement {
    div()
        .p(px(SPACE_16))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.panel))
        .border_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.text))
                .child(title.to_owned()),
        )
        .child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(subtitle.to_owned()),
        )
}
