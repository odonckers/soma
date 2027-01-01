//! Bot identity/status card primitive.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::avatar::{AvatarSize, avatar};
use crate::ui::badge::badge;
use crate::ui::theme::{
    CONTROL_RADIUS_PT, SPACE_4, SPACE_8, SPACE_12, SemanticTone, TYPE_BODY_PT, TYPE_META_PT,
    ThemePalette, color, scaled_pt,
};

/// Operational status shown on a `bot_card`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BotCardStatus {
    #[default]
    Idle,
    Working,
    Offline,
}

impl BotCardStatus {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Working => "Working",
            Self::Offline => "Offline",
        }
    }

    #[must_use]
    pub const fn tone(self) -> SemanticTone {
        match self {
            Self::Idle => SemanticTone::Neutral,
            Self::Working => SemanticTone::Success,
            Self::Offline => SemanticTone::Warning,
        }
    }
}

/// Typed props for `bot_card`.
#[derive(Debug, Clone)]
pub struct BotCardProps<'a> {
    pub id: SharedString,
    pub name: &'a str,
    pub role: &'a str,
    pub space: &'a str,
    pub status: BotCardStatus,
    pub selected: bool,
}

/// Renders a reusable bot card with avatar, role subtitle, space chip, and status badge.
pub fn bot_card(props: BotCardProps<'_>, p: ThemePalette, scale: f32) -> Stateful<Div> {
    let bg = if props.selected { p.selection } else { p.panel };
    let border = if props.selected { p.accent } else { p.border };

    div()
        .id(props.id)
        .w_full()
        .p(px(SPACE_12))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(SPACE_12))
        .cursor_pointer()
        .hover(move |style| style.bg(color(if props.selected { p.selection } else { p.hover })))
        .active(move |style| style.bg(color(p.pressed)))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(SPACE_12))
                .min_w_0()
                .child(avatar(
                    props.name,
                    AvatarSize::Medium,
                    props.status.tone(),
                    Some(props.status.tone()),
                    p,
                    scale,
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .min_w_0()
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                                .text_color(color(p.text))
                                .child(props.name.to_owned()),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(SPACE_4))
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(props.role.to_owned())
                                .child("·")
                                .child(props.space.to_owned()),
                        ),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(SPACE_8))
                .child(badge(props.status.label(), props.status.tone(), p, scale)),
        )
}
