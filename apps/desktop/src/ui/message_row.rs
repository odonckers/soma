//! Conversation message row primitive for 1:1 and multi-participant threads.

use gpui::{Div, ParentElement, Styled, div, px};

use crate::ui::avatar::{AvatarSize, avatar};
use crate::ui::badge::badge;
use crate::ui::theme::{
    CONTROL_RADIUS_PT, SPACE_4, SPACE_8, SPACE_12, SemanticTone, TYPE_BODY_PT, TYPE_META_PT,
    ThemePalette, color, scaled_pt,
};

/// Sender role for visual differentiation inside `message_row`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MessageRole {
    #[default]
    Human,
    Agent,
    System,
}

impl MessageRole {
    #[must_use]
    pub const fn tone(self) -> SemanticTone {
        match self {
            Self::Human => SemanticTone::Accent,
            Self::Agent => SemanticTone::Info,
            Self::System => SemanticTone::Neutral,
        }
    }

    #[must_use]
    pub const fn tag(self) -> Option<&'static str> {
        match self {
            Self::Human => None,
            Self::Agent => Some("Bot"),
            Self::System => Some("System"),
        }
    }
}

/// Typed props for `message_row`.
#[derive(Debug, Clone, Copy)]
pub struct MessageRowProps<'a> {
    pub author: &'a str,
    pub timestamp: &'a str,
    pub body: &'a str,
    pub role: MessageRole,
    pub delivery_note: Option<&'a str>,
}

/// Renders a single chat message row with avatar, author header, timestamp, and message body.
pub fn message_row(props: MessageRowProps<'_>, p: ThemePalette, scale: f32) -> Div {
    let bubble_bg = match props.role {
        MessageRole::Human => p.selection,
        MessageRole::Agent => p.panel,
        MessageRole::System => p.canvas,
    };

    let mut header = div().flex().items_center().gap(px(SPACE_8)).child(
        div()
            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
            .text_color(color(p.text))
            .child(props.author.to_owned()),
    );
    if let Some(tag) = props.role.tag() {
        header = header.child(badge(tag, props.role.tone(), p, scale));
    }
    header = header.child(
        div()
            .text_size(px(scaled_pt(TYPE_META_PT, scale)))
            .text_color(color(p.secondary))
            .child(props.timestamp.to_owned()),
    );

    let mut col = div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(header)
        .child(
            div()
                .w_full()
                .p(px(SPACE_12))
                .rounded(px(CONTROL_RADIUS_PT))
                .bg(color(bubble_bg))
                .border_1()
                .border_color(color(p.border))
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(p.text))
                .child(props.body.to_owned()),
        );

    if let Some(note) = props.delivery_note {
        col = col.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(note.to_owned()),
        );
    }

    div()
        .w_full()
        .flex()
        .items_start()
        .gap(px(SPACE_8))
        .child(avatar(
            props.author,
            AvatarSize::Small,
            props.role.tone(),
            None,
            p,
            scale,
        ))
        .child(col)
}
