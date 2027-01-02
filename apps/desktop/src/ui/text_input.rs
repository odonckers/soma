#![allow(clippy::too_many_arguments)]
//! Single-line text input and multi-element composer shell primitives.

use gpui::{Div, InteractiveElement, ParentElement, SharedString, Stateful, Styled, div, px};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, ControlState, SPACE_4, SPACE_8, SPACE_12, TYPE_BODY_PT, TYPE_META_PT,
    ThemePalette, color, scaled_pt,
};

/// Typed props for a caller-owned text input surface.
#[derive(Debug, Clone)]
pub struct TextInputProps<'a> {
    pub id: SharedString,
    pub value: &'a str,
    pub placeholder: &'a str,
    pub state: ControlState,
}

impl<'a> TextInputProps<'a> {
    #[must_use]
    pub fn new(id: impl Into<SharedString>, value: &'a str, placeholder: &'a str) -> Self {
        Self {
            id: id.into(),
            value,
            placeholder,
            state: ControlState::Default,
        }
    }

    #[must_use]
    pub const fn state(mut self, state: ControlState) -> Self {
        self.state = state;
        self
    }
}

/// Renders a single-line input box with caller-owned text and explicit focus/disabled states.
pub fn text_input(props: TextInputProps<'_>, p: ThemePalette, scale: f32) -> Stateful<Div> {
    let is_empty = props.value.is_empty();
    let display = if is_empty {
        props.placeholder.to_owned()
    } else if props.state.is_focused() {
        format!("{}|", props.value)
    } else {
        props.value.to_owned()
    };

    let bg = if props.state.is_disabled() {
        p.panel
    } else {
        p.elevated
    };
    let border = if props.state.is_focused() {
        p.focus_ring
    } else if matches!(props.state, ControlState::Hover) {
        p.border_strong
    } else {
        p.border
    };
    let fg = if props.state.is_disabled() {
        p.disabled
    } else if is_empty {
        p.secondary
    } else {
        p.text
    };

    let mut el = div()
        .id(props.id)
        .w_full()
        .min_h(px(34.0))
        .px(px(SPACE_12))
        .py(px(SPACE_8 - 2.0))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
        .text_color(color(fg))
        .child(display);

    if props.state.is_focused() {
        el = el.border_2().border_color(color(p.focus_ring));
    }

    if props.state.is_disabled() {
        el = el.opacity(0.65);
    } else {
        el = el
            .cursor_text()
            .hover(move |style| style.border_color(color(p.border_strong)));
    }
    el
}

/// Renders a message/task composer frame containing a caller-owned draft and trailing action slot.
pub fn composer<A: gpui::IntoElement>(
    id: impl Into<SharedString>,
    draft: &str,
    placeholder: &str,
    hint: &str,
    state: ControlState,
    action: A,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    let border = if state.is_focused() {
        p.focus_ring
    } else {
        p.border_strong
    };
    let bg = if state.is_disabled() {
        p.panel
    } else {
        p.elevated
    };
    let is_empty = draft.is_empty();
    let display = if is_empty {
        placeholder.to_owned()
    } else if state.is_focused() {
        format!("{draft}|")
    } else {
        draft.to_owned()
    };

    let mut el = div()
        .id(id.into())
        .w_full()
        .p(px(SPACE_12))
        .rounded(px(CONTROL_RADIUS_PT + 2.0))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .flex_col()
        .gap(px(SPACE_8))
        .child(
            div()
                .min_h(px(36.0))
                .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                .text_color(color(if state.is_disabled() {
                    p.disabled
                } else if is_empty {
                    p.secondary
                } else {
                    p.text
                }))
                .child(display),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(SPACE_8))
                .child(
                    div()
                        .px(px(SPACE_4))
                        .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                        .text_color(color(p.secondary))
                        .child(hint.to_owned()),
                )
                .child(action),
        );

    if state.is_focused() {
        el = el.border_2().border_color(color(p.focus_ring));
    }
    if state.is_disabled() {
        el = el.opacity(0.65);
    }
    el
}
