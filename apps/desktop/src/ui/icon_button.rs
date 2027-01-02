//! Square icon/glyph button primitive enforcing the 28 pt minimum hit target.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::button::{ButtonVariant, button_colors};
use crate::ui::theme::{
    CONTROL_RADIUS_PT, ControlState, MIN_HIT_AREA_PT, TYPE_BODY_PT, ThemePalette, color, scaled_pt,
};

/// Typed props for an icon/glyph button.
#[derive(Debug, Clone)]
pub struct IconButtonProps {
    pub id: SharedString,
    pub glyph: SharedString,
    pub variant: ButtonVariant,
    pub state: ControlState,
}

impl IconButtonProps {
    #[must_use]
    pub fn new(id: impl Into<SharedString>, glyph: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            glyph: glyph.into(),
            variant: ButtonVariant::Ghost,
            state: ControlState::Default,
        }
    }

    #[must_use]
    pub const fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self
    }

    #[must_use]
    pub const fn state(mut self, state: ControlState) -> Self {
        self.state = state;
        self
    }
}

/// Renders a square icon button with a minimum 28 × 28 pt interactive target.
pub fn icon_button(props: IconButtonProps, p: ThemePalette, scale: f32) -> Stateful<Div> {
    let (bg, border, fg) = button_colors(props.variant, props.state, p);
    let hover_bg = match props.variant {
        ButtonVariant::Primary => p.accent_hover,
        _ => p.hover,
    };
    let active_bg = match props.variant {
        ButtonVariant::Primary => p.accent_pressed,
        _ => p.pressed,
    };

    let mut el = div()
        .id(props.id)
        .size(px(MIN_HIT_AREA_PT))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
        .text_color(color(fg))
        .child(props.glyph);

    if props.state.is_focused() {
        el = el.border_2().border_color(color(p.focus_ring));
    }

    if props.state.is_disabled() {
        el = el.opacity(0.65);
    } else {
        el = el
            .cursor_pointer()
            .hover(move |style| style.bg(color(hover_bg)))
            .active(move |style| style.bg(color(active_bg)));
    }
    el
}
