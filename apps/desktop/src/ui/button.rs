//! Button primitive with typed variants, sizes, and explicit visual states.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::theme::{
    CONTROL_RADIUS_PT, ControlState, FOCUS_RING_GAP_PT, FOCUS_RING_WIDTH_PT, MIN_HIT_AREA_PT,
    SPACE_8, SPACE_12, SPACE_16, TYPE_BODY_PT, TYPE_META_PT, ThemePalette, color, scaled_pt,
};

/// Visual prominence variant for `Button`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonVariant {
    #[default]
    Secondary,
    Primary,
    Ghost,
    Danger,
}

/// Height and padding size preset for `Button`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonSize {
    Compact,
    #[default]
    Regular,
}

impl ButtonSize {
    #[must_use]
    pub const fn min_height(self) -> f32 {
        match self {
            Self::Compact => MIN_HIT_AREA_PT,
            Self::Regular => 32.0,
        }
    }

    #[must_use]
    pub const fn padding_x(self) -> f32 {
        match self {
            Self::Compact => SPACE_8,
            Self::Regular => SPACE_12,
        }
    }

    #[must_use]
    pub const fn font_size(self) -> f32 {
        match self {
            Self::Compact => TYPE_META_PT,
            Self::Regular => TYPE_BODY_PT,
        }
    }
}

/// Typed props for rendering a Soma Desktop button.
#[derive(Debug, Clone)]
pub struct ButtonProps {
    pub id: SharedString,
    pub label: SharedString,
    pub variant: ButtonVariant,
    pub size: ButtonSize,
    pub state: ControlState,
}

impl ButtonProps {
    #[must_use]
    pub fn new(id: impl Into<SharedString>, label: impl Into<SharedString>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            variant: ButtonVariant::Secondary,
            size: ButtonSize::Regular,
            state: ControlState::Default,
        }
    }

    #[must_use]
    pub const fn variant(mut self, variant: ButtonVariant) -> Self {
        self.variant = variant;
        self
    }

    #[must_use]
    pub const fn size(mut self, size: ButtonSize) -> Self {
        self.size = size;
        self
    }

    #[must_use]
    pub const fn state(mut self, state: ControlState) -> Self {
        self.state = state;
        self
    }
}

/// Resolves `(bg, border, text)` colors for a button variant and state.
#[must_use]
pub const fn button_colors(
    variant: ButtonVariant,
    state: ControlState,
    p: ThemePalette,
) -> (u32, u32, u32) {
    if matches!(state, ControlState::Disabled) {
        return (p.panel, p.border, p.disabled);
    }
    match variant {
        ButtonVariant::Primary => {
            let bg = match state {
                ControlState::Hover => p.accent_hover,
                ControlState::Active => p.accent_pressed,
                _ => p.accent,
            };
            (bg, bg, p.accent_text)
        }
        ButtonVariant::Secondary => {
            let bg = match state {
                ControlState::Hover => p.hover,
                ControlState::Active => p.pressed,
                _ => p.elevated,
            };
            let border = match state {
                ControlState::Focused => p.focus_ring,
                _ => p.border_strong,
            };
            (bg, border, p.text)
        }
        ButtonVariant::Ghost => {
            let bg = match state {
                ControlState::Hover => p.hover,
                ControlState::Active => p.pressed,
                _ => p.canvas,
            };
            let border = match state {
                ControlState::Focused => p.focus_ring,
                _ => bg,
            };
            (bg, border, p.text)
        }
        ButtonVariant::Danger => {
            let bg = match state {
                ControlState::Hover => p.pressed,
                _ => p.danger_bg,
            };
            (bg, p.danger, p.danger)
        }
    }
}

/// Renders a reusable button element with hover, active, focus, and disabled styling.
pub fn button(props: ButtonProps, p: ThemePalette, scale: f32) -> Stateful<Div> {
    let (bg, border, fg) = button_colors(props.variant, props.state, p);
    let (hover_bg, _, _) = button_colors(props.variant, ControlState::Hover, p);
    let (active_bg, _, _) = button_colors(props.variant, ControlState::Active, p);

    let inner = div()
        .min_h(px(props.size.min_height()))
        .px(px(props.size.padding_x()))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(SPACE_16 / 2.0))
        .text_size(px(scaled_pt(props.size.font_size(), scale)))
        .text_color(color(fg))
        .child(props.label);

    let mut el = if props.state.is_focused() {
        div()
            .id(props.id)
            .p(px(FOCUS_RING_GAP_PT))
            .rounded(px(CONTROL_RADIUS_PT + FOCUS_RING_GAP_PT))
            .border(px(FOCUS_RING_WIDTH_PT))
            .border_color(color(p.focus_ring))
            .child(inner)
    } else {
        inner.id(props.id)
    };

    if props.state.is_disabled() {
        el = el.opacity(0.65);
    } else if props.state.is_focused() {
        el = el.cursor_pointer();
    } else {
        el = el
            .cursor_pointer()
            .hover(move |style| style.bg(color(hover_bg)))
            .active(move |style| style.bg(color(active_bg)))
            .focus(move |style| {
                style
                    .border(px(FOCUS_RING_WIDTH_PT))
                    .border_color(color(p.focus_ring))
            });
    }
    el
}

/// Compact toolbar button matching existing `soma-desktop` toolbar styling.
pub fn toolbar_button(
    id: impl Into<SharedString>,
    label: impl Into<SharedString>,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    button(
        ButtonProps::new(id, label)
            .variant(ButtonVariant::Secondary)
            .size(ButtonSize::Compact),
        p,
        scale,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::theme::{DARK_PALETTE, LIGHT_PALETTE, contrast_ratio};

    #[test]
    fn primary_and_secondary_button_contrast_passes() {
        for p in [LIGHT_PALETTE, DARK_PALETTE] {
            for state in [
                ControlState::Default,
                ControlState::Hover,
                ControlState::Active,
                ControlState::Focused,
            ] {
                for variant in [
                    ButtonVariant::Primary,
                    ButtonVariant::Secondary,
                    ButtonVariant::Danger,
                ] {
                    let (bg, _, fg) = button_colors(variant, state, p);
                    let ratio = contrast_ratio(fg, bg);
                    assert!(
                        ratio >= 4.5,
                        "button {variant:?}/{state:?} contrast {ratio:.2} < 4.5"
                    );
                }
            }
        }
    }
}
