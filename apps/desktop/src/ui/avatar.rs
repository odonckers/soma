//! Avatar and monogram primitives with optional semantic presence dot.

use gpui::{IntoElement, ParentElement, Styled, div, px};

use crate::ui::theme::{SemanticTone, TYPE_BODY_PT, TYPE_META_PT, ThemePalette, color, scaled_pt};

/// Preset diameters for `avatar` and `monogram`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AvatarSize {
    Small,
    #[default]
    Medium,
    Large,
}

impl AvatarSize {
    #[must_use]
    pub const fn diameter(self) -> f32 {
        match self {
            Self::Small => 24.0,
            Self::Medium => 32.0,
            Self::Large => 40.0,
        }
    }

    #[must_use]
    pub const fn font_size(self) -> f32 {
        match self {
            Self::Small => TYPE_META_PT,
            Self::Medium => TYPE_META_PT + 1.0,
            Self::Large => TYPE_BODY_PT + 1.0,
        }
    }

    #[must_use]
    pub const fn dot_size(self) -> f32 {
        match self {
            Self::Small => 7.0,
            Self::Medium => 9.0,
            Self::Large => 11.0,
        }
    }
}

/// Extracts up to two uppercase initials from a display name.
#[must_use]
pub fn initials_for(name: &str) -> String {
    let mut chars = name
        .split_whitespace()
        .filter_map(|part| part.chars().next())
        .map(|c| c.to_ascii_uppercase());
    let first = chars.next();
    let second = chars.next();
    match (first, second) {
        (Some(a), Some(b)) => format!("{a}{b}"),
        (Some(a), None) => a.to_string(),
        _ => "?".to_owned(),
    }
}

/// Renders a circular monogram avatar with an optional presence indicator dot.
pub fn avatar(
    name: &str,
    size: AvatarSize,
    tone: SemanticTone,
    presence: Option<SemanticTone>,
    p: ThemePalette,
    scale: f32,
) -> impl IntoElement {
    let (fg, bg, border) = tone.colors(p);
    let d = size.diameter();
    let mut container = div()
        .relative()
        .size(px(d))
        .rounded_full()
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .text_size(px(scaled_pt(size.font_size(), scale)))
        .text_color(color(fg))
        .child(initials_for(name));

    if let Some(dot_tone) = presence {
        let (dot_fg, _, _) = dot_tone.colors(p);
        container = container.child(
            div()
                .absolute()
                .bottom(px(-1.0))
                .right(px(-1.0))
                .size(px(size.dot_size()))
                .rounded_full()
                .bg(color(dot_fg))
                .border_1()
                .border_color(color(p.canvas)),
        );
    }

    container
}

#[cfg(test)]
mod tests {
    use super::initials_for;

    #[test]
    fn initials_extract_expected_letters() {
        assert_eq!(initials_for("Soma Core"), "SC");
        assert_eq!(initials_for("Kit"), "K");
        assert_eq!(initials_for("  "), "?");
        assert_eq!(initials_for("alpha beta gamma"), "AB");
    }
}
