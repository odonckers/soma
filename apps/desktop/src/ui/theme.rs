//! Theme, visual-state, and shared token helpers for `soma-desktop` UI primitives.

#[cfg(test)]
pub use crate::tokens::contrast_ratio;
pub use crate::tokens::{
    CONTROL_RADIUS_PT, DARK_PALETTE, DIVIDER_WIDTH_PT, FOCUS_RING_GAP_PT, FOCUS_RING_WIDTH_PT,
    LIGHT_PALETTE, MIN_HIT_AREA_PT, PaneLayout, ROW_HEIGHT_PT, SHEET_RADIUS_PT, SPACE_4, SPACE_8,
    SPACE_12, SPACE_16, TYPE_BODY_PT, TYPE_HEADING_PT, TYPE_META_PT, TYPE_MONO_PT, ThemeMode,
    ThemePalette, color, color_alpha, scaled_pt,
};

/// Explicit visual interaction state for stateful primitives and gallery previews.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlState {
    #[default]
    Default,
    Hover,
    Active,
    Focused,
    Disabled,
}

impl ControlState {
    #[must_use]
    pub const fn is_disabled(self) -> bool {
        matches!(self, Self::Disabled)
    }

    #[must_use]
    pub const fn is_focused(self) -> bool {
        matches!(self, Self::Focused)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Hover => "Hover",
            Self::Active => "Active",
            Self::Focused => "Focused",
            Self::Disabled => "Disabled",
        }
    }
}

/// Semantic accent tone used across badges, chips, status dots, and alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SemanticTone {
    #[default]
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
    Info,
}

impl SemanticTone {
    /// Returns `(foreground_hex, background_hex, border_hex)` from the active palette.
    #[must_use]
    pub const fn colors(self, p: ThemePalette) -> (u32, u32, u32) {
        match self {
            Self::Neutral => (p.text, p.panel, p.border),
            Self::Accent => (p.accent, p.selection, p.accent),
            Self::Success => (p.success, p.success_bg, p.success),
            Self::Warning => (p.warning, p.warning_bg, p.warning),
            Self::Danger => (p.danger, p.danger_bg, p.danger),
            Self::Info => (p.info, p.info_bg, p.info),
        }
    }
}

/// Bundles active palette and accessibility text scale for passing into primitives.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct UiTheme {
    pub mode: ThemeMode,
    pub palette: ThemePalette,
    pub scale: f32,
}

impl UiTheme {
    #[must_use]
    pub const fn new(mode: ThemeMode, scale: f32) -> Self {
        Self {
            mode,
            palette: ThemePalette::for_mode(mode),
            scale,
        }
    }

    #[must_use]
    pub fn from_palette(palette: ThemePalette, scale: f32) -> Self {
        let mode = if palette == DARK_PALETTE {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        };
        Self {
            mode,
            palette,
            scale,
        }
    }

    #[must_use]
    pub fn pt(&self, base: f32) -> f32 {
        scaled_pt(base, self.scale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_theme_tracks_palette_and_scaling() {
        let light = UiTheme::new(ThemeMode::Light, 1.0);
        assert_eq!(light.palette, LIGHT_PALETTE);
        assert_eq!(light.pt(TYPE_BODY_PT), TYPE_BODY_PT);

        let dark = UiTheme::from_palette(DARK_PALETTE, 1.5);
        assert_eq!(dark.mode, ThemeMode::Dark);
        assert_eq!(dark.pt(TYPE_BODY_PT), TYPE_BODY_PT * 1.5);
    }

    #[test]
    fn semantic_tones_meet_text_contrast() {
        for palette in [LIGHT_PALETTE, DARK_PALETTE] {
            for tone in [
                SemanticTone::Neutral,
                SemanticTone::Accent,
                SemanticTone::Success,
                SemanticTone::Warning,
                SemanticTone::Danger,
                SemanticTone::Info,
            ] {
                let (fg, bg, _) = tone.colors(palette);
                assert!(
                    contrast_ratio(fg, bg) >= 4.5,
                    "tone {tone:?} contrast too low: {}",
                    contrast_ratio(fg, bg)
                );
            }
        }
    }
}
