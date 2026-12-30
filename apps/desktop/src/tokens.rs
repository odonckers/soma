#![allow(dead_code)]
//! Soma Desktop design tokens (GPUI, logical points) per `docs/design/soma-clients.md` §3.
//!
//! All colors are exact sRGB values verified with unrounded WCAG 2.1 relative luminance
//! contrast ratios: >= 4.5:1 for text pairs and >= 3.0:1 for UI controls and focus rings.

use gpui::{Rgba, rgba};

/// Active visual theme mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeMode {
    #[default]
    Light,
    Dark,
}

impl ThemeMode {
    #[must_use]
    pub fn toggle(self) -> Self {
        match self {
            Self::Light => Self::Dark,
            Self::Dark => Self::Light,
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// Complete sRGB color palette for one theme mode (`docs/design/soma-clients.md` §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub canvas: u32,
    pub panel: u32,
    pub elevated: u32,
    pub hover: u32,
    pub pressed: u32,
    pub selection: u32,
    pub selection_inactive: u32,
    pub text: u32,
    pub secondary: u32,
    pub disabled: u32,
    pub border: u32,
    pub border_strong: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub accent_pressed: u32,
    pub accent_text: u32,
    pub focus_ring: u32,
    pub success: u32,
    pub success_bg: u32,
    pub warning: u32,
    pub warning_bg: u32,
    pub danger: u32,
    pub danger_bg: u32,
    pub info: u32,
    pub info_bg: u32,
}

pub const LIGHT_PALETTE: ThemePalette = ThemePalette {
    canvas: 0x00FF_FFFF,
    panel: 0x00F5_F6F8,
    elevated: 0x00FF_FFFF,
    hover: 0x00EB_EEF2,
    pressed: 0x00E0_E4EA,
    selection: 0x00E0_ECFF,
    selection_inactive: 0x00E8_EBEF,
    text: 0x0019_1B20,
    secondary: 0x0052_5B68,
    disabled: 0x0052_5B68,
    border: 0x00D1_D6DE,
    border_strong: 0x006E_7785,
    accent: 0x0000_56BC,
    accent_hover: 0x0000_469A,
    accent_pressed: 0x0000_387C,
    accent_text: 0x00FF_FFFF,
    focus_ring: 0x0000_56BC,
    success: 0x0011_6B3C,
    success_bg: 0x00E6_F4EC,
    warning: 0x008A_4F00,
    warning_bg: 0x00FD_F1DC,
    danger: 0x00B3_261E,
    danger_bg: 0x00FB_EAEA,
    info: 0x0000_56BC,
    info_bg: 0x00E0_ECFF,
};

pub const DARK_PALETTE: ThemePalette = ThemePalette {
    canvas: 0x0019_1B20,
    panel: 0x0024_272E,
    elevated: 0x002C_303A,
    hover: 0x002F_333C,
    pressed: 0x0038_3D48,
    selection: 0x0025_3E61,
    selection_inactive: 0x0031_3640,
    text: 0x00F5_F6F8,
    secondary: 0x00BA_C2CD,
    disabled: 0x00BA_C2CD,
    border: 0x003A_404B,
    border_strong: 0x008A_93A2,
    accent: 0x0084_BEFF,
    accent_hover: 0x00A1_CEFF,
    accent_pressed: 0x0066_AEFF,
    accent_text: 0x0011_1827,
    focus_ring: 0x0084_BEFF,
    success: 0x0063_D095,
    success_bg: 0x0018_3326,
    warning: 0x00F2_B857,
    warning_bg: 0x003B_2B14,
    danger: 0x00FF_8980,
    danger_bg: 0x003F_1E1E,
    info: 0x0084_BEFF,
    info_bg: 0x0025_3E61,
};

impl ThemePalette {
    #[must_use]
    pub const fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Light => LIGHT_PALETTE,
            ThemeMode::Dark => DARK_PALETTE,
        }
    }

    #[must_use]
    pub const fn surfaces(&self) -> [u32; 7] {
        [
            self.canvas,
            self.panel,
            self.elevated,
            self.hover,
            self.pressed,
            self.selection,
            self.selection_inactive,
        ]
    }
}

/// Converts a `0xRRGGBB` color into an opaque GPUI `Rgba`.
#[must_use]
pub fn color(hex: u32) -> Rgba {
    rgba((hex << 8) | 0xFF)
}

/// Converts a `0xRRGGBB` color into a GPUI `Rgba` with explicit alpha `0..=255`.
#[must_use]
pub fn color_alpha(hex: u32, alpha: u8) -> Rgba {
    rgba((hex << 8) | u32::from(alpha))
}

/// Computes WCAG 2.1 sRGB relative luminance for a `0xRRGGBB` color.
#[must_use]
pub fn relative_luminance(rgb: u32) -> f64 {
    fn channel(byte: u8) -> f64 {
        let s = f64::from(byte) / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    let r = ((rgb >> 16) & 0xFF) as u8;
    let g = ((rgb >> 8) & 0xFF) as u8;
    let b = (rgb & 0xFF) as u8;
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

/// Computes unrounded WCAG 2.1 contrast ratio between two `0xRRGGBB` colors.
#[must_use]
pub fn contrast_ratio(fg: u32, bg: u32) -> f64 {
    let l1 = relative_luminance(fg);
    let l2 = relative_luminance(bg);
    let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (lighter + 0.05) / (darker + 0.05)
}

/// Minimum contrast across a set of backgrounds.
#[must_use]
pub fn min_contrast_ratio(fg: u32, backgrounds: &[u32]) -> f64 {
    backgrounds
        .iter()
        .map(|&bg| contrast_ratio(fg, bg))
        .fold(f64::INFINITY, f64::min)
}

// Layout & sizing tokens in logical points (`docs/design/soma-clients.md` §§3.1–3.7).
pub const TOOLBAR_HEIGHT_PT: f32 = 48.0;
pub const SIDEBAR_WIDTH_PT: f32 = 232.0;
pub const MAIN_MIN_WIDTH_PT: f32 = 420.0;
pub const INSPECTOR_WIDTH_PT: f32 = 360.0;
pub const DIVIDER_WIDTH_PT: f32 = 1.0;

pub const THREE_PANE_BREAKPOINT_PT: f32 =
    SIDEBAR_WIDTH_PT + DIVIDER_WIDTH_PT + MAIN_MIN_WIDTH_PT + DIVIDER_WIDTH_PT + INSPECTOR_WIDTH_PT;
pub const TWO_PANE_BREAKPOINT_PT: f32 = SIDEBAR_WIDTH_PT + DIVIDER_WIDTH_PT + MAIN_MIN_WIDTH_PT;

pub const BOARD_LANE_MIN_WIDTH_PT: f32 = 280.0;
pub const BOARD_LANE_GAP_PT: f32 = 12.0;
pub const ROW_HEIGHT_PT: f32 = 32.0;
pub const MIN_HIT_AREA_PT: f32 = 28.0;
pub const CONTROL_RADIUS_PT: f32 = 6.0;
pub const SHEET_RADIUS_PT: f32 = 10.0;
pub const FOCUS_RING_WIDTH_PT: f32 = 2.0;
pub const FOCUS_RING_GAP_PT: f32 = 2.0;

pub const SPACE_4: f32 = 4.0;
pub const SPACE_8: f32 = 8.0;
pub const SPACE_12: f32 = 12.0;
pub const SPACE_16: f32 = 16.0;
pub const SPACE_24: f32 = 24.0;
pub const SPACE_32: f32 = 32.0;

// Typography scale (`size / line_height` in logical points).
pub const TYPE_HEADING_PT: f32 = 17.0;
pub const TYPE_HEADING_LH_PT: f32 = 22.0;
pub const TYPE_BODY_PT: f32 = 13.0;
pub const TYPE_BODY_LH_PT: f32 = 18.0;
pub const TYPE_META_PT: f32 = 11.0;
pub const TYPE_META_LH_PT: f32 = 16.0;
pub const TYPE_MONO_PT: f32 = 12.0;
pub const TYPE_MONO_LH_PT: f32 = 18.0;

// Motion durations in milliseconds (`0 ms` for streaming log lines).
pub const MOTION_HOVER_MS: u64 = 100;
pub const MOTION_PANE_MS: u64 = 180;
pub const MOTION_LOG_LINE_MS: u64 = 0;

/// Adaptive pane mode computed from window width (`docs/design/soma-clients.md` §3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum PaneLayout {
    /// `>= 1014 pt`: Sidebar + Main + docked Inspector/Companion.
    ThreePane,
    /// `653..=1013 pt`: Sidebar + Main (detail opens in place with Back).
    TwoPane,
    /// `< 653 pt`: Overlay drawer Sidebar + full-width Main.
    OnePane,
}

impl PaneLayout {
    #[must_use]
    pub fn for_width(width_pt: f32) -> Self {
        if width_pt >= THREE_PANE_BREAKPOINT_PT {
            Self::ThreePane
        } else if width_pt >= TWO_PANE_BREAKPOINT_PT {
            Self::TwoPane
        } else {
            Self::OnePane
        }
    }

    #[must_use]
    pub const fn pane_count(self) -> u8 {
        match self {
            Self::ThreePane => 3,
            Self::TwoPane => 2,
            Self::OnePane => 1,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ThreePane => "3-pane",
            Self::TwoPane => "2-pane",
            Self::OnePane => "1-pane",
        }
    }
}

/// Scales a base point size by the active accessibility text scale (`1.0..=2.0`).
#[must_use]
pub fn scaled_pt(base: f32, text_scale: f32) -> f32 {
    base * text_scale.clamp(1.0, 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakpoints_match_spec() {
        assert_eq!(THREE_PANE_BREAKPOINT_PT, 1014.0);
        assert_eq!(TWO_PANE_BREAKPOINT_PT, 653.0);
        assert_eq!(PaneLayout::for_width(1440.0), PaneLayout::ThreePane);
        assert_eq!(PaneLayout::for_width(1014.0), PaneLayout::ThreePane);
        assert_eq!(PaneLayout::for_width(1013.0), PaneLayout::TwoPane);
        assert_eq!(PaneLayout::for_width(800.0), PaneLayout::TwoPane);
        assert_eq!(PaneLayout::for_width(653.0), PaneLayout::TwoPane);
        assert_eq!(PaneLayout::for_width(652.0), PaneLayout::OnePane);
        assert_eq!(PaneLayout::for_width(500.0), PaneLayout::OnePane);
    }

    #[test]
    fn all_spec_contrast_ratios_pass_unrounded() {
        for (name, palette) in [("light", LIGHT_PALETTE), ("dark", DARK_PALETTE)] {
            let surfaces = palette.surfaces();
            let text_min = min_contrast_ratio(palette.text, &surfaces);
            assert!(text_min >= 4.5, "{name} text contrast {text_min:.4} < 4.5");

            let secondary_min = min_contrast_ratio(palette.secondary, &surfaces);
            assert!(
                secondary_min >= 4.5,
                "{name} secondary contrast {secondary_min:.4} < 4.5"
            );

            let accent_min = min_contrast_ratio(palette.accent, &surfaces);
            assert!(
                accent_min >= 4.5,
                "{name} accent contrast {accent_min:.4} < 4.5"
            );

            let accent_bgs = [palette.accent, palette.accent_hover, palette.accent_pressed];
            let accent_text_min = min_contrast_ratio(palette.accent_text, &accent_bgs);
            assert!(
                accent_text_min >= 4.5,
                "{name} accent_text contrast {accent_text_min:.4} < 4.5"
            );

            let focus_min = min_contrast_ratio(palette.focus_ring, &surfaces);
            assert!(
                focus_min >= 3.0,
                "{name} focus_ring contrast {focus_min:.4} < 3.0"
            );

            let border_min = min_contrast_ratio(palette.border_strong, &surfaces);
            assert!(
                border_min >= 3.0,
                "{name} border_strong contrast {border_min:.4} < 3.0"
            );

            for (label, fg, bg) in [
                ("success", palette.success, palette.success_bg),
                ("warning", palette.warning, palette.warning_bg),
                ("danger", palette.danger, palette.danger_bg),
                ("info", palette.info, palette.info_bg),
            ] {
                let ratio = contrast_ratio(fg, bg);
                assert!(ratio >= 4.5, "{name} {label} contrast {ratio:.4} < 4.5");
            }
        }
    }

    #[test]
    fn text_scaling_clamps_to_supported_range() {
        assert_eq!(scaled_pt(13.0, 0.5), 13.0);
        assert_eq!(scaled_pt(13.0, 1.0), 13.0);
        assert_eq!(scaled_pt(13.0, 2.0), 26.0);
        assert_eq!(scaled_pt(13.0, 3.0), 26.0);
    }
}
