//! Observability trace waterfall span row primitive.

use gpui::{Div, ParentElement, Styled, div, px};

use crate::ui::badge::badge;
use crate::ui::theme::{
    CONTROL_RADIUS_PT, SPACE_4, SPACE_8, SPACE_12, SemanticTone, TYPE_META_PT, TYPE_MONO_PT,
    ThemePalette, color, scaled_pt,
};

/// Outcome status for a trace span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TraceStatus {
    #[default]
    Ok,
    Slow,
    Error,
}

impl TraceStatus {
    #[must_use]
    pub const fn tone(self) -> SemanticTone {
        match self {
            Self::Ok => SemanticTone::Success,
            Self::Slow => SemanticTone::Warning,
            Self::Error => SemanticTone::Danger,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Slow => "slow",
            Self::Error => "err",
        }
    }
}

/// Typed props for `trace_row`.
#[derive(Debug, Clone, Copy)]
pub struct TraceRowProps<'a> {
    pub name: &'a str,
    pub duration_label: &'a str,
    /// Normalized start offset in `0.0..=1.0`.
    pub start_frac: f32,
    /// Normalized span width in `0.0..=1.0`.
    pub width_frac: f32,
    pub status: TraceStatus,
}

/// Computes clamped `(offset_pct, width_pct)` percentages for the waterfall bar.
#[must_use]
pub fn span_bar_percents(start_frac: f32, width_frac: f32) -> (f32, f32) {
    let start = start_frac.clamp(0.0, 0.96);
    let max_width = (1.0 - start).max(0.04);
    let width = width_frac.clamp(0.04, max_width);
    (start * 100.0, width * 100.0)
}

/// Renders a single span row with label, duration, status badge, and proportional waterfall bar.
pub fn trace_row(props: TraceRowProps<'_>, p: ThemePalette, scale: f32) -> Div {
    let (bar_fg, _, _) = props.status.tone().colors(p);
    let (start_pct, width_pct) = span_bar_percents(props.start_frac, props.width_frac);

    div()
        .w_full()
        .px(px(SPACE_12))
        .py(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(p.panel))
        .border_1()
        .border_color(color(p.border))
        .flex()
        .flex_col()
        .gap(px(SPACE_4))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(SPACE_8))
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(scaled_pt(TYPE_MONO_PT, scale)))
                        .text_color(color(p.text))
                        .child(props.name.to_owned()),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(SPACE_8))
                        .child(
                            div()
                                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                                .text_color(color(p.secondary))
                                .child(props.duration_label.to_owned()),
                        )
                        .child(badge(props.status.label(), props.status.tone(), p, scale)),
                ),
        )
        .child(
            div()
                .w_full()
                .h(px(8.0))
                .rounded_full()
                .bg(color(p.elevated))
                .border_1()
                .border_color(color(p.border))
                .relative()
                .overflow_hidden()
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .left(gpui::relative(start_pct / 100.0))
                        .w(gpui::relative(width_pct / 100.0))
                        .rounded_full()
                        .bg(color(bar_fg)),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::span_bar_percents;

    #[test]
    fn span_bar_clamps_within_bounds() {
        let (s, w) = span_bar_percents(-0.2, 1.5);
        assert_eq!(s, 0.0);
        assert_eq!(w, 100.0);

        let (s2, w2) = span_bar_percents(0.99, 0.5);
        assert!((s2 - 96.0).abs() < 0.01);
        assert!((w2 - 4.0).abs() < 0.01);
    }
}
