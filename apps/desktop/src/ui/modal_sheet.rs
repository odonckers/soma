#![allow(clippy::too_many_arguments)]
//! Modal sheet overlay primitive with backdrop scrim, header, body, and footer slots.

use gpui::{
    Div, InteractiveElement, IntoElement, ParentElement, SharedString, Stateful, Styled, div, px,
};

use crate::ui::divider::{DividerOrientation, divider};
use crate::ui::theme::{
    SHEET_RADIUS_PT, SPACE_8, SPACE_12, SPACE_16, TYPE_HEADING_PT, TYPE_META_PT, ThemePalette,
    color, color_alpha, scaled_pt,
};

/// Renders a centered modal sheet over a translucent scrim.
pub fn modal_sheet<H: IntoElement, B: IntoElement, F: IntoElement>(
    id: impl Into<SharedString>,
    title: &str,
    subtitle: Option<&str>,
    max_width_pt: f32,
    header_action: H,
    body: B,
    footer: F,
    p: ThemePalette,
    scale: f32,
) -> Stateful<Div> {
    let mut header_text = div().flex().flex_col().gap(px(2.0)).min_w_0().child(
        div()
            .text_size(px(scaled_pt(TYPE_HEADING_PT, scale)))
            .text_color(color(p.text))
            .child(title.to_owned()),
    );
    if let Some(sub) = subtitle {
        header_text = header_text.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(sub.to_owned()),
        );
    }

    let card = div()
        .w_full()
        .max_w(px(max_width_pt))
        .rounded(px(SHEET_RADIUS_PT))
        .bg(color(p.elevated))
        .border_1()
        .border_color(color(p.border_strong))
        .flex()
        .flex_col()
        .child(
            div()
                .p(px(SPACE_16))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(SPACE_8))
                .child(header_text)
                .child(header_action),
        )
        .child(divider(DividerOrientation::Horizontal, false, p))
        .child(
            div()
                .p(px(SPACE_16))
                .flex()
                .flex_col()
                .gap(px(SPACE_12))
                .child(body),
        )
        .child(divider(DividerOrientation::Horizontal, false, p))
        .child(
            div()
                .px(px(SPACE_16))
                .py(px(SPACE_12))
                .flex()
                .items_center()
                .justify_end()
                .gap(px(SPACE_8))
                .child(footer),
        );

    div()
        .id(id.into())
        .occlude()
        .absolute()
        .top_0()
        .right_0()
        .bottom_0()
        .left_0()
        .p(px(SPACE_16))
        .bg(color_alpha(0x0000_0000, 0x66))
        .flex()
        .items_center()
        .justify_center()
        .child(card)
}
