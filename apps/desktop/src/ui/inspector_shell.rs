//! Right-hand docked inspector shell primitive.

use gpui::{Div, IntoElement, ParentElement, Styled, div, px};

use crate::ui::divider::{DividerOrientation, divider};
use crate::ui::theme::{
    SPACE_8, SPACE_12, TYPE_BODY_PT, TYPE_META_PT, ThemePalette, color, scaled_pt,
};

/// Renders a docked inspector shell with header, optional subtitle/close action, and body slot.
pub fn inspector_shell<A: IntoElement, B: IntoElement>(
    title: &str,
    subtitle: Option<&str>,
    action: A,
    body: B,
    width_pt: Option<f32>,
    p: ThemePalette,
    scale: f32,
) -> Div {
    let mut shell = div()
        .flex_shrink_0()
        .min_w_0()
        .bg(color(p.panel))
        .border_l_1()
        .border_color(color(p.border))
        .flex()
        .flex_col();
    if let Some(w) = width_pt {
        shell = shell.w(px(w));
    } else {
        shell = shell.w_full();
    }

    let mut titles = div().flex().flex_col().min_w_0().child(
        div()
            .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
            .text_color(color(p.text))
            .child(title.to_owned()),
    );
    if let Some(sub) = subtitle {
        titles = titles.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(sub.to_owned()),
        );
    }

    shell
        .child(
            div()
                .px(px(SPACE_12))
                .py(px(SPACE_8))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(SPACE_8))
                .child(titles)
                .child(action),
        )
        .child(divider(DividerOrientation::Horizontal, false, p))
        .child(div().p(px(SPACE_12)).flex_1().min_h_0().child(body))
}
