//! Task/issue list row primitive.

use gpui::{
    Div, InteractiveElement, ParentElement, SharedString, Stateful, StatefulInteractiveElement,
    Styled, div, px,
};

use crate::ui::badge::badge;
use crate::ui::theme::{
    CONTROL_RADIUS_PT, ROW_HEIGHT_PT, SPACE_4, SPACE_8, SPACE_12, SemanticTone, TYPE_BODY_PT,
    TYPE_META_PT, TYPE_MONO_PT, ThemePalette, color, scaled_pt,
};

/// Typed priority level for `task_row`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TaskPriority {
    Low,
    #[default]
    Medium,
    High,
    Urgent,
}

impl TaskPriority {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Med",
            Self::High => "High",
            Self::Urgent => "Urgent",
        }
    }

    #[must_use]
    pub const fn tone(self) -> SemanticTone {
        match self {
            Self::Low => SemanticTone::Neutral,
            Self::Medium => SemanticTone::Info,
            Self::High => SemanticTone::Warning,
            Self::Urgent => SemanticTone::Danger,
        }
    }
}

/// Typed props for `task_row`.
#[derive(Debug, Clone)]
pub struct TaskRowProps<'a> {
    pub id: SharedString,
    pub key: &'a str,
    pub title: &'a str,
    pub status_label: &'a str,
    pub status_tone: SemanticTone,
    pub priority: TaskPriority,
    pub assignee: Option<&'a str>,
    pub selected: bool,
}

/// Renders a compact issue/task row with key, title, status badge, priority badge, and assignee.
pub fn task_row(props: TaskRowProps<'_>, p: ThemePalette, scale: f32) -> Stateful<Div> {
    let bg = if props.selected {
        p.selection
    } else {
        p.elevated
    };
    let border = if props.selected { p.accent } else { p.border };

    let mut trailing = div()
        .flex()
        .items_center()
        .gap(px(SPACE_8))
        .flex_shrink_0()
        .child(badge(
            props.status_label.to_owned(),
            props.status_tone,
            p,
            scale,
        ))
        .child(badge(
            props.priority.label(),
            props.priority.tone(),
            p,
            scale,
        ));
    if let Some(assignee) = props.assignee {
        trailing = trailing.child(
            div()
                .text_size(px(scaled_pt(TYPE_META_PT, scale)))
                .text_color(color(p.secondary))
                .child(assignee.to_owned()),
        );
    }

    div()
        .id(props.id)
        .w_full()
        .min_h(px(ROW_HEIGHT_PT + 8.0))
        .px(px(SPACE_12))
        .py(px(SPACE_8))
        .rounded(px(CONTROL_RADIUS_PT))
        .bg(color(bg))
        .border_1()
        .border_color(color(border))
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(px(SPACE_8))
        .cursor_pointer()
        .hover(move |style| style.bg(color(if props.selected { p.selection } else { p.hover })))
        .active(move |style| style.bg(color(p.pressed)))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(SPACE_8))
                .min_w_0()
                .flex_1()
                .child(
                    div()
                        .flex_shrink_0()
                        .px(px(SPACE_4))
                        .text_size(px(scaled_pt(TYPE_MONO_PT, scale)))
                        .text_color(color(p.secondary))
                        .child(props.key.to_owned()),
                )
                .child(
                    div()
                        .min_w_0()
                        .text_size(px(scaled_pt(TYPE_BODY_PT, scale)))
                        .text_color(color(p.text))
                        .child(props.title.to_owned()),
                ),
        )
        .child(trailing)
}
