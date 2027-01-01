#![allow(dead_code, unused_imports)]
//! Composable GPUI design-system primitives for Soma Desktop.
//!
//! Architectural boundary: modules under `apps/desktop/src/ui/` depend only on
//! `gpui` and `crate::tokens` — never on `node`, `bridge`, `state`,
//! `profiles_spaces`, or `app`.

pub mod avatar;
pub mod badge;
pub mod bot_card;
pub mod button;
pub mod collapsible_group;
pub mod divider;
pub mod empty_offline_state;
pub mod icon_button;
pub mod inspector_shell;
pub mod message_row;
pub mod modal_sheet;
pub mod scroll_pane;
pub mod sidebar_row;
pub mod space_rail;
pub mod split_pane;
pub mod surface;
pub mod task_row;
pub mod text_input;
pub mod theme;
pub mod trace_row;

pub use avatar::{AvatarSize, avatar, initials_for};
pub use badge::{badge, chip, status_dot, tab_chip};
pub use bot_card::{BotCardProps, BotCardStatus, bot_card};
pub use button::{ButtonProps, ButtonSize, ButtonVariant, button, button_colors, toolbar_button};
pub use collapsible_group::{collapsible_group, collapsible_group_header};
pub use divider::{DividerOrientation, divider};
pub use empty_offline_state::{EmptyStateKind, empty_offline_state, empty_state};
pub use icon_button::{IconButtonProps, icon_button};
pub use inspector_shell::inspector_shell;
pub use message_row::{MessageRole, MessageRowProps, message_row};
pub use modal_sheet::modal_sheet;
pub use scroll_pane::{horizontal_scroll_pane, scroll_pane};
pub use sidebar_row::sidebar_row;
pub use space_rail::{space_rail, space_rail_item};
pub use split_pane::split_pane;
pub use surface::{SurfaceTone, card, card_lg, heading, info_card, section_label, surface};
pub use task_row::{TaskPriority, TaskRowProps, task_row};
pub use text_input::{TextInputProps, composer, text_input};
pub use theme::{ControlState, SemanticTone, UiTheme};
pub use trace_row::{TraceRowProps, TraceStatus, span_bar_percents, trace_row};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_layer_smoke_exports_core_types() {
        assert_eq!(ControlState::Default.label(), "Default");
        assert_eq!(ControlState::Disabled.label(), "Disabled");
        assert_eq!(ButtonSize::Compact.min_height(), 28.0);
        assert_eq!(AvatarSize::Medium.diameter(), 32.0);
    }
}
