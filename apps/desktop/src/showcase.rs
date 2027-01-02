#![allow(clippy::too_many_lines)]
//! Standalone interactive Component Gallery (`soma-desktop --showcase`).
//!
//! Renders every primitive in `crate::ui` using in-memory state only — no `somad`,
//! bridge, socket, or state-directory access occurs.

use gpui::{
    App, AppContext, Context, FocusHandle, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::tokens::{
    DIVIDER_WIDTH_PT, PaneLayout, SPACE_4, SPACE_8, SPACE_12, SPACE_16, SPACE_24,
    TOOLBAR_HEIGHT_PT, TYPE_BODY_PT, TYPE_HEADING_PT, TYPE_META_PT, ThemeMode, ThemePalette, color,
    scaled_pt,
};
use crate::ui::{
    AvatarSize, BotCardProps, BotCardStatus, ButtonProps, ButtonSize, ButtonVariant, ControlState,
    DividerOrientation, EmptyStateKind, IconButtonProps, MessageRole, MessageRowProps,
    SemanticTone, SurfaceTone, TaskPriority, TaskRowProps, TextInputProps, TraceRowProps,
    TraceStatus, avatar, badge, bot_card, button, card, card_lg, chip, collapsible_group,
    collapsible_group_header, composer, divider, empty_offline_state, heading, icon_button,
    info_card, inspector_shell, message_row, modal_sheet, scroll_pane, section_label, sidebar_row,
    space_rail, space_rail_item, split_pane, status_dot, task_row, text_input, trace_row,
};

const MIN_SHOWCASE_WIDTH_PT: f32 = 360.0;
const SHOWCASE_HEIGHT_PT: f32 = 900.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    None,
    Search,
    Composer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GallerySection {
    All,
    Foundation,
    Controls,
    Layout,
    Domain,
}

impl GallerySection {
    const ALL: [Self; 5] = [
        Self::All,
        Self::Foundation,
        Self::Controls,
        Self::Layout,
        Self::Domain,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Foundation => "Foundation",
            Self::Controls => "Controls",
            Self::Layout => "Chrome & Layout",
            Self::Domain => "Domain Rows",
        }
    }

    const fn shows(self, section: Self) -> bool {
        matches!(self, Self::All) || self as u8 == section as u8
    }
}

/// Interactive in-memory state backing the Component Gallery view.
pub struct ShowcaseApp {
    pub theme: ThemeMode,
    pub scale: f32,
    pub window_width_pt: f32,
    section: GallerySection,
    click_count: usize,
    active_chip: usize,
    selected_sidebar_row: usize,
    selected_space: usize,
    group_expanded: bool,
    selected_bot: usize,
    selected_task: usize,
    sheet_open: bool,
    active_field: ActiveField,
    search_draft: String,
    composer_draft: String,
    submitted_messages: Vec<String>,
    root_focus: Option<FocusHandle>,
    sheet_focus: Option<FocusHandle>,
    sheet_trigger_focus: Option<FocusHandle>,
    search_focus: Option<FocusHandle>,
    composer_focus: Option<FocusHandle>,
    scroll_handle: gpui::ScrollHandle,
    search_bounds: std::rc::Rc<std::cell::Cell<Option<gpui::Bounds<gpui::Pixels>>>>,
    composer_bounds: std::rc::Rc<std::cell::Cell<Option<gpui::Bounds<gpui::Pixels>>>>,
    pending_reveal: std::rc::Rc<std::cell::Cell<Option<ActiveField>>>,
    last_viewport_size: Option<gpui::Size<gpui::Pixels>>,
}

impl ShowcaseApp {
    #[must_use]
    pub fn new(theme: ThemeMode, initial_width_pt: f32) -> Self {
        Self {
            theme,
            scale: 1.0,
            window_width_pt: initial_width_pt.max(MIN_SHOWCASE_WIDTH_PT),
            section: GallerySection::All,
            click_count: 0,
            active_chip: 0,
            selected_sidebar_row: 0,
            selected_space: 0,
            group_expanded: true,
            selected_bot: 0,
            selected_task: 1,
            sheet_open: false,
            active_field: ActiveField::None,
            search_draft: "soma ui".to_owned(),
            composer_draft: String::new(),
            submitted_messages: vec!["Verify Light and Dark tokens across breakpoints.".to_owned()],
            root_focus: None,
            sheet_focus: None,
            sheet_trigger_focus: None,
            search_focus: None,
            composer_focus: None,
            scroll_handle: gpui::ScrollHandle::new(),
            search_bounds: std::rc::Rc::new(std::cell::Cell::new(None)),
            composer_bounds: std::rc::Rc::new(std::cell::Cell::new(None)),
            pending_reveal: std::rc::Rc::new(std::cell::Cell::new(None)),
            last_viewport_size: None,
        }
    }

    fn focused_field(&self, window: &Window) -> ActiveField {
        if self
            .search_focus
            .as_ref()
            .is_some_and(|h| h.is_focused(window))
        {
            ActiveField::Search
        } else if self
            .composer_focus
            .as_ref()
            .is_some_and(|h| h.is_focused(window))
        {
            ActiveField::Composer
        } else {
            ActiveField::None
        }
    }

    fn set_active_field(&mut self, field: ActiveField, window: &mut Window) {
        self.active_field = field;
        let handle = match field {
            ActiveField::Search => self.search_focus.as_ref(),
            ActiveField::Composer => self.composer_focus.as_ref(),
            ActiveField::None => self.root_focus.as_ref(),
        };
        if let Some(handle) = handle {
            handle.focus(window);
        }
    }

    fn open_sheet(&mut self, window: &mut Window) {
        self.sheet_open = true;
        self.active_field = ActiveField::None;
        if let Some(handle) = &self.sheet_focus {
            handle.focus(window);
        }
    }

    fn dismiss_sheet(&mut self, window: &mut Window) {
        self.sheet_open = false;
        if let Some(handle) = &self.sheet_trigger_focus {
            handle.focus(window);
        }
    }

    fn palette(&self) -> ThemePalette {
        ThemePalette::for_mode(self.theme)
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        if self.sheet_open {
            if key == "escape" {
                self.dismiss_sheet(window);
                cx.stop_propagation();
                cx.notify();
            }
            return;
        }

        if !self.section.shows(GallerySection::Controls) {
            if self.active_field != ActiveField::None {
                self.set_active_field(ActiveField::None, window);
            }
            return;
        }

        let focused = self.focused_field(window);
        self.active_field = focused;

        if key == "tab" {
            let next = match (focused, event.keystroke.modifiers.shift) {
                (ActiveField::None, false) | (ActiveField::Composer, true) => ActiveField::Search,
                (ActiveField::Search, false) | (ActiveField::None, true) => ActiveField::Composer,
                (ActiveField::Composer, false) | (ActiveField::Search, true) => ActiveField::None,
            };
            if next == ActiveField::None {
                self.pending_reveal.set(None);
            } else {
                if self.section == GallerySection::All {
                    self.section = GallerySection::Controls;
                    self.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
                }
                self.pending_reveal.set(Some(next));
            }
            self.set_active_field(next, window);
            cx.stop_propagation();
            cx.notify();
            return;
        }

        if focused == ActiveField::None {
            return;
        }

        let target = match focused {
            ActiveField::Search => &mut self.search_draft,
            ActiveField::Composer => &mut self.composer_draft,
            ActiveField::None => return,
        };

        match key {
            "escape" => {
                self.set_active_field(ActiveField::None, window);
                cx.stop_propagation();
                cx.notify();
            }
            "backspace" => {
                target.pop();
                cx.stop_propagation();
                cx.notify();
            }
            "enter" => {
                if self.active_field == ActiveField::Composer {
                    let trimmed = target.trim().to_owned();
                    if !trimmed.is_empty() {
                        self.submitted_messages.push(trimmed);
                        target.clear();
                    }
                    cx.stop_propagation();
                    cx.notify();
                }
            }
            "space" => {
                target.push(' ');
                cx.stop_propagation();
                cx.notify();
            }
            _ => {
                if let Some(ch) = &event.keystroke.key_char
                    && !event.keystroke.modifiers.control
                    && !event.keystroke.modifiers.platform
                    && !ch.chars().any(char::is_control)
                {
                    target.push_str(ch);
                    cx.stop_propagation();
                    cx.notify();
                }
            }
        }
    }

    fn render_header(
        &self,
        layout: PaneLayout,
        p: ThemePalette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let s = self.scale;
        let width_label = format!("{:.0} pt · {}", self.window_width_pt, layout.label());
        div()
            .w_full()
            .min_h(px(TOOLBAR_HEIGHT_PT))
            .pl(px(76.0))
            .pr(px(SPACE_16))
            .py(px(SPACE_8))
            .bg(color(p.panel))
            .border_b(px(DIVIDER_WIDTH_PT))
            .border_color(color(p.border))
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(SPACE_8))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(SPACE_8))
                    .child(
                        div()
                            .debug_selector(|| "showcase-title".into())
                            .text_size(px(scaled_pt(TYPE_HEADING_PT, s)))
                            .text_color(color(p.text))
                            .child("Soma Desktop · Component Gallery"),
                    )
                    .child(badge(self.theme.label(), SemanticTone::Accent, p, s))
                    .child(badge(width_label, SemanticTone::Neutral, p, s)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(SPACE_8))
                    .child(
                        button(
                            ButtonProps::new(
                                "showcase-toggle-theme",
                                format!("Theme: {}", self.theme.label()),
                            )
                            .size(ButtonSize::Compact)
                            .variant(ButtonVariant::Secondary),
                            p,
                            s,
                        )
                        .debug_selector(|| "showcase-theme-btn".into())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.theme = this.theme.toggle();
                            cx.notify();
                        })),
                    )
                    .child(
                        button(
                            ButtonProps::new(
                                "showcase-toggle-scale",
                                format!("Scale: {:.2}×", self.scale),
                            )
                            .size(ButtonSize::Compact)
                            .variant(ButtonVariant::Secondary),
                            p,
                            s,
                        )
                        .debug_selector(|| "showcase-scale-btn".into())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.scale = if (this.scale - 1.0).abs() < 0.01 {
                                1.25
                            } else if (this.scale - 1.25).abs() < 0.01 {
                                1.5
                            } else {
                                1.0
                            };
                            cx.notify();
                        })),
                    )
                    .child({
                        let trigger_focused = self
                            .sheet_trigger_focus
                            .as_ref()
                            .is_some_and(|h| h.is_focused(window));
                        let mut trigger = button(
                            ButtonProps::new("showcase-open-sheet", "Open Modal Sheet")
                                .size(ButtonSize::Compact)
                                .variant(ButtonVariant::Primary)
                                .state(if trigger_focused {
                                    ControlState::Focused
                                } else {
                                    ControlState::Default
                                }),
                            p,
                            s,
                        );
                        if let Some(handle) = &self.sheet_trigger_focus {
                            trigger = trigger.track_focus(handle);
                        }
                        trigger
                            .debug_selector(|| "showcase-open-sheet-btn".into())
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.open_sheet(window);
                                cx.notify();
                            }))
                    }),
            )
    }

    fn render_section_tabs(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let mut row = div()
            .w_full()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(SPACE_8));
        for sec in GallerySection::ALL {
            let active = self.section == sec;
            row = row.child(
                chip(
                    SharedString::from(format!("showcase-sec-{}", sec.label())),
                    sec.label(),
                    active,
                    false,
                    p,
                    self.scale,
                )
                .debug_selector(move || format!("showcase-sec-{}", sec.label()))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.section = sec;
                    this.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
                    this.pending_reveal.set(None);
                    this.set_active_field(ActiveField::None, window);
                    cx.notify();
                })),
            );
        }
        row
    }

    fn render_foundation(&self, p: ThemePalette) -> impl IntoElement {
        let s = self.scale;
        let palette_swatches = [
            ("Canvas", p.canvas),
            ("Panel", p.panel),
            ("Elevated", p.elevated),
            ("Selection", p.selection),
            ("Accent", p.accent),
            ("Success", p.success),
            ("Warning", p.warning),
            ("Danger", p.danger),
        ];

        let mut swatches = div().w_full().flex().flex_wrap().gap(px(SPACE_8));
        for (name, hex) in palette_swatches {
            swatches = swatches.child(
                div()
                    .w(px(110.0))
                    .p(px(SPACE_8))
                    .rounded(px(6.0))
                    .bg(color(p.elevated))
                    .border_1()
                    .border_color(color(p.border))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_4))
                    .child(
                        div()
                            .w_full()
                            .h(px(24.0))
                            .rounded(px(4.0))
                            .bg(color(hex))
                            .border_1()
                            .border_color(color(p.border)),
                    )
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_META_PT, s)))
                            .text_color(color(p.text))
                            .child(name),
                    )
                    .child(
                        div()
                            .text_size(px(scaled_pt(TYPE_META_PT, s)))
                            .text_color(color(p.secondary))
                            .child(format!("#{hex:06X}")),
                    ),
            );
        }

        card_lg(SurfaceTone::Canvas, p)
            .child(heading("Foundation", p, s))
            .child(section_label("Theme palette tokens", p, s))
            .child(swatches)
            .child(divider(DividerOrientation::Horizontal, false, p))
            .child(section_label("Surfaces & cards", p, s))
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .gap(px(SPACE_12))
                    .child(info_card(
                        "Panel Card",
                        "Standard surface with hairline border.",
                        p,
                        s,
                    ))
                    .child(
                        card(SurfaceTone::Elevated, p)
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_META_PT, s)))
                                    .text_color(color(p.secondary))
                                    .child("Elevated Card"),
                            )
                            .child(
                                div()
                                    .text_size(px(scaled_pt(TYPE_BODY_PT, s)))
                                    .text_color(color(p.text))
                                    .child(
                                        "Grouped content container using SurfaceTone::Elevated.",
                                    ),
                            ),
                    ),
            )
    }

    fn render_controls(
        &self,
        focused: ActiveField,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let s = self.scale;
        let states = [
            ControlState::Default,
            ControlState::Hover,
            ControlState::Active,
            ControlState::Focused,
            ControlState::Disabled,
        ];

        let mut button_rows = div().flex().flex_col().gap(px(SPACE_8));
        for variant in [
            ButtonVariant::Primary,
            ButtonVariant::Secondary,
            ButtonVariant::Ghost,
            ButtonVariant::Danger,
        ] {
            let mut row = div().flex().flex_wrap().items_center().gap(px(SPACE_8));
            for state in states {
                let id = format!("btn-{variant:?}-{state:?}");
                let btn = button(
                    ButtonProps::new(id, state.label())
                        .variant(variant)
                        .size(ButtonSize::Compact)
                        .state(state),
                    p,
                    s,
                );
                let btn = if state.is_disabled() {
                    btn
                } else {
                    btn.on_click(cx.listener(|this, _, _, cx| {
                        this.click_count += 1;
                        cx.notify();
                    }))
                };
                row = row.child(btn);
            }
            button_rows = button_rows.child(row);
        }

        let mut icon_row = div().flex().flex_wrap().items_center().gap(px(SPACE_8));
        for (i, (glyph, state)) in [
            ("+", ControlState::Default),
            ("⌕", ControlState::Hover),
            ("✓", ControlState::Active),
            ("⚙", ControlState::Focused),
            ("×", ControlState::Disabled),
        ]
        .into_iter()
        .enumerate()
        {
            let ib = icon_button(
                IconButtonProps::new(format!("icon-btn-{i}"), glyph)
                    .variant(ButtonVariant::Secondary)
                    .state(state),
                p,
                s,
            );
            let ib = if state.is_disabled() {
                ib
            } else {
                ib.on_click(cx.listener(|this, _, _, cx| {
                    this.click_count += 1;
                    cx.notify();
                }))
            };
            icon_row = icon_row.child(ib);
        }

        let mut chip_row = div().flex().flex_wrap().items_center().gap(px(SPACE_8));
        for (idx, label) in ["All", "Assigned", "In Review", "Blocked"]
            .into_iter()
            .enumerate()
        {
            chip_row = chip_row.child(
                chip(
                    format!("gallery-chip-{idx}"),
                    label,
                    self.active_chip == idx,
                    false,
                    p,
                    s,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.active_chip = idx;
                    cx.notify();
                })),
            );
        }
        chip_row = chip_row.child(chip("gallery-chip-disabled", "Disabled", false, true, p, s));

        let badge_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(SPACE_8))
            .child(badge("Neutral", SemanticTone::Neutral, p, s))
            .child(badge("Accent", SemanticTone::Accent, p, s))
            .child(badge("Success", SemanticTone::Success, p, s))
            .child(badge("Warning", SemanticTone::Warning, p, s))
            .child(badge("Danger", SemanticTone::Danger, p, s))
            .child(badge("Info", SemanticTone::Info, p, s))
            .child(status_dot(SemanticTone::Success, 8.0, p))
            .child(status_dot(SemanticTone::Warning, 8.0, p))
            .child(status_dot(SemanticTone::Danger, 8.0, p));

        let avatar_row = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(SPACE_12))
            .child(avatar(
                "Owen Donckers",
                AvatarSize::Small,
                SemanticTone::Accent,
                Some(SemanticTone::Success),
                p,
                s,
            ))
            .child(avatar(
                "Kit",
                AvatarSize::Medium,
                SemanticTone::Info,
                Some(SemanticTone::Success),
                p,
                s,
            ))
            .child(avatar(
                "Soma Core",
                AvatarSize::Large,
                SemanticTone::Success,
                Some(SemanticTone::Warning),
                p,
                s,
            ))
            .child(avatar(
                "Vex",
                AvatarSize::Medium,
                SemanticTone::Danger,
                None,
                p,
                s,
            ));

        let search_state = if focused == ActiveField::Search {
            ControlState::Focused
        } else {
            ControlState::Default
        };
        let composer_state = if focused == ActiveField::Composer {
            ControlState::Focused
        } else {
            ControlState::Default
        };

        card_lg(SurfaceTone::Canvas, p)
            .child(heading("Controls", p, s))
            .child(section_label(
                &format!(
                    "Buttons across states · enabled clicks: {}",
                    self.click_count
                ),
                p,
                s,
            ))
            .child(button_rows)
            .child(section_label(
                "Icon buttons (28 pt minimum hit target)",
                p,
                s,
            ))
            .child(icon_row)
            .child(section_label(
                "Badges, status dots & interactive chips",
                p,
                s,
            ))
            .child(badge_row)
            .child(chip_row)
            .child(section_label("Avatars & monograms", p, s))
            .child(avatar_row)
            .child(section_label(
                "Text input & composer (click to focus and type)",
                p,
                s,
            ))
            .child({
                let mut input = text_input(
                    TextInputProps::new(
                        "gallery-search-input",
                        &self.search_draft,
                        "Search primitives...",
                    )
                    .state(search_state),
                    p,
                    s,
                );
                if let Some(handle) = &self.search_focus {
                    input = input.track_focus(handle);
                }
                input
                    .debug_selector(|| "showcase-search-input".into())
                    .relative()
                    .child({
                        let cell = std::rc::Rc::clone(&self.search_bounds);
                        let scroll = self.scroll_handle.clone();
                        let pending = std::rc::Rc::clone(&self.pending_reveal);
                        let entity_id = cx.entity_id();
                        gpui::canvas(
                            move |bounds, window, cx| {
                                cell.set(Some(bounds));
                                if pending.get() == Some(ActiveField::Search) {
                                    reveal_in_scroll(
                                        bounds, &scroll, &pending, window, cx, entity_id,
                                    );
                                }
                            },
                            |_, (), _, _| {},
                        )
                        .absolute()
                        .top_0()
                        .right_0()
                        .bottom_0()
                        .left_0()
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.set_active_field(ActiveField::Search, window);
                        cx.notify();
                    }))
            })
            .child(text_input(
                TextInputProps::new("gallery-disabled-input", "Read-only value", "Disabled")
                    .state(ControlState::Disabled),
                p,
                s,
            ))
            .child({
                let mut comp = composer(
                    "gallery-composer",
                    &self.composer_draft,
                    "Write a message and press Enter or click Send...",
                    "Enter to append · Esc to blur",
                    composer_state,
                    button(
                        ButtonProps::new("gallery-composer-send", "Send")
                            .variant(ButtonVariant::Primary)
                            .size(ButtonSize::Compact),
                        p,
                        s,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let trimmed = this.composer_draft.trim().to_owned();
                        if !trimmed.is_empty() {
                            this.submitted_messages.push(trimmed);
                            this.composer_draft.clear();
                        }
                        cx.notify();
                    })),
                    p,
                    s,
                );
                if let Some(handle) = &self.composer_focus {
                    comp = comp.track_focus(handle);
                }
                comp.debug_selector(|| "showcase-composer".into())
                    .relative()
                    .child({
                        let cell = std::rc::Rc::clone(&self.composer_bounds);
                        let scroll = self.scroll_handle.clone();
                        let pending = std::rc::Rc::clone(&self.pending_reveal);
                        let entity_id = cx.entity_id();
                        gpui::canvas(
                            move |bounds, window, cx| {
                                cell.set(Some(bounds));
                                if pending.get() == Some(ActiveField::Composer) {
                                    reveal_in_scroll(
                                        bounds, &scroll, &pending, window, cx, entity_id,
                                    );
                                }
                            },
                            |_, (), _, _| {},
                        )
                        .absolute()
                        .top_0()
                        .right_0()
                        .bottom_0()
                        .left_0()
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.set_active_field(ActiveField::Composer, window);
                        cx.notify();
                    }))
            })
    }

    fn render_layout(
        &self,
        layout: PaneLayout,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let s = self.scale;
        let rail = space_rail(
            ["O", "S", "E", "D"]
                .into_iter()
                .enumerate()
                .map(|(idx, mono)| {
                    space_rail_item(
                        format!("gallery-space-{idx}"),
                        mono,
                        self.selected_space == idx,
                        p,
                        s,
                    )
                    .debug_selector(move || format!("showcase-rail-{idx}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_space = idx;
                        cx.notify();
                    }))
                }),
            p,
        );

        let nav_rows = ["Inbox", "Issues", "Projects", "Docs"]
            .into_iter()
            .enumerate()
            .map(|(idx, name)| {
                let badge_count = if idx == 0 { Some(3) } else { None };
                sidebar_row(
                    &format!("gallery-nav-{idx}"),
                    name,
                    badge_count,
                    self.selected_sidebar_row == idx,
                    p,
                    s,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected_sidebar_row = idx;
                    cx.notify();
                }))
            });

        let sidebar_preview = div()
            .w_full()
            .flex()
            .flex_row()
            .bg(color(p.panel))
            .rounded(px(6.0))
            .border_1()
            .border_color(color(p.border))
            .overflow_hidden()
            .child(rail)
            .child(
                div()
                    .flex_1()
                    .p(px(SPACE_8))
                    .flex()
                    .flex_col()
                    .gap(px(SPACE_4))
                    .child(collapsible_group(
                        collapsible_group_header(
                            "gallery-group-header",
                            "Workspace",
                            self.group_expanded,
                            Some(4),
                            p,
                            s,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.group_expanded = !this.group_expanded;
                            cx.notify();
                        })),
                        self.group_expanded,
                        nav_rows,
                    )),
            );

        let inspector_preview = inspector_shell(
            "Inspector Shell",
            Some(layout.label()),
            icon_button(
                IconButtonProps::new("gallery-inspector-btn", "×").variant(ButtonVariant::Ghost),
                p,
                s,
            ),
            div()
                .flex()
                .flex_col()
                .gap(px(SPACE_8))
                .child(badge("Synced", SemanticTone::Success, p, s))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_META_PT, s)))
                        .text_color(color(p.secondary))
                        .child("Adapts smoothly between 1-pane, 2-pane, and 3-pane widths."),
                ),
            None,
            p,
            s,
        );

        let main_split = if layout == PaneLayout::OnePane {
            div()
                .w_full()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(SPACE_12))
                .child(sidebar_preview)
                .child(divider(DividerOrientation::Horizontal, false, p))
                .child(inspector_preview)
        } else {
            split_pane(sidebar_preview, inspector_preview, 240.0, layout, p)
        };

        card_lg(SurfaceTone::Canvas, p)
            .child(heading("Chrome & Layout", p, s))
            .child(section_label(
                &format!(
                    "Space rail, collapsible group, sidebar rows, split pane & inspector shell ({})",
                    layout.label()
                ),
                p,
                s,
            ))
            .child(main_split)
    }

    fn render_domain_rows(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let s = self.scale;

        let bots = [
            ("Kit", "Builder", "Soma Core", BotCardStatus::Working),
            (
                "Vex",
                "Adversarial Reviewer",
                "Soma Core",
                BotCardStatus::Idle,
            ),
            ("Clara", "Architect", "Research", BotCardStatus::Offline),
        ];
        let mut bot_list = div().flex().flex_col().gap(px(SPACE_8));
        for (idx, (name, role, space, status)) in bots.into_iter().enumerate() {
            bot_list = bot_list.child(
                bot_card(
                    BotCardProps {
                        id: SharedString::from(format!("gallery-bot-{idx}")),
                        name,
                        role,
                        space,
                        status,
                        selected: self.selected_bot == idx,
                    },
                    p,
                    s,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected_bot = idx;
                    cx.notify();
                })),
            );
        }

        let tasks = [
            (
                "OOS-62",
                "Interactive mutation sheets",
                "Todo",
                SemanticTone::Neutral,
                TaskPriority::High,
                Some("Kit"),
            ),
            (
                "OOS-63",
                "Extract GPUI primitives & --showcase gallery",
                "In Progress",
                SemanticTone::Accent,
                TaskPriority::High,
                Some("Kit"),
            ),
            (
                "OOS-54",
                "Observability waterfall trace view",
                "Blocked",
                SemanticTone::Warning,
                TaskPriority::Medium,
                None,
            ),
        ];
        let mut task_list = div().flex().flex_col().gap(px(SPACE_8));
        for (idx, (key, title, status, tone, priority, assignee)) in tasks.into_iter().enumerate() {
            task_list = task_list.child(
                task_row(
                    TaskRowProps {
                        id: SharedString::from(format!("gallery-task-{idx}")),
                        key,
                        title,
                        status_label: status,
                        status_tone: tone,
                        priority,
                        assignee,
                        selected: self.selected_task == idx,
                    },
                    p,
                    s,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.selected_task = idx;
                    cx.notify();
                })),
            );
        }

        let mut messages = div().flex().flex_col().gap(px(SPACE_12));
        for (idx, text) in self.submitted_messages.iter().enumerate() {
            messages = messages.child(message_row(
                MessageRowProps {
                    author: if idx % 2 == 0 { "Owen Donckers" } else { "Kit" },
                    timestamp: if idx == 0 { "16:20" } else { "just now" },
                    body: text,
                    role: if idx % 2 == 0 {
                        MessageRole::Human
                    } else {
                        MessageRole::Agent
                    },
                    delivery_note: if idx == 0 { Some("Delivered") } else { None },
                },
                p,
                s,
            ));
        }

        let traces = div()
            .flex()
            .flex_col()
            .gap(px(SPACE_8))
            .child(trace_row(
                TraceRowProps {
                    name: "synapse.handshake",
                    duration_label: "14 ms",
                    start_frac: 0.0,
                    width_frac: 0.22,
                    status: TraceStatus::Ok,
                },
                p,
                s,
            ))
            .child(trace_row(
                TraceRowProps {
                    name: "engram.recall",
                    duration_label: "148 ms",
                    start_frac: 0.18,
                    width_frac: 0.45,
                    status: TraceStatus::Slow,
                },
                p,
                s,
            ))
            .child(trace_row(
                TraceRowProps {
                    name: "peer.dial_tls",
                    duration_label: "82 ms",
                    start_frac: 0.58,
                    width_frac: 0.28,
                    status: TraceStatus::Error,
                },
                p,
                s,
            ));

        let empty_states = div()
            .w_full()
            .flex()
            .flex_wrap()
            .gap(px(SPACE_12))
            .child(div().flex_1().min_w(px(220.0)).child(empty_offline_state(
                EmptyStateKind::Empty,
                "No issues match this filter",
                "Clear filters or switch spaces to view tasks.",
                None::<gpui::Div>,
                p,
                s,
            )))
            .child(
                div().flex_1().min_w(px(220.0)).child(empty_offline_state(
                    EmptyStateKind::Offline,
                    "Local Soma Node offline",
                    "Showcase runs without somad. Start a node to sync live data.",
                    Some(
                        button(
                            ButtonProps::new("gallery-retry-btn", "Retry")
                                .size(ButtonSize::Compact)
                                .variant(ButtonVariant::Secondary),
                            p,
                            s,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.click_count += 1;
                            cx.notify();
                        })),
                    ),
                    p,
                    s,
                )),
            );

        card_lg(SurfaceTone::Canvas, p)
            .child(heading("Domain Rows", p, s))
            .child(section_label("Bot cards", p, s))
            .child(bot_list)
            .child(section_label("Task rows", p, s))
            .child(task_list)
            .child(section_label(
                "Message rows (live from composer above)",
                p,
                s,
            ))
            .child(messages)
            .child(section_label("Trace waterfall rows", p, s))
            .child(traces)
            .child(section_label("Empty & offline states", p, s))
            .child(empty_states)
    }

    fn render_sheet(&self, p: ThemePalette, cx: &mut Context<Self>) -> gpui::Stateful<gpui::Div> {
        let s = self.scale;
        modal_sheet(
            "gallery-modal-sheet",
            "Modal Sheet Preview",
            Some("Press Escape or click Close to dismiss and return focus."),
            460.0,
            icon_button(
                IconButtonProps::new("gallery-sheet-x", "×").variant(ButtonVariant::Ghost),
                p,
                s,
            )
            .on_click(cx.listener(|this, _, window, cx| {
                this.dismiss_sheet(window);
                cx.notify();
            })),
            div()
                .flex()
                .flex_col()
                .gap(px(SPACE_8))
                .child(
                    div()
                        .text_size(px(scaled_pt(TYPE_BODY_PT, s)))
                        .text_color(color(p.text))
                        .child("This modal uses the shared modal_sheet primitive with Light/Dark surface tokens."),
                )
                .child(badge("In-memory only", SemanticTone::Info, p, s)),
            div()
                .flex()
                .items_center()
                .gap(px(SPACE_8))
                .child(
                    button(
                        ButtonProps::new("gallery-sheet-cancel", "Close")
                            .variant(ButtonVariant::Secondary)
                            .size(ButtonSize::Compact),
                        p,
                        s,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.dismiss_sheet(window);
                        cx.notify();
                    })),
                )
                .child(
                    button(
                        ButtonProps::new("gallery-sheet-confirm", "Confirm")
                            .variant(ButtonVariant::Primary)
                            .size(ButtonSize::Compact),
                        p,
                        s,
                    )
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.click_count += 1;
                        this.dismiss_sheet(window);
                        cx.notify();
                    })),
                ),
            p,
            s,
        )
    }
}

impl Render for ShowcaseApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let viewport = window.viewport_size();
        self.window_width_pt = f32::from(viewport.width).max(MIN_SHOWCASE_WIDTH_PT);

        let layout = PaneLayout::for_width(self.window_width_pt);
        let p = self.palette();

        let mut content = div()
            .w_full()
            .p(px(SPACE_16))
            .flex()
            .flex_col()
            .gap(px(SPACE_24))
            .child(self.render_section_tabs(p, cx));

        let focused = if self.section.shows(GallerySection::Controls) {
            self.focused_field(window)
        } else {
            ActiveField::None
        };
        self.active_field = focused;

        if self.last_viewport_size != Some(viewport) {
            self.last_viewport_size = Some(viewport);
            if focused != ActiveField::None {
                self.pending_reveal.set(Some(focused));
            }
        }

        if self.section.shows(GallerySection::Foundation) {
            content = content.child(self.render_foundation(p));
        }
        if self.section.shows(GallerySection::Controls) {
            content = content.child(self.render_controls(focused, p, cx));
        }
        if self.section.shows(GallerySection::Layout) {
            content = content.child(self.render_layout(layout, p, cx));
        }
        if self.section.shows(GallerySection::Domain) {
            content = content.child(self.render_domain_rows(p, cx));
        }

        let mut root = div()
            .id("soma-showcase-root")
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(color(p.canvas))
            .text_color(color(p.text));
        if let Some(handle) = &self.root_focus {
            root = root.track_focus(handle);
        }
        root = root
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(self.render_header(layout, p, window, cx))
            .child(
                scroll_pane("showcase-scroll")
                    .debug_selector(|| "showcase-scroll".into())
                    .track_scroll(&self.scroll_handle)
                    .child(content),
            );

        if self.sheet_open {
            let mut sheet = self.render_sheet(p, cx);
            if let Some(handle) = &self.sheet_focus {
                sheet = sheet.track_focus(handle);
            }
            root = root.child(sheet);
        }

        root
    }
}

fn reveal_in_scroll(
    target: gpui::Bounds<gpui::Pixels>,
    scroll: &gpui::ScrollHandle,
    pending: &std::rc::Rc<std::cell::Cell<Option<ActiveField>>>,
    window: &mut Window,
    cx: &mut App,
    entity_id: gpui::EntityId,
) {
    let viewport = scroll.bounds();
    if viewport.size.height <= px(0.0) {
        return;
    }
    let margin = px(SPACE_16);
    let min_top = viewport.top() + margin;
    let max_bottom = viewport.bottom() - margin;
    let delta = if target.top() < min_top {
        min_top - target.top()
    } else if target.bottom() > max_bottom {
        max_bottom - target.bottom()
    } else {
        pending.set(None);
        return;
    };
    let mut offset = scroll.offset();
    offset.y = (offset.y + delta).min(px(0.0));
    scroll.set_offset(offset);
    pending.set(None);
    window.refresh();
    cx.defer(move |cx| cx.notify(entity_id));
}

/// Launches the standalone Component Gallery window at the requested theme and width.
/// Does not spawn or attach to `somad`, does not steal foreground activation.
pub fn run_showcase_window(theme: ThemeMode, initial_width_pt: f32) {
    let width = initial_width_pt.max(MIN_SHOWCASE_WIDTH_PT);
    gpui::Application::new().run(move |cx: &mut App| {
        let bounds =
            gpui::Bounds::centered(None, gpui::size(px(width), px(SHOWCASE_HEIGHT_PT)), cx);
        let titlebar = gpui::TitlebarOptions {
            title: Some(SharedString::from("Soma Desktop · Component Gallery")),
            appears_transparent: true,
            traffic_light_position: Some(gpui::point(px(16.0), px(16.0))),
        };
        let options = gpui::WindowOptions {
            window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
            titlebar: Some(titlebar),
            ..Default::default()
        };
        let _ = cx.open_window(options, |window, cx| {
            let root_focus = cx.focus_handle();
            let sheet_focus = cx.focus_handle();
            let trigger_focus = cx.focus_handle();
            let search_focus = cx.focus_handle();
            let composer_focus = cx.focus_handle();
            root_focus.focus(window);
            cx.new(|_| {
                let mut app = ShowcaseApp::new(theme, width);
                app.root_focus = Some(root_focus);
                app.sheet_focus = Some(sheet_focus);
                app.sheet_trigger_focus = Some(trigger_focus);
                app.search_focus = Some(search_focus);
                app.composer_focus = Some(composer_focus);
                app
            })
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn danger_button_preview_and_live_states_match() {
        let p = ThemePalette::for_mode(ThemeMode::Light);
        assert_eq!(
            crate::ui::button_colors(ButtonVariant::Danger, ControlState::Hover, p).0,
            p.pressed
        );
        assert_eq!(
            crate::ui::button_colors(ButtonVariant::Danger, ControlState::Active, p).0,
            p.danger_bg
        );
    }

    #[gpui::test]
    fn showcase_modal_blocks_background_and_narrow_keeps_rail(cx: &mut gpui::TestAppContext) {
        let (view, vcx) = cx.add_window_view(|window, cx| {
            let mut app = ShowcaseApp::new(ThemeMode::Light, 1440.0);
            let root_focus = cx.focus_handle();
            let sheet_focus = cx.focus_handle();
            let trigger_focus = cx.focus_handle();
            let search_focus = cx.focus_handle();
            let composer_focus = cx.focus_handle();
            root_focus.focus(window);
            app.root_focus = Some(root_focus);
            app.sheet_focus = Some(sheet_focus);
            app.sheet_trigger_focus = Some(trigger_focus);
            app.search_focus = Some(search_focus);
            app.composer_focus = Some(composer_focus);
            app
        });

        let click = |vcx: &mut gpui::VisualTestContext, selector: &'static str| {
            let bounds = vcx
                .debug_bounds(selector)
                .unwrap_or_else(|| panic!("missing debug bounds for {selector}"));
            vcx.simulate_click(bounds.center(), gpui::Modifiers::default());
            vcx.run_until_parked();
        };

        vcx.simulate_resize(gpui::size(px(1440.0), px(900.0)));
        vcx.run_until_parked();

        // Title must clear macOS traffic-light controls at (16, 16).
        let title_bounds = vcx
            .debug_bounds("showcase-title")
            .expect("showcase title bounds");
        assert!(f32::from(title_bounds.origin.x) >= 76.0);

        // Open sheet via real click, dismiss with Escape, Tab twice to Composer,
        // then send full Enter key-down + key-up: must submit draft without reopening sheet.
        click(vcx, "showcase-sec-Controls");
        click(vcx, "showcase-open-sheet-btn");
        assert!(view.read_with(vcx, |app, _| app.sheet_open));

        // Clicking Theme button through the modal backdrop must be occluded.
        click(vcx, "showcase-theme-btn");
        view.read_with(vcx, |app, _| {
            assert_eq!(app.theme, ThemeMode::Light);
            assert!(app.sheet_open);
        });

        // Keys while sheet is open must not affect hidden composer.
        vcx.simulate_keystrokes("backspace");
        vcx.simulate_keystrokes("enter");
        vcx.run_until_parked();
        view.read_with(vcx, |app, _| {
            assert!(app.sheet_open);
            assert_eq!(app.submitted_messages.len(), 1);
        });

        vcx.simulate_keystrokes("escape");
        vcx.run_until_parked();
        assert!(!view.read_with(vcx, |app, _| app.sheet_open));
        assert!(vcx.update(|window, app| {
            view.read(app)
                .sheet_trigger_focus
                .as_ref()
                .is_some_and(|h| h.is_focused(window))
        }));
        let focused_trigger_bounds = vcx
            .debug_bounds("showcase-open-sheet-btn")
            .expect("focused trigger bounds after Escape");
        assert!(
            f32::from(focused_trigger_bounds.size.height) >= 34.0,
            "expected outer 2pt gap + 2pt focus ring on focused trigger button, got {focused_trigger_bounds:?}"
        );

        // Tab twice: Search -> Composer (moves real GPUI focus off trigger button).
        for _ in 0..2 {
            vcx.simulate_event(KeyDownEvent {
                keystroke: gpui::Keystroke {
                    key: "tab".into(),
                    key_char: Some("\t".into()),
                    modifiers: gpui::Modifiers::default(),
                },
                is_held: false,
            });
        }
        vcx.run_until_parked();
        view.read_with(vcx, |app, _| {
            assert_eq!(app.active_field, ActiveField::Composer);
        });
        assert!(vcx.update(|window, app| {
            let s = view.read(app);
            s.composer_focus
                .as_ref()
                .is_some_and(|h| h.is_focused(window))
                && !s
                    .sheet_trigger_focus
                    .as_ref()
                    .is_some_and(|h| h.is_focused(window))
        }));

        vcx.simulate_event(KeyDownEvent {
            keystroke: gpui::Keystroke {
                key: "a".into(),
                key_char: Some("a".into()),
                modifiers: gpui::Modifiers::default(),
            },
            is_held: false,
        });
        vcx.simulate_event(KeyDownEvent {
            keystroke: gpui::Keystroke {
                key: "enter".into(),
                key_char: None,
                modifiers: gpui::Modifiers::default(),
            },
            is_held: false,
        });
        vcx.simulate_event(gpui::KeyUpEvent {
            keystroke: gpui::Keystroke {
                key: "enter".into(),
                key_char: None,
                modifiers: gpui::Modifiers::default(),
            },
        });
        vcx.run_until_parked();
        view.read_with(vcx, |app, _| {
            assert_eq!(app.submitted_messages.len(), 2);
            assert_eq!(app.submitted_messages.last().map(String::as_str), Some("a"));
            assert!(!app.sheet_open);
        });

        // Switching from Controls -> All blurs the composer and ignores subsequent keys.
        click(vcx, "showcase-sec-Controls");
        click(vcx, "showcase-composer");
        vcx.simulate_event(KeyDownEvent {
            keystroke: gpui::Keystroke {
                key: "a".into(),
                key_char: Some("a".into()),
                modifiers: gpui::Modifiers::default(),
            },
            is_held: false,
        });
        vcx.run_until_parked();
        click(vcx, "showcase-sec-All");
        vcx.simulate_event(KeyDownEvent {
            keystroke: gpui::Keystroke {
                key: "b".into(),
                key_char: Some("b".into()),
                modifiers: gpui::Modifiers::default(),
            },
            is_held: false,
        });
        vcx.simulate_event(KeyDownEvent {
            keystroke: gpui::Keystroke {
                key: "enter".into(),
                key_char: None,
                modifiers: gpui::Modifiers::default(),
            },
            is_held: false,
        });
        vcx.run_until_parked();
        view.read_with(vcx, |app, _| {
            assert_eq!(app.composer_draft, "a");
            assert_eq!(app.submitted_messages.len(), 2);
            assert_eq!(app.active_field, ActiveField::None);
        });

        // Leaving Controls clears active_field so typing cannot mutate a hidden draft.
        click(vcx, "showcase-sec-Domain Rows");
        vcx.simulate_event(KeyDownEvent {
            keystroke: gpui::Keystroke {
                key: "z".into(),
                key_char: Some("z".into()),
                modifiers: gpui::Modifiers::default(),
            },
            is_held: false,
        });
        vcx.run_until_parked();
        view.read_with(vcx, |app, _| {
            assert_eq!(app.composer_draft, "a");
            assert_eq!(app.active_field, ActiveField::None);
        });

        // Chrome & Layout keeps space rail live and clickable across every breakpoint including 1-pane.
        click(vcx, "showcase-sec-Chrome & Layout");
        for (idx, width) in [
            1440.0_f32, 1014.0_f32, 800.0_f32, 653.0_f32, 652.0_f32, 500.0_f32,
        ]
        .into_iter()
        .enumerate()
        {
            vcx.simulate_resize(gpui::size(px(width), px(900.0)));
            vcx.run_until_parked();
            let target_space = (idx + 1) % 2;
            let selector = if target_space == 0 {
                "showcase-rail-0"
            } else {
                "showcase-rail-1"
            };
            click(vcx, selector);
            let actual = view.read_with(vcx, |app, _| app.selected_space);
            assert_eq!(
                actual, target_space,
                "space rail click failed at width {width}"
            );
        }

        // In All view at 1440x900, Tab twice reveals Composer inside viewport before typing.
        vcx.simulate_resize(gpui::size(px(1440.0), px(900.0)));
        vcx.run_until_parked();
        click(vcx, "showcase-sec-All");
        for _ in 0..2 {
            vcx.simulate_event(KeyDownEvent {
                keystroke: gpui::Keystroke {
                    key: "tab".into(),
                    key_char: Some("\t".into()),
                    modifiers: gpui::Modifiers::default(),
                },
                is_held: false,
            });
        }
        vcx.run_until_parked();
        let composer_bounds = vcx
            .debug_bounds("showcase-composer")
            .expect("composer bounds after Tab traversal");
        assert!(
            f32::from(composer_bounds.origin.y) >= 0.0
                && f32::from(composer_bounds.bottom()) <= 900.0,
            "composer outside viewport after Tab traversal: {composer_bounds:?}"
        );
        let focused_height = f32::from(composer_bounds.size.height);

        // Clicking Theme while composer is focused clears both GPUI focus and rendered focus state.
        click(vcx, "showcase-theme-btn");
        view.read_with(vcx, |app, _| {
            assert_eq!(app.theme, ThemeMode::Dark);
            assert_eq!(app.active_field, ActiveField::None);
        });
        let blurred_bounds = vcx
            .debug_bounds("showcase-composer")
            .expect("composer bounds after Theme click");
        assert!(
            f32::from(blurred_bounds.size.height) < focused_height,
            "composer kept focused border height after blur"
        );
    }

    #[gpui::test]
    fn showcase_tab_traversal_matrix_keeps_all_fields_visible(cx: &mut gpui::TestAppContext) {
        let (view, vcx) = cx.add_window_view(|window, cx| {
            let mut app = ShowcaseApp::new(ThemeMode::Light, 1440.0);
            let root_focus = cx.focus_handle();
            let sheet_focus = cx.focus_handle();
            let trigger_focus = cx.focus_handle();
            let search_focus = cx.focus_handle();
            let composer_focus = cx.focus_handle();
            root_focus.focus(window);
            app.root_focus = Some(root_focus);
            app.sheet_focus = Some(sheet_focus);
            app.sheet_trigger_focus = Some(trigger_focus);
            app.search_focus = Some(search_focus);
            app.composer_focus = Some(composer_focus);
            app
        });

        let click = |vcx: &mut gpui::VisualTestContext, selector: &'static str| {
            let bounds = vcx
                .debug_bounds(selector)
                .unwrap_or_else(|| panic!("missing debug bounds for {selector}"));
            vcx.simulate_click(bounds.center(), gpui::Modifiers::default());
            vcx.run_until_parked();
        };

        for width in [1440.0, 1014.0, 800.0, 653.0, 652.0, 500.0] {
            vcx.simulate_resize(gpui::size(px(width), px(900.0)));
            vcx.run_until_parked();
            for scale in [1.0_f32, 1.25_f32, 1.5_f32] {
                assert!((view.read_with(vcx, |s, _| s.scale) - scale).abs() < 0.01);
                for reverse in [false, true] {
                    view.update(vcx, |app, cx| {
                        app.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
                        cx.notify();
                    });
                    vcx.run_until_parked();
                    click(vcx, "showcase-sec-All");
                    assert_eq!(
                        view.read_with(vcx, |s, _| s.section),
                        GallerySection::All,
                        "failed to switch to All w={width} scale={scale} reverse={reverse}"
                    );
                    for i in 0..2 {
                        vcx.simulate_event(KeyDownEvent {
                            keystroke: gpui::Keystroke {
                                key: "tab".into(),
                                key_char: Some("\t".into()),
                                modifiers: gpui::Modifiers {
                                    shift: reverse,
                                    ..gpui::Modifiers::default()
                                },
                            },
                            is_held: false,
                        });
                        vcx.run_until_parked();
                        let field = vcx.update(|win, cx| view.read(cx).focused_field(win));
                        let is_search = (i == 0) != reverse;
                        assert_eq!(
                            field,
                            if is_search {
                                ActiveField::Search
                            } else {
                                ActiveField::Composer
                            },
                            "wrong field w={width} scale={scale} reverse={reverse} i={i}"
                        );
                        let target = vcx
                            .debug_bounds(if is_search {
                                "showcase-search-input"
                            } else {
                                "showcase-composer"
                            })
                            .expect("focused field bounds");
                        let pane = vcx
                            .debug_bounds("showcase-scroll")
                            .expect("scroll pane bounds");
                        assert!(
                            target.top() >= pane.top() && target.bottom() <= pane.bottom(),
                            "clipped w={width} scale={scale} reverse={reverse} {field:?}: target={target:?} pane={pane:?}"
                        );
                    }
                }
                click(vcx, "showcase-scale-btn");
            }
        }

        // Resizing from 1440x900 down to 500x900 at 1.5x scale while Composer is focused
        // must re-reveal Composer inside showcase-scroll instead of hiding it below the pane.
        vcx.simulate_resize(gpui::size(px(1440.0), px(900.0)));
        vcx.run_until_parked();
        while (view.read_with(vcx, |s, _| s.scale) - 1.5).abs() >= 0.01 {
            click(vcx, "showcase-scale-btn");
        }
        view.update(vcx, |app, cx| {
            app.scroll_handle.set_offset(gpui::point(px(0.0), px(0.0)));
            cx.notify();
        });
        vcx.run_until_parked();
        click(vcx, "showcase-sec-All");
        for _ in 0..2 {
            vcx.simulate_event(KeyDownEvent {
                keystroke: gpui::Keystroke {
                    key: "tab".into(),
                    key_char: Some("\t".into()),
                    modifiers: gpui::Modifiers::default(),
                },
                is_held: false,
            });
            vcx.run_until_parked();
        }
        assert_eq!(
            vcx.update(|win, cx| view.read(cx).focused_field(win)),
            ActiveField::Composer
        );
        vcx.simulate_resize(gpui::size(px(500.0), px(900.0)));
        vcx.run_until_parked();
        let target = vcx
            .debug_bounds("showcase-composer")
            .expect("composer bounds after resize");
        let pane = vcx
            .debug_bounds("showcase-scroll")
            .expect("scroll pane bounds after resize");
        assert!(
            target.top() >= pane.top() && target.bottom() <= pane.bottom(),
            "composer hidden after resize: target={target:?} pane={pane:?}"
        );
    }
}
