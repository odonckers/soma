//! Profiles, Spaces, Team-Folder sidebar, Bot View modes, and 5-step revocation
//! recovery state for Soma Desktop (`ADR-0012`, `SOMA-SPEC-PROFILES-SPACES`).
//!
//! Zero client-only state: every item is driven by `soma-client` projections and
//! `synapse::somad` payloads over `soma@local`.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use soma_client::projections::{BotInspectorProjection, CatalogProjection};
use synapse::ids::{BotId, HostId, IssueId, SquadId, ThreadId, WorkspaceId};
use synapse::somad::{
    BotAssignedTasksView, BotConfigView, BotHarnessConfigView, BotRoleWire, CatalogAvailability,
    CatalogBotEntry, CatalogHostEntry, CatalogSpaceEntry, CatalogSquadEntry, CostStatusWire,
    FavoriteBotEntry, InspectorCostUsage, NodePanelView, ProfileSummary, RoutingReceipt,
    RoutingReceiptStatus, SpacePlacementKind, TeamAssignmentsView,
};
use uuid::Uuid;

use crate::tokens::{
    DIVIDER_WIDTH_PT, INSPECTOR_WIDTH_PT, MAIN_MIN_WIDTH_PT, SIDEBAR_WIDTH_PT,
    THREE_PANE_BREAKPOINT_PT, TWO_PANE_BREAKPOINT_PT,
};

/// Lead 50/50 Kanban split breakpoint (`OOS-49`, `docs/design/soma-clients.md` §3.7).
pub const LEAD_SPLIT_BREAKPOINT_PT: f32 = 1280.0;

/// All four `(bot_role, direct_chat_allowed)` layout modes (`OOS-49`).
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BotViewMode {
    /// Mode 1: `("worker", true)` — `Main chat` primary, Auxiliary right.
    WorkerDirectChat,
    /// Mode 2: `("worker", false)` — Tasks list left, detail right (no chat).
    WorkerNoChat,
    /// Mode 3a: `("lead", true)` — `Main chat` primary, Lead Project Sets / Kanban right.
    LeadDirectChat,
    /// Mode 3b: `("lead", false)` — Project Sets list left, detail right (no chat).
    LeadNoChat,
}

impl BotViewMode {
    #[must_use]
    pub const fn from_flags(role: BotRoleWire, direct_chat_allowed: bool) -> Self {
        match (role, direct_chat_allowed) {
            (BotRoleWire::Worker, true) => Self::WorkerDirectChat,
            (BotRoleWire::Worker, false) => Self::WorkerNoChat,
            (BotRoleWire::Lead, true) => Self::LeadDirectChat,
            (BotRoleWire::Lead, false) => Self::LeadNoChat,
        }
    }

    #[must_use]
    pub const fn allows_direct_chat(self) -> bool {
        matches!(self, Self::WorkerDirectChat | Self::LeadDirectChat)
    }

    #[must_use]
    pub const fn is_lead(self) -> bool {
        matches!(self, Self::LeadDirectChat | Self::LeadNoChat)
    }

    #[must_use]
    pub const fn is_master_detail(self) -> bool {
        matches!(self, Self::WorkerNoChat | Self::LeadNoChat)
    }
}

/// Measured pane widths (logical points, including `1 pt` dividers) matching §6.5.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BotPaneWidths {
    pub sidebar_pt: f32,
    pub middle_pt: f32,
    pub right_pt: f32,
    pub overlay_drawer: bool,
    pub master_detail_reversed: bool,
    pub lead_kanban_split: bool,
}

impl BotPaneWidths {
    /// Computes exact pane widths for `window_width_pt` and `mode` (§3.7 / §6.5).
    #[must_use]
    pub fn compute(window_width_pt: f32, mode: BotViewMode) -> Self {
        if window_width_pt < TWO_PANE_BREAKPOINT_PT {
            return Self {
                sidebar_pt: 0.0,
                middle_pt: window_width_pt,
                right_pt: 0.0,
                overlay_drawer: true,
                master_detail_reversed: mode.is_master_detail(),
                lead_kanban_split: false,
            };
        }
        if window_width_pt < THREE_PANE_BREAKPOINT_PT {
            let middle =
                (window_width_pt - SIDEBAR_WIDTH_PT - DIVIDER_WIDTH_PT).max(MAIN_MIN_WIDTH_PT);
            return Self {
                sidebar_pt: SIDEBAR_WIDTH_PT,
                middle_pt: middle,
                right_pt: 0.0,
                overlay_drawer: false,
                master_detail_reversed: mode.is_master_detail(),
                lead_kanban_split: false,
            };
        }
        let avail = window_width_pt - SIDEBAR_WIDTH_PT - (2.0 * DIVIDER_WIDTH_PT);
        if mode == BotViewMode::LeadDirectChat && window_width_pt >= LEAD_SPLIT_BREAKPOINT_PT {
            let half = (avail / 2.0).floor();
            return Self {
                sidebar_pt: SIDEBAR_WIDTH_PT,
                middle_pt: half,
                right_pt: avail - half,
                overlay_drawer: false,
                master_detail_reversed: false,
                lead_kanban_split: true,
            };
        }
        if mode.is_master_detail() {
            return Self {
                sidebar_pt: SIDEBAR_WIDTH_PT,
                middle_pt: INSPECTOR_WIDTH_PT,
                right_pt: avail - INSPECTOR_WIDTH_PT,
                overlay_drawer: false,
                master_detail_reversed: true,
                lead_kanban_split: false,
            };
        }
        Self {
            sidebar_pt: SIDEBAR_WIDTH_PT,
            middle_pt: avail - INSPECTOR_WIDTH_PT,
            right_pt: INSPECTOR_WIDTH_PT,
            overlay_drawer: false,
            master_detail_reversed: false,
            lead_kanban_split: false,
        }
    }
}

/// Stable identifier for sidebar rows used by focus restoration (`PS-06`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidebarRowId {
    SpaceHeading(Option<Uuid>),
    Favorite { host_id: HostId, bot_id: BotId },
    NodeHeader(HostId),
    TeamFolder { host_id: HostId, squad_id: SquadId },
    Bot { host_id: HostId, bot_id: BotId },
}

/// Flattened sidebar row respecting Space placement, lead pinning, empty-folder hiding,
/// and offline markers.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidebarRow {
    SpaceHeading {
        profile_name: String,
        space_id: Option<Uuid>,
        space_name: String,
        cue: String,
    },
    Favorite {
        entry: FavoriteBotEntry,
        availability: CatalogAvailability,
    },
    NodeHeader {
        host: CatalogHostEntry,
        active_workspace_label: String,
    },
    TeamFolder {
        host_id: HostId,
        squad_id: SquadId,
        name: String,
        collapsed: bool,
    },
    Bot {
        entry: CatalogBotEntry,
        in_folder: Option<SquadId>,
        is_lead: bool,
        daemon_name: String,
        peer_offline: bool,
    },
}

impl SidebarRow {
    #[must_use]
    pub fn id(&self) -> SidebarRowId {
        match self {
            Self::SpaceHeading { space_id, .. } => SidebarRowId::SpaceHeading(*space_id),
            Self::Favorite { entry, .. } => SidebarRowId::Favorite {
                host_id: entry.target_host_id,
                bot_id: entry.bot_id,
            },
            Self::NodeHeader { host, .. } => SidebarRowId::NodeHeader(host.host_id),
            Self::TeamFolder {
                host_id, squad_id, ..
            } => SidebarRowId::TeamFolder {
                host_id: *host_id,
                squad_id: *squad_id,
            },
            Self::Bot { entry, .. } => SidebarRowId::Bot {
                host_id: entry.host_id,
                bot_id: entry.bot_id,
            },
        }
    }
}

/// Active focus target inside the Bot View.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotAuxTarget {
    MainChat,
    Task(IssueId),
}

/// Tracks the 5-step `VisibilityRevoked` recovery sequence (`Trace C`, `PS-06`, `PS-19`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default)]
pub struct RevocationFence {
    pub client_fence_epoch: u64,
    pub known_policy_generation: BTreeMap<HostId, u64>,
    pub quarantine_active: bool,
    pub quarantined_targets: BTreeSet<(HostId, BotId)>,
    pub quarantined_threads: BTreeSet<ThreadId>,
    pub confirmed_revoked_targets: BTreeSet<(HostId, BotId)>,
    pub confirmed_revoked_threads: BTreeSet<ThreadId>,
    pub sends_suspended: bool,
    pub receipts_hidden: bool,
    pub team_assignments_hidden: bool,
}

impl RevocationFence {
    #[must_use]
    pub const fn accepts(&self, sent_at_epoch: u64) -> bool {
        sent_at_epoch == self.client_fence_epoch
    }

    pub fn begin_revocation(
        &mut self,
        current_catalog_bots: impl IntoIterator<Item = (HostId, BotId)>,
        current_draft_threads: impl IntoIterator<Item = ThreadId>,
    ) -> u64 {
        self.client_fence_epoch = self.client_fence_epoch.saturating_add(1);
        self.quarantine_active = true;
        self.sends_suspended = true;
        self.receipts_hidden = true;
        self.team_assignments_hidden = true;
        self.confirmed_revoked_targets.clear();
        self.confirmed_revoked_threads.clear();
        self.quarantined_targets.extend(current_catalog_bots);
        self.quarantined_threads.extend(current_draft_threads);
        self.client_fence_epoch
    }

    pub fn accept_resnapshot(
        &mut self,
        sent_at_epoch: u64,
        hosts: &[CatalogHostEntry],
        visible_bots: &[(HostId, BotId)],
    ) -> bool {
        if !self.accepts(sent_at_epoch) {
            return false;
        }
        for h in hosts {
            if let Some(&known) = self.known_policy_generation.get(&h.host_id)
                && h.policy_generation < known
            {
                return false;
            }
        }
        for h in hosts {
            let entry = self
                .known_policy_generation
                .entry(h.host_id)
                .or_insert(h.policy_generation);
            *entry = (*entry).max(h.policy_generation);
        }
        let visible_set: BTreeSet<(HostId, BotId)> = visible_bots.iter().copied().collect();
        self.quarantined_targets
            .retain(|key| !visible_set.contains(key));
        self.quarantine_active = false;
        self.receipts_hidden = false;
        self.team_assignments_hidden = false;
        if self.quarantined_targets.is_empty() && self.quarantined_threads.is_empty() {
            self.sends_suspended = false;
        }
        true
    }

    pub fn record_thread_revalidation(
        &mut self,
        sent_at_epoch: u64,
        thread_id: ThreadId,
        still_authorized: bool,
    ) -> bool {
        if !self.accepts(sent_at_epoch) {
            return false;
        }
        self.quarantined_threads.remove(&thread_id);
        if !still_authorized {
            self.confirmed_revoked_threads.insert(thread_id);
        }
        if self.quarantined_targets.is_empty() && self.quarantined_threads.is_empty() {
            self.sends_suspended = false;
        }
        true
    }

    pub fn record_bot_revalidation(
        &mut self,
        sent_at_epoch: u64,
        host_id: HostId,
        bot_id: BotId,
        still_authorized: bool,
    ) -> bool {
        if !self.accepts(sent_at_epoch) {
            return false;
        }
        let key = (host_id, bot_id);
        self.quarantined_targets.remove(&key);
        if !still_authorized {
            self.confirmed_revoked_targets.insert(key);
        }
        if self.quarantined_targets.is_empty() && self.quarantined_threads.is_empty() {
            self.sends_suspended = false;
        }
        true
    }

    pub fn take_confirmed_revoked(&mut self) -> (BTreeSet<(HostId, BotId)>, BTreeSet<ThreadId>) {
        (
            std::mem::take(&mut self.confirmed_revoked_targets),
            std::mem::take(&mut self.confirmed_revoked_threads),
        )
    }

    #[must_use]
    pub fn is_thread_quarantined(&self, thread_id: ThreadId) -> bool {
        self.quarantined_threads.contains(&thread_id)
    }

    #[must_use]
    pub fn is_bot_quarantined(&self, host_id: HostId, bot_id: BotId) -> bool {
        self.quarantined_targets.contains(&(host_id, bot_id))
    }
}

/// Complete Profiles/Spaces + Bot View state attached to `DesktopState`.
#[derive(Debug, Clone, Default)]
pub struct ProfilesSpacesState {
    pub profiles: Vec<ProfileSummary>,
    pub active_profile_id: Option<Uuid>,
    pub active_space_id: Option<Uuid>,
    pub all_spaces: Vec<CatalogSpaceEntry>,
    pub catalog: CatalogProjection,
    pub collapsed_folders: BTreeSet<(HostId, SquadId)>,
    pub workspaces_by_host: BTreeMap<HostId, WorkspaceId>,
    pub local_host_id: Option<HostId>,
    pub focused_row_id: Option<SidebarRowId>,

    // Open Bot View state
    pub open_bot: Option<(HostId, BotId)>,
    pub open_node_panel_host: Option<HostId>,
    pub aux_cursor_row: Option<BotAuxTarget>,
    pub bot_inspector: BotInspectorProjection,
    pub bot_assigned_tasks: Option<BotAssignedTasksView>,
    pub team_assignments: Option<TeamAssignmentsView>,
    pub routing_receipts: Vec<RoutingReceipt>,
    pub node_panel: Option<NodePanelView>,
    pub bot_config: Option<BotConfigView>,
    pub bot_harness_config: Option<BotHarnessConfigView>,
    pub bot_config_open: bool,

    // Revocation fencing
    pub fence: RevocationFence,

    // Transient UI feedback
    pub last_conflict_notice: Option<String>,
    pub layout_revision: u64,
    pub last_focused_announcement: Option<String>,
}

impl ProfilesSpacesState {
    #[must_use]
    pub fn active_profile(&self) -> Option<&ProfileSummary> {
        let pid = self.active_profile_id?;
        self.profiles.iter().find(|p| p.profile_id == pid)
    }

    #[must_use]
    pub fn active_space(&self) -> Option<&CatalogSpaceEntry> {
        let sid = self.active_space_id?;
        self.catalog.spaces.iter().find(|s| s.space_id == sid)
    }

    #[must_use]
    pub fn spaces_for_active_profile(&self) -> Vec<&CatalogSpaceEntry> {
        let Some(pid) = self.active_profile_id else {
            return self.catalog.spaces.iter().collect();
        };
        let mut out: Vec<&CatalogSpaceEntry> = self
            .catalog
            .spaces
            .iter()
            .filter(|s| s.profile_id == pid)
            .collect();
        out.sort_by_key(|s| (s.sort_order, s.space_id));
        out
    }

    #[must_use]
    pub fn spaces_grouped_by_profile(&self) -> Vec<(Uuid, Vec<&CatalogSpaceEntry>)> {
        let source = if self.all_spaces.is_empty() {
            &self.catalog.spaces
        } else {
            &self.all_spaces
        };
        let mut by_profile: BTreeMap<Uuid, Vec<&CatalogSpaceEntry>> = BTreeMap::new();
        for s in source {
            by_profile.entry(s.profile_id).or_default().push(s);
        }
        for list in by_profile.values_mut() {
            list.sort_by_key(|s| (s.sort_order, s.space_id));
        }
        by_profile.into_iter().collect()
    }

    #[must_use]
    pub fn active_favorites(&self) -> Vec<&FavoriteBotEntry> {
        if self.fence.quarantine_active {
            return Vec::new();
        }
        let pid = self.active_profile_id;
        let mut out: Vec<&FavoriteBotEntry> = self
            .catalog
            .favorites
            .iter()
            .filter(|f| pid.is_none_or(|p| f.profile_id == p))
            .filter(|f| !self.fence.is_bot_quarantined(f.target_host_id, f.bot_id))
            .collect();
        out.sort_by_key(|f| (f.sort_order, f.target_host_id, f.bot_id));
        out
    }

    pub fn switch_profile(&mut self, profile_id: Uuid) {
        if self.active_profile_id == Some(profile_id) {
            return;
        }
        self.active_profile_id = Some(profile_id);
        self.catalog = CatalogProjection {
            profile_id: Some(profile_id),
            ..CatalogProjection::default()
        };
        self.collapsed_folders.clear();
        self.active_space_id = self
            .all_spaces
            .iter()
            .filter(|s| s.profile_id == profile_id)
            .min_by_key(|s| (s.sort_order, s.space_id))
            .map(|s| s.space_id);
        self.open_bot = None;
        self.open_node_panel_host = None;
        self.aux_cursor_row = None;
        self.bot_inspector.quarantine();
        self.bot_inspector.active_run_id = None;
        self.bot_assigned_tasks = None;
        self.team_assignments = None;
        self.routing_receipts.clear();
        self.node_panel = None;
        self.bot_config = None;
        self.bot_harness_config = None;
        self.bot_config_open = false;
    }

    pub fn switch_space(&mut self, space_id: Uuid) {
        if let Some(space) = self
            .all_spaces
            .iter()
            .chain(self.catalog.spaces.iter())
            .find(|s| s.space_id == space_id)
            && self.active_profile_id.is_none_or(|p| space.profile_id == p)
        {
            self.active_space_id = Some(space_id);
        }
    }

    pub fn switch_workspace(&mut self, host_id: HostId, workspace_id: WorkspaceId) {
        self.workspaces_by_host.insert(host_id, workspace_id);
    }

    pub fn toggle_folder(&mut self, host_id: HostId, squad_id: SquadId) -> bool {
        let key = (host_id, squad_id);
        if self.collapsed_folders.contains(&key) {
            self.collapsed_folders.remove(&key);
            false
        } else {
            self.collapsed_folders.insert(key);
            true
        }
    }

    #[must_use]
    pub fn open_bot_entry(&self) -> Option<&CatalogBotEntry> {
        if self.fence.quarantine_active {
            return None;
        }
        let key = self.open_bot?;
        if self.fence.is_bot_quarantined(key.0, key.1) {
            return None;
        }
        self.catalog.bots.get(&key)
    }

    #[must_use]
    pub fn active_bot_view_mode(&self) -> Option<BotViewMode> {
        let bot = self.open_bot_entry()?;
        Some(BotViewMode::from_flags(
            bot.bot_role,
            bot.direct_chat_allowed,
        ))
    }

    pub fn open_bot_fresh(&mut self, host_id: HostId, bot_id: BotId) -> Option<BotViewMode> {
        let bot = self.catalog.bots.get(&(host_id, bot_id))?;
        let mode = BotViewMode::from_flags(bot.bot_role, bot.direct_chat_allowed);
        self.open_bot = Some((host_id, bot_id));
        self.bot_config_open = false;
        self.bot_inspector.snapshot = None;
        self.bot_inspector.active_run_id = None;
        self.bot_assigned_tasks = None;
        self.bot_config = None;
        self.aux_cursor_row = if mode.allows_direct_chat() {
            Some(BotAuxTarget::MainChat)
        } else {
            None
        };
        let _ = self.bot_inspector.advance_selection_generation();
        Some(mode)
    }

    fn is_explicitly_standalone(&self, bot: &CatalogBotEntry) -> bool {
        self.active_space_id.is_some_and(|sid| {
            bot.space_placements
                .iter()
                .any(|p| p.space_id == sid && p.placement == SpacePlacementKind::Standalone)
        })
    }

    fn same_sibling_scope(a: &SidebarRow, b: &SidebarRow) -> bool {
        match (a, b) {
            (
                SidebarRow::Bot {
                    entry: ea,
                    in_folder: fa,
                    ..
                },
                SidebarRow::Bot {
                    entry: eb,
                    in_folder: fb,
                    ..
                },
            ) => fa == fb && ea.host_id == eb.host_id,
            (
                SidebarRow::TeamFolder { host_id: ha, .. },
                SidebarRow::TeamFolder { host_id: hb, .. },
            ) => ha == hb,
            (SidebarRow::Favorite { .. }, SidebarRow::Favorite { .. })
            | (SidebarRow::NodeHeader { .. }, SidebarRow::NodeHeader { .. }) => true,
            _ => false,
        }
    }

    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn build_sidebar_rows(&self, active_ws_label: &str) -> Vec<SidebarRow> {
        let mut rows = Vec::new();
        let profile_name = self
            .active_profile()
            .map_or_else(|| "Default".to_string(), |p| p.display_name.clone());
        let (space_id, space_name, cue) = match self.active_space() {
            Some(s) => (Some(s.space_id), s.name.clone(), s.cue.clone()),
            None => (None, "No Spaces".to_string(), "--".to_string()),
        };
        rows.push(SidebarRow::SpaceHeading {
            profile_name,
            space_id,
            space_name,
            cue,
        });

        if self.fence.quarantine_active {
            return rows;
        }

        for fav in self.active_favorites() {
            let availability = self
                .catalog
                .bots
                .get(&(fav.target_host_id, fav.bot_id))
                .map_or(CatalogAvailability::Offline, |b| b.availability);
            rows.push(SidebarRow::Favorite {
                entry: fav.clone(),
                availability,
            });
        }

        let mut hosts: Vec<&CatalogHostEntry> = self.catalog.hosts.values().collect();
        hosts.sort_by_key(|h| {
            (
                self.local_host_id != Some(h.host_id),
                h.daemon_name.as_str(),
                h.host_id,
            )
        });

        for host in hosts {
            let ws_label = self
                .workspaces_by_host
                .get(&host.host_id)
                .and_then(|wid| {
                    self.catalog
                        .workspaces
                        .iter()
                        .find(|w| w.host_id == host.host_id && w.workspace_id == *wid)
                        .map(|w| w.slug.clone())
                })
                .unwrap_or_else(|| active_ws_label.to_string());
            let peer_offline = self.local_host_id != Some(host.host_id)
                && host.availability != CatalogAvailability::Online;
            rows.push(SidebarRow::NodeHeader {
                host: host.clone(),
                active_workspace_label: ws_label,
            });

            let mut host_squads: Vec<&CatalogSquadEntry> = self
                .catalog
                .squads
                .values()
                .filter(|s| s.host_id == host.host_id)
                .collect();
            host_squads.sort_by_key(|s| (s.name.as_str(), s.squad_id));

            let mut bots_in_folders: BTreeSet<(HostId, BotId)> = BTreeSet::new();

            for squad in host_squads {
                let mut members: Vec<(&CatalogBotEntry, bool)> = Vec::new();
                let lead_qid = squad.visible_lead_bot_id.as_ref();

                if let Some(lq) = lead_qid {
                    let lbid = BotId::from_uuid(lq.resource_id);
                    if !self.fence.is_bot_quarantined(lq.host_id, lbid)
                        && let Some(bot) = self.catalog.bots.get(&(lq.host_id, lbid))
                        && !self.is_explicitly_standalone(bot)
                    {
                        members.push((bot, true));
                        bots_in_folders.insert((bot.host_id, bot.bot_id));
                    }
                }

                let mut non_leads: Vec<&CatalogBotEntry> = squad
                    .visible_member_bot_ids
                    .iter()
                    .filter_map(|mq| {
                        let mbid = BotId::from_uuid(mq.resource_id);
                        if lead_qid.is_some_and(|lq| {
                            lq.host_id == mq.host_id && lq.resource_id == mq.resource_id
                        }) {
                            return None;
                        }
                        if self.fence.is_bot_quarantined(mq.host_id, mbid) {
                            return None;
                        }
                        let bot = self.catalog.bots.get(&(mq.host_id, mbid))?;
                        if self.is_explicitly_standalone(bot) {
                            return None;
                        }
                        Some(bot)
                    })
                    .collect();
                non_leads.sort_by_key(|b| {
                    let order = self
                        .active_space_id
                        .and_then(|sid| {
                            b.space_placements
                                .iter()
                                .find(|p| p.space_id == sid)
                                .map(|p| p.sort_order)
                        })
                        .unwrap_or(0);
                    (order, b.host_id, b.bot_id)
                });
                for b in non_leads {
                    if bots_in_folders.insert((b.host_id, b.bot_id)) {
                        members.push((b, false));
                    }
                }

                if members.is_empty() {
                    continue;
                }

                let collapsed = self
                    .collapsed_folders
                    .contains(&(squad.host_id, squad.squad_id));
                rows.push(SidebarRow::TeamFolder {
                    host_id: squad.host_id,
                    squad_id: squad.squad_id,
                    name: squad.name.clone(),
                    collapsed,
                });

                if !collapsed {
                    for (bot, is_lead) in members {
                        rows.push(SidebarRow::Bot {
                            entry: bot.clone(),
                            in_folder: Some(squad.squad_id),
                            is_lead,
                            daemon_name: host.daemon_name.as_str().to_string(),
                            peer_offline: peer_offline
                                || bot.availability != CatalogAvailability::Online,
                        });
                    }
                }
            }

            let mut standalones: Vec<&CatalogBotEntry> = self
                .catalog
                .bots
                .values()
                .filter(|b| b.host_id == host.host_id)
                .filter(|b| !self.fence.is_bot_quarantined(b.host_id, b.bot_id))
                .filter(|b| !bots_in_folders.contains(&(b.host_id, b.bot_id)))
                .filter(|b| match self.active_space_id {
                    Some(sid) => b
                        .space_placements
                        .iter()
                        .find(|p| p.space_id == sid)
                        .is_none_or(|p| {
                            matches!(
                                p.placement,
                                SpacePlacementKind::Standalone | SpacePlacementKind::TeamFolder
                            )
                        }),
                    None => true,
                })
                .collect();
            standalones.sort_by_key(|b| {
                let order = self
                    .active_space_id
                    .and_then(|sid| {
                        b.space_placements
                            .iter()
                            .find(|p| p.space_id == sid)
                            .map(|p| p.sort_order)
                    })
                    .unwrap_or(0);
                (order, b.host_id, b.bot_id)
            });

            for bot in standalones {
                rows.push(SidebarRow::Bot {
                    entry: bot.clone(),
                    in_folder: None,
                    is_lead: false,
                    daemon_name: host.daemon_name.as_str().to_string(),
                    peer_offline: peer_offline || bot.availability != CatalogAvailability::Online,
                });
            }
        }

        rows
    }

    pub fn restore_focus_after_update(
        &mut self,
        prev_rows: &[SidebarRow],
        new_rows: &[SidebarRow],
    ) -> Option<SidebarRowId> {
        let Some(old_id) = self.focused_row_id.clone() else {
            let fallback = new_rows.first().map(SidebarRow::id);
            self.focused_row_id.clone_from(&fallback);
            return fallback;
        };
        if new_rows.iter().any(|r| r.id() == old_id) {
            return Some(old_id);
        }
        let new_ids: BTreeSet<SidebarRowId> = new_rows.iter().map(SidebarRow::id).collect();
        let old_idx = prev_rows.iter().position(|r| r.id() == old_id);

        let fallback = if let Some(idx) = old_idx {
            let old_row = &prev_rows[idx];
            prev_rows[idx + 1..]
                .iter()
                .filter(|r| Self::same_sibling_scope(old_row, r))
                .map(SidebarRow::id)
                .find(|id| new_ids.contains(id))
                .or_else(|| {
                    prev_rows[..idx]
                        .iter()
                        .rev()
                        .filter(|r| Self::same_sibling_scope(old_row, r))
                        .map(SidebarRow::id)
                        .find(|id| new_ids.contains(id))
                })
                .or_else(|| new_rows.first().map(SidebarRow::id))
        } else {
            new_rows.first().map(SidebarRow::id)
        };

        self.focused_row_id.clone_from(&fallback);
        self.last_focused_announcement =
            Some(format!("Focused item removed; moved focus to {fallback:?}"));
        fallback
    }

    #[must_use]
    pub fn format_cost_usage(usage: &InspectorCostUsage) -> String {
        match (usage.cost_status, usage.amount_micros) {
            (CostStatusWire::Unreported, _) | (_, None) => {
                "unavailable (provider-unreported)".to_string()
            }
            (CostStatusWire::Reported, Some(micros)) => {
                let dollars = micros / 1_000_000;
                let cents = (micros % 1_000_000) / 10_000;
                format!(
                    "${dollars}.{cents:02} ({} in / {} out)",
                    usage.input_tokens, usage.output_tokens
                )
            }
        }
    }

    #[must_use]
    pub fn format_routing_receipt_chip(receipt: &RoutingReceipt, hidden: bool) -> String {
        if hidden || matches!(receipt.status, RoutingReceiptStatus::Revoked) {
            return "[Routing unavailable]".to_string();
        }
        let target = receipt.project_label.as_deref().unwrap_or("unassigned");
        let status = match receipt.status {
            RoutingReceiptStatus::PendingProject => "pending_project",
            RoutingReceiptStatus::Triaged => "triaged",
            RoutingReceiptStatus::Dispatched => "dispatched",
            RoutingReceiptStatus::Superseded => "superseded",
            RoutingReceiptStatus::Revoked => "revoked",
        };
        format!("[→ {target} · {status} · inspect|m]")
    }

    #[must_use]
    pub fn format_workload_badge(waiting: u32, in_progress: u32, is_lead: bool) -> String {
        if is_lead {
            return "☆".to_string();
        }
        if waiting > 0 {
            format!("△{waiting} [{in_progress}]")
        } else {
            format!("[{in_progress}]")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_bot_pane_widths_match_spec() {
        // Mode 1 (worker direct chat): 232|420|360 @1014, 232|686|360 @1280, 232|846|360 @1440
        let w1014 = BotPaneWidths::compute(1014.0, BotViewMode::WorkerDirectChat);
        assert_eq!(
            (w1014.sidebar_pt, w1014.middle_pt, w1014.right_pt),
            (232.0, 420.0, 360.0)
        );
        assert!(!w1014.overlay_drawer && !w1014.master_detail_reversed);

        let w1280 = BotPaneWidths::compute(1280.0, BotViewMode::WorkerDirectChat);
        assert_eq!(
            (w1280.sidebar_pt, w1280.middle_pt, w1280.right_pt),
            (232.0, 686.0, 360.0)
        );

        let w1440 = BotPaneWidths::compute(1440.0, BotViewMode::WorkerDirectChat);
        assert_eq!(
            (w1440.sidebar_pt, w1440.middle_pt, w1440.right_pt),
            (232.0, 846.0, 360.0)
        );

        // Mode 2 / 3b (no-chat master-detail): reversed 232|360|420 @1014, 232|360|686 @1280
        let m2 = BotPaneWidths::compute(1014.0, BotViewMode::WorkerNoChat);
        assert_eq!(
            (m2.sidebar_pt, m2.middle_pt, m2.right_pt),
            (232.0, 360.0, 420.0)
        );
        assert!(m2.master_detail_reversed);

        let m3b = BotPaneWidths::compute(1280.0, BotViewMode::LeadNoChat);
        assert_eq!(
            (m3b.sidebar_pt, m3b.middle_pt, m3b.right_pt),
            (232.0, 360.0, 686.0)
        );
        assert!(m3b.master_detail_reversed);

        // Mode 3a (lead direct chat): 50/50 split at >=1280 (232|523|523 @1280, 232|603|603 @1440)
        let l1280 = BotPaneWidths::compute(1280.0, BotViewMode::LeadDirectChat);
        assert_eq!(
            (l1280.sidebar_pt, l1280.middle_pt, l1280.right_pt),
            (232.0, 523.0, 523.0)
        );
        assert!(l1280.lead_kanban_split);

        let l1440 = BotPaneWidths::compute(1440.0, BotViewMode::LeadDirectChat);
        assert_eq!(
            (l1440.sidebar_pt, l1440.middle_pt, l1440.right_pt),
            (232.0, 603.0, 603.0)
        );
        assert!(l1440.lead_kanban_split);

        let l1014 = BotPaneWidths::compute(1014.0, BotViewMode::LeadDirectChat);
        assert_eq!(
            (l1014.sidebar_pt, l1014.middle_pt, l1014.right_pt),
            (232.0, 420.0, 360.0)
        );
        assert!(!l1014.lead_kanban_split);

        // 653 pt: 232|420; 652 pt: overlay drawer
        let w653 = BotPaneWidths::compute(653.0, BotViewMode::WorkerDirectChat);
        assert_eq!(
            (w653.sidebar_pt, w653.middle_pt, w653.right_pt),
            (232.0, 420.0, 0.0)
        );
        assert!(!w653.overlay_drawer);

        let w652 = BotPaneWidths::compute(652.0, BotViewMode::WorkerDirectChat);
        assert_eq!(
            (w652.sidebar_pt, w652.middle_pt, w652.right_pt),
            (0.0, 652.0, 0.0)
        );
        assert!(w652.overlay_drawer);
    }

    #[test]
    fn desktop_unreported_cost_not_zero() {
        let unreported = InspectorCostUsage {
            cost_status: CostStatusWire::Unreported,
            amount_micros: None,
            input_tokens: 0,
            output_tokens: 0,
        };
        assert_eq!(
            ProfilesSpacesState::format_cost_usage(&unreported),
            "unavailable (provider-unreported)"
        );
    }
}
