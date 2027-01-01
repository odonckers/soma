//! Application state, draft isolation, bounded run logs, approval locks, and navigation stack.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use synapse::handshake::Capability;
use synapse::ids::{
    ApprovalId, BotId, CommandId, HostId, IssueId, ItemId, ProjectId, QualifiedAddress, RunId,
    Sequence, SessionId, ThreadId, Timestamp, TurnId, WorkspaceId,
};
use synapse::replay::{DenseRunLogTracker, ResyncReason, RunLogStep};
use synapse::somad::{
    ActivityEntry, ApprovalDecision, ApprovalRecord, ApprovalState, AutopilotRecord, BotDescriptor,
    GatewayDocSummary, HandoffDirection, HostDescriptor, InboxItem, IssueComment, IssuePriority,
    IssueRecord, PeerHandoffRecord, Presence, ProjectChatBinding, ProjectRecord, RunLogLine,
    SessionRecord, SomadEvent, SomadSnapshot, SquadRecord, TaskRunRecord, TransitionPreview,
    TurnDeltaFrame, TurnRecord, WorkflowColumn, WorkflowDefinition, WorkspaceRecord,
};
use synapse::visibility::Origin;
use unicode_segmentation::UnicodeSegmentation;

/// Canonical sidebar order (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavItem {
    Inbox,
    Approvals,
    Chat,
    Docs,
    Views,
    PinnedProjects,
    AllProjects,
    AgentsSquads,
    Autopilot,
    Settings,
}

impl NavItem {
    pub const ALL: [Self; 10] = [
        Self::Inbox,
        Self::Approvals,
        Self::Chat,
        Self::Docs,
        Self::Views,
        Self::PinnedProjects,
        Self::AllProjects,
        Self::AgentsSquads,
        Self::Autopilot,
        Self::Settings,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Approvals => "Approvals",
            Self::Chat => "Chat",
            Self::Docs => "Docs / Vaults",
            Self::Views => "Views",
            Self::PinnedProjects => "Pinned",
            Self::AllProjects => "All Projects",
            Self::AgentsSquads => "Agents & Squads",
            Self::Autopilot => "Autopilot",
            Self::Settings => "Settings",
        }
    }
}

/// Active focus pane in Wide 3-pane mode (§4.1 & §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FocusPane {
    Sidebar,
    Main,
    Inspector,
}

/// Main / primary view displayed in the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MainView {
    Inbox,
    Approvals,
    ProjectChat,
    FocusedIssues,
    Chat,
    Docs,
    Views,
    Projects,
    AgentsSquads,
    Autopilot,
    Settings,
    BotView,
    NodePanel,
}

impl MainView {
    pub const fn title(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Approvals => "Approvals",
            Self::ProjectChat => "Projects",
            Self::FocusedIssues => "Issues",
            Self::Chat => "Chat",
            Self::Docs => "Docs / Vaults",
            Self::Views => "Views",
            Self::Projects => "All Projects",
            Self::AgentsSquads => "Agents & Squads",
            Self::Autopilot => "Autopilot",
            Self::Settings => "Settings",
            Self::BotView => "Bot",
            Self::NodePanel => "Node Panel",
        }
    }
}

/// Companion / right-inspector content (§6.3, never a 4th pane).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectorView {
    IssuesCompanion,
    OverviewCompanion,
    IssueDetail {
        issue_id: IssueId,
        /// `true` if opened from `IssuesCompanion` so Back restores the companion.
        from_companion: bool,
    },
    RunLog {
        run_id: RunId,
        issue_id: IssueId,
        from_companion: bool,
    },
    ApprovalReview {
        approval_id: ApprovalId,
    },
}

/// List vs. Board display mode for Issues (§6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssuesLayout {
    List,
    Board,
}

impl IssuesLayout {
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::List => Self::Board,
            Self::Board => Self::List,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::List => "List",
            Self::Board => "Board",
        }
    }
}

/// Inbox filter tab (§6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboxTab {
    Inbox,
    Snoozed,
    Archived,
}

impl InboxTab {
    pub const ALL: [Self; 3] = [Self::Inbox, Self::Snoozed, Self::Archived];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Inbox => "Inbox",
            Self::Snoozed => "Snoozed",
            Self::Archived => "Archived",
        }
    }
}

/// Built-in Views filter (§6.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViewsFilter {
    AllIssues,
    MyIssues,
    Working,
}

impl ViewsFilter {
    pub const ALL: [Self; 3] = [Self::AllIssues, Self::MyIssues, Self::Working];

    pub const fn label(self) -> &'static str {
        match self {
            Self::AllIssues => "All Issues",
            Self::MyIssues => "My Issues",
            Self::Working => "Working",
        }
    }
}

/// Connection health displayed in the header and Settings (§6.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnBadge {
    Connecting,
    Connected {
        host_name: String,
        host_id: HostId,
        principal: String,
        role: String,
    },
    Reconnecting {
        attempt: usize,
        last_error: String,
    },
    Denied {
        reason: String,
    },
    Offline {
        reason: String,
    },
}

impl ConnBadge {
    pub const fn short_label(&self) -> &'static str {
        match self {
            Self::Connecting => "CONNECTING",
            Self::Connected { .. } => "ONLINE",
            Self::Reconnecting { .. } => "RECONNECTING",
            Self::Denied { .. } => "DENIED",
            Self::Offline { .. } => "OFFLINE",
        }
    }
}

/// Draft storage key isolating private drafts by account, profile, origin host, workspace, session, thread (§3.8 & §6.6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DraftKey {
    pub account_id: String,
    pub profile_id: Option<uuid::Uuid>,
    pub host_id: HostId,
    pub workspace_id: WorkspaceId,
    pub session_id: SessionId,
    pub thread_id: ThreadId,
}

/// Delivery state of a submitted chat message or comment (§6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryState {
    Idle,
    Sending {
        command_id: CommandId,
        text: String,
        sent_after_seq: Sequence,
    },
    Delivered {
        turn_id: TurnId,
        sequence: Sequence,
    },
    Rejected {
        message: String,
    },
    Unknown {
        command_id: CommandId,
        text: String,
        sent_after_seq: Sequence,
        message: String,
    },
}

/// Focus position inside the Approval Review screen (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalFocus {
    /// Neutral initial landing control (never Approve or Deny).
    Defer,
    Approve,
    Deny,
}

/// Focus position inside the two-step Approval confirmation dialog (§8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmFocus {
    /// Always focused first on entering confirmation.
    Back,
    Confirm,
}

/// Active approval review sheet state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalReviewState {
    pub approval_id: ApprovalId,
    pub opened_revision: u64,
    pub opened_host_id: HostId,
    pub opened_scope: String,
    pub opened_principal: String,
    pub focus: ApprovalFocus,
    pub confirm: Option<(ApprovalDecision, ConfirmFocus)>,
    pub stale_reason: Option<String>,
    pub impact_scroll: usize,
}

/// Single-flight lock preserved across Esc dismissal and reopening until reconciled (§8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalLock {
    pub command_id: CommandId,
    pub decision: ApprovalDecision,
    pub base_revision: u64,
    pub in_flight: bool,
    pub unknown_outcome: bool,
    pub message: Option<String>,
}

/// Move / transition preview modal state (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionModal {
    pub issue_id: IssueId,
    pub base_revision: u64,
    pub targets: Vec<WorkflowColumn>,
    pub cursor: usize,
    pub preview: Option<TransitionPreview>,
    pub loading_preview: bool,
    pub focus_confirm: bool,
    pub error: Option<String>,
}

/// Create Issue modal state (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateIssueModal {
    pub project_id: ProjectId,
    pub title: String,
    pub description: String,
    pub priority: IssuePriority,
    pub parent_id: Option<IssueId>,
    pub stage: Option<u32>,
    pub active_field: usize, // 0=title, 1=description, 2=priority, 3=parent
    pub error: Option<String>,
}

/// Peer handoff creation modal state (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffModal {
    pub issue_id: IssueId,
    pub to_address: String,
    pub direction: HandoffDirection,
    pub active_field: usize, // 0=to, 1=direction
    pub error: Option<String>,
}

/// Unified command / quick jump entry (§5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteEntry {
    pub id_prefix: String,
    pub title: String,
    pub kind: String,
    pub provenance: String,
    pub action: PaletteAction,
    pub recency: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteAction {
    Nav(MainView),
    OpenWorkspace(WorkspaceId),
    OpenProject(ProjectId),
    OpenIssue(IssueId),
    OpenSession(ThreadId),
    OpenApproval(ApprovalId),
    SetIssuesLayout(IssuesLayout),
    ToggleInspector,
    Quit,
}

/// Active modal overlay (highest input precedence per §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalOverlay {
    Palette {
        query: String,
        cursor: usize,
        invoking_focus: FocusPane,
    },
    Help,
    Move(TransitionModal),
    CreateIssue(CreateIssueModal),
    CommentCompose {
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        text: String,
        error: Option<String>,
    },
    CreateHandoff(HandoffModal),
    GoChord,
}

/// Saved view anchor for Back / Esc restoration (§3.8 & §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavSnapshot {
    pub main_view: MainView,
    pub inspector: InspectorView,
    pub inspector_open: bool,
    pub focus: FocusPane,
    pub inbox_cursor: usize,
    pub inbox_scroll: usize,
    pub issue_cursor: usize,
    pub issue_scroll: usize,
    pub selected_issue_id: Option<IssueId>,
    pub selected_lane: usize,
    pub filter_query: String,
    pub layout: IssuesLayout,
}

/// Bounded per-run log buffer with head eviction, gap tracking, and frozen scrollback (§8.1).
#[derive(Debug, Clone)]
pub struct BoundedRunLog {
    pub run: Option<TaskRunRecord>,
    pub max_lines: usize,
    pub lines: VecDeque<RunLogLine>,
    pub evicted_through: u64,
    pub peak_buffered: usize,
    pub follow: bool,
    pub scroll_offset_from_bottom: usize,
    /// Bottom-most visible `run_seq` while paused so new appends never shift the viewport.
    pub anchor_seq: Option<u64>,
    pub new_events_while_paused: usize,
    tracker: DenseRunLogTracker,
}

impl BoundedRunLog {
    pub fn new(max_lines: usize) -> Self {
        Self {
            run: None,
            max_lines: max_lines.max(1),
            lines: VecDeque::new(),
            evicted_through: 0,
            peak_buffered: 0,
            follow: true,
            scroll_offset_from_bottom: 0,
            anchor_seq: None,
            new_events_while_paused: 0,
            tracker: DenseRunLogTracker::new(),
        }
    }

    pub fn apply_snapshot(
        &mut self,
        run: TaskRunRecord,
        lines: Vec<RunLogLine>,
        evicted_through: u64,
    ) {
        self.run = Some(run);
        self.evicted_through = evicted_through;
        self.tracker = DenseRunLogTracker::new();
        self.tracker.evict_through(evicted_through);
        self.lines.clear();
        for line in lines {
            if matches!(
                self.tracker.observe(line.run_seq),
                RunLogStep::Apply | RunLogStep::Gap { .. }
            ) {
                self.push_line_bounded(line);
            }
        }
    }

    pub fn push_event(&mut self, line: RunLogLine) -> Option<(u64, u64)> {
        let step = self.tracker.observe(line.run_seq);
        match step {
            RunLogStep::Duplicate => None,
            RunLogStep::Apply => {
                self.push_line_bounded(line);
                if !self.follow {
                    self.new_events_while_paused += 1;
                }
                None
            }
            RunLogStep::Gap { start, end } => {
                self.push_line_bounded(line);
                if !self.follow {
                    self.new_events_while_paused += 1;
                }
                Some((start, end))
            }
        }
    }

    fn push_line_bounded(&mut self, line: RunLogLine) {
        // Maintain sorted insertion order only if out-of-order backfill arrives.
        if self
            .lines
            .back()
            .is_some_and(|last| last.run_seq > line.run_seq)
        {
            let pos = self
                .lines
                .iter()
                .position(|existing| existing.run_seq > line.run_seq)
                .unwrap_or(self.lines.len());
            self.lines.insert(pos, line);
        } else {
            self.lines.push_back(line);
        }
        while self.lines.len() > self.max_lines {
            if let Some(evicted) = self.lines.pop_front() {
                if evicted.run_seq > self.evicted_through {
                    self.evicted_through = evicted.run_seq;
                    self.tracker.evict_through(evicted.run_seq);
                }
                if !self.follow
                    && let Some(anchor) = self.anchor_seq
                    && anchor <= evicted.run_seq
                {
                    // Anchor line was evicted; clamp to oldest retained line.
                    self.anchor_seq = self.lines.front().map(|l| l.run_seq);
                }
            }
        }
        if self.lines.len() > self.peak_buffered {
            self.peak_buffered = self.lines.len();
        }
    }

    pub fn scroll_up(&mut self, amount: usize) {
        if self.lines.is_empty() {
            return;
        }
        let max_off = self.lines.len().saturating_sub(1);
        let cur_idx = if let Some(anchor) = self.anchor_seq {
            self.lines
                .iter()
                .rposition(|l| l.run_seq <= anchor)
                .unwrap_or(0)
        } else {
            self.lines.len().saturating_sub(1)
        };
        let next_idx = cur_idx.saturating_sub(amount);
        self.anchor_seq = self.lines.get(next_idx).map(|l| l.run_seq);
        self.scroll_offset_from_bottom = max_off.saturating_sub(next_idx);
        if self.scroll_offset_from_bottom > 0 {
            self.follow = false;
        }
    }

    pub fn scroll_down(&mut self, amount: usize) {
        if self.lines.is_empty() {
            return;
        }
        let last_idx = self.lines.len().saturating_sub(1);
        let cur_idx = if let Some(anchor) = self.anchor_seq {
            self.lines
                .iter()
                .rposition(|l| l.run_seq <= anchor)
                .unwrap_or(0)
        } else {
            last_idx
        };
        let next_idx = cur_idx.saturating_add(amount).min(last_idx);
        if next_idx >= last_idx {
            self.resume_follow();
        } else {
            self.anchor_seq = self.lines.get(next_idx).map(|l| l.run_seq);
            self.scroll_offset_from_bottom = last_idx.saturating_sub(next_idx);
        }
    }

    pub fn resume_follow(&mut self) {
        self.follow = true;
        self.scroll_offset_from_bottom = 0;
        self.anchor_seq = None;
        self.new_events_while_paused = 0;
    }

    pub fn missing_ranges(&self) -> &[(u64, u64)] {
        self.tracker.missing_ranges()
    }

    pub fn unavailable_count(&self) -> u64 {
        self.tracker.unavailable_count()
    }

    /// Returns visible lines (newest-at-bottom window) plus optional inline gap notices.
    pub fn visible_entries(&self, height: usize) -> Vec<String> {
        if height == 0 {
            return Vec::new();
        }
        let mut all: Vec<String> = Vec::with_capacity(self.lines.len() + 4);
        let mut seq_by_row: Vec<Option<u64>> = Vec::with_capacity(self.lines.len() + 4);
        if self.evicted_through > 0 {
            all.push(format!(
                "-- {} earlier lines evicted (cap {}) --",
                self.evicted_through, self.max_lines
            ));
            seq_by_row.push(None);
        }
        let missing = self.tracker.missing_ranges();
        let mut prev_seq = self.evicted_through;
        for line in &self.lines {
            for (s, e) in missing {
                if *s > prev_seq && *s < line.run_seq {
                    let count = e.saturating_sub(*s).saturating_add(1);
                    all.push(format!("-- {count} events unavailable (seq {s}..={e}) --"));
                    seq_by_row.push(None);
                }
            }
            all.push(format!("#{} [{}] {}", line.run_seq, line.stream, line.text));
            seq_by_row.push(Some(line.run_seq));
            prev_seq = line.run_seq;
        }
        let total = all.len();
        let end = if !self.follow
            && let Some(anchor) = self.anchor_seq
        {
            seq_by_row
                .iter()
                .rposition(|s| s.is_some_and(|n| n <= anchor))
                .map_or(total, |idx| idx + 1)
        } else {
            total
        };
        let start = end.saturating_sub(height);
        all[start..end].to_vec()
    }
}

/// Undo record for deferred inbox archive/done actions (§6.2).
#[derive(Debug, Clone)]
pub struct InboxUndo {
    pub issue_id: IssueId,
    pub previous: InboxItem,
    pub at: Instant,
    /// `true` while the server `Archive` RPC has not yet been dispatched.
    pub deferred: bool,
}

/// Complete Soma TUI application state.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct App {
    pub running: bool,
    pub account_id: String,
    pub endpoint_label: String,
    pub transport_label: String,
    pub conn: ConnBadge,
    pub negotiated_capabilities: BTreeSet<Capability>,
    pub max_log_lines: usize,

    // Terminal size captured on render/resize
    pub cols: u16,
    pub rows: u16,

    // Navigation & focus
    pub sidebar_cursor: usize,
    pub focus: FocusPane,
    pub main_view: MainView,
    pub inspector: InspectorView,
    pub inspector_open: bool,
    pub back_stack: Vec<NavSnapshot>,
    pub modal: Option<ModalOverlay>,

    // Transient mode flags
    pub compose_active: bool,
    pub filter_active: bool,
    pub filter_query: String,
    pub status_banner: Option<(String, bool)>, // (message, is_error)
    pub last_synced_seq: Option<Sequence>,

    // Live projections from `somad`
    pub hosts: BTreeMap<HostId, HostDescriptor>,
    pub bots: BTreeMap<BotId, BotDescriptor>,
    pub workspaces: Vec<WorkspaceRecord>,
    pub active_workspace_id: Option<WorkspaceId>,
    pub projects: Vec<ProjectRecord>,
    pub pinned_project_ids: BTreeSet<ProjectId>,
    pub active_project_id: Option<ProjectId>,
    pub workflows: BTreeMap<ProjectId, WorkflowDefinition>,
    pub issues: BTreeMap<IssueId, IssueRecord>,
    pub comments_by_issue: BTreeMap<IssueId, Vec<IssueComment>>,
    pub runs_by_issue: BTreeMap<IssueId, BTreeMap<RunId, TaskRunRecord>>,
    pub run_logs: BTreeMap<RunId, BoundedRunLog>,
    pub handoffs: BTreeMap<ItemId, PeerHandoffRecord>,
    pub inbox: BTreeMap<IssueId, InboxItem>,
    pub inbox_tab: InboxTab,
    pub inbox_cursor: usize,
    pub inbox_scroll: usize,
    pub inbox_undo: Option<InboxUndo>,
    pub approvals: BTreeMap<ApprovalId, ApprovalRecord>,
    pub approval_locks: BTreeMap<ApprovalId, ApprovalLock>,
    pub approval_review: Option<ApprovalReviewState>,
    pub approval_cursor: usize,
    pub sessions: Vec<SessionRecord>,
    pub active_thread_id: Option<ThreadId>,
    /// Authoritative mapping from project ID to its Lead Agent thread ID.
    pub project_threads: BTreeMap<ProjectId, ThreadId>,
    /// Node-verified private project chat bindings paired with their owning session record.
    pub project_chats: BTreeMap<ProjectId, (ProjectChatBinding, SessionRecord)>,
    pub turns_by_thread: BTreeMap<ThreadId, Vec<TurnRecord>>,
    pub streaming_by_thread: BTreeMap<ThreadId, BTreeMap<(TurnId, ItemId), String>>,
    pub squads: Vec<SquadRecord>,
    pub autopilots: Vec<AutopilotRecord>,
    pub activity: Vec<ActivityEntry>,

    // Docs / Vaults (via EngramDocGateway)
    pub doc_mounts: Vec<String>,
    pub docs: Vec<GatewayDocSummary>,
    pub docs_unavailable: Option<String>,
    pub docs_cursor: usize,

    // Selection & scroll
    pub issues_layout: IssuesLayout,
    pub issue_cursor: usize,
    pub issue_scroll: usize,
    pub selected_issue_id: Option<IssueId>,
    pub selected_lane: usize,
    pub views_filter: ViewsFilter,
    pub chat_cursor: usize,
    pub chat_scroll: usize,
    pub agents_cursor: usize,
    pub autopilot_cursor: usize,
    pub projects_cursor: usize,
    pub recency_counter: u64,
    pub recency_by_id: BTreeMap<String, u64>,

    // Drafts isolated by (account, host, workspace, session, thread)
    pub drafts: BTreeMap<DraftKey, String>,
    pub deliveries: BTreeMap<DraftKey, DeliveryState>,
    /// Issue comment reply drafts preserved across cancel/rejection (§5.3).
    pub comment_drafts: BTreeMap<(IssueId, Option<ItemId>), String>,
    pub pending_comments: BTreeMap<CommandId, (IssueId, Option<ItemId>, String)>,
    /// Preserved `CommandId` per `(issue_id, parent_comment_id, body)` for idempotent retry (#4).
    pub comment_cmd_ids: BTreeMap<(IssueId, Option<ItemId>, String), CommandId>,
    /// Preserved `CreateIssue` modal form per project across cancel/rejection (#7).
    pub create_issue_drafts: BTreeMap<ProjectId, CreateIssueModal>,
    /// In-flight `ApplyInboxMutation` operations keyed by `CommandId` (cleared on reset, #1).
    pub pending_inbox: BTreeSet<CommandId>,
    /// In-flight `Archive` mutations mapping `CommandId -> IssueId` so denial restores visibility.
    pub pending_archive_ids: BTreeMap<CommandId, IssueId>,
    /// In-flight `TransitionIssue` operations keyed by `CommandId` (cleared on reset).
    pub pending_transitions: BTreeSet<CommandId>,
    /// In-flight `SendChat` operations keyed by `CommandId` (cleared on reset).
    pub pending_chats: BTreeSet<CommandId>,
    /// In-flight peer handoff operations keyed by `CommandId` (cleared on reset).
    pub pending_handoffs: BTreeSet<CommandId>,
    /// Epoch counter incremented on every `StateReset` / `VisibilityRevoked`.
    pub reset_epoch: u64,
    /// Epoch captured when `RefreshAll` / `Connected` authorized a `SessionsListed` response.
    pub pending_refresh_epoch: Option<u64>,
    /// In-flight `CreateIssue` operations keyed by `CommandId` (cleared on reset, #2 & #4).
    pub pending_creates: BTreeMap<CommandId, (ProjectId, String, String, IssuePriority)>,
    /// Preserved `CommandId` per `(project_id, title, description, priority_tag)` for idempotent retry (#4).
    pub create_issue_cmd_ids: BTreeMap<(ProjectId, String, String, u8), CommandId>,

    // Gap / reconnect notice
    pub stream_gap_notice: Option<String>,
    pub last_search_latency_ms: Option<u128>,
    pub search_latencies_ms: Vec<u128>,

    // Profiles, Spaces, Team-Folder sidebar & Bot View state (ADR-0012 / OOS-40)
    pub ps: crate::profiles_spaces::ProfilesSpacesState,
}

impl App {
    pub fn new(
        account_id: impl Into<String>,
        endpoint_label: impl Into<String>,
        transport_label: impl Into<String>,
        max_log_lines: usize,
    ) -> Self {
        Self {
            running: true,
            account_id: account_id.into(),
            endpoint_label: endpoint_label.into(),
            transport_label: transport_label.into(),
            conn: ConnBadge::Connecting,
            negotiated_capabilities: BTreeSet::new(),
            max_log_lines: max_log_lines.max(1),
            cols: 120,
            rows: 36,
            sidebar_cursor: 0,
            focus: FocusPane::Main,
            main_view: MainView::Inbox,
            inspector: InspectorView::IssuesCompanion,
            inspector_open: true,
            back_stack: Vec::new(),
            modal: None,
            compose_active: false,
            filter_active: false,
            filter_query: String::new(),
            status_banner: None,
            last_synced_seq: None,
            hosts: BTreeMap::new(),
            bots: BTreeMap::new(),
            workspaces: Vec::new(),
            active_workspace_id: None,
            projects: Vec::new(),
            pinned_project_ids: BTreeSet::new(),
            active_project_id: None,
            workflows: BTreeMap::new(),
            issues: BTreeMap::new(),
            comments_by_issue: BTreeMap::new(),
            runs_by_issue: BTreeMap::new(),
            run_logs: BTreeMap::new(),
            handoffs: BTreeMap::new(),
            inbox: BTreeMap::new(),
            inbox_tab: InboxTab::Inbox,
            inbox_cursor: 0,
            inbox_scroll: 0,
            inbox_undo: None,
            approvals: BTreeMap::new(),
            approval_locks: BTreeMap::new(),
            approval_review: None,
            approval_cursor: 0,
            sessions: Vec::new(),
            active_thread_id: None,
            project_threads: BTreeMap::new(),
            project_chats: BTreeMap::new(),
            turns_by_thread: BTreeMap::new(),
            streaming_by_thread: BTreeMap::new(),
            squads: Vec::new(),
            autopilots: Vec::new(),
            activity: Vec::new(),
            doc_mounts: Vec::new(),
            docs: Vec::new(),
            docs_unavailable: None,
            docs_cursor: 0,
            issues_layout: IssuesLayout::List,
            issue_cursor: 0,
            issue_scroll: 0,
            selected_issue_id: None,
            selected_lane: 0,
            views_filter: ViewsFilter::AllIssues,
            chat_cursor: 0,
            chat_scroll: 0,
            agents_cursor: 0,
            autopilot_cursor: 0,
            projects_cursor: 0,
            recency_counter: 0,
            recency_by_id: BTreeMap::new(),
            drafts: BTreeMap::new(),
            deliveries: BTreeMap::new(),
            comment_drafts: BTreeMap::new(),
            pending_comments: BTreeMap::new(),
            comment_cmd_ids: BTreeMap::new(),
            create_issue_drafts: BTreeMap::new(),
            pending_inbox: BTreeSet::new(),
            pending_archive_ids: BTreeMap::new(),
            pending_transitions: BTreeSet::new(),
            pending_chats: BTreeSet::new(),
            pending_handoffs: BTreeSet::new(),
            reset_epoch: 0,
            pending_refresh_epoch: Some(0),
            pending_creates: BTreeMap::new(),
            create_issue_cmd_ids: BTreeMap::new(),
            stream_gap_notice: None,
            last_search_latency_ms: None,
            search_latencies_ms: Vec::new(),
            ps: crate::profiles_spaces::ProfilesSpacesState::default(),
        }
    }

    /// True when the terminal is below the `60x16` minimum usable size (§4.1).
    pub fn is_undersized(&self) -> bool {
        self.cols < 60 || self.rows < 16
    }

    /// Active mode label shown in header and key bar (§5.4).
    pub fn mode_label(&self) -> &'static str {
        if self.modal.is_some() {
            "MODAL"
        } else if self.approval_review.is_some()
            || matches!(self.inspector, InspectorView::ApprovalReview { .. })
                && self.main_view == MainView::Approvals
        {
            "REVIEW"
        } else if self.compose_active {
            "COMPOSE"
        } else if self.filter_active {
            "FILTER"
        } else {
            "BROWSE"
        }
    }

    pub fn active_host_id(&self) -> Option<HostId> {
        match &self.conn {
            ConnBadge::Connected { host_id, .. } => Some(*host_id),
            _ => self.hosts.keys().next().copied(),
        }
    }

    pub fn active_principal(&self) -> &str {
        match &self.conn {
            ConnBadge::Connected { principal, .. } => principal.as_str(),
            _ => self.account_id.as_str(),
        }
    }

    pub fn active_workspace(&self) -> Option<&WorkspaceRecord> {
        self.active_workspace_id
            .and_then(|id| self.workspaces.iter().find(|w| w.workspace_id == id))
    }

    pub fn active_project(&self) -> Option<&ProjectRecord> {
        self.active_project_id
            .and_then(|id| self.projects.iter().find(|p| p.project_id == id))
    }

    pub fn bind_project_thread(&mut self, project_id: ProjectId, thread_id: ThreadId) {
        self.project_threads.insert(project_id, thread_id);
    }

    pub fn upsert_project_chat(&mut self, binding: ProjectChatBinding, session: SessionRecord) {
        let matches_current = self
            .projects
            .iter()
            .find(|p| p.project_id == binding.project_id)
            .and_then(|p| p.private_chat.as_ref())
            .is_some_and(|cur| {
                cur.session_id == binding.session_id
                    && cur.thread_id == binding.thread_id
                    && cur.lead_bot_id == binding.lead_bot_id
                    && cur.policy_generation == binding.policy_generation
            });
        if !matches_current {
            return;
        }
        self.project_threads
            .insert(binding.project_id, binding.thread_id);
        self.project_chats
            .insert(binding.project_id, (binding, session));
    }

    pub fn active_session(&self) -> Option<&SessionRecord> {
        if self.main_view == MainView::ProjectChat {
            let pid = self.active_project_id?;
            return self.project_chats.get(&pid).map(|(_, session)| session);
        }
        if self.main_view == MainView::BotView {
            let binding = self.ps.verified_open_bot_binding()?;
            return self
                .sessions
                .iter()
                .find(|s| s.thread_id == binding.thread_id);
        }
        self.active_thread_id
            .and_then(|tid| self.sessions.iter().find(|s| s.thread_id == tid))
            .or_else(|| self.sessions.first())
    }

    pub fn current_draft_key(&self) -> Option<DraftKey> {
        let workspace_id = self.active_workspace().map(|w| w.workspace_id)?;
        if self.main_view == MainView::BotView {
            let (host_id, _bot_id) = self.ps.open_bot?;
            let binding = self.ps.verified_open_bot_binding()?;
            return Some(DraftKey {
                account_id: self.account_id.clone(),
                profile_id: self.ps.active_profile_id,
                host_id,
                workspace_id,
                session_id: binding.session_id,
                thread_id: binding.thread_id,
            });
        }
        let host_id = self.active_host_id()?;
        let session = self.active_session()?;
        Some(DraftKey {
            account_id: self.account_id.clone(),
            profile_id: self.ps.active_profile_id,
            host_id,
            workspace_id,
            session_id: session.session_id,
            thread_id: session.thread_id,
        })
    }

    /// Returns `true` when the active thread is hidden or sends are suspended under revocation.
    pub fn is_active_draft_quarantined(&self) -> bool {
        if self.ps.fence.sends_suspended || self.ps.fence.quarantine_active {
            return true;
        }
        self.current_draft_key()
            .is_some_and(|k| self.ps.fence.is_thread_quarantined(k.thread_id))
    }

    pub fn current_draft(&self) -> &str {
        if self.is_active_draft_quarantined() {
            return "";
        }
        self.current_draft_key()
            .and_then(|k| self.drafts.get(&k).map(String::as_str))
            .unwrap_or("")
    }

    pub fn current_draft_mut(&mut self) -> Option<&mut String> {
        let key = self.current_draft_key()?;
        Some(self.drafts.entry(key).or_default())
    }

    pub fn insert_draft_text(&mut self, text: &str) {
        if self.is_active_draft_quarantined() {
            return;
        }
        if let Some(d) = self.current_draft_mut() {
            d.push_str(text);
        }
    }

    /// Removes the last grapheme cluster (never splitting combining accents or emoji).
    pub fn pop_draft_grapheme(&mut self) {
        if self.is_active_draft_quarantined() {
            return;
        }
        if let Some(d) = self.current_draft_mut()
            && let Some(last) = d.graphemes(true).next_back()
        {
            let new_len = d.len() - last.len();
            d.truncate(new_len);
        }
    }

    pub fn current_delivery(&self) -> DeliveryState {
        self.current_draft_key()
            .and_then(|k| self.deliveries.get(&k).cloned())
            .unwrap_or(DeliveryState::Idle)
    }

    /// Audience label displayed directly above the composer (§6.6).
    pub fn current_audience_label(&self) -> String {
        if self.main_view == MainView::ProjectChat {
            let proj_name = self.active_project().map_or("project", |p| p.name.as_str());
            return match self.active_session() {
                Some(session) if session.peer_tainted => {
                    format!("Peer-tainted · {proj_name} · {}", session.title)
                }
                Some(_) => format!("Project: {proj_name} · Private Lead Agent"),
                None => format!("Unknown · no session mapped for {proj_name}"),
            };
        }
        let Some(session) = self.active_session() else {
            return "Unknown · no active session".to_owned();
        };
        if session.peer_tainted {
            return format!("Peer-tainted · {}", session.title);
        }
        format!("Private 1:1 · Only you & {}", session.title)
    }

    pub fn unread_inbox_count(&self) -> usize {
        self.inbox
            .values()
            .filter(|item| item.unread && !item.archived)
            .count()
    }

    pub fn pending_approvals_count(&self) -> usize {
        self.approvals
            .values()
            .filter(|a| a.state == ApprovalState::Pending)
            .count()
    }

    pub fn filtered_inbox_items(&self) -> Vec<&InboxItem> {
        let q = self.filter_query.to_ascii_lowercase();
        let deferred_id = self
            .inbox_undo
            .as_ref()
            .filter(|u| u.deferred)
            .map(|u| u.issue_id);
        let mut items: Vec<&InboxItem> = self
            .inbox
            .values()
            .filter(|item| {
                let pending_arch = deferred_id == Some(item.issue_id)
                    || self
                        .pending_archive_ids
                        .values()
                        .any(|id| *id == item.issue_id);
                match self.inbox_tab {
                    InboxTab::Inbox => {
                        !item.archived && !pending_arch && item.snoozed_until.is_none()
                    }
                    InboxTab::Snoozed => {
                        !item.archived && !pending_arch && item.snoozed_until.is_some()
                    }
                    InboxTab::Archived => item.archived || pending_arch,
                }
            })
            .filter(|item| {
                q.is_empty()
                    || item.issue_key.as_str().to_ascii_lowercase().contains(&q)
                    || item.title.to_ascii_lowercase().contains(&q)
            })
            .collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.latest_sequence));
        items
    }

    /// Workflow columns ordered strictly by project-defined `position` (§6.4).
    pub fn workflow_columns(&self, project_id: ProjectId) -> Vec<WorkflowColumn> {
        if let Some(wf) = self.workflows.get(&project_id) {
            let mut cols = wf.columns.clone();
            cols.sort_by_key(|c| c.position);
            return cols;
        }
        Vec::new()
    }

    pub fn filtered_issues(&self) -> Vec<&IssueRecord> {
        let q = self.filter_query.to_ascii_lowercase();
        let active_proj = if matches!(
            self.main_view,
            MainView::ProjectChat | MainView::FocusedIssues
        ) {
            self.active_project_id
        } else {
            None
        };
        let mut items: Vec<&IssueRecord> = self
            .issues
            .values()
            .filter(|i| active_proj.is_none_or(|pid| i.project_id == pid))
            .filter(|i| match (self.main_view, self.views_filter) {
                (MainView::Views, ViewsFilter::Working) => {
                    i.status.eq_ignore_ascii_case("in_progress")
                        || self.runs_by_issue.get(&i.issue_id).is_some_and(|runs| {
                            runs.values().any(|r| {
                                matches!(
                                    r.state,
                                    synapse::somad::RunState::Running
                                        | synapse::somad::RunState::Queued
                                )
                            })
                        })
                }
                _ => true,
            })
            .filter(|i| {
                q.is_empty()
                    || i.key.as_str().to_ascii_lowercase().contains(&q)
                    || i.title.to_ascii_lowercase().contains(&q)
                    || i.status.to_ascii_lowercase().contains(&q)
            })
            .collect();
        items.sort_by(|a, b| {
            let pos = |issue: &IssueRecord| -> u32 {
                self.workflows
                    .get(&issue.project_id)
                    .and_then(|wf| wf.columns.iter().find(|c| c.key == issue.status))
                    .map_or(u32::MAX, |c| c.position)
            };
            pos(a)
                .cmp(&pos(b))
                .then_with(|| a.key.as_str().cmp(b.key.as_str()))
        });
        items
    }

    /// Selects the currently highlighted issue by ID so toggling `v` preserves selection.
    pub fn sync_selected_issue_from_cursor(&mut self) {
        let list = self.filtered_issues();
        if let Some(issue) = list.get(self.issue_cursor) {
            self.selected_issue_id = Some(issue.issue_id);
        }
    }

    /// Restores `issue_cursor` to match `selected_issue_id` after layout/filter change.
    pub fn restore_issue_cursor_from_selected(&mut self) {
        let Some(sel) = self.selected_issue_id else {
            return;
        };
        let list = self.filtered_issues();
        if let Some(idx) = list.iter().position(|i| i.issue_id == sel) {
            self.issue_cursor = idx;
        }
    }

    pub fn push_nav_snapshot(&mut self) {
        self.back_stack.push(NavSnapshot {
            main_view: self.main_view,
            inspector: self.inspector.clone(),
            inspector_open: self.inspector_open,
            focus: self.focus,
            inbox_cursor: self.inbox_cursor,
            inbox_scroll: self.inbox_scroll,
            issue_cursor: self.issue_cursor,
            issue_scroll: self.issue_scroll,
            selected_issue_id: self.selected_issue_id,
            selected_lane: self.selected_lane,
            filter_query: self.filter_query.clone(),
            layout: self.issues_layout,
        });
        if self.back_stack.len() > 32 {
            self.back_stack.remove(0);
        }
    }

    pub fn pop_nav_snapshot(&mut self) -> bool {
        let Some(snap) = self.back_stack.pop() else {
            return false;
        };
        self.main_view = snap.main_view;
        self.inspector = snap.inspector;
        self.inspector_open = snap.inspector_open;
        self.focus = snap.focus;
        self.inbox_cursor = snap.inbox_cursor;
        self.inbox_scroll = snap.inbox_scroll;
        self.issue_cursor = snap.issue_cursor;
        self.issue_scroll = snap.issue_scroll;
        self.selected_issue_id = snap.selected_issue_id;
        self.selected_lane = snap.selected_lane;
        self.filter_query = snap.filter_query;
        self.issues_layout = snap.layout;
        // Re-anchor cursor to `selected_issue_id` so live inserts never retarget actions (#6).
        self.restore_issue_cursor_from_selected();
        true
    }

    pub fn set_banner(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_banner = Some((msg.into(), is_error));
    }

    pub fn record_recency(&mut self, key: String) {
        self.recency_counter += 1;
        self.recency_by_id.insert(key, self.recency_counter);
    }

    /// Ranked quick-jump palette entries (exact scoped ID → title prefix → recency, §5.2).
    #[allow(clippy::too_many_lines)]
    pub fn palette_entries(&self, query: &str) -> Vec<PaletteEntry> {
        let q = query.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        let ws_name = self
            .active_workspace()
            .map_or("workspace", |w| w.slug.as_str());

        for (label, view) in [
            ("Inbox", MainView::Inbox),
            ("Approvals", MainView::Approvals),
            ("Chat", MainView::Chat),
            ("Docs / Vaults", MainView::Docs),
            ("Views", MainView::Views),
            ("All Projects", MainView::Projects),
            ("Agents & Squads", MainView::AgentsSquads),
            ("Autopilot", MainView::Autopilot),
            ("Settings", MainView::Settings),
        ] {
            out.push(PaletteEntry {
                id_prefix: label.to_ascii_lowercase(),
                title: label.to_owned(),
                kind: "view".to_owned(),
                provenance: ws_name.to_owned(),
                action: PaletteAction::Nav(view),
                recency: *self.recency_by_id.get(label).unwrap_or(&0),
            });
        }

        for proj in &self.projects {
            out.push(PaletteEntry {
                id_prefix: proj.key_prefix.clone(),
                title: proj.name.clone(),
                kind: "project".to_owned(),
                provenance: ws_name.to_owned(),
                action: PaletteAction::OpenProject(proj.project_id),
                recency: *self
                    .recency_by_id
                    .get(&proj.project_id.to_string())
                    .unwrap_or(&0),
            });
        }

        for issue in self.issues.values() {
            out.push(PaletteEntry {
                id_prefix: issue.key.as_str().to_owned(),
                title: issue.title.clone(),
                kind: "issue".to_owned(),
                provenance: format!("{ws_name} · {}", issue.status),
                action: PaletteAction::OpenIssue(issue.issue_id),
                recency: *self
                    .recency_by_id
                    .get(&issue.issue_id.to_string())
                    .unwrap_or(&0),
            });
        }

        for session in &self.sessions {
            out.push(PaletteEntry {
                id_prefix: "chat".to_owned(),
                title: session.title.clone(),
                kind: "session".to_owned(),
                provenance: if session.peer_tainted {
                    "peer-tainted".to_owned()
                } else {
                    "local".to_owned()
                },
                action: PaletteAction::OpenSession(session.thread_id),
                recency: *self
                    .recency_by_id
                    .get(&session.thread_id.to_string())
                    .unwrap_or(&0),
            });
        }

        for approval in self.approvals.values() {
            out.push(PaletteEntry {
                id_prefix: approval.approval_id.to_string().chars().take(8).collect(),
                title: approval.requested_action.clone(),
                kind: "approval".to_owned(),
                provenance: format!("{:?}", approval.state),
                action: PaletteAction::OpenApproval(approval.approval_id),
                recency: 0,
            });
        }

        if q.is_empty() {
            out.sort_by_key(|e| {
                (
                    std::cmp::Reverse(e.recency),
                    e.kind.clone(),
                    e.title.clone(),
                )
            });
        } else {
            out.retain(|e| {
                e.id_prefix.to_ascii_lowercase().contains(&q)
                    || e.title.to_ascii_lowercase().contains(&q)
                    || e.kind.to_ascii_lowercase().contains(&q)
            });
            out.sort_by_key(|e| {
                let id_l = e.id_prefix.to_ascii_lowercase();
                let title_l = e.title.to_ascii_lowercase();
                let rank = if id_l == q {
                    0u8
                } else if id_l.starts_with(&q) {
                    1
                } else if title_l.starts_with(&q) {
                    2
                } else {
                    3
                };
                (rank, std::cmp::Reverse(e.recency), e.title.clone())
            });
        }
        out
    }

    // ---- Approval Safety (§8.2) ----

    /// Returns `true` if `approval` is expired relative to current wall-clock time or server state.
    pub fn is_approval_expired(approval: &ApprovalRecord) -> bool {
        if approval.state == ApprovalState::Expired {
            return true;
        }
        if let Ok(expiry) = time::OffsetDateTime::parse(
            approval.expires_at.as_str(),
            &time::format_description::well_known::Rfc3339,
        ) {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            return expiry.unix_timestamp() <= now_secs;
        }
        false
    }

    /// Opens an approval review with neutral initial focus (`Defer`) without stealing focus earlier.
    pub fn open_approval_review(&mut self, approval_id: ApprovalId) {
        let Some(approval) = self.approvals.get(&approval_id).cloned() else {
            return;
        };
        let state = ApprovalReviewState {
            approval_id,
            opened_revision: approval.revision,
            opened_host_id: approval.host_id,
            opened_scope: approval.scope,
            opened_principal: self.active_principal().to_owned(),
            focus: ApprovalFocus::Defer,
            confirm: None,
            stale_reason: None,
            impact_scroll: 0,
        };
        self.approval_review = Some(state);
        self.main_view = MainView::Approvals;
        self.inspector = InspectorView::ApprovalReview { approval_id };
        self.inspector_open = true;
        self.focus = FocusPane::Inspector;
    }

    /// Validates whether an approval confirmation is still fresh and permitted.
    pub fn revalidate_approval(
        &self,
        review: &ApprovalReviewState,
    ) -> Result<ApprovalRecord, String> {
        if self.is_undersized() {
            return Err("Resize terminal to >= 60x16 to review and decide".to_owned());
        }
        if matches!(classify_layout(self.cols, self.rows), LayoutMode::Wide) && !self.inspector_open
        {
            return Err("Open approval review inspector before confirming".to_owned());
        }
        if let Some(lock) = self.approval_locks.get(&review.approval_id)
            && (lock.in_flight || lock.unknown_outcome)
        {
            return Err("Decision already pending reconciliation".to_owned());
        }
        let Some(current) = self.approvals.get(&review.approval_id) else {
            return Err("Approval is no longer available".to_owned());
        };
        if current.state != ApprovalState::Pending {
            return Err(format!("Approval already {:?}", current.state));
        }
        if Self::is_approval_expired(current) {
            return Err("Approval has expired".to_owned());
        }
        if current.revision != review.opened_revision {
            return Err("Approval revision changed; reopen to review latest state".to_owned());
        }
        if current.host_id != review.opened_host_id {
            return Err("Approval host changed; reopen to review".to_owned());
        }
        if current.scope != review.opened_scope {
            return Err("Approval scope changed; reopen to review".to_owned());
        }
        if self.active_principal() != review.opened_principal {
            return Err("Acting identity changed; reopen to review".to_owned());
        }
        Ok(current.clone())
    }

    // ---- Snapshot & Event Application ----

    #[allow(clippy::too_many_lines)]
    pub fn apply_snapshot(&mut self, snapshot: SomadSnapshot) {
        match snapshot {
            SomadSnapshot::Directory { hosts, bots } => {
                self.hosts = hosts.into_iter().map(|h| (h.host_id, h)).collect();
                self.bots = bots.into_iter().map(|b| (b.bot_id, b)).collect();
            }
            SomadSnapshot::Workspace {
                workspace,
                projects,
            } => {
                // Reject workspace snapshots that do not match the active workspace
                // so a stale or redirected refresh cannot overwrite projects.
                if let Some(active_ws) = self.active_workspace_id
                    && workspace.workspace_id != active_ws
                {
                    return;
                }
                if !self
                    .workspaces
                    .iter()
                    .any(|w| w.workspace_id == workspace.workspace_id)
                {
                    self.workspaces.push(workspace.clone());
                }
                self.active_workspace_id
                    .get_or_insert(workspace.workspace_id);
                self.project_threads.clear();
                let mut valid_projects = std::collections::BTreeSet::new();
                for proj in &projects {
                    valid_projects.insert(proj.project_id);
                    if let Some(binding) = &proj.private_chat {
                        self.project_threads
                            .insert(proj.project_id, binding.thread_id);
                        let stale =
                            self.project_chats
                                .get(&proj.project_id)
                                .is_some_and(|(old_b, _)| {
                                    old_b.session_id != binding.session_id
                                        || old_b.thread_id != binding.thread_id
                                        || old_b.lead_bot_id != binding.lead_bot_id
                                        || old_b.policy_generation != binding.policy_generation
                                });
                        if stale {
                            self.project_chats.remove(&proj.project_id);
                        }
                    } else {
                        self.project_chats.remove(&proj.project_id);
                    }
                }
                self.project_chats
                    .retain(|pid, _| valid_projects.contains(pid));
                self.projects = projects;
                if self.active_project_id.is_none()
                    && let Some(first) = self.projects.first()
                {
                    self.active_project_id = Some(first.project_id);
                    self.pinned_project_ids.insert(first.project_id);
                }
            }
            SomadSnapshot::Project {
                project,
                workflow,
                issues,
            } => {
                self.workflows.insert(project.project_id, workflow);
                for issue in issues {
                    self.issues.insert(issue.issue_id, issue);
                }
                if let Some(binding) = &project.private_chat {
                    self.project_threads
                        .insert(project.project_id, binding.thread_id);
                    let stale =
                        self.project_chats
                            .get(&project.project_id)
                            .is_some_and(|(old_b, _)| {
                                old_b.session_id != binding.session_id
                                    || old_b.thread_id != binding.thread_id
                                    || old_b.lead_bot_id != binding.lead_bot_id
                                    || old_b.policy_generation != binding.policy_generation
                            });
                    if stale {
                        self.project_chats.remove(&project.project_id);
                    }
                } else {
                    self.project_threads.remove(&project.project_id);
                    self.project_chats.remove(&project.project_id);
                }
                if let Some(existing) = self
                    .projects
                    .iter_mut()
                    .find(|p| p.project_id == project.project_id)
                {
                    *existing = project.clone();
                } else {
                    self.projects.push(project.clone());
                }
                self.active_project_id.get_or_insert(project.project_id);
                self.restore_issue_cursor_from_selected();
            }
            SomadSnapshot::Issue {
                issue,
                comments,
                runs,
            } => {
                let iid = issue.issue_id;
                self.issues.insert(iid, issue);
                self.comments_by_issue.insert(iid, comments);
                let map = self.runs_by_issue.entry(iid).or_default();
                for run in runs {
                    map.insert(run.run_id, run);
                }
            }
            SomadSnapshot::RunLog {
                run,
                lines,
                evicted_through,
            } => {
                let rid = run.run_id;
                let iid = run.issue_id;
                self.runs_by_issue
                    .entry(iid)
                    .or_default()
                    .insert(rid, run.clone());
                let max = self.max_log_lines;
                self.run_logs
                    .entry(rid)
                    .or_insert_with(|| BoundedRunLog::new(max))
                    .apply_snapshot(run, lines, evicted_through);
            }
            SomadSnapshot::Inbox { items } => {
                self.inbox = items.into_iter().map(|i| (i.issue_id, i)).collect();
            }
            SomadSnapshot::Approvals { approvals } => {
                self.approvals = approvals.into_iter().map(|a| (a.approval_id, a)).collect();
                self.reconcile_open_approval_review();
            }
            SomadSnapshot::Thread { session, turns, .. } => {
                let tid = session.thread_id;
                match session.kind {
                    synapse::somad::SessionKind::ProjectChat { project_id, .. } => {
                        if let Some((binding, existing)) = self.project_chats.get_mut(&project_id)
                            && binding.thread_id == tid
                        {
                            *existing = session;
                        }
                    }
                    synapse::somad::SessionKind::InternalRoutingThread { .. } => {
                        // Hidden from default sidebar and chat lists (`OOS-49`).
                    }
                    synapse::somad::SessionKind::GroupRoom { .. } => {
                        if let Some(existing) =
                            self.sessions.iter_mut().find(|s| s.thread_id == tid)
                        {
                            *existing = session;
                        } else {
                            self.sessions.push(session);
                        }
                    }
                    synapse::somad::SessionKind::Standing { .. } => {
                        if let Some(existing) =
                            self.sessions.iter_mut().find(|s| s.thread_id == tid)
                        {
                            *existing = session;
                        } else {
                            self.sessions.push(session);
                        }
                        self.active_thread_id.get_or_insert(tid);
                    }
                }
                // Do NOT auto-bind projects to sessions by title substring (#1).
                // Only verified `ProjectChatBinding`s authorize ProjectChat sends.
                self.turns_by_thread.insert(tid, turns);
                self.streaming_by_thread.remove(&tid);
                self.reconcile_unknown_deliveries(tid);
            }
            SomadSnapshot::Automation { squads, autopilots } => {
                self.squads = squads;
                self.autopilots = autopilots;
            }
            SomadSnapshot::PeerHandoffs { handoffs } => {
                self.handoffs = handoffs.into_iter().map(|h| (h.handoff_id, h)).collect();
            }
            SomadSnapshot::Catalog {
                catalog_revision,
                profile_id,
                layout_revision,
                favorites,
                hosts,
                workspaces,
                spaces,
                squads,
                bots,
                vaults,
            } => {
                if let (Some(active_pid), Some(snap_pid)) = (self.ps.active_profile_id, profile_id)
                    && active_pid != snap_pid
                {
                    return;
                }
                if let Some(pid) = profile_id {
                    self.ps.catalog.profile_id = Some(pid);
                    if self.ps.active_profile_id.is_none() {
                        self.ps.active_profile_id = Some(pid);
                    }
                }
                self.ps.catalog.layout_revision = layout_revision;
                self.ps.layout_revision = layout_revision;
                self.ps.catalog.favorites = favorites;
                self.ps.catalog.apply_snapshot(
                    catalog_revision,
                    hosts,
                    workspaces,
                    spaces,
                    squads,
                    bots,
                    vaults,
                );
                if self.ps.active_space_id.is_none() {
                    self.ps.active_space_id = self
                        .ps
                        .spaces_for_active_profile()
                        .first()
                        .map(|s| s.space_id);
                }
            }
            SomadSnapshot::BotInspector { snapshot } => {
                self.ps.bot_inspector.apply_snapshot(snapshot);
            }
        }
    }

    #[allow(clippy::too_many_lines, clippy::missing_panics_doc)]
    pub fn apply_event(&mut self, sequence: Sequence, event: SomadEvent) {
        self.last_synced_seq = Some(sequence);
        match event {
            SomadEvent::HostUpdated { host } => {
                let offline = matches!(host.presence, Presence::Offline);
                let name = host.daemon_name.as_str().to_owned();
                self.hosts.insert(host.host_id, host);
                if offline {
                    self.set_banner(format!("Peer {name} offline; local work usable"), false);
                }
            }
            SomadEvent::ProjectUpdated { project } => {
                if let Some(binding) = &project.private_chat {
                    self.project_threads
                        .insert(project.project_id, binding.thread_id);
                    let stale =
                        self.project_chats
                            .get(&project.project_id)
                            .is_some_and(|(old_b, _)| {
                                old_b.session_id != binding.session_id
                                    || old_b.thread_id != binding.thread_id
                                    || old_b.lead_bot_id != binding.lead_bot_id
                                    || old_b.policy_generation != binding.policy_generation
                            });
                    if stale {
                        self.project_chats.remove(&project.project_id);
                    }
                } else {
                    self.project_threads.remove(&project.project_id);
                    self.project_chats.remove(&project.project_id);
                }
                if let Some(existing) = self
                    .projects
                    .iter_mut()
                    .find(|p| p.project_id == project.project_id)
                {
                    *existing = project;
                } else {
                    self.projects.push(project);
                }
            }
            SomadEvent::BotUpdated { bot } => {
                self.bots.insert(bot.bot_id, bot);
            }
            SomadEvent::IssueUpdated { issue } => {
                self.issues.insert(issue.issue_id, issue);
                self.restore_issue_cursor_from_selected();
            }
            SomadEvent::CommentAdded { comment } => {
                let list = self.comments_by_issue.entry(comment.issue_id).or_default();
                if !list.iter().any(|c| c.comment_id == comment.comment_id) {
                    list.push(comment);
                }
            }
            SomadEvent::RunUpdated { run } => {
                // Invariant (§8.1): run completion NEVER silently changes issue status.
                self.runs_by_issue
                    .entry(run.issue_id)
                    .or_default()
                    .insert(run.run_id, run.clone());
                if let Some(log) = self.run_logs.get_mut(&run.run_id) {
                    log.run = Some(run);
                }
            }
            SomadEvent::RunLogAppended { line } => {
                let rid = line.run_id;
                let max = self.max_log_lines;
                let gap = self
                    .run_logs
                    .entry(rid)
                    .or_insert_with(|| BoundedRunLog::new(max))
                    .push_event(line);
                if let Some((s, e)) = gap {
                    let count = e.saturating_sub(s).saturating_add(1);
                    self.stream_gap_notice =
                        Some(format!("Gap: {count} events unavailable ({s}..={e})"));
                }
            }
            SomadEvent::InboxUpdated { item } => {
                self.inbox.insert(item.issue_id, item);
            }
            SomadEvent::ApprovalUpdated { approval } => {
                // Invariant (§8.2): arrival ONLY updates badge; NEVER steals focus.
                let aid = approval.approval_id;
                let decided = approval.state != ApprovalState::Pending;
                self.approvals.insert(aid, approval);
                if decided {
                    self.approval_locks.remove(&aid);
                }
                self.reconcile_open_approval_review();
            }
            SomadEvent::PeerHandoffUpdated { handoff } => {
                self.handoffs.insert(handoff.handoff_id, handoff);
            }
            SomadEvent::TurnCommitted {
                thread_id,
                turn_id,
                item_id,
                origin,
                text,
                roster_revision,
                conf_audience,
                mentions,
                reply_to_turn_id,
                dispatch_override,
                sender_host_id,
                sender_device_id,
            } => {
                if let Some(bufs) = self.streaming_by_thread.get_mut(&thread_id) {
                    bufs.remove(&(turn_id, item_id));
                }
                let turns = self.turns_by_thread.entry(thread_id).or_default();
                if !turns
                    .iter()
                    .any(|t| t.turn_id == turn_id && t.item_id == item_id)
                {
                    turns.push(TurnRecord {
                        turn_id,
                        thread_id,
                        item_id,
                        origin,
                        text,
                        sequence,
                        created_at: Timestamp::parse("1970-01-01T00:00:00Z")
                            .expect("epoch timestamp"),
                        roster_revision,
                        conf_audience,
                        mentions,
                        reply_to_turn_id,
                        dispatch_override,
                        sender_host_id,
                        sender_device_id,
                    });
                }
                if let Some(s) = self.sessions.iter_mut().find(|s| s.thread_id == thread_id)
                    && sequence > s.latest_sequence
                {
                    s.latest_sequence = sequence;
                }
                self.reconcile_unknown_deliveries(thread_id);
            }
            SomadEvent::SquadUpdated { squad } => {
                if let Some(existing) = self
                    .squads
                    .iter_mut()
                    .find(|s| s.squad_id == squad.squad_id)
                {
                    *existing = squad;
                } else {
                    self.squads.push(squad);
                }
            }
            SomadEvent::AutopilotUpdated { autopilot } => {
                if let Some(existing) = self
                    .autopilots
                    .iter_mut()
                    .find(|a| a.autopilot_id == autopilot.autopilot_id)
                {
                    *existing = autopilot;
                } else {
                    self.autopilots.push(autopilot);
                }
            }
            SomadEvent::CatalogUpdated { .. }
            | SomadEvent::CatalogEntryRemoved { .. }
            | SomadEvent::TeamMoved { .. } => {
                let ws_label = self
                    .active_workspace()
                    .map_or("default", |ws| ws.slug.as_str())
                    .to_owned();
                let prev_rows = self.ps.build_sidebar_rows(&ws_label);
                self.ps.catalog.apply_event(sequence, &event);
                let new_rows = self.ps.build_sidebar_rows(&ws_label);
                if let Some(fid) = self.ps.restore_focus_after_update(&prev_rows, &new_rows)
                    && let Some(pos) = new_rows.iter().position(|r| r.id() == fid)
                {
                    self.sidebar_cursor = pos;
                }
            }
            SomadEvent::BotInspectorUpdated { .. } => {
                let _ = self.ps.bot_inspector.apply_event(&event);
            }
            SomadEvent::RoutingReceiptUpdated { receipt } => {
                if !self.ps.fence.receipts_hidden {
                    if let Some(existing) = self
                        .ps
                        .routing_receipts
                        .iter_mut()
                        .find(|r| r.receipt_id == receipt.receipt_id)
                    {
                        *existing = receipt;
                    } else {
                        self.ps.routing_receipts.push(receipt);
                    }
                }
            }
            SomadEvent::GroupRoomUpdated { .. }
            | SomadEvent::GroupRoomRosterChanged { .. }
            | SomadEvent::RoomTurnQueueUpdated { .. }
            | SomadEvent::RoomTurnCancelled { .. }
            | SomadEvent::PersonMentioned { .. } => {}
        }
    }

    pub fn apply_turn_delta(&mut self, delta: &TurnDeltaFrame) {
        self.streaming_by_thread
            .entry(delta.thread_id)
            .or_default()
            .entry((delta.turn_id, delta.item_id))
            .or_default()
            .push_str(&delta.text_delta);
    }

    /// True when Profiles/Spaces Catalog state or capability is active.
    pub fn has_profiles_spaces(&self) -> bool {
        self.negotiated_capabilities
            .contains(&Capability::ProfilesSpaces)
            || !self.ps.catalog.hosts.is_empty()
            || !self.ps.profiles.is_empty()
    }

    /// Handles `ResyncReason::VisibilityRevoked`:
    /// - When Profiles/Spaces is active, runs the 5-step `Trace C` / `PS-06` / `PS-19`
    ///   revocation fence (bumping `client_fence_epoch`, hiding unverified rows/receipts/
    ///   assignments, suspending sends, and preserving drafts until exact revalidation).
    /// - Otherwise runs the legacy immediate purge for non-Catalog tests.
    pub fn apply_resync(&mut self, reason: ResyncReason, high_water: Option<Sequence>) {
        if reason == ResyncReason::VisibilityRevoked {
            if self.has_profiles_spaces() {
                let bots: Vec<(HostId, BotId)> = self.ps.catalog.bots.keys().copied().collect();
                let mut thread_set: BTreeSet<ThreadId> =
                    self.drafts.keys().map(|k| k.thread_id).collect();
                thread_set.extend(self.active_thread_id);
                thread_set.extend(self.sessions.iter().map(|s| s.thread_id));
                thread_set.extend(self.project_chats.values().map(|(_, s)| s.thread_id));
                thread_set.extend(self.turns_by_thread.keys().copied());
                let draft_threads: Vec<ThreadId> = thread_set.into_iter().collect();
                self.ps.fence.begin_revocation(bots, draft_threads);
                self.ps.catalog.quarantine();
                self.ps.bot_inspector.quarantine();
                self.ps.bot_assigned_tasks = None;
                self.ps.team_assignments = None;
                self.ps.routing_receipts.clear();
                self.ps.node_panel = None;
                self.ps.bot_config = None;
                self.ps.bot_harness_config = None;
                self.reset_epoch = self.reset_epoch.saturating_add(1);
                self.pending_refresh_epoch = Some(self.reset_epoch);
                self.set_banner(
                    "Access changed — verifying permissions; drafts quarantined",
                    true,
                );
            } else {
                self.purge_cached_content("Access revoked; cached data purged");
            }
            return;
        }
        let hw = high_water.map_or("?".to_owned(), |s| s.0.to_string());
        self.stream_gap_notice = Some(format!("Resync ({reason:?}) at seq {hw}"));
    }

    /// Purges all identity-bound cached records, drafts, editors, undo records, and locks.
    pub fn purge_cached_content(&mut self, reason: &str) {
        self.hosts.clear();
        self.bots.clear();
        self.workspaces.clear();
        self.active_workspace_id = None;
        self.projects.clear();
        self.pinned_project_ids.clear();
        self.active_project_id = None;
        self.workflows.clear();
        self.squads.clear();
        self.autopilots.clear();
        self.activity.clear();
        self.issues.clear();
        self.comments_by_issue.clear();
        self.runs_by_issue.clear();
        self.run_logs.clear();
        self.docs.clear();
        self.doc_mounts.clear();
        self.sessions.clear();
        self.active_thread_id = None;
        self.project_threads.clear();
        self.project_chats.clear();
        self.turns_by_thread.clear();
        self.streaming_by_thread.clear();
        self.drafts.clear();
        self.deliveries.clear();
        self.comment_drafts.clear();
        self.pending_comments.clear();
        self.comment_cmd_ids.clear();
        self.create_issue_drafts.clear();
        self.pending_inbox.clear();
        self.pending_archive_ids.clear();
        self.pending_transitions.clear();
        self.pending_chats.clear();
        self.pending_handoffs.clear();
        self.reset_epoch = self.reset_epoch.saturating_add(1);
        self.pending_refresh_epoch = None;
        self.pending_creates.clear();
        self.create_issue_cmd_ids.clear();
        self.approvals.clear();
        self.approval_locks.clear();
        self.approval_review = None;
        self.inbox.clear();
        self.inbox_undo = None;
        self.handoffs.clear();
        self.modal = None;
        self.compose_active = false;
        self.filter_active = false;
        self.filter_query.clear();
        self.back_stack.clear();
        self.selected_issue_id = None;
        self.stream_gap_notice = None;
        self.ps = crate::profiles_spaces::ProfilesSpacesState::default();
        self.set_banner(reason.to_owned(), true);
    }

    pub fn reconcile_open_approval_review(&mut self) {
        let Some(review) = self.approval_review.clone() else {
            return;
        };
        if review.confirm.is_some()
            && let Err(reason) = self.revalidate_approval(&review)
            && let Some(r) = &mut self.approval_review
        {
            r.stale_reason = Some(reason);
        }
    }

    /// Flushes a deferred inbox archive once its 10-second undo window expires.
    pub fn flush_pending_archive(&mut self) -> Option<crate::client::BackendCmd> {
        let should_flush = self
            .inbox_undo
            .as_ref()
            .is_some_and(|u| u.deferred && u.at.elapsed() >= std::time::Duration::from_secs(10));
        if !should_flush {
            return None;
        }
        self.force_flush_pending_archive()
    }

    /// Immediately dispatches any deferred inbox archive (e.g., on quit or new archive).
    pub fn force_flush_pending_archive(&mut self) -> Option<crate::client::BackendCmd> {
        if !self.inbox_undo.as_ref().is_some_and(|u| u.deferred) {
            return None;
        }
        let undo = self.inbox_undo.take()?;
        let cmd_id = crate::client::fresh_cmd_id();
        self.pending_inbox.insert(cmd_id);
        self.pending_archive_ids.insert(cmd_id, undo.issue_id);
        Some(crate::client::BackendCmd::ApplyInboxMutation {
            command_id: cmd_id,
            mutation: synapse::somad::InboxMutation::Archive {
                issue_id: undo.issue_id,
            },
        })
    }

    /// Merges session metadata without clearing cached thread history (#5).
    pub fn upsert_sessions(&mut self, sessions: Vec<SessionRecord>) {
        for session in sessions {
            let tid = session.thread_id;
            if let Some(existing) = self.sessions.iter_mut().find(|s| s.thread_id == tid) {
                *existing = session;
            } else {
                self.sessions.push(session);
            }
            self.active_thread_id.get_or_insert(tid);
        }
    }

    /// Does NOT heuristically acknowledge `DeliveryState::Unknown` from passive events (#1):
    /// `TurnCommitted` carries no `command_id`, so text/author/sequence cannot distinguish
    /// two clients on the same owner and thread. Only an authoritative `CommandId` receipt
    /// (`ChatSendOutcome::Accepted`) may clear `Unknown` and remove the draft.
    pub fn reconcile_unknown_deliveries(&mut self, _thread_id: ThreadId) {}

    /// Returns visible issues belonging to the currently selected board lane.
    pub fn board_issues_in_selected_lane(&self) -> Vec<&IssueRecord> {
        let Some(pid) = self.active_project_id else {
            return Vec::new();
        };
        let cols = self.workflow_columns(pid);
        if cols.is_empty() {
            return Vec::new();
        }
        let lane = self.selected_lane.min(cols.len().saturating_sub(1));
        let key = &cols[lane].key;
        self.filtered_issues()
            .into_iter()
            .filter(|i| &i.status == key)
            .collect()
    }

    /// Returns the currently targeted issue for List or Board actions.
    pub fn focused_issue(&self) -> Option<&IssueRecord> {
        if self.issues_layout == IssuesLayout::Board {
            let lane_issues = self.board_issues_in_selected_lane();
            if lane_issues.is_empty() {
                return None;
            }
            if let Some(sel) = self.selected_issue_id
                && let Some(found) = lane_issues.iter().find(|i| i.issue_id == sel)
            {
                return Some(*found);
            }
            return lane_issues.first().copied();
        }
        self.filtered_issues().get(self.issue_cursor).copied()
    }

    /// Aligns `selected_issue_id` with the selected board lane (or `None` when empty).
    pub fn sync_board_selection_to_lane(&mut self) {
        let next = self
            .board_issues_in_selected_lane()
            .first()
            .map(|i| i.issue_id);
        self.selected_issue_id = next;
    }

    /// Helper formatting an origin author label cleanly.
    pub fn format_origin(origin: &Origin) -> String {
        origin.author.clone()
    }

    /// Stable ordering tag for `IssuePriority` keys.
    pub const fn priority_key(p: IssuePriority) -> u8 {
        match p {
            IssuePriority::Urgent => 0,
            IssuePriority::High => 1,
            IssuePriority::Medium => 2,
            IssuePriority::Low => 3,
            IssuePriority::None => 4,
        }
    }

    /// Helper parsing a `QualifiedAddress` safely for peer handoffs.
    pub fn parse_qualified_address(raw: &str) -> Result<QualifiedAddress, String> {
        QualifiedAddress::parse(raw.trim()).map_err(|e| format!("invalid peer address: {e}"))
    }
}

/// Computes how many workflow lanes fit inside usable Main width `W` (§6.4).
pub const fn board_lane_count(usable_width: usize) -> usize {
    if usable_width >= 57 {
        (usable_width + 1) / 29
    } else {
        1
    }
}

/// Layout mode selected from `(cols, rows)` in exact §4.1 priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutMode {
    Wide,
    Standard,
    Compact,
    Undersized,
}

pub const fn classify_layout(cols: u16, rows: u16) -> LayoutMode {
    if cols >= 120 && rows >= 36 {
        LayoutMode::Wide
    } else if cols >= 80 && rows >= 24 {
        LayoutMode::Standard
    } else if cols >= 60 && rows >= 16 {
        LayoutMode::Compact
    } else {
        LayoutMode::Undersized
    }
}
