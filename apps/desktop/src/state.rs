#![allow(dead_code)]
//! Pure, unit-testable Soma Desktop state model implementing `docs/design/soma-clients.md` §§5–8.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use synapse::ids::{
    ApprovalId, BotId, CommandId, DocId, HostId, IssueId, ProjectId, RunId, SessionId, ThreadId,
    WorkspaceId,
};
use synapse::somad::{
    ApprovalRecord, ApprovalState, AutopilotRecord, BotDescriptor, GatewayDocSummary,
    HostDescriptor, InboxItem, IssueComment, IssuePriority, IssueRecord, ProjectChatBinding,
    ProjectRecord, RunLogLine, SessionRecord, SquadRecord, TaskRunRecord, WorkflowDefinition,
    WorkspaceRecord,
};

use crate::node::NodeLifecycleState;
use crate::tokens::{PaneLayout, ThemeMode};

/// Canonical top-level sidebar destinations (`docs/design/soma-clients.md` §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Destination {
    Inbox,
    Approvals,
    Chat,
    DocsVaults,
    Views,
    Project(ProjectId),
    AgentsSquads,
    Autopilot,
    Settings,
    BotView,
    NodePanel,
}

/// Settings sub-sections (`docs/design/soma-clients.md` §6.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsSection {
    Account,
    Workspace,
    #[default]
    Infrastructure,
}

/// Settings -> Infrastructure pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InfraPage {
    #[default]
    SomaNodes,
    Circles,
    Vaults,
    PeerGrants,
    TailscaleStatus,
}

/// Built-in Inbox tabs (`docs/design/soma-clients.md` §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InboxTab {
    #[default]
    Inbox,
    Snoozed,
    Archived,
}

/// Project companion content (`docs/design/soma-clients.md` §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProjectCompanionView {
    Chat,
    #[default]
    Issues,
    Overview,
}

/// Issue collection display mode toggled with `v` (`docs/design/soma-clients.md` §6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IssueViewMode {
    #[default]
    List,
    Board,
}

impl IssueViewMode {
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::List => Self::Board,
            Self::Board => Self::List,
        }
    }
}

/// Built-in Views (`docs/design/soma-clients.md` §6.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuiltinView {
    MyIssues,
    Working,
    #[default]
    AllIssues,
}

/// Agents & Squads tabs (`docs/design/soma-clients.md` §6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RosterTab {
    #[default]
    Agents,
    Squads,
    Skills,
}

/// Autopilot tabs (`docs/design/soma-clients.md` §6.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutopilotTab {
    #[default]
    SchedulesWebhooks,
    IssueWakeups,
}

/// Docs / Vaults root buckets (`docs/design/soma-clients.md` §6.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DocsRoot {
    #[default]
    MountedDirs,
    WorkspaceDocs,
    OnlyMe,
}

/// Key for restoring view state (selection, scroll, filters) per account/node/workspace/object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(clippy::struct_field_names)]
pub struct ViewStateKey {
    pub account_id: String,
    pub local_node_id: String,
    pub workspace_id: Option<WorkspaceId>,
    pub object_id: String,
}

/// Key for isolating unsent drafts by account, profile, origin host, workspace, session, and thread.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(clippy::struct_field_names)]
pub struct DraftKey {
    pub account_id: String,
    pub profile_id: Option<uuid::Uuid>,
    pub host_id: HostId,
    pub workspace_id: Option<WorkspaceId>,
    pub session_id: SessionId,
    pub thread_id: ThreadId,
}

/// Delivery state for an outbound chat send (`docs/design/soma-clients.md` §6.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatDeliveryState {
    Idle,
    Sending {
        command_id: CommandId,
        sent_text: String,
    },
    Delivered {
        command_id: CommandId,
    },
    Failed {
        command_id: CommandId,
        reason: String,
    },
    UnknownReceipt {
        command_id: CommandId,
        sent_text: String,
        reason: String,
    },
}

/// Inbox undo record (10 s window, zero agent dispatch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxUndoEntry {
    pub issue_id: IssueId,
    pub previous_tab: InboxTab,
    pub previous_unread: bool,
    pub expires_at: Instant,
}

/// Computes current UTC time in RFC-3339 format (`YYYY-MM-DDTHH:MM:SSZ`) without extra deps.
#[must_use]
pub fn now_rfc3339_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    now_rfc3339_utc_plus(secs)
}

#[must_use]
pub fn now_rfc3339_utc_plus(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil_from_days algorithm (unsigned days since 1970-01-01).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) into Unix epoch millis.
fn parse_rfc3339_millis(s: &str) -> Option<i128> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut tp = hms.split(':');
    let hour: i64 = tp.next()?.parse().ok()?;
    let min: i64 = tp.next()?.parse().ok()?;
    let sec: i64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let mut ms: i128 = 0;
    if !frac.is_empty() {
        let mut digits = [b'0'; 3];
        for (i, b) in frac.bytes().take(3).enumerate() {
            if !b.is_ascii_digit() {
                return None;
            }
            digits[i] = b;
        }
        ms = i128::from(digits[0] - b'0') * 100
            + i128::from(digits[1] - b'0') * 10
            + i128::from(digits[2] - b'0');
    }
    // Howard Hinnant days_from_civil (1970-01-01 = 0).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total_secs = i128::from(days) * 86_400 + i128::from(hour * 3_600 + min * 60 + sec);
    Some(total_secs * 1_000 + ms)
}

/// Returns `true` if `item` currently has an unexpired snooze relative to `now_utc`.
#[must_use]
pub fn is_snooze_active(item: &InboxItem, now_utc: &str) -> bool {
    let Some(ts) = item.snoozed_until.as_ref() else {
        return false;
    };
    match (
        parse_rfc3339_millis(ts.as_str()),
        parse_rfc3339_millis(now_utc),
    ) {
        (Some(until_ms), Some(now_ms)) => until_ms > now_ms,
        _ => ts.as_str() > now_utc,
    }
}

/// Target opened when activating a Command Palette entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteTarget {
    Destination(Destination),
    Issue {
        project_id: ProjectId,
        issue_id: IssueId,
    },
    Doc {
        doc_id: DocId,
    },
    Bot {
        bot_id: BotId,
    },
}

/// Tracks an in-flight or unknown-outcome issue creation for idempotent retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCreateIssue {
    pub command_id: CommandId,
    pub project_id: ProjectId,
    pub title: String,
    pub unknown_outcome: bool,
}

/// Captures the original revision and sync epoch when warning before a run-starting transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMoveWarning {
    pub epoch: u64,
    pub issue_id: IssueId,
    pub base_revision: u64,
    pub to_status: String,
    pub message: String,
}

/// Returns `true` if `approval` is marked expired or its `expires_at` timestamp is in the past.
#[must_use]
pub fn is_approval_expired(approval: &ApprovalRecord) -> bool {
    if approval.state == ApprovalState::Expired {
        return true;
    }
    let now = now_rfc3339_utc();
    approval.expires_at.as_str() <= now.as_str()
}

/// Exact project progress formula from `docs/design/soma-clients.md` §6.3:
/// `done / (total - closed)` rounded down, honoring `WorkflowColumn.category` when available.
/// Returns `None` when `total - closed == 0`.
#[must_use]
pub fn project_progress_percent(
    issues: &[&IssueRecord],
    workflow: Option<&WorkflowDefinition>,
) -> Option<u8> {
    let mut done_keys: BTreeSet<&str> = BTreeSet::new();
    let mut closed_keys: BTreeSet<&str> = BTreeSet::new();
    if let Some(wf) = workflow {
        for col in &wf.columns {
            match col.category.as_str() {
                "done" => {
                    done_keys.insert(col.key.as_str());
                }
                "cancelled" | "closed" => {
                    closed_keys.insert(col.key.as_str());
                }
                _ => {}
            }
        }
    } else {
        done_keys.insert("done");
        closed_keys.insert("cancelled");
        closed_keys.insert("closed");
    }

    let total = issues.len();
    let closed = issues
        .iter()
        .filter(|i| closed_keys.contains(i.status.as_str()))
        .count();
    let in_scope = total.saturating_sub(closed);
    if in_scope == 0 {
        return None;
    }
    let done = issues
        .iter()
        .filter(|i| done_keys.contains(i.status.as_str()))
        .count();
    #[allow(clippy::cast_possible_truncation)]
    let pct = ((done * 100) / in_scope).min(100) as u8;
    Some(pct)
}

/// Bounded live run log buffer with tail-follow, duplicate suppression, gap markers,
/// inert text sanitization, and fast substring search (`docs/design/soma-clients.md` §8.1).
#[derive(Debug, Clone)]
pub struct RunLogBuffer {
    pub capacity: usize,
    pub lines: VecDeque<RunLogLine>,
    seen_seqs: BTreeSet<u64>,
    pub highest_seq: u64,
    pub evicted_count: u64,
    pub missing_ranges: Vec<(u64, u64)>,
    pub follow_tail: bool,
    pub unseen_while_paused: u64,
    pub scroll_anchor_seq: Option<u64>,
    pub peak_buffered: usize,
}

impl Default for RunLogBuffer {
    fn default() -> Self {
        Self::new(500)
    }
}

impl RunLogBuffer {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            lines: VecDeque::new(),
            seen_seqs: BTreeSet::new(),
            highest_seq: 0,
            evicted_count: 0,
            missing_ranges: Vec::new(),
            follow_tail: true,
            unseen_while_paused: 0,
            scroll_anchor_seq: None,
            peak_buffered: 0,
        }
    }

    /// Strips ANSI/control sequences so remote log output renders strictly as inert text.
    #[must_use]
    pub fn sanitize_inert(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\x1b' {
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                continue;
            }
            if ch.is_control() && ch != '\t' {
                continue;
            }
            out.push(ch);
        }
        out
    }

    /// Appends a log line, suppressing duplicates (including evicted sequences),
    /// detecting sequence gaps, and preserving detached reading anchors.
    /// Returns `true` if the line was newly inserted.
    pub fn push(&mut self, mut line: RunLogLine) -> bool {
        if self.seen_seqs.contains(&line.run_seq) {
            return false;
        }
        line.text = Self::sanitize_inert(&line.text);

        if self.highest_seq > 0 && line.run_seq > self.highest_seq + 1 {
            self.missing_ranges
                .push((self.highest_seq + 1, line.run_seq - 1));
        } else if line.run_seq <= self.highest_seq {
            // Backfill: remove covered seq from missing_ranges.
            self.missing_ranges = self
                .missing_ranges
                .iter()
                .flat_map(|&(s, e)| {
                    if line.run_seq < s || line.run_seq > e {
                        vec![(s, e)]
                    } else {
                        let mut parts = Vec::new();
                        if line.run_seq > s {
                            parts.push((s, line.run_seq - 1));
                        }
                        if line.run_seq < e {
                            parts.push((line.run_seq + 1, e));
                        }
                        parts
                    }
                })
                .collect();
        }

        if line.run_seq > self.highest_seq {
            self.highest_seq = line.run_seq;
        }
        self.seen_seqs.insert(line.run_seq);

        if let Some(pos) = self.lines.iter().position(|l| l.run_seq > line.run_seq) {
            self.lines.insert(pos, line);
        } else {
            self.lines.push_back(line);
        }

        while self.lines.len() > self.capacity {
            if self.lines.pop_front().is_some() {
                self.evicted_count += 1;
            }
        }
        self.peak_buffered = self.peak_buffered.max(self.lines.len());

        if !self.follow_tail {
            self.unseen_while_paused += 1;
        }
        true
    }

    /// Replaces the buffer with an authoritative server snapshot, reconciling
    /// `evicted_through`, cached rows, and gap ranges without double-counting.
    /// Counts only genuinely newly-seen rows above the paused anchor.
    pub fn replace_snapshot(&mut self, lines: Vec<RunLogLine>, evicted_through: u64) {
        let prev_seen = std::mem::take(&mut self.seen_seqs);
        let prev_unseen = self.unseen_while_paused;
        let anchor = self.scroll_anchor_seq;
        let mut newly_unseen = 0u64;
        self.lines.clear();
        self.missing_ranges.clear();
        self.highest_seq = evicted_through;
        self.evicted_count = evicted_through;
        for line in lines {
            let seq = line.run_seq;
            if seq > evicted_through {
                if !self.follow_tail && !prev_seen.contains(&seq) && anchor.is_none_or(|a| seq > a)
                {
                    newly_unseen += 1;
                }
                self.push(line);
            }
        }
        self.unseen_while_paused = prev_unseen + newly_unseen;
    }

    pub fn pause_at(&mut self, anchor_seq: u64) {
        self.follow_tail = false;
        self.scroll_anchor_seq = Some(anchor_seq);
    }

    pub fn resume_tail(&mut self) {
        self.follow_tail = true;
        self.unseen_while_paused = 0;
        self.scroll_anchor_seq = None;
    }

    #[must_use]
    pub fn unavailable_count(&self) -> u64 {
        self.missing_ranges
            .iter()
            .map(|&(s, e)| e.saturating_sub(s) + 1)
            .sum()
    }

    #[must_use]
    pub fn search(&self, query: &str) -> Vec<&RunLogLine> {
        if query.is_empty() {
            return self.lines.iter().collect();
        }
        let needle = query.to_ascii_lowercase();
        self.lines
            .iter()
            .filter(|l| l.text.to_ascii_lowercase().contains(&needle))
            .collect()
    }
}

/// Neutral two-step approval review focus (`docs/design/soma-clients.md` §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalFocus {
    /// Neutral initial control (Defer / Close) — never Approve or Deny.
    #[default]
    NeutralDefer,
    ApproveButton,
    DenyButton,
    /// Two-step confirmation sheet always lands on `Back`.
    ConfirmBack,
    ConfirmSubmit,
}

/// Pending decision direction in the two-step confirmation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingDecisionChoice {
    Approve,
    Deny,
}

/// Approval review state machine enforcing all six §8.2 safety invariants.
#[derive(Debug, Clone, Default)]
pub struct ApprovalReviewState {
    pub open_approval_id: Option<ApprovalId>,
    pub focus: ApprovalFocus,
    pub confirming: Option<(PendingDecisionChoice, u64)>,
    /// Single-flight pending locks persisted across `Esc` dismissal until reconciled.
    pub in_flight: BTreeMap<ApprovalId, CommandId>,
    pub last_error: Option<String>,
}

impl ApprovalReviewState {
    /// Opens an approval sheet with neutral focus (never steals focus on arrival).
    pub fn open(&mut self, approval_id: ApprovalId) {
        self.open_approval_id = Some(approval_id);
        self.focus = ApprovalFocus::NeutralDefer;
        self.confirming = None;
        self.last_error = None;
    }

    /// Starts step 2 confirmation, always landing focus on `Back`.
    /// Rejects non-pending, already locked, or timestamp-expired approvals.
    pub fn begin_confirm(
        &mut self,
        approval: &ApprovalRecord,
        choice: PendingDecisionChoice,
    ) -> bool {
        if approval.state != ApprovalState::Pending
            || is_approval_expired(approval)
            || self.in_flight.contains_key(&approval.approval_id)
        {
            if is_approval_expired(approval) {
                self.last_error = Some("Approval has expired and cannot be decided.".to_owned());
            }
            return false;
        }
        self.confirming = Some((choice, approval.revision));
        self.focus = ApprovalFocus::ConfirmBack;
        self.last_error = None;
        true
    }

    /// Commits a decision only when on step 2 with matching revision, unexpired timestamp,
    /// and no in-flight lock. Returns a fresh `CommandId` when submission is permitted.
    pub fn submit(
        &mut self,
        approval: &ApprovalRecord,
        explicit_confirm: bool,
    ) -> Option<(CommandId, PendingDecisionChoice)> {
        if !explicit_confirm {
            return None;
        }
        if approval.state != ApprovalState::Pending
            || is_approval_expired(approval)
            || self.in_flight.contains_key(&approval.approval_id)
        {
            if is_approval_expired(approval) {
                self.confirming = None;
                self.focus = ApprovalFocus::NeutralDefer;
                self.last_error = Some("Approval expired before submission.".to_owned());
            }
            return None;
        }
        let (choice, expected_rev) = self.confirming?;
        if approval.revision != expected_rev {
            self.confirming = None;
            self.focus = ApprovalFocus::NeutralDefer;
            self.last_error = Some(
                "Approval revision changed; review refreshed state before deciding.".to_owned(),
            );
            return None;
        }
        let cmd_id = CommandId::new_v7();
        self.in_flight.insert(approval.approval_id, cmd_id);
        self.confirming = None;
        self.last_error = None;
        Some((cmd_id, choice))
    }

    /// Handles `Esc`: hides sheet, preserves any `in_flight` lock across dismissal.
    pub fn dismiss(&mut self) {
        self.open_approval_id = None;
        self.confirming = None;
        self.focus = ApprovalFocus::NeutralDefer;
    }

    /// Reconciles an authoritative server state update, releasing any pending lock.
    pub fn reconcile(&mut self, approval_id: ApprovalId) {
        self.in_flight.remove(&approval_id);
    }

    #[must_use]
    pub fn is_locked(&self, approval_id: ApprovalId) -> bool {
        self.in_flight.contains_key(&approval_id)
    }
}

/// Quit confirmation modal state (`docs/design/soma-clients.md` §8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QuitFocus {
    #[default]
    Cancel,
    DetachKeepRunning,
    StopInterruptRuns,
}

/// Top-level in-memory state driving Soma Desktop views.
#[allow(clippy::struct_excessive_bools)]
pub struct DesktopState {
    pub account_id: String,
    pub theme: ThemeMode,
    pub text_scale: f32,
    pub reduce_transparency: bool,
    pub reduce_motion: bool,
    pub window_width_pt: f32,
    pub sidebar_collapsed: bool,
    pub inspector_open: bool,
    pub show_command_palette: bool,
    pub command_query: String,
    pub command_focus: usize,
    pub show_help_overlay: bool,
    pub show_quit_sheet: bool,
    pub quit_focus: QuitFocus,
    pub quit_supports_interrupt: bool,

    pub node: NodeLifecycleState,
    pub peer_count: usize,
    pub engram_available: bool,
    pub engram_status_note: Option<String>,
    pub policy_generation: u64,

    pub destination: Destination,
    pub inbox_tab: InboxTab,
    pub inbox_deferred_updates: usize,
    pub inbox_selected_issue: Option<IssueId>,
    pub inbox_scroll_offsets: [usize; 3],
    pub inbox_undo: Option<InboxUndoEntry>,
    pub inbox_return_anchor: Option<IssueId>,

    pub project_companion: ProjectCompanionView,
    pub companion_issue_mode: IssueViewMode,
    pub focused_board_list: bool,
    pub focused_issue_mode: IssueViewMode,
    pub issue_filter: String,
    pub project_filter_priority: Option<IssuePriority>,
    pub project_filter_status: Option<String>,
    pub selected_issue_id: Option<IssueId>,
    pub inspector_issue_id: Option<IssueId>,
    pub issue_detail_opened_from_companion: bool,
    pub pending_move_warning: Option<PendingMoveWarning>,
    pub move_picker: Option<(IssueId, u64, String)>,
    pub move_picker_focus: usize,
    pub show_create_issue: bool,
    pub create_issue_title: String,
    pub create_issue_project_id: Option<ProjectId>,
    pub create_issue_pending: Option<PendingCreateIssue>,

    pub builtin_view: BuiltinView,
    pub roster_tab: RosterTab,
    pub selected_bot_id: Option<BotId>,
    pub autopilot_tab: AutopilotTab,
    pub docs_root: DocsRoot,
    pub selected_doc_id: Option<DocId>,
    pub doc_cache: BTreeMap<DocId, String>,
    pub doc_drafts: BTreeMap<DocId, String>,
    pub revoked_notice: Option<String>,

    pub settings_section: SettingsSection,
    pub infra_page: InfraPage,

    pub workspaces: Vec<WorkspaceRecord>,
    pub active_workspace_id: Option<WorkspaceId>,
    pub projects: Vec<ProjectRecord>,
    pub workflows: BTreeMap<ProjectId, WorkflowDefinition>,
    pub issues: BTreeMap<IssueId, IssueRecord>,
    pub comments: BTreeMap<IssueId, Vec<IssueComment>>,
    pub runs: BTreeMap<RunId, TaskRunRecord>,
    pub run_logs: BTreeMap<RunId, RunLogBuffer>,
    pub log_search_query: String,
    pub log_search_focused: bool,
    pub hosts: Vec<HostDescriptor>,
    pub bots: Vec<BotDescriptor>,
    pub squads: Vec<SquadRecord>,
    pub autopilots: Vec<AutopilotRecord>,
    pub inbox_items: BTreeMap<IssueId, InboxItem>,
    pub approvals: BTreeMap<ApprovalId, ApprovalRecord>,
    pub sessions: Vec<SessionRecord>,
    pub active_session_id: Option<SessionId>,
    pub project_chats: BTreeMap<ProjectId, (ProjectChatBinding, SessionRecord)>,
    pub compose_focused: bool,
    pub companion_lane_idx: usize,
    pub thread_turns: BTreeMap<ThreadId, Vec<synapse::somad::TurnRecord>>,
    pub docs: Vec<GatewayDocSummary>,
    pub mounts: Vec<String>,

    pub drafts: BTreeMap<DraftKey, String>,
    pub chat_delivery: BTreeMap<DraftKey, ChatDeliveryState>,
    pub view_anchors: BTreeMap<ViewStateKey, String>,
    pub approval_review: ApprovalReviewState,

    pub status_banner: Option<String>,
    /// `None` means the active run count is unknown (treated as requiring quit prompt on managed nodes).
    pub active_run_count: Option<usize>,
    /// `false` until the current connection completes a full snapshot sync; mutations are gated.
    pub synced: bool,
    pub last_synced_label: String,
    pub ps: crate::profiles_spaces::ProfilesSpacesState,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            account_id: "local-owner".to_owned(),
            theme: ThemeMode::Light,
            text_scale: 1.0,
            reduce_transparency: false,
            reduce_motion: false,
            window_width_pt: 1440.0,
            sidebar_collapsed: false,
            inspector_open: true,
            show_command_palette: false,
            command_query: String::new(),
            command_focus: 0,
            show_help_overlay: false,
            show_quit_sheet: false,
            quit_focus: QuitFocus::Cancel,
            quit_supports_interrupt: true,

            node: NodeLifecycleState::Probing,
            peer_count: 0,
            engram_available: false,
            engram_status_note: None,
            policy_generation: 0,

            destination: Destination::Inbox,
            inbox_tab: InboxTab::Inbox,
            inbox_deferred_updates: 0,
            inbox_selected_issue: None,
            inbox_scroll_offsets: [0; 3],
            inbox_undo: None,
            inbox_return_anchor: None,

            project_companion: ProjectCompanionView::Issues,
            companion_issue_mode: IssueViewMode::List,
            focused_board_list: false,
            focused_issue_mode: IssueViewMode::List,
            issue_filter: String::new(),
            project_filter_priority: None,
            project_filter_status: None,
            selected_issue_id: None,
            inspector_issue_id: None,
            issue_detail_opened_from_companion: false,
            pending_move_warning: None,
            move_picker: None,
            move_picker_focus: 0,
            show_create_issue: false,
            create_issue_title: String::new(),
            create_issue_project_id: None,
            create_issue_pending: None,

            builtin_view: BuiltinView::AllIssues,
            roster_tab: RosterTab::Agents,
            selected_bot_id: None,
            autopilot_tab: AutopilotTab::SchedulesWebhooks,
            docs_root: DocsRoot::WorkspaceDocs,
            selected_doc_id: None,
            doc_cache: BTreeMap::new(),
            doc_drafts: BTreeMap::new(),
            revoked_notice: None,

            settings_section: SettingsSection::Infrastructure,
            infra_page: InfraPage::SomaNodes,

            workspaces: Vec::new(),
            active_workspace_id: None,
            projects: Vec::new(),
            workflows: BTreeMap::new(),
            issues: BTreeMap::new(),
            comments: BTreeMap::new(),
            runs: BTreeMap::new(),
            run_logs: BTreeMap::new(),
            log_search_query: String::new(),
            log_search_focused: false,
            hosts: Vec::new(),
            bots: Vec::new(),
            squads: Vec::new(),
            autopilots: Vec::new(),
            inbox_items: BTreeMap::new(),
            approvals: BTreeMap::new(),
            sessions: Vec::new(),
            active_session_id: None,
            project_chats: BTreeMap::new(),
            compose_focused: false,
            companion_lane_idx: 0,
            thread_turns: BTreeMap::new(),
            docs: Vec::new(),
            mounts: Vec::new(),

            drafts: BTreeMap::new(),
            chat_delivery: BTreeMap::new(),
            view_anchors: BTreeMap::new(),
            approval_review: ApprovalReviewState::default(),

            status_banner: None,
            active_run_count: None,
            synced: false,
            last_synced_label: "Not synced yet".to_owned(),
            ps: crate::profiles_spaces::ProfilesSpacesState::default(),
        }
    }
}

impl DesktopState {
    #[must_use]
    pub fn layout(&self) -> PaneLayout {
        PaneLayout::for_width(self.window_width_pt)
    }

    /// Returns the draft for `key`, strictly isolated by account, origin host, workspace, session, and thread.
    #[must_use]
    pub fn draft_for(&self, key: &DraftKey) -> &str {
        self.drafts.get(key).map_or("", String::as_str)
    }

    pub fn set_draft(&mut self, key: DraftKey, text: impl Into<String>) {
        self.drafts.insert(key, text.into());
    }

    /// Clears all identity-bound cached state on `StateReset` (server identity, TLS pin,
    /// log incarnation, role, or principal changed across reconnect).
    pub fn reset_for_identity_change(&mut self, notice: impl Into<String>) {
        self.workspaces.clear();
        self.active_workspace_id = None;
        self.projects.clear();
        self.workflows.clear();
        self.issues.clear();
        self.comments.clear();
        self.runs.clear();
        self.run_logs.clear();
        self.log_search_query.clear();
        self.log_search_focused = false;
        self.hosts.clear();
        self.bots.clear();
        self.selected_bot_id = None;
        self.squads.clear();
        self.autopilots.clear();
        self.inbox_items.clear();
        self.inbox_scroll_offsets = [0; 3];
        self.project_filter_priority = None;
        self.project_filter_status = None;
        self.selected_doc_id = None;
        self.approvals.clear();
        self.sessions.clear();
        self.active_session_id = None;
        self.project_chats.clear();
        self.compose_focused = false;
        self.thread_turns.clear();
        self.docs.clear();
        self.mounts.clear();
        self.doc_cache.clear();
        self.doc_drafts.clear();
        self.drafts.clear();
        self.chat_delivery.clear();
        self.view_anchors.clear();
        self.selected_issue_id = None;
        self.inspector_issue_id = None;
        self.inbox_selected_issue = None;
        self.inbox_return_anchor = None;
        self.inbox_undo = None;
        self.pending_move_warning = None;
        self.move_picker = None;
        self.move_picker_focus = 0;
        self.show_create_issue = false;
        self.create_issue_title.clear();
        self.create_issue_project_id = None;
        self.create_issue_pending = None;
        self.approval_review = ApprovalReviewState::default();
        self.active_run_count = None;
        self.synced = false;
        self.peer_count = 0;
        self.engram_available = false;
        self.engram_status_note = None;
        "Resyncing after identity change".clone_into(&mut self.last_synced_label);
        self.ps = crate::profiles_spaces::ProfilesSpacesState::default();
        self.revoked_notice = Some(notice.into());
    }

    /// Returns `true` when `⌘Q` must show the Cancel-focused quit prompt on a managed node.
    #[must_use]
    pub fn should_prompt_on_quit(&self) -> bool {
        self.node
            .ownership()
            .is_some_and(crate::node::NodeOwnership::can_stop_on_quit)
            && !matches!(self.active_run_count, Some(0))
    }

    /// Immediately purges cached document bodies, headings, search hits, and drafts
    /// referencing revoked records (`docs/design/soma-clients.md` §6.9).
    pub fn purge_revoked_doc(&mut self, doc_id: DocId) {
        self.doc_cache.remove(&doc_id);
        self.doc_drafts.remove(&doc_id);
        self.docs.retain(|d| d.doc_id != doc_id);
        if self.selected_doc_id == Some(doc_id) {
            self.selected_doc_id = None;
        }
        self.revoked_notice =
            Some("Access revoked — cached content purged immediately.".to_owned());
    }

    /// Immediately purges cached docs and private project chat state on a policy generation invalidation.
    pub fn purge_all_docs_for_policy_change(&mut self, new_generation: u64) {
        if new_generation <= self.policy_generation {
            return;
        }
        self.policy_generation = new_generation;
        self.doc_cache.clear();
        self.doc_drafts.clear();
        self.docs.clear();
        self.selected_doc_id = None;
        let project_threads: BTreeSet<ThreadId> = self
            .project_chats
            .values()
            .map(|(b, _)| b.thread_id)
            .collect();
        self.project_chats.clear();
        for tid in &project_threads {
            self.thread_turns.remove(tid);
        }
        self.drafts
            .retain(|k, _| !project_threads.contains(&k.thread_id));
        self.chat_delivery
            .retain(|k, _| !project_threads.contains(&k.thread_id));
        self.compose_focused = false;
        self.synced = false;
        self.revoked_notice = Some(format!(
            "Policy generation updated to {new_generation} — cached docs and project chats purged."
        ));
    }

    /// Returns the node-verified private project chat binding and session for `project_id`, if any.
    pub fn verified_project_chat(
        &self,
        project_id: ProjectId,
    ) -> Option<&(ProjectChatBinding, SessionRecord)> {
        self.project_chats.get(&project_id)
    }

    /// Immediately drops any cached `project_chats` entry whose binding was removed or changed
    /// by an updated `ProjectRecord`, purging its turns, drafts, and delivery state immediately
    /// (without touching standing session drafts) and requiring fresh `ResolveProjectChat`.
    pub fn sync_project_chat_from_record(&mut self, project: &ProjectRecord) {
        let stale = match (
            &project.private_chat,
            self.project_chats.get(&project.project_id),
        ) {
            (None, Some(_)) => true,
            (Some(new_b), Some((old_b, _))) => {
                old_b.session_id != new_b.session_id
                    || old_b.thread_id != new_b.thread_id
                    || old_b.lead_bot_id != new_b.lead_bot_id
                    || old_b.policy_generation != new_b.policy_generation
            }
            _ => false,
        };
        if stale {
            if let Some((old_binding, _)) = self.project_chats.remove(&project.project_id) {
                let tid = old_binding.thread_id;
                self.thread_turns.remove(&tid);
                self.drafts.retain(|k, _| k.thread_id != tid);
                self.chat_delivery.retain(|k, _| k.thread_id != tid);
            }
            if matches!(self.destination, Destination::Project(pid) if pid == project.project_id) {
                self.compose_focused = false;
            }
        }
    }

    /// Returns true when the verified private project chat composer is visibly rendered
    /// and no blocking modal/overlay covers it.
    pub fn project_chat_composer_visible(&self, project_id: ProjectId) -> bool {
        matches!(self.destination, Destination::Project(pid) if pid == project_id)
            && !self.focused_board_list
            && self.verified_project_chat(project_id).is_some()
            && !self.show_command_palette
            && !self.show_help_overlay
            && !self.show_quit_sheet
            && !self.show_create_issue
            && self.move_picker.is_none()
            && self.pending_move_warning.is_none()
            && self.approval_review.open_approval_id.is_none()
            && !self.log_search_focused
            && (self.layout() == PaneLayout::ThreePane
                || (self.inspector_issue_id.is_none()
                    && self.project_companion == ProjectCompanionView::Chat))
    }

    /// Returns the `(DraftKey, ThreadId)` for the currently visible chat composer:
    /// - On `Destination::Chat`: the active standing 1:1 session (when visible).
    /// - On `Destination::Project(pid)` when `!focused_board_list`: only if `somad` verified a
    ///   private `ProjectChatBinding` for `pid` and the composer is visibly active.
    pub fn active_chat_target(&self) -> Option<(DraftKey, ThreadId)> {
        match self.destination {
            Destination::Chat
                if self.layout() == PaneLayout::ThreePane || self.inspector_issue_id.is_none() =>
            {
                let session = self
                    .active_session_id
                    .and_then(|sid| self.sessions.iter().find(|s| s.session_id == sid))
                    .or_else(|| self.sessions.first())?;
                let host_id = self
                    .hosts
                    .first()
                    .map_or_else(HostId::new_v4, |h| h.host_id);
                Some((
                    DraftKey {
                        account_id: self.account_id.clone(),
                        profile_id: self.ps.active_profile_id,
                        host_id,
                        workspace_id: self.active_workspace_id,
                        session_id: session.session_id,
                        thread_id: session.thread_id,
                    },
                    session.thread_id,
                ))
            }
            Destination::Project(pid) if self.project_chat_composer_visible(pid) => {
                let (binding, _) = self.project_chats.get(&pid)?;
                let host_id = self
                    .hosts
                    .first()
                    .map_or_else(HostId::new_v4, |h| h.host_id);
                Some((
                    DraftKey {
                        account_id: self.account_id.clone(),
                        profile_id: self.ps.active_profile_id,
                        host_id,
                        workspace_id: Some(binding.workspace_id),
                        session_id: binding.session_id,
                        thread_id: binding.thread_id,
                    },
                    binding.thread_id,
                ))
            }
            _ => None,
        }
    }

    /// Toggles `v` in place inside the Project companion when not focused, or in Main when focused.
    pub fn toggle_issue_view_mode(&mut self) {
        if matches!(self.destination, Destination::Project(_)) && !self.focused_board_list {
            self.companion_issue_mode = self.companion_issue_mode.toggle();
        } else {
            self.focused_issue_mode = self.focused_issue_mode.toggle();
        }
    }

    /// Opens an issue from either the Project companion or Main collection.
    pub fn open_issue_detail(&mut self, issue_id: IssueId, from_companion: bool) {
        self.inspector_issue_id = Some(issue_id);
        self.selected_issue_id = Some(issue_id);
        self.issue_detail_opened_from_companion = from_companion;
        self.inspector_open = true;
    }

    /// Pops Issue Detail back to its exact invoking context.
    pub fn close_issue_detail(&mut self) {
        self.inspector_issue_id = None;
        if let Some(anchor) = self.inbox_return_anchor.take()
            && self.destination == Destination::Inbox
        {
            self.inbox_selected_issue = Some(anchor);
        }
    }

    /// Returns `true` if `issue` sits in a workflow lane categorized as `in_progress`.
    #[must_use]
    pub fn is_issue_in_progress(&self, issue: &IssueRecord) -> bool {
        if let Some(wf) = self.workflows.get(&issue.project_id)
            && let Some(col) = wf.columns.iter().find(|c| c.key == issue.status)
        {
            return col.category == "in_progress";
        }
        issue.status == "in_progress"
    }

    /// Returns allowed next workflow transitions for `issue_id` from its project workflow.
    ///
    /// Matches `somad` semantics: an empty `allowed_next` list permits transitioning to any
    /// other workflow column in position order.
    #[must_use]
    pub fn allowed_transitions(&self, issue_id: IssueId) -> Vec<(String, String, bool)> {
        let Some(issue) = self.issues.get(&issue_id) else {
            return Vec::new();
        };
        let Some(wf) = self.workflows.get(&issue.project_id) else {
            return Vec::new();
        };
        let Some(current) = wf.columns.iter().find(|c| c.key == issue.status) else {
            return Vec::new();
        };
        if current.allowed_next.is_empty() {
            let mut cols: Vec<_> = wf
                .columns
                .iter()
                .filter(|c| c.key != issue.status)
                .collect();
            cols.sort_by_key(|c| c.position);
            return cols
                .into_iter()
                .map(|c| (c.key.clone(), c.label.clone(), c.starts_run_on_enter))
                .collect();
        }
        current
            .allowed_next
            .iter()
            .filter_map(|next_key| {
                wf.columns
                    .iter()
                    .find(|c| &c.key == next_key)
                    .map(|c| (c.key.clone(), c.label.clone(), c.starts_run_on_enter))
            })
            .collect()
    }

    /// Returns workflow lanes in project-defined order (never alphabetical).
    #[must_use]
    pub fn ordered_workflow_lanes(&self, project_id: ProjectId) -> Vec<(String, String, bool)> {
        if let Some(wf) = self.workflows.get(&project_id) {
            let mut cols = wf.columns.clone();
            cols.sort_by_key(|c| c.position);
            return cols
                .into_iter()
                .map(|c| (c.key, c.label, c.starts_run_on_enter))
                .collect();
        }
        Vec::new()
    }

    /// Prepares a move request, warning if the target workflow step starts an agent run.
    pub fn request_move_issue(&mut self, issue_id: IssueId, to_status: &str) -> bool {
        let Some(issue) = self.issues.get(&issue_id) else {
            return false;
        };
        let starts_run = self
            .workflows
            .get(&issue.project_id)
            .and_then(|wf| wf.columns.iter().find(|c| c.key == to_status))
            .is_some_and(|c| c.starts_run_on_enter);
        if starts_run {
            self.pending_move_warning = Some(PendingMoveWarning {
                epoch: 0,
                issue_id,
                base_revision: issue.revision,
                to_status: to_status.to_owned(),
                message: format!(
                    "Moving {} to `{to_status}` will start an agent run.",
                    issue.key.as_str()
                ),
            });
            return true;
        }
        self.pending_move_warning = None;
        false
    }

    /// Begins a chat send using an immutable `(CommandId, sent_text)` binding.
    ///
    /// - Blocks concurrent sends while a command for `key` is already `Sending`.
    /// - On `UnknownReceipt`, allows retrying the exact same `sent_text` with its original
    ///   `CommandId`, and rejects reusing that `CommandId` if the draft text changed.
    pub fn begin_chat_send(&mut self, key: DraftKey) -> Option<CommandId> {
        let current_text = self.draft_for(&key).to_owned();
        match self.chat_delivery.get(&key) {
            Some(ChatDeliveryState::Sending { .. }) => None,
            Some(ChatDeliveryState::UnknownReceipt {
                command_id,
                sent_text,
                ..
            }) => {
                if &current_text != sent_text {
                    return None;
                }
                let existing = *command_id;
                let kept_text = sent_text.clone();
                self.chat_delivery.insert(
                    key,
                    ChatDeliveryState::Sending {
                        command_id: existing,
                        sent_text: kept_text,
                    },
                );
                Some(existing)
            }
            _ => {
                let command_id = CommandId::new_v7();
                self.chat_delivery.insert(
                    key,
                    ChatDeliveryState::Sending {
                        command_id,
                        sent_text: current_text,
                    },
                );
                Some(command_id)
            }
        }
    }

    /// Records delivery and clears the draft ONLY if it still equals the acknowledged `sent_text`.
    pub fn record_chat_delivered(&mut self, key: &DraftKey, command_id: CommandId) {
        let sent_text = match self.chat_delivery.get(key) {
            Some(
                ChatDeliveryState::Sending {
                    command_id: c,
                    sent_text,
                }
                | ChatDeliveryState::UnknownReceipt {
                    command_id: c,
                    sent_text,
                    ..
                },
            ) if *c == command_id => Some(sent_text.clone()),
            _ => None,
        };
        self.chat_delivery
            .insert(key.clone(), ChatDeliveryState::Delivered { command_id });
        if let Some(ack_text) = sent_text
            && self.drafts.get(key) == Some(&ack_text)
        {
            self.drafts.remove(key);
        }
    }

    pub fn record_chat_unknown_receipt(
        &mut self,
        key: &DraftKey,
        command_id: CommandId,
        reason: impl Into<String>,
    ) {
        let sent_text = match self.chat_delivery.get(key) {
            Some(
                ChatDeliveryState::Sending { sent_text, .. }
                | ChatDeliveryState::UnknownReceipt { sent_text, .. },
            ) => sent_text.clone(),
            _ => self.draft_for(key).to_owned(),
        };
        self.chat_delivery.insert(
            key.clone(),
            ChatDeliveryState::UnknownReceipt {
                command_id,
                sent_text,
                reason: reason.into(),
            },
        );
    }

    pub fn record_inbox_undo(&mut self, issue_id: IssueId, prev_tab: InboxTab, prev_unread: bool) {
        self.inbox_undo = Some(InboxUndoEntry {
            issue_id,
            previous_tab: prev_tab,
            previous_unread: prev_unread,
            expires_at: Instant::now() + Duration::from_secs(10),
        });
    }

    pub fn pending_approvals_count(&self) -> usize {
        self.approvals
            .values()
            .filter(|a| a.state == ApprovalState::Pending)
            .count()
    }

    pub fn unread_inbox_count(&self) -> usize {
        self.inbox_items.values().filter(|i| i.unread).count()
    }

    /// Returns the scroll offset for the active Inbox tab.
    #[must_use]
    pub const fn inbox_offset(&self) -> usize {
        let idx = match self.inbox_tab {
            InboxTab::Inbox => 0,
            InboxTab::Snoozed => 1,
            InboxTab::Archived => 2,
        };
        self.inbox_scroll_offsets[idx]
    }

    /// Sets the scroll offset for the active Inbox tab.
    pub const fn set_inbox_offset(&mut self, offset: usize) {
        let idx = match self.inbox_tab {
            InboxTab::Inbox => 0,
            InboxTab::Snoozed => 1,
            InboxTab::Archived => 2,
        };
        self.inbox_scroll_offsets[idx] = offset;
    }

    /// Ranks Command Palette (`⌘K`) jumps by exact scoped ID, title prefix, then recency.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn search_command_palette(&self, query: &str) -> Vec<(String, String, PaletteTarget)> {
        let q = query.trim().to_ascii_lowercase();
        let mut results: Vec<(u8, String, String, PaletteTarget)> = Vec::new();

        let nav_items = [
            ("Inbox", "Grouped triage", Destination::Inbox),
            ("Approvals", "Human review queue", Destination::Approvals),
            ("Chat", "Private 1:1 sessions", Destination::Chat),
            (
                "Docs / Vaults",
                "Mounts & workspace docs",
                Destination::DocsVaults,
            ),
            ("Views", "My Issues & All Issues", Destination::Views),
            (
                "Agents & Squads",
                "Roster & capabilities",
                Destination::AgentsSquads,
            ),
            ("Autopilot", "Schedules & wakeups", Destination::Autopilot),
            (
                "Settings",
                "Account, Workspace, Infrastructure",
                Destination::Settings,
            ),
        ];

        for (title, sub, dest) in nav_items {
            let t_low = title.to_ascii_lowercase();
            let rank = if q.is_empty() {
                3
            } else if t_low == q {
                0
            } else if t_low.starts_with(&q) {
                1
            } else if t_low.contains(&q) || sub.to_ascii_lowercase().contains(&q) {
                2
            } else {
                continue;
            };
            results.push((
                rank,
                title.to_owned(),
                sub.to_owned(),
                PaletteTarget::Destination(dest),
            ));
        }

        for proj in &self.projects {
            let name_low = proj.name.to_ascii_lowercase();
            let rank = if q.is_empty() {
                3
            } else if name_low == q || proj.key_prefix.to_ascii_lowercase() == q {
                0
            } else if name_low.starts_with(&q) {
                1
            } else if name_low.contains(&q) {
                2
            } else {
                continue;
            };
            results.push((
                rank,
                format!("# {}", proj.name),
                proj.key_prefix.clone(),
                PaletteTarget::Destination(Destination::Project(proj.project_id)),
            ));
        }

        if !q.is_empty() {
            for issue in self.issues.values() {
                let key_low = issue.key.as_str().to_ascii_lowercase();
                let title_low = issue.title.to_ascii_lowercase();
                let rank = if key_low == q {
                    0
                } else if key_low.starts_with(&q) || title_low.starts_with(&q) {
                    1
                } else if key_low.contains(&q) || title_low.contains(&q) {
                    2
                } else {
                    continue;
                };
                results.push((
                    rank,
                    format!("{}  {}", issue.key.as_str(), issue.title),
                    format!("Issue · {}", issue.status),
                    PaletteTarget::Issue {
                        project_id: issue.project_id,
                        issue_id: issue.issue_id,
                    },
                ));
            }
            for doc in &self.docs {
                if let synapse::visibility::DocumentScope::Workspace { workspace_id, .. } =
                    &doc.scope
                    && self.active_workspace_id.is_some()
                    && self.active_workspace_id != Some(*workspace_id)
                {
                    continue;
                }
                let title_low = doc.title.to_ascii_lowercase();
                let rank = if title_low == q {
                    0
                } else if title_low.starts_with(&q) {
                    1
                } else if title_low.contains(&q) {
                    2
                } else {
                    continue;
                };
                results.push((
                    rank,
                    doc.title.clone(),
                    format!("Doc · rev {}", doc.revision),
                    PaletteTarget::Doc { doc_id: doc.doc_id },
                ));
            }
            for bot in &self.bots {
                let name_low = bot.display_name.to_ascii_lowercase();
                let addr_low = bot.address.as_str().to_ascii_lowercase();
                let rank = if name_low == q || addr_low == q {
                    0
                } else if name_low.starts_with(&q) || addr_low.starts_with(&q) {
                    1
                } else if name_low.contains(&q) || addr_low.contains(&q) {
                    2
                } else {
                    continue;
                };
                results.push((
                    rank,
                    bot.display_name.clone(),
                    format!("Bot · {}", bot.address.as_str()),
                    PaletteTarget::Bot { bot_id: bot.bot_id },
                ));
            }
        }

        results.sort_by_key(|(rank, title, _, _)| (*rank, title.clone()));
        results
            .into_iter()
            .map(|(_, title, sub, target)| (title, sub, target))
            .collect()
    }
}

/// Convenience helper for converting `IssuePriority` to a display badge label.
#[must_use]
pub const fn priority_label(priority: IssuePriority) -> &'static str {
    match priority {
        IssuePriority::Urgent => "Urgent",
        IssuePriority::High => "High",
        IssuePriority::Medium => "Medium",
        IssuePriority::Low => "Low",
        IssuePriority::None => "None",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use synapse::ids::{HostId, IssueKey, ItemId, QualifiedAddress, RunId, Timestamp};

    fn make_approval(state: ApprovalState, revision: u64) -> ApprovalRecord {
        ApprovalRecord {
            approval_id: ApprovalId::new_v4(),
            requester: QualifiedAddress::parse("kit@local").expect("addr"),
            host_id: HostId::new_v4(),
            requested_action: "deploy".to_owned(),
            scope: "workspace:soma".to_owned(),
            consequences: "Deploys release build".to_owned(),
            state,
            revision,
            expires_at: Timestamp::parse("2030-01-01T00:00:00Z").expect("ts"),
        }
    }

    #[test]
    fn approval_safety_invariants_hold() {
        let mut review = ApprovalReviewState::default();
        let valid = make_approval(ApprovalState::Pending, 1);
        review.open(valid.approval_id);
        assert_eq!(review.focus, ApprovalFocus::NeutralDefer);

        // Step 1 cannot submit directly without confirm.
        assert!(review.submit(&valid, false).is_none());

        // Step 2 lands on Back.
        assert!(review.begin_confirm(&valid, PendingDecisionChoice::Approve));
        assert_eq!(review.focus, ApprovalFocus::ConfirmBack);

        // First confirm locks single-flight.
        let (cmd, choice) = review.submit(&valid, true).expect("submit succeeds");
        assert_eq!(choice, PendingDecisionChoice::Approve);
        assert!(review.is_locked(valid.approval_id));

        // Rapid double-submit blocked.
        assert!(review.submit(&valid, true).is_none());

        // Post-submit Esc preserves lock across dismissal and reopen.
        review.dismiss();
        assert!(review.is_locked(valid.approval_id));
        review.open(valid.approval_id);
        assert!(review.is_locked(valid.approval_id));

        // Reconciliation clears lock.
        review.reconcile(valid.approval_id);
        assert!(!review.is_locked(valid.approval_id));
        let _ = cmd;

        // Expired approvals cannot start confirmation.
        let expired = make_approval(ApprovalState::Expired, 1);
        assert!(!review.begin_confirm(&expired, PendingDecisionChoice::Approve));

        // Revision drift invalidates confirmation without submitting.
        let mut drifted = make_approval(ApprovalState::Pending, 1);
        assert!(review.begin_confirm(&drifted, PendingDecisionChoice::Deny));
        drifted.revision = 2;
        assert!(review.submit(&drifted, true).is_none());
        assert!(review.last_error.is_some());
    }

    #[test]
    fn draft_isolation_and_lost_ack_reuse_command_id() {
        let mut state = DesktopState::default();
        let host = HostId::new_v4();
        let ws = WorkspaceId::new_v4();
        let sess = SessionId::new_v4();
        let thread = ThreadId::new_v4();

        let key_a = DraftKey {
            account_id: "alice".to_owned(),
            profile_id: None,
            host_id: host,
            workspace_id: Some(ws),
            session_id: sess,
            thread_id: thread,
        };
        let key_b = DraftKey {
            account_id: "bob".to_owned(),
            ..key_a.clone()
        };

        state.set_draft(key_a.clone(), "Alice private draft");
        assert_eq!(state.draft_for(&key_a), "Alice private draft");
        assert_eq!(state.draft_for(&key_b), "");

        let cmd1 = state.begin_chat_send(key_a.clone()).expect("first send");
        // Concurrent second send while `cmd1` is still in flight is blocked.
        state.set_draft(key_a.clone(), "Alice edited while sending");
        assert!(state.begin_chat_send(key_a.clone()).is_none());

        state.record_chat_unknown_receipt(&key_a, cmd1, "lost ack");
        // Retrying an unknown receipt with CHANGED text is rejected (immutable CommandId binding).
        assert!(state.begin_chat_send(key_a.clone()).is_none());
        // Retrying with the EXACT original text reuses the exact same CommandId.
        state.set_draft(key_a.clone(), "Alice private draft");
        let cmd2 = state
            .begin_chat_send(key_a.clone())
            .expect("idempotent retry");
        assert_eq!(cmd1, cmd2);
        // Draft stays intact until delivered.
        assert_eq!(state.draft_for(&key_a), "Alice private draft");

        state.record_chat_delivered(&key_a, cmd2);
        assert_eq!(state.draft_for(&key_a), "");

        // Newer edit after send MUST survive the earlier send's acknowledgement.
        state.set_draft(key_a.clone(), "first");
        let cmd3 = state.begin_chat_send(key_a.clone()).expect("third send");
        state.set_draft(key_a.clone(), "first + unsent edit");
        state.record_chat_delivered(&key_a, cmd3);
        assert_eq!(state.draft_for(&key_a), "first + unsent edit");
    }

    #[test]
    fn run_log_buffer_caps_dedups_detects_gaps_and_searches_fast() {
        let run_id = RunId::new_v4();
        let mut buf = RunLogBuffer::new(500);
        let ts = Timestamp::parse("2026-12-30T00:00:00Z").expect("ts");

        let start = Instant::now();
        for seq in 1..=6_000_u64 {
            if seq == 5_555 {
                continue; // inject gap
            }
            let text = if seq == 5_900 {
                "\x1b[31mneedle-marker\x1b[0m line".to_owned()
            } else {
                format!("event {seq}")
            };
            buf.push(RunLogLine {
                run_id,
                run_seq: seq,
                stream: "stdout".to_owned(),
                text,
                timestamp: ts.clone(),
            });
        }
        assert_eq!(buf.lines.len(), 500);
        assert_eq!(buf.peak_buffered, 500);
        assert!(buf.evicted_count > 5_000);
        assert_eq!(buf.unavailable_count(), 1);
        assert!(!buf.push(RunLogLine {
            run_id,
            run_seq: 10, // already evicted duplicate
            stream: "stdout".to_owned(),
            text: "dup".to_owned(),
            timestamp: ts.clone(),
        }));
        assert!(!buf.push(RunLogLine {
            run_id,
            run_seq: 5_900, // in-buffer duplicate
            stream: "stdout".to_owned(),
            text: "dup".to_owned(),
            timestamp: ts,
        }));

        // ANSI stripped -> inert text.
        let hits = buf.search("needle-marker");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].text, "needle-marker line");
        assert!(start.elapsed() < Duration::from_secs(2));

        // 20 searches each well under 100ms.
        for _ in 0..20 {
            let t = Instant::now();
            let _ = buf.search("needle-marker");
            assert!(t.elapsed() < Duration::from_millis(100));
        }
    }

    #[test]
    fn revocation_purges_cached_docs_and_drafts_immediately() {
        let mut state = DesktopState::default();
        let doc_id = DocId::new_v4();
        state.selected_doc_id = Some(doc_id);
        state.doc_cache.insert(doc_id, "secret body".to_owned());
        state.doc_drafts.insert(doc_id, "unsent edit".to_owned());

        state.purge_revoked_doc(doc_id);
        assert!(state.doc_cache.is_empty());
        assert!(state.doc_drafts.is_empty());
        assert!(state.selected_doc_id.is_none());
        assert!(state.revoked_notice.is_some());
    }

    #[test]
    fn project_progress_honors_workflow_categories_and_omits_zero_denominator() {
        assert_eq!(project_progress_percent(&[], None), None);

        let cancelled = IssueRecord {
            issue_id: IssueId::new_v4(),
            project_id: ProjectId::new_v4(),
            key: IssueKey::parse("OOS-1").expect("key"),
            title: "Cancelled".to_owned(),
            description: String::new(),
            status: "cancelled".to_owned(),
            priority: IssuePriority::Low,
            parent_id: None,
            stage: None,
            blocked_by: Vec::new(),
            revision: 1,
            updated_at: Timestamp::parse("2026-12-30T00:00:00Z").expect("ts"),
            properties: BTreeMap::new(),
            external_ref: None,
            human_assignees: Vec::new(),
            bot_assignee: None,
            labels: Vec::new(),
            sync_state: synapse::tracker::IssueSyncState::Native,
            source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
        };
        assert_eq!(project_progress_percent(&[&cancelled], None), None);

        let mut done = cancelled.clone();
        done.status = "done".to_owned();
        let mut open = cancelled.clone();
        open.status = "in_progress".to_owned();
        assert_eq!(
            project_progress_percent(&[&done, &open, &cancelled], None),
            Some(50)
        );

        // Custom workflow category: `shipped` with category "done" counts as 100%.
        let mut shipped = cancelled.clone();
        shipped.status = "shipped".to_owned();
        let wf = WorkflowDefinition {
            project_id: shipped.project_id,
            name: "Custom".to_owned(),
            revision: 1,
            columns: vec![
                synapse::somad::WorkflowColumn {
                    key: "shipped".to_owned(),
                    label: "Shipped".to_owned(),
                    category: "done".to_owned(),
                    position: 0,
                    handoff_bot: None,
                    starts_run_on_enter: false,
                    allowed_next: Vec::new(),
                },
                synapse::somad::WorkflowColumn {
                    key: "wontfix".to_owned(),
                    label: "Won't Fix".to_owned(),
                    category: "closed".to_owned(),
                    position: 1,
                    handoff_bot: None,
                    starts_run_on_enter: false,
                    allowed_next: Vec::new(),
                },
            ],
        };
        let mut wontfix = cancelled;
        wontfix.status = "wontfix".to_owned();
        assert_eq!(
            project_progress_percent(&[&shipped, &wontfix], Some(&wf)),
            Some(100)
        );
    }

    #[test]
    fn expired_timestamp_blocks_approval_begin_and_submit() {
        let mut review = ApprovalReviewState::default();
        let mut old = make_approval(ApprovalState::Pending, 1);
        old.expires_at = Timestamp::parse("2020-01-01T00:00:00Z").expect("ts");
        assert!(!review.begin_confirm(&old, PendingDecisionChoice::Approve));
        assert!(review.submit(&old, true).is_none());
        assert!(!review.is_locked(old.approval_id));
    }

    #[test]
    fn quit_prompt_triggers_for_unknown_or_active_runs_on_managed_node() {
        let mut state = DesktopState {
            node: NodeLifecycleState::Connected {
                ownership: crate::node::NodeOwnership::DesktopManaged,
                node_name: "local".to_owned(),
                protocol_version: "0.1.0".to_owned(),
                socket_path: std::path::PathBuf::from("/tmp/s.sock"),
                pid: Some(123),
            },
            active_run_count: None,
            ..DesktopState::default()
        };
        assert!(state.should_prompt_on_quit());
        state.active_run_count = Some(2);
        assert!(state.should_prompt_on_quit());
        state.active_run_count = Some(0);
        assert!(!state.should_prompt_on_quit());

        state.node = NodeLifecycleState::Connected {
            ownership: crate::node::NodeOwnership::ExternalService,
            node_name: "local".to_owned(),
            protocol_version: "0.1.0".to_owned(),
            socket_path: std::path::PathBuf::from("/tmp/s.sock"),
            pid: None,
        };
        state.active_run_count = None;
        assert!(!state.should_prompt_on_quit());
    }

    #[test]
    fn state_reset_clears_all_identity_bound_caches() {
        let mut state = DesktopState::default();
        let doc_id = DocId::new_v4();
        let issue = IssueRecord {
            issue_id: IssueId::new_v4(),
            project_id: ProjectId::new_v4(),
            key: IssueKey::parse("OOS-9").expect("key"),
            title: "Before restart".to_owned(),
            description: String::new(),
            status: "todo".to_owned(),
            priority: IssuePriority::Medium,
            parent_id: None,
            stage: None,
            blocked_by: Vec::new(),
            revision: 1,
            updated_at: Timestamp::parse("2026-12-30T00:00:00Z").expect("ts"),
            properties: BTreeMap::new(),
            external_ref: None,
            human_assignees: Vec::new(),
            bot_assignee: None,
            labels: Vec::new(),
            sync_state: synapse::tracker::IssueSyncState::Native,
            source_integrity: synapse::engram::authz::IntegrityTier::T1VerifiedHuman,
        };
        state.issues.insert(issue.issue_id, issue);
        state.doc_cache.insert(doc_id, "secret".to_owned());
        state.active_run_count = Some(3);
        state.reset_for_identity_change("identity changed");
        assert!(state.issues.is_empty());
        assert!(state.doc_cache.is_empty());
        assert!(state.active_run_count.is_none());
        assert!(state.revoked_notice.is_some());
    }

    #[test]
    fn view_mode_toggle_keeps_companion_and_focused_independent() {
        let mut state = DesktopState {
            destination: Destination::Project(ProjectId::new_v4()),
            focused_board_list: false,
            ..DesktopState::default()
        };
        assert_eq!(state.companion_issue_mode, IssueViewMode::List);
        state.toggle_issue_view_mode();
        assert_eq!(state.companion_issue_mode, IssueViewMode::Board);
        assert_eq!(state.focused_issue_mode, IssueViewMode::List);

        state.focused_board_list = true;
        state.toggle_issue_view_mode();
        assert_eq!(state.focused_issue_mode, IssueViewMode::Board);
        assert_eq!(state.companion_issue_mode, IssueViewMode::Board);
    }

    #[test]
    fn project_chat_composer_gated_by_overlays_and_narrow_detail() {
        let ws_id = WorkspaceId::new_v4();
        let pid = ProjectId::new_v4();
        let sid = SessionId::new_v4();
        let tid = ThreadId::new_v4();
        let bot_id = BotId::new_v4();
        let binding = ProjectChatBinding {
            project_id: pid,
            workspace_id: ws_id,
            session_id: sid,
            thread_id: tid,
            lead_bot_id: bot_id,
            lead_bot_slug: synapse::ids::AgentSlug::parse("chief").expect("slug"),
            lead_display_name: "Chief".to_owned(),
            peer_tainted: false,
            policy_generation: 1,
        };
        let session = SessionRecord {
            session_id: sid,
            thread_id: tid,
            title: "Alpha · Chief".to_owned(),
            peer_tainted: false,
            latest_sequence: synapse::ids::Sequence(0),
            kind: synapse::somad::SessionKind::ProjectChat {
                workspace_id: ws_id,
                project_id: pid,
                lead_bot_id: bot_id,
            },
        };
        let mut state = DesktopState {
            destination: Destination::Project(pid),
            focused_board_list: false,
            window_width_pt: 1440.0,
            ..DesktopState::default()
        };
        state.project_chats.insert(pid, (binding, session));
        assert!(state.project_chat_composer_visible(pid));
        assert!(state.active_chat_target().is_some());

        // Create Issue modal hides composer and blocks active_chat_target().
        state.show_create_issue = true;
        assert!(!state.project_chat_composer_visible(pid));
        assert!(state.active_chat_target().is_none());
        state.show_create_issue = false;

        // Narrow layout with in-place Issue Detail hides composer.
        state.window_width_pt = 800.0;
        state.inspector_issue_id = Some(IssueId::new_v4());
        assert!(!state.project_chat_composer_visible(pid));
        assert!(state.active_chat_target().is_none());
    }

    #[test]
    fn dummy_item_id_compiles() {
        let _ = ItemId::new_v4();
    }
}
