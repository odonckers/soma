//! Typed RPC helper methods on [`HostConnection`] covering the full `SomadRequest` surface.

use synapse::engram::authz::{DataClassification, RecordAudience, VaultId};
use synapse::engram::terminology::{
    GlossaryTier, TermConflictDiagnostic, TermRecord, TermStatus, TermSummary,
};
use synapse::ids::{
    ApprovalId, BotId, CommandId, DocId, FolderId, HostId, IssueId, ItemId, MountId, ProjectId,
    QualifiedAddress, RelativeDocPath, RunId, Sequence, SquadId, TermId, ThreadId, Timestamp,
    TurnId, WorkspaceId,
};
use synapse::somad::{
    ActivityEntry, ApprovalDecision, ApprovalRecord, AutopilotRecord, BotDescriptor,
    BotHarnessConfigView, BotProviderOverride, EngramDocGatewayRequest,
    EngramTerminologyGatewayRequest, GatewayDocSummary, HandoffDirection, HostDescriptor,
    InboxItem, InboxMutation, IssueComment, IssuePriority, IssueRecord, PeerHandoffRecord,
    ProjectChatBinding, ProjectRecord, ReplyAction, SessionRecord, SomadRequest, SomadResponse,
    SomadSubscriptionTarget, SquadRecord, TaskRunRecord, TransitionPreview, TurnRecord,
    WorkflowDefinition, WorkspaceRecord,
};

use crate::connection::{HostConnection, SubscriptionHandle};
use crate::error::ClientError;

/// Parameters for [`HostConnection::set_bot_harness_config`].
#[derive(Debug, Clone)]
pub struct SetBotHarnessConfigParams {
    pub bot_id: BotId,
    pub expected_policy_generation: Option<u64>,
    pub profile: Option<String>,
    pub clear_profile: bool,
    pub harness: Option<String>,
    pub clear_harness: bool,
    pub provider: Option<BotProviderOverride>,
}

impl SetBotHarnessConfigParams {
    pub fn new(bot_id: BotId) -> Self {
        Self {
            bot_id,
            expected_policy_generation: None,
            profile: None,
            clear_profile: false,
            harness: None,
            clear_harness: false,
            provider: None,
        }
    }

    #[must_use]
    pub fn expected_policy_generation(mut self, generation: u64) -> Self {
        self.expected_policy_generation = Some(generation);
        self
    }

    #[must_use]
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self.clear_profile = false;
        self
    }

    #[must_use]
    pub fn clear_profile(mut self) -> Self {
        self.profile = None;
        self.clear_profile = true;
        self
    }

    #[must_use]
    pub fn harness(mut self, harness: impl Into<String>) -> Self {
        self.harness = Some(harness.into());
        self.clear_harness = false;
        self
    }

    #[must_use]
    pub fn clear_harness(mut self) -> Self {
        self.harness = None;
        self.clear_harness = true;
        self
    }

    #[must_use]
    pub fn provider(mut self, provider: BotProviderOverride) -> Self {
        self.provider = Some(provider);
        self
    }

    #[must_use]
    pub fn clear_provider(mut self) -> Self {
        self.provider = None;
        self
    }
}

/// Generates a fresh client-safe `UUIDv7` [`CommandId`] (never `UUIDv5`).
pub fn new_command_id() -> CommandId {
    CommandId::new_v7()
}

fn unexpected(expected: &str, got: &SomadResponse) -> ClientError {
    ClientError::Protocol(format!("expected {expected} response, got {got:?}"))
}

impl HostConnection {
    pub async fn list_hosts(&self) -> Result<Vec<HostDescriptor>, ClientError> {
        match self.request(SomadRequest::ListHosts).await? {
            SomadResponse::Hosts { hosts } => Ok(hosts),
            other => Err(unexpected("hosts", &other)),
        }
    }

    pub async fn list_bots(&self) -> Result<Vec<BotDescriptor>, ClientError> {
        match self.request(SomadRequest::ListBots).await? {
            SomadResponse::Bots { bots } => Ok(bots),
            other => Err(unexpected("bots", &other)),
        }
    }

    pub async fn resolve_bot(
        &self,
        query: impl Into<String>,
    ) -> Result<BotDescriptor, ClientError> {
        match self
            .request(SomadRequest::ResolveBot {
                query: query.into(),
            })
            .await?
        {
            SomadResponse::Bot { bot } => Ok(bot),
            other => Err(unexpected("bot", &other)),
        }
    }

    pub async fn list_workspaces(&self) -> Result<Vec<WorkspaceRecord>, ClientError> {
        match self.request(SomadRequest::ListWorkspaces).await? {
            SomadResponse::Workspaces { workspaces } => Ok(workspaces),
            other => Err(unexpected("workspaces", &other)),
        }
    }

    pub async fn list_projects(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<ProjectRecord>, ClientError> {
        match self
            .request(SomadRequest::ListProjects { workspace_id })
            .await?
        {
            SomadResponse::Projects { projects } => Ok(projects),
            other => Err(unexpected("projects", &other)),
        }
    }

    /// Resolves and validates the node-verified private project chat binding for the current caller.
    /// Fails closed with `ClientError::Protocol` if wire IDs disagree or only one field is present.
    pub async fn resolve_project_chat(
        &self,
        project_id: ProjectId,
    ) -> Result<Option<(ProjectChatBinding, SessionRecord)>, ClientError> {
        match self
            .request(SomadRequest::ResolveProjectChat { project_id })
            .await?
        {
            SomadResponse::ProjectChat {
                project_id: resp_pid,
                binding: Some(binding),
                session: Some(session),
            } => {
                if resp_pid != project_id
                    || binding.project_id != project_id
                    || binding.session_id != session.session_id
                    || binding.thread_id != session.thread_id
                {
                    return Err(ClientError::Protocol(
                        "mismatched project chat binding identifiers from somad".to_owned(),
                    ));
                }
                Ok(Some((binding, session)))
            }
            SomadResponse::ProjectChat {
                project_id: resp_pid,
                binding: None,
                session: None,
            } => {
                if resp_pid != project_id {
                    return Err(ClientError::Protocol(
                        "mismatched project_id in empty project chat response".to_owned(),
                    ));
                }
                Ok(None)
            }
            SomadResponse::ProjectChat { .. } => Err(ClientError::Protocol(
                "incomplete project chat binding response from somad".to_owned(),
            )),
            other => Err(unexpected("project_chat", &other)),
        }
    }

    /// Resolves the caller's private project chat binding and subscribes to its thread.
    pub async fn subscribe_project_chat(
        &self,
        project_id: ProjectId,
        after: Option<Sequence>,
        initial_credits: u32,
    ) -> Result<Option<(ProjectChatBinding, SessionRecord, SubscriptionHandle)>, ClientError> {
        let Some((binding, session)) = self.resolve_project_chat(project_id).await? else {
            return Ok(None);
        };
        let handle = self
            .subscribe(
                SomadSubscriptionTarget::Thread {
                    thread_id: binding.thread_id,
                },
                after,
                initial_credits,
            )
            .await?;
        Ok(Some((binding, session, handle)))
    }

    pub async fn get_workflow(
        &self,
        project_id: ProjectId,
    ) -> Result<WorkflowDefinition, ClientError> {
        match self
            .request(SomadRequest::GetWorkflow { project_id })
            .await?
        {
            SomadResponse::Workflow { workflow } => Ok(workflow),
            other => Err(unexpected("workflow", &other)),
        }
    }

    pub async fn preview_transition(
        &self,
        issue_id: IssueId,
        to_status: impl Into<String>,
    ) -> Result<TransitionPreview, ClientError> {
        match self
            .request(SomadRequest::PreviewTransition {
                issue_id,
                to_status: to_status.into(),
            })
            .await?
        {
            SomadResponse::TransitionPreview { preview } => Ok(preview),
            other => Err(unexpected("transition_preview", &other)),
        }
    }

    pub async fn get_issue(&self, issue_id: IssueId) -> Result<IssueRecord, ClientError> {
        match self.request(SomadRequest::GetIssue { issue_id }).await? {
            SomadResponse::Issue { issue } => Ok(issue),
            other => Err(unexpected("issue", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_issue(
        &self,
        command_id: CommandId,
        project_id: ProjectId,
        title: impl Into<String>,
        description: impl Into<String>,
        priority: IssuePriority,
        parent_id: Option<IssueId>,
        stage: Option<u32>,
    ) -> Result<IssueRecord, ClientError> {
        match self
            .request(SomadRequest::CreateIssue {
                command_id,
                project_id,
                title: title.into(),
                description: description.into(),
                priority,
                parent_id,
                stage,
                labels: Vec::new(),
                human_assignees: Vec::new(),
                bot_assignee: None,
            })
            .await?
        {
            SomadResponse::Issue { issue } => Ok(issue),
            other => Err(unexpected("issue", &other)),
        }
    }

    pub async fn transition_issue(
        &self,
        command_id: CommandId,
        issue_id: IssueId,
        base_revision: u64,
        to_status: impl Into<String>,
    ) -> Result<IssueRecord, ClientError> {
        match self
            .request(SomadRequest::TransitionIssue {
                command_id,
                issue_id,
                base_revision,
                to_status: to_status.into(),
            })
            .await?
        {
            SomadResponse::Issue { issue } => Ok(issue),
            other => Err(unexpected("issue", &other)),
        }
    }

    pub async fn add_comment(
        &self,
        command_id: CommandId,
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        body: impl Into<String>,
        actions: Vec<ReplyAction>,
    ) -> Result<IssueComment, ClientError> {
        match self
            .request(SomadRequest::AddComment {
                command_id,
                issue_id,
                parent_comment_id,
                body: body.into(),
                actions,
                visibility: synapse::tracker::CommentVisibility::Public,
            })
            .await?
        {
            SomadResponse::Comment { comment } => Ok(comment),
            other => Err(unexpected("comment", &other)),
        }
    }

    pub async fn add_comment_with_visibility(
        &self,
        command_id: CommandId,
        issue_id: IssueId,
        parent_comment_id: Option<ItemId>,
        body: impl Into<String>,
        actions: Vec<ReplyAction>,
        visibility: synapse::tracker::CommentVisibility,
    ) -> Result<IssueComment, ClientError> {
        match self
            .request(SomadRequest::AddComment {
                command_id,
                issue_id,
                parent_comment_id,
                body: body.into(),
                actions,
                visibility,
            })
            .await?
        {
            SomadResponse::Comment { comment } => Ok(comment),
            other => Err(unexpected("comment", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_issue(
        &self,
        command_id: CommandId,
        issue_id: IssueId,
        base_revision: u64,
        title: Option<String>,
        description: Option<String>,
        priority: Option<IssuePriority>,
        add_labels: Vec<String>,
        remove_labels: Vec<String>,
    ) -> Result<IssueRecord, ClientError> {
        match self
            .request(SomadRequest::UpdateIssue {
                command_id,
                issue_id,
                base_revision,
                title,
                description,
                priority,
                add_labels,
                remove_labels,
                human_assignees: None,
                bot_assignee: None,
                clear_bot_assignee: false,
                parent_id: None,
                blocked_by: None,
            })
            .await?
        {
            SomadResponse::Issue { issue } => Ok(issue),
            other => Err(unexpected("issue", &other)),
        }
    }

    pub async fn sync_project(
        &self,
        command_id: CommandId,
        project_id: ProjectId,
    ) -> Result<(ProjectId, u64, synapse::tracker::TrackerHealth), ClientError> {
        match self
            .request(SomadRequest::SyncProject {
                command_id,
                project_id,
            })
            .await?
        {
            SomadResponse::ProjectSynced {
                project_id,
                applied_events,
                tracker_health,
            } => Ok((project_id, applied_events, tracker_health)),
            other => Err(unexpected("project_synced", &other)),
        }
    }

    pub async fn list_create_intents(
        &self,
        project_id: ProjectId,
    ) -> Result<Vec<synapse::tracker::ExternalCreateIntentSummary>, ClientError> {
        match self
            .request(SomadRequest::ListCreateIntents { project_id })
            .await?
        {
            SomadResponse::CreateIntents { create_intents } => Ok(create_intents),
            other => Err(unexpected("create_intents", &other)),
        }
    }

    pub async fn resolve_create_intent(
        &self,
        command_id: CommandId,
        intent_id: uuid::Uuid,
        resolution: synapse::tracker::CreateIntentResolution,
    ) -> Result<
        (
            uuid::Uuid,
            synapse::tracker::ExternalCreateIntentState,
            Option<IssueId>,
            Option<uuid::Uuid>,
        ),
        ClientError,
    > {
        match self
            .request(SomadRequest::ResolveCreateIntent {
                command_id,
                intent_id,
                resolution,
            })
            .await?
        {
            SomadResponse::CreateIntentResolved {
                intent_id,
                state,
                issue_id,
                successor_intent_id,
            } => Ok((intent_id, state, issue_id, successor_intent_id)),
            other => Err(unexpected("create_intent_resolved", &other)),
        }
    }

    pub async fn start_run(
        &self,
        command_id: CommandId,
        issue_id: IssueId,
        bot_id: BotId,
    ) -> Result<TaskRunRecord, ClientError> {
        match self
            .request(SomadRequest::StartRun {
                command_id,
                issue_id,
                bot_id,
            })
            .await?
        {
            SomadResponse::Run { run } => Ok(run),
            other => Err(unexpected("run", &other)),
        }
    }

    pub async fn cancel_run(
        &self,
        command_id: CommandId,
        run_id: RunId,
    ) -> Result<TaskRunRecord, ClientError> {
        match self
            .request(SomadRequest::CancelRun { command_id, run_id })
            .await?
        {
            SomadResponse::Run { run } => Ok(run),
            other => Err(unexpected("run", &other)),
        }
    }

    pub async fn create_peer_handoff(
        &self,
        command_id: CommandId,
        direction: HandoffDirection,
        to: QualifiedAddress,
        issue_id: IssueId,
    ) -> Result<PeerHandoffRecord, ClientError> {
        match self
            .request(SomadRequest::CreatePeerHandoff {
                command_id,
                direction,
                to,
                issue_id,
            })
            .await?
        {
            SomadResponse::PeerHandoff { handoff } => Ok(handoff),
            other => Err(unexpected("peer_handoff", &other)),
        }
    }

    pub async fn review_peer_handoff(
        &self,
        command_id: CommandId,
        handoff_id: ItemId,
        challenge_id: impl Into<String>,
        accept: bool,
    ) -> Result<PeerHandoffRecord, ClientError> {
        match self
            .request(SomadRequest::ReviewPeerHandoff {
                command_id,
                handoff_id,
                challenge_id: challenge_id.into(),
                accept,
            })
            .await?
        {
            SomadResponse::PeerHandoff { handoff } => Ok(handoff),
            other => Err(unexpected("peer_handoff", &other)),
        }
    }

    pub async fn apply_inbox_mutation(
        &self,
        command_id: CommandId,
        mutation: InboxMutation,
    ) -> Result<InboxItem, ClientError> {
        match self
            .request(SomadRequest::ApplyInboxMutation {
                command_id,
                mutation,
            })
            .await?
        {
            SomadResponse::InboxItem { item } => Ok(item),
            other => Err(unexpected("inbox_item", &other)),
        }
    }

    pub async fn get_approval(
        &self,
        approval_id: ApprovalId,
    ) -> Result<ApprovalRecord, ClientError> {
        match self
            .request(SomadRequest::GetApproval { approval_id })
            .await?
        {
            SomadResponse::Approval { approval } => Ok(approval),
            other => Err(unexpected("approval", &other)),
        }
    }

    pub async fn decide_approval(
        &self,
        command_id: CommandId,
        approval_id: ApprovalId,
        base_revision: u64,
        decision: ApprovalDecision,
    ) -> Result<ApprovalRecord, ClientError> {
        match self
            .request(SomadRequest::DecideApproval {
                command_id,
                approval_id,
                base_revision,
                decision,
            })
            .await?
        {
            SomadResponse::Approval { approval } => Ok(approval),
            other => Err(unexpected("approval", &other)),
        }
    }

    pub async fn send_chat_message(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        text: impl Into<String>,
    ) -> Result<(TurnId, Sequence), ClientError> {
        match self
            .request(SomadRequest::SendChatMessage {
                command_id,
                thread_id,
                text: text.into(),
                mentions: Vec::new(),
                reply_to_turn_id: None,
                delivery_mode: synapse::somad::ChatDeliveryMode::Queue,
                target_turn_id: None,
                human_only: false,
                expected_roster_revision: None,
                expected_settings_revision: None,
            })
            .await?
        {
            SomadResponse::ChatAccepted { turn_id, sequence } => Ok((turn_id, sequence)),
            other => Err(unexpected("chat_accepted", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_group_chat_message(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        text: impl Into<String>,
        mentions: Vec<synapse::somad::RoomMention>,
        reply_to_turn_id: Option<TurnId>,
        delivery_mode: synapse::somad::ChatDeliveryMode,
        target_turn_id: Option<TurnId>,
        human_only: bool,
        expected_roster_revision: u64,
        expected_settings_revision: u64,
    ) -> Result<(TurnId, Sequence), ClientError> {
        match self
            .request(SomadRequest::SendChatMessage {
                command_id,
                thread_id,
                text: text.into(),
                mentions,
                reply_to_turn_id,
                delivery_mode,
                target_turn_id,
                human_only,
                expected_roster_revision: Some(expected_roster_revision),
                expected_settings_revision: Some(expected_settings_revision),
            })
            .await?
        {
            SomadResponse::ChatAccepted { turn_id, sequence } => Ok((turn_id, sequence)),
            other => Err(unexpected("chat_accepted", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_group_room(
        &self,
        command_id: CommandId,
        title: impl Into<String>,
        workspace_id: Option<WorkspaceId>,
        project_id: Option<ProjectId>,
        human_members: Vec<synapse::somad::PrincipalRef>,
        bot_participants: Vec<BotId>,
        trigger_mode: synapse::somad::RoomTriggerMode,
        lead_bot_id: Option<BotId>,
        history_visibility: synapse::somad::HistoryVisibilityMode,
        require_distinct_approver: bool,
    ) -> Result<(SessionRecord, synapse::somad::GroupRoomRosterView), ClientError> {
        match self
            .request(SomadRequest::CreateGroupRoom {
                command_id,
                title: title.into(),
                workspace_id,
                project_id,
                human_members,
                bot_participants,
                trigger_mode,
                lead_bot_id,
                history_visibility,
                require_distinct_approver,
            })
            .await?
        {
            SomadResponse::GroupRoom { session, roster } => Ok((session, roster)),
            other => Err(unexpected("group_room", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_group_room(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        base_settings_revision: u64,
        title: Option<String>,
        trigger_mode: Option<synapse::somad::RoomTriggerMode>,
        lead_bot_id: Option<Option<BotId>>,
        history_visibility: Option<synapse::somad::HistoryVisibilityMode>,
        approval_id: Option<ApprovalId>,
        archived: Option<bool>,
        require_distinct_approver: Option<bool>,
    ) -> Result<(SessionRecord, synapse::somad::GroupRoomRosterView), ClientError> {
        match self
            .request(SomadRequest::UpdateGroupRoom {
                command_id,
                thread_id,
                base_settings_revision,
                title,
                trigger_mode,
                lead_bot_id,
                history_visibility,
                approval_id,
                archived,
                require_distinct_approver,
            })
            .await?
        {
            SomadResponse::GroupRoom { session, roster } => Ok((session, roster)),
            other => Err(unexpected("group_room", &other)),
        }
    }

    pub async fn add_room_member(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        base_roster_revision: u64,
        member: synapse::somad::PrincipalRef,
        role: synapse::somad::RoomRole,
    ) -> Result<synapse::somad::GroupRoomRosterView, ClientError> {
        match self
            .request(SomadRequest::AddRoomMember {
                command_id,
                thread_id,
                base_roster_revision,
                member,
                role,
            })
            .await?
        {
            SomadResponse::RoomRoster { roster } => Ok(roster),
            other => Err(unexpected("room_roster", &other)),
        }
    }

    pub async fn update_room_member(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        base_roster_revision: u64,
        principal: synapse::somad::PrincipalRef,
        role: synapse::somad::RoomRole,
    ) -> Result<synapse::somad::GroupRoomRosterView, ClientError> {
        match self
            .request(SomadRequest::UpdateRoomMember {
                command_id,
                thread_id,
                base_roster_revision,
                principal,
                role,
            })
            .await?
        {
            SomadResponse::RoomRoster { roster } => Ok(roster),
            other => Err(unexpected("room_roster", &other)),
        }
    }

    pub async fn remove_room_member(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        base_roster_revision: u64,
        principal: synapse::somad::PrincipalRef,
    ) -> Result<synapse::somad::GroupRoomRosterView, ClientError> {
        match self
            .request(SomadRequest::RemoveRoomMember {
                command_id,
                thread_id,
                base_roster_revision,
                principal,
            })
            .await?
        {
            SomadResponse::RoomRoster { roster } => Ok(roster),
            other => Err(unexpected("room_roster", &other)),
        }
    }

    pub async fn add_room_bot(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        base_roster_revision: u64,
        bot_id: BotId,
    ) -> Result<synapse::somad::GroupRoomRosterView, ClientError> {
        match self
            .request(SomadRequest::AddRoomBot {
                command_id,
                thread_id,
                base_roster_revision,
                bot_id,
            })
            .await?
        {
            SomadResponse::RoomRoster { roster } => Ok(roster),
            other => Err(unexpected("room_roster", &other)),
        }
    }

    pub async fn remove_room_bot(
        &self,
        command_id: CommandId,
        thread_id: ThreadId,
        base_roster_revision: u64,
        bot_id: BotId,
    ) -> Result<synapse::somad::GroupRoomRosterView, ClientError> {
        match self
            .request(SomadRequest::RemoveRoomBot {
                command_id,
                thread_id,
                base_roster_revision,
                bot_id,
            })
            .await?
        {
            SomadResponse::RoomRoster { roster } => Ok(roster),
            other => Err(unexpected("room_roster", &other)),
        }
    }

    pub async fn get_room_roster(
        &self,
        thread_id: ThreadId,
    ) -> Result<synapse::somad::GroupRoomRosterView, ClientError> {
        match self
            .request(SomadRequest::GetRoomRoster { thread_id })
            .await?
        {
            SomadResponse::RoomRoster { roster } => Ok(roster),
            other => Err(unexpected("room_roster", &other)),
        }
    }

    pub async fn set_room_presence(
        &self,
        thread_id: ThreadId,
        activity: synapse::somad::RoomPresenceActivity,
    ) -> Result<u64, ClientError> {
        match self
            .request(SomadRequest::SetRoomPresence {
                thread_id,
                activity,
            })
            .await?
        {
            SomadResponse::RoomPresenceAck { expires_in_ms, .. } => Ok(expires_in_ms),
            other => Err(unexpected("room_presence_ack", &other)),
        }
    }

    pub async fn list_sessions(
        &self,
        workspace_id: Option<WorkspaceId>,
        limit: u32,
    ) -> Result<Vec<SessionRecord>, ClientError> {
        match self
            .request(SomadRequest::ListSessions {
                workspace_id,
                profile_id: None,
                include_internal_routing: false,
                limit,
            })
            .await?
        {
            SomadResponse::Sessions { sessions } => Ok(sessions),
            other => Err(unexpected("sessions", &other)),
        }
    }

    pub async fn get_thread_history(
        &self,
        thread_id: ThreadId,
        before: Option<Sequence>,
        limit: u32,
    ) -> Result<(SessionRecord, Vec<TurnRecord>), ClientError> {
        match self
            .request(SomadRequest::GetThreadHistory {
                thread_id,
                before,
                limit,
            })
            .await?
        {
            SomadResponse::ThreadHistory { session, turns } => Ok((session, turns)),
            other => Err(unexpected("thread_history", &other)),
        }
    }

    pub async fn list_squads(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<SquadRecord>, ClientError> {
        match self
            .request(SomadRequest::ListSquads { workspace_id })
            .await?
        {
            SomadResponse::Squads { squads } => Ok(squads),
            other => Err(unexpected("squads", &other)),
        }
    }

    pub async fn list_autopilots(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<AutopilotRecord>, ClientError> {
        match self
            .request(SomadRequest::ListAutopilots { workspace_id })
            .await?
        {
            SomadResponse::Autopilots { autopilots } => Ok(autopilots),
            other => Err(unexpected("autopilots", &other)),
        }
    }

    pub async fn create_pairing_code(
        &self,
        command_id: CommandId,
        label: impl Into<String>,
    ) -> Result<(String, Timestamp), ClientError> {
        self.create_pairing_code_for_person(command_id, label, None, None)
            .await
    }

    pub async fn create_pairing_code_for_person(
        &self,
        command_id: CommandId,
        label: impl Into<String>,
        person_id: Option<synapse::ids::PersonId>,
        role: Option<synapse::visibility::ConnectionRole>,
    ) -> Result<(String, Timestamp), ClientError> {
        match self
            .request(SomadRequest::CreatePairingCode {
                command_id,
                label: label.into(),
                person_id,
                role,
            })
            .await?
        {
            SomadResponse::PairingCode { code, expires_at } => Ok((code, expires_at)),
            other => Err(unexpected("pairing_code", &other)),
        }
    }

    pub async fn query_activity(
        &self,
        after: Option<Sequence>,
        limit: u32,
        include_full: bool,
    ) -> Result<Vec<ActivityEntry>, ClientError> {
        match self
            .request(SomadRequest::QueryActivity {
                after,
                limit,
                include_full,
            })
            .await?
        {
            SomadResponse::Activity { entries } => Ok(entries),
            other => Err(unexpected("activity", &other)),
        }
    }

    pub async fn prune_activity(
        &self,
        command_id: CommandId,
        through_sequence: Sequence,
    ) -> Result<Sequence, ClientError> {
        match self
            .request(SomadRequest::PruneActivity {
                command_id,
                through_sequence,
            })
            .await?
        {
            SomadResponse::ActivityPruned { through_sequence } => Ok(through_sequence),
            other => Err(unexpected("activity_pruned", &other)),
        }
    }

    pub async fn get_bot_harness_config(
        &self,
        bot_id: BotId,
    ) -> Result<BotHarnessConfigView, ClientError> {
        match self
            .request(SomadRequest::GetBotHarnessConfig {
                bot_id,
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::BotHarnessConfig { config } => Ok(config),
            other => Err(unexpected("bot_harness_config", &other)),
        }
    }

    pub async fn set_bot_harness_config(
        &self,
        command_id: CommandId,
        params: SetBotHarnessConfigParams,
    ) -> Result<BotHarnessConfigView, ClientError> {
        match self
            .request(SomadRequest::SetBotHarnessConfig {
                command_id,
                bot_id: params.bot_id,
                scope: synapse::somad::BotHarnessScope::MainChat,
                profile_id: None,
                expected_policy_generation: params.expected_policy_generation,
                profile: params.profile,
                clear_profile: params.clear_profile,
                harness: params.harness,
                clear_harness: params.clear_harness,
                clear_override: false,
                provider: params.provider,
            })
            .await?
        {
            SomadResponse::BotHarnessConfig { config } => Ok(config),
            other => Err(unexpected("bot_harness_config", &other)),
        }
    }

    pub async fn engram_doc_gateway(
        &self,
        req: EngramDocGatewayRequest,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::EngramDocGateway(req)).await
    }

    pub async fn engram_terminology_gateway(
        &self,
        req: EngramTerminologyGatewayRequest,
    ) -> Result<SomadResponse, ClientError> {
        if let Some(sh) = self.server_hello()
            && !sh
                .capabilities
                .contains(&synapse::handshake::Capability::EngramTerminologyGateway)
        {
            return Err(ClientError::Server(synapse::error::ErrorFrame::request(
                synapse::ids::RequestId(0),
                synapse::error::ErrorCode::UnsupportedCapability,
                "engram_terminology_gateway capability not negotiated",
                false,
            )));
        }
        self.request(SomadRequest::EngramTerminologyGateway(req))
            .await
    }

    pub async fn gateway_lookup_term(
        &self,
        term: Option<String>,
        workspace_id: Option<WorkspaceId>,
        vault_id: Option<VaultId>,
        term_id: Option<TermId>,
        include_shadowed: bool,
    ) -> Result<(Option<TermRecord>, Vec<TermSummary>), ClientError> {
        match self
            .engram_terminology_gateway(EngramTerminologyGatewayRequest::LookupTerm {
                term,
                workspace_id,
                vault_id,
                term_id,
                include_shadowed,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::GatewayTermLookup {
                effective,
                shadowed,
            } => Ok((effective, shadowed)),
            other => Err(unexpected("gateway_term_lookup", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn gateway_list_terminology(
        &self,
        vault_id: Option<VaultId>,
        tier: Option<GlossaryTier>,
        workspace_id: Option<WorkspaceId>,
        query: Option<String>,
        include_candidates: bool,
        cursor: Option<String>,
        limit: u32,
    ) -> Result<
        (
            Vec<TermSummary>,
            Vec<TermConflictDiagnostic>,
            Option<String>,
        ),
        ClientError,
    > {
        match self
            .engram_terminology_gateway(EngramTerminologyGatewayRequest::ListTerminology {
                vault_id,
                tier,
                workspace_id,
                query,
                include_candidates,
                cursor,
                limit,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::GatewayTerminologyList {
                items,
                conflicts,
                next_cursor,
            } => Ok((items, conflicts, next_cursor)),
            other => Err(unexpected("gateway_terminology_list", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn gateway_upsert_term(
        &self,
        command_id: CommandId,
        vault_id: VaultId,
        term_id: Option<TermId>,
        base_revision: Option<u64>,
        term: String,
        aliases: Option<Vec<String>>,
        definition: String,
        markdown_body: Option<String>,
        examples: Option<Vec<String>>,
        see_also: Option<Vec<String>>,
        case_sensitive: Option<bool>,
        acronym: Option<bool>,
        classification: Option<DataClassification>,
        audience: Option<RecordAudience>,
        approval_id: Option<ApprovalId>,
    ) -> Result<(TermRecord, TermStatus), ClientError> {
        match self
            .engram_terminology_gateway(EngramTerminologyGatewayRequest::UpsertTerm {
                command_id,
                vault_id,
                term_id,
                base_revision,
                term,
                aliases,
                definition,
                markdown_body,
                examples,
                see_also,
                case_sensitive,
                acronym,
                classification,
                audience,
                approval_id,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::GatewayTermUpserted { record, status } => Ok((record, status)),
            other => Err(unexpected("gateway_term_upserted", &other)),
        }
    }

    pub async fn gateway_list_mounts(&self) -> Result<Vec<MountId>, ClientError> {
        match self
            .engram_doc_gateway(EngramDocGatewayRequest::ListMounts)
            .await?
        {
            SomadResponse::GatewayMounts { mount_ids, .. } => Ok(mount_ids),
            other => Err(unexpected("gateway_mounts", &other)),
        }
    }

    pub async fn gateway_get_doc(
        &self,
        doc_id: DocId,
        workspace_id: Option<WorkspaceId>,
    ) -> Result<Vec<GatewayDocSummary>, ClientError> {
        match self
            .engram_doc_gateway(EngramDocGatewayRequest::GetDoc {
                doc_id,
                workspace_id,
                target_host_id: None,
                vault_id: None,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::GatewayDocs { docs, .. } => Ok(docs),
            other => Err(unexpected("gateway_docs", &other)),
        }
    }

    pub async fn gateway_list_docs(
        &self,
        workspace_id: Option<WorkspaceId>,
        mount_id: Option<MountId>,
        folder_id: Option<FolderId>,
        prefix: Option<RelativeDocPath>,
    ) -> Result<Vec<GatewayDocSummary>, ClientError> {
        match self
            .engram_doc_gateway(EngramDocGatewayRequest::ListDocs {
                workspace_id,
                mount_id,
                folder_id,
                prefix,
                target_host_id: None,
                vault_id: None,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::GatewayDocs { docs, .. } => Ok(docs),
            other => Err(unexpected("gateway_docs", &other)),
        }
    }

    pub async fn gateway_search_docs(
        &self,
        query: impl Into<String>,
        workspace_id: Option<WorkspaceId>,
        limit: u32,
    ) -> Result<Vec<GatewayDocSummary>, ClientError> {
        match self
            .engram_doc_gateway(EngramDocGatewayRequest::SearchDocs {
                query: query.into(),
                workspace_id,
                limit,
                target_host_id: None,
                vault_id: None,
                profile_id: None,
            })
            .await?
        {
            SomadResponse::GatewayDocs { docs, .. } => Ok(docs),
            other => Err(unexpected("gateway_docs", &other)),
        }
    }

    /// Creates a single-use onboarding invite (local operator only).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_invite(
        &self,
        command_id: CommandId,
        alias_hint: Option<String>,
        endpoint: impl Into<String>,
        preapproved_circles: Vec<String>,
        preapproved_grants: synapse::somad::AuthorizedGrantSummary,
        default_space_hint: Option<uuid::Uuid>,
        expires_at: Option<Timestamp>,
        bound_invitee: Option<uuid::Uuid>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::CreateInvite {
            command_id,
            alias_hint,
            endpoint: endpoint.into(),
            preapproved_circles,
            preapproved_grants,
            default_space_hint,
            expires_at,
            bound_invitee,
        })
        .await
    }

    /// Revokes an existing invite (local operator only).
    pub async fn revoke_invite(
        &self,
        command_id: CommandId,
        invite_id: uuid::Uuid,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::RevokeInvite {
            command_id,
            invite_id,
        })
        .await
    }

    /// Accepts a signed invite token via the local Soma Node.
    pub async fn accept_invite(
        &self,
        command_id: CommandId,
        invite_token: impl Into<String>,
        target_profile_id: Option<uuid::Uuid>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::AcceptInvite {
            command_id,
            invite_token: invite_token.into(),
            target_profile_id,
        })
        .await
    }

    /// Queries the committed receipt and live enrollment status for an invite redemption.
    pub async fn get_invite_receipt(
        &self,
        target_host_id: Option<HostId>,
        invite_token: Option<String>,
        invite_id: uuid::Uuid,
        original_command_id: CommandId,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetInviteReceipt {
            target_host_id,
            invite_token,
            invite_id,
            original_command_id,
        })
        .await
    }

    /// Fetches the authorized pre-filtered multi-host `Catalog`.
    pub async fn get_catalog(
        &self,
        profile_id: Option<uuid::Uuid>,
        workspaces_by_host: std::collections::BTreeMap<HostId, WorkspaceId>,
        include_offline: bool,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetCatalog {
            profile_id,
            workspaces_by_host,
            include_offline,
        })
        .await
    }

    /// Exact-match resolves a `public` or authorized `private` bot (`internal` returns `NotFound`).
    pub async fn resolve_catalog_entry(
        &self,
        query: impl Into<String>,
        profile_id: Option<uuid::Uuid>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ResolveCatalogEntry {
            query: query.into(),
            profile_id,
        })
        .await
    }

    /// Lists authorized Vault ownership descriptors.
    pub async fn list_vaults(
        &self,
        profile_id: Option<uuid::Uuid>,
        workspaces_by_host: std::collections::BTreeMap<HostId, WorkspaceId>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ListVaults {
            profile_id,
            workspaces_by_host,
        })
        .await
    }

    /// Atomically moves a bot between squads (local operator only).
    pub async fn move_squad_member(
        &self,
        command_id: CommandId,
        bot_id: BotId,
        from_squad_id: Option<SquadId>,
        to_squad_id: Option<SquadId>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::MoveSquadMember {
            command_id,
            bot_id,
            from_squad_id,
            to_squad_id,
        })
        .await
    }

    /// Opens a live `Catalog` subscription stream.
    pub async fn subscribe_catalog(
        &self,
        profile_id: Option<uuid::Uuid>,
        workspaces_by_host: std::collections::BTreeMap<HostId, WorkspaceId>,
    ) -> Result<SubscriptionHandle, ClientError> {
        self.subscribe(
            synapse::somad::SomadSubscriptionTarget::Catalog {
                profile_id,
                workspaces_by_host,
            },
            None,
            0,
        )
        .await
    }

    // --- Profiles, Spaces & Bot-Configurable Layout (`profiles_spaces`) ---

    pub async fn list_profiles(&self) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ListProfiles).await
    }

    pub async fn get_profile(&self, profile_id: uuid::Uuid) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetProfile { profile_id }).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_profile(
        &self,
        command_id: CommandId,
        slug: impl Into<String>,
        display_name: impl Into<String>,
        cue: impl Into<String>,
        accent_token: Option<String>,
        allowed_hosts: Vec<HostId>,
        allowed_vaults: Vec<String>,
        vault_ceiling: std::collections::BTreeMap<
            String,
            std::collections::BTreeSet<synapse::engram::VaultPerm>,
        >,
        harness: Option<String>,
        provider: Option<synapse::somad::BotProviderOverride>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::CreateProfile {
            command_id,
            slug: slug.into(),
            display_name: display_name.into(),
            cue: cue.into(),
            accent_token,
            allowed_hosts,
            allowed_vaults,
            vault_ceiling,
            harness,
            provider,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_profile(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        expected_layout_revision: u64,
        slug: Option<String>,
        display_name: Option<String>,
        cue: Option<String>,
        accent_token: Option<Option<String>>,
        allowed_hosts: Option<Vec<HostId>>,
        allowed_vaults: Option<Vec<String>>,
        vault_ceiling: Option<
            std::collections::BTreeMap<
                String,
                std::collections::BTreeSet<synapse::engram::VaultPerm>,
            >,
        >,
        harness: Option<Option<String>>,
        provider: Option<synapse::somad::BotProviderOverride>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::UpdateProfile {
            command_id,
            profile_id,
            expected_layout_revision,
            slug,
            display_name,
            cue,
            accent_token,
            allowed_hosts,
            allowed_vaults,
            vault_ceiling,
            harness,
            provider,
        })
        .await
    }

    pub async fn delete_profile(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::DeleteProfile {
            command_id,
            profile_id,
            expected_layout_revision,
        })
        .await
    }

    pub async fn pin_favorite_bot(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        sort_order: i32,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::PinFavoriteBot {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            sort_order,
            expected_layout_revision,
        })
        .await
    }

    pub async fn unpin_favorite_bot(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::UnpinFavoriteBot {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            expected_layout_revision,
        })
        .await
    }

    pub async fn reorder_favorites(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        ordered: Vec<synapse::somad::HostQualifiedId>,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ReorderFavorites {
            command_id,
            profile_id,
            ordered,
            expected_layout_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn assign_task_to_slot(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        issue_id: IssueId,
        target_bot_id: Option<BotId>,
        squad_id: Option<SquadId>,
        target_section: synapse::somad::SlotTargetSection,
        expected_capacity_revision: Option<u64>,
        expected_intake_revision: Option<u64>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::AssignTaskToSlot {
            command_id,
            profile_id,
            target_host_id,
            issue_id,
            target_bot_id,
            squad_id,
            target_section,
            expected_capacity_revision,
            expected_intake_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn route_main_chat_input(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        lead_bot_id: BotId,
        message_id: ItemId,
        text: impl Into<String>,
        project_id: Option<ProjectId>,
        target_bot_id: Option<BotId>,
        expected_routing_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::RouteMainChatInput {
            command_id,
            profile_id,
            lead_bot_id,
            message_id,
            text: text.into(),
            project_id,
            target_bot_id,
            expected_routing_revision,
        })
        .await
    }

    pub async fn reroute_routing_receipt(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        receipt_id: uuid::Uuid,
        project_id: Option<ProjectId>,
        target_bot_id: Option<BotId>,
        expected_routing_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::RerouteRoutingReceipt {
            command_id,
            profile_id,
            receipt_id,
            project_id,
            target_bot_id,
            expected_routing_revision,
        })
        .await
    }

    pub async fn list_spaces(&self, profile_id: uuid::Uuid) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ListSpaces { profile_id }).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_space(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        name: impl Into<String>,
        cue: impl Into<String>,
        accent_token: Option<String>,
        sort_order: i32,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::CreateSpace {
            command_id,
            profile_id,
            name: name.into(),
            cue: cue.into(),
            accent_token,
            sort_order,
            expected_layout_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_space(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        space_id: uuid::Uuid,
        name: Option<String>,
        cue: Option<String>,
        accent_token: Option<Option<String>>,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::UpdateSpace {
            command_id,
            profile_id,
            space_id,
            name,
            cue,
            accent_token,
            expected_layout_revision,
        })
        .await
    }

    pub async fn reorder_spaces(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        space_ids: Vec<uuid::Uuid>,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ReorderSpaces {
            command_id,
            profile_id,
            space_ids,
            expected_layout_revision,
        })
        .await
    }

    pub async fn delete_space(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        space_id: uuid::Uuid,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::DeleteSpace {
            command_id,
            profile_id,
            space_id,
            expected_layout_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn reorder_team_folder(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        space_id: uuid::Uuid,
        target_host_id: HostId,
        squad_id: SquadId,
        member_bot_ids: Vec<BotId>,
        collapsed_default: Option<bool>,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ReorderTeamFolder {
            command_id,
            profile_id,
            space_id,
            target_host_id,
            squad_id,
            member_bot_ids,
            collapsed_default,
            expected_layout_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_bot_persona(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        display_name: Option<String>,
        avatar_cue: Option<Option<String>>,
        bio: Option<Option<String>>,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::UpdateBotPersona {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            display_name,
            avatar_cue,
            bio,
            expected_layout_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn set_bot_concurrency_limits(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        max_waiting: Option<u32>,
        max_in_progress: Option<u32>,
        expected_capacity_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::SetBotConcurrencyLimits {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            max_waiting,
            max_in_progress,
            expected_capacity_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_bot_config(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        soul_markdown: Option<String>,
        expected_soul_revision: Option<u64>,
        max_waiting: Option<u32>,
        clear_max_waiting: bool,
        max_in_progress: Option<u32>,
        clear_max_in_progress: bool,
        expected_capacity_revision: Option<u64>,
        intake_policy: Option<synapse::somad::IntakePolicyWire>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::UpdateBotConfig {
            command_id,
            profile_id,
            target_host_id,
            bot_id,
            soul_markdown,
            expected_soul_revision,
            max_waiting,
            clear_max_waiting,
            max_in_progress,
            clear_max_in_progress,
            expected_capacity_revision,
            intake_policy,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn assign_project_to_bot_or_team(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        project_id: ProjectId,
        target: synapse::somad::ProjectAssignmentTarget,
        expected_capacity_revision: Option<u64>,
        expected_intake_revision: Option<u64>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::AssignProjectToBotOrTeam {
            command_id,
            profile_id,
            target_host_id,
            project_id,
            target,
            expected_capacity_revision,
            expected_intake_revision,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn place_bot(
        &self,
        command_id: CommandId,
        profile_id: uuid::Uuid,
        space_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        placement: synapse::somad::SpacePlacementKind,
        sort_order: i32,
        collapsed_default: Option<bool>,
        expected_layout_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::PlaceBot {
            command_id,
            profile_id,
            space_id,
            target_host_id,
            bot_id,
            placement,
            sort_order,
            collapsed_default,
            expected_layout_revision,
        })
        .await
    }

    pub async fn list_favorites(
        &self,
        profile_id: uuid::Uuid,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ListFavorites { profile_id })
            .await
    }

    pub async fn get_node_panel(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetNodePanel {
            profile_id,
            target_host_id,
        })
        .await
    }

    pub async fn get_bot_assigned_tasks(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetBotAssignedTasks {
            profile_id,
            target_host_id,
            bot_id,
        })
        .await
    }

    pub async fn list_team_assignments(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        squad_id: SquadId,
        lead_bot_id: Option<BotId>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ListTeamAssignments {
            profile_id,
            target_host_id,
            squad_id,
            lead_bot_id,
        })
        .await
    }

    pub async fn get_bot_inspector_snapshot(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        selection_generation: u64,
        selection: synapse::somad::InspectorSelection,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetBotInspectorSnapshot {
            profile_id,
            target_host_id,
            bot_id,
            selection_generation,
            selection,
        })
        .await
    }

    pub async fn subscribe_bot_inspector(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
        selection_generation: u64,
        selection: synapse::somad::InspectorSelection,
    ) -> Result<SubscriptionHandle, ClientError> {
        self.subscribe(
            synapse::somad::SomadSubscriptionTarget::BotInspector {
                profile_id,
                target_host_id,
                bot_id,
                selection_generation,
                selection,
            },
            None,
            0,
        )
        .await
    }

    pub async fn get_bot_config(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        bot_id: BotId,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetBotConfig {
            profile_id,
            target_host_id,
            bot_id,
        })
        .await
    }

    pub async fn inspect_routing_receipt(
        &self,
        profile_id: uuid::Uuid,
        receipt_id: uuid::Uuid,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::InspectRoutingReceipt {
            profile_id,
            receipt_id,
        })
        .await
    }

    pub async fn get_bot_harness_config_scoped(
        &self,
        bot_id: BotId,
        scope: synapse::somad::BotHarnessScope,
        profile_id: Option<uuid::Uuid>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetBotHarnessConfig {
            bot_id,
            scope,
            profile_id,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn set_bot_harness_config_scoped(
        &self,
        command_id: CommandId,
        bot_id: BotId,
        scope: synapse::somad::BotHarnessScope,
        profile_id: Option<uuid::Uuid>,
        expected_policy_generation: Option<u64>,
        profile: Option<String>,
        clear_profile: bool,
        harness: Option<String>,
        clear_harness: bool,
        clear_override: bool,
        provider: Option<synapse::somad::BotProviderOverride>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::SetBotHarnessConfig {
            command_id,
            bot_id,
            scope,
            profile_id,
            expected_policy_generation,
            profile,
            clear_profile,
            harness,
            clear_harness,
            clear_override,
            provider,
        })
        .await
    }

    /// Fetches a consistent paginated snapshot of a run's structured trace (`ADR-0014`).
    #[allow(clippy::too_many_arguments)]
    pub async fn get_run_trace(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        run_id: RunId,
        selection_generation: u64,
        anchor_step_id: Option<uuid::Uuid>,
        expected_through_run_seq: Option<u64>,
        cursor: Option<String>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetRunTrace {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            anchor_step_id,
            expected_through_run_seq,
            cursor,
        })
        .await
    }

    /// Fetches a scalar-aligned page (<= 64 KiB) of a sanitized span payload field (`ADR-0014`).
    #[allow(clippy::too_many_arguments)]
    pub async fn get_run_step_payload(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        run_id: RunId,
        selection_generation: u64,
        step_id: uuid::Uuid,
        field: synapse::somad::TracePayloadField,
        start_byte: Option<u64>,
        expected_through_run_seq: Option<u64>,
        cursor: Option<String>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::GetRunStepPayload {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            step_id,
            field,
            start_byte,
            expected_through_run_seq,
            cursor,
        })
        .await
    }

    /// Searches a run trace across names, commands, inputs, results, and reasoning (`ADR-0014`).
    #[allow(clippy::too_many_arguments)]
    pub async fn search_run_trace(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        run_id: RunId,
        selection_generation: u64,
        query: String,
        kinds: Vec<synapse::somad::TraceStepKind>,
        statuses: Vec<synapse::somad::TraceStepStatus>,
        expected_through_run_seq: Option<u64>,
        cursor: Option<String>,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::SearchRunTrace {
            profile_id,
            target_host_id,
            run_id,
            selection_generation,
            query,
            kinds,
            statuses,
            expected_through_run_seq,
            cursor,
        })
        .await
    }

    /// Resolves a routing receipt revision to its bound attempt without requiring `run_id` (`ADR-0014`).
    pub async fn resolve_routing_receipt_trace(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        selection_generation: u64,
        receipt_id: uuid::Uuid,
        routing_revision: u64,
    ) -> Result<SomadResponse, ClientError> {
        self.request(SomadRequest::ResolveRoutingReceiptTrace {
            profile_id,
            target_host_id,
            selection_generation,
            receipt_id,
            routing_revision,
        })
        .await
    }

    /// Subscribes to live updates for a run's structured trace (`ADR-0014`).
    pub async fn subscribe_run_trace(
        &self,
        profile_id: uuid::Uuid,
        target_host_id: HostId,
        run_id: RunId,
        selection_generation: u64,
        after_run_seq: u64,
        after_summary_revision: Option<u64>,
    ) -> Result<SubscriptionHandle, ClientError> {
        self.subscribe(
            synapse::somad::SomadSubscriptionTarget::RunTrace {
                profile_id,
                target_host_id,
                run_id,
                selection_generation,
                after_run_seq,
                after_summary_revision,
            },
            None,
            0,
        )
        .await
    }
}
