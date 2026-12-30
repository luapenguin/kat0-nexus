// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, revocable workspace escalation grants.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision, RevocationHistory};
use kat0_nexus_core::session::{RuntimeId, SessionId};

const MAX_SESSION_GRANTS: usize = 128;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum GrantKey {
    ExactCommand(String, Vec<String>),
    CommandPrefix(String, String),
    WorkspaceWriteDir(PathBuf),
    BrokerMcpTool(String),
    McpTool {
        runtime_id: RuntimeId,
        server_name: String,
        tool_name: String,
    },
}

type Grant = (CanonicalWorkspaceRoot, GrantKey, PermissionDecision);

#[derive(Default)]
pub(super) struct SessionGrants {
    /// Bounded revocation ring shared with `PolicyCore`; a pending answer that
    /// predates the whole history is treated as stale.
    revocations: RevocationHistory,
    entries: HashMap<SessionId, VecDeque<Grant>>,
}

impl SessionGrants {
    /// Snapshot taken before a dialog, checked again by [`Self::is_current`].
    pub(super) const fn generation(&self) -> u64 {
        self.revocations.generation()
    }

    /// Bounded revocation ring used to classify unanswered pending tickets.
    pub(super) const fn revocations(&self) -> &RevocationHistory {
        &self.revocations
    }

    pub(super) fn lookup(
        &self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        key: &GrantKey,
    ) -> Option<PermissionDecision> {
        self.entries
            .get(session)?
            .iter()
            .find_map(|(workspace, grant, decision)| {
                (workspace == root && grant == key).then_some(*decision)
            })
    }

    pub(super) fn is_current(
        &self,
        session: &SessionId,
        root: &CanonicalWorkspaceRoot,
        key: Option<&GrantKey>,
        generation: u64,
    ) -> bool {
        // Only revocations of this session or root invalidate the answer.
        self.revocations.is_current(session, root, generation)
            && key
                .is_none_or(|key| self.lookup(session, root, key) != Some(PermissionDecision::Deny))
    }

    pub(super) fn insert(
        &mut self,
        session: SessionId,
        root: CanonicalWorkspaceRoot,
        key: GrantKey,
        decision: PermissionDecision,
    ) {
        let queue = self.entries.entry(session).or_default();
        queue.retain(|(workspace, grant, _)| workspace != &root || grant != &key);
        if queue.len() == MAX_SESSION_GRANTS {
            queue.pop_front();
        }
        queue.push_back((root, key, decision));
    }

    pub(super) fn revoke_session(&mut self, session: &SessionId) {
        self.revocations.record_session(session.clone());
        self.entries.remove(session);
    }

    pub(super) fn revoke_broker_session(&mut self, session: &SessionId) {
        self.revocations.record_session(session.clone());
        if let Some(queue) = self.entries.get_mut(session) {
            queue.retain(|(_, key, _)| !matches!(key, GrantKey::BrokerMcpTool(_)));
            if queue.is_empty() {
                self.entries.remove(session);
            }
        }
    }

    pub(super) fn revoke_workspace(&mut self, root: &CanonicalWorkspaceRoot) {
        self.revocations.record_workspace(root.clone());
        self.entries.retain(|_, queue| {
            queue.retain(|(workspace, _, _)| {
                workspace != root && !root.strictly_contains_lexical(workspace.as_str())
            });
            !queue.is_empty()
        });
    }

    /// Evicts in-memory MCP session approvals (native and broker) after a
    /// SQLite MCP grant change so the next call is revalidated, and records an
    /// epoch for every affected root (ADR-0016). Session denials are kept.
    pub(super) fn revoke_mcp_allow_grants(&mut self) {
        let mut affected = Vec::new();
        self.entries.retain(|_, queue| {
            queue.retain(|(workspace, key, decision)| {
                let evict = matches!(key, GrantKey::McpTool { .. } | GrantKey::BrokerMcpTool(_))
                    && *decision != PermissionDecision::Deny;
                if evict && !affected.contains(workspace) {
                    affected.push(workspace.clone());
                }
                !evict
            });
            !queue.is_empty()
        });
        for root in affected {
            self.revocations.record_workspace(root);
        }
    }
}
