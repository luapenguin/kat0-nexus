// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, revocable workspace escalation grants.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::session::{RuntimeId, SessionId};

const MAX_SESSION_GRANTS: usize = 128;
/// Revocations remembered to validate pending answers. A pending answer that
/// predates the whole history is treated as stale.
const MAX_REVOCATIONS: usize = 64;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum GrantKey {
    ExactCommand(String, Vec<String>),
    CommandPrefix(String, String),
    WorkspaceWriteDir(PathBuf),
    McpTool {
        runtime_id: RuntimeId,
        server_name: String,
        tool_name: String,
    },
}

type Grant = (CanonicalWorkspaceRoot, GrantKey, PermissionDecision);

enum Revocation {
    Session(SessionId),
    Workspace(CanonicalWorkspaceRoot),
}

#[derive(Default)]
pub(super) struct SessionGrants {
    generation: u64,
    revocations: VecDeque<Revocation>,
    entries: HashMap<SessionId, VecDeque<Grant>>,
}

impl SessionGrants {
    /// Snapshot taken before a dialog, checked again by [`Self::is_current`].
    pub(super) const fn generation(&self) -> u64 {
        self.generation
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
        let Ok(since) = usize::try_from(self.generation.wrapping_sub(generation)) else {
            return false;
        };
        since <= self.revocations.len()
            && !self
                .revocations
                .iter()
                .rev()
                .take(since)
                .any(|revoked| match revoked {
                    Revocation::Session(revoked) => revoked == session,
                    Revocation::Workspace(revoked) => revoked == root,
                })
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
        self.record(Revocation::Session(session.clone()));
        self.entries.remove(session);
    }

    pub(super) fn revoke_workspace(&mut self, root: &CanonicalWorkspaceRoot) {
        self.record(Revocation::Workspace(root.clone()));
        self.entries.retain(|_, queue| {
            queue.retain(|(workspace, _, _)| workspace != root);
            !queue.is_empty()
        });
    }

    fn record(&mut self, revocation: Revocation) {
        self.generation = self.generation.wrapping_add(1);
        if self.revocations.len() == MAX_REVOCATIONS {
            self.revocations.pop_front();
        }
        self.revocations.push_back(revocation);
    }
}
