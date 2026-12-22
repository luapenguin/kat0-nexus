// SPDX-License-Identifier: AGPL-3.0-only

//! Bounded, revocable workspace escalation grants.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::session::SessionId;

const MAX_SESSION_GRANTS: usize = 128;

#[derive(PartialEq, Eq)]
pub(super) enum GrantKey {
    ExactCommand(String, Vec<String>),
    CommandPrefix(String, String),
    WorkspaceWriteDir(PathBuf),
}

type Grant = (CanonicalWorkspaceRoot, GrantKey, PermissionDecision);

#[derive(Default)]
pub(super) struct SessionGrants {
    pub(super) generation: u64,
    entries: HashMap<SessionId, VecDeque<Grant>>,
}

impl SessionGrants {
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
        self.generation = self.generation.wrapping_add(1);
        self.entries.remove(session);
    }

    pub(super) fn revoke_workspace(&mut self, root: &CanonicalWorkspaceRoot) {
        self.generation = self.generation.wrapping_add(1);
        self.entries.retain(|_, queue| {
            queue.retain(|(workspace, _, _)| workspace != root);
            !queue.is_empty()
        });
    }
}
