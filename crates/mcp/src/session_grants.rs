// SPDX-License-Identifier: AGPL-3.0-only

//! Ephemeral grants bound to the authenticated MCP session and workspace.

use std::collections::VecDeque;

use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::session::SessionId;
use kat0_nexus_core::traits::McpSessionIdentity;

const MAX_SESSION_GRANTS: usize = 128;
const MAX_TOTAL_GRANTS: usize = 8192;

#[derive(Default)]
pub(crate) struct SessionGrants {
    pub(crate) generation: u64,
    pub(crate) workspace_generation: u64,
    entries: VecDeque<(McpSessionIdentity, String, PermissionDecision)>,
}

impl SessionGrants {
    pub(crate) fn lookup(
        &self,
        identity: &McpSessionIdentity,
        key: &str,
    ) -> Option<PermissionDecision> {
        self.entries.iter().find_map(|(owner, tool, decision)| {
            (owner == identity && tool == key).then_some(*decision)
        })
    }

    pub(crate) fn insert(
        &mut self,
        identity: McpSessionIdentity,
        key: String,
        decision: PermissionDecision,
    ) {
        self.entries
            .retain(|(owner, tool, _)| owner != &identity || tool != &key);
        let mut owned = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, (owner, _, _))| owner.session_id == identity.session_id);
        if let Some((oldest, _)) = owned.next()
            && owned.count() >= MAX_SESSION_GRANTS - 1
        {
            self.entries.remove(oldest);
        }
        if self.entries.len() == MAX_TOTAL_GRANTS {
            self.entries.pop_front();
        }
        self.entries.push_back((identity, key, decision));
    }

    pub(crate) fn revoke_session(&mut self, session: &SessionId) {
        self.generation = self.generation.wrapping_add(1);
        self.entries
            .retain(|(owner, _, _)| &owner.session_id != session);
    }

    pub(crate) fn revoke_workspace(&mut self, root: &CanonicalWorkspaceRoot) {
        self.workspace_generation = self.workspace_generation.wrapping_add(1);
        self.generation = self.generation.wrapping_add(1);
        self.entries
            .retain(|(owner, _, _)| &owner.workspace_root != root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_are_bounded_and_revoked_by_workspace_or_session()
    -> Result<(), Box<dyn std::error::Error>> {
        let owner = McpSessionIdentity {
            session_id: SessionId::new("one")?,
            workspace_root: CanonicalWorkspaceRoot::new("/workspace")?,
        };
        let other = McpSessionIdentity {
            session_id: SessionId::new("two")?,
            workspace_root: owner.workspace_root.clone(),
        };
        let mut grants = SessionGrants::default();
        for index in 0..=MAX_SESSION_GRANTS {
            grants.insert(owner.clone(), index.to_string(), PermissionDecision::Allow);
        }
        assert_eq!(grants.lookup(&owner, "0"), None);
        assert_eq!(grants.lookup(&owner, "1"), Some(PermissionDecision::Allow));
        assert_eq!(grants.lookup(&other, "1"), None);
        grants.insert(other.clone(), "1".into(), PermissionDecision::Deny);
        grants.revoke_session(&owner.session_id);
        assert_eq!(grants.lookup(&owner, "1"), None);
        assert_eq!(grants.lookup(&other, "1"), Some(PermissionDecision::Deny));
        grants.revoke_workspace(&owner.workspace_root);
        assert_eq!(grants.lookup(&other, "1"), None);
        Ok(())
    }
}
