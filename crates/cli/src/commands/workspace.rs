// SPDX-License-Identifier: AGPL-3.0-only

//! `kat0-nexus workspace` subcommand handler (`list`, `trust`, `revoke`, `audit`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use kat0_nexus_core::error::CoreError;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, TrustScope};
use kat0_nexus_core::time::now_epoch_ms;
use kat0_nexus_store::AsyncSqliteStore;

use crate::paths::{AppPaths, canonicalize_workspace};

#[derive(Debug, Subcommand)]
pub(crate) enum WorkspaceAction {
    /// List persisted workspace trust records.
    List,
    /// Grant persistent trust to a canonical project directory.
    Trust {
        /// Path to the workspace directory to authorize.
        path: PathBuf,
    },
    /// Revoke persisted trust for a project directory.
    Revoke {
        /// Path to the workspace directory to revoke.
        path: PathBuf,
    },
    /// Inspect immutable permission audit records (isolated from LLM context).
    Audit {
        /// Optional workspace directory filter.
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Maximum number of recent audit entries to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

pub(crate) async fn run_workspace(
    paths: &AppPaths,
    action: WorkspaceAction,
) -> Result<ExitCode, CoreError> {
    let store = AsyncSqliteStore::open(&paths.db_path).await?;
    match action {
        WorkspaceAction::List => {
            let records = store.list_workspace_trusts().await?;
            if records.is_empty() {
                println!("No trusted workspaces registered.");
            } else {
                for record in records {
                    println!(
                        "{}\t{}",
                        record.scope.as_str(),
                        record.workspace_root.as_str()
                    );
                }
            }
        }
        WorkspaceAction::Trust { path } => {
            let root = canonicalize_workspace(&path)?;
            store
                .set_workspace_trust(root.clone(), TrustScope::Persistent, now_epoch_ms())
                .await?;
            println!("Trusted workspace (persistent): {}", root.as_str());
        }
        WorkspaceAction::Revoke { path } => {
            let root = canonicalize_workspace(&path)?;
            let revoked = store
                .revoke_workspace_trust(root.clone(), now_epoch_ms())
                .await?;
            if revoked {
                println!("Revoked workspace trust: {}", root.as_str());
            } else {
                println!(
                    "Workspace revocation recorded (no previous trust): {}",
                    root.as_str()
                );
            }
        }
        WorkspaceAction::Audit { workspace, limit } => {
            let filter_root = match workspace {
                Some(path) => Some(canonicalize_workspace(&path)?),
                None => None,
            };
            let report = format_workspace_audit(&store, filter_root, limit).await?;
            print!("{report}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn format_workspace_audit(
    store: &AsyncSqliteStore,
    workspace_root: Option<CanonicalWorkspaceRoot>,
    limit: usize,
) -> Result<String, CoreError> {
    let entries = store.list_permission_audit(workspace_root, limit).await?;
    if entries.is_empty() {
        return Ok("No permission audit records found.\n".to_owned());
    }
    let mut out = String::new();
    for entry in entries {
        out.push_str(&format!(
            "#{}\t{}\t{}\t{}\t{}\n",
            entry.audit_id.unwrap_or(0),
            entry.recorded_at_ms,
            entry.scope,
            entry.action,
            entry.workspace_root.as_str()
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn format_workspace_audit_renders_isolated_permission_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = AsyncSqliteStore::open_in_memory().await?;
        let ws = CanonicalWorkspaceRoot::new("/workspace/audit-demo")?;
        store
            .set_workspace_trust(ws.clone(), TrustScope::Persistent, 1_700_000_000_000)
            .await?;
        store
            .revoke_workspace_trust(ws.clone(), 1_700_000_000_100)
            .await?;

        let legacy = format_workspace_audit(&store, Some(ws.clone()), 10).await?;
        let action = "codex:filesystem_write:ticket=0123456789abcdef";
        store
            .record_permission_audit(kat0_nexus_core::permissions::PermissionAuditRecord {
                audit_id: None,
                workspace_root: ws.clone(),
                action: action.into(),
                scope: "allow".into(),
                recorded_at_ms: 1_700_000_000_200,
            })
            .await?;
        let rendered = format_workspace_audit(&store, Some(ws), 10).await?;
        assert!(rendered.contains(&legacy));
        assert!(rendered.contains(action));
        assert!(rendered.contains("revoke"));
        assert!(rendered.contains("grant"));
        assert!(rendered.contains("/workspace/audit-demo"));
        Ok(())
    }
}
