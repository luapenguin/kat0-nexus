// SPDX-License-Identifier: AGPL-3.0-only

//! Model cache, runtime sessions, MCP tool grants, permission audit, and token metrics tests.

use kat0_nexus_core::mcp::McpToolGrant;
use kat0_nexus_core::permissions::{CanonicalWorkspaceRoot, PermissionDecision};
use kat0_nexus_core::runtime::{CachedCatalogRecord, NativeSessionHandle};
use kat0_nexus_core::session::{
    RuntimeId, RuntimeSessionStatus, SessionId, TokenMetricRecord, TokenSavingsBreakdown, TurnId,
};
use kat0_nexus_store::AsyncSqliteStore;
use tempfile::TempDir;

#[tokio::test]
async fn model_cache_and_runtime_sessions_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let session_id = SessionId::new("sess-rt-1")?;
    let codex = RuntimeId::new("codex")?;
    store.ensure_session(session_id.clone(), None, 1000).await?;

    let record = CachedCatalogRecord {
        runtime_id: codex.clone(),
        binary_version: "0.175.0".to_owned(),
        models_json: r#"{"runtime_id":"codex","binary_version":"0.175.0","capabilities":{"load_session":true,"resume_session":true,"reasoning_options":true,"mcp_injection":true},"models":[],"modes":[{"id":"default","label":"Default","description":null},{"id":"plan","label":"Plan","description":"Plan before executing."}],"default_mode":"default","discovered_at_ms":5000}"#.to_owned(),
        cached_at_ms: 5000,
        ttl_secs: 300,
    };
    store.put_cached_catalog(record.clone()).await?;
    assert_eq!(store.get_cached_catalog(codex.clone()).await?, Some(record));

    let handle = NativeSessionHandle {
        runtime_id: codex.clone(),
        native_session_id: "thread-abc".to_owned(),
    };
    store
        .upsert_runtime_session(
            session_id.clone(),
            handle.clone(),
            RuntimeSessionStatus::Active,
            6000,
        )
        .await?;
    assert_eq!(
        store.get_runtime_session(session_id, codex).await?,
        Some(handle)
    );
    Ok(())
}

#[tokio::test]
async fn mcp_tool_grants_persist_update_and_revoke_independently_of_events()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("grants.db");
    let store = AsyncSqliteStore::open(&db_path).await?;
    let ws = CanonicalWorkspaceRoot::new("/workspace/project-a")?;

    let grant = McpToolGrant {
        workspace_root: ws.clone(),
        tool_name: "local_echo".to_owned(),
        decision: PermissionDecision::Allow,
        updated_at_ms: 1000,
    };
    store.set_mcp_tool_grant(grant.clone()).await?;
    assert_eq!(
        store
            .get_mcp_tool_grant(ws.clone(), "local_echo".to_owned())
            .await?,
        Some(grant)
    );
    assert_eq!(store.list_mcp_tool_grants(ws.clone()).await?.len(), 1);

    assert!(
        store
            .revoke_mcp_tool_grant(ws.clone(), "local_echo".to_owned(), 2000)
            .await?
    );
    assert!(
        store
            .get_mcp_tool_grant(ws.clone(), "local_echo".to_owned())
            .await?
            .is_none()
    );

    store
        .set_mcp_tool_grant(McpToolGrant {
            workspace_root: ws.clone(),
            tool_name: "tool_a".to_owned(),
            decision: PermissionDecision::Allow,
            updated_at_ms: 2100,
        })
        .await?;
    store
        .set_mcp_tool_grant(McpToolGrant {
            workspace_root: ws.clone(),
            tool_name: "tool_b".to_owned(),
            decision: PermissionDecision::Deny,
            updated_at_ms: 2200,
        })
        .await?;
    assert_eq!(store.revoke_all_mcp_tool_grants(ws.clone(), 2300).await?, 2);
    assert!(store.list_mcp_tool_grants(ws.clone()).await?.is_empty());

    let audits = store.list_permission_audit(Some(ws), 20).await?;
    assert!(audits.len() >= 5);
    assert_eq!(audits[0].action, "mcp_revoke_all");
    Ok(())
}

#[tokio::test]
async fn token_metrics_roundtrip_separates_estimated_and_real_tokens()
-> Result<(), Box<dyn std::error::Error>> {
    let store = AsyncSqliteStore::open_in_memory().await?;
    let session_id = SessionId::new("sess-metrics-1")?;
    let codex = RuntimeId::new("codex")?;
    let agy = RuntimeId::new("antigravity")?;
    store.ensure_session(session_id.clone(), None, 1000).await?;
    assert!(
        store
            .latest_token_metric(session_id.clone())
            .await?
            .is_none()
    );
    assert_eq!(
        store
            .latest_reported_input_tokens(session_id.clone(), codex.clone())
            .await?,
        None
    );

    let rec1 = TokenMetricRecord {
        metric_id: None,
        session_id: session_id.clone(),
        runtime_id: codex.clone(),
        model_id: None,
        turn_id: TurnId::new("turn-1")?,
        estimated_original_bytes: 4_800,
        estimated_final_bytes: 1_200,
        estimated_original_tokens: 1_200,
        estimated_final_tokens: 300,
        savings: TokenSavingsBreakdown {
            baseline_full_history_tokens: 2_000,
            checkpoint_saved_tokens: 800,
            dedup_saved_tokens: 200,
            fts5_and_ref_saved_tokens: 450,
            mcp_progressive_saved_tokens: 100,
            compression_saved_tokens: 150,
        },
        real_input_tokens: Some(412),
        real_output_tokens: Some(98),
        cache_tokens: kat0_nexus_core::session::CacheTokenUsage::from_counts(None, Some(0)),
        compression_ms: 4,
        peak_rss_kb: Some(48_120),
        used_fallback: false,
        compressor_backend: "llmlingua-2-local".to_owned(),
        recorded_at_ms: 2000,
    };
    let rec2 = TokenMetricRecord {
        metric_id: None,
        session_id: session_id.clone(),
        runtime_id: agy.clone(),
        model_id: None,
        turn_id: TurnId::new("turn-2")?,
        estimated_original_bytes: 2_400,
        estimated_final_bytes: 2_400,
        estimated_original_tokens: 600,
        estimated_final_tokens: 600,
        savings: TokenSavingsBreakdown {
            baseline_full_history_tokens: 600,
            checkpoint_saved_tokens: 0,
            dedup_saved_tokens: 0,
            fts5_and_ref_saved_tokens: 0,
            mcp_progressive_saved_tokens: 0,
            compression_saved_tokens: 0,
        },
        real_input_tokens: None,
        real_output_tokens: None,
        cache_tokens: None,
        compression_ms: 1,
        peak_rss_kb: None,
        used_fallback: true,
        compressor_backend: "llmlingua-reference".to_owned(),
        recorded_at_ms: 3000,
    };

    store.record_token_metric(rec1.clone()).await?;
    store.record_token_metric(rec2.clone()).await?;

    let metrics = store.list_token_metrics(session_id.clone()).await?;
    assert_eq!(metrics.len(), 2);
    assert_eq!(metrics[0].metric_id, Some(1));
    assert_eq!(metrics[0].estimated_final_tokens, 300);
    assert_eq!(metrics[0].real_input_tokens, Some(412));
    assert_eq!(metrics[0].real_output_tokens, Some(98));
    assert_eq!(metrics[0].savings, rec1.savings);
    assert_eq!(metrics[0].compressor_backend, "llmlingua-2-local");
    assert!(!metrics[0].used_fallback);

    assert_eq!(metrics[1].metric_id, Some(2));
    assert_eq!(metrics[1].real_input_tokens, None);
    assert_eq!(metrics[1].real_output_tokens, None);
    assert!(metrics[1].used_fallback);
    assert_eq!(metrics[1].compressor_backend, "llmlingua-reference");
    assert_eq!(
        store
            .latest_token_metric(session_id.clone())
            .await?
            .as_ref(),
        metrics.last()
    );
    assert_eq!(
        store
            .latest_reported_input_tokens(session_id.clone(), agy.clone())
            .await?,
        None
    );

    let mut estimate_only = rec2;
    estimate_only.runtime_id = codex.clone();
    estimate_only.turn_id = TurnId::new("turn-3")?;
    estimate_only.recorded_at_ms = 1500;
    store.record_token_metric(estimate_only).await?;
    let mut other_runtime = rec1;
    other_runtime.runtime_id = agy;
    other_runtime.turn_id = TurnId::new("turn-4")?;
    other_runtime.real_input_tokens = Some(999);
    store.record_token_metric(other_runtime).await?;

    assert_eq!(
        store
            .latest_reported_input_tokens(session_id, codex)
            .await?,
        Some(412)
    );
    Ok(())
}
