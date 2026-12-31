# Changelog

All notable changes to `kat0-nexus` are documented in this file, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.1] - 2026-12-31

### Changed

- File-backed SQLite stores serve FTS5 searches through up to four read-only WAL connections with bounded queues, sending each search to the least busy connection. This reduces the time search bursts hold up event writes. Stores that cannot open a reader, such as a database reached through a symlink, keep searching on the writer connection.
- `kat0-nexus doctor` reports how many FTS5 readers are active (`fts_readers`), and `StoreHealth` gains the matching public field.

## [0.7.0] - 2026-12-30

### Changed

- `session/cancel` and hot workspace revocation now cancel the active turn and every prompt already queued for the session, including prompts waiting in the optional `session.max_queued_prompts` queue, which previously ran afterwards. The session itself stays open, so a prompt sent after the cancellation ("Send now") still runs. Cancelling a turn also closes its outstanding permission requests and their synthetic cards.
- Cancelling or finishing an ACP turn now stops its in-flight broker tool calls and elicitations. Cancelling a single MCP call (`notifications/cancelled`) does not cancel its turn. The MCP bearer stays valid for the next turn and across runtime switches.
- ACP queues session requests independently. A full queue returns JSON-RPC error `-32000` for that session while other sessions can continue. A session close follows earlier requests in that session's queue. Requests stay ordered within each session, but session creation and requests for different sessions are no longer ordered relative to each other.
- Each ACP connection is limited to 512 open logical sessions, including subagents. Loading or resuming an already open session uses its existing slot. Opening another session at the limit returns `-32000`.
- Closing the ACP connection cancels the revocation watcher. Session queues get up to one second to drain before the remaining ones are aborted, and aborted prompt tasks get up to one more second to stop before SQLite shuts down.

### Security

- Refuse late elicitations, and elicitations that arrive outside the requesting runtime's running turn, before they reach the client.
- Invalidate a session's MCP broker binding when the session closes, the ACP connection ends, or workspace access is revoked.

## [0.6.0] - 2026-12-30

### Added

- Add conditional permission admission to the SQLite worker so it can commit permission audits and durable grants in the same transaction after rechecking revocations and persisted denials.
- Add `CanonicalWorkspaceRoot::ancestors_bounded` for revocation checks, with a limit of 256 entries and rejection of ambiguous paths.
- Add the `stale_rejected:{action}` permission audit action. It records an approval rejected at admission because a revocation or a persisted denial was committed after its dialog opened; no grant is stored.

### Changed

- Opening a database upgrades it to SQLite schema v14 and creates the revocation tables with an initial sequence of zero. Older builds reject the upgraded schema.
- Remove the transitional `RuntimeHostMediator::authorize_operation` method. Call the focused `PermissionGate` for authorization.
- Report a mediated file access or terminal command blocked by a revocation after approval as `permission rejected as stale` instead of a generic `permission denied`. The JSON-RPC error code is unchanged. Client `fs/*` delegation now runs only after the operation is admitted, and the sandbox fallback after a client decline still rechecks revocations.
- Record a hot workspace revocation in the permission audit only as the store's `revoke` row, replacing the separate `workspace_hot_revoke` row. Audit queries that filter by action must match `revoke`.
- Audit every admitted MCP call, through ACP or the standalone `kat0-nexus mcp` broker, as `permission_evaluated:{runtime}:mcp:{server}/{tool}:ticket={id}`, redacted before it is stored.
- Audit pending permission dialogs cancelled by a revocation from another process as `revoked_remote:pending={count}`, redacted before it is stored.
- `kat0-nexus workspace revoke` on a workspace without stored trust prints `Workspace revocation recorded (no previous trust): <root>` instead of `Workspace was not trusted: <root>`. The revocation is still recorded, so open sessions in other processes drop session trust for that root and its descendant roots and cancel their pending dialogs there. `kat0-nexus mcp revoke` also records a revocation when no grant matches, and open windows drop their session MCP approvals.

### Security

- Propagate workspace revocations from other processes, such as `kat0-nexus workspace revoke` or another Zed window, to open sessions. Session trust and grants for the revoked root and its descendant roots are evicted, and pending permission dialogs inside it are cancelled within about 250 ms. Operations allowed by policy without a trust lookup reuse revocation state at most 1 s old. If that state cannot be refreshed, they are denied with the `revocation_state_unavailable` category. A permission check that starts after such a revocation applies it first, also when `persist_trust = false`. MCP grant revocations or denials from another process evict session MCP approvals in open windows, while session denials are kept.
- Revalidate ACP and broker approvals against SQLite revocations and persisted denials when committing permission audits and durable grants. Cancellation observed after commit blocks execution and preserves the durable grant. If SQLite cannot complete a broker admission, the call is denied, and the MCP client gets a generic message without storage details.
- Persist and audit restrictive policy writes atomically with the SQLite revocation sequence, including explicit revocations that find no stored policy or grant.
- Require typed execution permits before accepting native file writes, commands, and MCP tool approvals in Codex, Antigravity, and Claude.
- Require a typed execution permit before local MCP tools run over HTTP, the in-process SDK, or the STDIO bridge. Every MCP call admitted through ACP gets its own permission ticket and an audit entry carrying that ticket ID. A call is denied as `audit record could not be stored` when its admission audit cannot be committed, and a call revoked after approval is rejected as stale. A session grant applies only to the same session, workspace root and `server/tool`, only while the workspace stays trusted, and never overrides a denial; a session grant approved in a dialog is saved only after the call is admitted. Broker session grants share the ACP session grant limit, and workspace approval still checks both qualified and legacy short-name denials before saving a grant.

## [0.5.2] - 2026-12-29

### Security

- Recheck mediated file access and commands immediately before dispatch so a local revocation or a cancelled runtime attempt can block a previously approved operation. This covers step-output reads, client `fs/*` delegation and the sandbox fallback after the client declines. A one-time approval (`allow_once`) of a file write or terminal command is now also rechecked against revocations made while the dialog was open, not only MCP tool calls.
- Permission evaluation, escalation and denial audit entries now end with a `:ticket=<id>` suffix that correlates every entry of one mediated operation. Existing audit rows are unchanged.

## [0.5.1] - 2026-12-23

### Fixed

- Reuse an open, already announced tool card for matching Codex, Antigravity and Claude permission checks. Ambiguous or delayed announcements, Unicode warnings and protected operations use a separate permission card, so the warning stays visible. Reused command and MCP cards also show the exact operation as card content, because a runtime title such as `Bash` does not identify it.
- Recognize structured Antigravity MCP requests and scope native MCP session decisions to the session, workspace root, runtime, server and tool. Sensitive and external calls require a successful audit before authorization. New native MCP audit labels use `mcp:<server>/<tool>` instead of `mcp:<tool>`. Revoking one session or workspace no longer invalidates pending native MCP approvals in other sessions and workspaces.
- Cancel abandoned ACP requests and close synthetic permission cards when an interactive approval ends. Report approval failures separately from pre-approval policy denials, reject unoffered permission option IDs, and discard client RPC error text. Workspace trust dialogs accept the option IDs they actually advertise.
- Keep approval cards pending until authorization is resolved, and prevent stale MCP approvals from restoring revoked workspace grants.
- Fail local MCP tool calls when persisting an `allow_always` grant fails instead of warning and continuing, and deny `trust_session` workspace trust grants when the mandatory audit record cannot be persisted.
- Skip automatic native-session reconstruction once a turn attempt has presented an interactive permission dialog.
- Interrupt blocked Claude and JSON-RPC host callbacks immediately when a child runtime exits, and report structured timeout errors from Claude turns.
- Remove fixed `120 s` / `108 s` interactive permission timeouts so `session/request_permission` waits for the human under a shared per-attempt defensive cap (`8 h`) while preserving single-deadline timeouts for `fs/*` and `elicitation/create`.
- Pause `idle`, `max_total`, and Codex `turn/start` turn clocks across Codex, Antigravity, and Claude using the exact interval union of open approval dialogs, keeping expiration irreversible once exhausted.
- Separate local MCP human approval waits from upstream `broker_budget` (exempting `tools/call` from the outer HTTP header timeout so negotiated `2026-07-28` requests survive long approvals), revalidating policy and persisted `Deny` grants fail-closed after approval and closing synthetic cards with the final authorization outcome.
- Enforce fail-fast `503` 64-slot concurrency limits in the HTTP MCP broker without blocking `notifications/cancelled` or non-tool methods (`tools/list`, `initialize`, `ping`), bound concurrent authenticated POST body reads with a fail-fast 64-permit ingress limit, and correlate `notifications/cancelled` per authenticated session in stateless mode (`start_scoped`).

## [0.5.0] - 2026-12-22

### Added

- Add opt-in local workspace memory (`[context.workspace_memory]`, `enabled = false` by default) isolated per canonical primary root for trusted workspaces. Cold handoffs (`checkpoint.is_none()`) can suggest up to 160 estimated tokens of disk-verified paths in `<workspace_hints>` without duplicating `<active_files>`.
- Add `<workspace_hints>` and combined cold-handoff workloads to `kat0-nexus context bench`.

### Changed

- Opening the database upgrades SQLite schema v12 to v13 irreversibly even when workspace memory remains disabled. Back up the database manually before upgrading if you need to downgrade. The `STRICT` tables introduced in v12/v13 require external `sqlite3` tools version 3.37 or newer (the `kat0-nexus` binary ships with bundled SQLite ≥ 3.37).
- Keep `[context.workspace_memory]` opt-in (`enabled = false`, `max_hints = 6`, `half_life_days = 14`, `max_tracked_files = 500`) after empirical calibration (ADR-0014).

### Fixed

- Close the shared child `stdin` writer handle deterministically during `ChildJsonRpcClient::shutdown`, eliminating post-shutdown pipe write races.

## [0.4.0] - 2026-12-22

### Added

- Include a bounded `<active_files>` map in cross-runtime handoffs for trusted workspaces. It prioritizes edits, recent failures and referenced files, and drops stale exploratory paths without reading file contents.
- Measure handoff rendering with 128 verified file touches in `context bench`.

### Changed

- Show Claude file locations in ACP and record validated relative file activity for Codex, Antigravity and Claude. Session forks retain activity through the selected event.
- Opening the database upgrades SQLite schema v11 to v12 irreversibly. Back up the database before upgrading if you need to return to a previous version.

## [0.3.0] - 2026-12-22

### Added

- Report Antigravity context usage to ACP when the runtime sends a `usage_update` notification, falling back to the catalog window when size is omitted.
- Offer per-session Fast Mode on supported Codex and Claude models (selecting Codex's per-turn `serviceTierForTurn` without persisting paid tiers on the thread, and passing ephemeral `fastMode` settings in Claude while honoring `CLAUDE_CODE_DISABLE_FAST_MODE`).
- Offer a per-session `Context Window` (`1M` / `200K`) selector on supported Claude models while isolating `CLAUDE_CODE_DISABLE_1M_CONTEXT` from the parent environment.
- Automatically refresh older `model_cache` entries (`catalog_format = 0`) without a SQLite schema migration.
- Select Ask, Accept edits, Auto, or Don't ask for host-mediated operations between turns.
- Remember eligible workspace and local MCP permission answers for the current logical session.

### Fixed

- Pass `--permission-prompt-tool stdio` when launching Claude Code so host permission prompts reach `kat0-nexus` instead of being auto-denied.
- Keep Bash available under the native sandbox in Claude automatic broker mode by dispatching MCP through the host control stream without a bearer in Claude.
- Downgrade Codex's per-turn `sandboxPolicy` to `readOnly` in `Ask` mode and explicitly restore the launch baseline on exit, and exclude `KAT0_NEXUS_MCP_SESSION_TOKEN*` from Codex tool shell environments via `shell_environment_policy.filters`.
- Validate Claude tool paths against registered workspace roots, allow missing paths with a verified ancestor, and show ACP notices for native permission denials.
- Require explicit approval for compound Claude shell commands and revalidate recognized external system path aliases.
- Report filesystem resolution failures separately from protected credential access in ACP permission notices.

## [0.2.1] - 2026-12-21

### Fixed

- Route multiline terminal commands through existing shell approval policy while retaining strict Unicode checks for paths and hostnames.
- Align mediated command and local MCP timeouts with the configured turn budget, bound each HTTP upstream to four concurrent tool calls, and show runtime timeout and disconnect notices in ACP.
- Route broker discovery consistently across Claude Code, Codex, and Antigravity. Refresh Claude Code and Codex native sessions when workspace trust changes.
- Restore session-owned pasted images when reopening session history in ACP, with bounded replay and attachment-marker fallback.

## [0.2.0] - 2026-12-21

### Added
- Run Claude Code 2.1.353+ over STDIO with model and effort discovery, streamed text and thoughts, image and resource inputs, native resume, and cancellation.
- Mediate Claude Code tool requests through workspace policy, inject scoped local MCP endpoints, and report duplicate Claude MCP registrations and user settings that affect permissions.
- Persist runtime-reported prompt cache creation and read counts independently in SQLite schema v11 and show them in session diagnostics.

### Changed
- Back up the SQLite database before upgrading. The upgrade applies any pending v10 and v11 migrations, including the session index and prompt cache counters. A database upgraded to v11 cannot be reopened by v0.1.x.
- Show at most 50 recent sessions in `session list` and warn when more are stored. Look up `session show` directly by session ID.
- Limit SQLite's retained WAL size to 64 MiB after a WAL reset and index sessions by recency.

### Security
- Redact runtime stderr before retaining its diagnostic tail or forwarding chunks to the debug log.
- Require literal shell argument boundaries for Claude Bash approval and reject malformed requests to disable its sandbox.

## [0.1.8] - 2026-12-21

### Changed
- Fit handoff references in linear time while preserving their order and exact framing.
- Offload redaction of large ACP payloads and evict completed Antigravity terminal entries in insertion order.
- Remove ANSI control sequences and resolve carriage returns in mediated command output sent to the runtime. Zed continues to receive the live redacted stream.
- Allow up to 16 concurrent requests per local STDIO MCP server and reuse indexed metadata for tool search and lookup.
- Return a 4 KiB preview and a session-scoped payload reference for successful MCP outputs above 16 KiB when local storage confirms the write.
- Compact complete JSON objects and arrays in MCP tool results and progressive discovery responses.

### Fixed
- Redact MCP output before applying retention limits, including secrets split at the capture boundary.
- Store MCP calls, results, and payload ownership atomically. Return a marked truncation when an oversized successful result cannot be saved.

## [0.1.7] - 2026-12-21

### Security
- Redact registered secrets from mediated command output before truncating or forwarding it, including secrets split across pipe reads.
- Reject ACP working directories that cannot be resolved safely, including dangling symlinks and parent-directory traversal.

### Fixed
- Preserve short command diagnostics from stderr under a shared output budget. Honor Antigravity terminal output byte limits and return the most recent complete UTF-8 characters.
- Show the agent and model label at the first visible thought, tool call, or reply text.
- Let Antigravity list and read its lazy MCP schemas under the usual permission checks.

### Changed
- Extend `context bench` with fixed large MCP JSON, noisy terminal, and many-reference handoff workloads. Report model payload bytes, estimated tokens, and wall time for each workload, plus thread CPU time and process peak RSS where available.

## [0.1.6] - 2026-12-20

### Security
- Require the release checksum manifest to list each expected archive exactly once, using plain filenames.

### Fixed
- Read the latest SQLite token metrics directly for ACP status and session reopening, and drain accepted database operations on connection shutdown.
- Process ACP cancellations, workspace trust revocations, and client replies while an earlier request is still running. Keep ordinary requests in arrival order and reject excess requests when the queue is full.
- Cancel prompts waiting in the ACP dispatch queue and bound connection shutdown when work or output is stalled.
- Let `agy` read and search the truncated tool outputs of its own active session, after the usual confirmation, instead of blocking them as credentials. The rest of `~/.gemini`, other sessions, other runtimes, and all writes stay blocked.
- Recover a runtime that failed model discovery, for example because it was signed out, without restarting `kat0-nexus`. Only failed runtimes are queried again, at most once every 30 seconds, when a session is opened or the authentication status is requested.
- Report a runtime as signed out in `auth/status` when a turn fails because its login is missing or expired. The status no longer depends on words found in the error text.
- Report a runtime whose discovery or probe task crashes as unavailable instead of omitting it, and log a redacted warning when discovered models cannot be cached.

## [0.1.5] - 2026-12-20

### Added
- Start each reply with a short label naming the agent and model that produced it, also when a session is reopened. The label is never stored or sent to a runtime, and `session.announce_active_model = false` hides it.

### Fixed
- Close unfinished tool calls and terminal streams before returning a prompt result, and prevent automatic replay after potentially effectful work.
- Use Codex-reported token counts and context windows, and preserve the cause of failed or interrupted turns.
- Allow normal access to project files when the workspace is inside an agent configuration root, such as a worktree under `~/.codex/worktrees`. Known credential files and the rest of the configuration root stay blocked.
- Allow access to the `.example`, `.sample`, and `.template` variants of credential JSON files.
- Ask for confirmation instead of denying a command as empty when it contains shell metacharacters and ends in `/`, such as `rg "foo|bar" src/`.
- Show a redacted notice in the chat when an operation is blocked without a permission dialog, so the turn no longer stops without an explanation.

### Security
- Deny `~/` paths that point to relocated runtime configuration roots instead of asking for confirmation.
- Deny privilege escalation and Unix socket access inside unsplit shell command lines instead of asking for confirmation.

## [0.1.4] - 2026-12-20

### Fixed
- Fixed intermittent SQLite lock errors when multiple instances enable WAL on a new database at startup.

### Security
- Block access to Claude credential files and protect relocated runtime configuration roots from mediated operations and prompt attachments.
- Require confirmation for mediated writes to agent hooks, commands, definitions, settings, and project MCP configuration unless an explicit file rule allows the operation.
- Bound external MCP configuration reads to regular files up to 2 MiB and report unreadable or invalid files without logging their contents.

## [0.1.3] - 2026-12-19

### Changed
- Updated local verification and GitHub Actions to `kat0-pipeline` 0.24.1.
- Use realistic MCP tool schemas in the context benchmark, add a BM25-only retrieval baseline, and clarify the reported metrics.
- Reorganize workspace permissions and approval prompts, SQLite persistence, and the MCP broker into focused modules. Share UTF-8-safe truncation across crates.

### Security
- Pin release workflow actions and the verification tool's archive digest. The workflow verifies checksums and attests the four release archives and `SHA256SUMS.txt` before publishing.

### Tests
- Run workspace tests on macOS release runners before packaging.

## [0.1.2] - 2026-12-19

### Security
- Require a durable permission audit before allowing workspace writes or terminal commands other than read-only Git queries.
- Tighten Git and development command classification, and disable repository-configured helpers for sandboxed Git queries.
- A `payload_ref` resolves only in sessions that stored the payload or were forked from one that did. Quoting another session's hash in a message no longer grants access to it, neither through `resolve_payload_ref` nor in handoffs.

### Changed
- The SQLite schema moves to v9. Existing databases are upgraded in one transaction when first opened and can no longer be opened by earlier versions. Migration preserves legacy events and blobs. Legacy payload references remain visible in history, and resolving them requires a recorded ownership link. V8 stored no such links.
- Handoffs read only the events after the checkpoint. The tokens saved by a checkpoint are now estimated from the size of the confirmed history.
- Validate unsupported configuration values and honor per-runtime `discover_models` settings.

### Fixed
- Report degraded handoff searches and payload lookups with redacted diagnostics.
- Drain completed prompt tasks, serve queued prompts in FIFO order, and bound JSON traversals used for redaction and sanitization.
- Sessions with more than 10,000 events are no longer truncated in handoffs, `session/load`, `/nexus-handoff`, or `kat0-nexus session show`.
- A new plan replaces the previous one completely, an empty plan clears it, and steps keep their numeric order.
- `session/fork` at an earlier event restores the plan that was in force at that event instead of the latest one.
- Turn identifiers stay unique across restarts, so unfinished turns no longer overwrite each other.
- Checkpoints never move backwards, except when a new native session replaces a lost one.
- Workspace drift detects edits that leave the size of the diff unchanged.
- `resolve_payload_ref` reports the minimum `max_bytes` when the limit is smaller than the next character, instead of returning an empty page that never advances.

## [0.1.1] - 2026-12-19

### Security
- Handoffs separate user directives from tool output, escape embedded delimiters, and mark the current user turn with a per-prompt nonce, so hostile output can no longer close a section or pose as an instruction.
- Secrets split across streamed assistant or thought deltas are redacted before reaching the client or local history.
- `session/load`, `session/resume`, and `session/fork` require the workspace the session was created in.
- `permissions.profile = "read-only"` blocks every mutating command and MCP tool, even when an `allow` rule matches.
- Credential files (`.env`, `.netrc`, `.npmrc`, private keys, and similar) are blocked by path component, through symlinks, and in `@` mentions.
- MCP broker tokens are scoped to one session and workspace. Tool calls without a session identity are refused, and tokens are released when the session closes.

### Changed
- `context.compression.backend` defaults to `"noop"`. Set `"lexical"` to opt in to the heuristic compressor; `"local"` and `"llmlingua-2-local"` remain accepted as aliases. `"reference"` is now rejected at startup.
- The `nexus_compression` toggle has an effect only when the `lexical` backend is configured.
- `session.persist_history = false` is rejected at startup because an in-memory mode is not supported.
- Windows binaries are not published for `v0.1.x`; supported platforms are Linux and macOS (x86-64 and ARM64).

### Fixed
- Streamed updates are delivered in full before `end_turn`. If the client stops reading and the bounded backlog is exceeded, the turn returns an error instead of silently losing text.
- `context.max_handoff_tokens` is enforced for the whole handoff. Critical content that does not fit is moved to a recoverable `payload_ref` and reported with a notice.
- Long narrative blocks are trimmed instead of dropped, and deduplication keeps the most recent occurrence.
- A tool that failed and later passed is no longer reported as a pending failure.
- The first handoff to a runtime recovers trimmed history through full-text search even without a checkpoint.
- Handoffs cap the number and total size of referenced payloads.
- Revoking one workspace no longer disconnects MCP sessions in others.
- Concurrent sessions on the same runtime no longer block each other or delay shutdown, and early cancellation reaches Codex.

## [0.1.0] - 2026-12-18

### Added
- Stage 6 multi-root workspaces (`additionalDirectories`), bounded subagents, two-hop `--debug-log` inspector, and ACP Registry distribution:
  - Published [ADR-0008](docs/adr/0008-multi-root-subagents-debug-log-and-acp-registry.md) documenting `WorkspaceRootSet`, subagent policy intersection (`child_policy ⊆ parent_policy`), SQLite schema v7, `--debug-log` retention/redaction, and ACP Registry binary packaging.
  - Added Layer-0 `WorkspaceRootSet` (`1` primary root + up to `MAX_ADDITIONAL_ROOTS = 8` deduplicated canonical roots) in `kat0-nexus-core::permissions`, advertised `agentCapabilities.sessionCapabilities.additionalDirectories = {}`, parsed/validated `additionalDirectories` across `session/new`, `session/load`, `session/resume`, and `session/fork` (and surfaced active roots in `session/list`), enforced zero implicit trust inheritance from `cwd` in `WorkspacePermissionManager`, and enabled selective per-root hot revocation in `_nexus/workspace/revoke`.
  - Added transactional SQLite schema migration v7 (`MIGRATION_V7` adding `sessions.parent_session_id` + `idx_sessions_parent`) and `set_session_parent` / `list_child_sessions` in `kat0-nexus-core` and `kat0-nexus-store`.
  - Implemented modular `crates/acp/src/subagents.rs` (`SubagentManager` bounded by `tokio::sync::Semaphore(max_parallel_agents)`) gated on `clientCapabilities.subagents && orchestrator.max_parallel_agents > 1`, emitting ACP `subagent_update` (`capabilities.cancel`, `cwd`, `additionalDirectories`, `state`) and `ToolCallContent::Session`, enforcing `child_roots ⊆ parent_roots` and `child_policy ⊆ parent_policy` in `WorkspacePermissionManager`, and cascading `session/cancel` and `session/close` to active descendant subagents.
  - Added `WireTraceSink` on `WireTracer` (`kat0-nexus-core::redaction`), forwarded child `stderr` lines in `kat0-nexus-runtimes::jsonrpc`, implemented opt-in `crates/acp/src/debug_log.rs` (`TwoHopDebugLog` with `512`-entry ring buffer, rotating `0600` JSONL files in `0700` `~/.local/share/kat0-nexus/traces/`, longest-first secret redaction, inbound MCP scrubbing, base64/image/oversized payload omission with BLAKE3 markers, and `session_id` + `traceparent` correlation), and wired `kat0-nexus acp --debug-log` and `kat0-nexus session trace <session-id>` in `crates/cli`.
  - Added verifiable ACP Agent Registry manifests (`registry/kat0-nexus/agent.json`, `16x16` monochrome `currentColor` `registry/kat0-nexus/icon.svg`, and `registry/registry.json` using native `distribution.binary` with `AGPL-3.0-only` and `SHA256SUMS.txt` hash coherence) and expanded `kat0-nexus doctor` to diagnose missing external runtime prerequisites (`codex`, `agy`).
- Stage 5 declarative `[permissions.rules]`, `session/close` & `session/fork`, `agent-client-protocol 5.8.0`, and opt-in `acp-unstable-v2`:
  - Published [ADR-0007](docs/adr/0007-declarative-permission-rules-and-config-v2.md) defining `[permissions.rules]`, backward-compatible `schema_version = 2` (`kat0-nexus.toml`), and strict Cargo feature-gate isolation for unstable ACP v2 features.
  - Added pure Layer-0 `kat0-nexus-core::rules` (`PermissionRule` internally tagged enum `exec | fs_read | fs_write | mcp_tool` with `#[serde(deny_unknown_fields)]`, `PermissionRuleSet`, linear-time glob matching, and strict `deny > confirm > allow` precedence refusing shell wrappers/metacharacters/`..` in `allow` rules), upgraded `NexusConfig` to `SUPPORTED_SCHEMA_VERSION = 2` (retaining full read compatibility with `schema_version = 1`), added `OperationCategory::UnixSocketAccess` (`targets_arbitrary_unix_socket`) in `kat0-nexus-core::permissions` plus `reject_unix_socket_node` (`FileTypeExt::is_socket`) in `kat0-nexus-runtimes::sandbox`, and logged matched rule IDs (`:rule=<id>`) into `permission_audit` in `kat0-nexus-acp::permissions`.
  - Implemented transactional `SessionStore::fork_session` in `kat0-nexus-store` (`sqlite.rs` and `async_store.rs`) cloning `session_events` (up to an optional `up_to_event_id`) and `task_state` while reusing immutable `payload_blobs` and deliberately omitting `runtime_sessions` and `checkpoints` so forked branches start clean conservative cross-runtime handoffs.
  - Advertised `agentCapabilities.sessionCapabilities.{close, fork}` and implemented `session/close` (cancelling active turns/elicitations, clearing ephemeral session trust, and evicting in-memory session state without deleting SQLite history) and `session/fork` in `kat0-nexus-acp::session_lifecycle`, emitted stable `"messageId": "msg-ev-<event_id>"` on `agent_message_chunk` updates, and exposed `active_in_memory=<N>` in `/nexus-status`.
  - Upgraded `agent-client-protocol` to `5.8.0` (`agent-client-protocol-schema = "1.24.0"`, `Apache-2.0`, MSRV `1.88.0`) and isolated opt-in `crates/acp/src/unstable_v2.rs` (`protocolVersion: 2` negotiation, `cursor_update` anchors, and `cursorId`-targeted `session/fork`) behind `--features acp-unstable-v2` (disabled by default, enabling only `unstable_protocol_v2`, `unstable_session_cursors`, and `unstable_session_fork` — never `unstable_llm_providers` or `unstable_quota`).
- Stage 4 ACP agent-owned live terminal streaming, Elicitation (`form`/`url`), linked Git worktree protection, and "Send now" cancel-drain:
  - Added `StreamingRedactor` (bounded `max_secret_len - 1` overlap window aligned to UTF-8 boundaries with `finish()` flush) in `kat0-nexus-core::redaction`, `limits.max_terminal_stream_bytes` (default `512 KiB`) in `PayloadLimits`, and `TurnEvent::{TerminalOutputDelta, TerminalExited}` in `kat0-nexus-core::runtime`.
  - Implemented `WorkspaceSandbox::run_command_streaming` / `ManagedProcess::wait_with_streaming_output_timeout` (`kat0-nexus-runtimes`), Codex `item/commandExecution/outputDelta` streaming (`codex.rs`), and modular `crates/acp/src/terminal_stream.rs` (`AgentTerminalStreamer` and `run_sandbox_command_with_live_terminal`) emitting `_meta.terminal_info`, `_meta.terminal_output`, and `_meta.terminal_exit` over bounded channels strictly inside `WorkspaceSandbox` (never delegating execution to client `terminal/create`) without storing raw stream chunks in `session_events`.
  - Added Layer-0 `kat0-nexus-core::elicitation` (`validate_elicitation_request`, `validate_elicitation_url`) enforcing `16 KiB` / `32`-property schema limits, rejecting credential-harvesting `form` fields (`password`, `api_key`, `token`, `secret`, `oauth`, etc.), and restricting `url` mode to `https://` or strictly loopback `http://`; implemented `crates/acp/src/elicitation.rs` (`ElicitationBroker`) with `elicitation/complete` and immediate `session/cancel` / hot-revoke abortion, and wired child-runtime `elicitation/create` mediation through `RuntimeHostMediator::request_elicitation` and `AntigravityAcpAdapter`.
  - Added `LinkedGitWorktree` and `OperationCategory::GitMetadataWrite` hard-deny in `kat0-nexus-core::permissions`, `resolve_linked_git_worktree` in `kat0-nexus-runtimes::workspace` validating `<cwd>/.git` regular pointer files into strictly read-only `.../.git/worktrees/<name>` admin directories (never inheriting parent working trees), and unconditional `.git` write refusal inside `WorkspaceSandbox::write_text_file`.
  - Replaced raw turn flags with typed `TurnLifecycle { Idle, Running, Cancelling }` + `tokio::sync::Notify` in `crates/acp/src/server.rs`, supporting bounded "Send now" cancel-drain (`CANCEL_DRAIN_TIMEOUT = 3s`) without spurious `ERR_INVALID_PARAMS` rejections, preserving conservative checkpoints on cancelled turns, and adding optional bounded FIFO prompt queueing (`session.max_queued_prompts = 0..=4`, default `0`) for ACP clients without a built-in UI queue.
- Stage 3 ACP native thread history, local `/nexus-*` slash commands, opt-in editor buffer `fs/*` delegation, and inline diffs:
  - Added transactional SQLite schema migration v6 (`MIGRATION_V6`) adding `sessions.title`, `sessions.updated_at_ms`, deterministic backfill from `MAX(session_events.created_at_ms)` / `sessions.created_at_ms`, and composite index `idx_sessions_workspace_updated ON sessions(workspace_root, updated_at_ms DESC, session_id DESC)` in `kat0-nexus-store`, together with pure Layer-0 `SessionTitle`, `SessionSummary`, `OpaqueListCursor`, `SessionListPage`, `format_epoch_ms_iso8601`, and `SessionStore` pagination/title methods in `kat0-nexus-core`.
  - Extracted modular `crates/acp/src/commands.rs` announcing `/nexus-status`, `/nexus-recall <query>`, `/nexus-handoff [fresh]`, `/nexus-mcp`, and `/nexus-trust` via `available_commands_update` after `session/new`, `session/load`, and `session/resume`; commands execute locally in 0 LLM tokens, redact output via `SecretRedactor`, never write to `session_events` or advance checkpoints, and never collide with native runtime slash commands.
  - Extracted modular `crates/acp/src/session_lifecycle.rs` advertising `agentCapabilities.sessionCapabilities.{list, resume, title}`: `session/list` with strict canonical `cwd` workspace isolation, validated base64url keyset `OpaqueListCursor` pagination (`MAX_LIST_PAGE_SIZE = 50`), and ISO-8601 `updatedAt`; redacted auto-title from the first `UserPrompt` plus `session/set_title` and `session_info_update` (never overwriting client-supplied titles); and `session/resume` restoring logical/native session state without redundant message replay.
  - Added opt-in `permissions.fs_backend = "sandbox" | "client"` (default `"sandbox"`), pure `targets_git_metadata`, and `ClientFsDelegate` trait in `kat0-nexus-core`, implemented by modular `crates/acp/src/fs_bridge.rs` (`ClientFsBridge`) and wired into `WorkspacePermissionManager` (`crates/acp/src/permissions.rs`) strictly after `authorize_operation` and unconditional `.git` metadata write blocking, falling back to `cap-std` only when `sandbox` or the client does not advertise `fs.*` (with zero silent bypass on client rejection).
  - Enriched `TurnEvent::ToolCallStarted` / `ToolCallUpdated` with `locations: Vec<ToolLocation>` and `diff: Option<ToolDiff>` in `kat0-nexus-core`, preserved structured `ToolCallContent::Diff` and `ToolCallLocation` from `AntigravityAcpAdapter` and `item/fileChange` from `CodexAppServerAdapter` (`kat0-nexus-runtimes`), and validated workspace containment, `SecretRedactor` masking, and `PayloadLimits::max_tool_output_bytes` degradation in `kat0-nexus-acp`.
- Stage 2 ACP rich context, engine visibility, and guided runtime authentication:
  - Added validated embedded context (`@` mention) support (`promptCapabilities.embeddedContext = true`): `PromptResource` and `extract_file_uri_path` in `kat0-nexus-core::runtime`, workspace-root/traversal/symlink enforcement, `SecretRedactor` masking, `payload_blobs` (`blake3`) spilling for oversized text resources (> 4 KiB), structured `ContentBlock::Resource` / `ResourceLink` forwarding in `AntigravityAcpAdapter`, and `<untrusted_embedded_resource>` / `<untrusted_resource_link>` framing in `CodexAppServerAdapter`.
  - Added real context-window reporting (`usage_update`): backward-compatible `#[serde(default)] context_window_tokens` on `ModelDescriptor` (populated only when explicitly reported by runtimes) and `usage_update` notifications emitted strictly from real runtime `real_input_tokens` and known positive windows (omitting `cost` on personal subscriptions and never emitting fabricated estimates).
  - Extracted modular `crates/acp/src/updates.rs` emitting capability-gated `compaction_update` (`in_progress` / `completed` with explicitly labeled estimated tokens / `failed` noting `fallback = uncompressed`), ephemeral `notice` updates (compression fallback, native session reconstruction, auth/quota alerts, forwarded MCPs), and `state_update` (`running` / `idle`) without writing any synthetic UI event to SQLite `session_events`.
  - Added session composer toggles `nexus_compression` and `nexus_fresh_handoff` in `crates/acp/src/config_options.rs`, emitted as native ACP `type: "boolean"` options when the client negotiates `session.configOptions.boolean` (`{}` or `true`) and degrading to two-value `select` (`on`/`off`) on older ACP v1 clients, with fast idempotent `session/set_config_option` handling for `default_config_options` bursts and documented `agent_servers.kat0-nexus` snippet in `README.md`.
  - Added guided per-runtime terminal login (`authMethods` with `type: "terminal"` and `_meta["terminal-auth"]` when `auth.terminal` is negotiated), non-invasive `auth/status` endpoint, and typed `CoreError::RuntimeAuthRequired` / `CoreError::RuntimeQuotaExhausted` classification (`classify_runtime_error`) producing redacted, actionable JSON-RPC errors without ever reading or storing OAuth tokens.
- Stage 1 ACP protocol hygiene and baseline security controls:
  - Added pure Layer-0 `NegotiatedClientCapabilities`, sanitized `ClientIdentity`, and strict W3C `TraceParent` validation in `kat0-nexus-core::capabilities`; `AcpServer::handle_initialize` now negotiates and seals per-connection client capabilities and advertises `agentCapabilities._meta.nexus.workspaceRevoke = 1` without exposing `mcpCapabilities.http`.
  - Renamed the hot workspace-revocation ACP extension notification to `_nexus/workspace/revoke` (keeping `nexus/workspace/revoke` as a deprecated transition alias with warning logs), propagated validated `_meta.traceparent` into turn diagnostics and `AntigravityAcpAdapter` `session/prompt` frames (always discarding untrusted `_meta.baggage`), and emitted `SessionUpdate::CurrentModeUpdate` alongside `ConfigOptionUpdate` on native mode changes.
  - Added pure Layer-0 Unicode confusable and Trojan Source guard (`kat0-nexus-core::unicode`) invoked by `WorkspacePermissionManager` (`kat0-nexus-acp`): hard-denies bidirectional overrides/isolates (`U+202E`, etc.) and invisible/zero-width characters with audit logging before any approval prompt, and escalates mixed-script homoglyphs and Punycode labels with explicit `U+XXXX` code points.
  - Added `mcp.client_forwarded = "ignore" | "notify" | "import-with-consent"` (default `"notify"`) in `kat0-nexus-core::config` plus inbound `mcpServers` `env`/`headers` trace scrubbing (`scrub_inbound_acp_line_for_trace`) and name-only ephemeral notices in `kat0-nexus-acp` so client-forwarded MCP credentials never leak to wire traces, logs, responses, or SQLite.
  - Added reusable `FakeAcpClient` contract harness (`crates/acp/tests/support/fake_acp_client.rs`) and ACP client contract suite (`crates/acp/tests/acp_client_contract.rs`) covering real editor wire sequences (`S1`–`S5`) and Stage 1 security controls.
- Native runtime mode selector in ACP (`antigravity` and `codex`):
  - Added pure Layer-0 domain contracts in `kat0-nexus-core`: `ModeOption`, backward-compatible `#[serde(default)]` `modes` and `default_mode` on `RuntimeCatalog` (preserving SQLite `model_cache` compatibility without schema migration), `PromptInput.mode_id`, `SessionConfigRequest<'a>` for `RuntimeAdapter::configure_session`, and `ConfirmedSessionConfig.confirmed_mode_id`.
  - Extended `AntigravityAcpAdapter` (`kat0-nexus-runtimes`) to discover native modes from `configOptions` (`category: "mode"`) with legacy `modes.availableModes` / `modes.currentModeId` fallback, synchronize mode changes via `session/set_config_option` with explicit `session/set_mode` fallback, degrade safely when a runtime exposes no modes, and fail closed on rejected or unconfirmed mode switches.
  - Extended `CodexAppServerAdapter` (`kat0-nexus-runtimes`) to negotiate `capabilities.experimentalApi = true` in `initialize` (with legacy fallback), discover collaboration modes via `collaborationMode/list` (degrading cleanly to empty modes on `-32601`/`-32600` and preferring `"default"` over `"plan"`), and propagate `collaborationMode` (`settings.model`, `settings.reasoning_effort`, `developer_instructions: null`) on `turn/start` without weakening `WorkspacePermissionManager` sandbox or approval policies.
  - Added `CONFIG_ID_MODE` (`category: "mode"`), `SessionSelection.mode` dynamic cross-runtime recalculation, unified `session/set_config_option` + `session/set_mode` handling, and active-mode banner reporting (`mode: <id>`) in `kat0-nexus-acp` (`config_options.rs` and `server.rs`), omitting the mode selector whenever the active runtime advertises no native modes.
  - Hardened `ManagedProcess::spawn_with_env` (`kat0-nexus-runtimes`) with bounded backoff retries on Linux `ETXTBSY` (`ExecutableFileBusy`) during concurrent executable writes or runtime auto-updates.
- Verifiable active-model attribution and SQLite v5 persistence:
  - Added `ConfirmedSessionConfig`, `RuntimeAdapter::configure_session`, `TurnOutcome.confirmed_model_id`, optional serde-compatible `model_id` on `SessionEvent`, `NewSessionEvent`, and `TokenMetricRecord`, and `session.announce_active_model` (default `true`) in `kat0-nexus-core`.
  - Added transactional SQLite schema migration v5 (`MIGRATION_V5`) adding nullable `model_id` columns to `session_events` and `token_metrics` in `kat0-nexus-store`, preserving full compatibility with v1–v4 databases and surfacing `model_id` across `list_events_after`, FTS5 `search_events`, and `list_token_metrics`.
  - Emitted concise, secret-redacted, runtime-confirmed `[kat0-nexus] active: ...` / `[kat0-nexus] handoff: ...` ACP `agent_thought_chunk` banners in `kat0-nexus-acp` when starting or switching `(runtime_id, model_id, reasoning)` (never persisted to `session_events`), included `model_id` in built-in `session_recall` MCP output, and rendered `@ <runtime>/<model>` in `kat0-nexus session show`.
- Phase 2 measurable retrieval improvements:
  - SQLite schema migration v4 (`MIGRATION_V4`) rebuilding `session_events_fts` with `tokenize = 'porter unicode61 remove_diacritics 2'` (Spanish/multilingual diacritic folding + English stemming), atomic index backfill, and an upgraded `SessionStore::search_events` (`max_event_id: Option<EventId>`) combining ES/EN stop-word filtering, technical anchor prioritization (`E0xxx`, file paths, `snake_case`/`CamelCase`), strict `AND` + broad `OR` candidate merging, and composite BM25 + recency + criticality + event-kind re-ranking (excluding `handoff` and `permission_decision`).
  - Built-in read-only local MCP tools `session_recall` and `resolve_payload_ref` in `kat0-nexus-mcp` (`McpBrokerService`), strictly scoped to the active logical `SessionId` bound from `kat0-nexus-acp` (`LocalMcpManager::bind_session` on `session/new`, `session/load`, and `session/prompt`), enforcing per-session `payload_ref` ownership via `SessionStore::session_references_blob`, `SecretRedactor` redaction, `PayloadLimits::max_tool_output_bytes` bounds, and `<untrusted_mcp_tool_output>` framing without polluting `session_events`.
  - Explicit 20% retrieval budget reserve (minimum `128` tokens, capped at remaining budget) in `kat0-nexus-context` (`HandoffBuilder::build`) so heavy compressible narratives never starve `<tool_output_refs>` (`[fts_hit]` / `payload_ref`), plus updated omission markers pointing agents to `session_recall` / `resolve_payload_ref`.
  - Reproducible, standalone Context Retrieval evaluation suite (`run_retrieval_benchmark` in `kat0-nexus-context`, Layer 1 pure over `&dyn SessionStore`) and `kat0-nexus context bench-retrieval [--json]` CLI subcommand measuring `Recall@5`, `Precision@5`, `MRR`, and 3-way end-to-end comparison (*Full history* vs *Optimized without retrieval* vs *Optimized with retrieval*).
- Phase 1 session stability & Zed UX improvements:
  - Rich ACP streaming visibility in Zed: extended `TurnEvent` in `kat0-nexus-core` with `ThoughtDelta`, `ToolCallStarted`, `ToolCallUpdated`, and `PlanUpdated` (removing the unused `Status` variant), parsed reasoning/tool/plan notifications in `CodexAppServerAdapter` and `AntigravityAcpAdapter` (`kat0-nexus-runtimes`), and forwarded secret-redacted `agent_thought_chunk`, `tool_call`, `tool_call_update`, and `plan` updates to Zed in `kat0-nexus-acp`.
  - Activity-aware turn timeouts and hung-child recycling: added configurable `orchestrator.turn_idle_timeout_secs` (default `120s`) and `orchestrator.turn_max_timeout_secs` (default `1800s`) in `NexusConfig`, implemented `TurnTimeouts` in `ChildJsonRpcClient` resetting the idle deadline on every inbound runtime frame/callback while enforcing the hard ceiling, and recycled timed-out child processes cleanly in both Codex and ACP adapters.
  - Automatic `task_state` and structured turn tool-summary persistence: `kat0-nexus-acp` now persists agent `PlanUpdated` entries (and blocked unfinished turn goals) into SQLite `task_state` and appends a concise secret-redacted `EventKind::ToolResult` summary (`Criticality::Critical` when any tool fails) for downstream handoffs.
- Generated a GitHub Actions workflow with `kat0-pipeline export-ci` to run the verification pipeline on Linux and upload its reports.
- ACP multimodal image prompt support: advertised `agentCapabilities.promptCapabilities.image = true` in `kat0-nexus-acp`, added validated `PromptImage` contracts (raster MIME allowlist `image/png`, `image/jpeg`, `image/webp`, `image/gif`, base64 validation, `MAX_PROMPT_IMAGES = 8`) in `kat0-nexus-core`, forwarded inline image blocks to both `codex app-server` (`ImageUserInput` `data:` URLs) and `agy acp` (ACP `ContentBlock::Image`), spilled image payloads to `payload_blobs` with compact `payload_ref` summaries so raw base64 never bloats `session_events` or cross-runtime handoffs, and raised default `limits.max_message_bytes` to 16 MiB (`16_777_216`).
- Stage 6 (MVP `v0.1.0` integration, hardening, and release packaging): finalized `nexus.toml` (`schema_version = 1`) validation in `kat0-nexus-core` calibrating `default_max_handoff_tokens` to `4000` (bounded `1..=128_000`), setting local compression backend default to `"local"`, enforcing `execution = "local"`, `fallback = "uncompressed"`, `preserve_critical_content = true`, and explicit permission profiles (`workspace-write` | `read-only`) documented in `ADR-0006`; added multi-instance concurrency and resilience integration suite in `kat0-nexus-acp` (`tests/stage6_resilience.rs`) verifying simultaneous ACP servers sharing SQLite WAL with isolated ephemeral loopback MCP brokers, mid-turn runtime crash recovery without checkpoint corruption or session lockups, mid-turn local MCP upstream crash degradation without secret leakage, and clean `EOF` process-group shutdown leaving zero orphan children; verified native release binary packaging (`cargo build --release --locked`) and synchronized `README.md`, `SECURITY.md`, and `docs/adr/README.md`.
- Stage 5 (Context Optimization Engine and local LLMLingua-2 evaluation): added disaggregated, non-double-counted `TokenSavingsBreakdown` and `TokenMetricRecord` telemetry contracts in `kat0-nexus-core`; added SQLite schema migration v3 (`MIGRATION_V3`) and `record_token_metric` / `list_token_metrics` async CRUD accessors in `kat0-nexus-store` strictly separating estimated handoff savings from real runtime-reported token usage; implemented `VerbatimShield`, `Chunker512` (510 content tokens + `[CLS]`/`[SEP]`), `ModelArtifactSpec` with SHA-256 verification (`sha2`), `TokenClassifier`, `LexicalTokenClassifier`, `Llmlingua2Compressor`, the feature-gated local auxiliary-process `ReferenceProcessCompressor` (`--features llmlingua-reference`), and the reproducible multilingual benchmark suite (`run_context_benchmark`, `read_peak_rss_kb`) in `kat0-nexus-context`; offloaded handoff assembly and local compression to `tokio::task::spawn_blocking` and wired per-turn `token_metrics` persistence in `kat0-nexus-acp` with contract tests; added `kat0-nexus context bench [--iterations N] [--json]`, token telemetry reporting in `kat0-nexus session show`, and `ADR-0005` documenting measured benchmark results, native Rust backend evaluation (`ort`/`candle`/`tract`), license/SHA-256 audit, and the Go/No-Go #5 Plan B decision for `v0.1.0`.
- Stage 4 (Workspace Permission Manager and effective sandboxing): added pure Layer 0/1 `WorkspacePolicyEvaluator`, `OperationKind`, `OperationCategory`, `PolicyEvaluation`, `NativeSandboxPolicy`, `PermissionAuditRecord`, `targets_personal_credentials`, strict lexical containment checks (`CanonicalWorkspaceRoot::strictly_contains_lexical`), and `RuntimeHostMediator` / `MediatedCommandOutput` contracts in `kat0-nexus-core`; added `record_permission_audit` and `list_permission_audit` CRUD accessors in `kat0-nexus-store`; implemented descriptor-based `cap-std` filesystem containment and sandboxed process-group execution (`WorkspaceSandbox`) plus bidirectional server-request mediation in `kat0-nexus-runtimes` intercepting Codex `requestApproval` / `item/commandExecution/requestApproval` / `item/fileChange/requestApproval` (with ephemeral `-c sandbox_mode="workspace-write"` and `-c approval_policy` overrides) and Antigravity ACP `session/request_permission`, `fs/*`, and `terminal/*`; implemented centralized `WorkspacePermissionManager` in `kat0-nexus-acp` with lazy first-operation workspace trust over ACP `session/request_permission` (session / persistent / deny), zero cross-workspace or parent inheritance, hot workspace revocation (`AcpServer::revoke_workspace_hot` and `nexus/workspace/revoke`) cancelling active turns, and negative security contract tests covering symlink escapes, `..` traversal, `sudo`, `~/.ssh`/`~/.codex`/`~/.gemini`, destructive commands, prompt-injection immutability, and hot revocation; added `kat0-nexus workspace audit [--workspace <path>] [--limit N]` CLI command and `ADR-0004`.
- Stage 3 (Centralized local MCP Manager — individual local MCPs or local MCP broker): made MCPHub optional with empty default server list in `NexusConfig`, added `McpAccessMode` (`local-broker` / `local-individual`), `McpServerRole` (`individual` / `broker`), strict local-only `stdio` and loopback `streamable-http` URL validation (`validate_local_http_url`), `McpToolDescriptor`, `McpToolGrant`, `McpServerInjection`, and untrusted-output framing in `kat0-nexus-core`; implemented workspace-scoped `mcp_tool_grants` persistence and transactional audit logging in `kat0-nexus-store`; implemented `BrokerCredentialResolver` (`token_env`, owner-only `token_file`, pure-Rust OS `keyring`, shell-free `token_command`), `StreamableHttpMcpClient` (strictly loopback, `rustls`), `StdioMcpClient` (`TokioChildProcess` with process-group isolation), multi-server `ToolRegistry`, `McpBrokerService` (progressive `nexus_search_tools`/`nexus_describe_tool`/`nexus_call_tool` and direct modes, policy + persisted grants, `Ask` escalation, secret redaction, central revocation), `LocalHttpBroker` (`127.0.0.1:0` with constant-time per-session Bearer auth), isolated STDIO bridge (`serve_stdio_bridge`), read-only duplicate global config detector (`detect_duplicate_mcp_configs`), and `LocalMcpManager` in `kat0-nexus-mcp`; wired ephemeral per-runtime local MCP injection into `AntigravityAcpAdapter` (`session/new` `mcpServers`) and `CodexAppServerAdapter` (ephemeral `-c mcp_servers.*` flags without modifying `~/.codex/config.toml`), correlated ACP `session/request_permission` escalation and `ToolCall`/`ToolResult` Event Store recording in `kat0-nexus-acp`, `kat0-nexus mcp {list,grants,revoke}` + hidden `mcp-bridge` + duplicate diagnostics in `kat0-nexus doctor`, and `ADR-0003`.
- Stage 2 (Shared Session Engine and bidirectional handoff): extended `kat0-nexus-core` and `kat0-nexus-store` with `CoreError::NativeSessionLost`, structured `TaskItem`/`TaskStatus`, `WorkspaceSnapshot`, `PayloadBlob`/`ToolOutputRef`, sanitized SQLite FTS5 retrieval, and async CRUD accessors; upgraded `HandoffBuilder` in `kat0-nexus-context` with offline `tiktoken-rs` BPE token counting, delimited `<user_directives>`, `<task_state>`, `<workspace_diff>`, `<recent_events_delta>`, and `<tool_output_refs>` blocks, strict critical-content protection, and `insta` snapshot tests; added turn-boundary Git workspace drift capture (`capture_workspace_snapshot`) and native session-loss classification in `kat0-nexus-runtimes`; wired incremental `Codex → Antigravity → Codex` handoffs, conservative checkpoint advancement (`TurnState::Completed` only), large output spilling to `payload_blobs`, `session/load` native session restoration, and conservative `NativeSessionLost` reconstruction in `kat0-nexus-acp`; added `kat0-nexus session show <session_id> [--limit N]` CLI command.
- Stage 1 (ACP PoC and native runtimes): `RuntimeAdapter`, `ModelDescriptor`, `ReasoningOption`, `RuntimeCapabilities`, `RuntimeCatalog`, and catalog cache contracts in `kat0-nexus-core`; async `model_cache` and `runtime_sessions` persistence in `kat0-nexus-store`; bounded NDJSON JSON-RPC framing with concurrent `ChildStdinHandle` cancellation, `CodexAppServerAdapter` (`codex app-server`), `AntigravityAcpAdapter` (`agy acp` / ACP v1 via `agent-client-protocol`), and parallel `AgentRegistry` with version/TTL SQLite caching in `kat0-nexus-runtimes`; new Layer 2 `kat0-nexus-acp` crate implementing the frontend ACP v1 server (`initialize`, `session/new`, `session/load`, `session/prompt`, `session/cancel`, `session/set_config_option`, `session/update`, and clean child shutdown on `EOF`); wired `kat0-nexus acp` and `kat0-nexus models list [--refresh]` CLI commands.
- Declarative, portable verification defined exclusively in `kat0-pipeline.toml` (`kat0-pipeline check --strict-portable` and `kat0-pipeline exec`, with no `.github/workflows/`).
- Security policy in `SECURITY.md` and initial architecture decision records in `docs/adr/` (`ADR-0001` and `ADR-0002`).
- SQLite schema v2 in `kat0-nexus-store` (`runtime_sessions`, `task_state`, `workspace_snapshots`, `payload_blobs`, `mcp_tool_grants`, `token_metrics`, `model_cache`), restrictive Unix permissions (`0700`/`0600`), and an `AsyncSqliteStore` facade backed by a dedicated thread and a bounded channel.
- Support in `kat0-nexus-core` for GUI credentials in `McpServerConfig` (`keyring_service`, `keyring_account`, `token_command`), configurable message and output size limits (`PayloadLimits`), and wire tracing with secrets redacted by `SecretRedactor` through `WireTracer`.
- Process group supervisor in `kat0-nexus-runtimes` with graceful shutdown (`SIGTERM → grace period → SIGKILL`) via `rustix::process` without `unsafe` code.
- Global `--trace-wire` flag in the `kat0-nexus` CLI, use of `AsyncSqliteStore` in CLI commands, and expanded diagnostics in `kat0-nexus doctor`.
- Initial setup of the modular Rust workspace (`kat0-nexus-core`, `kat0-nexus-context`, `kat0-nexus-store`, `kat0-nexus-mcp`, `kat0-nexus-runtimes`, `kat0-nexus`), `deny.toml` (`Apache-2.0` and a ban on `openssl`), and `kat0-pipeline.toml`.

### Changed
- Updated local verification and GitHub Actions to `kat0-pipeline` 0.24.0.
- Stage 6 test architecture reorganization, CI/CD completeness, and repository hygiene (P2):
  - Extracted embedded integration tests from `crates/store/src/lib.rs`, `crates/mcp/src/lib.rs`, and `crates/runtimes/src/lib.rs` into single-binary domain-organized `tests/integration/` suites (`store`: `migrations`, `fts5`, `concurrency`, `grants`; `mcp`: `broker`, `clients`, `credentials`; `runtimes`: `adapters`, `modes`, `timeouts`, `sandbox_worktree`) without widening internal visibility, moving `ManagedProcess` process-group unit tests beside `ManagedProcess` in `crates/runtimes/src/supervisor.rs`.
  - Split monolithic `crates/acp/tests/{acp_contract,acp_client_contract,stage6_resilience}.rs` into domain-focused `crates/acp/tests/contracts/{handoff,permissions,model_switch,lifecycle,terminal_elicitation,subagents_multiroot,resilience}.rs` backed by centralized `crates/acp/tests/support/{fake_acp_client,mock_runtime,wire}.rs` (eliminating all duplicated `send_json` / `read_json` / `read_until_response_id` helpers).
  - Added compiling doctests on core primitives (`CanonicalWorkspaceRoot`, `TokenBudget`, `SecretRedactor`, `PermissionRuleSet`) in `kat0-nexus-core` and narrowed `kat0-nexus-context` benchmark exports (`StrategyBenchmarkResult`, `RetrievalCaseResult`, and `EndToEndRetrievalStrategy` restricted to `pub(crate)` with `render_text()` on `ContextBenchmarkReport` / `RetrievalBenchmarkReport`).
  - Expanded `kat0-pipeline.toml` to run `--all-features` across `clippy`, `doc`, and `test` plus `cargo test --doc --workspace --locked`, exported `.github/workflows/kat0-pipeline.yml` via `kat0-pipeline export-ci --github --check-portable` with the Git SHA-256 `actions/checkout@v6.0.3` override, and documented the MSRV `1.89` + unpinned `stable` toolchain policy in `README.md`.
  - Removed tracked ephemeral `SHA256SUMS.txt` (`target/release/kat0-nexus`), updated the ACP Registry contract test to forbid tracked `target/release/` checksums, removed the broken reference to git-excluded `docs/kat0-nexus.md`, and documented explicit residual risks (`setsid()` process-group escape, theoretical PGID reuse window, best-effort `zeroize` scope, and subprocess environment sanitization boundaries) in `SECURITY.md`.
- Stage 5 internal refactoring of `acp`, `runtimes`, `store`, and `cli`, lock discipline, and non-blocking async I/O (P1-B):
  - Simplified `AsyncSqliteStore` (`crates/store/src/async_store.rs`, 1,087 → 437 LOC) by replacing the ~40-variant `StoreCommand` enum and `dispatch_command` match with a generic `StoreJob = Box<dyn FnOnce(&SqliteStore) + Send + 'static>` closure queue over the same bounded channel (`WORKER_QUEUE_CAPACITY = 256`).
  - Replaced `Vec` with `Arc<[PromptImage]>` and `Arc<[PromptResource]>` in `PromptInput` (`kat0-nexus-core::runtime`) to eliminate redundant attachment clones on native session reconstruction retries, and converted `ManagedProcess::spawn*` / `ChildJsonRpcClient::spawn_with_env` (`kat0-nexus-runtimes`) to async `tokio::time::sleep` `ETXTBSY` backoff (zero blocking `std::thread::sleep` on Tokio workers).
  - Decomposed `crates/runtimes/src/{antigravity,codex}.rs` into modern Rust Edition 2024 file-sibling submodules under `crates/runtimes/src/adapters/` (`common.rs`, `antigravity/{config,catalog,events,callbacks}.rs`, and `codex/{launch,catalog,events,approvals}.rs`), sharing binary probing, session error classification, and context-window extraction while eliminating monolithic functions and keeping every adapter file well below 500 LOC.
  - Made `TwoHopDebugLog` (`crates/acp/src/debug_log.rs`) non-blocking on Tokio threads via a bounded `tokio::sync::mpsc` channel feeding a dedicated background writer thread (`nexus-debug-log-writer`), switched to per-instance rotated trace filenames (`trace-<pid>-<instance>-0..4.jsonl`) with descriptor-based `file.set_permissions(0o600)` (zero TOCTOU) and bounded unified reading across `trace-*.jsonl`, and added a concurrent multi-instance rotation regression test; collapsed `SubagentManager`'s three `tokio::sync::Mutex` maps into a single synchronous `std::sync::Mutex<SubagentRegistry>`.
  - Decomposed `crates/acp/src/server.rs` (3,651 LOC) into modular submodules (`server/{state,session_handlers,prompt_content,turn}.rs` and `server/turn/{reserve,native,handoff,sink,persist}.rs`), unified late-initialized connection services (`mcp_manager`, `permission_manager`, `elicitation_broker`) under a single synchronously readable `Services` struct (eliminating async lock acquisitions across `.await`), made `canonicalize_cwd` and resource URI validation async (`tokio::fs`), and offloaded `resolve_linked_git_worktree` and blob/pending-event `count_tokens` calls to `tokio::task::spawn_blocking`.
  - Decomposed `crates/cli/src/main.rs` (1,548 → 120 LOC) into `crates/cli/src/paths.rs` and `crates/cli/src/commands/{doctor,acp,mcp,agents,models,session,context,workspace}.rs` with zero `mod.rs` files.
- Stage 4 workspace modularity, dependency inversion, typed error mapping, and public surface tightening (P1-A):
  - Introduced narrow Layer-0 async role traits (`CatalogCache`, `McpGrantStore`, `SessionRecallStore`, and blanket supertrait `McpBrokerStore`) in `kat0-nexus-core::traits`, implemented them for `AsyncSqliteStore` in `kat0-nexus-store`, and removed the concrete `kat0-nexus-store` library dependency from `kat0-nexus-runtimes` and `kat0-nexus-mcp` (reducing `kat0-nexus-store` afferent coupling `Ca` from 4 to 2 and eliminating all forbidden cross-crate dependency violations).
  - Extracted pure JSON-RPC 2.0 protocol types and framing helpers (`JsonRpcError`, `InboundFrame`, `ERR_*`, `parse_frame`, `build_*`) into Layer-0 `kat0-nexus-core::jsonrpc` so `kat0-nexus-acp` no longer depends on `kat0-nexus-runtimes::jsonrpc` for protocol framing.
  - Made `PromptCompressor: Send + Sync`, injected `Arc<dyn PromptCompressor>` once into `AcpServer` (configurable via `AcpServer::with_compressor`), and stopped instantiating `Llmlingua2Compressor::local_default()` per handoff.
  - Added typed error-cause preservation (`CoreError::StorageCause` / `CoreError::storage`) in `kat0-nexus-core::error` and centralized redacted ACP JSON-RPC error translation (`core_to_rpc` / `core_to_rpc_with_config` in `kat0-nexus-acp::errors`), replacing repetitive unredacted `ERR_INTERNAL` mappings across `server`, `commands`, `session_lifecycle`, and `subagents`.
  - Replaced magic strings with strong domain enums (`RuntimeSessionStatus::{Active, Lost}` and `ToolDiscoveryMode::{Progressive, Direct}`, removing the duplicate `McpDiscoveryMode`), consolidated all 10 duplicated `now_epoch_ms()` helpers into `kat0-nexus-core::time::now_epoch_ms`, tightened internal symbols from `pub` to `pub(crate)`/private (removing dead unused helpers in `kat0-nexus-context` and `kat0-nexus-mcp`), replaced every `#[allow(clippy::too_many_arguments)]` across the workspace with named parameter structs, and extracted named constants for preview/summary/token-estimation limits.
- Changed the project license from Apache-2.0 to GNU Affero General Public License version 3 only (`AGPL-3.0-only`).
- Updated default local configuration and SQLite database paths from `~/.config/nexus/nexus.toml` and `~/.local/share/nexus/nexus.db` to `~/.config/kat0-nexus/kat0-nexus.toml` and `~/.local/share/kat0-nexus/kat0-nexus.db` across the CLI, protected personal-credential path filters (`targets_personal_credentials`), tests, and documentation.

### Fixed
- Stage 3 critical reliability, SQLite multi-instance concurrency, context engine, and ACP/runtime lifecycle fixes (P0-C):
  - Hardened SQLite concurrency, migrations, and hot-path queries in `kat0-nexus-store`: wrapped `apply_migrations` in an atomic `BEGIN IMMEDIATE` transaction (`TransactionBehavior::Immediate`) that re-reads `schema_migrations` inside the write lock, refactored migrations v1–v8 into a single table with real `applied_at_ms` timestamps, added schema migration v8 rebuilding `session_events_fts` as an external-content FTS5 table (`content='session_events', content_rowid='event_id'`) with `AFTER INSERT`/`DELETE`/`UPDATE` sync triggers and `idx_permission_audit_workspace`, enabled `PRAGMA trusted_schema = OFF` and `PRAGMA temp_store = MEMORY`, enabled `rusqlite` statement caching (`prepare_cached`), bounded `list_events_after` with `LIMIT`, and restricted `0700` parent directory chmod strictly to newly created or `kat0-nexus` directories.
  - Fixed context engine reliability and performance in `kat0-nexus-context`: eliminated the `ReferenceProcessCompressor` pipe deadlock and unbounded memory growth by draining `stdout` (capped at `2 MiB`) and `stderr` (capped at `16 KiB`) concurrently alongside `stdin` writes while enforcing timeout and process-group cleanup; prevented `VerbatimShield` sentinel collisions when user text contains literal `__NEXUS_VERBATIM_0__` via collision-free nonced prefixes; replaced quadratic `Chunker512::chunk` re-tokenization with linear $O(N)$ token accumulation; and eliminated per-byte `format!()` allocations in `ModelArtifactSpec::compute_sha256_hex`.
  - Fixed ACP and runtime lifecycle/streaming bugs in `kat0-nexus-acp`, `kat0-nexus-runtimes`, and `kat0-nexus-mcp`: classified Codex notification-loop errors via `classify_codex_session_error`; added RAII guards for `active_turn_attribution` (clearing on early `?` returns) and `OutboundClientRpc::pending` (preventing leaks on `tokio::select!` cancellation); eliminated duplicate `elicitation/complete` notifications on `url` elicitation cancellation and duplicate `_meta.terminal_info` frames in `run_sandbox_command_with_live_terminal`; guaranteed delivery of `_meta.terminal_info` / `_meta.terminal_exit` lifecycle frames under backpressure; bounded `AgentTerminalStreamer::streams` and Antigravity's `terminals` cache to 64 entries with oldest eviction; recovered poisoned `std::sync::Mutex` locks via `PoisonError::into_inner` in `TurnActivityTracker` and `TwoHopDebugLog`; and replaced silent `let _ =` discards in critical revocation, grant, event-recording, and `cancel_turn` paths with redacted `tracing::warn!` logs (and error propagation on `cancel_turn` send failure).
- Fixed stale native session recovery (`CoreError::NativeSessionLost`, e.g., ACP `-32002 Session not found` after `session/load` across restarts or runtime auto-updates) during `session/set_config_option` and pre-turn `configure_session` in `kat0-nexus-acp`: lost handles are now marked `"lost"` in SQLite, evicted from memory, and transparently reconstructed with full prior context on a fresh native session instead of rejecting the model/reasoning switch or prompt (while genuine runtime rejections continue to fail closed).
- Fixed intra-runtime model and reasoning switching in `AntigravityAcpAdapter` (`kat0-nexus-runtimes`) and `AcpServer::handle_set_config_option` (`kat0-nexus-acp`): switching models within the same ACP runtime (such as Claude Opus → Gemini 4 Neon inside `agy acp`) now immediately pushes `session/set_config_option` (with explicit `session/set_model` fallback) instead of silently ignoring errors or reusing the previous model in `run_turn`, respects per-model dynamic `thought_level` clamping (e.g. `xhigh → high`), validates echoed `currentValue`, and fails closed without desynchronizing the editor selector if the runtime rejects the change.
- Fixed pre-checkpoint FTS5 historical context retrieval in `kat0-nexus-acp`: `build_handoff_if_needed` now searches confirmed pre-checkpoint events (`event_id <= min_confirmed`, excluding `Handoff` and `PermissionDecision`) so `[fts_hit #...]` results actually enter incremental handoffs, verified with a contract regression test.

### Security
- Stage 2 security hardening (P0-B) across MCP framing, per-session broker isolation, hardened Axum/Tower/rmcp HTTP transport, shared secret redaction, and ACP Registry integrity:
  - Hardened untrusted MCP data framing and metadata validation (`S-H3`, `S-M2`, `S-M3`, `S-M10`, `S-M11`, `L4`, `L6`, `L11`): validated MCP server and upstream tool names against `[A-Za-z0-9_.-]{1,128}` (`validate_mcp_identifier`), added per-invocation random `nonce` attributes and closing-tag neutralization (`</` → `&lt;/`) to `format_untrusted_mcp_output`, mapped unannotated upstream tools fail-closed to `(sensitive = true, external_resource = true)`, disabled HTTP redirects (`Policy::none()`) and proxies while pinning `localhost` resolution to loopback in `StreamableHttpMcpClient`, sanitized/redacted/framed `nexus_search_tools` and `nexus_describe_tool` metadata, persisted and evaluated `mcp_tool_grants` under qualified `<server>/<upstream>` keys, added explicit `…[truncated N bytes]` approval preview markers, and re-checked revocation immediately before recording tool exchanges.
  - Implemented strict per-session HTTP broker isolation (`S-H7`) and explicit HTTP/Tower hardening (`L7`): `LocalHttpBroker` issues isolated per-session Bearer tokens bound permanently to `(session_id, workspace_root)` via Axum request extensions (`RequestContext` HTTP `Parts`), revokes tokens on `session/close` and hot workspace revocation, refuses `require_session_auth = false` in `NexusConfig::validate()` and `LocalHttpBroker::start()`, enforces `StreamableHttpServerConfig::{with_max_request_body_bytes, with_allowed_hosts, enforce_origin_validation}`, and layers Tower `ConcurrencyLimitLayer`, `TimeoutLayer`, `HandleErrorLayer`, and `DefaultBodyLimit`.
  - Unified secret redaction and memory hygiene (`S-M9`, `S-M15`, `L1`, `L2`, `L3`, `L10`): fixed `SecretRedactor::redact` to merge overlapping match intervals in a single pass and register JSON-escaped secret variants; introduced live-updating `SharedRedactor` shared across `WireTracer`, `TwoHopDebugLog`, `AcpServer`, `LocalMcpManager`, `McpBrokerService`, `AcpMcpEventRecorder`, `ElicitationBroker`, `ClientFsBridge`, and `WorkspacePermissionManager` so `token_file`/`keyring`/`token_command` credentials and ephemeral broker tokens are redacted everywhere immediately; added workspace `zeroize` (`Zeroizing`) for intermediate credential buffers; hardened `token_file` reading with single-open `O_NOFOLLOW`/`O_NONBLOCK` + owner UID verification; hardened `elicitation/create` to reject non-primitive `form` properties, expand the secret-field denylist, and redact `requestedSchema` and URL query/fragment parameters.
  - Enforced ACP Registry archive integrity (`S-M14`): removed the mismatched raw `target/release/kat0-nexus` SHA-256 from `.tar.gz` archive entries in `registry/kat0-nexus/agent.json` and `registry/registry.json` and enforced full manifest coherence plus archive-only SHA-256 contract verification in tests.
- Stage 1 security hardening (P0-A) across subprocesses, command classification, filesystem confinement, Git snapshots, and permission hierarchy:
  - Enforced subprocess environment isolation (`S-H1`): added pure Layer-0 `is_allowed_subprocess_env_key` / `filter_allowlisted_env` in `kat0-nexus-core::permissions` and `ChildEnvPolicy` in `kat0-nexus-runtimes::supervisor`; stripped configured MCP `token_env` secrets and `KAT0_NEXUS_MCP_SESSION_TOKEN*` from runtime adapters, probes, `WorkspaceSandbox::run_command_streaming`, `run_git`, `StdioMcpClient`, `run_token_command`, and `ReferenceProcessCompressor` (with Unix `process_group(0)` cleanup on timeout); stopped passing Codex MCP env values via `-c mcp_servers.*.env.*` CLI arguments in favor of `env_vars` + `extra_env` (`S-M8`).
  - Unified shell metacharacter detection (`has_shell_metacharacters`, `is_shell_program`) in Layer-0 and evaluated raw command strings before whitespace splitting in Codex and Antigravity adapters (`S-H2`); rejected explicit binary paths (`./cargo`, `/tmp/evil/cargo`), outside-workspace `flag=value` / short-flag attachments, and dangerous `git` / `cargo` config-override flags from auto-allow (`S-M4`).
  - Enforced strict declarative rule safety: `allow` rules never override a base `Deny` (`S-M1`); `deny`/`confirm` rules match empty `arg_patterns` fail-closed, match reordered flags anywhere, and strip transparent command wrappers (`env`, `nice`, `timeout`, `xargs`, `nohup`, `stdbuf`, `ionice`, `command`) (`S-M5`).
  - Hardened Git workspace snapshots and symlink/FIFO confinement: skipped `git` execution completely on untrusted workspaces and passed hardened `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.sshCommand=false -c diff.external= --no-optional-locks --no-ext-diff --no-textconv` flags on trusted repos (`S-H4`); blocked internal symlinks to `.git` or credential paths in `WorkspaceSandbox` and `WorkspacePermissionManager` (`S-H5`); replaced `Path::exists()` in `ClientFsBridge` with component-wise `symlink_metadata` resolution blocking dangling symlinks (`S-H6`); rejected FIFOs, sockets, and device nodes before and after open in `WorkspaceSandbox`.
  - Hardened runtime mediation, subagents, Unicode controls, and config bounds: Antigravity ACP permission bridge selects only `AllowOnce` (`S-M6`); Codex approval handler validates `params.cwd` against the workspace root (`S-M7`); persisted `TrustScope::Denied` always overrides in-memory session trust (`S-M12`); subagent authorization walks the full ancestor chain fail-closed (`S-M13`); hard-denied C0/C1/ESC/`U+2028`/`U+2029` control characters and escaped escalation prompt titles (`L3`, `L8`); enforced upper bounds on `max_parallel_agents` / `PayloadLimits`, MCP server names, `token_file` / `token_command` paths, and non-group/world-writable config file permissions when `token_command` is configured (`L9`).
