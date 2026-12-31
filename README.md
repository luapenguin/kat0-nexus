# kat0-nexus

> **Multiple agents. One session. Shared tools. Fewer tokens.**

A session-centric, multi-provider agent orchestrator written in **Rust** (Edition 2024) for **Zed Editor** and any **ACP (Agent Client Protocol)**-compatible client.

> **Status:** `v0.7.1` release — all four pillars are implemented, verified with `kat0-pipeline` and security/resilience contract tests, and packaged as a single native Rust binary with no Node.js, Python, or Go runtime dependencies in the core. Includes session permission modes and scoped session grants, Antigravity context usage forwarding, capability-gated Fast Mode and Context Window controls, disk-verified `<active_files>` handoff maps, and opt-in cross-session `<workspace_hints>` local workspace memory.

## What problem does it solve?

`kat0-nexus` lets different AI agents continue working within the **same logical session** without having to repeat context when switching agents. It preserves conversation history, decisions, task state, tool results, and Git workspace changes. Supported runtimes are **Codex** (`codex app-server`), **Antigravity** (`agy acp --process-per-session`), and **Claude Code** (`claude -p`). **OpenCode** (`opencode acp`) is planned.

`kat0-nexus` invokes the installed official binaries directly. It does **not** replace Zed or external runtimes, merge binaries, intercept private inference traffic, modify global agent/editor configuration files (`~/.codex/config.toml`, `~/.gemini/config/mcp_config.json`, `~/.claude.json`, `~/.claude/settings.json`, or Zed's `context_servers`), or extract OAuth tokens from personal subscriptions.

## The four pillars

| Pillar | Responsibility |
|---|---|
| **Shared Session Engine** | Maintains a shared logical session in SQLite WAL + FTS5 (`schema v14` in the unreleased build, external-content `porter unicode61`), *append-only* history with per-turn `(runtime_id, model_id)` attribution, session titles and native ACP thread lifecycle (`session/list`, `session/resume`, `session/set_title`, `session/close`, `session/fork`), bounded parent-child subagent tracking (`subagent_update` + `ToolCallContent::Session`), stable `messageId` streaming, conservative per-runtime checkpoints, Git drift snapshots, `payload_blobs` spilling, and delimited incremental handoffs mapped to each agent's native sessions. |
| **Centralized Local MCP Manager** | Manages zero, one, or many strictly local MCP servers — either **individual local servers** (STDIO or loopback Streamable HTTP) or a **local centralized MCP broker** (such as a local MCPHub instance) — without making MCPHub mandatory, keeping credentials isolated inside `kat0-nexus`, enforcing progressive/direct discovery, and injecting ephemeral endpoints per runtime. |
| **Context Optimization Engine** | Reduces handoff size through mechanical compaction, including incremental checkpoints, `blake3` deduplication, selective SQLite FTS5 retrieval, `payload_ref` spilling, and progressive MCP discovery. These reductions apply with the default `"noop"` compression backend. The opt-in `"lexical"` backend uses deterministic local heuristics to compress narrative with no model inference, with verbatim span shielding and automatic fallback. `token_metrics` reports local estimates separately from runtime-reported usage. |
| **Workspace Permission Manager** | Authorizes each project directory explicitly (including multi-root `additionalDirectories`: one primary `cwd` root plus up to 8 additional roots, with zero implicit inheritance from `cwd` and selective per-root revocation), enforces `child_policy ⊆ parent_policy` for subagents, evaluates immutable declarative `[permissions.rules]` (`deny > confirm > allow` on tokenized `argv`, workspace-relative globs, and `mcp:<server>:<tool>`), uses descriptor-based `cap-std` confinement for host filesystem operations and mediates approvals bidirectionally for Codex, Antigravity, and Claude Code, blocks `sudo`, `AF_UNIX` Unix domain sockets, symlink escapes, `..` traversal, and personal credentials by default, and always computes effective permissions as the intersection `kat0-nexus ∩ runtime ∩ OS ∩ MCP`. |

## Target runtimes and protocols

- **Frontend:** ACP v1 STDIO server for Zed and compatible clients (`kat0-nexus acp`).
- **Native runtimes:**
  - OpenAI Codex CLI (`codex app-server`)
  - Google Antigravity CLI (`agy acp --process-per-session`)
  - Claude Code 2.1.353+ (`claude -p` over stream-JSON, with text and image turns, host-mediated tools, and scoped local MCP)
  - OpenCode (`opencode acp`, planned)
- **Local MCP support (optional):** Individual local STDIO / loopback (`127.0.0.1`) Streamable HTTP MCP servers or a local centralized MCP broker.

## Upgrading to v0.7.0

This release keeps SQLite schema `v14` and configuration schema versions `1`
and `2`, with no database migration. It changes how ACP dispatches requests:

- Requests are queued per session. A full queue returns JSON-RPC error
  `-32000` for that session only, and other sessions keep running.
- Requests stay ordered within a session, but requests for different sessions
  and session creation are no longer ordered relative to each other.
- Each ACP connection allows at most 512 open logical sessions, including
  subagents. Opening another one returns `-32000`.
- `session/cancel` and hot workspace revocation also cancel the prompts already
  queued for the session.

## Upgrading to v0.6.0

**Back up your database before upgrading.** Stop all instances and save a
consistent SQLite backup. Opening the database applies the v14 migration for
cross-process permission revocation. Older versions cannot open the migrated
database; restore the backup to downgrade.

## Upgrading to v0.5.1

This patch release keeps SQLite schema `v13` and configuration schema versions
`1` and `2` with no database migration. Interactive `session/request_permission`
dialogs no longer expire after `120 s` / `108 s`: they pause turn clocks
(`idle`, `max_total`, and Codex `turn/start`) under a shared per-attempt
defensive cap (`8 h`), cancel abandoned requests via `$/cancel_request`, reuse
open announced tool cards where safe, and recognize structured Antigravity MCP
requests with runtime/server/tool-scoped session grants and `mcp:<server>/<tool>`
audit labels.

## Upgrading to v0.5.0

**Back up your database manually before upgrading.** Stop all instances and
save a consistent SQLite backup. Opening the database applies the irreversible
v12 to v13 migration even when workspace memory remains disabled. Restore the
backup to downgrade. Configuration schema versions 1 and 2 remain supported and
accept the optional `[context.workspace_memory]` table below:

```toml
[context.workspace_memory]
enabled = false
max_hints = 6          # 1–16
half_life_days = 14    # 1–180
max_tracked_files = 500 # 32–2000 per primary root
```

When enabled in trusted workspaces, completed turns record relative file
activity and co-access weights per canonical primary root. Cold handoffs without
a checkpoint can include up to 160 estimated tokens of disk-verified paths in
`<workspace_hints>` without duplicating `<active_files>`. Edits carry more
weight than reads; older activity and Git HEAD changes reduce relevance.

## Upgrading to v0.4.0

**Back up your database manually before upgrading.** Stop all instances and
save a consistent SQLite backup. Opening the database applies the irreversible
v11 to v12 migration. To downgrade, restore the backup. Configuration schema
versions 1 and 2 remain supported.

When runtimes switch in a trusted workspace, `<active_files>` can carry up to
20 verified primary-root file pointers even with a clean Git diff. The section
uses at most 10% of the handoff budget or 320 tokens, whichever is smaller.
It omits ambiguous paths, symlinks and missing exploratory files. Earlier
sessions gain file activity as tools report new locations.

## Upgrading to v0.3.0

This release keeps SQLite schema `v11` and configuration schema versions `1` and `2`
with no database migration. Existing `model_cache` entries from earlier releases
refresh automatically on startup to populate model capability metadata.

## Upgrading to v0.2.1

The patch works with SQLite schema v11 and configuration schema versions 1 and 2.
Reopening a session replays persisted pasted images within a per-load budget. Images
that cannot be restored appear as their attachment markers.

Mediated terminal commands use the lower of the idle and total turn timeouts.
Local MCP tool calls share an approval, queueing, and execution budget derived
from the idle timeout. Claude Code's internal Bash tool keeps its runtime-managed timeout.

## Upgrading to v0.2.0

Back up your SQLite database before upgrading. Close all sessions and stop
`kat0-nexus` before copying the database and its WAL sidecar if present. Opening
the database in v0.2.0 applies pending migrations through schema v11, including
the v10 session index and the v11 prompt cache counters. Versions in the v0.1.x
line cannot open a database upgraded to v11. Restore the pre-upgrade backup to
return to v0.1.x.

## Quick start

### Build the native release binary

```bash
cargo build --release --locked
```

The single native binary is produced at `target/release/kat0-nexus`. The binary supports Linux and macOS on x86-64 and ARM64. Prebuilt archives for those platforms are distributed through [GitHub Releases](https://github.com/luapenguin/kat0-nexus/releases). Before extracting a downloaded archive, compare its SHA-256 digest with the corresponding entry in the release’s `SHA256SUMS.txt`.

**Toolchain & MSRV policy:** `Cargo.toml` declares `rust-version = "1.89"` as the minimum supported Rust version (MSRV) floor. The repository intentionally tracks current `stable` Rust without pinning an exact compiler version in `rust-toolchain.toml` so local developer environments and CI runners remain portable.

### Essential CLI commands

```bash
# Validate configuration, SQLite WAL/FTS5 store, local MCP settings, and native runtimes
kat0-nexus doctor

# Start the ACP v1 STDIO server (configured as an External Agent in Zed)
# Pass --debug-log to opt into 0600 rotating two-hop JSONL traffic traces
kat0-nexus acp [--debug-log]

# Inspect configured runtimes and dynamically discovered models
kat0-nexus agents status
kat0-nexus models list [--refresh]

# Inspect logical sessions, checkpoints, workspace drift, token metrics, and two-hop traces
kat0-nexus session list
kat0-nexus session show <session_id>
kat0-nexus session trace <session_id>

# Manage local MCP servers and workspace-scoped MCP tool grants
kat0-nexus mcp list
kat0-nexus mcp grants --workspace /path/to/repo
kat0-nexus mcp revoke --workspace /path/to/repo --all

# Manage explicit workspace trust and inspect isolated permission audit logs
kat0-nexus workspace list
kat0-nexus workspace trust /path/to/repo
kat0-nexus workspace revoke /path/to/repo
kat0-nexus workspace audit --workspace /path/to/repo

# Run the reproducible multilingual Context Optimization and Retrieval benchmarks
kat0-nexus context bench --iterations 10
kat0-nexus context bench-retrieval
```

`kat0-nexus workspace revoke` and `kat0-nexus mcp revoke` also reach editor windows that are already open (unreleased, see [ADR-0016](docs/adr/0016-revocacion-entre-procesos.md)). After `workspace revoke`, an open session drops session trust for the revoked root and its descendant roots and cancels its pending permission dialogs there within about 250 ms. After `mcp revoke`, open sessions drop their session MCP approvals and ask again. Operations allowed by policy without a trust lookup can still run for up to 1 s. Turns and native runtime sessions already running in another process continue. A workspace revocation is recorded even when the workspace had no stored trust, and the CLI then prints `Workspace revocation recorded (no previous trust)`.

Configuration is loaded from `~/.config/kat0-nexus/kat0-nexus.toml` (`schema_version = 2` with full backward-compatible reading of `schema_version = 1`, validated with `#[serde(deny_unknown_fields)]`; see [ADR-0006](docs/adr/0006-esquema-final-nexus-toml-v010.md) and [ADR-0007](docs/adr/0007-declarative-permission-rules-and-config-v2.md)). Existing explicit `[agents]` tables can add Claude Code with `[agents.claude]`, `type = "claude-code"`, and `command = "claude"`. Sign in with `claude auth login`. Optional declarative rules live under `[[permissions.rules.deny]]`, `[[permissions.rules.confirm]]`, and `[[permissions.rules.allow]]` with strict `deny > confirm > allow` precedence. Local persistence is stored in `~/.local/share/kat0-nexus/kat0-nexus.db` with owner-only Unix permissions (`0700` / `0600`).

ACP `session/load`, `session/resume`, and `session/fork` require the session's original canonical workspace. A fork without `cwd` uses that workspace. The `read-only` permission profile blocks mediated writes and commands or MCP tools that can modify state. Diskless sessions are unsupported, so `session.persist_history` must be `true`. The credential path filter permits the template names `.env.example`, `.env.sample`, and `.env.template`, and the same suffixes on credential JSON files.

An opt-in Cargo feature `--features acp-unstable-v2` (disabled by default) compiles unstable ACP v2 protocol negotiation (`protocolVersion: 2`), `cursor_update` anchors, and `cursorId`-targeted `session/fork`; the default binary negotiates stable ACP v1 exclusively.

### Verifying the active runtime, model, and native mode

Rather than asking the LLM to self-report its identity, `kat0-nexus` verifies model and mode selection at the protocol boundary:

- **In Zed:** `kat0-nexus` exposes native `Model`, `Reasoning`, and `Mode` (`category: "mode"`, via `session/set_config_option` and `session/set_mode`) selectors strictly reflecting what each active runtime advertises (omitting unsupported options without synthesizing fake ones, while keeping `WorkspacePermissionManager` permissions strictly enforced as `kat0-nexus ∩ runtime ∩ OS ∩ MCP`), plus session composer toggles `nexus_compression` (local heuristic compression of eligible narrative when `context.compression.backend = "lexical"`; mechanical compaction also applies with `"noop"`) and `nexus_fresh_handoff` (one-shot full handoff reconstruction) using native ACP booleans when negotiated (degrading to `select` `on`/`off` on older clients). When starting a session or switching `(runtime, model, reasoning, mode)`, `kat0-nexus` emits a concise, runtime-confirmed thought banner (`[kat0-nexus] active: <runtime> · <model> (confirmed by runtime, ...)` or `[kat0-nexus] handoff: ...`), controlled by `session.announce_active_model` (default `true`) and never written into `session_events`. The same option controls a short label (`**<Agent> · <Model>**`) at the start of each reply, live and when a session is reopened, which is likewise never stored or sent to a runtime.
- **Recommended Zed `settings.json` snippet (`default_config_options`):**

```json
{
  "agent_servers": {
    "kat0-nexus": {
      "command": "/path/to/kat0-nexus",
      "args": ["acp"],
      "default_config_options": {
        "model": "codex:gpt-5.3-codex",
        "mode": "default",
        "nexus_compression": true
      }
    }
  }
}
```

- **In the CLI:** `kat0-nexus session show <session_id>` displays `@ <runtime>/<model>` for every persisted event and token-metric row (falling back to `@ <runtime>` on legacy pre-v5 rows).
- **Local slash commands (`/nexus-*`, 0 LLM tokens):** `kat0-nexus` advertises `/nexus-status`, `/nexus-recall <query>`, `/nexus-handoff [fresh]`, `/nexus-mcp`, and `/nexus-trust` via ACP `available_commands_update`. These commands execute strictly locally without invoking any LLM, without mutating `session_events`, and without colliding with native runtime slash commands (such as `/plan` or `/compact`).
- **Native ACP thread lifecycle, multi-root workspaces, subagents, inline diffs, and opt-in editor buffer `fs/*`:** `kat0-nexus` advertises `sessionCapabilities.{list, resume, title, close, fork, additionalDirectories}` with strict workspace-root isolation and opaque cursor pagination (`session/list`), automatic redacted titling + live `session/set_title` updates (`session_info_update`), replay-free `session/resume`, in-memory session cleanup on `session/close` without deleting persisted history, atomic `session/fork` cloning events and `task_state` (sharing `payload_blobs` without cloning `runtime_sessions` or `checkpoints` so forked branches reconstruct clean conservative handoffs across runtimes), multi-root `additionalDirectories` (one primary `cwd` root plus up to 8 additional roots, zero implicit inheritance from `cwd`, selective hot revocation), bounded subagents (`subagent_update` + `ToolCallContent::Session` when `clientCapabilities.subagents` and `orchestrator.max_parallel_agents > 1`, enforcing `child_policy ⊆ parent_policy` and cascading cancel/close), stable `messageId` streaming on `agent_message_chunk`, inline `ToolCallContent::Diff` + clickable `ToolCallLocation` updates (validated against the workspace root, secret-redacted, and bounded by `limits.max_tool_output_bytes`), and an opt-in `permissions.fs_backend = "client"` setting (default `"sandbox"`) that delegates authorized workspace reads/writes to the editor's live buffers and Action Log while preserving policy approval and `.git` metadata write protection.
- **On the wire & two-hop debugging:** launch with `kat0-nexus --trace-wire acp` for live stderr wire traces, or opt in to `kat0-nexus acp --debug-log` to capture secret-redacted, blob-stripped two-hop traffic (`Client ↔ kat0-nexus ↔ codex/agy/claude` plus child `stderr`, correlated by `session_id` and W3C `traceparent`) in `0600` rotating JSONL files inspectable via `kat0-nexus session trace <session_id>`.
- **ACP Agent Registry distribution:** verifiable native binary registry manifests live under `registry/` ([registry/kat0-nexus/agent.json](registry/kat0-nexus/agent.json), [registry/kat0-nexus/icon.svg](registry/kat0-nexus/icon.svg), and [registry/registry.json](registry/registry.json)), using `distribution.binary` only (zero Node.js or Python); `agent.json` lists archive URLs. GitHub Releases publishes the archive SHA-256 digests separately in `SHA256SUMS.txt`. Note that the ACP Registry distributes `kat0-nexus` itself — external official CLIs (`codex`, `agy`, `claude`) must still be installed and authenticated separately (`kat0-nexus doctor` diagnoses missing prerequisites).

## Verification

The [v0.2.0 audit report](docs/auditoria-v0.2.0.md) records the benchmark comparison and release checks.

`kat0-pipeline.toml` defines the quality and security checks for local runs and GitHub Actions. Run the checks locally with history enabled.

```bash
kat0-pipeline check --strict-portable kat0-pipeline.toml
kat0-pipeline exec --history-db .kat0/history.db kat0-pipeline.toml
```

The generated workflow at `.github/workflows/kat0-pipeline.yml` runs the same checks on Linux for pull requests targeting `main` (`opened`, `synchronize`, `reopened`, `ready_for_review`) with `cancel-in-progress` concurrency and manual runs (`workflow_dispatch`). It uploads HTML, JSON, and JUnit reports. Because this repository uses Git SHA-256, `kat0-pipeline.toml` and `release.toml` pin [checkout v6.0.3](https://github.com/actions/checkout/releases/tag/v6.0.3) via `[ci.github.action_pins]`. Regenerate and verify both workflows with `kat0-pipeline`:

```bash
kat0-pipeline export-ci --github --check-portable --version 0.24.1 \
  --sha256 31a688ee4ef94252c35c60d340c0621f0cdb06873c73dc40a469b0d45e1423a8 --force
kat0-pipeline export-ci --github --check-portable --version 0.24.1 \
  --sha256 31a688ee4ef94252c35c60d340c0621f0cdb06873c73dc40a469b0d45e1423a8 --check

kat0-pipeline export-release --github --force
kat0-pipeline export-release --github --check
```

The [release workflow](.github/workflows/release.yml) (exported from `release.toml` and `workflows/`) publishes when a pushed tag matches the workspace version in `Cargo.toml` (for example, `v0.7.1`). Before pushing the tag, run the workflow manually on the intended release ref. It verifies and packages that ref without publishing and uploads `release-bundle`, containing all four archives, `SHA256SUMS.txt`, and `release-notes.md`. After that run passes, review the bundle and obtain explicit approval before creating and pushing the matching tag from the same commit. Keep `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md` (under a version heading such as `## [0.7.1] - YYYY-MM-DD`), `registry/kat0-nexus/agent.json`, `registry/registry.json`, and the tag in sync. The workflow runs verification before building locked binaries for Linux and macOS (x86-64 and ARM64). Every archive includes the binary, `LICENSE`, and `README.md`. Download the archives and `SHA256SUMS.txt` from the same release and run `sha256sum -c SHA256SUMS.txt --ignore-missing` to verify the archives you downloaded.

Tests against real runtimes require installed and authenticated `codex`, `agy`, or `claude` binaries, may consume account quota, and are marked `#[ignore]`. See [real-runtime validation](docs/real-runtime-validation.md) (in Spanish) for the commands and safety precautions.

## Security & Architecture

- Security invariants and vulnerability disclosure policy: [SECURITY.md](SECURITY.md)
- Architecture Decision Records: [docs/adr/README.md](docs/adr/README.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)

## License

Distributed under the **GNU Affero General Public License, version 3 only** (`AGPL-3.0-only`). See [LICENSE](LICENSE) for details.
