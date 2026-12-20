# Security Policy — `kat0-nexus`

## Scope and status

`kat0-nexus` (`v0.1.3`) enforces strict security invariants across its modular Rust workspace (`kat0-nexus-core`, `kat0-nexus-context`, `kat0-nexus-store`, `kat0-nexus-mcp`, `kat0-nexus-runtimes`, `kat0-nexus-acp`, and the `kat0-nexus` CLI). This document defines those non-negotiable invariants and explains how to report vulnerabilities responsibly.

## Non-negotiable security invariants

1. **Memory safety and explicit error handling:**
   - `#![forbid(unsafe_code)]` is enforced across the entire workspace.
   - No `unwrap()`, `expect()`, `panic!()`, `dbg!()`, `todo!()`, or `unimplemented!()` in production code paths (enforced by workspace Clippy lints and AST audits).
2. **Native authentication integrity:**
   - `kat0-nexus` invokes the installed official binaries directly (`codex`, `agy`, and future ACP runtimes).
   - It **never** extracts OAuth tokens, proxies private inference traffic, or merges official binaries.
3. **Strictly local MCP management and credential isolation:**
   - MCP servers and MCPHub are optional (`mcp.servers = {}` by default). When configured, every server must use a strictly local transport (`stdio` or loopback `http://127.0.0.1` / `http://[::1]` without embedded `userinfo`; `localhost` resolution is pinned to loopback, HTTP redirects are disabled with `Policy::none()`, and proxy overrides are disabled). Remote MCP URLs are rejected during configuration validation and runtime startup.
   - Upstream MCP credentials are resolved strictly inside `kat0-nexus` via `BrokerCredentialResolver` (`token_env`, owner-only `0600` non-symlink `O_NOFOLLOW` `token_file` owned by the current effective UID, OS `keyring`, or shell-free `token_command`), held in `zeroize::Zeroizing` intermediate buffers, wrapped in `secrecy::SecretString`, and registered immediately into a live `SharedRedactor` shared by `WireTracer`, `TwoHopDebugLog`, `AcpServer`, and the local MCP broker.
   - Upstream credentials and ephemeral broker Bearer tokens are **never** exposed in child process environment variables, CLI arguments (`argv`), prompts, history, logs, `--trace-wire` traces, `--debug-log` JSONL files, or compressed context. Subprocess launchers explicitly strip configured `token_env` variables and `KAT0_NEXUS_MCP_SESSION_TOKEN*`, and auxiliary commands (`WorkspaceSandbox`, `git`, `StdioMcpClient`, `token_command`, and `llmlingua-reference`) run under an explicit environment allowlist.
   - Local HTTP brokers bind exclusively to ephemeral loopback addresses (`127.0.0.1:0`) with mandatory constant-time per-session Bearer authentication (`require_session_auth = false` is rejected), per-session `(session_id, workspace_root)` isolation, `Host`/`Origin` validation, and bounded body/concurrency/timeout middleware (or isolated per-session STDIO bridges). Unannotated upstream MCP tools fail closed as sensitive and external-resource, grants are scoped by qualified `<server>/<upstream>` keys, and all MCP outputs/metadata are sanitized and framed with per-invocation nonces and neutralized closing tags.
   - `kat0-nexus` **never** modifies `~/.codex/config.toml`, `~/.gemini/config/mcp_config.json`, or Zed's `context_servers` settings (read-only duplicate detection only).
4. **Workspace authorization, `cap-std` confinement, and defense in depth:**
   - The `cwd` received over ACP provides context only. It **never** grants trust or acts as a sandbox.
   - Filesystem mediation uses descriptor-based `cap-std` confinement inside `CanonicalWorkspaceRoot`, blocking `..` traversal, sibling-prefix bypasses, symlink escapes (including internal `.git` symlinks and dangling symlinks under `fs_backend = "client"`), and special filesystem nodes (Unix sockets, FIFOs, and device files).
   - Effective permissions are always the intersection `kat0-nexus ∩ runtime ∩ OS ∩ MCP`. A declarative `allow` rule can authorize an operation whose policy default is `Ask`, subject to hard denials, workspace trust, and the other permission layers. Persisted `TrustScope::Denied` always overrides active in-memory session trust.
   - `sudo`, personal credential paths (`~/.ssh`, `~/.codex`, `~/.gemini`, `~/.aws`, `.env`, etc.), arbitrary `AF_UNIX` Unix domain socket access (CLI socket flags such as `curl --unix-socket`, `nc -U`, `socat UNIX-*`, and Unix socket filesystem nodes inside `WorkspaceSandbox`), Trojan Source bidirectional/invisible/C0/C1/line-separator Unicode controls, and writes to protected `.git` metadata (`.git/hooks`, `.git/config`, `.git/refs`, and linked worktree `.git` pointer files) are denied by default. Untrusted workspaces never execute `git` for drift snapshots, and trusted repositories run `git` with `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `core.sshCommand=false`, and `--no-ext-diff --no-textconv`.
   - Credential protection includes `.credentials.json`, `.claude.json`, their backups, and resolved configuration roots from `CODEX_HOME` and `CLAUDE_CONFIG_DIR`. A configuration root that is the filesystem root, home, or project applies file-level protection to known credentials. Project files such as `.claude/CLAUDE.md` remain readable under the usual workspace policy.
   - Mediated writes to `.claude/settings*.json`, `.claude/hooks/`, `.claude/commands/`, `.claude/agents/`, and `.mcp.json` require confirmation by default. An explicit file allow rule can authorize these writes, subject to hard blocks, the read-only profile, and rule precedence.
   - Declarative `[permissions.rules]` (`schema_version = 2`, backward-compatible with `schema_version = 1`; see `ADR-0007`) evaluates typed actions (`exec` on tokenized `argv` — never raw shell regexes — `fs_read` / `fs_write` on normalized workspace-relative globs, and `mcp_tool` on `mcp:<server>:<tool>`) with strict **`deny > confirm > allow`** precedence. `allow` rules refuse shell wrappers, shell metacharacters, and `..` traversal, rules remain immutable in memory after config load (cannot be modified by agent outputs, MCP results, or compressed context), and matched rule IDs are recorded in `permission_audit`.
   - Linked Git worktrees (`<cwd>/.git` regular file pointing to `.../.git/worktrees/<name>`) resolve only their validated `gitdir` strictly **read-only** for drift snapshots and never inherit parent-repository working-tree access.
   - Agent-owned live terminal streaming (`_meta.terminal_info`, `_meta.terminal_output`, `_meta.terminal_exit`) keeps execution strictly inside `WorkspaceSandbox` (never delegating execution to client `terminal/create`), masks split tokens across chunk boundaries via `StreamingRedactor` (also applied to streamed assistant and thought text), and caps streamed output with `limits.max_terminal_stream_bytes` over bounded channels.
   - ACP `elicitation/create` (`form` / `url`) enforces strict schema size and property limits (`<= 16 KiB`, `<= 32` properties), forbids requesting secrets/passwords/OAuth tokens via `form` mode, restricts `url` mode to `https://` or strictly loopback `http://`, and aborts immediately on `session/cancel`.
   - Multi-root workspaces (`WorkspaceRootSet`: 1 primary `cwd` + up to `MAX_ADDITIONAL_ROOTS = 8` canonical `additionalDirectories`; see `ADR-0008`) enforce **zero implicit inheritance** from `cwd`: each additional root requires explicit independent authorization, and hot revocation of one root revokes only that root while keeping other authorized roots operational.
   - Subagent sessions (`subagent_update` + `ToolCallContent::Session`) require both `clientCapabilities.subagents` and `orchestrator.max_parallel_agents > 1`, bound concurrency via a `tokio::sync::Semaphore`, enforce `child_roots ⊆ parent_roots` and `child_policy ⊆ parent_policy` (a subagent can never escalate permissions beyond its parent), and cascade cancellation and cleanup on parent `session/cancel` or `session/close`.
   - Opt-in two-hop debug logging (`kat0-nexus acp --debug-log`, disabled by default) writes strictly bounded rotating JSONL files in `~/.local/share/kat0-nexus/traces/` with owner-only Unix permissions (`0700` dir / `0600` files), redacts secrets and inbound MCP credentials at source, and strips raw base64/image/binary/oversized payloads to BLAKE3 hash + byte-length markers.
   - Policy tables (`workspace_policies`, `mcp_tool_grants`) and the audit table (`permission_audit`) are stored separately from session event tables delivered to language models. Prompt injection cannot modify them.
   - Hot workspace revocation (`_nexus/workspace/revoke`, plus deprecated `nexus/workspace/revoke` alias) immediately clears persisted trust, aborts pending elicitations, and cancels active turns running in that workspace.
   - On Unix, the local data directory (`~/.local/share/kat0-nexus/`) and SQLite database (`kat0-nexus.db`) are protected by restrictive owner-only permissions (`0700` and `0600`, respectively).
5. **Local context optimization and verbatim protection:**
   - Prompt compression runs strictly locally (`context.compression.execution = "local"` is enforced); remote generative compression APIs are forbidden.
   - Critical directives, task state, Git diffs, fenced code blocks, compiler errors, and exact CLI commands are never subjected to lossy compression (`VerbatimShield` verifies 100% span restoration and falls back automatically to `uncompressed` on any mismatch or error).
   - Original append-only history is stored intact separately from compressed handoff views.
6. **Boundary validation and zero-orphan subprocess isolation:**
   - `~/.config/kat0-nexus/kat0-nexus.toml` (`schema_version = 1` or `2`) is validated with `#[serde(deny_unknown_fields)]`, bounded `max_handoff_tokens` (`1..=128_000`), bounded payload quotas (`PayloadLimits`), and explicit permission profiles (`workspace-write` | `read-only`).
   - Unstable ACP v2 protocol features are isolated behind the opt-in `--features acp-unstable-v2` Cargo feature (disabled by default), enabling only `unstable_protocol_v2`, `unstable_session_cursors`, and `unstable_session_fork` — never `unstable_llm_providers` or `unstable_quota`.
   - Subprocesses are launched with `tokio::process::Command` (or `std::process::Command` in the optional `llmlingua-reference` feature) using separated arguments (no shell interpolation). On Unix, child runtimes run in isolated process groups (`process_group(0)`) and shut down cleanly via `rustix::process` (`SIGTERM` → grace period → `SIGKILL`) on `EOF` or termination, leaving zero orphan processes.

## Explicit limits and residual risks

- `kat0-nexus` relies on the operating system sandbox and the runtime's native restrictions for operations the runtime performs independently. Confirmation for agent control files applies to writes mediated by `kat0-nexus`.
- Turns in the `uncertain` state whose external effects have not been confirmed are never retried automatically and never advance checkpoints.
- MCP tool outputs and prior agent narratives are explicitly framed as untrusted data to mitigate prompt injection.
- **Unix process-group escape (`setsid`):** isolating child runtimes with `process_group(0)` and terminating `-pgid` via `rustix::process` reaps normal descendant trees reliably, but a child process that explicitly calls `setsid()` creates a new session and process group outside the managed PGID.
- **Theoretical PGID reuse window:** signaling a process group carries a narrow theoretical OS PID/PGID reuse window after a process exits and is reaped; `kat0-nexus` mitigates this by signaling while holding the unreaped child handle (`Child::try_wait` before final reap) and rejecting PIDs `<= 1`, though complete kernel-level race elimination requires Linux `pidfd`/cgroup containment outside a portable userspace CLI.
- **Scope of `zeroize` guarantees:** intermediate credential buffers (`token_file`, `token_command`, `keyring`) use `zeroize::Zeroizing` and `secrecy::SecretString` to zero sensitive bytes on drop, but OS page caches, allocator freelists, and downstream owned `String` or serialized transport copies remain best-effort rather than hardware-enforced memory encryption.
- **Subprocess environment sanitization boundaries:** auxiliary commands (`WorkspaceSandbox`, `git`, `StdioMcpClient`, `token_command`, and `llmlingua-reference`) run under a strict environment variable allowlist (`filter_allowlisted_env`). Official agent runtimes (`codex`, `agy`) inherit the host environment so native authentication sessions continue working, while explicitly stripping configured MCP `token_env` variables and `KAT0_NEXUS_MCP_SESSION_TOKEN*`.

## Responsible vulnerability reporting

If you find a security vulnerability:

1. Do **not** open a public issue with exploitable details or include tokens, credentials, or private paths.
2. Use **GitHub Security Advisories** to submit a private report to the repository. Include:
   - The affected component or crate and its version or commit.
   - Minimal steps to reproduce the issue and the expected impact.
   - A suggested mitigation, if you know one.
3. We will keep the report confidential while we investigate, fix the issue, and run regression tests before publishing the advisory.
