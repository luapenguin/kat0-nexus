# ADR-0004: Workspace Permission Manager, contención por descriptor (`cap-std`) y mediador bidireccional

- **Estado:** Aceptada
- **Fecha:** 2026-12-09
- **Contexto:** Etapa 4 (*Workspace Permission Manager y sandboxing efectivo*) de [kat0-nexus-plan-trabajo.md](../kat0-nexus-plan-trabajo.md).

## Decisión

1. **Contención real de filesystem por descriptor (`cap-std`):**
   - `cwd` recibido en `session/new` se canoniza (`CanonicalWorkspaceRoot`) y **nunca** otorga confianza implícita ni hereda permisos hacia directorios padre o workspaces hermanos.
   - Toda operación mediada de lectura/escritura (`fs/read_text_file`, `fs/write_text_file`) pasa por `WorkspaceSandbox` (`crates/runtimes/src/sandbox.rs`), respaldado por `cap_std::fs::Dir::open_ambient_dir`, resolviendo rutas relativas al descriptor de la raíz autorizada sin `unsafe` y bloqueando *path traversal* (`..`), escapes por *symlinks* (archivos y directorios) y condiciones *TOCTOU*.

2. **Clasificador determinista e intersección de capas (`WorkspacePolicyEvaluator`):**
   - Implementado como dominio puro sin I/O en `kat0-nexus-core` (`crates/core/src/permissions.rs`).
   - Clasifica deterministamente lectura/escritura en raíz, rutas externas, acceso a credenciales personales (`~/.ssh`, `~/.codex`, `~/.gemini`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/etc/shadow`, `~/.config/kat0-nexus`), `sudo`/escalación de privilegios, `git` de solo lectura vs `commit`/`push`, comandos `build`/`test`/`lint`, comandos destructivos y herramientas MCP.
   - Calcula siempre `kat0-nexus ∩ runtime` mediante `PermissionDecision::intersect`: `sudo` y credenciales personales se deniegan incondicionalmente (`Deny`), y ninguna aprobación genérica puede debilitar una denegación ni omitir una aprobación no delegable del runtime.

3. **Flujo de confianza inicial *lazy*, reutilización multiagente y revocación en caliente:**
   - `WorkspacePermissionManager` (`crates/acp/src/permissions.rs`) solicita confianza inicial de forma *lazy* en la primera operación mediada vía ACP `session/request_permission` (sesión / persistente / denegar), complementando los comandos CLI `kat0-nexus workspace trust`, `revoke` y `audit`.
   - Una vez confiado el workspace, operaciones cubiertas por la política (`read`/`write`, `cargo test`, `git status`) se reutilizan entre Codex y Antigravity sin repetir aprobaciones, mientras `git commit`, `git push`, comandos destructivos y rutas externas escalan explícitamente.
   - La revocación en caliente (`AcpServer::revoke_workspace_hot` / notificación `nexus/workspace/revoke` / CLI `workspace revoke`) invalida confianza de sesión y persistente, revoca grants MCP y cancela turnos activos en esa raíz.

4. **Mediación bidireccional en runtimes e inmutabilidad frente a *prompt injection*:**
   - `CodexAppServerAdapter` traduce `NativeSandboxPolicy` a flags efímeros (`-c sandbox_mode="workspace-write"`, `-c approval_policy=...`) y media `requestApproval` / `item/commandExecution/requestApproval` / `item/fileChange/requestApproval` sin editar `~/.codex/config.toml`.
   - `AntigravityAcpAdapter` anuncia `clientCapabilities` (`fs` + `terminal`) y media `session/request_permission`, `fs/*` y `terminal/*` a través de `RuntimeHostMediator` y `WorkspaceSandbox`.
   - Las tablas `workspace_policies` y `permission_audit` permanecen estrictamente separadas de `session_events` e inmutables frente a respuestas de agentes, resultados MCP o texto comprimido.

## Consecuencias

- Garantía verificada mediante suite negativa automática contra *symlinks* maliciosos, `..`, `sudo`, `~/.ssh`/`~/.codex`/`~/.gemini`, comandos destructivos, aislamiento entre workspaces distintos, revocación en caliente y *prompt injection*.
- Cero `unsafe`, cero dependencias OpenSSL y cero ciclos entre capas (`kat0-nexus-acp` → `kat0-nexus-runtimes` → `kat0-nexus-core`).
