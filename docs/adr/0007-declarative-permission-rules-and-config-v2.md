# ADR-0007: Reglas declarativas `[permissions.rules]`, evolución retrocompatible de `kat0-nexus.toml` (`schema_version = 2`) y aislamiento `acp-unstable-v2`

- **Estado:** Aceptada
- **Fecha:** 2026-12-10
- **Etapa:** Etapa 5 (Ola 5A) — Reglas declarativas, ciclo de vida avanzado y preparación ACP v2

## Contexto

A medida que `kat0-nexus` integra flujos multi-agente avanzados en Zed y otros clientes ACP, los usuarios necesitan políticas de permisos declarativas y auditables sin relajar el principio de *secure by default*:

1. **Control declarativo granular (`[permissions.rules]`):** Las categorías fijas (`build`, `test`, `lint`, `destructive`, `unknown_tool`) no permiten expresar reglas precisas por comando, patrón de ruta o herramienta `mcp:<server>:<tool>` (por ejemplo, denegar un subcomando concreto de `git`, exigir confirmación explícita para `Cargo.lock` o permitir una herramienta MCP de solo lectura).
2. **Retrocompatibilidad de `kat0-nexus.toml`:** Los usuarios existentes disponen de configuraciones válidas con `schema_version = 1` (ADR-0006). Introducir `schema_version = 2` no debe romper instalaciones existentes ni relajar `#[serde(deny_unknown_fields)]`.
3. **Evolución hacia ACP v2 (`agent-client-protocol 5.8.x`):** El protocolo ACP v1 es el contrato estable en producción, mientras que capacidades como `cursor_update`, `session/fork` con `cursorId` y la negociación de `ProtocolVersion::V2` siguen evolucionando en RFDs inestables.

## Decisión

### 1. Motor declarativo `[permissions.rules]` (Capa 0, inmutable)

Se añade `PermissionRuleSet` en `crates/core/src/rules.rs` bajo `[permissions.rules]` con tres listas explícitas (`deny`, `confirm`, `allow`) evaluadas con precedencia estricta e inmutable:

```text
bloqueos duros del núcleo (sudo, credenciales personales, .git write, Trojan Source, AF_UNIX arbitrario)
  > rules.deny
  > rules.confirm
  > rules.allow (intersectado siempre con trust_gate ∩ runtime_decision)
```

- **Acciones tipadas:**
  - `exec`: `{ id?, program, arg_patterns }` — evaluado **exclusivamente sobre el vector `argv` tokenizado** (jamás regex sobre un comando de shell sin parsear; se rechazan shells embebidos `sh -c`/`bash -c` y metacaracteres `;`, `&&`, `||`, `|`, `` ` ``, `$(`).
  - `fs_read` / `fs_write`: `{ id?, glob }` — evaluado sobre rutas relativas normalizadas dentro de `CanonicalWorkspaceRoot` (matcher glob puro en Capa 0 sin dependencias externas ni riesgo de ReDoS).
  - `mcp_tool`: `{ id?, server, tool }` (también expresable como patrón `mcp:<server>:<tool>`).
- **Inmutabilidad y auditoría:** Las reglas se cargan una sola vez desde `kat0-nexus.toml`, son inmutables frente a salidas de agentes, resultados MCP o texto comprimido, y el identificador/patrón sanitizado de la regla ganadora se registra en `permission_audit`.
- **Bloqueo de sockets Unix arbitrarios (`AF_UNIX`):** `WorkspacePolicyEvaluator` y `WorkspaceSandbox` rechazan comandos o rutas que intenten abrir o conectar sockets Unix arbitrarios fuera del broker local autorizado (`nc -U`, `socat UNIX-CONNECT:...`, `curl --unix-socket`, nodos de tipo socket en el filesystem).

### 2. Evolución retrocompatible de `kat0-nexus.toml` (`schema_version = 2`)

- `SUPPORTED_SCHEMA_VERSION` avanza de `1` a `2`.
- `NexusConfig::validate()` acepta explícitamente `schema_version = 1` (retrocompatible) y `schema_version = 2`, rechazando cualquier versión `0` o `>= 3`.
- Todas las estructuras conservan `#[serde(deny_unknown_fields)]`. `[permissions.rules]` usa `#[serde(default)]` (vacío por defecto), de modo que configuraciones v1 existentes siguen funcionando sin cambios.

### 3. Ciclo de vida avanzado en ACP v1 estable (`session/close`, `session/fork`, `messageId`)

- **`session/close`:** Anunciado en `sessionCapabilities.close = {}`. Cancela turnos activos y elicitations pendientes de la sesión, libera `LogicalSessionState` y sus handles nativos de memoria sin borrar el historial en SQLite.
- **`session/fork`:** Anunciado en `sessionCapabilities.fork = {}`. Ejecuta una transacción atómica en SQLite copiando `session_events` (hasta el punto de corte opcional) y `task_state`, reutilizando las referencias inmutables en `payload_blobs` (`blake3`), y **sin clonar `runtime_sessions` ni `checkpoints`** para garantizar un handoff conservador limpio en el primer turno del fork.
- **`messageId` estable:** El streaming de mensajes correlaciona identificadores estables derivados del `event_id` persistido.

### 4. Actualización a `agent-client-protocol 5.8.0` y aislamiento tras `acp-unstable-v2`

- Se actualiza el workspace a `agent-client-protocol = "5.8.0"` (licencia `Apache-2.0`, MSRV `1.88.0` compatible con MSRV `1.89` del proyecto).
- Todas las capacidades inestables de ACP v2 (`cursor_update`, `session/fork` con `cursorId`, negociación opt-in de v2) se aíslan detrás del Cargo feature **`acp-unstable-v2`**, **desactivado por defecto** en `kat0-nexus-acp` y `kat0-nexus` (habilitando únicamente los sub-features `unstable_protocol_v2`, `unstable_session_cursors` y `unstable_session_fork`, excluyendo explícitamente `unstable_llm_providers` y `unstable_quota`).
- El binario por defecto negocia siempre ACP v1 estable; con `--features acp-unstable-v2`, solo activa capacidades v2 si el cliente las solicita explícitamente en `initialize`.

## Consecuencias

- Las reglas declarativas aumentan el control del usuario sin comprometer ningún invariante de seguridad ni introducir dependencias externas en Capa 0.
- `session/close` y `session/fork` habilitan limpieza determinista de memoria (secuencia S3) y bifurcación multi-agente aislada en ACP v1 estable.
- El aislamiento por *feature flag* garantiza que cambios futuros en el borrador ACP v2 no afecten el binario estable por defecto.
