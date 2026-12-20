# ADR-0008: Workspaces multi-raíz (`WorkspaceRootSet`), subagentes acotados, inspector `--debug-log` y distribución ACP Registry

- **Estado:** Aceptada
- **Fecha:** 2026-12-11
- **Contexto:** Etapa 6 (Ola 5B — Ítems 20 y 21) de `docs/plan-mejoras-acp-zed.md`

## Contexto y problema

Tras completar la Etapa 5 (reglas declarativas `[permissions.rules]`, `session/close`, `session/fork`, `agent-client-protocol = "5.8.0"` y aislamiento `--features acp-unstable-v2`), quedan cuatro capacidades clave para cerrar el ciclo de integración avanzada con Zed y clientes ACP compatibles:

1. **Proyectos multi-repositorio (`additionalDirectories`):** Los editores ACP permiten exponer directorios adicionales junto al `cwd` principal en `session/new`, `session/resume` y `session/load`. Aceptarlos sin un modelo explícito de raíces independientes arriesgaría heredar confianza implícita desde `cwd` o derribar el workspace entero al revocar una sola raíz auxiliar.
2. **Subagentes paralelos (`SubagentUpdate` + `ToolCallContent::Session`):** Cuando un cliente anuncia `clientCapabilities.subagents` y el usuario configura `orchestrator.max_parallel_agents > 1`, `kat0-nexus` necesita exponer sesiones hijas con concurrencia acotada, cancelación en cascada y una garantía matemática de que un subagente nunca pueda escalar privilegios por encima de su sesión padre.
3. **Observabilidad de dos saltos (`--debug-log`):** Depurar incidentes entre `Cliente ACP ↔ kat0-nexus ↔ codex/agy` exige correlacionar ambos saltos más `stderr` de hijos por `session_id` y `traceparent`, sin persistir secretos ni blobs base64/imágenes y sin exponer archivos legibles por otros usuarios del sistema.
4. **Distribución nativa vía ACP Registry:** Para distribuir `kat0-nexus` en clientes compatibles con el ACP Agent Registry sin introducir Node.js (`npx`) ni Python (`uvx`), se requiere un manifiesto verificable (`agent.json`, `icon.svg` 16×16 `currentColor` y `registry.json` agregado) con URL que corresponden a los archivos de `SHA256SUMS.txt` y diagnósticos claros en `kat0-nexus doctor` respecto a los binarios oficiales externos (`codex`, `agy`).

## Decisión

### 1. Modelo de permisos multi-raíz (`WorkspaceRootSet`)
- Introducimos en Capa 0 (`kat0-nexus-core::permissions`) `WorkspaceRootSet` compuesto por **1 raíz primaria (`primary: CanonicalWorkspaceRoot`)** y hasta **`MAX_ADDITIONAL_ROOTS = 8`** raíces adicionales canónicas deduplicadas (excluyendo duplicados de la raíz primaria; cualquier exceso `> 8` o ruta inválida falla cerrado con `ERR_INVALID_PARAMS`).
- `AcpServer` anuncia `agentCapabilities.sessionCapabilities.additionalDirectories = {}` y acepta `additionalDirectories?: string[]` en `session/new`, `session/resume` y `session/load` siguiendo la semántica de lista explícita del RFD ACP (`additional-directories.mdx`).
- **Invariante de seguridad (cero herencia implícita):** La confianza de `cwd` jamás autoriza una raíz adicional. Cada operación dirigida a una ruta dentro de `WorkspaceRootSet` se evalúa contra **su propia raíz canónica propietaria** (`WorkspaceRootSet::resolve_owning_root`) usando la confianza independiente de esa raíz.
- **Revocación selectiva en caliente:** `_nexus/workspace/revoke` revoca únicamente la raíz especificada (`target_root`). Si una sesión tiene raíces `{A, B}` y se revoca `B`:
  - `B` pierde confianza inmediatamente y cualquier operación futura contra `B` queda denegada/escalada.
  - `A` permanece completamente operativa y las sesiones cuya única raíz es `A` no se ven afectadas.

### 2. Subagentes con intersección estricta y migración SQLite `v6 → v7`
- **Gating doble:** La creación y emisión de subagentes (`subagent_update` + `ToolCallContent::Session`) solo se habilita cuando el cliente negoció `clientCapabilities.subagents == true` **y** `orchestrator.max_parallel_agents > 1`.
- **Concurrencia acotada:** `SubagentManager` (`crates/acp/src/subagents.rs`) usa un `Arc<tokio::sync::Semaphore>` inicializado con `config.orchestrator.max_parallel_agents` para acotar subagentes concurrentes sin saturar memoria ni procesos hijos.
- **Intersección estricta de privilegios (`child_policy ⊆ parent_policy`):**
  - El `WorkspaceRootSet` de un subagente debe ser un subconjunto estricto del `WorkspaceRootSet` de su padre (`parent_roots.contains_subset(&child_roots)`); cualquier raíz fuera del padre se rechaza con `ERR_INVALID_PARAMS`.
  - Durante la autorización de operaciones en una sesión hija, `WorkspacePermissionManager` evalúa la decisión tanto en el contexto de la sesión hija como en el de su sesión padre y aplica `child_decision.intersect(parent_decision)` (`Deny > Ask > Allow`). Si el padre no tiene confianza sobre la raíz o la tiene revocada, el subagente jamás puede aprobar la operación.
- **Persistencia mínima (`v6 → v7`):** `MIGRATION_V7` en `crates/store/src/migrations.rs` añade únicamente:
  - `ALTER TABLE sessions ADD COLUMN parent_session_id TEXT REFERENCES sessions(session_id);`
  - `CREATE INDEX IF NOT EXISTS idx_sessions_parent ON sessions(parent_session_id);`
- **Cancelación y cierre en cascada:** Recibir `session/cancel` o `session/close` sobre una sesión padre propaga la cancelación a todas sus sesiones hijas activas antes de cerrar/liberar estado.

### 3. Inspector de tráfico de dos saltos (`--debug-log` + `kat0-nexus session trace`)
- Nuevo módulo `crates/acp/src/debug_log.rs` activado **solo** con el flag opt-in `kat0-nexus acp --debug-log` (desactivado por defecto).
- **Retención acotada y permisos restrictivos:**
  - *Ring buffer* acotado en memoria (`MAX_RING_BUFFER_ENTRIES = 512`) más archivos rotativos JSONL acotados en `~/.local/share/kat0-nexus/traces/` (`MAX_TRACE_FILES = 5`, `MAX_TRACE_FILE_BYTES = 2 MiB`).
  - En Unix, el directorio se crea con modo `0700` y cada archivo de traza se abre explícitamente con `OpenOptionsExt::mode(0o600)`.
- **Redacción en origen y exclusión de blobs pesados:**
  - Captura ambos saltos (`client_to_nexus`, `nexus_to_client`, `nexus_to_runtime`, `runtime_to_nexus`, `runtime_stderr`) mediante un *sink* opcional adjuntable a `WireTracer` en `kat0-nexus-core::redaction`, correlacionados por `session_id` y `traceparent`.
  - Antes de persistir, aplica `scrub_inbound_acp_line_for_trace`, redacción *longest-first* con `SecretRedactor` y reemplaza campos base64/imágenes/payloads pesados (`> 4 KiB` o claves `data`/`image` con base64) por un resumen compacto `{ "omitted_payload": true, "blake3": "<hex>", "bytes": N }`.
- **Inspección local CLI:** Nuevo subcomando `kat0-nexus session trace <session-id> [--limit N] [--traces-dir <path>]` para consultar de forma legible la línea de tiempo de dos saltos de una sesión.

### 4. Distribución vía ACP Registry y diagnóstico de prerequisitos
- Incorporamos los manifiestos verificables del ACP Registry en `registry/`:
  - `registry/kat0-nexus/agent.json`: entrada oficial con `id: "kat0-nexus"`, `license: "AGPL-3.0-only"`, `icon: "icon.svg"`, y `distribution.binary` cubriendo `darwin-aarch64`, `darwin-x86_64`, `linux-aarch64` y `linux-x86_64` (cero `npx` ni `uvx`). Las sumas SHA-256 de los archivos comprimidos se publican por separado en `SHA256SUMS.txt`.
  - `registry/kat0-nexus/icon.svg`: icono SVG monocromático `16x16` con `currentColor`.
  - `registry/registry.json`: agregado compatible con el esquema `version: "1.0.0"` del ACP Registry.
- `kat0-nexus doctor` amplía su diagnóstico de runtimes para mostrar requisitos de instalación/autenticación de `codex` y `agy`, aclarando explícitamente que el ACP Registry instala `kat0-nexus` pero no los CLIs de terceros.

## Consecuencias

- **Positivas:** Cero dependencias nuevas en el grafo de crates; `kat0-nexus-core` permanece 100 % puro (0 aristas salientes); la migración `v6 → v7` es aditiva y retrocompatible; la seguridad multi-raíz y de subagentes queda garantizada por tipos y por intersección algebraica.
- **Publicación y verificación:** `release.yml` genera `SHA256SUMS.txt` a partir de los cuatro archivos empaquetados para Linux y macOS. El job de publicación vuelve a verificar las sumas tras descargar los artefactos y atestigua los cuatro archivos y `SHA256SUMS.txt` antes de crear el release. La ejecución manual empaqueta y comprueba las sumas, sin publicar ni emitir atestaciones.
- **Sincronización del Registry:** los manifiestos del repositorio no se reescriben en CI. Para una nueva versión, comprobar que las URL de ambos manifiestos identifican los cuatro archivos de la versión y verificar cada descarga contra `SHA256SUMS.txt` de esa misma publicación. No distribuir una entrada actualizada del Registry hasta comprobar sus cuatro descargas. Para un release atestiguado, verificar también cada archivo y `SHA256SUMS.txt` con `gh attestation verify <archivo> --repo luapenguin/kat0-nexus`.
