# ADR-0006: Esquema final de `kat0-nexus.toml` para MVP `v0.1.0`

- **Estado:** Aceptada
- **Fecha:** 2026-12-10
- **Etapa:** Etapa 6 — Integración MVP (`v0.1.0`), endurecimiento y release

## Contexto

Para cerrar el MVP `v0.1.0`, el archivo de configuración `~/.config/kat0-nexus/kat0-nexus.toml` debe consolidar un contrato estable, estricto y validado en los bordes (`#[serde(deny_unknown_fields)]`, `schema_version = 1`), calibrado con las mediciones reales de las Etapas 1 a 5:

- Presupuesto por defecto `context.max_handoff_tokens` calibrado con el benchmark de la Etapa 5 (`ADR-0005`).
- Modo de compresión local por defecto (`backend = "noop"` desde `v0.1.1`, `execution = "local"`, `fallback = "uncompressed"`, `preserve_critical_content = true`).
- Perfiles de permisos explícitos (`workspace-write` | `read-only`) sin permitir perfiles sin contención (`danger-full-access`).
- Gestión local de MCPs completamente opcional (`servers = {}` por defecto; `local-broker` o `local-individual`, siempre estrictamente local STDIO o loopback HTTP) y resolución de credenciales GUI compatible con entornos de escritorio (`keyring_service`/`keyring_account`, `token_file` con permisos `0600`, `token_command` sin shell y `token_env`).

## Decisión

Se congela el esquema `schema_version = 1` de `kat0-nexus.toml` para `v0.1.0` con las siguientes invariantes obligatorias verificadas por `NexusConfig::validate()`:

1. **Presupuesto de handoff calibrado:**
   - `context.max_handoff_tokens = 4000` por defecto (acotado al rango `1..=128_000`).
   - En el benchmark reproducible (`kat0-nexus context bench --iterations 10`), tres escenarios multilingües acumularon `915` tokens tras optimización (~305 tokens por handoff). Un límite por defecto de `4000` tokens ofrece más de `10x` de holgura para sesiones intensas en código y diffs, evitando a la vez inflar el contexto de entrada de los runtimes.
2. **Compresión estrictamente local y segura:**
   - `context.compression.execution` solo acepta `"local"` (se rechazan APIs remotas de compresión).
   - `context.compression.backend` por defecto es `"noop"` (en `v0.1.0` era `"local"`); también acepta `"lexical"` (`Llmlingua2Compressor<LexicalTokenClassifier>`), con `"local"` y `"llmlingua-2-local"` como alias de compatibilidad. `"reference"` se rechaza en `NexusConfig::validate()`: es un backend de evaluación offline, no del servidor.
   - `context.compression.fallback` debe permanecer `"uncompressed"`.
   - `context.compression.preserve_critical_content` debe permanecer `true` siempre que `enabled = true`.
3. **Perfiles de permisos acotados:**
   - `permissions.profile` solo acepta `"workspace-write"` (por defecto) o `"read-only"`.
   - `permissions.terminal.sudo` se mantiene `Deny` por defecto; los secretos personales (`~/.ssh`, `~/.codex`, `~/.gemini`, `.env`, etc.) se bloquean mediante `WorkspacePolicyEvaluator` y `cap-std`.
4. **MCPs locales opcionales y credenciales GUI:**
   - `mcp.servers` inicia vacío (`{}`): `kat0-nexus` opera con cero MCPs, servidores MCP locales individuales o un broker MCP local (p. ej. MCPHub local en `127.0.0.1`), rechazando cualquier URL remota o con `userinfo`.
   - `mcp.allow_manual_runtime_config` debe permanecer `false` (prohibida la configuración paralela que eluda la gestión central).
   - La resolución de credenciales soporta entornos GUI (como Zed lanzado desde escritorio sin variables de shell) mediante prioridad determinista: `token_env` → `token_file` (`0600`) → OS `keyring` → `token_command` (sin shell).
5. **Cuotas de payload acotadas (`[limits]`):**
   - `max_message_bytes = 16_777_216` (16 MiB, acotado para soportar prompts ACP multimodales con imágenes base64), `max_tool_output_bytes = 524_288` (512 KiB, con volcado automático a `payload_blobs`), `max_trace_line_bytes = 4_096` (4 KiB redactados por `SecretRedactor`).

## Ejemplo de referencia (`~/.config/kat0-nexus/kat0-nexus.toml`)

```toml
schema_version = 1

[orchestrator]
default_agent = "codex"
max_parallel_agents = 1
model_cache_ttl_secs = 300

[context]
strategy = "incremental"
max_handoff_tokens = 4000
deduplicate = true

[context.compression]
enabled = true
engine = "llmlingua-2"
execution = "local"
backend = "noop"
preserve_critical_content = true
fallback = "uncompressed"

[permissions]
profile = "workspace-write"
scope = "workspace"
approval = "on-escalation"

[mcp]
enabled = true
access_mode = "local-broker"
tool_discovery = "progressive"

# Opcional: registrar MCPs locales individuales (STDIO / loopback HTTP) o un broker local.
# [mcp.servers.mcphub]
# role = "broker"
# transport = "streamable-http"
# url = "http://127.0.0.1:3000/mcp"
# keyring_service = "kat0-nexus"
# keyring_account = "mcphub"
```

## Consecuencias

- Cualquier error tipográfico o clave no reconocida falla de inmediato al arranque (`#[serde(deny_unknown_fields)]`).
- Ninguna configuración puede debilitar las invariantes de seguridad del núcleo (`execution != "local"`, `preserve_critical_content = false`, `allow_manual_runtime_config = true`, URLs MCP no-loopback o perfiles sin sandbox).
