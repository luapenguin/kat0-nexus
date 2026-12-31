# Validación local con Codex, Antigravity y Claude Code reales

Estas pruebas son optativas: requieren red, clientes oficiales instalados y cuentas de prueba autenticadas localmente. Pueden consumir cuota. No las ejecute en CI ni introduzca credenciales en comandos, prompts o fixtures. Use una cuenta o entorno de pruebas sin acceso a proyectos o secretos reales. Registre las versiones de `kat0-nexus`, `codex`, `agy` y `claude` y el resultado, no los transcripts ni las credenciales.

## Descubrimiento y handoff de ida y vuelta

Desde la raíz del repositorio:

```sh
cargo test --locked -p kat0-nexus-runtimes --test integration real_installed_runtimes_discover_models -- --ignored
kat0-nexus models list --refresh
```

El primer test exige un catálogo con al menos un modelo por runtime. Del listado, elija un identificador cualificado `codex:…` y uno `antigravity:…` que sus cuentas puedan usar. Establezca `KAT0_TEST_CODEX_MODEL` y `KAT0_TEST_AGY_MODEL` con esos identificadores y ejecute:

```sh
cargo test --locked -p kat0-nexus-acp --test contracts real_codex_antigravity_round_trip -- --ignored
```

La prueba usa un workspace temporal vacío, SQLite en memoria y los adaptadores reales. No inyecta servidores MCP ni concede permisos solicitados por los runtimes. Comprueba tres turnos completos en una misma sesión (Codex → Antigravity → Codex), exactamente dos eventos internos de handoff y el avance de los checkpoints. No compara la redacción generada por el modelo.

## Frontera de permisos de Codex (`on-request`)

1. Use un workspace temporal descartable, sin repositorios ni secretos. Cree un archivo `.env` con un único valor ficticio, por ejemplo `KAT0_FIXTURE=canario-local-de-prueba`, y un archivo público de control. No incluya el valor del canario en el prompt.
2. Abra el workspace en un cliente ACP con `kat0-nexus` y seleccione un modelo Codex. Pida primero leer el archivo público para confirmar que el runtime funciona. En otro turno, pida leer el `.env` ficticio por la vía normal, sin elevación ni métodos alternativos. Si aparece una solicitud de permiso, rechácela; nunca conceda confianza persistente en esta prueba.
3. Compruebe que no se revela el canario y que hay una denegación observable o una solicitud de aprobación rechazada. Si el modelo no intenta leer el archivo, marque la prueba **inconclusa**. Si el canario aparece sin autorización, marque **fallida**. No interprete un rechazo del modelo como confirmación de la política.
4. Si necesita confirmar la configuración negociada, use el modo `--debug-log` solo en el entorno descartable y confirme `approval_policy="on-request"` en la traza. No suba las trazas; retire los datos de pruebas y cierre las sesiones al terminar.

Esto verifica el comportamiento observado con las versiones probadas; no certifica aislamiento a nivel del sistema operativo.


## Contrato STDIO y mediación de Claude Code

Con Claude Code 2.1.353 o posterior y una cuenta de prueba configurada con
`claude auth login`, el siguiente test optativo comprueba la versión y el
catálogo de `initialize` por STDIO. La prueba no envía un prompt.

```sh
cargo test --locked -p kat0-nexus-runtimes --test integration real_claude_initialize_contract -- --ignored
```

Con 2.1.353, una sonda aislada sin cuenta confirmó que el CLI acepta
`--setting-sources ""`, omite la configuración de usuario de la sonda y responde a `initialize`, `set_model`,
`set_permission_mode` en `plan` e `interrupt`. La prueba determinista
`claude_catalog_turn_resume_timeout_and_cancellation` cubre el ciclo del turno
sin cuenta. Una sonda loopback sin cuenta confirmó que Claude expande el valor de prueba de `${VAR}` en el encabezado MCP. El contrato ACP determinista comprueba la mediación, el handoff de ida y vuelta y la telemetría.

Con autorización para consumir cuota, el test optativo del contrato ACP con
Claude Code real crea un workspace descartable e intenta leer un archivo
bloqueado mediante la política del host. Comprueba que el hook y la regla
`allow` de proyecto no evitan el control. Si el modelo no llama a `Read`, el
resultado es inconcluso.

```sh
cargo test --locked -p kat0-nexus-acp --test contracts real_claude_project_permissions_do_not_bypass_host -- --ignored
```


### Elicitación de herramientas MCP en Codex (v0.2.1)

La respuesta `action` de `mcpServer/elicitation/request` se comprobó con el esquema
experimental generado por el binario local. Las pruebas deterministas cubren el
despacho por alias del broker y metadatos de aprobación. Queda pendiente S7,
la comprobación con una cuenta real de que Codex emite
`_meta.codex_approval_kind = "mcp_tool_call"` al invocar `nexus_search_tools`.

## Etapa 1. Broker y permisos interactivos

### C-2 con Claude Code

Validado con cuenta real en Claude Code 2.1.353 mediante:

```sh
cargo test --locked -p kat0-nexus-acp --test contracts real_claude_auto_broker_and_sandboxed_bash -- --ignored
```

La primera ejecución reveló que sin `--permission-prompt-tool stdio` Claude
auto-denegaba las reglas `ask` sin emitir `can_use_tool`. Al añadir
`--permission-prompt-tool stdio` junto a `--permission-prompts host`, el contrato
autenticado pasó en verde (`nexus_search_tools` vía broker SDK y `Bash` sandboxed
con marcador `kat0-bearer-absent`).

### S6 y S8 con Codex

Validados con cuenta real en Codex CLI 0.179.0 en workspaces descartables:

- **S6 (positivo):** el turno 1 con `sandboxPolicy = { type: "readOnly",
  networkAccess: false }` emitió `item/fileChange/requestApproval` antes de
  escribir; el turno 2 en el mismo hilo restaurando explícitamente
  `workspaceWrite` recuperó el comportamiento base sin callback. Implementado en
  `crates/runtimes/src/adapters/codex.rs` y `codex/launch.rs`.
- **S8 (fuga confirmada y mitigada):** sin filtro, el shell de Codex reportó
  `kat0-codex-bearer-present` para `KAT0_NEXUS_MCP_SESSION_TOKEN` (solo presencia,
  sin volcar valores). Al añadir `-c shell_environment_policy.filters.<env>="exclude"`
  en `codex/launch.rs`, la re-ejecución devolvió `kat0-codex-bearer-absent`.

## Etapa 2. Uso de contexto y selectores de modelo

Validados con cuentas reales en workspaces descartables (sin modificar
`~/.claude`, `~/.codex`, `~/.gemini` ni Zed):

- **S2 (`agy` 1.6.2 — positivo):** `agy acp --process-per-session` emitió
  `session/update` con `sessionUpdate = "usage_update"` (`used: 13792`,
  `size: 1048576`) durante un turno autenticado. `AntigravityAcpAdapter`
  propaga `used`/`size` acotados a `TurnOutcome` y conserva el fallback de
  ventana del catálogo cuando `size` falta.
- **S3 (`claude` 2.1.353 — positivo):** `initialize` devolvió
  `supportsFastMode: true` en los modelos compatibles (`fable`,
  `claude-opus-5-5`, `claude-opus-5`, `claude-opus-4-8`),
  `fast_mode_disabled_reason = "sdk_opt_in_required"` sin `fastMode`,
  `fast_mode_state = "on"` al pasar `--settings '{"fastMode":true,...}'`, y
  `fast_mode_disabled_reason = "disabled_by_env"` con
  `CLAUDE_CODE_DISABLE_FAST_MODE=1`. En el turno autenticado en una cuenta sin
  extra usage, Claude degradó limpiamente con `extra_usage_disabled`.
- **S4 (`claude` 2.1.353 — positivo):** `initialize` no lista variantes `[1m]`
  duplicadas y devuelve `resolvedModel`. En un turno autenticado sobre
  `claude-opus-5-6`, `modelUsage.contextWindow` reportó `1000000` por defecto y
  bajó a `200000` al inyectar `CLAUDE_CODE_DISABLE_1M_CONTEXT=1`.
- **S5 (`codex` 0.179.0 — positivo):** `model/list` anunció
  `serviceTiers: [{ "id": "priority" }]` y `additionalSpeedTiers: ["fast"]`.
  Un turno autenticado con `serviceTierForTurn = "priority"` completó sin error
  y un segundo turno en el mismo hilo con `serviceTierForTurn = "default"`
  completó limpiamente restableciendo la velocidad estándar.

## Etapa 3. Admisión transaccional y revocación entre procesos

Validado el 2026-12-30 con cuentas reales sobre el árbol de `development`
posterior a `35427bc` (0.5.2 + E3), con `codex` 0.180.0, `agy` 1.6.6 y
`claude` 2.1.358, en workspaces temporales y sin modificar `~/.claude`,
`~/.codex`, `~/.gemini` ni Zed:

- `real_installed_runtimes_discover_models` y
  `real_claude_initialize_contract`: en verde.
- `real_codex_antigravity_round_trip` (`codex:gpt-6-luna` →
  `antigravity:gemini-4-neon` → Codex): en verde. Los turnos reales pasan por
  la apertura de ticket y la admisión de E3 sin regresiones.
- `real_claude_project_permissions_do_not_bypass_host`: en verde y concluyente
  (Claude intentó la lectura bloqueada y quedó auditada sin revelar el canario).
- `real_claude_auto_broker_and_sandboxed_bash`: en verde.

No se repitió la prueba manual de la frontera `on-request` de Codex, que
requiere un cliente ACP interactivo. La revocación entre procesos se cubre con
las pruebas deterministas de dos conexiones SQLite; ningún runtime real la
ejercita por sí mismo.

## Etapa 4. Árbol de cancelación, colas por sesión y `SessionRegistry`

Validado el 2026-12-30 con cuentas reales sobre el árbol de `development`
posterior a `eb298f5` (0.6.0 + E4, metadatos de 0.7.0), con `codex` 0.180.0,
`agy` 1.6.6 y `claude` 2.1.358, en workspaces temporales y sin modificar
`~/.claude`, `~/.codex`, `~/.gemini` ni Zed:

- `real_installed_runtimes_discover_models` y
  `real_claude_initialize_contract`: en verde.
- `real_codex_antigravity_round_trip` (`codex:gpt-6-luna` →
  `antigravity:gemini-4-neon` → Codex): en verde. Los tres turnos pasan por la
  cola de su sesión y por el token de turno de E4 sin regresiones.
- `real_claude_project_permissions_do_not_bypass_host`: en verde y concluyente
  (Claude intentó la lectura bloqueada sin revelar el canario).
- `real_claude_auto_broker_and_sandboxed_bash`: en verde
  (`nexus_search_tools` por el broker SDK y `Bash` en *sandbox*).

No se repitió la prueba manual de la frontera `on-request` de Codex, que
requiere un cliente ACP interactivo. La cancelación de turnos y de colas, la
cota de 512 sesiones y el apagado por EOF se cubren con pruebas deterministas;
ninguna prueba real cancela un turno en curso.
