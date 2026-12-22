# ADR-0013 — Permisos de sesión y modos interactivos

**Estado** — Aceptada

## Capas de autorización

Las decisiones aplican la intersección de modo de sesión, perfil de configuración,
reglas declarativas, confianza de la raíz, límites de ancestros, runtime, sistema
operativo y broker MCP. Cada raíz tiene confianza independiente. Un grant pertenece
a una sesión lógica y a una raíz canónica. Los forks empiezan en Auto y sin grants.

| Modo | Operaciones mediadas |
|---|---|
| Ask | Solicita aprobación para escrituras y comandos no triviales. |
| Accept edits | Acepta escrituras regulares en raíces registradas y confiables cuando el perfil pide confirmación y el runtime permite la operación. Requiere auditoría. |
| Auto | Aplica el perfil y las reglas de autorización. |
| Don't ask | Deniega solicitudes que requerirían interacción. |

Las denegaciones por perfil de solo lectura, reglas declarativas, credenciales,
metadatos Git, traversal, symlinks internos o límites de ancestros prevalecen.
Un grant explícito `Deny for this session` prevalece también sobre `Accept edits`
y `Auto`, mientras que `Don't ask` respeta los grants de sesión `Allow` ya
concedidos tanto en workspace como en MCP.
Las alertas Unicode, escrituras de control de agentes, operaciones externas,
comandos destructivos y Git push quedan fuera de los grants de workspace.
Bypass se excluye porque eliminaría capas de autorización que el operador espera
que sigan vigentes durante toda la sesión.

El selector ACP `nexus_permissions` se modifica entre turnos y es independiente
de `mode`. Tras verificar S6 contra Codex 0.179.0, los turnos de Codex en modo
`Ask` sobre una línea base `workspace-write` envían `sandboxPolicy = { type:
"readOnly", networkAccess: false }` para forzar `item/fileChange/requestApproval`,
y el primer turno al salir de `Ask` restaura explícitamente la política base
`workspaceWrite` (sin escalar nunca líneas base `read-only` o no confiables).

## Broker y Bash

Con `mcp.broker.transport = "auto"`, Claude registra el broker como servidor MCP
del SDK. El canal de control STDIO lleva mensajes MCP al host, que los despacha
con la identidad y la cancelación del broker de la sesión. El alias del servidor
es el único dato de conexión que recibe Claude. El bearer queda fuera de su
configuración y de su entorno. Los callbacks de inicialización admiten
descubrimiento de capacidades sin ejecutar herramientas antes del prompt; en modo
`Plan` sobre workspace confiable se permiten además las herramientas internas de
solo lectura (`session_recall` y `resolve_payload_ref`).

El transporte `http` explícito conserva el bloqueo de Bash cuando Claude recibe
el bearer mediante el entorno. Claude requiere `--permission-prompt-tool stdio`
junto a `--permission-prompts host` para encaminar `can_use_tool` al host por
STDIO. En Codex, tras confirmar con S8 que el shell heredaba la variable del
bearer, el lanzamiento añade `-c shell_environment_policy.filters.<env>="exclude"`
por cada variable de bearer inyectada (verificado en vivo como ausente en shell),
sin sobrescribir las reglas `exclude` configuradas por el usuario.

MCP conserva la prioridad del perfil de solo lectura y de los grants persistidos,
incluido el rechazo heredado por nombre corto. Los grants de sesión usan una
identidad de turno autenticada y un nombre de herramienta cualificado. Se
mantienen en memoria y se invalidan al cerrar la sesión o revocar la raíz.
