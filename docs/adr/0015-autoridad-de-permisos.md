# ADR-0015 · Autoridad de permisos, ticket y ExecutionPermit

**Estado** · Aceptada el 2026-12-29. Diseño objetivo de E1–E3.

## Contexto

Una decisión favorable puede quedar obsoleta entre el diálogo y el efecto.
También existe ese intervalo cuando la política permite una operación sin diálogo.
E1 introducirá el ticket interno en ACP y lo revalidará antes de leer, escribir
o ejecutar, incluidas las decisiones de un solo uso. E2 trasladará sus reglas
a [la máquina de estados](../diagrams/02-maquina-estados-permisos.md).

La caracterización de E0 sobre v0.5.1 confirmó que, tras revocar en caliente
entre autorización y ejecución, tanto la escritura como el comando llegan al
sandbox. Esta evidencia activa la corrección de seguridad prevista para
v0.5.2 en E1. En E0 se conserva el comportamiento observado.

## Decisión

Cada operación mediada abre un ticket con id único, clase, huella (sesión,
runtime, raíz efectiva canónica y `OperationKind` canónico), épocas de raíz,
sesión e intento y, desde E3, la secuencia de [ADR-0016](0016-revocacion-entre-procesos.md).
Cambiar la huella invalida la autorización. La generación y el anillo de 64
revocaciones de `RevocationHistory` (core), que `SessionGrants` usa desde E2,
representan las dos primeras épocas. Se revisan
los cambios desde la decisión. Si se pierde historial se deniega, incluso si
las últimas 64 entradas son ajenas. La cancelación de `PermissionAttempt`
representa la época de intento.

| Desde | Condición y destino |
|---|---|
| Abierta | Deny → Denegada, Allow → PermitidaPorPolitica, Ask → Pendiente |
| Pendiente | Aprobación → Aprobada, negativa → Denegada, cancelación de turno o sesión → Cancelada, plazo agotado → Expirada, cambio de época aplicable incluso remoto → Revocada |
| Aprobada o PermitidaPorPolitica | Revalidación → Admisión |
| Admisión | Vigente → Consumida, revocación posterior o Deny nuevo → Rechazada, cancelación observada tras confirmar → Cancelada, error de auditoría obligatoria → FalloAuditoria |

Los demás estados son terminales. Se rechaza cualquier transición ajena a
la tabla. Se reutilizan `MAX_PENDING_PERMISSIONS_PER_SESSION` (64, limita
memoria y diálogos por sesión) y `MAX_INTERACTIVE_APPROVAL_WAIT` (8 h, permite
espera humana finita), definidas una sola vez en core e importadas por ACP.
Al agotar cupo se deniega sin encolar.

`PolicyCore` en core es puro, recibe tiempo y hechos explícitos y decide
transiciones sin E/S. Sus transiciones son públicas, pero no verifica quién
las invoca: en ACP, `PermissionAuthority` abre los tickets y los admite.
El gate aislado de STDIO abre y admite sus propios tickets sin estado ACP.
Runtimes, MCP y mcp-bridge obtienen permisos únicamente a través de
`PermissionGate`. Cada PR estructural lo comprueba sobre `PolicyCore::open` y
los métodos `admit_*` con `who_uses_summary` o `grep`, porque `who_calls` no
detecta llamadas dentro de bloques `async`. `PermissionAuthority` en ACP coordina el almacén único
de grants de sesión, incluido MCP por identidad. Solo retiene su
`std::sync::Mutex` durante cambios síncronos, nunca a través de un `.await`,
lo que vigila `clippy::await_holding_lock`. Entre secciones críticas revalida el ticket.
También resuelve el turno activo de las llamadas MCP como `ToolEventRecorder`.

`PendingPermissionRegistry` y `PermissionAttempt` siguen en `OutboundClientRpc`
y la autoridad solo los consulta: el intento vigente al abrir el ticket, el
número de pendientes de la sesión para el cupo y la cancelación como época de
intento. No se absorben porque su ciclo de vida es el de las peticiones RPC
salientes: `request_with_enqueue` registra el diálogo y la petición en un solo
paso, `disconnect()` cancela todos los pendientes de la conexión y
`AttemptPause` pausa el presupuesto del turno durante esperas humanas de hasta
8 h. Moverlos obligaría a retener el `Mutex` de la autoridad a través de esas
esperas o a partir su estado entre dos cerrojos. Por ello `attempt.prompted()`,
que impide repetir efectos inciertos al reconstruir la sesión nativa, conserva
un único llamador en producción.

Un diálogo que termina sin respuesta se cierra en este orden: revocación local
observada → Revocada, plazo de 8 h agotado → Expirada, en otro caso →
Cancelada. Hasta E3 los tickets registran `global_revocation_seq = 0` y no
detectan revocaciones remotas. Los rechazos de transición se registran con el
id del ticket y nunca relajan la decisión. Una admisión obsoleta devuelve
`CoreError::StaleRejected`.

`PermissionGate` en core limita el contrato compartido por runtimes, MCP y
mcp-bridge a autorización, admisión y emisión. `RuntimeHostMediator` delega
esa parte y conserva read_file, write_file, run_command y broker_message fuera
de la interfaz MCP. En el broker, `McpCallGate` sustituye a
`McpPermissionPrompter` como adaptador transitorio de E2 a E3 alrededor de un
`PermissionGate`: en ACP lo implementa `AcpMcpGate` y el puente STDIO usa
`DenyOnAskPermissionGate`. `SessionRecallStore` se inyecta como un rol
independiente para consultar contexto sin requerir acceso de escritura a grants.

En E2, HTTP y el SDK en proceso comparten la admisión de llamadas MCP que
despacha el broker. El gate decide los grants de sesión con
`authorize_decision`, sin ticket ni auditoría: solo aplica un grant si la
decisión base no es Deny y el workspace sigue siendo de confianza, y los
identifica por sesión, raíz y herramienta cualificada (`servidor/herramienta`).
Toda llamada pasa después por `authorize_mcp_call`; en ACP abre el ticket,
registra la auditoría con su id y solo entonces admite. Si la auditoría es
obligatoria (herramienta sensible o externa) y falla, la admisión termina en
FalloAuditoria y la llamada se deniega como `audit_unavailable`; una revocación
observada se rechaza con `CoreError::StaleRejected`. Ambos rechazos se auditan
con el id del ticket. El grant de sesión aprobado en un diálogo solo se
confirma tras la admisión. El puente STDIO usa la misma interfaz de admisión
con `DenyOnAskPermissionGate` y sin turno ACP. Hasta E3, el broker conserva la
lectura y escritura de grants persistidos a través de `McpGrantStore`, comprueba
ambas claves de denegación y revalida la revocación sin retener el mutex de
grants durante E/S.

Solo al consumir el ticket se emite un `ExecutionPermit<K>` de construcción
restringida, sin Clone ni Copy y con clases selladas FsWrite, Command y McpCall.
Se consume por valor al ejecutar en kat0-nexus o al responder a la aprobación
nativa. La admisión precede a todos los sumideros, incluido el delegado de
sistema de archivos del cliente ACP: si el cliente declina, el permiso vuelve
al llamador, que revalida las épocas antes de usar el sandbox. En ACP, el
rasgo privado `AdmitClass` asocia cada clase a su admisión en `PolicyCore`.
`private::Sealed` es `pub(crate)`: sella `PermitClass` sin exportarse, y el
lint `private_bounds` se acepta con `#[expect]` y su motivo, de modo que no
añade hallazgos a `dead_pub_report`. FilesystemRead y NetworkAccess conservan
ticket auditable sin clase propia: la lectura no tiene efectos, y kat0-nexus
nunca ejecuta el acceso de red, que solo realiza el runtime tras la aprobación
nativa. Ningún permiso amplía las capacidades del runtime, SO o MCP.

En E2, los adaptadores de Codex, Agy y Claude responden a la aprobación nativa
con `NativeApproval`, que pide el permiso a `permission_gate()`. Sin gate, con
error, con Deny o si la huella del permiso no coincide con la petición en
sesión, runtime u operación, la aprobación se deniega. Solo las escrituras
omiten la raíz, porque pueden resolverse a una raíz adicional autorizada.
FilesystemRead y NetworkAccess usan `authorize_decision` y no generan permiso.
El constructor de la respuesta afirmativa recibe la aprobación por valor y es
el que la consume; Claude solo responde sin permiso a llamadas del broker de
sesión, que admite cada llamada por sí mismo. Si una aprobación agrupa varias
operaciones, una denegación descarta sin usar los permisos ya admitidos, que
quedan auditados. `RuntimeHostMediator::authorize_operation` devuelve solo una
decisión y queda como API de transición para tests: los adaptadores no lo
usan, y el PR de limpieza lo retira.

## Consecuencias

La acción de `format_eval_audit_action` termina en `:ticket=<id>` sin argumentos
ni secretos. Si falla la auditoría obligatoria se deniega el efecto. Se conserva
la lectura con auditoría opcional. Tras consumir se retira el ticket.
Ejecutada, Fallida e Interrumpida se reconstruyen de los eventos del turno
y de `record_tool_exchange` en MCP, sin retener resultados en la máquina.
