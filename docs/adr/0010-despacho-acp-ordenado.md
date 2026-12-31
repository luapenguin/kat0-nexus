# ADR-0010. Despacho ACP ordenado

- **Estado:** Aceptada
- **Ámbito:** Etapa 3, PR 3A

## Contexto

El lector ACP esperaba a que terminaran operaciones como el descubrimiento de runtimes o la carga de sesiones. Mientras esperaba, una cancelación o la respuesta a una solicitud de permiso quedaba sin leer. Ejecutar cada solicitud en una tarea independiente permitiría que dos cambios de la misma sesión se adelantaran entre sí.

## Decisión

- El lector entrega las solicitudes a un único ejecutor FIFO por conexión, con capacidad para 32 solicitudes en espera. Si está llena, responde a la solicitud excedente con el error JSON-RPC `-32000`. Si tampoco hay espacio para informar el error en la cola de salida, se cierra la conexión.
- El lector procesa directamente las respuestas del cliente, `session/cancel` y la revocación de confianza. Una cancelación o una revocación en caliente alcanza el turno activo y todos los prompts recibidos hasta ese instante en la sesión y sus subagentes, tanto los pendientes de registrar en el despacho como los ya registrados en la cola de turnos de la sesión. No cancela la sesión: un prompt recibido después se ejecuta, lo que preserva «Send now».
- El ejecutor espera el registro de cada prompt antes de continuar. La salida de los turnos sigue fluyendo en paralelo con el despacho y se acota a 128 tareas de prompt por conexión. Los comandos locales de prompt terminan dentro de su posición en la secuencia.
- Los manejadores consultan permisos, confianza y estado de sesión al ejecutar. Una revocación en curso bloquea el inicio de la siguiente solicitud de la cola. Los runtimes aplican el sandbox al arrancar una sesión nativa. La revocación invalida los handles afectados y cierra sus sesiones nativas para que una carga o un prompt vuelvan a aplicar la política. Si una revocación falla o un control tarda más de dos segundos, se cierra la conexión y se descarta el trabajo en espera.
- En EOF se cierra la admisión y se liberan los RPC pendientes hacia el cliente. El despacho y los turnos tienen un segundo para drenar. Después se cancelan y recogen los turnos pendientes, se cierran MCP y runtimes con tres segundos por etapa y se da al escritor un segundo para vaciar su cola antes de abortarlo. Los supervisores conservan la responsabilidad de terminar los procesos. El cierre explícito del almacenamiento corresponde a la etapa 4.

## Consecuencias

Una operación lenta retrasa las solicitudes ordinarias que llegaron después y deja libre el lector para controles y respuestas del cliente. El orden de ejecución y registro se conserva aunque la respuesta de un turno largo pueda llegar después de otra solicitud. El cambio se puede revertir sin migraciones.

## Actualización (2026-12-23 · fixes v0.5.1, Etapa 1)

- **Correlación y cancelación saliente:** cada RPC saliente pasa por una única correlación en `OutboundClientRpc`. El plazo cubre también la espera por espacio en la cola de salida. Si se abandona una solicitud encolada y pendiente, se emite `$/cancel_request` por esa misma cola y se descartan las respuestas tardías. El descarte del futuro usa un envío síncrono sin espera (`try_send`) cuando la conexión aún admite salida. El texto de error JSON-RPC devuelto por el cliente se descarta en el ingreso (solo se conserva el código numérico) para no propagar cadenas no confiables a avisos ni logs.
- **Ciclo de vida de permisos y reconstrucción:** los permisos interactivos se acotan a 64 por sesión. La cancelación (`session/cancel`, revocación en caliente y cierre de sesión) invalida sus decisiones antes de esperar al runtime o al almacenamiento. Las tarjetas sintéticas (`ws-escalate-*`, `ws-trust-*`, `mcp-call-*`) representan exclusivamente el acto de aprobación —no la ejecución posterior de la herramienta— y reciben un cierre terminal independiente (`status: completed` con título `"Permission granted"` al autorizar, o `status: failed` al rechazar/cancelar/fallar). Un intento que presentó un diálogo de permiso queda excluido de la reconstrucción automática (Regla 15).
- **Orden de revocación y auditoría:** en la revocación en caliente, el servidor invalida las esperas y las sesiones nativas activas bajo el lock de sesiones; la revocación en SQLite y el cierre de los adaptadores se ejecutan después de liberar ese lock. Las escrituras de confianza se serializan con la revocación de confianza, y los grants del broker se protegen mediante generación y el lock compartido entre gestor y broker. Una decisión de confianza persistente ya admitida por el worker de SQLite pertenece al workspace: cerrar la sesión cancela el turno y conserva esa decisión, mientras que revocar el workspace invalida la confianza persistente. En `permission_audit`, `escalation` y `escalation_session` registran la opción elegida por el usuario antes de aplicar los controles finales; una cancelación o validación posterior todavía puede denegar la operación.

## Actualización (2026-12-29 · E0, despacho por sesión previsto en E4 para v0.7.0)

La [arquitectura objetivo](../diagrams/01-arquitectura-objetivo.md) conserva
el lector libre y la cola de salida `OUTBOUND_QUEUE_CAPACITY = 128`. Esta tabla normativa clasifica primero
por tipo de trama y cubre los 13 métodos de petición.

| Trama | Métodos | Destino |
|---|---|---|
| Petición global | `initialize`, `auth/status`, `session/list`, `session/new`, `session/load`, `session/resume`, `session/fork`, `_nexus/subagent/spawn` y desconocidos (ERR_METHOD_NOT_FOUND) | GQ, incluso con sessionId |
| Petición de sesión | `session/prompt`, `session/set_title`, `session/set_config_option`, `session/set_mode`, `session/close` | SessionRegistry → FIFO de sesión (SQ) |
| Notificación de control | `session/cancel`, `_nexus/workspace/revoke`, alias obsoleto `nexus/workspace/revoke` | Directa, sin cola ni respuesta -32000 |
| Respuesta | Todas | OutboundClientRpc |

GQ conserva las 32 posiciones del despacho vigente. Cada SQ tiene 8 para
absorber ráfagas de cambios y prompts limitando la suma a 4096 posiciones.
Son constantes internas. El lector usa `try_send` y responde -32000 por
saturación de la cola afectada. Se preserva `MAX_PROMPT_TASKS = 128` por
conexión para acotar el trabajo conjunto. Cada consumidor pasa la barrera
del lock `revocation` antes de cada petición y espera el registro del prompt
antes de avanzar. El control conserva ese lock. El registro entrega el estado
de sesión sin retener su mutex durante esperas. El cierre respeta la FIFO,
recoge descendientes y es idempotente si el id ya salió. En EOF se detiene
la admisión y se recogen todos los consumidores dentro del plazo de drenaje.

### Implementación de E4, PR 3

El lector enruta las peticiones según la tabla anterior. Cada cola de sesión
usa el token de su sesión y los consumidores comparten el presupuesto de 128
tareas de prompt. Un cierre retira la cola del enrutado y cancela su token.
Si se vuelve a abrir ese identificador, el alta espera al drenaje del
consumidor anterior. Las peticiones de una sesión sin cola publicada van a la
cola global, que responde `unknown sessionId` (o `{}` a un cierre) y puede
esperar a stdout sin detener al lector.

### Implementación de E4, PR 4

El registro publica el estado lógico junto con la cola de cada sesión. Las
operaciones corrientes clonan la referencia bajo el lock del registro y
acceden al estado con su propio lock. Las transiciones que necesitan ambos
locks adquieren primero el del registro. Ninguno se conserva al esperar E/S
ni al consultar la jerarquía de subagentes. El lock de revocación sigue
serializando la vía de control.

En EOF se cancela el token raíz, incluido el observador de revocaciones.
El despacho drena los consumidores durante un segundo y aborta los que
siguen pendientes. Después espera, también durante un segundo como máximo,
la liberación de los permisos de tareas de prompt antes de cerrar los
servicios y SQLite.

### P-8 · B aceptada

Hoy `SessionSlots` limita a 512 sesiones nativas por adaptador. En ACP se
fija `MAX_LOGICAL_SESSIONS = 512` en SessionRegistry, para acotar colas y
consumidores incluso sin runtime. Un único método cubre new y load en
session_handlers, resume y fork en session_lifecycle y spawn en subagents.
Los subagentes cuentan. Load y resume de ids registrados no gastan cupo.
La comprobación de vacante y la reserva comparten sección crítica. Una guarda
RAII libera reservas fallidas y el cierre en cascada devuelve los cupos.
Es una constante interna, sin clave en el TOML de configuración ni cambio de
su versión. Se rechaza con `-32000 too many open sessions` antes de crear SQ
o consumidor, escribir en SQLite o abrir sesión nativa. Se anunciará en
CHANGELOG de v0.7.0.

Se descartan A (crecimiento ilimitado), C (versionar TOML para una cota interna),
D (SessionSlots solo cubre sesiones nativas) y E (expulsar inactivas pierde estado).

### Cancelación y P-7 · C aceptada

El árbol parte de la conexión, sigue por sesión y sesiones de subagentes,
turno y operación. Cancel y revocación en caliente cancelan los turnos activos
y encolados en ese instante en la sesión y descendientes. «Send now» recibe
un turno nuevo. Solo close, baja y EOF cancelan la sesión. El token de turno
sustituye al watch en el contexto de terminal, en el veto a `may_replay`
junto a actividad, entrega y `attempt.prompted()`, y como token ya cancelado
cuando falta turno activo.

ACP entrega el token de sesión al broker al emitir las credenciales. El
binding MCP es hijo de ese token y se cancela al cerrar la sesión o en EOF.
`revoke_workspace_hot` sigue revocando explícitamente los bindings afectados.
Cancelar un turno conserva el bearer HTTP, que también se reutiliza al
cambiar de runtime dentro de la misma sesión y raíz.

`PermissionAuthority::resolve_turn` entrega `ResolvedTurn`, un tipo de MCP
que contiene `McpTurnContext` y un hijo del token del turno. Solo las llamadas
mediadas a herramientas locales usan esa señal, junto al binding de sesión
y las señales por petición y por transporte HTTP. La admisión observa la
cancelación del turno para conservar la auditoría de cualquier commit ya
confirmado. La elicitación usa otro hijo del turno, conserva el plazo de
120 segundos y se descarta antes de llegar al cliente si el turno ya se
canceló o cerró, si la sesión no está en `Running` o si el runtime que la
pide no es el del turno activo. Liberar el turno al terminar
(`release_turn_slot`) también cancela su token, de modo que las llamadas MCP
y elicitaciones que aún lo conservan se cortan sin afectar a la sesión ni a
su binding. Cancelar una sola llamada (`notifications/cancelled`) corta solo
esa petición y conserva el turno.

Desde E2, `PermissionAuthority::resolve_turn` (su implementación de
`ToolEventRecorder`, que sustituye a `AcpMcpEventRecorder`) deniega y audita
`mcp_call_without_session_identity` y `mcp_call_without_active_turn` con el
mismo orden de comprobaciones: identidad, `cwd` igual a la raíz, turno en
`Running` y turno activo. `revalidate_approval` vuelve a resolver
tras la aprobación humana y usará el token vigente.
En mcp-bridge STDIO, NoopToolEventRecorder devuelve None y DenyOnAskPermissionGate
opera sin rama de turno. También se excluyen PROGRESSIVE_SEARCH_TOOL
(nexus_search_tools), PROGRESSIVE_DESCRIBE_TOOL (nexus_describe_tool),
SESSION_RECALL_TOOL (session_recall) y RESOLVE_PAYLOAD_REF_TOOL (resolve_payload_ref).

Se descartan A (PermissionGate exigiría tokio-util en core), B (trait propio
duplica cancelación) y D (injections_for_session sobrevive al turno).
Se preservan core/Cargo.toml y la independencia de mcp respecto de acp.
