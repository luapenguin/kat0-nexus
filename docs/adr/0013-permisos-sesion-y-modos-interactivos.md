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
Las alertas Unicode, escrituras de control de agentes, operaciones externas salvo la excepción MCP cualificada,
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

## Actualización (fixes v0.5.1, Etapa 2)

- **Espera humana sin cortes cortos y cota defensiva (`8 h`):** se eliminan los
  cortes fijos de `120 s` y `108 s` para `session/request_permission`. Las
  aprobaciones de un mismo intento comparten una cota defensiva acumulada de
  `8 h` (`MAX_INTERACTIVE_APPROVAL_WAIT`) calculada como unión exacta de
  intervalos mediante `std::sync::Mutex<HumanWaitTracker>` + `watch::Sender<u64>`.
  Al agotarse la cota defensiva, se invoca `cancel_session` para cancelar todas
  las solicitudes pendientes de la sesión, emitir `$/cancel_request` y cerrar
  las tarjetas sintéticas como `failed`. Los plazos de `fs/*` (`30 s`) y
  `elicitation/create` (`120 s`) conservan un único vencimiento absoluto.
- **Pausa de relojes de turno:** `PauseAwareBudget` descuenta la unión exacta de
  espera humana sobre `idle`, `max_total` y `CODEX_RPC_TIMEOUT` (`turn/start`)
  en Codex, Antigravity y Claude. Una vez agotado el presupuesto de trabajo, el
  vencimiento es irreversible.
- **Broker MCP HTTP (timeout por fase, desconexión, cupos y cancelación sin estado):**
  - En `rmcp 3.13.0`, las peticiones que negocian la versión `2026-07-28`
    (`_meta["io.modelcontextprotocol/protocolVersion"]`) se sirven siempre en
    modo sin estado y difieren las cabeceras HTTP hasta el primer mensaje del
    *handler*. Por ello, `require_local_auth` mantiene el timeout
    `broker_budget + BROKER_RESPONSE_GRACE` para la lectura del cuerpo `POST` y
    para los métodos que no son `tools/call` (`initialize`, `tools/list`,
    `ping`, etc.), mientras que `tools/call` queda exento del timeout exterior
    y acotado internamente por `broker_budget` (fase previa, post-aprobación y
    upstream) más la cota defensiva de `8 h` durante la espera humana.
  - En modo de producción sin estado (`start_scoped()`, `LocalSessionManager::default()`
    sin *event store*), `rmcp 3.13.0` envuelve la respuesta con
    `CancelOnDisconnect`, por lo que tanto el aborto pre-cabeceras como el
    cierre del cuerpo SSE post-cabeceras cancelan `RequestContext.ct`,
    descartan la aprobación pendiente con `0` invocaciones upstream y liberan
    el cupo. En ambos modos (`start` y `start_scoped`), `notifications/cancelled`
    (correlacionado por hash del token Bearer) y la revocación cancelan de
    inmediato.
  - La concurrencia HTTP se aplica *fail-fast* con `503 Service Unavailable`
    (`"local MCP broker overloaded"`) sin capa exterior que encole peticiones
    (se elimina `ConcurrencyLimitLayer`, que en `tower 0.5` encola en
    `poll_ready` y bloquearía el broker entero si 64 peticiones negociadas
    `2026-07-28` retuvieran las cabeceras):
    - `tools/call` está acotado a 64 cupos por `InflightHttpRequests` +
      `McpBrokerService::inflight_calls` (rechazo inmediato `503` al saturarse).
    - `notifications/cancelled` no consume cupo de clase, de modo que un
      cliente puede cancelar aprobaciones abiertas aunque `tools/call` y
      `control_slots` estén saturados.
    - Toda petición `POST` autenticada toma antes de `to_bytes` un permiso
      *fail-fast* de `ingress_slots` (`MAX_BROKER_INGRESS_READS = 64`) mientras
      se almacena y parsea su cuerpo. Así la memoria de entrada queda acotada
      a `64 × max_body_bytes`, la misma cota que ofrecía la capa global
      retirada. `notifications/cancelled` conserva ese permiso durante su
      despacho (breve y sin bloqueo), lo que acota también las cancelaciones;
      el resto lo libera nada más leer el cuerpo. Las peticiones no
      autenticadas se rechazan antes y nunca consumen permiso. Si 64 clientes
      autenticados retienen cuerpos lentos, las cancelaciones reciben `503`
      hasta que se liberen permisos (como máximo, `broker_budget +
      BROKER_RESPONSE_GRACE`), por desconexión o por revocación.
    - El resto de métodos (`initialize`, `tools/list`, `ping`, etc.) usa un
      semáforo independiente `control_slots` (64 cupos, `try_acquire_owned()`,
      rechazo inmediato `503`) más el timeout `broker_budget + BROKER_RESPONSE_GRACE`.
    - **Riesgo residual en clientes headless:** un cliente desatendido que nunca
      responda un diálogo mantiene ocupado 1/64 cupos de `tools/call` hasta
      revocación, cancelación o vencimiento de la cota defensiva de `8 h`.
  - Tras recibir la aprobación humana, el broker revalida turno, confianza,
    política efectiva y `Deny` persistido (*fail-closed* ante error de lectura
    SQLite) antes de instalar grants, comprobando `is_live()` antes de mutar
    autorizaciones y cerrando la tarjeta sintética mediante `finish(bool)` con
    el estado final real (`completed` o `failed`). Se acepta como riesgo
    residual la ventana entre `is_live()` y `finish(true)`: no está cerrada por
    un lock compartido e incluye la E/S de SQLite en `AllowPersistent`, por lo
    que si el turno termina justo durante esa ventana un grant
    (`AllowSession`/`AllowPersistent`) puede quedar instalado aunque la llamada
    responda `"expired"`.
  - **Limitaciones aceptadas del middleware HTTP de cancelación:** en modo
    sin estado (`start_scoped()`, `legacy_session_mode = false`),
    `require_local_auth` almacena en memoria el cuerpo `POST` hasta
    `max_body_bytes` y realiza un parseo JSON previo al de `rmcp` para
    correlacionar `tools/call` y `notifications/cancelled` por hash del token
    Bearer; los lotes (*batches*) JSON-RPC no registran cancelación individual.

## Mediación nativa de MCP y tarjetas de permiso (etapa 3)

La única excepción para operaciones externas es una invocación MCP nativa con
servidor y herramienta válidos. La clave incluye el runtime y ambos nombres,
dentro de la sesión y la raíz canónica. Solo se ofrece y consulta en sesiones
principales con confianza de sesión o persistente, perfil compatible, permiso
del runtime, sin regla coincidente ni alerta Unicode. Siguen excluidos el acceso
de red directo, las rutas externas, los archivos protegidos y los comandos
destructivos. Un subagente queda sujeto a los límites de sus ancestros.

El gestor conserva como máximo 128 decisiones por sesión en memoria. Antes
de aplicar una decisión de sesión o autorizar una llamada sensible o externa,
deben quedar registradas la elección solicitada, si la hubo, y la evaluación
final. La etiqueta `mcp:servidor/herramienta` omite los argumentos. Se conserva
el esquema v13. El broker mantiene su propia autorización, incluso cuando
Antigravity ya obtuvo permiso para invocar el intermediario.

El identificador de tarjeta solo vincula la presentación durante un intento.
La cola confirma el despacho del anuncio antes de reutilizar un ID abierto
e inequívoco de la misma sesión y runtime. La tarjeta nativa conserva su cierre
en el flujo de eventos. El diálogo solo cierra las tarjetas que crea.
Una alerta Unicode o una operación protegida usa siempre una tarjeta propia,
porque la tarjeta reutilizada conserva el título del runtime y ocultaría la
advertencia.
Como ese título puede ser solo el nombre de la herramienta (`Bash` en Claude),
al reutilizar la tarjeta de un comando o de una herramienta MCP la solicitud
añade la descripción exacta de la operación como `content`, sin cambiar el
título, el `kind` ni el `status`. Las tarjetas de archivos no reciben
`content`, porque sustituiría su diff y sus ubicaciones.

Una respuesta pendiente solo se invalida al revocar su propia sesión o raíz.
El gestor recuerda como máximo las últimas 64 revocaciones. Si la instantánea
de una respuesta es anterior a ese historial, se deniega.

## Nota de alcance (fixes v0.5.1, Etapa 4)

Las actualizaciones de las etapas 2 y 3 cierran el alcance de este ADR en
`v0.5.1`. No cambian el esquema SQLite (v13) ni la configuración (esquemas 1
y 2), así que no hace falta migrar. Al sustituir `ConcurrencyLimitLayer` por
los cupos *fail-fast* del broker, `kat0-nexus-mcp` deja de depender
directamente de `tower`, que solo queda como dependencia transitiva de `axum`
y `reqwest`. ADR-0010 se revisó y no cambia: su plazo de cola de salida sigue
rigiendo las RPC salientes, mientras que la espera humana de
`session/request_permission` queda sujeta a la cota defensiva de `8 h`
descrita aquí.

## Actualización (2026-12-29 · E0, admisión prevista en E3)

La comprobación de `is_live()` y la finalización con `finish(true)` dejan
una ventana para cancelar el turno o cambiar un Deny desde otra conexión.
La [admisión transaccional](0016-revocacion-entre-procesos.md) fijará el
orden entre revocación, auditoría y grant. Una cancelación observada tras
confirmar impedirá ejecutar y conceder acceso de sesión. El grant persistente
confirmado pertenece al workspace y conserva su auditoría.

## Actualización (2026-12-30 · E3, ventana cerrada)

La ventana descrita en la actualización anterior queda cerrada. La admisión
transaccional de [ADR-0016](0016-revocacion-entre-procesos.md) revalida en la
misma transacción la secuencia de revocación, las raíces ancestras revocadas
y los Deny persistidos antes de escribir auditoría y grant. Una aprobación
obsoleta se audita como `stale_rejected` y no guarda grant. Una cancelación
observada tras confirmar impide ejecutar y conceder acceso de sesión, mientras
que el grant persistente ya confirmado pertenece al workspace y conserva su
auditoría. Las revocaciones de otros procesos, como `kat0-nexus workspace
revoke`, retiran la confianza de sesión y cancelan los diálogos pendientes de
las ventanas abiertas. El único riesgo residual es el intervalo de frescura de
1 s de ADR-0016 para permisos sin auditoría obligatoria.
