# ADR-0016 · Revocación entre procesos y admisión condicional

**Estado** · Aceptada el 2026-12-29. Implementada en E3 y publicada en v0.6.0.

## Contexto

Cada ventana y la CLI tienen memoria independiente. Borrar una fila inexistente
de confianza no deja rastro y un lock local no protege una aprobación de una
escritura desde otra conexión. SQLite será la fuente de orden compartida.

## Decisión

La migración transaccional v13 → v14 crea dos tablas sin reconstruir
revocaciones históricas.

- `revocation_counter(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL CHECK(seq>=0)) STRICT` arranca con (1,0).
- `workspace_revocations(workspace_root TEXT PRIMARY KEY, last_revocation_seq INTEGER NOT NULL) STRICT, WITHOUT ROWID` conserva solo la última revocación de cada raíz y nunca se purga.

El registro de v14 en `schema_migrations`, las dos tablas y la fila inicial se
confirman en la misma transacción de migración.

Las cinco escrituras de políticas toman `BEGIN IMMEDIATE` explícito por
transacción, incluso al conceder, para evitar promover una instantánea obsoleta
a escritura. Se conserva el comportamiento por defecto del resto de la conexión.
Incrementan la secuencia en la misma transacción `revoke_workspace_trust`,
`set_workspace_trust(Denied)`, `set_mcp_tool_grant(Deny)`, `revoke_mcp_tool_grant`
y `revoke_all_mcp_tool_grants`. Las dos primeras actualizan o insertan la raíz
incluso sin política previa. Las revocaciones de confianza y de grants MCP
avanzan la secuencia y se auditan aunque no eliminen filas. El cambio de
política, la secuencia y la auditoría se confirman juntos. Ante un fallo de
auditoría de `prompt_lazy_workspace_trust`, Denied mantiene el bloqueo local
y se comunica el error de persistencia.

### Admisión

1. Al abrir Ask se lee N de SQLite. La autoridad revalida épocas tras el diálogo.
   Para AllowOnce, AllowSession y AllowPersistent, tanto confianza de workspace
   como grants MCP, y toda escalación de auditoría obligatoria, se aplica el
   [diagrama 03](../diagrams/03-admision-allowpersistent.md) en el worker único.
   La transacción vive en un módulo propio, `crates/store/src/sqlite/admission.rs`
   (P-1 aprobada), separada de las escrituras sueltas de `policies.rs`.
2. Dentro de BEGIN IMMEDIATE se lee la secuencia. Si cambió, se buscan
   revocaciones posteriores a N sobre la ruta canónica de la operación y sus
   ancestros (en MCP sin ruta, raíz canónica del ticket). Si la ruta está
   fuera de la raíz efectiva, también se revalida esa raíz y sus ancestros
   con la misma sentencia. Un cambio ajeno permite continuar. Una secuencia
   menor que N (base más antigua o restaurada) se rechaza. La admisión
   comprueba los Deny vigentes aunque la secuencia coincida. La confianza
   persistente se consulta por la raíz efectiva exacta. Para MCP se comprueban
   ambas claves con `WHERE workspace_root = ?1 AND tool_name IN (?2, ?3)`,
   usando server/upstream y descriptor.name, con NULL en ?3 si coinciden.
3. Si quedó obsoleta, insertar `stale_rejected` y confirmar sin grant.
   Rechazada prevalece sobre una cancelación concurrente. Si sigue vigente,
   insertar auditoría y, si procede, confianza o grant persistente y confirmar.
   El INSERT de permission_audit pertenece a la transacción
   y reutiliza con `prepare_cached` el SQL de la auditoría individual. Se excluye
   `record_permission_audit` en autocommit. Cualquier fallo obligatorio
   revierte la transacción e impide ejecutar.
4. Al volver del worker se observa la cancelación. Tras confirmar se conserva
   el grant persistente y se añade `cancelled_after_commit` aparte si es posible.
   Cancelada impide ejecutar e instalar grants de sesión. Solo con vigencia
   se instala AllowSession y se consume el ticket. No se espera al cliente
   ni se realiza E/S externa dentro de la transacción. El worker vuelve a
   observar la cancelación tras confirmar, incluso si el transporte deja de
   esperar la respuesta. ACP también comprueba la vigencia antes de entregar
   el permiso o instalar un grant de sesión. La revocación local usa la
   auditoría de `store` y las épocas en memoria sin un mutex asíncrono de
   confianza. La propagación periódica entre ventanas corresponde a RC.
5. En el broker MCP, un error de SQLite al leer N o al admitir deniega la
   llamada, tanto en ACP como en el gate por defecto de `kat0-nexus mcp`, y
   el cliente recibe un mensaje genérico sin detalles de almacenamiento. Los
   métodos por defecto de `McpGrantStore` (`revocation_sequence` y
   `admit_mcp_permission`) también fallan cerrados, de modo que un backend que
   no los implemente nunca admite. Ambos gates auditan la llamada admitida
   como `permission_evaluated:{runtime}:mcp:{server}/{tool}:ticket={id}`,
   redactada antes de persistirse. Revocar grants MCP solo avanza la
   secuencia y no rechaza una aprobación en curso. La rechaza un Deny vigente
   o una revocación de la raíz o de sus ancestros.

En core, `CanonicalWorkspaceRoot::ancestors_bounded(&self, max_depth: usize) -> Result<Vec<&str>, CoreError>`
usa `Path::ancestors()`, incluyendo la propia ruta y contando `/` una sola
vez. `CanonicalWorkspaceRoot::new` no cambia: solo recorta la `/` final y no
colapsa `//` ni `.`. `Path::ancestors()` sí los ignora y devolvería cadenas que
no coinciden con las filas de SQLite. Con `/a/b/.` saltaría `/a/b`, y una
revocación o un Deny guardados en `/a/b` no se verían. Por eso
`ancestors_bounded` devuelve error, y la admisión deniega, si la ruta contiene
segmentos vacíos (`//`) o `.` (`/./` o `/.` final). `canonicalize` nunca los
produce. `CanonicalWorkspaceRoot::MAX_ANCESTOR_ENTRIES` fija 256 entradas
para acotar la memoria y el número de parámetros SQL. El helper aplica el
menor valor entre esa cota y `max_depth` y devuelve un error si la cadena
completa excede el límite. Una prueba de propiedad
compara pertenencia con `strictly_contains_lexical`, incluidas igualdad,
raíz y colisiones de prefijos, con aserciones explícitas para `//`, `/./` y
`/.` final. Una sentencia `prepare_cached` usa 256 parámetros IN con relleno
NULL para evitar variantes por profundidad.

### Frescura y propagación

Se lee directamente la fila de secuencia. `PRAGMA data_version` solo detecta
commits de otras conexiones y también cambia por eventos ajenos a permisos.
El proceso escritor actualiza su caché de revocación (RC) al confirmar.
Las reglas de lectura de RC dependen del camino:

- Admisión con auditoría obligatoria (`BEGIN IMMEDIATE`) y autorización que
  lee la confianza en el worker: la misma llamada lee la fila de secuencia, de
  modo que nunca usan una instantánea previa. La admisión posterior sin
  auditoría obligatoria reutiliza esa lectura. Mientras el ticket espera, lo
  cubre el refresco de 250 ms.
- Allow por política sin auditoría obligatoria, sin consultar la confianza en
  el worker: reutiliza la instantánea de RC si su lectura empezó hace como
  máximo 1 s, amortizando ráfagas. Si ha caducado, refrescar antes de admitir,
  y denegar si el refresco falla.
- Tickets pendientes: una tarea refresca RC cada 250 ms mientras exista
  alguno, para retirar diálogos en una fracción de segundo con cuatro
  consultas periódicas por segundo por proceso.
- Apertura de ticket: si la secuencia N leída supera la aplicada en RC, se
  aplican primero las revocaciones pendientes y se deniega si falla. Así la
  confianza y los grants resueltos para el ticket nunca son anteriores a N,
  tampoco con `persist_trust = false`, donde no hay lectura de confianza en el
  worker.

En todos los caminos, si RC supera N, revalidar en memoria la ruta y sus
ancestros y comprobar las restricciones aplicables. No basta comparar la raíz
exacta.

Al avanzar la secuencia, procesar las raíces posteriores al último valor
aplicado antes de publicar la nueva instantánea. Incrementar sus épocas,
invalidar confianza y grants de sesión y revocar tickets pendientes afectados
con `cancel_root` y auditoría `revoked_remote`.
Revalidar también restricciones MCP aunque no haya fila nueva de raíz.
Se elige limitar la propagación remota a la autoridad. Los turnos y sesiones
nativas en curso continúan, pues no se puede deshacer un efecto ya admitido.
La revocación local en caliente conserva su cancelación y retirada de handles.
Detener y recoger la tarea de RC antes de `store.shutdown()`.

Límites de la implementación:

- RC toma como línea base la secuencia vigente al abrir el primer ticket o
  refresco, sin reproducir el historial previo: una conexión nueva ya relee la
  confianza persistida.
- Cada refresco lee como máximo 16 páginas de 256 raíces. Una página truncada
  publica la secuencia de su última fila sin renovar la frescura. Si queda
  backlog, el refresco falla y la admisión se deniega.
- RC conserva hasta 1024 raíces revocadas. Al podar la más antigua eleva un
  suelo: un ticket abierto antes de él se considera revocado (fallo cerrado).
- Las restricciones MCP avanzan la secuencia sin fila de raíz. Si el salto de
  secuencia supera el número de valores distintos de raíz del delta, se
  retiran los grants MCP de sesión no denegatorios. La heurística solo puede
  sobrerreportar.
- La auditoría `revoked_remote:pending=N` solo se registra para raíces ajenas
  a la revocación local en curso y con tickets cancelados, pasando por el
  Redactor.

## Consecuencias

`kat0-nexus workspace revoke` afecta a ventanas abiertas incluso sin fila
previa. En ese caso informa «Workspace revocation recorded (no previous
trust)» en lugar de sugerir que no hubo efecto. `kat0-nexus mcp revoke`
también avanza la secuencia aunque no encuentre grants, y las ventanas
abiertas retiran sus aprobaciones MCP de sesión. Los tests de integración de
la CLI ejecutan el binario real contra una sesión ACP abierta sobre la misma
base WAL. El intervalo de 1 s es riesgo
residual para permisos sin auditoría obligatoria. Una base v14 requiere un
binario compatible. Antes de migrar se cerrarán las ventanas y se hará copia.

### Umbrales para E5

Tras E4 medir tres ejecuciones de 60 s con 32 sesiones concurrentes, prompts,
FTS5 y escritura de eventos. Registrar p50 y p99 de espera del worker. Evaluar
lectores WAL solo si p99 supera 25 ms en las tres (una décima del intervalo
de refresco). Evaluar el limitador de CPU por separado si al menos el 10 %
de tareas de CPU en `spawn_blocking` esperan más de 25 ms hasta empezar en
cada ejecución. Así se separa saturación sostenida de picos aislados y del
tiempo de cómputo. Son los criterios internos de decisión para E5.

### Decisión de E5

La espera p99 del escritor superó 25 ms en las tres corridas de la línea
base. La variante con lectores WAL redujo ese p99 a alrededor de 1 ms y
mejoró la latencia de búsqueda FTS5 y de prompt. La búsqueda FTS5, también
cuando se usa para recall o handoff, usa hasta cuatro conexiones de solo
lectura con colas acotadas. Cada búsqueda va al lector con menos búsquedas
en curso y usa una transacción breve. Las escrituras, los listados, las
lecturas de políticas y la auditoría siguen en la conexión escritora. Las
bases en memoria y las conexiones sin un lector WAL disponible resuelven
la búsqueda en el escritor. `StoreHealth::fts_readers` y
`kat0-nexus doctor` informan de cuántos lectores están activos.

La medición conserva la capacidad de caché de 16 y la admisión actual de
tareas de CPU a `spawn_blocking`. [Metodología y resultados](../benchmarks/e5/README.md)

El cambio no mejora todas las métricas. Se aceptan estas contrapartidas:

- **Mediana del escritor.** El p50 de la espera del escritor subió de
  unos 0,12 ms a 0,20–0,22 ms. La explicación probable es que los turnos
  ya no esperan detrás de las búsquedas y sus escrituras llegan más
  juntas. El aumento es inferior a 0,1 ms, queda muy lejos del umbral de
  25 ms y llega junto a una caída del p99 de 177–187 ms a menos de 1,1 ms.
- **Cola de los lectores.** Parte de la contención pasa a los lectores.
  Su espera registró un p99 de 197–238 ms, y un 43–46 % de las 2 011
  búsquedas de cada corrida esperó más de 25 ms. Ese p99 es unas cuatro
  veces el p99 de extremo a extremo de FTS5 (52 ms), lo que indica que la
  cola larga se concentra en las 91 búsquedas de handoff de cada corrida.
  Así, contribuye al p99 del prompt, de 544–587 ms frente a 872 ms en la
  línea base. Elegir el lector con menos carga en lugar de uno rotatorio
  no cambió estos valores, por lo que la cola procede de la profundidad
  de las ráfagas y no del reparto. Ampliar el pool o reservar un lector
  para el handoff solo se evaluará si una carga real lo justifica.
- **Cobertura de CPU.** La decisión sobre CPU se apoya solo en los dos
  puntos de `turn/handoff.rs`, con 155 muestras por corrida. Los otros
  siete puntos de CPU del plan no se ejercitaron: `commands.rs`,
  `permissions/authority.rs`, `redaction.rs`,
  `session_handlers/images.rs`, `terminal_output.rs` y los dos de
  `mcp/src/output.rs`. Queda como riesgo residual que alguno sature el
  pool bloqueante con cargas de imágenes, salidas de terminal o salidas
  MCP grandes. Si una medición posterior supera el umbral en esos puntos,
  la decisión del limitador de CPU deberá revisarse.
