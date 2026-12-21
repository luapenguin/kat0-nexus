# ADR-0002: Persistencia local en SQLite WAL + FTS5 con fachada asíncrona

- **Estado:** Aceptada
- **Fecha:** 2026-12-09

## Contexto

`kat0-nexus` necesita persistir localmente historial *append-only*, checkpoints conservadores, estado de tareas, snapshots de *workspace drift*, salidas extensas referenciables, caché de catálogo de modelos, métricas de tokens y políticas/auditoría de permisos, soportando múltiples ventanas concurrentes de Zed sin requerir servicios de base de datos externos ni dependencias fuera del binario nativo.

## Decisión

1. Usar **SQLite** embebido mediante `rusqlite` (`default-features = false`, `features = ["bundled"]`, que incluye **FTS5** de forma autocontenida).
2. Configurar siempre `PRAGMA foreign_keys = ON`, `trusted_schema = OFF`, `busy_timeout = 5000ms` y, en bases en disco, `journal_mode = WAL` + `synchronous = NORMAL` para concurrencia segura entre múltiples instancias locales.
3. Aplicar permisos restrictivos en Unix al directorio de datos (`0700`) y a los archivos de base de datos, WAL y SHM (`0600`).
4. Aislar estrictamente las tablas de políticas y auditoría (`workspace_policies`, `mcp_tool_grants`, `permission_audit`) de las tablas de contexto entregadas a los modelos (`session_events`, `session_events_fts`, `payload_blobs`).
5. Versionar el esquema mediante migraciones deterministas y transaccionales (`schema_migrations`: v1 núcleo de sesiones/checkpoints/trust; v2 `runtime_sessions`, `task_state`, `workspace_snapshots`, `payload_blobs`, `mcp_tool_grants`, `token_metrics`, `model_cache`; v9 `session_blob_links`, que registra qué sesión posee cada payload, y `plan_snapshots`, que conserva el plan vigente en cada evento para los forks). La migración preserva los eventos y blobs históricos. La resolución de un payload exige un vínculo de propiedad registrado al persistir el blob o heredado de un fork. V8 carecía de ese registro.
6. Exponer `AsyncSqliteStore` respaldado por un hilo dedicado con canal acotado (`tokio::sync::mpsc::channel`) para nunca bloquear los hilos del reactor Tokio ni sostener bloqueos a través de `.await`.
7. Ejecutar `PRAGMA optimize=0x10002` al iniciar ACP y `PRAGMA optimize` en el hilo SQLite antes de cerrar la conexión. Al terminar ACP, colocar el cierre después de todas las operaciones aceptadas en el canal, rechazar trabajo nuevo y esperar la confirmación hasta un plazo acotado. El hilo sigue drenando si vence el plazo.
8. Consultar la última métrica de sesión por `metric_id DESC LIMIT 1` con el índice existente `idx_token_metrics_session`. La recuperación del último uso real también filtra por runtime y dato reportado dentro del rango de la sesión.

9. Establecer `journal_size_limit = 67108864` por conexión en disco para limitar el espacio retenido tras un reinicio del WAL. Las transacciones y los lectores activos pueden hacer que el WAL supere temporalmente ese tamaño. Se conserva el comportamiento de checkpoint de SQLite.
10. Añadir en la migración transaccional v10 el índice `idx_sessions_updated` para paginar por `(updated_at_ms DESC, session_id DESC)` sin ordenar toda la tabla. La CLI incluye sesiones sin directorio de trabajo. ACP conserva el requisito de directorio al paginar.
11. Añadir en la migración transaccional v11 dos columnas anulables de caché de entrada a `token_metrics`. Cada contador refleja exclusivamente lo reportado por el runtime. Las filas anteriores conservan sus métricas y reciben `NULL` para ambos contadores.

## Consecuencias

- **Positivas:** cero dependencias externas en tiempo de ejecución; compilación offline reproducible; búsqueda FTS5 nativa; backpressure explícito y cierre verificable de la conexión ACP.
- **Costes:** una única cola escritora local no ofrece replicación distribuida (decisión deliberada para el MVP; DeltaDB o CRDT solo se evaluarán si surge necesidad concreta en etapas posteriores).

## Verificación

- Tests unitarios y de migración v1→v2, persistencia tras reapertura, concurrencia multi-conexión en modo WAL sobre `tempfile` y permisos Unix `0700`/`0600` en `kat0-nexus-store`.
- `EXPLAIN QUERY PLAN` verifica el índice de ambas consultas de última métrica. Las pruebas de cierre cubren la cola llena, la persistencia de operaciones aceptadas y otra conexión que sigue usando el archivo.
- Las pruebas de `kat0-nexus-store` verifican los PRAGMA por conexión, los permisos de los tres archivos, la actualización de v9 a v10 y los planes de consulta sobre `sessions`, `session_events`, `session_blob_links`, `workspace_snapshots`, `permission_audit` y `session_events_fts`.
