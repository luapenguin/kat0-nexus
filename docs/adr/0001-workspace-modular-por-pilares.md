# ADR-0001: Workspace Cargo modular por pilares y capas

- **Estado:** Aceptada
- **Fecha:** 2026-12-09

## Contexto

`kat0-nexus` integra cuatro pilares con perfiles de dependencias y riesgos distintos: dominio de sesiones/políticas, persistencia SQLite, optimización de contexto (con compresión léxica heurística opcional), broker MCP hacia MCPHub, gestión de runtimes nativos y servidor frontal ACP/CLI. Un crate monolítico mezclaría dependencias de I/O, red o inferencia pesada con el dominio puro, ralentizando compilación y pruebas y dificultando la verificación de fronteras de seguridad.

## Decisión

Estructurar el repositorio como un **Cargo Workspace** (`Edition 2024`, `resolver = "3"`, `rust-version = "1.89"`) organizado por capas estrictamente acíclicas:

- **Capa 0/1 (Dominio y ensamblado de contexto, sin Tokio):**
  - `kat0-nexus-core`: tipos validados, configuración estricta (`#[serde(deny_unknown_fields)]`), álgebra de permisos, redacción de secretos, límites de payload y traits de inversión de dependencias.
  - `kat0-nexus-context`: selección incremental, deduplicación `blake3`, ensamblado puro de handoffs y abstracción `PromptCompressor`. Las mediciones de memoria para benchmarks y telemetría leen `VmHWM` de `/proc/self/status` en Linux. El backend de referencia tras la feature `llmlingua-reference` admite un subproceso configurable para evaluaciones controladas.
- **Capa 2 (I/O, protocolos y subprocesos):**
  - `kat0-nexus-store`: persistencia SQLite WAL + FTS5 y fachada asíncrona.
  - `kat0-nexus-mcp`: broker MCP local, credenciales y política de herramientas.
  - `kat0-nexus-runtimes`: adaptadores y supervisor de procesos nativos.
  - `kat0-nexus-acp`: servidor ACP frontal desacoplado del binario CLI.
- **Capa 3 (Adaptador de entrada, *sink*):**
  - `kat0-nexus` (`crates/cli`): binario CLI/ACP que compone los crates inferiores sin ser dependido por ninguno.

Las dependencias internas apuntan hacia capas inferiores o, dentro de la Capa 2, desde ACP hacia los adaptadores de persistencia, MCP y runtimes. El grafo es acíclico. Todos los crates heredan `[workspace.lints]` con `#![forbid(unsafe_code)]`, `missing_docs = "deny"`, `dead_code = "deny"` y denegación de `unwrap`/`expect`/`panic!`.

El transporte JSON-RPC compartido de `kat0-nexus-runtimes` separa la lectura acotada de las salidas del proceso, la escritura serializada en su entrada y la correlación de mensajes. Una sola solicitud saliente espera respuesta por conexión a la vez. El lector sigue atendiendo notificaciones y solicitudes del runtime durante esa espera. El supervisor conserva la gestión del entorno y del grupo de procesos.

## Consecuencias

- **Positivas:** pruebas unitarias instantáneas del dominio puro; aislamiento futuro de dependencias pesadas de ML tras *feature flags* o crate dedicado; verificación mecánica de fronteras con `cargo metadata` y `rust-code-mcp-forbidden_dependency_check`.
- **Costes:** requiere mantener `[workspace.dependencies]` sincronizado y cuidar la visibilidad mínima (`pub` vs `pub(crate)`) para evitar APIs públicas muertas.

## Verificación

- `cargo metadata --locked --no-deps --format-version 1`
- `rust-code-mcp-forbidden_dependency_check` (0 violaciones)
- `codebase-memory-mcp-get_architecture` (0 ciclos)
