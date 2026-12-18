# ADR-0001: Workspace Cargo modular por pilares y capas

- **Estado:** Aceptada
- **Fecha:** 2026-12-09

## Contexto

`kat0-nexus` integra cuatro pilares con perfiles de dependencias y riesgos distintos: dominio de sesiones/políticas, persistencia SQLite, optimización de contexto (eventualmente con inferencia local de LLMLingua-2), broker MCP hacia MCPHub, gestión de runtimes nativos y servidor frontal ACP/CLI. Un crate monolítico mezclaría dependencias de I/O, red o inferencia pesada con el dominio puro, ralentizando compilación y pruebas y dificultando la verificación de fronteras de seguridad.

## Decisión

Estructurar el repositorio como un **Cargo Workspace** (`Edition 2024`, `resolver = "3"`, `rust-version = "1.89"`) organizado por capas estrictamente acíclicas:

- **Capa 0/1 (Dominio puro, sin I/O ni Tokio):**
  - `kat0-nexus-core`: tipos validados, configuración estricta (`#[serde(deny_unknown_fields)]`), álgebra de permisos, redacción de secretos, límites de payload y traits de inversión de dependencias.
  - `kat0-nexus-context`: selección incremental, deduplicación `blake3`, ensamblado de handoffs y abstracción `PromptCompressor`.
- **Capa 2 (I/O, protocolos y subprocesos):**
  - `kat0-nexus-store`: persistencia SQLite WAL + FTS5 y fachada asíncrona.
  - `kat0-nexus-mcp`: broker MCP local, credenciales y política de herramientas.
  - `kat0-nexus-runtimes`: adaptadores y supervisor de procesos nativos.
  - `kat0-nexus-acp`: servidor ACP frontal desacoplado del binario CLI.
- **Capa 3 (Adaptador de entrada, *sink*):**
  - `kat0-nexus` (`crates/cli`): binario CLI/ACP que compone los crates inferiores sin ser dependido por ninguno.

Todas las dependencias de crates internos apuntan exclusivamente hacia capas inferiores (`Capa 3 → Capa 2 → Capa 1 → Capa 0`). Todos los crates heredan `[workspace.lints]` con `#![forbid(unsafe_code)]`, `missing_docs = "deny"`, `dead_code = "deny"` y denegación de `unwrap`/`expect`/`panic!`.

## Consecuencias

- **Positivas:** pruebas unitarias instantáneas del dominio puro; aislamiento futuro de dependencias pesadas de ML tras *feature flags* o crate dedicado; verificación mecánica de fronteras con `cargo metadata` y `rust-code-mcp-forbidden_dependency_check`.
- **Costes:** requiere mantener `[workspace.dependencies]` sincronizado y cuidar la visibilidad mínima (`pub` vs `pub(crate)`) para evitar APIs públicas muertas.

## Verificación

- `cargo metadata --locked --no-deps --format-version 1`
- `rust-code-mcp-forbidden_dependency_check` (0 violaciones)
- `codebase-memory-mcp-get_architecture` (0 ciclos)
