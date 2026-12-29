# Architecture Decision Records (ADRs) — `kat0-nexus`

Registro vivo de decisiones arquitectónicas relevantes del proyecto.

| ID | Título | Estado |
|---|---|---|
| [ADR-0001](0001-workspace-modular-por-pilares.md) | Workspace Cargo modular por pilares y capas | Aceptada |
| [ADR-0002](0002-persistencia-sqlite-wal-fts5.md) | Persistencia local en SQLite WAL + FTS5 con fachada asíncrona | Aceptada |
| [ADR-0003](0003-mcp-local-individual-y-broker.md) | Gestión local de MCPs (servidores individuales locales o broker MCP local) e inyección por runtime | Aceptada |
| [ADR-0004](0004-workspace-permission-manager-y-cap-std.md) | Workspace Permission Manager, contención por descriptor (`cap-std`) y mediador bidireccional | Aceptada |
| [ADR-0005](0005-context-optimization-y-evaluacion-llmlingua2.md) | Context Optimization Engine, telemetría desagregada y evaluación local de LLMLingua-2 (Go/No-Go #5) | Aceptada |
| [ADR-0006](0006-esquema-final-nexus-toml-v010.md) | Esquema final de `kat0-nexus.toml` para MVP `v0.1.0` | Aceptada |
| [ADR-0007](0007-declarative-permission-rules-and-config-v2.md) | Reglas declarativas `[permissions.rules]`, evolución retrocompatible de `kat0-nexus.toml` (`schema_version = 2`) y aislamiento `acp-unstable-v2` | Aceptada |
| [ADR-0008](0008-multi-root-subagents-debug-log-and-acp-registry.md) | Workspaces multi-raíz (`WorkspaceRootSet`), subagentes acotados, inspector `--debug-log` y distribución ACP Registry | Aceptada |
| [ADR-0009](0009-raices-de-credenciales-y-archivos-de-control.md) | Raíces de credenciales y archivos de control de agentes | Aceptada |
| [ADR-0010](0010-despacho-acp-ordenado.md) | Despacho ACP ordenado y cierre acotado | Aceptada |
| [ADR-0011](0011-runtime-claude-code-stdio.md) | Runtime Claude Code por STDIO | Aceptada |
| [ADR-0012](0012-pipeline-redaccion-limite-spill.md) | Redacción, límites y persistencia de salidas | Aceptada |
| [ADR-0013](0013-permisos-sesion-y-modos-interactivos.md) | Permisos de sesión y modos interactivos | Aceptada |
| [ADR-0014](0014-mapa-archivos-handoff-e-indice-coacceso-workspace.md) | Mapa de archivos del handoff e índice de coacceso por workspace | Aceptada |
| [ADR-0015](0015-autoridad-de-permisos.md) | Autoridad de permisos, ticket y `ExecutionPermit` | Aceptada |
| [ADR-0016](0016-revocacion-entre-procesos.md) | Revocación entre procesos y admisión condicional | Aceptada |
