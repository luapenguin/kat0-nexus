# Prácticas de ingeniería de `kat0-nexus`

Catálogo de referencia con 57 prácticas. Las reglas obligatorias y los comandos de verificación están en `AGENTS.md`; si hay discrepancias, prevalecen `AGENTS.md` y los [ADR](adr/README.md) aceptados.

Aplicar cada control en proporción al riesgo, sin sobreingeniería ni dependencias especulativas. Que una práctica figure aquí no significa que esté implementada: comprobarlo en el código. En particular, el binario comprime con un clasificador léxico heurístico, no con el modelo LLMLingua-2; las menciones al modelo, a sus pesos o a backends `ort`/`candle`/`tract` se refieren a trabajo opcional o futuro.

| Prioridad | Interpretación |
|---|---|
| Crítica | Control indispensable cuando existe el riesgo o la funcionalidad; bloquea integración o publicación. |
| Alta | Práctica recomendada desde el diseño o antes de liberar la funcionalidad. |
| Evolutiva | Incorporar cuando la complejidad, la carga, las mediciones o los requisitos lo justifiquen. |

## 1. Arquitectura y diseño de software

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 1 | Modularidad | Estructurar el proyecto en módulos o crates cohesivos en torno a los cuatro pilares (`Shared Session Engine`, `Centralized MCP Manager`, `Context Optimization Engine`, `Workspace Permission Manager`), `Native Runtime Manager`, servidor ACP frontal y CLI (`kat0-nexus`). | Alta |
| 2 | Alta cohesión y bajo acoplamiento | Mantener el dominio puro (eventos, estado de tareas, checkpoints, handoffs, presupuesto de tokens, evaluación de políticas) libre de transporte ACP/MCP/HTTP y de subprocesos; cero dependencias cíclicas. | Alta |
| 3 | Separación de responsabilidades (SoC) | Separar protocolo frontal (ACP hacia Zed), motor de sesión y handoff, persistencia local (SQLite + FTS5), broker MCP local, compresión de contexto y adaptadores de runtimes (`codex app-server`, `agy acp`, futuro `opencode acp`). | Alta |
| 4 | Escalabilidad evolutiva | Mantener un binario nativo local autocontenido y componible; no incorporar CRDT, replicación distribuida, colas ni servicios externos en el MVP si no existe necesidad demostrada. | Alta |
| 5 | Diseño orientado al dominio | Usar consistentemente el vocabulario del proyecto (`LogicalSession`, `RuntimeSession`, `SessionEvent`, `TaskState`, `Checkpoint`, `HandoffPackage`, `McpBroker`, `WorkspacePolicy`, `PermissionDecision`, `RuntimeAdapter`). | Alta |
| 6 | Inversión de dependencias | Abstraer runtimes externos, almacenamiento de sesiones, compresor de prompts (`PromptCompressor`) y adaptadores MCP detrás de *traits* acotados para probar el núcleo sin binarios ni pesos pesados. | Alta |
| 7 | Contratos y validación en los bordes | Validar `~/.config/kat0-nexus/kat0-nexus.toml`, parámetros ACP (`cwd`, `configOptions`), mensajes JSON-RPC, argumentos de herramientas MCP, políticas y paquetes de handoff; usar `deny_unknown_fields` en contratos propios y aplicar presupuestos acotados. | Crítica |
| 8 | Compatibilidad y evolución | Preservar estabilidad en la CLI (`kat0-nexus`), esquema de `kat0-nexus.toml`, migraciones SQLite y mapeo de capacidades ACP/MCP; documentar cambios en `README.md`, `CHANGELOG.md` y, si son decisiones de arquitectura, en `docs/adr/`. | Alta |
| 9 | Architecture Fitness Functions | Verificar compilación limpia del núcleo sin Node.js/Python/Go, jerarquía acíclica de dependencias (`cargo metadata`), separación entre almacenamiento de políticas/credenciales y contexto de modelos, y cumplimiento de `deny.toml`. | Alta |

## 2. Calidad del código y principios de ingeniería

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 10 | Type-Driven Design | Modelar invariantes con `struct`, `enum`, newtypes y constructores validados (`SessionId`, `RuntimeId`, `CanonicalWorkspaceRoot`, `PermissionDecision`, `TurnState`, `TokenBudget`, `HandoffPackage`). | Alta |
| 11 | SOLID adaptado a Rust | Favorecer responsabilidades acotadas, composición y *traits* pequeños (`RuntimeAdapter`, `SessionStore`, `PromptCompressor`, `CredentialProvider`, `SecretRedactor`) sin sobreabstraer antes de validar casos reales. | Alta |
| 12 | DRY con criterio | Centralizar redacción de secretos, validación de rutas canónicas, hashes de deduplicación (`blake3`) y manejo de errores; evitar duplicar lógica entre adaptadores ACP y App Server sin forzar abstracciones prematuras. | Alta |
| 13 | KISS y YAGNI | Elegir la solución más simple para los requisitos vigentes; evitar flags, adaptadores o dependencias especulativas. | Alta |
| 14 | Clean Code e idiomatic Rust | Nombres expresivos, visibilidad mínima, `rustfmt`, `clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings"`, `dbg_macro`/`todo`/`unimplemented` denegados, cero código muerto y cabecera `// SPDX-License-Identifier: AGPL-3.0-only`. | Alta |
| 15 | Seguridad de memoria y errores explícitos | `#![forbid(unsafe_code)]` en el código propio (aislando cualquier FFI eventual de inferencia tras *feature* dedicado), usar `Result`/`Option` y denegar `unwrap`/`expect`/`panic!` en todos los targets (incluidos tests). | Crítica |

## 3. Seguridad de `kat0-nexus`

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 16 | Secure by Design y Defense in Depth | Combinar controles en fronteras ACP, aislamiento de perfiles/configs, broker MCP, políticas de workspace, sandboxes nativos, redacción de secretos y persistencia local protegida (ver `SECURITY.md`). | Crítica |
| 17 | Threat Modeling y Secure by Default | Denegar por defecto acceso fuera de raíces autorizadas, `sudo`, credenciales personales, rutas duplicadas que eludan el broker MCP y herencia implícita de permisos entre workspaces o sesiones. | Crítica |
| 18 | Protección de autenticación nativa y cero proxy de inferencia | Conservar intactos los mecanismos oficiales de autenticación, suscripción e inferencia de `codex`, `agy` y futuros runtimes; nunca interceptar tráfico privado de inferencia, extraer tokens OAuth ni fusionar binarios externos. | Crítica |
| 19 | Endpoint local del MCP Broker endurecido | Aceptar solo servidores MCP locales (STDIO o *loopback*, ADR-0003) y mantener sus credenciales exclusivamente en el broker local (resueltas mediante `CredentialProvider`, nunca en prompts, historial, logs ni procesos hijos); enlazar solo a `127.0.0.1` en puerto efímero o STDIO aislado con autenticación por sesión y sin alterar `~/.codex/config.toml`, `~/.gemini/config/mcp_config.json` ni `context_servers` de Zed. | Crítica |
| 20 | Autorización de workspace, sandboxes y prevención de escapes | Tratar `cwd` como mero contexto, nunca como autorización ni sandbox; normalizar rutas canónicas, preferir operaciones acotadas por descriptor (`cap-std`), resolver *symlinks* y prevenir *TOCTOU*/escapes; calcular permiso efectivo como intersección (`kat0-nexus ∩ runtime ∩ SO ∩ MCPHub`) y blindar las políticas frente a *prompt injection* (inmutables ante salidas de agentes, resultados MCP o texto comprimido). | Crítica |
| 21 | Gestión y redacción de secretos | Envolver secretos con `secrecy`/`zeroize` y resolver credenciales de escritorio mediante `keyring` o alternativas seguras; usar redactores centralizados con `Debug` opaco, enmascarado *longest-first* antes de persistir o loguear y errores saneados; nunca entregar secretos al compresor LLMLingua-2 ni filtrarlos entre agentes en handoffs. | Crítica |
| 22 | Aislamiento de subprocesos, datos no confiables y compresión local | Invocar binarios oficiales mediante `tokio::process::Command` con argumentos separados (sin shell); delimitar salidas de herramientas MCP y agentes previos como datos no confiables en el handoff; ejecutar LLMLingua-2 localmente sin APIs generativas remotas. | Crítica |

## 4. Integridad de datos, sesiones y protocolos

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 23 | Integridad de sesiones, checkpoints y turnos | Mantener un identificador frontal ACP estable mapeado a sesiones nativas; registrar eventos en orden cronológico *append-only*; modelar estados de turno y avanzar checkpoints solo tras confirmación real del runtime, usando criterio conservador en caso contrario. | Crítica |
| 24 | Decodificación segura y cuotas acotadas | Acotar lectura por mensaje en ACP, App Server y MCP, tamaño de resultados de herramientas y presupuesto de handoff (`max_handoff_tokens`); rechazar entradas malformadas o sobredimensionadas sin agotar memoria. | Crítica |
| 25 | Versionado de esquemas y migraciones | Versionar explícitamente `kat0-nexus.toml`, el esquema SQLite (sesiones, eventos, checkpoints, políticas, auditoría) y el formato de handoffs mediante migraciones deterministas y seguras. | Alta |
| 26 | Persistencia segura en SQLite y concurrencia multi-instancia | Operar SQLite en `~/.local/share/kat0-nexus/` en modo WAL con `busy_timeout`, transacciones atómicas, índice FTS5 consistente y permisos restrictivos de archivo; soportar múltiples instancias concurrentes de Zed sin corrupción ni puertos fijos compartidos. | Crítica |
| 27 | Marcas de tiempo, revocación y ciclo de vida | Usar marcas de tiempo consistentes; conservar el historial original intacto separado de vistas comprimidas; respetar caducidad de confianza por sesión y revocación inmediata de permisos persistentes o credenciales MCPHub invalidando sesiones y conexiones afectadas. | Alta |
| 28 | Concurrencia controlada en protocolos y runtimes | Respetar `max_parallel_agents`, serializar cambios de runtime en el mismo hilo (finalizando o cancelando de forma segura el turno activo) y acotar canales asíncronos y buffers internos. | Alta |

## 5. Resiliencia y confiabilidad

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 29 | Fail Fast y validación de CLI/entorno | Validar sintaxis de `kat0-nexus.toml`, rutas de binarios, capacidades negociadas y disponibilidad del entorno mediante diagnósticos explícitos (`kat0-nexus doctor`) antes de abrir turnos activos. | Alta |
| 30 | Manejo uniforme de errores tipados | Modelar fallos con `thiserror` diferenciando errores de protocolo, runtime externo, autenticación/MCPHub, permisos denegados, compresión y almacenamiento; devolver mensajes claros y redactados. | Alta |
| 31 | Timeouts, cancelación e idempotencia segura | Aplicar timeouts configurables en arranque de runtimes, descubrimiento de modelos y llamadas MCP; soportar `session/cancel`; nunca reintentar automáticamente operaciones con efectos externos inciertos al cambiar de agente o recuperarse de un fallo. | Alta |
| 32 | Concurrencia acotada y backpressure | Acotar procesos hijos activos, conexiones del broker MCP, buffers de streaming ACP/App Server y colas de escritura en SQLite. | Alta |
| 33 | Apagado ordenado y aislamiento de procesos hijos | Aislar procesos hijos en grupos de procesos (en Unix con `process_group(0)` y señales vía `rustix::process` sin `unsafe`) y garantizar terminación ordenada (`SIGTERM` → gracia → `SIGKILL`) ante cierre o caída de Zed (`EOF` en `stdin`), evitando runtimes huérfanos. | Crítica |
| 34 | Degradación controlada | Si LLMLingua-2 falla, excede presupuesto o degrada referencias críticas, hacer *fallback* seguro a contexto íntegro dentro del presupuesto (`fallback = "uncompressed"` o recuperación por referencias); si un runtime pierde su sesión nativa o no soporta inyección MCP centralizada, reconstruir handoff conservador o marcarlo no soportado sin prometer continuidad ficticia. | Alta |

## 6. Rendimiento y empaquetado

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 35 | Medir antes de optimizar | Comparar siempre contra un *baseline* real sin optimización (latencia p95, RAM, bytes/tokens de handoff, tiempo de `session/new` y éxito de tareas) antes de elegir backend (`reference` vs `ort`/`candle`/`tract`) u optimizar rutas. | Alta |
| 36 | Presupuesto de recursos y artefactos del modelo | Controlar memoria del compresor local y del índice SQLite; documentar explícitamente requisitos, tamaño en disco, hashes SHA-256 y licencias de pesos (por ejemplo, el modelo multilingüe LLMLingua-2) antes de distribuirlos. | Alta |
| 37 | Uso eficiente de asincronía | Evitar bloquear el ejecutor Tokio con consultas SQLite síncronas o inferencia CPU de tokenizadores y modelos (delegar a `spawn_blocking` o hilos dedicados); descubrir modelos entre runtimes en paralelo con caché local invalidada por versión. | Alta |
| 38 | Distribución nativa limpia | Mantener el núcleo compilable como binario nativo único en Rust (e imagen OCI futura) sin requerir Node.js, Python ni Go; aislar backends de inferencia tras *feature flags* para conservar compilación y empaquetado ligeros. | Crítica |

## 7. Interfaz y experiencia de usuario (Zed / ACP y CLI)

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 39 | Consistencia de catálogo ACP y subcomandos CLI | Anunciar en `session/new` (`configOptions`) únicamente modelos y opciones de razonamiento descubiertos e identificados con su runtime y proveedor; mantener consistencia en la CLI (`acp`, `agents`, `models`, `session`, `workspace`, `doctor`). | Alta |
| 40 | Usabilidad y retroalimentación clara | Presentar solicitudes de permiso o escalaciones de forma clara en Zed (o en CLI cuando el cliente ACP no permita diálogo inicial), reportar revocaciones y mostrar métricas reales frente a estimaciones sin confundirlas con cuota de suscripción. | Alta |
| 41 | Gestión coherente del estado ACP ↔ sesiones nativas | Mantener un único hilo lógico visible en Zed al cambiar entre Codex, Antigravity y futuros runtimes (`session/set_config_option`, `session/update`, `session/load`), sin mostrar los paquetes internos de handoff como mensajes nuevos del usuario ni provocar recursión en el Event Store. | Alta |

## 8. Pruebas y aseguramiento de calidad

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 42 | Testability | Mantener puro el dominio (sesiones, checkpoints, handoffs, políticas, presupuestos) para pruebas unitarias rápidas; aislar SQLite, sockets/pipes y procesos con `tempfile`, `wiremock` (MCPHub simulado), `insta` (snapshots de handoffs/ACP) y runtimes simulados (mocks ACP/App Server/MCP). | Alta |
| 43 | Pruebas unitarias y de contrato | Cubrir esquema `kat0-nexus.toml`, migraciones SQLite/FTS5, deduplicación `blake3`, máquina de estados de turnos/checkpoints, clasificación de contenido crítico frente a compresible, evaluación de políticas de workspace y validación de rutas/argumentos. | Alta |
| 44 | Pruebas de integración con runtimes simulados y reales | Validar `Codex → Antigravity → Codex`, pérdida y reconstrucción de sesión nativa, broker MCP con perfiles limpios sin MCPHub preconfigurado, descubrimiento progresivo y múltiples instancias concurrentes en `tempfile`. | Alta |
| 45 | Pruebas E2E y benchmarks de compresión | Ejecutar pruebas de extremo a extremo con binarios reales (`codex`, `agy`, cliente ACP/Zed, MCPHub) marcadas explícitamente (`#[ignore]`) para validación dedicada, y benchmarks reproducibles de LLMLingua-2 en español, inglés y programación verificando retención de requisitos críticos. | Alta |
| 46 | Pruebas de seguridad | Probar cero fugas de credenciales MCPHub o secretos en procesos hijos, logs, prompts y SQLite; verificar rechazo de rutas fuera de workspace, escapes por *symlinks*, comandos destructivos/escalaciones, denegaciones no delegables entre adaptadores e intentos de *prompt injection* desde salidas MCP. | Crítica |
| 47 | Quality Gates | Bloquear cambios que fallen formato, Clippy (`-D warnings` y cero código muerto), rustdoc, pruebas unitarias/de contrato o `cargo deny --locked check`. | Alta |
| 48 | Property-Based y Fuzz Testing | Incorporar pruebas basadas en propiedades (p. ej. `proptest`, aún no incorporado) y fuzzing (de forma evolutiva al estabilizar parsers) sobre decodificadores JSON-RPC/TOML, normalización de rutas y políticas, reconstrucción de handoffs y chunking de compresión. | Evolutiva |

## 9. DevSecOps, cadena de suministro y reproducibilidad

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 49 | Configuración externalizada | Controlar configuración vía `~/.config/kat0-nexus/kat0-nexus.toml` (resuelta con `directories`), CLI y variables de entorno o almacenes de credenciales del SO (`token_env`, `token_file`, `keyring`); prohibir rutas personales locales o secretos hardcodeados en código, tests o ejemplos. | Crítica |
| 50 | Pipeline de verificación y release reproducible (`kat0-pipeline`) | **GitHub Actions ejecuta los workflows exportados por `kat0-pipeline` (`export-ci` desde `kat0-pipeline.toml` y `export-release` desde `release.toml` + `workflows/`), nunca editados a mano.** Definir toda la validación en `kat0-pipeline.toml` (`kat0-pipeline check --strict-portable` y `kat0-pipeline exec`) cubriendo formato, lint, rustdoc, pruebas deterministas y `cargo deny --locked check`, separando pruebas con binarios o suscripciones reales externas. | Alta |
| 51 | Seguridad de la cadena de suministro | Ejecutar `cargo deny --locked check` verificando las licencias permitidas por `deny.toml`, ausencia de crates *yanked*, vulnerabilidades conocidas y registros permitidos; auditar también licencias de pesos y tokenizadores de LLMLingua-2 antes de redistribuirlos. | Crítica |
| 52 | Builds reproducibles y trazables | Versionar `Cargo.lock`, compilar con `--locked`, incluir `LICENSE` (`AGPL-3.0-only`) y `README.md`, y publicar releases con `SHA256SUMS.txt`. | Alta |
| 53 | Diagnóstico con privacidad | Usar `tracing` estructurado y soporte de trazado de protocolo redactado para depuración ACP/App Server/MCP sin filtrar credenciales ni secretos de sesión. | Crítica |

## 10. Documentación y mantenimiento

| N.º | Buena práctica | Aplicación y objetivo en `kat0-nexus` | Prioridad |
|---:|---|---|---|
| 54 | Documentación viva | Mantener sincronizados `docs/adr/`, `README.md`, `SECURITY.md`, `CHANGELOG.md` y rustdoc (`-D warnings`), distinguiendo claramente requisitos propuestos de funcionalidad implementada y verificada; mantener siempre `README.md`, `SECURITY.md` y `CHANGELOG.md` estrictamente en **inglés**. | Alta |
| 55 | Gestión de deuda técnica | Retirar código temporal o experimental descartado respaldando cada refactorización con pruebas de regresión. | Alta |
| 56 | Mantenimiento y mejora continua | Validar los riesgos de interoperabilidad con pruebas reales antes de ampliar alcance; gestionar vulnerabilidades de forma responsable y mantener trazabilidad en decisiones técnicas (ADRs). | Alta |
| 57 | Ciclo de vida de dependencias | Revisar mantenimiento, licencias y compatibilidad de `agent-client-protocol`, `rmcp`, `rusqlite`, `cap-std` y candidatos de inferencia (`ort`, `candle`, `tract`, `tokenizers`) frente a cambios de protocolo en Codex App Server, Antigravity ACP y MCPHub. | Alta |
