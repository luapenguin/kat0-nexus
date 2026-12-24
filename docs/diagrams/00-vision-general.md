# Visión general de `kat0-nexus` (v0.5.1)

> **Estado:** arquitectura **actual**, implementada en v0.5.1 y extraída del código. La evolución propuesta de concurrencia y permisos está en [arquitectura objetivo](01-arquitectura-objetivo.md), [máquina de estados](02-maquina-estados-permisos.md) y [admisión con auditoría obligatoria](03-admision-allowpersistent.md).

`kat0-nexus` se sitúa entre Zed (u otro cliente ACP) y los binarios oficiales de los agentes. Mantiene una sesión lógica compartida en SQLite para que varios runtimes continúen el mismo hilo sin repetir contexto. Media sus permisos y les ofrece herramientas MCP locales.

## 1. Crates del workspace

El grafo es acíclico (ADR-0001). `core` no depende de ningún otro crate del workspace ni hace E/S.

```mermaid
flowchart BT
  CORE["core<br/>tipos · configuración · reglas de permisos<br/>redacción · traits · sin E/S"]
  STORE["store<br/>SQLite WAL + FTS5 · migraciones v13<br/>hilo worker dedicado"]
  CTX["context<br/>handoffs · deduplicación · presupuesto<br/>compresión noop / lexical"]
  MCP["mcp<br/>gestor MCP local · broker loopback<br/>credenciales aisladas"]
  RT["runtimes<br/>adaptadores Codex · Agy · Claude<br/>supervisor · sandbox cap-std · drift Git"]
  ACP["acp<br/>servidor ACP frontal · ciclo de turnos<br/>permisos · subagentes · puentes"]
  CLI["cli<br/>binario kat0-nexus"]
  XT["xtask<br/>automatización de releases"]

  STORE --> CORE
  CTX --> CORE
  MCP --> CORE
  RT --> CORE
  ACP --> CORE & STORE & CTX & MCP & RT
  CLI --> ACP & CORE & STORE & CTX & MCP & RT
```

## 2. Componentes y fronteras

```mermaid
flowchart LR
  subgraph EDITOR["Cliente ACP"]
    ZED["Zed<br/>diálogos de permiso · buffers · Action Log"]
  end

  subgraph CLIP["Proceso CLI"]
    CLICMD["kat0-nexus doctor · session · workspace<br/>mcp · agents · models · context bench"]
  end

  subgraph NEXUS["Proceso kat0-nexus acp · uno por ventana de Zed"]
    direction TB
    SRV["Servidor ACP v1 STDIO<br/>dispatch ordenado (ADR-0010)<br/>sesiones lógicas · fork · resume"]
    TURN["Pipeline de turno<br/>drift · handoff · runtime nativo<br/>persistencia · checkpoints · métricas"]
    CTXE["Motor de contexto<br/>handoff incremental delimitado<br/>active_files · workspace_hints"]
    WPM["Workspace Permission Manager<br/>confianza por raíz · reglas deny · confirm · allow<br/>modos de sesión · grants de sesión"]
    SBX["Sandbox de workspace<br/>cap-std por descriptor<br/>o fs del cliente (fs_bridge)"]
    SUB["Subagentes<br/>child_policy dentro de parent_policy"]
    CAT["Catálogo de modelos<br/>descubrimiento y reintentos"]
    RED["Redacción de secretos<br/>antes de persistir o registrar"]
    DBG["Debug log opcional<br/>JSONL rotado 0600"]

    subgraph MCPL["Capa MCP local"]
      BRK["Broker MCP<br/>HTTP 127.0.0.1:0 con bearer por sesión<br/>o entrada SDK en el mismo proceso<br/>mcp_tool_grants · Ask"]
      CRED["Credenciales<br/>env · archivo 0600 · keyring · comando<br/>solo en memoria del broker"]
      MBR["mcp_bridge<br/>Ask hacia Zed · registro redactado"]
    end

    ADP["Adaptadores de runtime<br/>SessionSlots · JSON-RPC correlado<br/>grupos de procesos TERM → KILL"]
  end

  subgraph NATIVE["Runtimes oficiales · procesos hijos"]
    CODEX["codex app-server<br/>JSON-RPC STDIO"]
    AGY["agy acp --process-per-session<br/>ACP STDIO"]
    CLAUDE["claude -p<br/>stream-JSON · permission-prompt-tool"]
  end

  subgraph UPS["Servidores MCP locales"]
    MCPS["STDIO o HTTP loopback<br/>MCPHub opcional"]
  end

  subgraph DISK["Disco local · 0700 / 0600"]
    CFG["kat0-nexus.toml<br/>schema v2 · deny_unknown_fields"]
    DB["kat0-nexus.db · SQLite WAL + FTS5<br/>eventos append-only · checkpoints · payload_blobs<br/>políticas · permission_audit · mcp_tool_grants<br/>file_activity · workspace_memory · catálogo"]
    WS["Workspaces autorizados<br/>1 raíz principal + hasta 8 adicionales · Git"]
  end

  ZED <-- "ACP v1 STDIO" --> SRV
  SRV --> TURN
  SRV --> SUB --> TURN
  TURN --> CTXE
  TURN --> ADP
  ADP <--> CODEX & AGY & CLAUDE
  CODEX & AGY & CLAUDE -- "aprobaciones · fs · terminal" --> ADP
  ADP -- "operación del runtime" --> WPM
  WPM -- "Ask: session/request_permission" --> SRV
  WPM --> SBX --> WS
  SBX -. "fs_backend = client" .-> ZED
  CODEX & AGY -- "HTTP loopback · bearer efímero de sesión" --> BRK
  CLAUDE -- "transport = auto: mcp_message por el canal de control STDIO" --> ADP
  ADP -- "sdk_message en el mismo proceso, sin bearer" --> BRK
  BRK --> CRED
  BRK -- "Ask" --> MBR --> SRV
  BRK --> MCPS
  TURN --> RED --> DB
  WPM -- "auditoría separada del contexto" --> DB
  BRK -- "grants" --> DB
  CAT --> ADP
  SRV -. "opcional" .-> DBG
  CLICMD --> DB & CFG
  NEXUS -. "lee al arrancar" .-> CFG
  TURN -- "drift Git sin shell" --> WS
```

**Fronteras de confianza:**
- Los runtimes, las salidas MCP y otros agentes son **no confiables**. Nada de lo que devuelven puede cambiar políticas ni permisos.
- El permiso efectivo es la intersección `kat0-nexus ∩ runtime ∩ SO ∩ MCP`. `cwd` no autoriza nada.
- Las credenciales de los servidores MCP nunca salen del broker: no van a prompts, historial, logs, argumentos, entorno de los hijos ni SQLite. Lo único que puede llegar a un hijo es el **bearer efímero de sesión del broker**, que solo autentica contra el broker en loopback y se redacta en logs.
- `kat0-nexus` nunca modifica la configuración global de los agentes ni de Zed. Las herramientas MCP se inyectan por runtime, y la vía depende de `mcp.broker.transport`:

  | Runtime | `auto` (por defecto) | `http` | `stdio` |
  |---|---|---|---|
  | Codex | HTTP loopback · `bearer_token_env_var` en su entorno | igual | Puente STDIO |
  | Agy | HTTP loopback · bearer como cabecera en `mcpServers` de ACP | igual | Puente STDIO |
  | Claude | Servidor `{"type":"sdk"}` en `--mcp-config` con `--strict-mcp-config` · las llamadas viajan por el canal de control STDIO, sin URL ni bearer | HTTP loopback · bearer en su entorno | Puente STDIO |

  En modo `auto`, el adaptador de Claude valida cada `mcp_message` y lo entrega al broker con `McpManager::sdk_message`, dentro del mismo proceso.
- Cada ventana de Zed lanza un proceso independiente. Solo comparten SQLite, sin puertos fijos.

## 3. Flujo de un turno (`session/prompt`)

```mermaid
sequenceDiagram
  autonumber
  participant Z as Zed
  participant S as Servidor ACP
  participant T as Pipeline de turno
  participant C as context
  participant DB as SQLite
  participant A as Adaptador
  participant R as Runtime nativo
  participant P as Permisos y broker

  Z->>S: session/prompt
  S->>T: reserva el turno (FIFO por sesión)
  T->>T: capturar drift Git del workspace (sin shell)
  T->>DB: registrar WorkspaceDiff si cambió
  T->>DB: leer eventos desde el checkpoint confirmado
  T->>C: construir handoff incremental (presupuesto, dedup, compresión)
  C-->>T: paquete delimitado
  T->>DB: persistir handoff y UserPrompt redactado
  T->>A: obtener o reconstruir la sesión nativa
  A->>R: arrancar o reanudar (modelo, razonamiento, modo)
  T->>A: ejecutar el turno con el handoff
  loop streaming
    R-->>A: mensajes · tool calls · uso
    R->>P: aprobaciones · fs · terminal · tools MCP
    P->>Z: session/request_permission (si la política dice Ask)
    Z-->>P: decisión
    P-->>R: resultado mediado y auditado
    A-->>T: actualizaciones
    T-->>Z: session/update (Outbox acotado)
  end
  R-->>A: fin del turno
  T->>DB: persistir respuesta, tools y tareas
  T->>DB: avanzar checkpoint solo si el runtime confirmó
  T->>DB: métricas de tokens (estimados y reportados por separado)
  T-->>Z: usage_update y PromptResponse (stopReason)
```

## Notas

- **Una sola reconstrucción:** si el runtime pierde la sesión nativa a mitad de turno, el pipeline la reconstruye con un handoff completo una vez como máximo. Los efectos externos inciertos nunca se reintentan automáticamente.
- **Historial y vistas:** el historial original es *append-only*. Los handoffs comprimidos son vistas derivadas y nunca se presentan como mensajes del usuario. Las instrucciones, el código, los diffs, los comandos y los errores críticos no se comprimen con pérdida.
- **Compresión:** el backend por defecto es `noop`. El backend `lexical` es un clasificador heurístico local, no el modelo LLMLingua-2, que solo existe como referencia tras la *feature* `llmlingua-reference`.
- **Concurrencia actual:** el detalle de colas, locks y cancelación de v0.5.1 y su evolución propuesta están en el [diagrama 01](01-arquitectura-objetivo.md).
- **OpenCode** (`opencode acp`) está planificado y no aparece porque no está implementado.
