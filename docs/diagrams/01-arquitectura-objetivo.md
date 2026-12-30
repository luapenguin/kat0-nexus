# Arquitectura objetivo: planos y componentes

> **Estado:** propuesta, no implementada. Los elementos marcados con ★ son nuevos; el resto existe en v0.5.1. Los nodos con borde discontinuo son **opcionales** y solo se añaden si se mide contención. Ver también [máquina de estados](02-maquina-estados-permisos.md) y [admisión con auditoría obligatoria](03-admision-allowpersistent.md).

Cada ventana de Zed lanza su propio proceso `kat0-nexus acp`; la CLI es otro proceso. Solo comparten la base SQLite, que es la fuente de verdad de la confianza, los grants y las revocaciones.

```mermaid
flowchart TB
  subgraph EXT["Procesos externos"]
    Z1["Zed · ventana A"]
    Z2["Zed · ventana B"]
    CLI["CLI kat0-nexus<br/>workspace revoke · session · mcp<br/>(no habla ACP)"]
  end

  subgraph P1["Proceso kat0-nexus acp · ventana A"]
    direction TB

    subgraph T["① Transporte · acp"]
      RD["Reader<br/>líneas acotadas · nunca espera al encolar"]
      WR["Writer<br/>cola de salida 128"]
      ORPC["OutboundClientRpc<br/>id → oneshot · $/cancel_request"]
    end

    subgraph C["② Control fuera de banda · acp"]
      CT["★ Árbol de CancellationToken<br/>conexión → sesión → subagente / turno → operación"]
      HR["Revocación en caliente<br/>≤ 2 s · si falla, cierra la conexión"]
    end

    subgraph O["③ Orquestación · acp"]
      GQ[["★ Cola global<br/>initialize · session/new · session/load"]]
      REG["★ SessionRegistry<br/>std::sync::Mutex · sessionId → Sender"]
      SQ[["★ Cola FIFO por sesión · acotada<br/>prompt · config de sesión · session/close"]]
      SST["★ Estado por sesión<br/>lock propio · TurnLifecycle"]
      TP["Pipeline de turno<br/>reserva · handoff · Outbox ≤ 8 MiB"]
    end

    subgraph A["④ Autoridad de permisos"]
      GATE["★ trait PermissionGate · core<br/>implementado en acp, inyectado en mcp y runtimes"]
      PA["★ PermissionAuthority · acp<br/>síncrona · nunca await con lock"]
      PC["★ PolicyCore · core<br/>máquina de estados pura · epochs · tickets"]
      RC["★ Caché de global_revocation_seq<br/>frescura máxima fijada en el ADR<br/>el proceso que revoca la actualiza al momento<br/>al refrescar: raíces revocadas en otro proceso"]
      EP["★ ExecutionPermit · genérico en K · core<br/>K = FsWrite · Command · McpCall …<br/>!Clone · !Copy · constructor privado de PolicyCore"]
    end

    subgraph G["⑤ Puertas"]
      MG["Puerta mediada<br/>WorkspaceSandbox · fs_bridge<br/>cap-std / openat"]
      NG["Callback nativo<br/>AllowOnce · después solo cancelar"]
    end

    BRK["Broker MCP · mcp<br/>HTTP 127.0.0.1:0 con bearer por sesión<br/>o entrada SDK en el mismo proceso<br/>★ sin session_grants propios"]
    ADP["Adaptadores · runtimes<br/>Codex · Agy · Claude · SessionSlots ≤ 512"]
    CX["context · puro<br/>recibe datos de acp"]
    CPU["★ Limitador de CPU (opcional)<br/>Semaphore(núcleos) solo para CPU<br/>no se comparte con E/S"]
  end

  subgraph P2["Proceso kat0-nexus acp · ventana B"]
    P2N["Misma estructura que la ventana A"]
  end

  subgraph DB["SQLite WAL · compartido entre procesos · 0700/0600"]
    SW["Hilo escritor · cola 256<br/>eventos append-only · auditoría · grants<br/>★ global_revocation_seq monotónico (nunca se borra)<br/>★ workspace_revocations: last_revocation_seq por raíz<br/>★ transacción condicional con BEGIN IMMEDIATE"]
    SRD["★ Lectores WAL de solo lectura (opcional)<br/>FTS5 · handoff"]
  end

  subgraph K["Grupos de procesos hijos · TERM → KILL"]
    RTP["codex · agy · claude<br/>uno por sesión"]
    MCPS["Servidores MCP locales"]
  end

  Z1 --> RD
  Z2 --> P2N
  RD -- "sin sesión" --> GQ
  RD -- "con sessionId: busca el Sender, lock corto" --> REG
  RD -- "try_send · llena → -32000" --> SQ
  RD -. "cancel · revoke · respuestas" .-> CT & HR & ORPC
  GQ -- "crea entradas" --> REG
  SQ -- "consumidor de la sesión" --> SST --> TP
  SQ -. "session/close: cancela su token y se borra" .-> REG
  TP --> ADP <--> RTP
  TP -- "datos leídos de store" --> CX
  TP --> WR
  ORPC --> WR --> Z1

  ADP -- "operación mediada o callback" --> GATE
  RTP -- "codex · agy: tools/call por HTTP loopback" --> BRK
  RTP -- "claude, transport = auto: mcp_message por STDIO" --> ADP
  ADP -- "sdk_message en el mismo proceso" --> BRK
  BRK -- "operación MCP, por cualquiera de las dos vías" --> GATE
  GATE --> PA --> PC --> EP
  PA -- "sin auditoría obligatoria: compara con la caché" --> RC
  PA -- "diálogo, sin locks" --> ORPC
  PA -- "Ask: lee seq al abrir el ticket<br/>auditoría obligatoria: transacción condicional" --> SW
  SW -. "refresca: seq + raíces revocadas desde el último refresco" .-> RC
  RC -. "epoch++ de las raíces revocadas en otro proceso" .-> PA
  EP --> MG
  EP --> NG --> RTP
  EP -- "permiso McpCall → invoke_upstream" --> BRK --> MCPS

  CT -. "cancela" .-> TP & PA & BRK
  HR -. "epoch++ en memoria" .-> PA
  HR -. "actualiza al momento" .-> RC
  HR -- "global_revocation_seq++ · workspace_revocations" --> SW
  CLI -- "global_revocation_seq++ · workspace_revocations (BEGIN IMMEDIATE)" --> SW
  P2N -- "revocaciones · grants · auditoría" --> SW
  TP -. "trabajo de CPU" .-> CPU
  TP -. "lecturas FTS5 / handoff" .-> SRD

  classDef optional stroke-dasharray: 5 5
  class CPU,SRD optional
```

## Notas

- **Dependencias:** `mcp` y `runtimes` solo conocen el *trait* `PermissionGate` y el tipo `ExecutionPermit<K>`, ambos en `core`. Ninguno depende de `acp`: `AcpMcpGate` implementa en `acp` el adaptador `McpCallGate` y se inyecta en `mcp`, y el puente STDIO usa `DenyOnAskPermissionGate` sin estado ACP.
- **Dos vías de entrada MCP, una sola puerta:** Codex y Agy llaman al broker por HTTP loopback con el bearer de sesión. Claude, con `mcp.broker.transport = "auto"`, envía `mcp_message` por su canal de control STDIO, y el adaptador los entrega al broker con `sdk_message` dentro del mismo proceso. Las dos vías deben acabar en el mismo `PermissionGate` antes de `invoke_upstream`, de modo que ninguna se salte el ticket ni la auditoría.
- **Enrutado de peticiones:** el Reader nunca espera al encolar, porque bloquearía el camino de control (`session/cancel`, revocación). Las peticiones sin sesión van a la cola global; las que llevan `sessionId` buscan su `Sender` en `SessionRegistry` y se encolan con `try_send`, respondiendo `-32000` si la cola está llena. `session/close` va por la cola de su sesión para no adelantar a un prompt ya encolado.
- **Qué incrementa el contador:** toda escritura que restringe permisos (revocar la confianza de un workspace, revocar un grant, añadir un `Deny` persistente) incrementa `global_revocation_seq` en la misma transacción.
- **Revocaciones por raíz:** revocar una raíz hace además un *upsert* en `workspace_revocations(workspace_root, last_revocation_seq)` con el nuevo valor del contador, aunque `workspace_policies` no tuviera fila para esa raíz. Las filas nunca se borran, y la tabla crece con el número de raíces distintas, no con el de revocaciones. Sin esta tabla no se distingue una raíz que nunca tuvo confianza persistente de una cuya fila se acaba de borrar.
- **Propagación entre procesos:** cuando el worker refresca la caché y ve que el contador subió, lee las filas de `workspace_revocations` posteriores al último valor conocido y hace `epoch++` en memoria de esas raíces. Así, los tickets pendientes pasan a `Revocada` y se descartan la confianza y los grants de sesión de esas raíces. Por tanto, `kat0-nexus workspace revoke` desde la CLI afecta a las ventanas abiertas dentro del límite de frescura. Es un cambio de comportamiento que el ADR debe hacer explícito.
- **Tres niveles de frescura:**
  - Con auditoría obligatoria (`AllowOnce`, `AllowSession`, `AllowPersistent`), la admisión es exacta: la comprobación se hace dentro de la transacción condicional (diagrama 03).
  - En los tickets `Ask`, el contador se lee de SQLite al abrir el ticket. Esa lectura es despreciable frente a la latencia del diálogo y evita preguntar algo que otro proceso ya revocó.
  - Sin auditoría obligatoria (`PermitidaPorPolitica`), la admisión compara contra la caché. Una revocación hecha en otro proceso tarda como máximo el límite de frescura en surtir efecto. El ADR debe fijar ese límite con un número y documentarlo como riesgo residual.
- **Contador global:** un único `global_revocation_seq` evita tener que heredar revocaciones de las raíces ancestras. Si cambió, la transacción condicional consulta `workspace_revocations` para la ruta de la operación y sus ancestros, junto con los `Deny` de esa operación, de modo que una revocación en otro workspace no rechaza aprobaciones válidas.
