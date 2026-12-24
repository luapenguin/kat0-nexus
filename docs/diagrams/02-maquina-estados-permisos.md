# Máquina de estados de una operación (`PolicyCore`)

> **Estado:** propuesta, no implementada. `PolicyCore` viviría en `crates/core` como lógica pura, sin Tokio ni E/S. Ver también [arquitectura objetivo](01-arquitectura-objetivo.md) y [admisión con auditoría obligatoria](03-admision-allowpersistent.md).

Toda operación mediada abre un ticket, también las que la política autoriza sin diálogo.

```mermaid
stateDiagram-v2
  [*] --> Abierta: ticket = epochs (raíz, sesión, intento) + global_revocation_seq + huella + clase K
  Abierta --> Denegada: política Deny
  Abierta --> PermitidaPorPolitica: política Allow (sin diálogo)
  Abierta --> Pendiente: política Ask (≤ 64 por sesión)
  Pendiente --> Aprobada: usuario aprueba
  Pendiente --> Denegada: usuario rechaza
  Pendiente --> Cancelada: cancel de sesión o turno
  Pendiente --> Expirada: 8 h máximo
  Pendiente --> Revocada: cambia el epoch (también por revocación en otro proceso)
  state "Admisión" as Admision
  PermitidaPorPolitica --> Admision
  Aprobada --> Admision
  Admision --> Consumida: vigente
  Admision --> Rechazada: raíz revocada después del ticket o Deny nuevo
  Admision --> Cancelada: cancel observado tras confirmar la transacción
  Admision --> FalloAuditoria: no se pudo persistir la auditoría obligatoria
  Consumida --> [*]: entrega ExecutionPermit de clase K
  Denegada --> [*]
  Cancelada --> [*]
  Expirada --> [*]
  Revocada --> [*]
  Rechazada --> [*]
  FalloAuditoria --> [*]: fail-closed

  note right of Pendiente
    El global_revocation_seq del ticket
    se lee de SQLite al abrirlo, no de la caché.
  end note

  note right of Admision
    Siempre: epochs en memoria vigentes.
    Con auditoría obligatoria (AllowOnce,
    AllowSession, AllowPersistent): transacción
    condicional con BEGIN IMMEDIATE. Si el seq
    cambió, busca en workspace_revocations una
    raíz con last_revocation_seq mayor que el del
    ticket que contenga la ruta de la operación,
    y busca Deny de esta operación. Solo rechaza
    si encuentra alguno.
    Sin auditoría obligatoria: compara el seq
    con la caché, de frescura acotada.
  end note

  note left of Cancelada
    Desde Pendiente: no se escribió nada.
    Desde Admisión: la transacción ya terminó
    y se añade una fila de auditoría best-effort.
    AllowOnce: no se instala nada.
    AllowSession: no se instala en memoria.
    AllowPersistent: el grant confirmado se queda.
    Si la transacción rechazó, gana Rechazada.
  end note

  note right of Consumida
    El ticket sale del registro en memoria
    y libera su cupo de la sesión.
    Ejecutada, Fallida e Interrumpida se
    registran como eventos de auditoría,
    no como tickets retenidos.
  end note
```

## Notas

- **Permisos tipados:** `ExecutionPermit<K>` lleva la clase de acción (`FsWrite`, `Command`, `McpCall`…) y la huella de la operación concreta. Un permiso emitido para leer un archivo no se puede pasar a `invoke_upstream`.
- **`Rechazada` frente a `Cancelada`:** son estados distintos porque dejan distinto estado persistente. `Rechazada` (`stale_rejected`) no escribe ningún grant. `Cancelada` desde Admisión solo deja algo instalado con `AllowPersistent`, cuyo grant ya confirmado pertenece al workspace (ADR-0010). Con `AllowSession`, el grant de sesión se instala en memoria solo si el turno sigue vigente. En todos los casos la operación no se ejecuta.
- **Revocaciones de otros procesos:** al refrescar la caché, el worker detecta las raíces revocadas en otro proceso y hace `epoch++` en memoria. Por eso `Pendiente → Revocada` también cubre una revocación hecha desde la CLI o desde otra ventana.
- **La transacción no se aborta a mitad:** corre en el hilo del worker de SQLite, y soltar el future no la detiene. La cancelación solo se observa cuando el worker responde.
- **Fail-closed:** si la auditoría obligatoria no se puede escribir, la operación se deniega aunque los epochs y el contador sigan vigentes.
- **Riesgo residual:** una revocación o cancelación que llega después de Consumida, durante la ejecución, solo puede interrumpirla; no la deshace. En `PermitidaPorPolitica`, incluida la confianza de sesión, una revocación hecha en otro proceso puede tardar hasta el límite de frescura de la caché.
