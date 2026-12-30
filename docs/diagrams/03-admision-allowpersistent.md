# Admisión con auditoría obligatoria y revocación concurrente

> **Estado:** propuesta, no implementada. Muestra cómo `global_revocation_seq` cierra la ventana residual documentada en ADR-0013. El ejemplo usa `AllowPersistent`; `AllowOnce` y `AllowSession` siguen el mismo flujo sin el `INSERT` del grant persistente. Ver también [arquitectura objetivo](01-arquitectura-objetivo.md) y [máquina de estados](02-maquina-estados-permisos.md).

La revocación puede venir de la CLI o de otra ventana de Zed: ambas son procesos distintos que solo comparten SQLite.

```mermaid
sequenceDiagram
  autonumber
  participant RT as Runtime / broker
  participant PA as PermissionAuthority
  participant Z as Zed
  participant DB as SQLite (worker)
  participant RV as CLI u otra ventana
  participant GT as Puerta

  RT->>PA: operación mediada
  PA->>DB: leer global_revocation_seq (al abrir un ticket Ask)
  DB-->>PA: N
  PA->>PA: abrir ticket (epochs, seq = N, huella, clase K), lock corto
  PA->>Z: session/request_permission (sin locks)
  RV->>DB: BEGIN IMMEDIATE · revocar raíz R · global_revocation_seq = N+1<br/>upsert workspace_revocations (R, N+1) · COMMIT
  Z-->>PA: AllowPersistent
  PA->>PA: ¿siguen vigentes los epochs en memoria? sí
  PA->>DB: BEGIN IMMEDIATE · leer global_revocation_seq
  opt seq > N
    DB->>DB: buscar en workspace_revocations la ruta y sus ancestros<br/>con last_revocation_seq mayor que N
  end
  DB->>DB: comprobar Deny persistentes de esta operación
  alt seq < N, una raíz aplicable se revocó después de N, o hay un Deny
    DB->>DB: INSERT permission_audit (stale_rejected) · COMMIT sin grant
    DB-->>PA: rechazada
    PA->>PA: ticket → Rechazada
    PA-->>RT: denegado
  else seq == N, o la revocación no afecta a esta ruta
    DB->>DB: INSERT permission_audit + INSERT grant · COMMIT
    DB-->>PA: confirmada
    alt el turno se canceló mientras corría la transacción
      PA->>PA: ticket → Cancelada · el grant persistente se queda<br/>(AllowSession no se instala en memoria)
      PA->>DB: INSERT permission_audit (cancelled_after_commit), best-effort
      PA-->>RT: cancelado
    else turno vigente
      PA->>PA: AllowSession: instalar el grant de sesión en memoria
      PA->>PA: ticket → Consumida · sale del registro en memoria
      PA->>GT: ExecutionPermit de clase K
      GT-->>RT: resultado (auditado como evento)
    end
  end
  Note over PA,DB: Si la escritura de auditoría falla, la transacción no confirma<br/>y la operación se deniega (fail-closed)
```

## Notas

- **`BEGIN IMMEDIATE` en ambos lados:** con una transacción diferida, leer el contador y después escribir falla con `SQLITE_BUSY_SNAPSHOT` si otro proceso confirmó entre medias, y `busy_timeout` no lo evita. `BEGIN IMMEDIATE` toma el lock de escritura al empezar y sí respeta `busy_timeout`.
- **Revalidar en vez de rechazar:** el contador es global, así que su cambio solo indica que *algo* se restringió. Como la transacción ya tiene el lock de escritura, consultar `workspace_revocations` y los `Deny` de esta operación no abre ninguna ventana TOCTOU. Solo se rechaza si cambió algo que afecta a esta decisión. Si el contador no cambió, no hace falta consultar nada.
- **Por qué una tabla por raíz:** `revoke_workspace_trust` hace `DELETE` sobre `workspace_policies`. Si la raíz no tenía fila, por ejemplo con confianza solo de sesión o en el primer diálogo de una raíz nueva, releer esa tabla da el mismo resultado antes y después de la revocación. `workspace_revocations` guarda el `last_revocation_seq` de cada raíz revocada, haya existido fila o no, y nunca se borra.
- **Ruta y ancestros:** la búsqueda usa la ruta canónica de la operación, no solo la raíz del ticket, para que revocar una raíz hija también cubra las operaciones dentro de ella. Los ancestros se calculan en Rust y se consultan con `WHERE workspace_root IN (...)`.
- **Lectura al abrir el ticket:** en los tickets `Ask`, el contador se lee de SQLite y no de la caché. Así no se pregunta al usuario por algo que otro proceso ya revocó.
- **Una sola transacción:** el rechazo por obsolescencia se audita dentro de la misma transacción, sin un `ROLLBACK` seguido de otra escritura.
- **Cancelación:** la transacción corre en el hilo del worker y no se puede abortar a mitad, así que la cancelación se observa al recibir la respuesta. Si la transacción rechazó, gana `Rechazada`. Si confirmó, el grant persistente pertenece al workspace y se queda (ADR-0010), pero la operación no se ejecuta. Con `AllowSession`, el grant de sesión no se instala en memoria, y con `AllowOnce` no hay nada que instalar. Solo una revocación del workspace anula ese grant. La fila `cancelled_after_commit` se añade aparte, sin modificar la anterior, porque la auditoría es *append-only*.
- **Contador monotónico:** `global_revocation_seq` vive en su propia tabla y nunca se borra. No puede ir en `workspace_policies`, porque `revoke_workspace_trust` hace `DELETE` sobre esa tabla y reiniciaría el contador. Las dos tablas nuevas, el contador y `workspace_revocations`, llegarían en la migración v14.
