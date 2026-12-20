# ADR-0010. Despacho ACP ordenado

- **Estado:** Aceptada
- **Ámbito:** Etapa 3, PR 3A

## Contexto

El lector ACP esperaba a que terminaran operaciones como el descubrimiento de runtimes o la carga de sesiones. Mientras esperaba, una cancelación o la respuesta a una solicitud de permiso quedaba sin leer. Ejecutar cada solicitud en una tarea independiente permitiría que dos cambios de la misma sesión se adelantaran entre sí.

## Decisión

- El lector entrega las solicitudes a un único ejecutor FIFO por conexión, con capacidad para 32 solicitudes en espera. Si está llena, responde a la solicitud excedente con el error JSON-RPC `-32000`. Si tampoco hay espacio para informar el error en la cola de salida, se cierra la conexión.
- El lector procesa directamente las respuestas del cliente, `session/cancel` y la revocación de confianza. Una cancelación alcanza tanto los turnos registrados como los prompts pendientes de registrar en el despacho. Los prompts ya registrados en la cola de turnos de una sesión conservan su semántica FIFO, incluida la transición de «Send now».
- El ejecutor espera el registro de cada prompt antes de continuar. La salida de los turnos sigue fluyendo en paralelo con el despacho y se acota a 128 tareas de prompt por conexión. Los comandos locales de prompt terminan dentro de su posición en la secuencia.
- Los manejadores consultan permisos, confianza y estado de sesión al ejecutar. Una revocación en curso bloquea el inicio de la siguiente solicitud de la cola. Los runtimes aplican el sandbox al arrancar una sesión nativa. La revocación invalida los handles afectados y cierra sus sesiones nativas para que una carga o un prompt vuelvan a aplicar la política. Si una revocación falla o un control tarda más de dos segundos, se cierra la conexión y se descarta el trabajo en espera.
- En EOF se cierra la admisión y se liberan los RPC pendientes hacia el cliente. El despacho y los turnos tienen un segundo para drenar. Después se cancelan y recogen los turnos pendientes, se cierran MCP y runtimes con tres segundos por etapa y se da al escritor un segundo para vaciar su cola antes de abortarlo. Los supervisores conservan la responsabilidad de terminar los procesos. El cierre explícito del almacenamiento corresponde a la etapa 4.

## Consecuencias

Una operación lenta retrasa las solicitudes ordinarias que llegaron después y deja libre el lector para controles y respuestas del cliente. El orden de ejecución y registro se conserva aunque la respuesta de un turno largo pueda llegar después de otra solicitud. El cambio se puede revertir sin migraciones.
