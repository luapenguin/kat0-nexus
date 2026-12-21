# ADR-0012. Redacción, límites y persistencia de salidas

- **Estado:** Aceptada
- **Ámbito:** Etapas 1 y 2

## Decisión

1. Aplicar los límites de captura con margen suficiente para reconocer secretos registrados que crucen un borde de lectura o recorte. Usar la misma instantánea del redactor para calcular el margen y redactar. Si hay precorte, descartar el margen al final del texto redactado, antes de retenerlo o enviarlo.
2. Aplicar el límite de retención en una frontera UTF-8. Compactar únicamente JSON completo y válido de resultados MCP exitosos y de profundidad acotada. La compactación conserva los valores y sus representaciones. Los resultados de error se entregan íntegros dentro del presupuesto.
3. Acotar los blobs MCP mediante `limits.max_tool_output_bytes` (512 KiB por defecto y 16 MiB como máximo). Una salida exitosa retenida de más de 16 KiB se representa mediante una vista previa de hasta 4 KiB y una referencia si se confirma el guardado. Si falta almacenamiento o falla la transacción, devolver un recorte con marcador.
4. Confirmar la referencia únicamente después del commit SQLite de `ToolCall`, `ToolResult`, el blob y su vínculo con la sesión propietaria. Reutilizar el esquema v9. El blob contiene texto redactado sin la envoltura externa. El broker aplica la envoltura de datos no confiables a la respuesta y a cada página recuperada.
5. Mantener el contrato de persistencia en el broker y su implementación SQLite en ACP y Store. Usar el umbral de redacción asíncrona de 64 KiB definido en Core. En MCP, las cargas por encima del umbral se redactan mediante `spawn_blocking`.

## Aplicación

La captura de runtimes mantiene el estado de redacción por flujo, retiene solo texto redactado y comparte un presupuesto con prioridad para `stderr`. El transporte de runtimes también mantiene el estado de redacción de `stderr` antes de recortar la cola de diagnósticos o enviar fragmentos al registro. MCP aplica el margen sobre el resultado completo o su precorte, y solicita la persistencia confirmada a través del recorder de ACP. ACP centraliza la creación de vistas previas y blobs para resultados MCP y mensajes del asistente.

La recuperación valida la pertenencia a la sesión antes de cargar el blob y aplica la redacción vigente para cubrir datos históricos y secretos registrados después del guardado.

## Validación de rendimiento

El contrato ACP `concurrent_codex_sessions_scope_mcp_permissions_and_record_tool_events` compara la entrega íntegra de la Etapa 0 con la vista previa de la Etapa 2 para el mismo JSON sintético de 243 KiB. Con un nonce fijo para la medición, la respuesta al modelo pasó de 248.597 a 4.301 bytes (de 75.670 a ~1.060 tokens estimados). El contrato comprueba también la recuperación íntegra del contenido redactado y compactado.
