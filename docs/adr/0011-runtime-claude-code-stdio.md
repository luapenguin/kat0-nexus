# ADR-0011 — Claude Code por STDIO

- Estado: Aceptada
- Alcance: Etapa 7, PR 7A y PR 7B

## Decisión

Se usa el binario oficial Claude Code 2.1.353 o posterior con `-p` y
`stream-json` en ambas direcciones. El transporte local supervisa un grupo Unix
por proceso y aplica límites de mensajes y de tiempo. El CLI conserva su
autenticación nativa mediante `claude auth login`. Se descartan el adaptador que
requiere Node.js y la integración directa con la API o el SDK del proveedor.

El catálogo se negocia con `initialize` y el prompt viaja por stdin. Cada turno
lanza el proceso con el modelo, el esfuerzo y el identificador de sesión.
Se utiliza `--resume` tras un resultado confirmado. La cancelación solicita
`interrupt` antes de terminar el grupo de procesos. Solo un `result` exitoso
de la sesión esperada confirma el avance del checkpoint.

## Permisos y fuentes de configuración

La lista cerrada de `--tools` y la clasificación de `can_use_tool` comparten
la misma tabla. El adaptador arranca en modo `manual` con `--permission-prompts
host`, agrega reglas `ask` explícitas y envía operaciones al mediador ACP.
Los nombres desconocidos y los subagentes `Agent` / `Task` quedan fuera de la
lista hasta verificar su mediación con el binario real. Tampoco se habilitaron
herramientas internas sin confirmación. Bash requiere que el runtime confirme
su sandbox, queda bloqueado en procesos que reciben un token MCP y no permite
expresiones compuestas por el shell. En modo de solo lectura, la política
restringe Bash a consultas Git de solo lectura.

Con 2.1.353, `--setting-sources ""` excluyó los ajustes de usuario en una
sonda aislada. El lanzamiento excluye también las fuentes de proyecto y locales.
Se solicita desactivar hooks, memoria automática y comandos de barra. El modo
`--safe-mode` no se usa porque desactiva personalizaciones y servidores MCP.
`--restricted` es una opción del CLI para entornos particulares y no forma
parte del contrato de lanzamiento. Los ajustes gestionados por una organización
pueden prevalecer sobre las opciones de sesión. `doctor` y ACP leen los ajustes
de usuario de forma acotada y muestran la presencia de hooks o reglas
`permissions.allow` sin mostrar sus valores.

La comprobación de WebFetch es léxica sobre la URL inicial. La resolución DNS
y las redirecciones quedan a cargo de Claude Code. Las peticiones válidas de
WebFetch y WebSearch requieren aprobación: los diálogos de WebFetch muestran
únicamente `esquema://host[:puerto]` (sin credenciales, ruta, consulta ni
fragmento) y las consultas de WebSearch se redactan en permisos y auditoría.
Para herramientas nativas de archivo se comprueba la ruta dentro de la raíz
primaria del workspace (sin `additionalDirectories`) antes y después de la
autorización. El binario externo abre el archivo de forma independiente y
conserva una ventana residual de TOCTOU.

## MCP por sesión

Una prueba sin cuenta ni inferencia con Claude Code 2.1.353 y un servidor
loopback confirmó la expansión de `${VAR}` en el encabezado `Authorization`.
El archivo MCP por proceso tiene permisos `0600` en un directorio `0700` y
contiene únicamente la referencia a la variable, nunca su valor. El token
efímero está en el entorno filtrado de Claude, protegido por el registro de
redacción mientras vive el proceso. El broker mantiene la autorización del
token ligada a la sesión y el workspace.

Solo un endpoint HTTP autenticado e inyectado en modo `local-broker` omite
la segunda pregunta de ACP. Las llamadas en modo `local-individual`, incluso
a los proxies que aíslan una credencial upstream, pasan por el mediador.
Los servidores STDIO se omiten si necesitan variables adicionales o si el
proceso recibe un token HTTP. El puente STDIO del broker mantiene sus límites
de auditoría y aprobación propios. El archivo temporal se elimina al terminar
el proceso. Los archivos globales se inspeccionan únicamente para diagnósticos.

## Compatibilidad y telemetría

El esquema de configuración sigue en v2. Los binarios anteriores a v0.2.0
rechazan el tipo de agente `claude-code`. La migración SQLite v11 preserva las
filas existentes y distingue los contadores de caché de creación y lectura.
Claude reporta el consumo de entrada por mensaje sin doble conteo y la salida
en `result.usage`. ACP usa los contadores de la última invocación para
`usage_update` cuando conoce el tamaño de la ventana.
