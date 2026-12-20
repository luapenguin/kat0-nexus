# ADR-0009 — Raíces de credenciales y archivos de control de agentes

- **Estado:** Aceptada.
- **Amplía:** [ADR-0004](0004-workspace-permission-manager-y-cap-std.md).

## Contexto

Las rutas personales conocidas cubren los directorios predeterminados de los runtimes. Un usuario puede reubicar sus configuraciones, y un repositorio puede contener ajustes, hooks y servidores MCP que otro agente cargue.

## Decisión

La CLI resuelve `CODEX_HOME` y `CLAUDE_CONFIG_DIR` al arrancar. ACP aplica la política pura de `ProtectedCredentialRoots` a los recursos adjuntos, a las peticiones mediadas y al sandbox de archivos. Las raíces dedicadas bloquean el acceso a toda la carpeta. Si una raíz es el sistema de archivos, el home o el propio proyecto, se protegen los archivos de credenciales conocidos y se emite un aviso. Si una raíz contiene el proyecto, como ocurre con un worktree en `~/.codex/worktrees`, esa protección por archivo se aplica solo dentro del proyecto; el resto de la raíz sigue bloqueado. Un subagente no puede convertir una carpeta bloqueada por su sesión padre en una raíz de trabajo propia.

`doctor` y el arranque MCP usan la ruta de configuración de Codex resuelta por la CLI. El detector abre los archivos sin bloquear, comprueba el tipo en el descriptor abierto y limita la lectura a 2 MiB. Los errores de lectura o sintaxis se informan con la ruta y el motivo, sin incluir el contenido.

Las escrituras mediadas de archivos de control de agentes requieren confirmación por defecto. Se mantiene la precedencia de los bloqueos incondicionales, el perfil de solo lectura y las reglas explícitas. Para autorizar un renombrado se evalúan ambos extremos cuando el runtime proporciona sus rutas.

## Consecuencias

La decisión conserva el esquema de configuración, las capas de los crates y los permisos de lectura de los archivos normales del proyecto. Las operaciones que un runtime ejecuta sin pasar por la mediación siguen sujetas a la política nativa del runtime y a los controles del sistema operativo.
