# ADR-0003: Gestión local de MCPs (servidores individuales locales o broker MCP local) e inyección por runtime

- **Estado:** Aceptada
- **Fecha:** 2026-12-09
- **Contexto:** Etapa 3 (*Centralized MCP Manager*) de [kat0-nexus-plan-trabajo.md](../kat0-nexus-plan-trabajo.md).

## Decisión

1. **MCPHub no es obligatorio; todo MCP debe ser estrictamente local:**
   - La configuración por defecto (`NexusConfig::default()`) no exige MCPHub ni ningún servidor MCP preconfigurado (`mcp.servers` vacío).
   - Cada entrada en `[mcp.servers.<nombre>]` soporta:
     - **Servidores MCP locales individuales** (`role = "individual"`): transporte `stdio` local (`command` + `args` separados, sin shell, con grupo de procesos aislado) o `streamable-http` estrictamente *loopback*.
     - **Un broker/hub MCP local centralizado** (`role = "broker"`, p. ej. una instancia local de MCPHub): `streamable-http` en *loopback* o `stdio` local.
     - O una combinación de ambos.
   - `validate_local_http_url` (Capa 0/1 en `kat0-nexus-core`) y `BrokerBindTarget::loopback` / `StreamableHttpMcpClient::new` (Capa 2 en `kat0-nexus-mcp`) rechazan cualquier host remoto/no-loopback (solo `127.0.0.1`, `::1` o `localhost`), así como credenciales incrustadas en la URL.

2. **Dos modos de entrega local (`mcp.access_mode`):**
   - `local-broker` (por defecto, alias `broker-only` por compatibilidad): `kat0-nexus` agrega todos los MCPs locales habilitados detrás de su propio broker local endurecido (`LocalHttpBroker` en `127.0.0.1:0` con token efímero por sesión validado en tiempo constante vía `constant_time_eq`, o puente STDIO aislado `kat0-nexus mcp-bridge`), aplicando descubrimiento progresivo (`nexus_search_tools`, `nexus_describe_tool`, `nexus_call_tool`) o directo, evaluación central `McpPolicyEvaluator` + `mcp_tool_grants` en SQLite, escalación `Ask` correlacionada hacia ACP `session/request_permission`, redacción de secretos, delimitación `<untrusted_mcp_tool_output>` y revocación inmediata.
   - `local-individual`: expone cada servidor MCP local individualmente hacia el runtime manteniendo la restricción estricta de localidad; si un servidor local configura credenciales (`token_env`, `token_file`, `keyring`, `token_command`), `kat0-nexus` lo envuelve en un proxy loopback dedicado para que la credencial upstream **nunca** entre en el entorno ni argumentos de los subprocesos runtime.

3. **Inyección efímera por runtime sin tocar configuraciones globales:**
   - **Antigravity (`agy acp`):** inyección mediante `NewSessionRequest.mcp_servers` (esquema oficial ACP v1 `McpServer::Http` y `McpServer::Stdio`), sin modificar `~/.gemini/config/mcp_config.json`.
   - **Codex (`codex app-server`):** inyección mediante overrides efímeros `-c mcp_servers.<nombre>.*` en argumentos separados y variable de entorno efímera de sesión (`KAT0_NEXUS_MCP_SESSION_TOKEN*`, conteniendo solo el token de sesión del broker local, nunca la credencial upstream), sin modificar `~/.codex/config.toml`.
   - **Detección de bypass en solo lectura:** `detect_duplicate_mcp_configs` inspecciona `~/.codex/config.toml`, `~/.gemini/config/mcp_config.json` y `context_servers` de Zed para emitir advertencias en `kat0-nexus doctor` y arranque ACP sin editar archivos globales.

4. **Concurrencia y catálogo del cliente MCP:**
   - El cliente STDIO comparte una conexión por servidor y admite hasta 16 solicitudes activas. Mantiene el bloqueo de sesión durante el establecimiento y el cierre, y lo libera antes de consultar el servidor.
   - Los fallos de transporte y los timeouts invalidan únicamente la generación usada por la solicitud. Los errores de herramienta o de aplicación conservan la conexión. El cliente no reintenta invocaciones automáticamente.
   - Cada actualización publica el catálogo ordenado junto con sus campos de búsqueda normalizados y el índice de nombres cualificados.

## Consecuencias

- Los usuarios pueden empezar sin MCPs, conectar MCPs locales individuales o conectar un hub local como MCPHub con la misma interfaz y garantías de seguridad.
- Ningún secreto upstream se filtra a subprocesos, logs, `--trace-wire`, prompts ni SQLite.
- El núcleo mantiene `#![forbid(unsafe_code)]`, cero dependencias OpenSSL (`rustls` + `keyring` nativo puro) y un grafo de crates acíclico. En producción, `kat0-nexus-acp` depende de `kat0-nexus-mcp` y de `kat0-nexus-store`. La dependencia de `kat0-nexus-mcp` hacia `kat0-nexus-store` se usa solo en `[dev-dependencies]`.
