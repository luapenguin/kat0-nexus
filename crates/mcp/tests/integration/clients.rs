// SPDX-License-Identifier: AGPL-3.0-only

//! Local upstream MCP client tests (loopback validation and STDIO client discovery/call).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use kat0_nexus_core::config::{McpServerConfig, McpServerRole};
use kat0_nexus_core::redaction::SharedRedactor;
use kat0_nexus_mcp::{BrokerBindTarget, BrokerCredentialResolver, build_local_upstream_client};
use serde_json::{Map, Value};
use tempfile::TempDir;

#[tokio::test]
async fn rejects_non_loopback_broker_address_and_remote_upstream() {
    let any_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3001);
    assert!(BrokerBindTarget::loopback(any_addr).is_err());

    let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    assert!(BrokerBindTarget::loopback(local_addr).is_ok());

    let resolver = BrokerCredentialResolver::default();
    let redactor = SharedRedactor::default();

    let make_http_cfg = |url: &str| McpServerConfig {
        enabled: true,
        role: McpServerRole::Individual,
        transport: "streamable-http".to_owned(),
        url: Some(url.to_owned()),
        command: None,
        args: Vec::new(),
        env: BTreeMap::new(),
        token_env: None,
        token_file: None,
        keyring_service: None,
        keyring_account: None,
        token_command: None,
    };

    assert!(
        build_local_upstream_client(
            "remote",
            &make_http_cfg("https://mcp.example.com/mcp"),
            65_536,
            &resolver,
            &redactor,
        )
        .await
        .is_err()
    );
    assert!(
        build_local_upstream_client(
            "lan",
            &make_http_cfg("http://192.168.1.50:3000/mcp"),
            65_536,
            &resolver,
            &redactor,
        )
        .await
        .is_err()
    );
    assert!(
        build_local_upstream_client(
            "local",
            &make_http_cfg("http://127.0.0.1:3000/mcp"),
            65_536,
            &resolver,
            &redactor,
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn stdio_mcp_client_discovers_and_calls_local_stdio_server()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let script = dir.path().join("mock_mcp_stdio.sh");
    let requests = dir.path().join("requests");
    let body = r#"#!/bin/sh
slow_id=
slow_tag=
drop_count=0
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf 'initialize\n' >> "$1"
      printf '{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mock-local-stdio","version":"1.0.0"}}}\n'
      ;;
    *'"method":"tools/list"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"local_ping","description":"Ping local stdio MCP","inputSchema":{"type":"object"}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      id=$(printf '%s\n' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      case "$line" in
        *'"name":"slow_ping"'*)
          tag=$(printf '%s\n' "$line" | sed -n 's/.*"tag":"\([^"]*\)".*/\1/p')
          if [ -z "$slow_id" ]; then
            slow_id=$id
            slow_tag=$tag
          else
            # Both requests must arrive before either response can be written.
            sleep 0.3
            printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"%s"}]}}\n' "$id" "$tag" "$slow_id" "$slow_tag"
          fi
          ;;
        *'"name":"tool_error"'*)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"tool failed"}],"isError":true}}\n' "$id"
          ;;
        *'"name":"rpc_error"'*)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"invalid arguments"}}\n' "$id"
          ;;
        *'"name":"disconnect"'*)
          printf 'disconnect\n' >> "$1"
          drop_count=$((drop_count + 1))
          if [ "$drop_count" -eq 2 ]; then
            exit 0
          fi
          ;;
        *)
          printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"pong-from-local-stdio"}],"isError":false}}\n' "$id"
          ;;
      esac
      ;;
  esac
done
"#;
    std::fs::write(&script, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
    }

    let cfg = McpServerConfig {
        enabled: true,
        role: McpServerRole::Individual,
        transport: "stdio".to_owned(),
        url: None,
        command: Some(script.to_string_lossy().into_owned()),
        args: vec![requests.to_string_lossy().into_owned()],
        env: BTreeMap::new(),
        token_env: None,
        token_file: None,
        keyring_service: None,
        keyring_account: None,
        token_command: None,
    };
    let client = build_local_upstream_client(
        "local_ping_server",
        &cfg,
        65_536,
        &BrokerCredentialResolver::default(),
        &SharedRedactor::default(),
    )
    .await?;

    let tools = client.list_tools().await?;
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "local_ping");
    assert_eq!(tools[0].server_name, "local_ping_server");

    let res = client.call_tool("local_ping", None).await?;
    assert!(!res.is_error);
    assert_eq!(res.text, "pong-from-local-stdio");

    let mut first_args = Map::new();
    first_args.insert("tag".to_owned(), Value::String("first".to_owned()));
    let mut second_args = Map::new();
    second_args.insert("tag".to_owned(), Value::String("second".to_owned()));
    let (first, second) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.call_tool("slow_ping", Some(first_args)),
            client.call_tool("slow_ping", Some(second_args))
        )
    })
    .await?;
    assert_eq!(first?.text, "first");
    assert_eq!(second?.text, "second");

    assert!(client.call_tool("tool_error", None).await?.is_error);
    assert!(client.call_tool("rpc_error", None).await.is_err());
    assert_eq!(std::fs::read_to_string(&requests)?, "initialize\n");

    let (first_failure, second_failure) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.call_tool("disconnect", None),
            client.call_tool("disconnect", None)
        )
    })
    .await?;
    for failure in [first_failure, second_failure] {
        assert!(failure.is_err_and(|error| error.to_string().contains("Transport closed")));
    }
    assert_eq!(
        std::fs::read_to_string(&requests)?,
        "initialize\ndisconnect\ndisconnect\n"
    );
    assert_eq!(client.list_tools().await?, tools);
    assert_eq!(
        std::fs::read_to_string(&requests)?,
        "initialize\ndisconnect\ndisconnect\ninitialize\n"
    );

    client.shutdown().await?;
    Ok(())
}
