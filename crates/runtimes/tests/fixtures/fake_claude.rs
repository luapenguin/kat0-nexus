// SPDX-License-Identifier: AGPL-3.0-only

//! Minimal standalone Claude fixture compiled by the integration test.

use std::io::{self, BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut argv = std::env::args();
    let program = argv.next().ok_or("missing argv[0]")?;
    let args: Vec<_> = argv.collect();
    if args == ["--version"] {
        println!(
            "{} (Claude Code)",
            if program.ends_with("-old") {
                "2.1.352"
            } else {
                "2.1.353"
            }
        );
        return Ok(());
    }
    let value = |flag: &str| {
        args.windows(2)
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].as_str())
    };
    let mcp = Path::new(value("--mcp-config").ok_or("missing MCP config")?);
    let mcp_contents = std::fs::read_to_string(mcp)?;
    let broker_token = std::env::var("KAT0_NEXUS_MCP_SESSION_TOKEN_0").ok();
    let sdk = mcp_contents.contains(r#""type":"sdk""#);
    if sdk {
        assert!(matches!(
            mcp_contents.as_str(),
            r#"{"mcpServers":{"kat0-nexus":{"name":"kat0-nexus","type":"sdk"}}}"#
                | r#"{"mcpServers":{"kat0-nexus":{"type":"sdk","name":"kat0-nexus"}}}"#
        ));
        assert!(!std::env::vars_os().any(|(name, _)| {
            name.as_encoded_bytes().starts_with(b"KAT0_NEXUS_MCP_SESSION_TOKEN")
        }));
        assert_ne!(value("--disallowed-tools"), Some("Bash"));
        assert!(value("--settings").is_some_and(|s| s.contains(r#""enabled":true"#)));
    } else if let Some(token) = &broker_token {
        assert!(mcp_contents.contains(r#"Bearer ${KAT0_NEXUS_MCP_SESSION_TOKEN_0}"#));
        assert!(!mcp_contents.contains(token));
        assert!(args.iter().all(|arg| !arg.contains(token)));
        assert!(!std::env::vars().any(|(_, value)| value.contains("synthetic-upstream-only")));
        assert_eq!(value("--disallowed-tools"), Some("Bash"));
    } else {
        assert_eq!(mcp_contents, r#"{"mcpServers":{}}"#);
    }
    assert_eq!(mcp.metadata()?.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        mcp.parent()
            .ok_or("missing MCP directory")?
            .metadata()?
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    if value("--session-id").is_none() && value("--resume").is_none() {
        assert_eq!(value("--disallowed-tools"), Some("*"));
    }

    let resume = value("--resume");
    let session = resume.or(value("--session-id"));
    assert!(std::env::var_os("KAT0_NEXUS_MCP_SESSION_TOKEN").is_none());

    let mut lines = io::stdin().lock().lines();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    while let Some(line) = lines.next().transpose()? {
        if line.contains(r#""subtype":"initialize""#) {
            if let Some(id) = resume
                && Path::new("lose-session").exists()
            {
                writeln!(
                    out,
                    r#"{{"type":"result","session_id":"{id}","subtype":"error_during_execution","is_error":true,"errors":["No conversation found with session ID"]}}"#
                )?;
                break;
            }
            if sdk {
                for (message, expected) in [
                    (r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#, "2024-11-05"),
                    (r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, "nexus_search_tools"),
                ] {
                    writeln!(out, r#"{{"type":"control_request","request_id":"sdk-init","request":{{"subtype":"mcp_message","server_name":"kat0-nexus","message":{message}}}}}"#)?;
                    out.flush()?;
                    let response = lines.next().transpose()?.ok_or("no SDK initialization response")?;
                    assert!(response.contains(expected), "{response}");
                }
            }
            let source = if program.ends_with("-signed-out") {
                "none"
            } else {
                "claude.ai"
            };
            writeln!(
                out,
                r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"init","response":{{"account":{{"tokenSource":"{source}"}},"sandbox_enabled":true,"models":[{{"value":"sonnet","displayName":"Sonnet","supportedEffortLevels":["low","high","xhigh"],"contextWindow":1234}}]}}}}}}"#
            )?;
        } else if line.contains(r#""subtype":"set_model""#) {
            assert!(line.contains(r#""model":"sonnet""#));
            writeln!(
                out,
                r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"model"}}}}"#
            )?;
        } else if line.contains(r#""subtype":"set_permission_mode""#) {
            assert!(line.contains(r#""mode":"plan""#));
            writeln!(
                out,
                r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"mode"}}}}"#
            )?;
        } else if line.contains(r#""type":"user""#) {
            let id = session.ok_or("missing session ID")?;
            if line.contains("fixture-claude-mcp-") {
                assert!(sdk || broker_token.is_some());
                if sdk {
                    writeln!(out, r#"{{"type":"control_request","request_id":"sdk-call","request":{{"subtype":"mcp_message","server_name":"kat0-nexus","message":{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"nexus_search_tools","arguments":{{"query":"no-match"}}}}}}}}}}"#)?;
                    out.flush()?;
                    let response = lines.next().transpose()?.ok_or("no SDK tool response")?;
                    assert!(response.contains(r#""mcp_response""#) && response.contains(r#""content""#), "{response}");
                }
                let expected = if sdk || line.contains("fixture-claude-mcp-broker") {
                    "allow"
                } else {
                    "deny"
                };
                for (tool, input, behavior) in [
                    ("mcp__kat0-nexus__probe", "{}", expected),
                    ("mcp__foreign__probe", "{}", "deny"),
                    ("Bash", r#"{"command":"echo hello"}"#, if sdk { "allow" } else { "deny" }),
                ] {
                    writeln!(
                        out,
                        r#"{{"type":"control_request","request_id":"mcp-probe","request":{{"subtype":"can_use_tool","tool_name":"{tool}","input":{input}}}}}"#
                    )?;
                    out.flush()?;
                    let response = lines
                        .next()
                        .transpose()?
                        .ok_or("no MCP permission response")?;
                    assert!(
                        response.contains(&format!(r#""behavior":"{behavior}""#)),
                        "{tool} {response}"
                    );
                }
                std::fs::write("mcp-config-path", mcp.as_os_str().as_encoded_bytes())?;
                writeln!(
                    out,
                    r#"{{"type":"result","subtype":"success","session_id":"{id}","result":"MCP fixture complete"}}"#
                )?;
                out.flush()?;
                continue;
            }
            if line.contains("fixture-claude-tool-contract") {
                assert_eq!(value("--setting-sources"), Some(""));
                assert!(
                    value("--settings")
                        .is_some_and(|s| s.contains("disableAllHooks") && s.contains(r#""ask""#))
                );
                assert!(line.contains("directive-for-handoff"));
                let requests = [
                    ("Read", r#"{"file_path":"probe.txt"}"#, "allow"),
                    ("Read", r#"{"file_path":"escape"}"#, "deny"),
                    (
                        "Read",
                        r#"{"file_path":".claude/.credentials.json"}"#,
                        "deny",
                    ),
                    (
                        "Write",
                        r#"{"file_path":".claude/hooks/fixture","content":"test"}"#,
                        "deny",
                    ),
                    (
                        "Write",
                        r#"{"file_path":".claude/skills/fixture","content":"test"}"#,
                        "deny",
                    ),
                    ("WebFetch", r#"{"url":"http://127.0.0.1/"}"#, "deny"),
                    (
                        "WebFetch",
                        r#"{"url":"https://user:synthetic-url-canary@example.com/"}"#,
                        "deny",
                    ),
                    (
                        "WebFetch",
                        r#"{"url":"https://example.com/secret-path?token=synthetic-url-canary"}"#,
                        "deny",
                    ),
                    ("WebSearch", r#"{"query":"synthetic-query-canary"}"#, "deny"),
                    ("Bash", r#"{"command":"sudo true"}"#, "deny"),
                    ("Bash", r#"{"command":"echo text > probe.txt"}"#, "deny"),
                    ("Agent", r#"{"prompt":"child"}"#, "deny"),
                    ("Unknown", "{}", "deny"),
                    ("mcp__unregistered__tool", "{}", "deny"),
                ];
                for (index, (tool, input, behavior)) in requests.into_iter().enumerate() {
                    writeln!(
                        out,
                        r#"{{"type":"control_request","request_id":"call-{index}","request":{{"subtype":"can_use_tool","tool_name":"{tool}","input":{input}}}}}"#
                    )?;
                    out.flush()?;
                    let response = lines.next().transpose()?.ok_or("no permission response")?;
                    assert!(
                        response.contains(&format!(r#""behavior":"{behavior}""#)),
                        "{tool} {response}"
                    );
                    assert!(!response.contains("synthetic-url-canary"));
                    assert!(!response.contains("synthetic-query-canary"));
                }
                writeln!(
                    out,
                    r#"{{"type":"assistant","message":{{"id":"managed-a","model":"sonnet","usage":{{"input_tokens":5,"cache_read_input_tokens":15}},"content":[{{"type":"text","text":"Claude mediated reply"}},{{"type":"tool_use","name":"Read","id":"read-probe"}}]}}}}"#
                )?;
                writeln!(
                    out,
                    r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"read-probe","content":"fixture"}}]}}}}"#
                )?;
                writeln!(
                    out,
                    r#"{{"type":"result","subtype":"success","session_id":"{id}","usage":{{"output_tokens":3}},"modelUsage":{{"sonnet":{{"contextWindow":1234}}}}}}"#
                )?;
                out.flush()?;
                continue;
            }
            if line.contains("fixture-claude-readonly-contract") {
                assert_eq!(value("--tools"), Some("Bash,Read,Glob,Grep"));
                let requests = [
                    ("Read", r#"{"file_path":"probe.txt"}"#, "allow"),
                    ("WebFetch", r#"{"url":"https://example.com/"}"#, "deny"),
                    ("Bash", r#"{"command":"rm probe.txt"}"#, "deny"),
                    ("Bash", r#"{"command":"echo text > probe.txt"}"#, "deny"),
                ];
                for (index, (tool, input, behavior)) in requests.into_iter().enumerate() {
                    writeln!(
                        out,
                        r#"{{"type":"control_request","request_id":"ro-{index}","request":{{"subtype":"can_use_tool","tool_name":"{tool}","input":{input}}}}}"#
                    )?;
                    out.flush()?;
                    let response = lines.next().transpose()?.ok_or("no readonly response")?;
                    assert!(
                        response.contains(&format!(r#""behavior":"{behavior}""#)),
                        "{tool} {response}"
                    );
                }
                writeln!(
                    out,
                    r#"{{"type":"result","subtype":"success","session_id":"{id}","result":"Read-only contract complete"}}"#
                )?;
                out.flush()?;
                continue;
            }
            assert_eq!(value("--effort"), Some("xhigh"));
            assert_eq!(value("--tools"), Some("Bash,Read,Glob,Grep"));
            assert!(line.contains(id));
            if line.contains("block-for-cancel") {
                std::fs::write("waiting", std::process::id().to_string())?;
                let request = lines.next().transpose()?.ok_or("no interrupt")?;
                assert!(request.contains(r#""subtype":"interrupt""#));
                std::fs::write("interrupted", "")?;
                writeln!(
                    out,
                    r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"cancel"}}}}"#
                )?;
                out.flush()?;
                std::thread::park();
                break;
            }
            if line.contains("block-for-timeout") {
                std::thread::park();
                break;
            }
            assert!(line.contains("context-from-handoff"));
            assert!(line.contains("file:///workspace/data.txt"));
            assert!(line.contains("aGVsbG8="));
            assert!(line.contains(r#""media_type":"image/png""#));
            writeln!(
                out,
                r#"{{"type":"system","subtype":"init","session_id":"{id}","tools":[]}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"control_request","request_id":"denied","request":{{"subtype":"can_use_tool","tool_name":"Unknown"}}}}"#
            )?;
            out.flush()?;
            let deny = lines.next().transpose()?.ok_or("no deny")?;
            assert!(deny.contains(r#""behavior":"deny""#));
            writeln!(
                out,
                r#"{{"type":"stream_event","event":{{"type":"message_start"}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"stream_event","event":{{"type":"content_block_delta","index":0,"delta":{{"type":"thinking_delta","thinking":"thinking"}}}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"stream_event","event":{{"type":"content_block_delta","index":1,"delta":{{"type":"text_delta","text":"Hello"}}}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"assistant","parent_tool_use_id":"sub","message":{{"id":"sub","model":"sub","usage":{{"input_tokens":999,"cache_read_input_tokens":999}},"content":[]}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"assistant","message":{{"id":"a","model":"claude-sonnet","usage":{{"input_tokens":3,"cache_creation_input_tokens":11}},"content":[{{"type":"thinking","thinking":"thinking"}},{{"type":"text","text":"Hello"}},{{"type":"tool_use","name":"Read","id":"one"}},{{"type":"tool_use","name":"Grep","id":"two"}}]}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"assistant","message":{{"id":"a","model":"claude-sonnet","usage":{{"input_tokens":3,"cache_creation_input_tokens":11}},"content":[{{"type":"tool_use","name":"Read","id":"one"}}]}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"user","message":{{"content":[{{"type":"tool_result","tool_use_id":"two","content":"b"}},{{"type":"tool_result","tool_use_id":"one","content":"a"}}]}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"stream_event","event":{{"type":"message_start"}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"assistant","message":{{"id":"b","model":"claude-sonnet","usage":{{"input_tokens":5,"cache_creation_input_tokens":7}},"content":[{{"type":"text","text":" world"}}]}}}}"#
            )?;
            writeln!(
                out,
                r#"{{"type":"result","subtype":"success","session_id":"{id}","usage":{{"output_tokens":23}},"modelUsage":{{"claude-sonnet":{{"contextWindow":1234}}}}}}"#
            )?;
        }
        out.flush()?;
    }
    Ok(())
}
