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
    assert_eq!(std::fs::read_to_string(mcp)?, r#"{"mcpServers":{}}"#);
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
    assert_eq!(value("--disallowed-tools"), Some("*"));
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
            let source = if program.ends_with("-signed-out") {
                "none"
            } else {
                "claude.ai"
            };
            writeln!(
                out,
                r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"init","response":{{"account":{{"tokenSource":"{source}"}},"models":[{{"value":"sonnet","displayName":"Sonnet","supportedEffortLevels":["low","high","xhigh"],"contextWindow":1234}}]}}}}}}"#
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
