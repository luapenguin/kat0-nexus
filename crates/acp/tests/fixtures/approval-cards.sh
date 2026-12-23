#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Local protocol peers. Each checks the adapter's aggregate decision.
set -eu
if [ "${1:-}" = "--version" ]; then echo "2.1.353 (Claude Code)"; exit 0; fi
sid=fixture
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--session-id" ]; then sid=$2; fi
    shift
done

expect_reply() {
    IFS= read -r reply
    case "$reply" in *"$1"*) return ;; *) exit 2 ;; esac
}
result() {
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$1"
}
while IFS= read -r line; do
    id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
    case "$line" in
        *'"method":"initialize"'*) result '{"protocolVersion":1,"agentCapabilities":{},"userAgent":"mock"}' ;;
        *'"method":"thread/start"'*) result '{"thread":{"id":"thread"}}' ;;
        *'"method":"turn/start"'*)
            result '{"turn":{"id":"turn"}}'
            echo '{"jsonrpc":"2.0","method":"item/started","params":{"item":{"type":"fileChange","id":"patch"}}}'
            echo '{"jsonrpc":"2.0","id":701,"method":"item/fileChange/requestApproval","params":{"itemId":"patch","paths":["one.txt","two.txt"]}}'
            expect_reply '"decision":"decline"'
            echo '{"jsonrpc":"2.0","method":"item/started","params":{"item":{"type":"fileChange","callId":"legacy"}}}'
            echo '{"jsonrpc":"2.0","id":702,"method":"applyPatchApproval","params":{"callId":"legacy","path":"three.txt"}}'
            expect_reply '"decision":"accept"'
            echo '{"jsonrpc":"2.0","method":"turn/completed","params":{"turn":{"id":"turn","status":"completed"}}}'
            ;;
        *'"method":"session/new"'*) result '{"sessionId":"agy"}' ;;
        *'"method":"session/set_config_option"'*) result '{"configOptions":[]}' ;;
        *'"method":"session/prompt"'*)
            echo '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy","update":{"sessionUpdate":"tool_call","toolCallId":"move","title":"Move files","kind":"move"}}}'
            echo '{"jsonrpc":"2.0","id":801,"method":"session/request_permission","params":{"sessionId":"agy","toolCall":{"toolCallId":"move","kind":"move","locations":[{"path":"one.txt"},{"path":"two.txt"}]},"options":[{"optionId":"once","name":"Allow","kind":"allow_once"},{"optionId":"no","name":"Deny","kind":"reject_once"}]}}'
            expect_reply '"optionId":"no"'
            echo '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy","update":{"sessionUpdate":"tool_call","toolCallId":"mcp","title":"Lookup"}}}'
            echo '{"jsonrpc":"2.0","id":802,"method":"session/request_permission","params":{"sessionId":"agy","toolCall":{"toolCallId":"mcp","rawInput":{"ServerName":"srv","ToolName":"query","Arguments":{"text":"private-canary"}}},"options":[{"optionId":"always","name":"Always","kind":"allow_always"},{"optionId":"once","name":"Once","kind":"allow_once"}]}}'
            expect_reply '"optionId":"once"'
            echo '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"agy","update":{"sessionUpdate":"tool_call","toolCallId":"homoglyph","title":"Edit","kind":"edit"}}}'
            printf '%s\n' '{"jsonrpc":"2.0","id":803,"method":"session/request_permission","params":{"sessionId":"agy","toolCall":{"toolCallId":"homoglyph","kind":"edit","locations":[{"path":"p\u0430th.txt"}]},"options":[{"optionId":"once","name":"Allow","kind":"allow_once"},{"optionId":"no","name":"Deny","kind":"reject_once"}]}}'
            expect_reply '"optionId":"once"'
            result '{"stopReason":"end_turn"}'
            ;;
        *'"type":"control_request"'*)
            request=$(printf '%s' "$line" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')
            printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{"sandbox_enabled":true,"models":[{"value":"sonnet","displayName":"Sonnet"}]}}}\n' "$request"
            ;;
        *'"type":"user"'*)
            echo '{"type":"assistant","message":{"id":"msg","model":"sonnet","content":[{"type":"tool_use","id":"bash","name":"Bash","input":{"command":"echo ok"}}]}}'
            echo '{"type":"control_request","request_id":"901","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"echo ok"},"tool_use_id":"bash"}}'
            expect_reply '"behavior":"allow"'
            printf '{"type":"result","subtype":"success","is_error":false,"session_id":"%s","result":"ok"}\n' "$sid"
            ;;
    esac
done
