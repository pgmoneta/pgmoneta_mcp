// Copyright (C) 2026 The pgmoneta community
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

use std::time::Duration;

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::post};
use serde_json::{Value, json};
use tokio::{net::TcpListener, process::Command, time::timeout};

async fn mcp_fixture(Json(request): Json<Value>) -> impl IntoResponse {
    let Some(id) = request.get("id") else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match request["method"].as_str() {
        Some("initialize") => json!({
            "protocolVersion": request["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "inspector-test", "version": "1"}
        }),
        Some("tools/call") => {
            let (failed, text) = match request["params"]["name"].as_str() {
                Some("failed") => (true, "Backup not found"),
                Some("missing-server") => (
                    false,
                    r#"{"Outcome":{"Status":false,"Error":"Server not found"}}"#,
                ),
                _ => (false, "OK"),
            };
            json!({
                "isError": failed,
                "content": [{"type": "text", "text": text}]
            })
        }
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

#[tokio::test]
async fn inspector_reports_tool_failure_without_losing_json_output() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let app = Router::new().route("/mcp", post(mcp_fixture));
        axum::serve(listener, app).await.unwrap();
    });

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("inspector.conf");
    std::fs::write(
        &config,
        format!("[inspector]\nurl=http://{address}/mcp\ntimeout=2\n"),
    )
    .unwrap();

    for (tool, is_error, expected_text, exit_code) in [
        ("ok", false, json!("OK"), 0),
        ("failed", true, json!("Backup not found"), 1),
        (
            "missing-server",
            false,
            json!({"Outcome":{"Status":false,"Error":"Server not found"}}),
            1,
        ),
    ] {
        let output = timeout(
            Duration::from_secs(10),
            Command::new(env!("CARGO_BIN_EXE_pgmoneta-mcp-inspector"))
                .args(["inspector", "-c"])
                .arg(&config)
                .args(["tool", "call", tool, "-o", "json"])
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(payload["isError"], is_error);
        assert_eq!(payload["content"][0]["text"], expected_text);
        assert_eq!(
            output.status.code(),
            Some(exit_code),
            "unexpected status for {tool}"
        );
    }

    server.abort();
}
