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

use pgmoneta_mcp::handler::PgmonetaHandler;
use pgmoneta_mcp::handler::progress::{ProgressCommand, ProgressRequest, ProgressTool};
use pgmoneta_mcp::handler::status::{StatusRequest, StatusTool};
use rmcp::handler::server::router::tool::AsyncTool;
use serde_json::Value;
use serial_test::serial;

mod common;

fn assert_command_and_status(response: &str, json: &Value, expected_command: &str) {
    let header = json
        .get("Header")
        .unwrap_or_else(|| panic!("Header field missing in response: {response}"));
    let command = header
        .get("Command")
        .unwrap_or_else(|| panic!("Command field missing in Header: {response}"));
    assert_eq!(
        command, expected_command,
        "unexpected command in response: {response}"
    );

    let outcome = json
        .get("Outcome")
        .unwrap_or_else(|| panic!("Outcome field missing in response: {response}"));
    let status = outcome
        .get("Status")
        .unwrap_or_else(|| panic!("Status field missing in Outcome: {response}"));
    assert_eq!(status, true, "unexpected status in response: {response}");
}

#[tokio::test]
#[serial]
#[ignore = "requires pgmoneta stack (see test/check.sh )"]
async fn get_status_test() {
    let _container = common::init_config().await;

    let handler = PgmonetaHandler::new();
    let request = StatusRequest {
        username: "backup_user".to_string(),
        in_details: false,
    };

    let response = StatusTool::invoke(&handler, request)
        .await
        .expect("get_status should succeed");

    let json: Value = serde_json::from_str(&response).expect("response should be valid json");
    assert_command_and_status(&response, &json, "status");
}

#[tokio::test]
#[serial]
#[ignore = "requires pgmoneta stack (see test/check.sh )"]
async fn get_status_details_test() {
    let _container = common::init_config().await;

    let handler = PgmonetaHandler::new();
    let request = StatusRequest {
        username: "backup_user".to_string(),
        in_details: true,
    };

    let response = StatusTool::invoke(&handler, request)
        .await
        .expect("get_status_details should succeed");

    let json: Value = serde_json::from_str(&response).expect("response should be valid json");
    assert_command_and_status(&response, &json, "status details");
}

#[tokio::test]
#[serial]
#[ignore = "requires pgmoneta stack (see test/check.sh)"]
async fn get_progress_test() {
    let _container = common::init_config().await;
    let handler = PgmonetaHandler::new();
    let request = ProgressRequest {
        username: "backup_user".to_string(),
        server: "primary".to_string(),
        command: ProgressCommand::Backup,
    };
    let response = ProgressTool::invoke(&handler, request)
        .await
        .expect("progress should succeed");
    let json: Value = serde_json::from_str(&response).expect("response should be valid JSON");

    assert_command_and_status(&response, &json, "progress");
    assert_eq!(json["Response"]["Server"], "primary");
    assert!(json["Response"]["ProgressState"].is_i64(), "{response}");
    assert!(json["Response"]["Percentage"].is_i64(), "{response}");

    let request = ProgressRequest {
        username: "backup_user".to_string(),
        server: "nonexistent".to_string(),
        command: ProgressCommand::Backup,
    };
    let response = ProgressTool::invoke(&handler, request)
        .await
        .expect("pgmoneta should return a management error");
    let json: Value = serde_json::from_str(&response).expect("response should be valid JSON");

    assert_eq!(json["Header"]["Command"], "progress");
    assert_eq!(json["Outcome"]["Status"], false);
    assert_eq!(json["Outcome"]["Error"], "Progress: server not found");
}
