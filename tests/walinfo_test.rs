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

//! Integration tests for pgmoneta walinfo functionality
//!
//! These tests verify the complete walinfo workflow including:
//! - Tool registration and metadata
//! - Request/response handling
//! - Data translation and formatting
//! - Error handling

use pgmoneta_mcp::handler::PgmonetaHandler;

mod common;

#[tokio::test]
#[ignore = "requires the local pgmoneta and PostgreSQL services from test/check.sh ci"]
async fn reads_real_wal_in_both_modes() {
    use pgmoneta_mcp::handler::walinfo::{WalInfoRequest, WalInfoTool};
    use rmcp::handler::server::router::tool::AsyncTool;
    use std::path::{Path, PathBuf};

    let pgroot = std::env::var("PGROOT").expect("PGROOT is set by test/check.sh");
    let socket = std::env::var("PGHOST").unwrap_or_else(|_| "/tmp".to_owned());
    let psql = |sql: &str| {
        let output = std::process::Command::new(Path::new(&pgroot).join("bin/psql"))
            .args([
                "-XqAt",
                "-v",
                "ON_ERROR_STOP=1",
                "-h",
                &socket,
                "-U",
                "postgres",
                "-d",
                "postgres",
                "-c",
                sql,
            ])
            .output()
            .expect("run psql");
        assert!(
            output.status.success(),
            "psql failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("text from psql")
    };

    let time = chrono::Utc::now().format("%-I.%M%p").to_string();
    psql("CHECKPOINT");
    psql("SELECT pg_switch_wal()");
    let fixture = psql(
        "CREATE TABLE IF NOT EXISTS mcp_walinfo_fixture (id integer);
         INSERT INTO mcp_walinfo_fixture SELECT generate_series(1, 5004);
         SELECT (pg_current_xact_id()::text::bigint % 4294967296)::text ||
                ' ' || pg_walfile_name(pg_current_wal_insert_lsn())",
    );
    psql("SELECT pg_switch_wal()");
    let (xid, segment) = fixture
        .trim()
        .split_once(' ')
        .expect("fixture XID and segment");
    let xid: u64 = xid.parse().expect("fixture XID");

    let base = tempfile::tempdir().expect("create fixture directory");
    let remote_archive = std::env::var_os("PGMONETA_MCP_TEST_WAL_ARCHIVE").map(PathBuf::from);
    let wait_for_archive = std::env::var_os("PGMONETA_MCP_TEST_WAIT_FOR_WAL").is_some();
    let wal = remote_archive
        .clone()
        .unwrap_or_else(|| base.path().join("primary/wal"));
    let pg_wal = std::env::var_os("PGMONETA_MCP_TEST_POSTGRES_WAL")
        .map_or_else(|| PathBuf::from("/pgwal"), PathBuf::from);
    if !wait_for_archive {
        std::fs::create_dir_all(&wal).expect("create WAL directory");
        std::fs::copy(pg_wal.join(segment), wal.join(segment))
            .expect("stage the completed PostgreSQL WAL segment");
    }
    common::init_config_with_wal_directory(
        "localhost",
        std::env::var("PGMONETA_MCP_TEST_PORT").map_or(5002, |port| port.parse().unwrap()),
        5001,
        remote_archive
            .is_none()
            .then(|| base.path().to_str().expect("fixture path").to_owned()),
    );

    let handler = PgmonetaHandler::new();
    let request = |username: &str, mode: &str| WalInfoRequest {
        username: username.to_owned(),
        server: String::new(),
        mode: Some(mode.to_owned()),
        time: Some(time.clone()),
        window_minutes: None,
    };
    let expected = format!("| {xid} | committed |");
    let read_user_mode = || WalInfoTool::invoke(&handler, request("backup_user", "user"));
    if wait_for_archive {
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                if read_user_mode()
                    .await
                    .is_ok_and(|user| user.contains(&expected))
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("pgmoneta should archive the committed WAL transaction");
    } else {
        let user = read_user_mode().await.unwrap();
        assert!(user.contains(&expected), "{user}");
    }
    let recent = WalInfoTool::invoke(
        &handler,
        WalInfoRequest {
            time: None,
            ..request("backup_user", "user")
        },
    )
    .await
    .unwrap();
    assert!(
        recent.contains("Recent WAL records for primary") && recent.contains("Start LSN"),
        "{recent}"
    );
    let raw = WalInfoTool::invoke(&handler, request("backup_user", "developer"))
        .await
        .unwrap();
    let raw: serde_json::Value = serde_json::from_str(&raw).expect("developer JSON");
    let records = raw["Response"]["WAL"].as_array().expect("WAL records");
    assert!(
        records
            .iter()
            .any(|entry| entry["Record"]["Xid"].as_u64() == Some(xid))
    );
    assert!(
        WalInfoTool::invoke(&handler, request("unknown_admin", "user"))
            .await
            .is_err()
    );
}

#[test]
fn test_walinfo_tool_registration() {
    let tools = PgmonetaHandler::tool_router().list_all();
    let tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();

    // Verify walinfo is registered
    assert!(
        tool_names.contains(&"walinfo"),
        "walinfo tool should be registered in the tool router. Available tools: {:?}",
        tool_names
    );
}

#[test]
fn test_walinfo_tool_metadata() {
    let tools = PgmonetaHandler::tool_router().list_all();
    let walinfo_tool = tools
        .iter()
        .find(|t| t.name == "walinfo")
        .expect("walinfo tool should be found");

    // Verify description exists and contains key terms
    assert!(
        walinfo_tool.description.is_some(),
        "walinfo tool should have a description"
    );
    let description = walinfo_tool.description.as_ref().unwrap();
    assert!(
        description.contains("WAL"),
        "description should mention WAL: {}",
        description
    );
    assert!(
        description.contains("pgmoneta"),
        "description should mention pgmoneta: {}",
        description
    );
}

#[test]
fn test_walinfo_input_schema() {
    use rmcp::model::JsonObject;

    let tools = PgmonetaHandler::tool_router().list_all();
    let walinfo_tool = tools
        .iter()
        .find(|t| t.name == "walinfo")
        .expect("walinfo tool should be found");

    // Verify input schema exists
    let schema_ref = &walinfo_tool.input_schema;
    assert!(
        !schema_ref.is_empty(),
        "walinfo tool should have an input schema"
    );

    // Verify schema has the expected properties
    let schema_obj: &JsonObject = schema_ref.as_ref();
    assert!(
        schema_obj.contains_key("properties"),
        "schema should have properties"
    );

    let properties = schema_obj.get("properties").unwrap().as_object().unwrap();
    assert!(
        properties.contains_key("username"),
        "schema should have username property"
    );
    assert!(
        properties.contains_key("server"),
        "schema should have server property"
    );

    // Verify required fields
    if let Some(required) = schema_obj.get("required") {
        let required_array = required.as_array().unwrap();
        assert!(
            required_array.contains(&"username".into()),
            "username should be required"
        );
        assert!(
            !required_array.contains(&"server".into()),
            "server should be optional"
        );
    }
}

#[test]
fn test_walinfo_request_structure() {
    use pgmoneta_mcp::handler::walinfo::WalInfoRequest;

    // Test basic structure
    let request = WalInfoRequest {
        username: "admin".to_string(),
        server: "primary".to_string(),
        ..Default::default()
    };

    assert_eq!(request.username, "admin");
    assert_eq!(request.server, "primary");

    // Test JSON serialization
    let json = serde_json::to_string(&request).expect("should serialize");
    assert!(json.contains("username"));
    assert!(json.contains("server"));
    assert!(json.contains("admin"));
    assert!(json.contains("primary"));

    // Test JSON deserializationq
    let deserialized: WalInfoRequest = serde_json::from_str(&json).expect("should deserialize");
    assert_eq!(deserialized.username, "admin");
    assert_eq!(deserialized.server, "primary");
}

#[test]
fn test_walinfo_tool_base_implementation() {
    use pgmoneta_mcp::handler::walinfo::WalInfoTool;
    use rmcp::handler::server::router::tool::ToolBase;

    // Verify tool name
    assert_eq!(WalInfoTool::name(), "walinfo");

    // Verify description exists
    assert!(WalInfoTool::description().is_some());
    let desc = WalInfoTool::description().unwrap();
    assert!(desc.contains("WAL"));
    assert!(desc.contains("pgmoneta"));

    // Verify output schema is None (for dynamic JSON output)
    assert!(WalInfoTool::output_schema().is_none());
}

#[test]
fn test_walinfo_error_codes_defined() {
    use pgmoneta_mcp::constant::ManagementError;

    // While there are no specific WALINFO error codes yet,
    // this test ensures we're checking the error infrastructure
    let error_msg = ManagementError::translate_error_enum(0);
    assert_eq!(error_msg, "Unknown error");
}

#[test]
fn test_walinfo_integration_with_handler() {
    use pgmoneta_mcp::handler::PgmonetaHandler;
    use rmcp::ServerHandler;

    let handler = PgmonetaHandler::new();
    let info = handler.get_info();

    // Verify handler is properly configured
    assert!(info.capabilities.tools.is_some());
}

#[test]
fn test_walinfo_request_validation() {
    use pgmoneta_mcp::handler::walinfo::WalInfoRequest;

    // Test valid requests
    let valid_requests = vec![
        serde_json::json!({
            "username": "admin",
            "server": "primary"
        }),
        serde_json::json!({
            "username": "alice",
            "server": "standby"
        }),
        serde_json::json!({
            "username": "bob",
            "server": "server1"
        }),
    ];

    for json in valid_requests {
        let request: WalInfoRequest =
            serde_json::from_value(json).expect("should deserialize valid request");
        assert!(!request.username.is_empty());
        assert!(!request.server.is_empty());
    }

    let request: WalInfoRequest =
        serde_json::from_value(serde_json::json!({"username": "admin", "time": "4.02pm"}))
            .expect("a clock query can omit the server");
    assert!(request.server.is_empty());

    // Test invalid requests (missing fields)
    let invalid_requests = vec![
        serde_json::json!({"server": "primary"}), // missing username
        serde_json::json!({}),                    // missing both
    ];

    for json in invalid_requests {
        let result: Result<WalInfoRequest, _> = serde_json::from_value(json.clone());
        assert!(result.is_err(), "should reject invalid request: {}", json);
    }
}
