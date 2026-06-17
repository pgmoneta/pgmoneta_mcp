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

use std::borrow::Cow;
use std::sync::Arc;

use super::{PgmonetaHandler, hints};
use crate::client::PgmonetaClient;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::router::tool::{AsyncTool, ToolBase};
use rmcp::model::{JsonObject, ToolAnnotations};
use rmcp::schemars;

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ProgressCommand {
    #[default]
    Backup,
}

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct ProgressRequest {
    pub username: String,
    pub server: String,
    pub command: ProgressCommand,
}

/// Tool for reading a server's progress snapshot.
pub struct ProgressTool;

impl ToolBase for ProgressTool {
    type Parameter = ProgressRequest;
    type Output = String;
    type Error = McpError;

    fn name() -> Cow<'static, str> {
        "progress".into()
    }

    fn annotations() -> Option<ToolAnnotations> {
        Some(hints::read_only())
    }

    fn description() -> Option<Cow<'static, str>> {
        Some(
            "Read the server's progress snapshot using the backup progress command. \
            Requires a pgmoneta admin username, a server name, and progress tracking enabled on that server. \
            The snapshot is server-wide. Use job_status for progress tied to an async operation."
                .into(),
        )
    }

    fn output_schema() -> Option<Arc<JsonObject>> {
        None
    }
}

impl AsyncTool<PgmonetaHandler> for ProgressTool {
    async fn invoke(
        _service: &PgmonetaHandler,
        ProgressRequest {
            username,
            server,
            command: ProgressCommand::Backup,
        }: ProgressRequest,
    ) -> Result<String, McpError> {
        if username.trim().is_empty() || server.trim().is_empty() {
            return Err(McpError::invalid_params(
                "Progress requires a username and server",
                None,
            ));
        }

        let result = PgmonetaClient::request_progress(&username, &server)
            .await
            .map_err(|e| {
                McpError::internal_error(format!("Failed to get progress: {e:?}"), None)
            })?;
        PgmonetaHandler::generate_call_tool_result_string(&result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_progress_accepts_only_backup() {
        let mut request = json!({"username": "admin", "server": "primary", "command": "backup"});
        assert!(serde_json::from_value::<ProgressRequest>(request.clone()).is_ok());
        for unsupported in ["restore", "delete", "Backup"] {
            request["command"] = json!(unsupported);
            assert!(serde_json::from_value::<ProgressRequest>(request.clone()).is_err());
        }
        request.as_object_mut().unwrap().remove("command");
        assert!(serde_json::from_value::<ProgressRequest>(request).is_err());
    }

    #[tokio::test]
    async fn test_progress_rejects_missing_arguments() {
        let error = ProgressTool::invoke(&PgmonetaHandler::new(), ProgressRequest::default())
            .await
            .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    }
}
