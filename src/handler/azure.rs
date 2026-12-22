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
use crate::client::{PgmonetaClient, azure};
use rmcp::ErrorData as McpError;
use rmcp::handler::server::router::tool::{AsyncTool, ToolBase};
use rmcp::model::{JsonObject, ToolAnnotations};
use rmcp::schemars;

#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct AzureLsRequest {
    pub username: String,
    pub server: String,
    pub prefix: Option<String>,
}

/// Tool for listing remote Azure objects for a server.
pub struct AzureLsTool;

impl ToolBase for AzureLsTool {
    type Parameter = AzureLsRequest;
    type Output = String;
    type Error = McpError;

    fn name() -> Cow<'static, str> {
        "azure_ls".into()
    }

    fn annotations() -> Option<ToolAnnotations> {
        Some(hints::read_only())
    }

    fn description() -> Option<Cow<'static, str>> {
        Some(
            "List remote Azure objects for a server. \
            Accepts an optional Azure blob prefix relative to the server's backup directory. \
            The username has to be one of the pgmoneta admins to be able to access pgmoneta."
                .into(),
        )
    }

    fn output_schema() -> Option<Arc<JsonObject>> {
        None
    }
}

impl AsyncTool<PgmonetaHandler> for AzureLsTool {
    async fn invoke(
        _service: &PgmonetaHandler,
        request: AzureLsRequest,
    ) -> Result<String, McpError> {
        let username = request.username.clone();
        let result = PgmonetaClient::request_azure_ls(&username, request.into())
            .await
            .map_err(|e| {
                McpError::internal_error(format!("Failed to list Azure objects: {:?}", e), None)
            })?;
        PgmonetaHandler::generate_call_tool_result_string(&result)
    }
}

impl From<AzureLsRequest> for azure::AzureLsRequest {
    fn from(request: AzureLsRequest) -> Self {
        Self {
            server: request.server,
            prefix: request.prefix,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_azure_ls_passes_prefix_verbatim() {
        for prefix in ["null", " NULL ", "  20261114000000/ ", ""] {
            let request: AzureLsRequest = serde_json::from_value(
                json!({"username": "admin", "server": "primary", "prefix": prefix}),
            )
            .unwrap();
            assert_eq!(
                serde_json::to_value(azure::AzureLsRequest::from(request)).unwrap(),
                json!({"Server": "primary", "AzurePrefix": prefix})
            );
        }
    }

    #[test]
    fn test_azure_ls_tool_metadata() {
        assert_eq!(AzureLsTool::name(), "azure_ls");
        let desc = AzureLsTool::description();
        assert!(desc.is_some());
        assert!(desc.unwrap().contains("List remote Azure objects"));
        let annotations = AzureLsTool::annotations().unwrap();
        assert_eq!(annotations.read_only_hint, Some(true));
        assert_eq!(annotations.destructive_hint, None);
    }

    #[test]
    fn test_handler_has_azure_ls_tool() {
        let tools = PgmonetaHandler::tool_router().list_all();
        assert!(tools.iter().any(|t| t.name == "azure_ls"));
    }
}
