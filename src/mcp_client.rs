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

use rmcp::model::Tool;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransport;
use rmcp::{RoleClient, ServiceExt};
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::timeout;

/// Returns true when a tool call reached the server but the operation itself failed:
/// either the MCP result is flagged as an error, or pgmoneta reported `Outcome.Status: false`.
pub fn tool_result_failed(result: &CallToolResult) -> bool {
    if result.is_error == Some(true) {
        return true;
    }

    let value = match &result.structured_content {
        Some(structured) => structured.clone(),
        None => match extract_text_content(result)
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        {
            Some(value) => value,
            None => return false,
        },
    };

    // Some responses wrap the JSON object in a JSON string; unwrap one level.
    let value = match value {
        Value::String(inner) => match serde_json::from_str::<Value>(&inner) {
            Ok(value) => value,
            Err(_) => return false,
        },
        other => other,
    };

    value.pointer("/Outcome/Status").and_then(Value::as_bool) == Some(false)
}

/// Joins text-only MCP content blocks, preserving their order.
pub fn extract_text_content(result: &CallToolResult) -> Option<String> {
    let mut texts = Vec::with_capacity(result.content.len());

    for content in &result.content {
        let text = content.as_text()?;
        texts.push(text.text.as_str());
    }

    Some(texts.join("\n"))
}

/// The main client interface for communicating with the pgmoneta MCP server.
pub struct McpClient {
    session: RunningService<RoleClient, ()>,
    timeout: Duration,
    url: String,
}

impl McpClient {
    /// Connects to the MCP server at the given URL with a specified timeout
    pub async fn connect(url: &str, timeout_secs: u64) -> anyhow::Result<Self> {
        let timeout_duration = Duration::from_secs(timeout_secs);
        let transport = StreamableHttpClientTransport::from_uri(url);
        let session = timeout(timeout_duration, ().serve(transport))
            .await
            .map_err(|_| {
                anyhow::anyhow!("Connection timed out after {} seconds", timeout_secs)
            })??;
        Ok(Self {
            session,
            timeout: timeout_duration,
            url: url.to_string(),
        })
    }

    /// Lists all tools within one timeout across every page.
    pub async fn list_tools(&self) -> anyhow::Result<Vec<Tool>> {
        Ok(timeout(self.timeout, self.session.list_all_tools())
            .await
            .map_err(|_| anyhow::anyhow!("list_tools timed out"))??)
    }

    /// Calls a specific tool with the provided arguments.
    ///
    /// Synchronous long-running operations (backup, restore, archive, delete,
    /// verify) are not limited by the client timeout: the server waits for
    /// pgmoneta according to its own `operation_timeout`.
    pub async fn call_tool(
        &self,
        name: String,
        args: HashMap<String, serde_json::Value>,
    ) -> anyhow::Result<CallToolResult> {
        let wait_for_operation = is_synchronous_long_running(&name, &args);
        let request = CallToolRequestParams::new(name).with_arguments(args.into_iter().collect());
        let call = self.session.call_tool(request);
        let result = if wait_for_operation {
            call.await?
        } else {
            timeout(self.timeout, call).await.map_err(|_| {
                anyhow::anyhow!(
                    "call_tool timed out after {} seconds",
                    self.timeout.as_secs()
                )
            })??
        };
        Ok(result)
    }

    /// Returns the server's name, version, and the connected URL.
    pub fn server_info(&self) -> Option<(String, String, String)> {
        let info = self.session.peer_info();
        match info {
            Some(info) => info.server_info.as_ref().map(|server_info| {
                (
                    server_info.name.to_string(),
                    server_info.version.to_string(),
                    self.url.clone(),
                )
            }),
            None => None,
        }
    }

    /// Returns the MCP URL for this client session.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Cleanly closes the MCP session
    pub async fn cleanup(self) -> anyhow::Result<()> {
        self.session.cancel().await?;
        Ok(())
    }
}

/// Tools whose synchronous call only returns once pgmoneta has finished the work.
const LONG_RUNNING_TOOLS: &[&str] = &["backup", "restore", "archive", "delete", "verify"];

fn is_synchronous_long_running(name: &str, args: &HashMap<String, serde_json::Value>) -> bool {
    let asynchronous = args
        .get("async")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    LONG_RUNNING_TOOLS.contains(&name) && !asynchronous
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig};
    use rmcp::service::RequestContext;
    use rmcp::{ErrorData, RoleServer, ServerHandler};

    struct TwoPageServer {
        page_delay: Duration,
    }

    impl ServerHandler for TwoPageServer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }

        async fn list_tools(
            &self,
            request: Option<PaginatedRequestParams>,
            _context: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, ErrorData> {
            tokio::time::sleep(self.page_delay).await;
            let (name, next_cursor) = match request.and_then(|params| params.cursor).as_deref() {
                None => ("first_tool", Some("page-2".to_string())),
                Some("page-2") => ("second_tool", None),
                Some(_) => return Err(ErrorData::invalid_params("Unknown cursor", None)),
            };
            let tool = Tool::new(
                name,
                "Test tool",
                serde_json::Map::from_iter([("type".into(), "object".into())]),
            );
            let mut page = ListToolsResult::with_all_items(vec![tool]);
            page.next_cursor = next_cursor;
            Ok(page)
        }
    }

    async fn connect_to_two_page_server(page_delay: Duration) -> McpClient {
        let (server_io, client_io) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            TwoPageServer { page_delay }
                .serve(server_io)
                .await
                .unwrap()
                .waiting()
                .await
                .unwrap();
        });
        McpClient {
            session: ().serve(client_io).await.unwrap(),
            timeout: Duration::from_secs(1),
            url: String::new(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_list_tools_returns_both_pages() {
        let client = connect_to_two_page_server(Duration::ZERO).await;
        let tools = client.list_tools().await.unwrap();
        let names: Vec<_> = tools.iter().map(|tool| tool.name.as_ref()).collect();
        assert_eq!(names, ["first_tool", "second_tool"]);
        client.cleanup().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn test_list_tools_shares_timeout_across_pages() {
        // Each page fits within the one-second budget on its own.
        let client = connect_to_two_page_server(Duration::from_millis(600)).await;
        let error = client.list_tools().await.unwrap_err();
        assert_eq!(error.to_string(), "list_tools timed out");
        client.cleanup().await.unwrap();
    }

    #[test]
    fn test_is_synchronous_long_running() {
        let none = HashMap::new();
        let sync = HashMap::from([("async".to_string(), serde_json::Value::Bool(false))]);
        let not_sync = HashMap::from([("async".to_string(), serde_json::Value::Bool(true))]);

        for tool in LONG_RUNNING_TOOLS {
            assert!(is_synchronous_long_running(tool, &none));
            assert!(is_synchronous_long_running(tool, &sync));
            assert!(!is_synchronous_long_running(tool, &not_sync));
        }
        assert!(!is_synchronous_long_running("get_info", &none));
        assert!(!is_synchronous_long_running("job_status", &none));
    }

    #[tokio::test]
    async fn test_connect_scenarios() {
        // Test invalid URL
        let result = McpClient::connect("not-a-url", 1).await;
        assert!(result.is_err());

        // Test timeout zero
        let result = McpClient::connect("http://192.0.2.1:1234", 0).await;
        match result {
            Err(e) => assert_eq!(e.to_string(), "Connection timed out after 0 seconds"),
            Ok(_) => panic!("Expected an error, but got Ok"),
        }

        // Test empty URL
        let result = McpClient::connect("", 1).await;
        assert!(result.is_err());
    }
}
