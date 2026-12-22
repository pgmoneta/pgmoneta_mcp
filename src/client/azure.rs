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

use super::PgmonetaClient;
use crate::constant::Command;
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
struct AzureLsRequest {
    #[serde(rename = "Server")]
    server: String,
    #[serde(rename = "AzurePrefix", skip_serializing_if = "Option::is_none")]
    prefix: Option<String>,
}

impl PgmonetaClient {
    pub async fn request_azure_ls(
        username: &str,
        server: &str,
        prefix: Option<&str>,
    ) -> anyhow::Result<String> {
        let request = AzureLsRequest {
            server: server.to_string(),
            prefix: prefix.map(|s| s.to_string()),
        };
        Self::forward_request(username, Command::AZURE_LS, request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn azure_ls_wire_request() {
        assert_eq!(Command::AZURE_LS, 205);
        assert_eq!(
            Command::translate_command_enum(Command::AZURE_LS).unwrap(),
            "azure ls"
        );
        let request = AzureLsRequest {
            server: "primary".into(),
            prefix: None,
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::json!({"Server":"primary"})
        );
        let request = AzureLsRequest {
            server: "primary".into(),
            prefix: Some("20261114000000/".into()),
        };
        assert_eq!(
            serde_json::to_value(request).unwrap(),
            serde_json::json!({"Server":"primary", "AzurePrefix":"20261114000000/"})
        );
    }
}
