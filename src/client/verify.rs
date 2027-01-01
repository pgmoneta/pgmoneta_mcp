// Copyright (C) 2027 The pgmoneta community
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

/// Request payload for the verify command.
#[derive(Serialize, Clone, Debug)]
struct VerifyRequest {
    #[serde(rename = "Server")]
    server: String,
    #[serde(rename = "Backup")]
    backup: String,
    #[serde(rename = "Directory")]
    directory: String,
}

impl PgmonetaClient {
    /// Sends a verify command for a specific backup on a given server.
    pub async fn request_verify(
        username: &str,
        server: &str,
        backup: &str,
        directory: &str,
    ) -> anyhow::Result<String> {
        let verify_request = VerifyRequest {
            server: server.to_string(),
            backup: backup.to_string(),
            directory: directory.to_string(),
        };
        Self::forward_request(username, Command::VERIFY, verify_request).await
    }
}
