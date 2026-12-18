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

use std::{fs, process::Stdio, time::Duration};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::Command,
    time::timeout,
};

#[tokio::test]
async fn test_repl_continues_after_history_write_fails() {
    timeout(Duration::from_secs(15), async {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("client.conf");
        let users = temp.path().join("users.conf");
        let history = temp
            .path()
            .join(".pgmoneta-mcp/pgmoneta-mcp-client.history");
        // Keep the port reserved without accepting an MCP connection.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        fs::write(
            &config,
            format!(
                "[pgmoneta_mcp_client]\nurl=http://{}/mcp\ntimeout=1\n",
                listener.local_addr().unwrap()
            ),
        )
        .unwrap();
        fs::write(&users, "[pgmoneta-mcp-users]\nadmin=unused\n").unwrap();

        let mut client = Command::new(env!("CARGO_BIN_EXE_pgmoneta-mcp-client"))
            .args(["-c"])
            .arg(config)
            .args(["-u"])
            .arg(users)
            .env("HOME", temp.path())
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let mut input = client.stdin.take().unwrap();
        let mut output = BufReader::new(client.stdout.take().unwrap());
        input.write_all(b"/help\n").await.unwrap();
        let mut line = String::new();
        loop {
            assert_ne!(
                output.read_line(&mut line).await.unwrap(),
                0,
                "REPL exited early"
            );
            if line.contains("Basic usage:") {
                break;
            }
            line.clear();
        }
        assert!(fs::read_to_string(&history).unwrap().contains("/help"));

        // Make further saves fail after the REPL is already running.
        fs::rename(&history, temp.path().join("saved-history")).unwrap();
        fs::create_dir(&history).unwrap();
        input
            .write_all(b"# history is now unwritable\n/help\n/quit\n")
            .await
            .unwrap();
        drop(input);

        let mut remaining = String::new();
        output.read_to_string(&mut remaining).await.unwrap();
        let result = client.wait_with_output().await.unwrap();
        let warnings = String::from_utf8(result.stderr).unwrap();
        assert!(result.status.success(), "{warnings}");
        assert_eq!(remaining.matches("Basic usage:").count(), 1);
        assert_eq!(warnings.matches("Warning: Command history").count(), 1);
    })
    .await
    .expect("client did not finish the REPL regression");
}
