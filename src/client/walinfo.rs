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
use crate::configuration::CONFIG;
use crate::constant::{Command, ManagementError};
use anyhow::{Context, bail, ensure};
use chrono::{DateTime, Duration, NaiveTime, Timelike, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

const MAX_SEGMENTS: usize = 16;
const MAX_RECORDS: usize = 2_000;
const MAX_DISPLAY_RECORDS: usize = 50;
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 4096;
const QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

impl PgmonetaClient {
    /// Inspects a configured server's WAL and returns a readable summary or JSON.
    pub async fn request_walinfo(
        username: &str,
        server: &str,
        mode: Option<String>,
        time: Option<String>,
        window_minutes: Option<u32>,
    ) -> anyhow::Result<String> {
        let mode = mode.as_deref().unwrap_or("user");
        ensure!(
            mode.eq_ignore_ascii_case("user") || mode.eq_ignore_ascii_case("developer"),
            "Mode must be user or developer"
        );
        let window = window_minutes.unwrap_or(5);
        ensure!(window <= 720, "window_minutes must be between 0 and 720");
        ensure!(
            time.is_some() || window_minutes.is_none(),
            "window_minutes requires time"
        );
        let target = time
            .as_deref()
            .map(|value| parse_target(value, Utc::now()))
            .transpose()?;

        let (server, records, truncated) = timeout(QUERY_TIMEOUT, async {
            let server = if server.trim().is_empty() {
                let servers = configured_servers(username).await?;
                match servers.as_slice() {
                    [server] => server.clone(),
                    [] => bail!("No PostgreSQL servers are configured in pgmoneta"),
                    _ => bail!(
                        "Which PostgreSQL server? Available servers: {}",
                        servers.join(", ")
                    ),
                }
            } else {
                server.to_owned()
            };
            let (records, truncated) = read_wal(username, &server).await?;
            Ok::<_, anyhow::Error>((server, records, truncated))
        })
        .await
        .context("Timed out while retrieving WAL")??;
        if mode.eq_ignore_ascii_case("user") && target.is_none() {
            return Ok(format_wal_records(&server, &records, truncated));
        }
        let transactions = summarize_transactions(&records, target, window);
        if mode.eq_ignore_ascii_case("developer") {
            let matching_xids: HashSet<_> = transactions
                .iter()
                .map(|transaction| transaction.xid)
                .collect();
            let wal: Vec<_> = records
                .iter()
                .filter(|entry| {
                    target.is_none()
                        || entry["Record"]["Xid"]
                            .as_u64()
                            .is_some_and(|xid| matching_xids.contains(&xid))
                })
                .collect();
            return Ok(json!({
                "Outcome": {"Status": true, "Command": "walinfo"},
                "Response": {"WAL": wal, "Truncated": truncated}
            })
            .to_string());
        }

        Ok(format_user_mode(
            &server,
            &transactions,
            target,
            window,
            truncated,
        ))
    }
}

async fn configured_servers(username: &str) -> anyhow::Result<Vec<String>> {
    let reply = PgmonetaClient::request_status(username, false)
        .await
        .context("Could not get the configured servers from pgmoneta")?;
    let status: Value = serde_json::from_str(&reply).context("Invalid pgmoneta status response")?;
    ensure!(
        status["Outcome"]["Status"].as_bool() == Some(true),
        "pgmoneta rejected the status request"
    );
    status["Response"]["Servers"]
        .as_array()
        .context("pgmoneta did not return its configured servers")?
        .iter()
        .map(|entry| {
            entry["Server"]
                .as_str()
                .map(str::to_owned)
                .context("pgmoneta returned a server without a name")
        })
        .collect()
}

async fn read_wal(username: &str, server: &str) -> anyhow::Result<(Vec<Value>, bool)> {
    let reply =
        PgmonetaClient::forward_request(username, Command::WALINFO, json!({"Server": server}))
            .await
            .context("Could not request WAL from pgmoneta")?;
    let mut reply: Value =
        serde_json::from_str(&reply).context("Invalid pgmoneta management response")?;
    if reply["Outcome"]["Status"].as_bool() == Some(true) {
        let truncated = reply["Response"]["Truncated"]
            .as_bool()
            .context("WAL response has no scan status")?;
        let Value::Array(mut records) = reply["Response"]["WAL"].take() else {
            bail!("WAL response does not contain records");
        };
        records.sort_by_key(|entry| entry["Record"]["EndLSN"].as_u64());
        return Ok((records, truncated));
    }
    let error = reply["Outcome"]["Error"]
        .as_u64()
        .and_then(|error| u32::try_from(error).ok())
        .context("WAL response has no management error code")?;
    if error == ManagementError::MANAGEMENT_ERROR_UNKNOWN_COMMAND {
        let config = CONFIG
            .get()
            .context("Configuration has not been initialized")?;
        if config.pgmoneta.base_dir.is_some() {
            return read_local_wal(username, server).await;
        }
        bail!(
            "This pgmoneta server does not support the WAL management command. Enable local WAL inspection or upgrade pgmoneta"
        );
    }
    bail!("{}", ManagementError::translate_error_enum(error))
}

async fn read_local_wal(username: &str, server: &str) -> anyhow::Result<(Vec<Value>, bool)> {
    let config = CONFIG
        .get()
        .context("Configuration has not been initialized")?;
    let base = config
        .pgmoneta
        .base_dir
        .as_deref()
        .filter(|base| !base.trim().is_empty())
        .context("Local WAL inspection requires [pgmoneta].base_dir")?;
    ensure!(
        matches!(
            Path::new(server).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(name)] if *name == server
        ),
        "Invalid pgmoneta server name"
    );

    ensure!(
        configured_servers(username)
            .await?
            .iter()
            .any(|name| name == server),
        "Unknown pgmoneta server"
    );

    let base = tokio::fs::canonicalize(base)
        .await
        .context("Cannot open the configured pgmoneta data directory")?;
    let wal_dir = base.join(server).join("wal");
    let canonical = tokio::fs::canonicalize(&wal_dir)
        .await
        .context("Cannot open the server WAL directory")?;
    ensure!(
        canonical == wal_dir,
        "The server WAL directory must be inside the configured directory without symlinks"
    );
    let (files, mut truncated) = recent_segments(&wal_dir)
        .await
        .context("Could not list the local WAL archive")?;

    let mut batches = Vec::new();
    let mut remaining_records = MAX_RECORDS;
    let mut remaining_bytes = MAX_OUTPUT_BYTES;
    for path in files {
        if remaining_records == 0 || remaining_bytes == 0 {
            truncated = true;
            break;
        }
        let (records, bytes) = read_segment(&path, remaining_records + 1, remaining_bytes).await?;
        let mut records = records;
        if records.len() > remaining_records {
            truncated = true;
            records.truncate(remaining_records);
        }
        remaining_records -= records.len();
        remaining_bytes -= bytes;
        batches.push(records);
    }
    Ok((batches.into_iter().rev().flatten().collect(), truncated))
}

async fn recent_segments(wal_dir: &Path) -> anyhow::Result<(Vec<PathBuf>, bool)> {
    let mut entries = tokio::fs::read_dir(wal_dir).await?;
    let mut files = BTreeMap::new();
    let mut truncated = false;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let Some(segment) = name.to_str().and_then(segment_name) else {
            continue;
        };
        if !entry.file_type().await?.is_file() {
            continue;
        }
        if let Some(previous) = files.insert(segment.to_owned(), entry.path()) {
            bail!(
                "Multiple WAL files exist for the same segment: {}",
                previous.display()
            );
        }
        if files.len() > MAX_SEGMENTS {
            files.pop_first();
            truncated = true;
        }
    }
    if let Some((newest, _)) = files.last_key_value() {
        let timeline = newest[..8].to_owned();
        let original_len = files.len();
        files.retain(|segment, _| segment.starts_with(&timeline));
        truncated |= original_len != files.len();
    }
    Ok((files.into_values().rev().collect(), truncated))
}

fn segment_name(name: &str) -> Option<&str> {
    let (segment, suffix) = name.split_once('.').unwrap_or((name, ""));
    let suffix = suffix.strip_suffix(".aes").unwrap_or(suffix);
    (segment.len() == 24
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte))
        && matches!(suffix, "" | "aes" | "zstd" | "gz" | "lz4" | "bz2"))
    .then_some(segment)
}

async fn read_segment(
    path: &Path,
    limit: usize,
    max_bytes: usize,
) -> anyhow::Result<(Vec<Value>, usize)> {
    let mut child = tokio::process::Command::new("pgmoneta-walinfo")
        .env("TZ", "UTC")
        .args(["--format", "json", "--limit", &limit.to_string()])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("Could not start pgmoneta-walinfo")?;
    let mut stdout = child
        .stdout
        .take()
        .context("Could not capture WAL output")?
        .take(max_bytes as u64 + 1);
    let stderr = child
        .stderr
        .take()
        .context("Could not capture WAL diagnostics")?;
    let stdout = async {
        let mut output = Vec::new();
        stdout
            .read_to_end(&mut output)
            .await
            .context("Could not read WAL output")?;
        ensure!(
            output.len() <= max_bytes,
            "WAL output exceeded the scan budget"
        );
        Ok::<_, anyhow::Error>(output)
    };
    let stderr = async {
        read_stderr_tail(stderr)
            .await
            .context("Could not read WAL diagnostics")
    };
    let (output, diagnostics) = tokio::try_join!(stdout, stderr)?;
    let status = child
        .wait()
        .await
        .context("Could not wait for pgmoneta-walinfo")?;
    if !status.success() {
        tracing::warn!(segment = %path.display(), %status, stderr = ?String::from_utf8_lossy(&diagnostics), "WAL decoder failed");
        bail!("pgmoneta-walinfo could not read a WAL segment. See the server log for details");
    }
    Ok((parse_walinfo_stdout(&output)?, output.len()))
}

async fn read_stderr_tail(mut stderr: impl AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
    let mut tail = Vec::with_capacity(MAX_STDERR_BYTES);
    let mut chunk = [0; MAX_STDERR_BYTES];
    loop {
        let len = stderr.read(&mut chunk).await?;
        if len == 0 {
            return Ok(tail);
        }
        let excess = (tail.len() + len).saturating_sub(MAX_STDERR_BYTES);
        tail.drain(..excess);
        tail.extend_from_slice(&chunk[..len]);
    }
}

#[derive(Deserialize)]
struct WalOutput {
    #[serde(rename = "WAL")]
    records: Vec<Value>,
}

fn parse_walinfo_stdout(output: &[u8]) -> anyhow::Result<Vec<Value>> {
    let mut records = Vec::new();
    for document in serde_json::Deserializer::from_slice(output).into_iter::<WalOutput>() {
        records.extend(document.context("Invalid pgmoneta-walinfo JSON")?.records);
    }
    ensure!(
        !output.iter().all(u8::is_ascii_whitespace),
        "pgmoneta-walinfo returned no JSON"
    );
    Ok(records)
}

fn parse_target(input: &str, now: DateTime<Utc>) -> anyhow::Result<DateTime<Utc>> {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(input.trim()) {
        ensure!(
            timestamp.nanosecond() < 1_000_000_000,
            "Leap seconds are not supported in WAL queries"
        );
        return Ok(timestamp.to_utc());
    }
    Ok(now
        .date_naive()
        .and_time(parse_time_filter(input)?)
        .and_utc())
}

/// Parses a UTC time of day, including 24-hour clocks and AM/PM forms.
pub fn parse_time_filter(input: &str) -> anyhow::Result<NaiveTime> {
    let clock = input.trim().to_ascii_uppercase().replace('.', ":");
    for format in [
        "%H:%M:%S",
        "%H:%M",
        "%I:%M:%S%p",
        "%I:%M%p",
        "%I:%M:%S %p",
        "%I:%M %p",
    ] {
        if let Ok(time) = NaiveTime::parse_from_str(&clock, format) {
            ensure!(
                time.nanosecond() < 1_000_000_000,
                "Leap seconds are not supported in WAL queries"
            );
            return Ok(time);
        }
    }
    if let Some((hour, suffix)) = clock
        .strip_suffix("AM")
        .map(|hour| (hour, "AM"))
        .or_else(|| clock.strip_suffix("PM").map(|hour| (hour, "PM")))
    {
        let clock = format!("{}:00{suffix}", hour.trim());
        if let Ok(time) = NaiveTime::parse_from_str(&clock, "%I:%M%p") {
            return Ok(time);
        }
    }
    bail!("Use a clock time such as 4.02pm or an RFC 3339 timestamp with an offset")
}

fn record_timestamp(record: &Value) -> Option<DateTime<Utc>> {
    const POSTGRES_EPOCH_UNIX_MICROS: i64 = 946_684_800_000_000;
    if let Some(timestamp) = record["TimestampPgMicros"].as_i64() {
        return timestamp
            .checked_add(POSTGRES_EPOCH_UNIX_MICROS)
            .and_then(DateTime::from_timestamp_micros);
    }
    record["Timestamp"]
        .as_str()
        .and_then(parse_wal_timestamp)
        .or_else(|| record["Data"].as_str().and_then(parse_wal_timestamp))
}

fn parse_wal_timestamp(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(value) {
        return Some(timestamp.to_utc());
    }
    let fields: Vec<_> = value.split_whitespace().take(3).collect();
    let [date, time, "UTC" | "GMT"] = fields.as_slice() else {
        return None;
    };
    chrono::NaiveDateTime::parse_from_str(&format!("{date} {time}"), "%Y-%m-%d %H:%M:%S%.f")
        .ok()
        .map(|timestamp| timestamp.and_utc())
}

struct Transaction {
    xid: u64,
    records: usize,
    outcome: &'static str,
    ended_at: Option<DateTime<Utc>>,
}

fn summarize_transactions(
    records: &[Value],
    target: Option<DateTime<Utc>>,
    window: u32,
) -> Vec<Transaction> {
    let mut indexes = HashMap::new();
    let mut transactions = Vec::<Transaction>::new();
    for entry in records {
        let record = &entry["Record"];
        let Some(xid) = record["Xid"].as_u64().filter(|xid| *xid != 0) else {
            continue;
        };
        let index = *indexes.entry(xid).or_insert_with(|| {
            transactions.push(Transaction {
                xid,
                records: 0,
                outcome: "outcome unknown",
                ended_at: None,
            });
            transactions.len() - 1
        });
        let transaction = &mut transactions[index];
        transaction.records += 1;
        if record["ResourceManager"].as_str() == Some("Transaction") {
            let outcome = match record["Info"].as_u64().map(|info| info & 0x70) {
                Some(0x00 | 0x30) => "committed",
                Some(0x20 | 0x40) => "aborted",
                _ => continue,
            };
            transaction.outcome = outcome;
            transaction.ended_at = record_timestamp(record);
        }
    }
    if let Some(target) = target {
        let window = Duration::minutes(i64::from(window));
        transactions.retain(|transaction| {
            transaction
                .ended_at
                .is_some_and(|ended_at| (ended_at - target).abs() <= window)
        });
    }
    transactions.sort_by_key(|transaction| (transaction.ended_at, transaction.xid));
    transactions
}

fn wal_display_text(text: &str) -> String {
    let mut output = String::new();
    for (index, ch) in text.chars().filter(|ch| {
        !matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
            && (!ch.is_control() || ch.is_whitespace())
    }).enumerate() {
        if index == 120 {
            output.push('…');
            break;
        }
        if ch.is_whitespace() {
            output.push(' ');
        } else {
            if matches!(ch, '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '<' | '>' | '#' | '!' | '|' | '~' | '&' | ':') {
                output.push('\\');
            }
            output.push(ch);
        }
    }
    output
}

fn format_wal_records(server: &str, records: &[Value], truncated: bool) -> String {
    let mut output = format!("## Recent WAL records for {}\n\n", wal_display_text(server));
    if truncated {
        output.push_str("Only part of the WAL archive was scanned.\n\n");
    }
    if records.is_empty() {
        output.push_str("No WAL records found.");
        return output;
    }
    let start = records.len().saturating_sub(MAX_DISPLAY_RECORDS);
    if start > 0 {
        let _ = writeln!(
            output,
            "Showing the last {MAX_DISPLAY_RECORDS} of {} scanned records.\n",
            records.len()
        );
    }
    output.push_str("| Resource manager | Start LSN | End LSN | Transaction | Details |\n| --- | --- | --- | --- | --- |\n");
    for entry in &records[start..] {
        let record = &entry["Record"];
        if record["Partial"].as_bool() == Some(true) {
            output
                .push_str("| Partial record | — | — | — | Continues across a segment boundary |\n");
            continue;
        }
        let lsn = |field: &str| {
            record[field].as_u64().map_or_else(
                || "—".into(),
                |value| format!("{:X}/{:08X}", value >> 32, value as u32),
            )
        };
        let xid = record["Xid"]
            .as_u64()
            .filter(|xid| *xid != 0)
            .map_or_else(|| "—".into(), |xid| xid.to_string());
        let manager = wal_display_text(record["ResourceManager"].as_str().unwrap_or("Unknown"));
        let details = ["Data", "Description"]
            .iter()
            .filter_map(|field| record[*field].as_str())
            .filter(|detail| !detail.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let details = wal_display_text(&details);
        let _ = writeln!(
            output,
            "| {manager} | {} | {} | {xid} | {details} |",
            lsn("StartLSN"),
            lsn("EndLSN")
        );
    }
    output
}

fn format_user_mode(
    server: &str,
    transactions: &[Transaction],
    target: Option<DateTime<Utc>>,
    window: u32,
    truncated: bool,
) -> String {
    let mut output = format!("## WAL activity for {}\n\n", wal_display_text(server));
    if let Some(target) = target {
        let _ = writeln!(
            output,
            "Transactions ending within {window} minutes of {}.\n",
            target.format("%Y-%m-%d %H:%M:%S%.f UTC")
        );
    }
    if truncated {
        output.push_str("Only part of the WAL archive was scanned.\n\n");
    }
    if transactions.is_empty() {
        output.push_str("No matching transactions in the scanned WAL.");
        return output;
    }
    output.push_str(
        "| Transaction | Outcome | End time (UTC) | WAL records |\n| --- | --- | --- | --- |\n",
    );
    for transaction in transactions {
        let ended_at = transaction
            .ended_at
            .map_or_else(|| "Unknown".into(), |time| time.to_rfc3339());
        let _ = writeln!(
            output,
            "| {} | {} | {} | {} |",
            transaction.xid, transaction.outcome, ended_at, transaction.records
        );
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_wal_display_includes_record_details_and_lsns() {
        let records = [json!({"Record": {
            "ResourceManager": "Heap", "StartLSN": 0x1_00000010_u64,
            "EndLSN": 0x1_00000020_u64, "Xid": 42, "Data": "INSERT",
            "Description": "rel 1663/16384/16390"
        }})];
        let output = format_wal_records("primary", &records, false);
        assert!(
            output
                .contains("| Heap | 1/00000010 | 1/00000020 | 42 | INSERT rel 1663/16384/16390 |")
        );
    }

    #[test]
    fn wal_display_escapes_markup_and_removes_control_characters() {
        let output = wal_display_text("a`b ![x](icon) |\u{202e}c\u{200f}\u{001b}\n");
        assert_eq!(output, r"a\`b \!\[x\]\(icon\) \|c ");
    }

    #[tokio::test]
    async fn wal_stderr_keeps_only_the_last_bytes() {
        let mut diagnostics = vec![b'a'; MAX_STDERR_BYTES * 2];
        diagnostics.extend_from_slice(b"decoder failed");
        let tail = read_stderr_tail(diagnostics.as_slice()).await.unwrap();
        assert_eq!(tail.len(), MAX_STDERR_BYTES);
        assert!(tail.ends_with(b"decoder failed"));
    }

    #[test]
    fn clock_inputs_use_today_in_utc_and_offsets_are_preserved() {
        let today = "2026-12-18T23:59:00Z".parse().unwrap();
        for clock in ["4.02pm", "4:02 PM", "16:02"] {
            assert_eq!(
                parse_target(clock, today).unwrap().to_rfc3339(),
                "2026-12-18T16:02:00+00:00"
            );
        }
        assert_eq!(parse_time_filter("4pm").unwrap().to_string(), "16:00:00");
        assert_eq!(
            parse_target("2026-12-17T21:32:00+05:30", today)
                .unwrap()
                .to_rfc3339(),
            "2026-12-17T16:02:00+00:00"
        );
    }

    #[test]
    fn clock_inputs_reject_leap_seconds() {
        let today = "2026-12-18T00:00:00Z".parse().unwrap();
        for time in ["23:59:60", "16:02:60", "2026-12-31T23:59:60Z"] {
            assert!(parse_target(time, today).is_err(), "{time}");
        }
    }

    #[test]
    fn transactions_keep_their_date_and_distinguish_commit_and_abort() {
        let records = [
            json!({"Record": {"Xid": 1, "ResourceManager": "Heap"}}),
            json!({"Record": {"Xid": 1, "ResourceManager": "Transaction", "Info": 0xB0, "Data": "2026-12-17 23:59:00.000000 UTC"}}),
            json!({"Record": {"Xid": 2, "ResourceManager": "Transaction", "Info": 0x20, "Data": "2026-12-18 00:01:00.000000 UTC"}}),
            json!({"Record": {"Xid": 3, "ResourceManager": "Transaction", "Info": 0, "Data": "2026-12-17 00:01:00.000000 UTC"}}),
            json!({"Record": {"Xid": 4, "ResourceManager": "Heap", "Timestamp": "2026-12-18T00:01:00Z"}}),
        ];
        let target = "2026-12-18T00:00:00Z".parse().unwrap();
        let transactions = summarize_transactions(&records, Some(target), 2);
        assert_eq!(
            transactions
                .iter()
                .map(|transaction| (transaction.xid, transaction.outcome, transaction.records))
                .collect::<Vec<_>>(),
            [(1, "committed", 2), (2, "aborted", 1)]
        );
    }

    #[test]
    fn remote_commit_timestamp_uses_the_postgres_epoch() {
        let record =
            json!({"TimestampPgMicros": 1_000_000, "Timestamp": "2000-01-01 05:30:01 IST"});
        assert_eq!(
            record_timestamp(&record).unwrap().to_rfc3339(),
            "2000-01-01T00:00:01+00:00"
        );
    }

    #[test]
    fn wal_parser_preserves_braces_in_strings_and_rejects_partial_output() {
        let first = r#"{"WAL":[{"Record":{"Data":"a } brace"}}]}"#;
        let second = r#"{"WAL":[{"Record":{"Xid":2}}]}"#;
        assert_eq!(
            parse_walinfo_stdout(format!("{first}\n{second}").as_bytes())
                .unwrap()
                .len(),
            2
        );
        assert!(parse_walinfo_stdout(format!("{first}{{").as_bytes()).is_err());
        assert!(parse_walinfo_stdout(br#"{"WAL":[]}"#).unwrap().is_empty());
    }

    #[test]
    fn selects_only_archive_segment_names() {
        let segment = "0000000100000000000000CA";
        for suffix in ["", ".zstd", ".gz.aes", ".aes"] {
            assert_eq!(segment_name(&format!("{segment}{suffix}")), Some(segment));
        }
        for suffix in [".partial", ".history", ".backup", ".tar"] {
            assert_eq!(segment_name(&format!("{segment}{suffix}")), None);
        }
    }
}
