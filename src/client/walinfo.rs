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
use serde::de::{DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::io::SyncIoBridge;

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
            let wal = filter_developer_records(&records, &transactions, target);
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
    read_archive(&wal_dir).await
}

async fn read_archive(wal_dir: &Path) -> anyhow::Result<(Vec<Value>, bool)> {
    let (files, truncated) = recent_segments(wal_dir)
        .await
        .context("Could not list the local WAL archive")?;
    if files.is_empty() {
        return Ok((Vec::new(), truncated));
    }
    let staging = tempfile::tempdir().context("Could not create a WAL staging directory")?;
    for path in files {
        stage_segment(&path, staging.path()).await?;
    }
    // Directory mode decodes in filename order in one process, preserving continuation records.
    let tail = decode_archive(staging.path()).await?;
    let records = tail.records.into_iter().map(|(record, _)| record).collect();
    Ok((records, truncated || tail.truncated))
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
        if !is_wal_file(&entry).await? {
            continue;
        }
        let path = entry.path();
        match files.entry(segment.to_owned()) {
            Entry::Vacant(selected) => {
                selected.insert(path);
            }
            Entry::Occupied(mut selected) => {
                // The source name sorts before its replacement's appended suffix.
                if path < *selected.get() {
                    selected.insert(path);
                }
            }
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

async fn stage_segment(path: &Path, staging: &Path) -> anyhow::Result<()> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("Invalid WAL filename")?;
    let segment = segment_name(name).context("Invalid WAL segment name")?;
    let directory = path
        .parent()
        .context("WAL segment has no parent directory")?;
    let mut path = path.to_owned();
    // A segment can move from plain to compressed to encrypted while we open it.
    for attempt in 0..3 {
        match tokio::fs::File::open(&path).await {
            Ok(mut source) => {
                let staged = staging.join(path.file_name().context("WAL segment has no filename")?);
                let mut destination = tokio::fs::File::create(&staged)
                    .await
                    .context("Could not stage a WAL segment")?;
                tokio::io::copy(&mut source, &mut destination)
                    .await
                    .context("Could not copy a WAL segment")?;
                destination
                    .flush()
                    .await
                    .context("Could not flush the staged WAL segment")?;
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && attempt < 2 => {
                let Some(replacement) = find_segment(directory, segment).await? else {
                    break;
                };
                path = replacement;
            }
            Err(error) => return Err(error).context("Could not open a WAL segment"),
        }
    }
    bail!("A WAL segment disappeared while scanning the archive")
}

async fn find_segment(directory: &Path, segment: &str) -> anyhow::Result<Option<PathBuf>> {
    let mut entries = tokio::fs::read_dir(directory)
        .await
        .context("Could not refresh the local WAL archive")?;
    let mut selected = None;
    while let Some(entry) = entries
        .next_entry()
        .await
        .context("Could not refresh WAL segments")?
    {
        if entry.file_name().to_str().and_then(segment_name) == Some(segment)
            && is_wal_file(&entry).await?
        {
            let path = entry.path();
            if selected.as_ref().is_none_or(|current| &path < current) {
                selected = Some(path);
            }
        }
    }
    Ok(selected)
}

async fn is_wal_file(entry: &tokio::fs::DirEntry) -> anyhow::Result<bool> {
    match entry.file_type().await {
        Ok(file_type) => Ok(file_type.is_file()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Could not check a WAL segment type"),
    }
}

async fn decode_archive(path: &Path) -> anyhow::Result<WalTail> {
    // The decoder's --limit keeps the oldest records. Apply the limit to the streamed tail instead.
    let mut child = tokio::process::Command::new("pgmoneta-walinfo")
        .env("TZ", "UTC")
        .args(["--format", "json"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("Could not start pgmoneta-walinfo")?;
    let stdout = child
        .stdout
        .take()
        .context("Could not capture WAL output")?;
    let stderr = child
        .stderr
        .take()
        .context("Could not capture WAL diagnostics")?;
    let stdout = SyncIoBridge::new(stdout);
    let parse = tokio::task::spawn_blocking(move || {
        parse_walinfo_stdout(BufReader::new(stdout), MAX_RECORDS, MAX_OUTPUT_BYTES)
    });
    let stderr = async {
        read_stderr_tail(stderr)
            .await
            .context("Could not read WAL diagnostics")
    };
    let (output, diagnostics) = tokio::try_join!(
        async { parse.await.context("Could not parse WAL output") },
        stderr
    )?;
    let status = child
        .wait()
        .await
        .context("Could not wait for pgmoneta-walinfo")?;
    if !status.success() {
        tracing::warn!(segment = %path.display(), %status, stderr = ?String::from_utf8_lossy(&diagnostics), "WAL decoder failed");
        bail!("pgmoneta-walinfo could not read a WAL segment. See the server log for details");
    }
    output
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

#[derive(Default)]
struct WalTail {
    records: VecDeque<(Value, usize)>,
    bytes: usize,
    truncated: bool,
}

struct WalTailVisitor<'a> {
    tail: &'a mut WalTail,
    limit: usize,
    max_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for WalTailVisitor<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for WalTailVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a pgmoneta-walinfo document or WAL record array")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut saw_wal = false;
        while let Some(key) = map.next_key::<String>()? {
            if key == "WAL" {
                if saw_wal {
                    return Err(serde::de::Error::duplicate_field("WAL"));
                }
                map.next_value_seed(WalTailVisitor {
                    tail: self.tail,
                    limit: self.limit,
                    max_bytes: self.max_bytes,
                })?;
                saw_wal = true;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        if !saw_wal {
            return Err(serde::de::Error::missing_field("WAL"));
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        while let Some(record) = sequence.next_element::<Value>()? {
            let bytes = record.to_string().len() + 1;
            while self.tail.records.len() == self.limit || bytes > self.max_bytes - self.tail.bytes
            {
                self.tail.truncated = true;
                let Some((_, removed)) = self.tail.records.pop_front() else {
                    break;
                };
                self.tail.bytes -= removed;
            }
            if self.limit > 0 && bytes <= self.max_bytes {
                self.tail.records.push_back((record, bytes));
                self.tail.bytes += bytes;
            }
        }
        Ok(())
    }
}

struct LossyWalReader<R> {
    input: R,
    line: Vec<u8>,
    decoded: io::Cursor<Vec<u8>>,
    after_array_header: bool,
}

impl<R: BufRead> Read for LossyWalReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.decoded.position() as usize == self.decoded.get_ref().len() {
            self.line.clear();
            // The CLI emits at most one record per line. Bound the temporary input buffer.
            self.input
                .by_ref()
                .take(MAX_OUTPUT_BYTES as u64 + 1)
                .read_until(b'\n', &mut self.line)?;
            if self.line.len() > MAX_OUTPUT_BYTES {
                return Err(io::Error::other("WAL record exceeded the scan budget"));
            }
            // Older directory-mode decoders carry the record counter across JSON documents.
            // That puts a separator on its own line before the first record of later segments.
            if self.after_array_header && self.line.trim_ascii() == b"," {
                self.line.clear();
                self.input
                    .by_ref()
                    .take(MAX_OUTPUT_BYTES as u64 + 1)
                    .read_until(b'\n', &mut self.line)?;
                if self.line.len() > MAX_OUTPUT_BYTES {
                    return Err(io::Error::other("WAL record exceeded the scan budget"));
                }
                if !self.line.starts_with(b"{\"Record\": ") {
                    return Err(io::Error::other(
                        "Invalid WAL record after segment separator",
                    ));
                }
            }
            self.after_array_header =
                matches!(self.line.trim_ascii(), b"{ \"WAL\": [" | b"]}{ \"WAL\": [");
            self.decoded = io::Cursor::new(
                String::from_utf8_lossy(&self.line)
                    .into_owned()
                    .into_bytes(),
            );
        }
        Read::read(&mut self.decoded, buf)
    }
}

fn parse_walinfo_stdout(
    output: impl BufRead,
    limit: usize,
    max_bytes: usize,
) -> anyhow::Result<WalTail> {
    let mut reader = BufReader::new(LossyWalReader {
        input: output,
        line: Vec::new(),
        decoded: io::Cursor::default(),
        after_array_header: false,
    });
    let mut tail = WalTail::default();
    let mut saw_document = false;
    loop {
        let available = reader.fill_buf().context("Could not read WAL output")?;
        if available.is_empty() {
            break;
        }
        if let Some(start) = available
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
        {
            reader.consume(start);
            let mut document = serde_json::Deserializer::from_reader(&mut reader);
            serde::Deserializer::deserialize_map(
                &mut document,
                WalTailVisitor {
                    tail: &mut tail,
                    limit,
                    max_bytes,
                },
            )
            .context("Invalid pgmoneta-walinfo JSON")?;
            saw_document = true;
        } else {
            let whitespace = available.len();
            reader.consume(whitespace);
        }
    }
    ensure!(saw_document, "pgmoneta-walinfo returned no JSON");
    Ok(tail)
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

fn is_prepared_xact_completion(record: &Value) -> bool {
    record["ResourceManager"].as_str() == Some("Transaction")
        && matches!(
            record["Info"].as_u64().map(|info| info & 0x70),
            Some(0x30 | 0x40)
        )
}

fn split_prepared_xid_prefix(data: &str) -> Option<(u64, &str)> {
    let (prefix, rest) = data.split_once(": ")?;
    if prefix.is_empty() || !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let xid = prefix.parse::<u64>().ok().filter(|xid| *xid != 0)?;
    Some((xid, rest))
}

fn record_xid(record: &Value) -> Option<u64> {
    match record["Xid"].as_u64() {
        Some(0) if is_prepared_xact_completion(record) => record["Data"]
            .as_str()
            .and_then(split_prepared_xid_prefix)
            .map(|(xid, _)| xid),
        Some(xid) if xid != 0 => Some(xid),
        _ => None,
    }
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
        .or_else(|| {
            record["Data"].as_str().and_then(|data| {
                let data = if is_prepared_xact_completion(record) {
                    split_prepared_xid_prefix(data).map_or(data, |(_, rest)| rest)
                } else {
                    data
                };
                parse_wal_timestamp(data)
            })
        })
}

fn parse_wal_timestamp(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(value) {
        return Some(timestamp.to_utc());
    }
    let fields: Vec<_> = value.split_whitespace().take(3).collect();
    let [date, time, tz] = fields.as_slice() else {
        return None;
    };
    if !matches!(tz.strip_suffix(';').unwrap_or(tz), "UTC" | "GMT") {
        return None;
    }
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

fn filter_developer_records<'a>(
    records: &'a [Value],
    transactions: &[Transaction],
    target: Option<DateTime<Utc>>,
) -> Vec<&'a Value> {
    if target.is_none() {
        return records.iter().collect();
    }
    let matching_xids: HashSet<_> = transactions
        .iter()
        .map(|transaction| transaction.xid)
        .collect();
    records
        .iter()
        .filter(|entry| {
            record_xid(&entry["Record"]).is_some_and(|xid| matching_xids.contains(&xid))
        })
        .collect()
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
        let Some(xid) = record_xid(record) else {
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

    fn parse_test_output(output: &[u8]) -> anyhow::Result<Vec<Value>> {
        Ok(parse_walinfo_stdout(output, MAX_RECORDS, MAX_OUTPUT_BYTES)?
            .records
            .into_iter()
            .map(|(record, _)| record)
            .collect())
    }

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
    fn prepared_transaction_completions_recover_xid_and_timestamp() {
        let records = [
            json!({"Record": {"Xid": 42, "ResourceManager": "Heap"}}),
            json!({"Record": {
                "Xid": 0,
                "ResourceManager": "Transaction",
                "Info": 0xB0,
                "Data": "42: 2026-12-18 00:01:00.000000 UTC; sync"
            }}),
            json!({"Record": {"Xid": 43, "ResourceManager": "Heap"}}),
            json!({"Record": {
                "Xid": 0,
                "ResourceManager": "Transaction",
                "Info": 0x40,
                "Data": "43: 2026-12-18 00:01:30.000000 UTC"
            }}),
            json!({"Record": {
                "Xid": 0,
                "ResourceManager": "Transaction",
                "Info": 0x00,
                "Data": "44: 2026-12-18 00:01:00.000000 UTC"
            }}),
        ];
        let target = "2026-12-18T00:01:00Z".parse().unwrap();
        let transactions = summarize_transactions(&records, Some(target), 2);
        assert_eq!(
            transactions
                .iter()
                .map(|transaction| (
                    transaction.xid,
                    transaction.outcome,
                    transaction.records,
                    transaction.ended_at.map(|time| time.to_rfc3339())
                ))
                .collect::<Vec<_>>(),
            [
                (
                    42,
                    "committed",
                    2,
                    Some("2026-12-18T00:01:00+00:00".to_owned())
                ),
                (
                    43,
                    "aborted",
                    2,
                    Some("2026-12-18T00:01:30+00:00".to_owned())
                ),
            ]
        );

        let filtered = filter_developer_records(&records, &transactions, Some(target));
        assert_eq!(filtered.len(), 4);
        assert_eq!(filtered[1]["Record"]["Xid"], 0);
        assert_eq!(filtered[3]["Record"]["Xid"], 0);
        assert_eq!(record_timestamp(&records[4]["Record"]), None);
    }

    #[test]
    fn wal_parser_preserves_braces_in_strings_and_rejects_partial_output() {
        let first = r#"{"WAL":[{"Record":{"Data":"a } brace"}}]}"#;
        let second = r#"{"WAL":[{"Record":{"Xid":2}}]}"#;
        assert_eq!(
            parse_test_output(format!("{first}\n{second}").as_bytes())
                .unwrap()
                .len(),
            2
        );
        assert!(parse_test_output(format!("{first}{{").as_bytes()).is_err());
        assert!(parse_test_output(br#"{"WAL":[]}"#).unwrap().is_empty());
    }

    #[test]
    fn wal_parser_accepts_the_directory_mode_separator_between_segments() {
        let output = b"{ \"WAL\": [\n{\"Record\": {\"Xid\": 1}}\n]}{ \"WAL\": [\n,\n{\"Record\": {\"Xid\": 2}}\n]}";
        let records = parse_test_output(output).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[1]["Record"]["Xid"], 2);
        assert!(parse_test_output(b"{ \"WAL\": [\n,\n]}").is_err());
    }

    #[cfg(target_endian = "little")]
    #[tokio::test]
    #[ignore = "requires pgmoneta-walinfo in PATH"]
    async fn local_archive_reassembles_a_record_that_spans_segments() {
        const PAGE: usize = 8192;
        const LONG_HEADER: usize = 40;
        const SPLIT: usize = PAGE - 64;

        fn segment(page: u64, continuation: usize) -> Vec<u8> {
            let mut bytes = vec![0; PAGE];
            bytes[0..2].copy_from_slice(&0xD116_u16.to_le_bytes()); // PostgreSQL 17 magic
            bytes[2..4].copy_from_slice(&(2_u16 | u16::from(continuation != 0)).to_le_bytes());
            bytes[4..8].copy_from_slice(&1_u32.to_le_bytes()); // timeline
            bytes[8..16].copy_from_slice(&(page * PAGE as u64).to_le_bytes());
            bytes[16..20].copy_from_slice(&(continuation as u32).to_le_bytes());
            bytes[24..32].copy_from_slice(&1_u64.to_le_bytes()); // system ID
            bytes[32..36].copy_from_slice(&(PAGE as u32).to_le_bytes());
            bytes[36..40].copy_from_slice(&(PAGE as u32).to_le_bytes());
            bytes
        }

        fn record(xid: u32, previous: usize, length: usize) -> Vec<u8> {
            let mut bytes = vec![0; length];
            bytes[0..4].copy_from_slice(&(length as u32).to_le_bytes());
            bytes[4..8].copy_from_slice(&xid.to_le_bytes());
            bytes[8..16].copy_from_slice(&(previous as u64).to_le_bytes());
            bytes[16] = 0x30; // XLOG_NEXTOID
            let payload = length - 24;
            if payload > 255 {
                bytes[24] = 254; // long main-data header
                bytes[25..29].copy_from_slice(&((payload - 5) as u32).to_le_bytes());
            } else {
                bytes[24] = 255; // short main-data header
                bytes[25] = (payload - 2) as u8;
            }
            let mut crc = u32::MAX;
            for &byte in bytes[24..].iter().chain(&bytes[..20]) {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ if crc & 1 == 1 { 0x82F63B78 } else { 0 };
                }
            }
            bytes[20..24].copy_from_slice(&(!crc).to_le_bytes());
            bytes
        }

        let archive = tempfile::tempdir().unwrap();
        let spanning = record(777, PAGE + LONG_HEADER, 152);
        let continuation = &spanning[PAGE - SPLIT..];
        let mut first = segment(1, 0);
        first[LONG_HEADER..SPLIT].copy_from_slice(&record(555, 0, SPLIT - LONG_HEADER));
        first[SPLIT..].copy_from_slice(&spanning[..PAGE - SPLIT]);
        let mut second = segment(2, continuation.len());
        let end = LONG_HEADER + continuation.len();
        second[LONG_HEADER..end].copy_from_slice(continuation);
        second[end..end + 40].copy_from_slice(&record(888, PAGE + SPLIT, 40));
        for (name, bytes) in [
            ("000000010000000000000001", first),
            ("000000010000000000000002", second),
        ] {
            tokio::fs::write(archive.path().join(name), bytes)
                .await
                .unwrap();
        }
        let (records, truncated) = read_archive(archive.path()).await.unwrap();
        let xids: Vec<_> = records
            .iter()
            .filter_map(|entry| entry["Record"]["Xid"].as_u64())
            .collect();
        assert_eq!(xids, [555, 777, 888], "decoded records: {records:?}");
        assert!(!truncated);
    }

    #[test]
    fn wal_parser_tolerates_invalid_utf8_in_strings_and_rejects_malformed_json() {
        let mut valid_with_bad_utf8 = br#"{"WAL":[{"Record":{"Data":"raw "#.to_vec();
        valid_with_bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        valid_with_bad_utf8.extend_from_slice(br#" bytes"}}]}"#);
        let parsed = parse_test_output(&valid_with_bad_utf8).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0]["Record"]["Data"].as_str(),
            Some("raw \u{fffd}\u{fffd} bytes")
        );

        let mut trailing_bad_utf8 = br#"{"WAL":[]} "#.to_vec();
        trailing_bad_utf8.push(0xff);
        assert!(parse_test_output(&trailing_bad_utf8).is_err());

        let mut truncated_with_bad_utf8 = br#"{"WAL":[{"Record":{"Data":"raw "#.to_vec();
        truncated_with_bad_utf8.push(0xff);
        assert!(parse_test_output(&truncated_with_bad_utf8).is_err());
    }

    #[test]
    fn wal_parser_keeps_newest_records_within_record_and_byte_budgets() {
        let mut output = String::from("{ \"WAL\": [\n");
        for xid in 1000..6004 {
            if xid != 1000 {
                output.push_str(",\n");
            }
            write!(output, "{{\"Record\": {{\"Xid\": {xid}}}}}").unwrap();
        }
        output.push_str("\n]}");

        let record_bytes = json!({"Record": {"Xid": 6003}}).to_string().len() + 1;
        for (limit, budget, expected) in
            [(2000, MAX_OUTPUT_BYTES, 2000), (2000, record_bytes * 3, 3)]
        {
            let tail = parse_walinfo_stdout(output.as_bytes(), limit, budget).unwrap();
            assert!(tail.truncated);
            assert_eq!(tail.bytes, record_bytes * expected);
            let xids: Vec<_> = tail
                .records
                .iter()
                .map(|(record, _)| record["Record"]["Xid"].as_u64().unwrap())
                .collect();
            assert_eq!(xids, (6004 - expected as u64..6004).collect::<Vec<_>>());
        }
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

    #[tokio::test]
    async fn recent_segments_prefers_the_source_while_its_replacement_exists() {
        let archive = tempfile::tempdir().unwrap();
        let files = [
            "0000000100000000000000CA",
            "0000000100000000000000CB.zstd",
            "0000000100000000000000CC.gz.aes",
        ];
        for name in [
            files[0],
            "0000000100000000000000CB.zstd.aes",
            "0000000100000000000000CA.zstd",
            files[1],
            files[2],
        ] {
            tokio::fs::write(archive.path().join(name), [])
                .await
                .unwrap();
        }
        let (selected, truncated) = recent_segments(archive.path()).await.unwrap();
        assert_eq!(
            selected,
            files
                .into_iter()
                .rev()
                .map(|name| archive.path().join(name))
                .collect::<Vec<_>>()
        );
        assert!(!truncated);
    }

    #[tokio::test]
    async fn stages_the_same_segment_after_the_archive_filename_changes() {
        let archive = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let source = archive.path().join("0000000100000000000000CA");
        let replacement = source.with_extension("zstd.aes");
        tokio::fs::write(&source, b"archived WAL").await.unwrap();
        let (listed, _) = recent_segments(archive.path()).await.unwrap();
        assert_eq!(listed, [source.clone()]);
        tokio::fs::rename(&source, &replacement).await.unwrap();
        stage_segment(&listed[0], staging.path()).await.unwrap();
        let staged = staging.path().join(replacement.file_name().unwrap());
        assert_eq!(tokio::fs::read(staged).await.unwrap(), b"archived WAL");
    }
}
