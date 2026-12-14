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

use super::constant::{LogLevel, LogType};
use crate::constant::LogMode;
use anyhow::Context;
use std::fs::OpenOptions;

#[cfg(unix)]
use syslog_tracing::Syslog;

#[cfg(windows)]
use std::io::Write;
#[cfg(windows)]
use tracing::{Level, Metadata};
#[cfg(windows)]
use tracing_subscriber::fmt::MakeWriter;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    REPORT_EVENT_TYPE, RegisterEventSourceW, ReportEventW,
};
#[cfg(windows)]
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW,
};

use tracing::level_filters::LevelFilter;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::RollingFileAppender;
use tracing_appender::rolling::Rotation;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::time::ChronoUtc;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};

/// The global logger for the application.
///
/// Handles initialization of logging to console, files, or syslog
/// using the `tracing` ecosystem.
pub struct Logger;

impl Logger {
    /// Initializes the logging system.
    ///
    /// This sets up the global subscriber for `tracing` events.
    ///
    /// # Arguments
    ///
    /// * `log_level` - The severity level (e.g., "info", "debug").
    /// * `log_type` - The output type ("console", "file", or "syslog").
    /// * `log_format` - The timestamp format for log messages.
    /// * `log_path` - The file path (required if `log_type` is "file").
    /// * `log_mode` - "create" (overwrite) or "append".
    /// * `log_rotation_age` - Rotation policy (e.g., "1h", "1d").
    ///
    /// # Returns
    ///
    /// Returns an optional `WorkerGuard`. This guard must be kept in scope
    /// by the `main` function to ensure logs are flushed before shutdown.
    pub fn init(
        log_level: &str,
        log_type: &str,
        log_format: &str,
        log_path: &str,
        log_mode: &str,
        log_rotation_age: &str,
    ) -> Option<WorkerGuard> {
        let (writer, guard) = Self::make_writer(log_type, log_path, log_mode, log_rotation_age)
            .unwrap_or_else(|e| {
                eprintln!(
                    "Failed to initialize logging: {:?} \nDefault logging to stderr",
                    e
                );
                (BoxMakeWriter::new(std::io::stderr), None)
            });
        let level = Self::get_level(log_level);
        let targets = Targets::new()
            .with_target("pgmoneta_mcp", level)
            .with_target("tokio", LevelFilter::WARN)
            .with_target("rmcp", LevelFilter::WARN)
            .with_default(LevelFilter::OFF);
        Registry::default()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_line_number(true)
                    .with_timer(ChronoUtc::new(log_format.to_string()))
                    .with_writer(writer)
                    .with_ansi(false)
                    .with_filter(targets),
            )
            .init();
        guard
    }

    fn get_level(log_level: &str) -> LevelFilter {
        match log_level {
            LogLevel::TRACE => LevelFilter::TRACE,
            LogLevel::DEBUG => LevelFilter::DEBUG,
            LogLevel::INFO => LevelFilter::INFO,
            LogLevel::WARN => LevelFilter::WARN,
            LogLevel::ERROR => LevelFilter::ERROR,
            _ => LevelFilter::INFO,
        }
    }

    fn make_writer(
        log_type: &str,
        log_path: &str,
        log_mode: &str,
        log_rotation_age: &str,
    ) -> anyhow::Result<(BoxMakeWriter, Option<WorkerGuard>)> {
        match log_type {
            LogType::CONSOLE => Ok((BoxMakeWriter::new(std::io::stderr), None)),
            LogType::FILE => match log_mode {
                LogMode::CREATE => {
                    let file = OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .open(log_path)
                        .context(format!("Failed to open log file: {}", log_path))?;

                    let (writer, _guard) = tracing_appender::non_blocking(file);
                    Ok((BoxMakeWriter::new(writer), Some(_guard)))
                }
                LogMode::APPEND => {
                    let rotation = Self::map_log_rotation_age(log_rotation_age)?;
                    let file_appender = RollingFileAppender::builder()
                        .rotation(rotation)
                        .filename_prefix(log_path)
                        .build(".")
                        .context(format!("Failed to open log file: {}", log_path))?;
                    let (writer, _guard) = tracing_appender::non_blocking(file_appender);
                    Ok((BoxMakeWriter::new(writer), Some(_guard)))
                }
                _ => Err(anyhow::anyhow!("Invalid log mode: {}", log_mode)),
            },
            #[cfg(unix)]
            LogType::SYSLOG => {
                let identity = c"pgmoneta-mcp";
                let (options, facility) = Default::default();
                let syslog = Syslog::new(identity, options, facility).unwrap();
                Ok((BoxMakeWriter::new(syslog), None))
            }
            #[cfg(windows)]
            LogType::SYSLOG => {
                if let Err(e) = winlog2::register("pgmoneta-mcp")
                    && !event_log_source_exists("pgmoneta-mcp")
                {
                    return Err(anyhow::anyhow!(
                        "Failed to register Windows Event Log source: {}",
                        e
                    ));
                }
                let event_log = EventLog::new("pgmoneta-mcp")?;
                Ok((BoxMakeWriter::new(event_log), None))
            }
            _ => Err(anyhow::anyhow!("Invalid log type: {}", log_type)),
        }
    }

    fn map_log_rotation_age(log_rotation_age: &str) -> anyhow::Result<Rotation> {
        let error_msg = format!("Invalid log rotation age: {}", log_rotation_age);
        if log_rotation_age.len() != 1 {
            Err(anyhow::anyhow!(error_msg))
        } else {
            let c = log_rotation_age.chars().next().unwrap();
            if c == 'm' || c == 'M' {
                Ok(Rotation::MINUTELY)
            } else if c == 'h' || c == 'H' {
                Ok(Rotation::HOURLY)
            } else if c == 'd' || c == 'D' {
                Ok(Rotation::DAILY)
            } else if c == 'w' || c == 'W' {
                Ok(Rotation::WEEKLY)
            } else if c == '0' {
                Ok(Rotation::NEVER)
            } else {
                Err(anyhow::anyhow!(error_msg))
            }
        }
    }
}

#[cfg(windows)]
const EVENT_LOG_MESSAGE_ID: u32 = 1;

#[cfg(windows)]
fn event_log_source_exists(source: &str) -> bool {
    let key: Vec<u16> = format!(
        "SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\{}",
        source
    )
    .encode_utf16()
    .chain(std::iter::once(0))
    .collect();
    let mut handle: HKEY = std::ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_READ, &mut handle) };
    if status != ERROR_SUCCESS {
        return false;
    }
    unsafe { RegCloseKey(handle) };
    true
}

#[cfg(windows)]
const EVENT_LOG_MAX_MESSAGE_LENGTH: usize = 31839;

#[cfg(windows)]
struct EventLog {
    handle: HANDLE,
}

#[cfg(windows)]
unsafe impl Send for EventLog {}

#[cfg(windows)]
unsafe impl Sync for EventLog {}

#[cfg(windows)]
impl EventLog {
    fn new(source: &str) -> anyhow::Result<Self> {
        let source: Vec<u16> = source.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { RegisterEventSourceW(std::ptr::null(), source.as_ptr()) };
        if handle.is_null() {
            return Err(anyhow::anyhow!(
                "Failed to open Windows Event Log source: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(EventLog { handle })
    }

    fn report(&self, event_type: REPORT_EVENT_TYPE, message: &str) -> std::io::Result<()> {
        let mut message: Vec<u16> = message.encode_utf16().collect();
        if message.len() > EVENT_LOG_MAX_MESSAGE_LENGTH {
            message.truncate(EVENT_LOG_MAX_MESSAGE_LENGTH);
            if message.last().is_some_and(|c| (0xD800..0xDC00).contains(c)) {
                message.pop();
            }
        }
        message.push(0);
        let strings = [message.as_ptr()];
        let ok = unsafe {
            ReportEventW(
                self.handle,
                event_type,
                0,
                EVENT_LOG_MESSAGE_ID,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for EventLog {
    fn drop(&mut self) {
        unsafe { DeregisterEventSource(self.handle) };
    }
}

#[cfg(windows)]
impl<'a> MakeWriter<'a> for EventLog {
    type Writer = EventLogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        EventLogWriter {
            event_log: self,
            event_type: EVENTLOG_INFORMATION_TYPE,
            buffer: Vec::new(),
        }
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        let event_type = match *meta.level() {
            Level::ERROR => EVENTLOG_ERROR_TYPE,
            Level::WARN => EVENTLOG_WARNING_TYPE,
            _ => EVENTLOG_INFORMATION_TYPE,
        };
        EventLogWriter {
            event_log: self,
            event_type,
            buffer: Vec::new(),
        }
    }
}

#[cfg(windows)]
struct EventLogWriter<'a> {
    event_log: &'a EventLog,
    event_type: REPORT_EVENT_TYPE,
    buffer: Vec<u8>,
}

#[cfg(windows)]
impl std::io::Write for EventLogWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buffer.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for EventLogWriter<'_> {
    fn drop(&mut self) {
        let message = String::from_utf8_lossy(&self.buffer);
        let message = message.trim_end();
        if !message.is_empty()
            && let Err(e) = self.event_log.report(self.event_type, message)
        {
            let _ = writeln!(
                std::io::stderr().lock(),
                "Failed to write to the Windows Event Log: {e}: {message}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_writer_returns_error_when_log_file_cannot_be_opened() {
        // A regular file can't be used as a directory, so the log file can't be created.
        let parent = tempfile::NamedTempFile::new().unwrap();
        let log_path = parent.path().join("pgmoneta-mcp.log");
        let log_path = log_path.to_str().unwrap();

        for log_mode in [LogMode::CREATE, LogMode::APPEND] {
            let result = Logger::make_writer(LogType::FILE, log_path, log_mode, "0");
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{} should fail", log_mode));
            assert!(
                err.to_string().contains("Failed to open log file"),
                "{}: {}",
                log_mode,
                err
            );
        }
    }
}

#[cfg(all(test, windows))]
mod windows_event_log_tests {
    use super::*;
    use windows_sys::Win32::System::EventLog::{
        EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
        EvtRender, EvtRenderEventXml,
    };

    fn application_log_contains(text: &str) -> bool {
        let path: Vec<u16> = "Application"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let query: Vec<u16> = "*[System[Provider[@Name='pgmoneta-mcp-test']]]"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let results = unsafe {
            EvtQuery(
                0,
                path.as_ptr(),
                query.as_ptr(),
                EvtQueryChannelPath | EvtQueryReverseDirection,
            )
        };
        assert_ne!(results, 0);
        let mut buffer = vec![0u16; 64 * 1024];
        let mut found = false;
        let mut event: EVT_HANDLE = 0;
        let mut returned = 0;
        while !found && unsafe { EvtNext(results, 1, &mut event, 1000, 0, &mut returned) } != 0 {
            let mut used = 0;
            let mut count = 0;
            let rendered = unsafe {
                EvtRender(
                    0,
                    event,
                    EvtRenderEventXml,
                    (buffer.len() * 2) as u32,
                    buffer.as_mut_ptr().cast(),
                    &mut used,
                    &mut count,
                )
            };
            unsafe { EvtClose(event) };
            found = rendered != 0
                && String::from_utf16_lossy(&buffer[..used as usize / 2]).contains(text);
        }
        unsafe { EvtClose(results) };
        found
    }

    #[test]
    fn event_log_source_exists_detects_registered_sources() {
        assert!(event_log_source_exists("Application Error"));
        assert!(!event_log_source_exists("pgmoneta-mcp-missing-source"));
    }

    #[test]
    fn event_log_reports_a_message() {
        let event_log = EventLog::new("pgmoneta-mcp-test").unwrap();
        event_log
            .report(EVENTLOG_INFORMATION_TYPE, "pgmoneta-mcp event log test")
            .unwrap();
    }

    #[test]
    fn event_log_reports_a_long_message() {
        let event_log = EventLog::new("pgmoneta-mcp-test").unwrap();
        let message = "x".repeat(EVENT_LOG_MAX_MESSAGE_LENGTH + 100);
        event_log
            .report(EVENTLOG_INFORMATION_TYPE, &message)
            .unwrap();
    }

    #[test]
    fn writer_reports_on_drop() {
        let event_log = EventLog::new("pgmoneta-mcp-test").unwrap();
        let marker = format!(
            "pgmoneta-mcp writer test {}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut writer = event_log.make_writer();
        writeln!(writer, "{marker}").unwrap();
        assert!(!application_log_contains(&marker));
        drop(writer);
        assert!(application_log_contains(&marker));
    }
}
