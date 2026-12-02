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

use anyhow::{Result, bail};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const CONSOLE_TITLE_ICON: &str = "🟠";
const TERMINAL_TITLE_SEQUENCE_PREFIX: &str = "\x1b]0;";
const TERMINAL_TITLE_SEQUENCE_SUFFIX: &str = "\x07";

/// Provides general-purpose helper functions for the application.
pub struct Utility;

/// A configurable safe file reader with security validations.
pub struct SafeFileReader {
    max_size: Option<u64>,
    allowed_extensions: Option<Vec<String>>,
    allowed_base_dir: Option<PathBuf>,
}

impl Utility {
    /// Formats a raw byte count into a human-readable file size string.
    ///
    /// Automatically scales the output to the most appropriate unit (B, KB, MB, GB, or TB)
    /// and formats the value to two decimal places.
    ///
    /// # Arguments
    /// * `size` - The file size in raw bytes (`u64`).
    ///
    /// # Returns
    /// A formatted string representing the size (e.g., "1.50 MB").
    pub fn format_file_size(size: u64) -> String {
        if size < 1024 {
            return format!("{size} B");
        }

        let mut value = size as f64 / 1024.0;
        for unit in ["KB", "MB", "GB"] {
            if value >= 1024.0 {
                value /= 1024.0;
                continue;
            }
            let rounded = format!("{value:.2}");
            if rounded != "1024.00" {
                return format!("{rounded} {unit}");
            }
            value /= 1024.0;
        }
        format!("{value:.2} TB")
    }

    pub fn console_title(label: &str, detail: Option<&str>) -> String {
        let title = format!("{CONSOLE_TITLE_ICON} {}", sanitize_terminal_title(label));
        match detail
            .map(sanitize_terminal_title)
            .filter(|detail| !detail.is_empty())
        {
            Some(detail) => format!("{title} — {detail}"),
            None => title,
        }
    }

    pub fn write_terminal_title(
        output: &mut impl Write,
        title: &str,
        is_terminal: bool,
    ) -> io::Result<()> {
        if !is_terminal {
            return Ok(());
        }

        write!(
            output,
            "{TERMINAL_TITLE_SEQUENCE_PREFIX}{}{TERMINAL_TITLE_SEQUENCE_SUFFIX}",
            sanitize_terminal_title(title)
        )?;
        output.flush()
    }
}

fn sanitize_terminal_title(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

impl SafeFileReader {
    pub fn new() -> Self {
        Self {
            max_size: None,
            allowed_extensions: None,
            allowed_base_dir: None,
        }
    }

    pub fn max_size(mut self, size: u64) -> Self {
        self.max_size = Some(size);
        self
    }

    pub fn allowed_extensions(mut self, extensions: Vec<&str>) -> Self {
        self.allowed_extensions = Some(extensions.iter().map(|e| e.to_lowercase()).collect());
        self
    }

    pub fn allowed_base_dir(mut self, dir: &str) -> Self {
        self.allowed_base_dir = Some(PathBuf::from(dir));
        self
    }

    pub fn read(&self, file_path: &str) -> Result<String> {
        let path = Path::new(file_path)
            .canonicalize()
            .map_err(|e| anyhow::anyhow!("Invalid file path '{}': {}", file_path, e))?;

        // Check: is it a file?
        if !path.is_file() {
            bail!("'{}' is not a file", file_path);
        }

        // Check: allowed extensions
        if let Some(ref allowed) = self.allowed_extensions {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_lowercase())
                .unwrap_or_default();

            if !allowed.contains(&ext) {
                bail!(
                    "File '{}' has extension '.{}', but only [{}] are allowed",
                    file_path,
                    ext,
                    allowed.join(", ")
                );
            }
        }

        // Check: allowed base directory
        if let Some(ref base_dir) = self.allowed_base_dir {
            let canonical_base = base_dir.canonicalize().map_err(|e| {
                anyhow::anyhow!("Invalid base directory '{}': {}", base_dir.display(), e)
            })?;

            if !path.starts_with(&canonical_base) {
                bail!(
                    "Access denied: '{}' is outside the allowed directory '{}'",
                    file_path,
                    canonical_base.display()
                );
            }
        }

        // Check: file size
        if let Some(max) = self.max_size {
            let metadata = std::fs::metadata(&path)
                .map_err(|e| anyhow::anyhow!("Cannot access '{}': {}", file_path, e))?;

            if metadata.len() > max {
                bail!(
                    "File '{}' is too large ({}). Maximum allowed size is {}",
                    file_path,
                    Utility::format_file_size(metadata.len()),
                    Utility::format_file_size(max)
                );
            }
        }

        std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("Failed to read '{}': {}", path.display(), e))
    }
}

impl Default for SafeFileReader {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_format_file_size_rounding_boundaries() {
        for (size, expected) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.00 KB"),
            (1536, "1.50 KB"),
            (1_048_570, "1023.99 KB"),
            (1_048_571, "1.00 MB"),
            (1_048_575, "1.00 MB"),
            (1_048_576, "1.00 MB"),
            (1_073_736_581, "1023.99 MB"),
            (1_073_736_582, "1.00 GB"),
            (1_073_741_823, "1.00 GB"),
            (1_073_741_824, "1.00 GB"),
            (1_099_506_259_066, "1023.99 GB"),
            (1_099_506_259_067, "1.00 TB"),
            (1_099_511_627_775, "1.00 TB"),
            (1_099_511_627_776, "1.00 TB"),
            (u64::MAX, "16777216.00 TB"),
        ] {
            assert_eq!(Utility::format_file_size(size), expected, "size={size}");
        }
    }

    #[test]
    fn test_read_file_valid() {
        // Test JSON file
        let mut tmp_json = tempfile::NamedTempFile::new().unwrap();
        write!(tmp_json, r#"{{"server":"s1"}}"#).unwrap();
        let path_json = tmp_json.path().to_str().unwrap();

        let reader = SafeFileReader::new();
        let result_json = reader.read(path_json).unwrap();
        assert_eq!(result_json, r#"{"server":"s1"}"#);

        // Test plain text file
        let mut tmp_text = tempfile::NamedTempFile::new().unwrap();
        write!(tmp_text, "just some plain text data").unwrap();
        let path_text = tmp_text.path().to_str().unwrap();

        let result_text = reader.read(path_text).unwrap();
        assert_eq!(result_text, "just some plain text data");
    }

    #[test]
    fn test_read_file_too_large() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, "hello world").unwrap(); // 11 bytes
        let path = tmp.path().to_str().unwrap();

        let reader = SafeFileReader::new().max_size(5);
        let result = reader.read(path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("too large"));
    }

    #[test]
    fn test_allowed_extensions() {
        // Test valid extension
        let mut tmp_valid = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
        write!(tmp_valid, r#"{{"server":"s1"}}"#).unwrap();
        let path_valid = tmp_valid.path().to_str().unwrap();

        let reader = SafeFileReader::new().allowed_extensions(vec!["json", "yaml"]);
        let result_valid = reader.read(path_valid).unwrap();
        assert_eq!(result_valid, r#"{"server":"s1"}"#);

        // Test invalid extension
        let mut tmp_invalid = tempfile::Builder::new().suffix(".txt").tempfile().unwrap();
        write!(tmp_invalid, "some text").unwrap();
        let path_invalid = tmp_invalid.path().to_str().unwrap();

        let reader_invalid = SafeFileReader::new().allowed_extensions(vec!["json", "yaml"]);
        let result_invalid = reader_invalid.read(path_invalid);
        assert!(result_invalid.is_err());
        assert!(
            result_invalid
                .unwrap_err()
                .to_string()
                .contains("only [json, yaml] are allowed")
        );
    }

    #[test]
    fn test_allowed_base_dir() {
        // Test valid base dir
        let tmp_dir = tempfile::tempdir().unwrap();
        let file_path = tmp_dir.path().join("test.json");
        let mut file = std::fs::File::create(&file_path).unwrap();
        write!(file, r#"{{"server":"s1"}}"#).unwrap();

        let reader = SafeFileReader::new().allowed_base_dir(tmp_dir.path().to_str().unwrap());
        let result = reader.read(file_path.to_str().unwrap()).unwrap();
        assert_eq!(result, r#"{"server":"s1"}"#);

        // Test invalid base dir
        let other_dir = tempfile::tempdir().unwrap();
        let reader_invalid =
            SafeFileReader::new().allowed_base_dir(other_dir.path().to_str().unwrap());
        let result_invalid = reader_invalid.read(file_path.to_str().unwrap());
        assert!(result_invalid.is_err());
        assert!(
            result_invalid
                .unwrap_err()
                .to_string()
                .contains("Access denied")
        );
    }

    #[test]
    fn test_console_title_uses_icon_and_optional_detail() {
        assert_eq!(
            Utility::console_title("pgmoneta MCP/server", None),
            "🟠 pgmoneta MCP/server"
        );
        assert_eq!(
            Utility::console_title("pgmoneta MCP/client", Some("/tools")),
            "🟠 pgmoneta MCP/client — /tools"
        );
    }

    #[test]
    fn test_console_title_sanitizes_control_characters() {
        assert_eq!(
            Utility::console_title("pgmoneta MCP/client\u{7}", Some("/tools\x1b[31m")),
            "🟠 pgmoneta MCP/client — /tools[31m"
        );
    }

    #[test]
    fn test_write_terminal_title_writes_escape_sequence_for_terminals() {
        let mut output = Vec::new();

        Utility::write_terminal_title(&mut output, "🟠 pgmoneta MCP/server", true).unwrap();

        assert_eq!(output, b"\x1b]0;\xF0\x9F\x9F\xA0 pgmoneta MCP/server\x07");
    }

    #[test]
    fn test_write_terminal_title_skips_non_terminals() {
        let mut output = Vec::new();

        Utility::write_terminal_title(&mut output, "ignored", false).unwrap();

        assert!(output.is_empty());
    }
}
