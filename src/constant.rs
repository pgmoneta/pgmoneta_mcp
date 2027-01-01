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

use anyhow::anyhow;

/// This client version is to match pgmoneta-cli
pub const CLIENT_VERSION: &str = "0.22.0";

/// JSON key used to extract the outcome category from management responses.
pub const MANAGEMENT_CATEGORY_OUTCOME: &str = "Outcome";
/// JSON key used to extract the status argument from management responses.
pub const MANAGEMENT_ARGUMENT_STATUS: &str = "Status";
/// The default relative path to the master key file used for authentication/encryption.
pub const MASTER_KEY_PATH: &str = ".pgmoneta-mcp/master.key";

/// Represents management commands sent to the pgmoneta server.
pub struct Command;
/// Represents actions supported by the job management command.
pub struct JobAction;
/// Represents output format types (e.g., JSON).
pub struct Format;
/// Represents compression algorithms supported by pgmoneta.
pub struct Compression;
/// Represents encryption algorithms supported by pgmoneta.
pub struct Encryption;
/// Represents error codes returned by pgmoneta management operations.
pub struct ManagementError;
/// Represents sorting directions (ascending/descending).
pub struct Sort;
/// Represents logging verbosity levels.
pub struct LogLevel;

/// Represents logging output destinations (console, file, syslog).
pub struct LogType;
/// Represents file logging modes (append, create).
pub struct LogMode;

impl Command {
    /// Command to perform a backup.
    pub const BACKUP: u32 = 1;
    /// Command to list available backups.
    pub const LIST_BACKUP: u32 = 2;
    /// Command to restore a backup.
    pub const RESTORE: u32 = 3;
    /// Command to archive a backup.
    pub const ARCHIVE: u32 = 4;
    /// Command to delete a backup.
    pub const DELETE: u32 = 5;
    /// Command to shut down pgmoneta.
    pub const SHUTDOWN: u32 = 6;
    /// Command to retrieve server status.
    pub const STATUS: u32 = 7;
    /// Command to retrieve detailed server status.
    pub const STATUS_DETAILS: u32 = 8;
    /// Command to ping (health check) pgmoneta.
    pub const PING: u32 = 9;
    /// Command to reset Prometheus statistics.
    pub const RESET: u32 = 10;
    /// Command to reload the configuration.
    pub const RELOAD: u32 = 11;
    /// Command to retain a backup.
    pub const RETAIN: u32 = 12;
    /// Command to expunge (un-retain) a backup.
    pub const EXPUNGE: u32 = 13;
    /// Command to decrypt a file.
    pub const DECRYPT: u32 = 14;
    /// Command to encrypt a file.
    pub const ENCRYPT: u32 = 15;
    /// Command to decompress a file.
    pub const DECOMPRESS: u32 = 16;
    /// Command to compress a file.
    pub const COMPRESS: u32 = 17;
    /// Command to retrieve server/backup info.
    pub const INFO: u32 = 18;
    /// Command to verify a backup.
    pub const VERIFY: u32 = 19;
    /// Command to annotate a backup.
    pub const ANNOTATE: u32 = 20;
    /// Command to list configuration file paths.
    pub const CONF_LS: u32 = 21;
    /// Command to get a configuration value.
    pub const CONF_GET: u32 = 22;
    /// Command to set a configuration value.
    pub const CONF_SET: u32 = 23;
    /// Command to switch server online/offline mode.
    pub const MODE: u32 = 24;
    /// Command to get a server's progress snapshot.
    pub const PROGRESS: u32 = 25;
    /// Command to query, list, and remove async jobs.
    pub const JOB: u32 = 26;
    /// Command to list remote S3 objects.
    pub const S3_LS: u32 = 200;
    /// Command to restore a backup from S3.
    pub const S3_RESTORE: u32 = 201;
    /// Command to delete an S3 backup.
    pub const S3_DELETE: u32 = 204;
    /// Command to list remote Azure objects.
    pub const AZURE_LS: u32 = 205;

    /// Translates a numeric management command code into its string representation.
    ///
    /// # Arguments
    /// * `command` - The `u32` code representing a pgmoneta command.
    ///
    /// # Returns
    /// Returns the string literal for the command, or an error if the code is unrecognized.
    pub fn translate_command_enum(command: u32) -> anyhow::Result<&'static str> {
        match command {
            Self::BACKUP => Ok("backup"),
            Self::LIST_BACKUP => Ok("list-backup"),
            Self::RESTORE => Ok("restore"),
            Self::ARCHIVE => Ok("archive"),
            Self::DELETE => Ok("delete"),
            Self::SHUTDOWN => Ok("shutdown"),
            Self::STATUS => Ok("status"),
            Self::STATUS_DETAILS => Ok("status details"),
            Self::PING => Ok("ping"),
            Self::RESET => Ok("clear prometheus"),
            Self::RELOAD => Ok("conf reload"),
            Self::RETAIN => Ok("retain"),
            Self::EXPUNGE => Ok("expunge"),
            Self::DECRYPT => Ok("decrypt"),
            Self::ENCRYPT => Ok("encrypt"),
            Self::DECOMPRESS => Ok("decompress"),
            Self::COMPRESS => Ok("compress"),
            Self::INFO => Ok("info"),
            Self::VERIFY => Ok("verify"),
            Self::ANNOTATE => Ok("annotate"),
            Self::CONF_LS => Ok("conf ls"),
            Self::CONF_GET => Ok("conf get"),
            Self::CONF_SET => Ok("conf set"),
            Self::MODE => Ok("mode"),
            Self::PROGRESS => Ok("progress"),
            Self::JOB => Ok("job"),
            Self::S3_LS => Ok("s3 ls"),
            Self::S3_RESTORE => Ok("s3 restore"),
            Self::S3_DELETE => Ok("s3 delete"),
            Self::AZURE_LS => Ok("azure ls"),
            default => Err(anyhow!("Unrecognized command enum: {default}")),
        }
    }
}

impl JobAction {
    pub const UNKNOWN: u32 = 300;
    pub const GET: u32 = 301;
    pub const STATUS: u32 = 302;
    pub const LIST: u32 = 303;
    pub const REMOVE: u32 = 304;
}
impl Format {
    /// Standard TEXT output format.
    pub const TEXT: u8 = 0;
    /// Standard JSON output format.
    pub const JSON: u8 = 1;

    /// hint completion color
    pub const COMPLETION: &str = "\x1b[38;2;120;120;120m";

    /// hit completion color reset to normal
    pub const ANSI_RESET: &str = "\x1b[0m";

    /// Translates a numeric format code into its string representation.
    ///
    /// # Arguments
    /// * `format` - The `u8` code representing a data format.
    ///
    /// # Returns
    /// Returns the string literal for the format, or an error if the code is unrecognized.
    pub fn translate_format_enum(format: u8) -> anyhow::Result<&'static str> {
        match format {
            Self::TEXT => Ok("text"),
            Self::JSON => Ok("json"),
            default => Err(anyhow!("Unrecognized format enum: {default}")),
        }
    }
}

impl Compression {
    /// No compression.
    pub const NONE: u8 = 0;
    /// Gzip compression.
    pub const GZIP: u8 = 1;
    /// Zstandard compression.
    pub const ZSTD: u8 = 2;
    /// LZ4 compression.
    pub const LZ4: u8 = 3;
    /// Bzip2 compression.
    pub const BZIP2: u8 = 4;
    /// Server-side Gzip compression.
    pub const SERVER_GZIP: u8 = 5;
    /// Server-side Zstandard compression.
    pub const SERVER_ZSTD: u8 = 6;
    /// Server-side LZ4 compression.
    pub const SERVER_LZ4: u8 = 7;

    /// Bit set on a backup compression code when pgmoneta compresses on the client side.
    pub const TYPE_CLIENT: u8 = 0x10;
    /// Bit set on a backup compression code when PostgreSQL compresses on the server side.
    pub const TYPE_SERVER: u8 = 0x20;
    /// Bits that hold the client or server type of a backup compression code.
    const TYPE_MASK: u8 = 0x30;
    /// Bits that hold the algorithm of a backup compression code.
    const ALGORITHM_MASK: u8 = 0x0F;

    /// Translates a numeric compression code into its string representation.
    ///
    /// Since pgmoneta 0.21 the code of a backup is a bit field: the algorithm is in
    /// the low 4 bits and `TYPE_CLIENT` or `TYPE_SERVER` says where it was compressed,
    /// so client side zstd is `0x12`. Codes without a type bit use the older table.
    ///
    /// # Arguments
    /// * `compression` - The `u8` code representing a compression algorithm.
    ///
    /// # Returns
    /// Returns the string literal for the algorithm, or an error if the code is unrecognized.
    pub fn translate_compression_enum(compression: u8) -> anyhow::Result<&'static str> {
        let algorithm = compression & Self::ALGORITHM_MASK;
        match compression & Self::TYPE_MASK {
            Self::TYPE_CLIENT => match algorithm {
                Self::GZIP => Ok("gzip"),
                Self::ZSTD => Ok("zstd"),
                Self::LZ4 => Ok("lz4"),
                Self::BZIP2 => Ok("bzip2"),
                _ => Err(anyhow!("Unrecognized compression enum: {compression}")),
            },
            Self::TYPE_SERVER => match algorithm {
                Self::GZIP => Ok("server-side gzip"),
                Self::ZSTD => Ok("server-side zstd"),
                Self::LZ4 => Ok("server-side lz4"),
                _ => Err(anyhow!("Unrecognized compression enum: {compression}")),
            },
            0 => match compression {
                Self::NONE => Ok("none"),
                Self::GZIP => Ok("gzip"),
                Self::ZSTD => Ok("zstd"),
                Self::LZ4 => Ok("lz4"),
                Self::BZIP2 => Ok("bzip2"),
                Self::SERVER_GZIP => Ok("server-side gzip"),
                Self::SERVER_ZSTD => Ok("server-side zstd"),
                Self::SERVER_LZ4 => Ok("server-side lz4"),
                _ => Err(anyhow!("Unrecognized compression enum: {compression}")),
            },
            _ => Err(anyhow!("Unrecognized compression enum: {compression}")),
        }
    }

    /// Parses a compression name from the configuration file.
    ///
    /// Matching ignores case, and `-` and `_` are treated the same. Only the
    /// algorithms the MCP server can apply itself are accepted, so the
    /// server-side variants are not valid here.
    ///
    /// # Returns
    /// Returns the numeric code, or an error naming the unsupported value.
    pub fn from_config_name(name: &str) -> anyhow::Result<u8> {
        match name.trim().to_lowercase().replace('-', "_").as_str() {
            "none" => Ok(Self::NONE),
            "gzip" => Ok(Self::GZIP),
            "zstd" => Ok(Self::ZSTD),
            "lz4" => Ok(Self::LZ4),
            "bzip2" => Ok(Self::BZIP2),
            other => Err(anyhow!(
                "Unsupported compression '{other}'. Supported values: none, gzip, zstd, lz4, bzip2"
            )),
        }
    }
}

impl Encryption {
    /// No encryption.
    pub const NONE: u8 = 0;
    /// AES-256 with Galois/Counter Mode.
    pub const AES_256_GCM: u8 = 1;
    /// AES-192 with Galois/Counter Mode.
    pub const AES_192_GCM: u8 = 2;
    /// AES-128 with Galois/Counter Mode.
    pub const AES_128_GCM: u8 = 3;

    /// Translates a numeric encryption code into its string representation.
    ///
    /// # Arguments
    /// * `encryption` - The `u8` code representing an encryption algorithm.
    ///
    /// # Returns
    /// Returns the string literal for the algorithm, or an error if the code is unrecognized.
    pub fn translate_encryption_enum(encryption: u8) -> anyhow::Result<&'static str> {
        match encryption {
            Encryption::NONE => Ok("none"),
            Encryption::AES_256_GCM => Ok("aes_256_gcm"),
            Encryption::AES_192_GCM => Ok("aes_192_gcm"),
            Encryption::AES_128_GCM => Ok("aes_128_gcm"),
            default => Err(anyhow!("Unrecognized encryption enum: {default}")),
        }
    }

    /// Parses an encryption name from the configuration file.
    ///
    /// Matching ignores case, and `-` and `_` are treated the same.
    ///
    /// # Returns
    /// Returns the numeric code, or an error naming the unsupported value.
    pub fn from_config_name(name: &str) -> anyhow::Result<u8> {
        match name.trim().to_lowercase().replace('-', "_").as_str() {
            "none" => Ok(Self::NONE),
            "aes_256_gcm" => Ok(Self::AES_256_GCM),
            "aes_192_gcm" => Ok(Self::AES_192_GCM),
            "aes_128_gcm" => Ok(Self::AES_128_GCM),
            other => Err(anyhow!(
                "Unsupported encryption '{other}'. Supported values: none, aes_256_gcm, aes_192_gcm, aes_128_gcm"
            )),
        }
    }
}

impl ManagementError {
    pub const MANAGEMENT_ERROR_BAD_PAYLOAD: u32 = 1;
    pub const MANAGEMENT_ERROR_UNKNOWN_COMMAND: u32 = 2;
    pub const MANAGEMENT_ERROR_ALLOCATION: u32 = 3;

    pub const MANAGEMENT_ERROR_BACKUP_INVALID: u32 = 100;
    pub const MANAGEMENT_ERROR_BACKUP_WAL: u32 = 101;
    pub const MANAGEMENT_ERROR_BACKUP_ACTIVE: u32 = 102;
    pub const MANAGEMENT_ERROR_BACKUP_NOBACKUPS: u32 = 103;
    pub const MANAGEMENT_ERROR_BACKUP_NOCHILD: u32 = 104;
    pub const MANAGEMENT_ERROR_BACKUP_ALREADYCHILD: u32 = 105;
    pub const MANAGEMENT_ERROR_BACKUP_SETUP: u32 = 106;
    pub const MANAGEMENT_ERROR_BACKUP_EXECUTE: u32 = 107;
    pub const MANAGEMENT_ERROR_BACKUP_TEARDOWN: u32 = 108;
    pub const MANAGEMENT_ERROR_BACKUP_NETWORK: u32 = 109;
    pub const MANAGEMENT_ERROR_BACKUP_OFFLINE: u32 = 110;
    pub const MANAGEMENT_ERROR_BACKUP_NOSERVER: u32 = 111;
    pub const MANAGEMENT_ERROR_BACKUP_NOFORK: u32 = 112;
    pub const MANAGEMENT_ERROR_BACKUP_ERROR: u32 = 113;

    pub const MANAGEMENT_ERROR_INCREMENTAL_BACKUP_SETUP: u32 = 200;
    pub const MANAGEMENT_ERROR_INCREMENTAL_BACKUP_EXECUTE: u32 = 201;
    pub const MANAGEMENT_ERROR_INCREMENTAL_BACKUP_TEARDOWN: u32 = 202;

    pub const MANAGEMENT_ERROR_LIST_BACKUP_DEQUE_CREATE: u32 = 300;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_BACKUPS: u32 = 301;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_JSON_VALUE: u32 = 302;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_NETWORK: u32 = 303;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_NOSERVER: u32 = 304;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_NOFORK: u32 = 305;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_INVALID_SORT: u32 = 306;
    pub const MANAGEMENT_ERROR_LIST_BACKUP_ERROR: u32 = 307;

    pub const MANAGEMENT_ERROR_DELETE_SETUP: u32 = 400;
    pub const MANAGEMENT_ERROR_DELETE_EXECUTE: u32 = 401;
    pub const MANAGEMENT_ERROR_DELETE_TEARDOWN: u32 = 402;
    pub const MANAGEMENT_ERROR_DELETE_NOSERVER: u32 = 403;
    pub const MANAGEMENT_ERROR_DELETE_NOFORK: u32 = 404;
    pub const MANAGEMENT_ERROR_DELETE_NETWORK: u32 = 405;
    pub const MANAGEMENT_ERROR_DELETE_ERROR: u32 = 406;

    pub const MANAGEMENT_ERROR_DELETE_BACKUP_SETUP: u32 = 500;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_EXECUTE: u32 = 501;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_TEARDOWN: u32 = 502;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_ACTIVE: u32 = 503;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_NOBACKUPS: u32 = 504;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_NOBACKUP: u32 = 505;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_RETAINED: u32 = 506;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_ROLLUP: u32 = 507;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_FULL: u32 = 508;
    pub const MANAGEMENT_ERROR_DELETE_BACKUP_ERROR: u32 = 509;

    pub const MANAGEMENT_ERROR_RESTORE_NOBACKUP: u32 = 600;
    pub const MANAGEMENT_ERROR_RESTORE_NODISK: u32 = 601;
    pub const MANAGEMENT_ERROR_RESTORE_ACTIVE: u32 = 602;
    pub const MANAGEMENT_ERROR_RESTORE_NOSERVER: u32 = 603;
    pub const MANAGEMENT_ERROR_RESTORE_SETUP: u32 = 604;
    pub const MANAGEMENT_ERROR_RESTORE_EXECUTE: u32 = 605;
    pub const MANAGEMENT_ERROR_RESTORE_TEARDOWN: u32 = 606;
    pub const MANAGEMENT_ERROR_RESTORE_NOFORK: u32 = 607;
    pub const MANAGEMENT_ERROR_RESTORE_NETWORK: u32 = 608;
    pub const MANAGEMENT_ERROR_RESTORE_ERROR: u32 = 609;

    pub const MANAGEMENT_ERROR_COMBINE_SETUP: u32 = 700;
    pub const MANAGEMENT_ERROR_COMBINE_EXECUTE: u32 = 701;
    pub const MANAGEMENT_ERROR_COMBINE_TEARDOWN: u32 = 702;

    pub const MANAGEMENT_ERROR_VERIFY_NOSERVER: u32 = 800;
    pub const MANAGEMENT_ERROR_VERIFY_SETUP: u32 = 801;
    pub const MANAGEMENT_ERROR_VERIFY_EXECUTE: u32 = 802;
    pub const MANAGEMENT_ERROR_VERIFY_TEARDOWN: u32 = 803;
    pub const MANAGEMENT_ERROR_VERIFY_NOFORK: u32 = 804;
    pub const MANAGEMENT_ERROR_VERIFY_NETWORK: u32 = 805;
    pub const MANAGEMENT_ERROR_VERIFY_ERROR: u32 = 806;

    pub const MANAGEMENT_ERROR_ARCHIVE_NOBACKUP: u32 = 900;
    pub const MANAGEMENT_ERROR_ARCHIVE_NOSERVER: u32 = 901;
    pub const MANAGEMENT_ERROR_ARCHIVE_ACTIVE: u32 = 902;
    pub const MANAGEMENT_ERROR_ARCHIVE_SETUP: u32 = 903;
    pub const MANAGEMENT_ERROR_ARCHIVE_EXECUTE: u32 = 904;
    pub const MANAGEMENT_ERROR_ARCHIVE_TEARDOWN: u32 = 905;
    pub const MANAGEMENT_ERROR_ARCHIVE_NOFORK: u32 = 906;
    pub const MANAGEMENT_ERROR_ARCHIVE_NETWORK: u32 = 907;
    pub const MANAGEMENT_ERROR_ARCHIVE_ERROR: u32 = 908;

    pub const MANAGEMENT_ERROR_STATUS_NOFORK: u32 = 1000;
    pub const MANAGEMENT_ERROR_STATUS_NETWORK: u32 = 1001;

    pub const MANAGEMENT_ERROR_STATUS_DETAILS_NOFORK: u32 = 1100;
    pub const MANAGEMENT_ERROR_STATUS_DETAILS_NETWORK: u32 = 1101;

    pub const MANAGEMENT_ERROR_RETAIN_NOBACKUP: u32 = 1200;
    pub const MANAGEMENT_ERROR_RETAIN_NOSERVER: u32 = 1201;
    pub const MANAGEMENT_ERROR_RETAIN_NOFORK: u32 = 1202;
    pub const MANAGEMENT_ERROR_RETAIN_NETWORK: u32 = 1203;
    pub const MANAGEMENT_ERROR_RETAIN_ERROR: u32 = 1204;

    pub const MANAGEMENT_ERROR_EXPUNGE_NOBACKUP: u32 = 1300;
    pub const MANAGEMENT_ERROR_EXPUNGE_NOSERVER: u32 = 1301;
    pub const MANAGEMENT_ERROR_EXPUNGE_NOFORK: u32 = 1302;
    pub const MANAGEMENT_ERROR_EXPUNGE_NETWORK: u32 = 1303;
    pub const MANAGEMENT_ERROR_EXPUNGE_ERROR: u32 = 1304;

    pub const MANAGEMENT_ERROR_DECRYPT_NOFILE: u32 = 1400;
    pub const MANAGEMENT_ERROR_DECRYPT_NOFORK: u32 = 1401;
    pub const MANAGEMENT_ERROR_DECRYPT_NETWORK: u32 = 1402;
    pub const MANAGEMENT_ERROR_DECRYPT_ERROR: u32 = 1403;

    pub const MANAGEMENT_ERROR_ENCRYPT_NOFILE: u32 = 1500;
    pub const MANAGEMENT_ERROR_ENCRYPT_NOFORK: u32 = 1501;
    pub const MANAGEMENT_ERROR_ENCRYPT_NETWORK: u32 = 1502;
    pub const MANAGEMENT_ERROR_ENCRYPT_ERROR: u32 = 1503;

    pub const MANAGEMENT_ERROR_GZIP_NOFILE: u32 = 1600;
    pub const MANAGEMENT_ERROR_GZIP_NOFORK: u32 = 1601;
    pub const MANAGEMENT_ERROR_GZIP_NETWORK: u32 = 1602;
    pub const MANAGEMENT_ERROR_GZIP_ERROR: u32 = 1603;

    pub const MANAGEMENT_ERROR_ZSTD_NOFILE: u32 = 1700;
    pub const MANAGEMENT_ERROR_ZSTD_NOFORK: u32 = 1701;
    pub const MANAGEMENT_ERROR_ZSTD_NETWORK: u32 = 1702;
    pub const MANAGEMENT_ERROR_ZSTD_ERROR: u32 = 1703;

    pub const MANAGEMENT_ERROR_LZ4_NOFILE: u32 = 1800;
    pub const MANAGEMENT_ERROR_LZ4_NOFORK: u32 = 1801;
    pub const MANAGEMENT_ERROR_LZ4_NETWORK: u32 = 1802;
    pub const MANAGEMENT_ERROR_LZ4_ERROR: u32 = 1803;

    pub const MANAGEMENT_ERROR_BZIP2_NOFILE: u32 = 1900;
    pub const MANAGEMENT_ERROR_BZIP2_NOFORK: u32 = 1901;
    pub const MANAGEMENT_ERROR_BZIP2_NETWORK: u32 = 1902;
    pub const MANAGEMENT_ERROR_BZIP2_ERROR: u32 = 1903;

    pub const MANAGEMENT_ERROR_DECOMPRESS_NOFORK: u32 = 2000;
    pub const MANAGEMENT_ERROR_DECOMPRESS_UNKNOWN: u32 = 2001;

    pub const MANAGEMENT_ERROR_COMPRESS_NOFORK: u32 = 2100;
    pub const MANAGEMENT_ERROR_COMPRESS_UNKNOWN: u32 = 2101;

    pub const MANAGEMENT_ERROR_INFO_NOBACKUP: u32 = 2200;
    pub const MANAGEMENT_ERROR_INFO_NOSERVER: u32 = 2201;
    pub const MANAGEMENT_ERROR_INFO_NOFORK: u32 = 2202;
    pub const MANAGEMENT_ERROR_INFO_NETWORK: u32 = 2203;
    pub const MANAGEMENT_ERROR_INFO_ERROR: u32 = 2204;

    pub const MANAGEMENT_ERROR_RETENTION_SETUP: u32 = 2302;
    pub const MANAGEMENT_ERROR_RETENTION_EXECUTE: u32 = 2303;
    pub const MANAGEMENT_ERROR_RETENTION_TEARDOWN: u32 = 2304;
    pub const MANAGEMENT_ERROR_RETENTION_ERROR: u32 = 2305;

    pub const MANAGEMENT_ERROR_WAL_SHIPPING_SETUP: u32 = 2402;
    pub const MANAGEMENT_ERROR_WAL_SHIPPING_EXECUTE: u32 = 2403;
    pub const MANAGEMENT_ERROR_WAL_SHIPPING_TEARDOWN: u32 = 2404;

    pub const MANAGEMENT_ERROR_ANNOTATE_NOBACKUP: u32 = 2500;
    pub const MANAGEMENT_ERROR_ANNOTATE_NOSERVER: u32 = 2501;
    pub const MANAGEMENT_ERROR_ANNOTATE_NOFORK: u32 = 2502;
    pub const MANAGEMENT_ERROR_ANNOTATE_FAILED: u32 = 2503;
    pub const MANAGEMENT_ERROR_ANNOTATE_NETWORK: u32 = 2504;
    pub const MANAGEMENT_ERROR_ANNOTATE_ERROR: u32 = 2505;
    pub const MANAGEMENT_ERROR_ANNOTATE_UNKNOWN_ACTION: u32 = 2506;

    pub const MANAGEMENT_ERROR_CONF_GET_NOFORK: u32 = 2600;
    pub const MANAGEMENT_ERROR_CONF_GET_NETWORK: u32 = 2602;
    pub const MANAGEMENT_ERROR_CONF_GET_ERROR: u32 = 2603;

    pub const MANAGEMENT_ERROR_CONF_SET_NOFORK: u32 = 2700;
    pub const MANAGEMENT_ERROR_CONF_SET_NOREQUEST: u32 = 2701;
    pub const MANAGEMENT_ERROR_CONF_SET_NOCONFIG_KEY_OR_VALUE: u32 = 2702;
    pub const MANAGEMENT_ERROR_CONF_SET_NORESPONSE: u32 = 2703;
    pub const MANAGEMENT_ERROR_CONF_SET_UNKNOWN_CONFIGURATION_KEY: u32 = 2704;
    pub const MANAGEMENT_ERROR_CONF_SET_UNKNOWN_SERVER: u32 = 2705;
    pub const MANAGEMENT_ERROR_CONF_SET_NETWORK: u32 = 2706;
    pub const MANAGEMENT_ERROR_CONF_SET_ERROR: u32 = 2707;

    pub const MANAGEMENT_ERROR_MODE_NOSERVER: u32 = 2800;
    pub const MANAGEMENT_ERROR_MODE_NOFORK: u32 = 2801;
    pub const MANAGEMENT_ERROR_MODE_FAILED: u32 = 2802;
    pub const MANAGEMENT_ERROR_MODE_NETWORK: u32 = 2803;
    pub const MANAGEMENT_ERROR_MODE_ERROR: u32 = 2804;
    pub const MANAGEMENT_ERROR_MODE_UNKNOWN_ACTION: u32 = 2805;

    pub const MANAGEMENT_ERROR_LIST_S3_NOSERVER: u32 = 2900;
    pub const MANAGEMENT_ERROR_LIST_S3_NOFORK: u32 = 2901;
    pub const MANAGEMENT_ERROR_LIST_S3_WORKFLOW: u32 = 2902;
    pub const MANAGEMENT_ERROR_LIST_S3_JSON_VALUE: u32 = 2903;
    pub const MANAGEMENT_ERROR_LIST_S3_NETWORK: u32 = 2904;
    pub const MANAGEMENT_ERROR_LIST_S3_ERROR: u32 = 2905;

    pub const MANAGEMENT_ERROR_PROGRESS_NOSERVER: u32 = 3000;
    pub const MANAGEMENT_ERROR_PROGRESS_NOFORK: u32 = 3001;
    pub const MANAGEMENT_ERROR_PROGRESS_NETWORK: u32 = 3002;
    pub const MANAGEMENT_ERROR_PROGRESS_ERROR: u32 = 3003;

    pub const MANAGEMENT_ERROR_RESTORE_S3_NOSERVER: u32 = 3100;
    pub const MANAGEMENT_ERROR_RESTORE_S3_NOFORK: u32 = 3101;
    pub const MANAGEMENT_ERROR_RESTORE_S3_WORKFLOW: u32 = 3102;
    pub const MANAGEMENT_ERROR_RESTORE_S3_NETWORK: u32 = 3103;
    pub const MANAGEMENT_ERROR_RESTORE_S3_ERROR: u32 = 3104;
    pub const MANAGEMENT_ERROR_RESTORE_S3_DOWNLOAD: u32 = 3105;
    pub const MANAGEMENT_ERROR_DELETE_S3_NOSERVER: u32 = 3500;
    pub const MANAGEMENT_ERROR_DELETE_S3_NOFORK: u32 = 3501;
    pub const MANAGEMENT_ERROR_DELETE_S3_NETWORK: u32 = 3502;
    pub const MANAGEMENT_ERROR_DELETE_S3_ERROR: u32 = 3503;
    pub const MANAGEMENT_ERROR_DELETE_S3_HAS_CHILD: u32 = 3504;
    pub const MANAGEMENT_ERROR_DELETE_S3_UNVERIFIED: u32 = 3505;
    pub const MANAGEMENT_ERROR_DELETE_S3_NOBACKUP: u32 = 3506;

    pub const MANAGEMENT_ERROR_LIST_AZURE_NOSERVER: u32 = 3600;
    pub const MANAGEMENT_ERROR_LIST_AZURE_NOFORK: u32 = 3601;
    pub const MANAGEMENT_ERROR_LIST_AZURE_WORKFLOW: u32 = 3602;
    pub const MANAGEMENT_ERROR_LIST_AZURE_JSON_VALUE: u32 = 3603;
    pub const MANAGEMENT_ERROR_LIST_AZURE_NETWORK: u32 = 3604;
    pub const MANAGEMENT_ERROR_LIST_AZURE_ERROR: u32 = 3605;

    pub const MANAGEMENT_ERROR_JOB_NOSERVER: u32 = 3200;
    pub const MANAGEMENT_ERROR_JOB_NOT_FOUND: u32 = 3201;
    pub const MANAGEMENT_ERROR_JOB_ACTIVE: u32 = 3202;
    pub const MANAGEMENT_ERROR_JOB_NETWORK: u32 = 3203;
    pub const MANAGEMENT_ERROR_JOB_NOFORK: u32 = 3204;
    pub const MANAGEMENT_ERROR_JOB_REMOVE_ACTIVE: u32 = 3205;
    pub const MANAGEMENT_ERROR_JOB_DEQUE_CREATE: u32 = 3206;
    pub const MANAGEMENT_ERROR_JOB_LIST_STATUS_INVALID: u32 = 3207;
    pub const MANAGEMENT_ERROR_JOB_ERROR: u32 = 3208;
    pub const MANAGEMENT_ERROR_JOB_ACTION_INVALID: u32 = 3209;
    pub const MANAGEMENT_ERROR_JOB_REQUEST_INVALID: u32 = 3210;

    /// Translates a numeric management error code into a human-readable string.
    ///
    /// # Arguments
    /// * `error` - The `u32` error code returned by the pgmoneta server.
    ///
    /// # Returns
    /// Returns a string literal describing the error, or "Unknown error" if the code is unrecognized.
    pub fn translate_error_enum(error: u32) -> &'static str {
        match error {
            Self::MANAGEMENT_ERROR_BAD_PAYLOAD => "Bad request payload",
            Self::MANAGEMENT_ERROR_UNKNOWN_COMMAND => "Unknown command",
            Self::MANAGEMENT_ERROR_ALLOCATION => "Memory allocation failure",

            Self::MANAGEMENT_ERROR_BACKUP_INVALID => "Backup: invalid request",
            Self::MANAGEMENT_ERROR_BACKUP_WAL => "Backup: WAL error",
            Self::MANAGEMENT_ERROR_BACKUP_ACTIVE => "Backup: another active process happening",
            Self::MANAGEMENT_ERROR_BACKUP_NOBACKUPS => "Backup: no backups available",
            Self::MANAGEMENT_ERROR_BACKUP_NOCHILD => "Backup: no child process",
            Self::MANAGEMENT_ERROR_BACKUP_ALREADYCHILD => "Backup: child already exists",
            Self::MANAGEMENT_ERROR_BACKUP_SETUP => "Backup: setup failed",
            Self::MANAGEMENT_ERROR_BACKUP_EXECUTE => "Backup: execution failed",
            Self::MANAGEMENT_ERROR_BACKUP_TEARDOWN => "Backup: teardown failed",
            Self::MANAGEMENT_ERROR_BACKUP_NETWORK => "Backup: network error",
            Self::MANAGEMENT_ERROR_BACKUP_OFFLINE => "Backup: server offline",
            Self::MANAGEMENT_ERROR_BACKUP_NOSERVER => "Backup: server not found",
            Self::MANAGEMENT_ERROR_BACKUP_NOFORK => "Backup: no fork",
            Self::MANAGEMENT_ERROR_BACKUP_ERROR => "Backup: error",

            Self::MANAGEMENT_ERROR_INCREMENTAL_BACKUP_SETUP => "Incremental backup: setup failed",
            Self::MANAGEMENT_ERROR_INCREMENTAL_BACKUP_EXECUTE => {
                "Incremental backup: execution failed"
            }
            Self::MANAGEMENT_ERROR_INCREMENTAL_BACKUP_TEARDOWN => {
                "Incremental backup: teardown failed"
            }

            Self::MANAGEMENT_ERROR_LIST_BACKUP_DEQUE_CREATE => {
                "List backup: internal deque creation failed"
            }
            Self::MANAGEMENT_ERROR_LIST_BACKUP_BACKUPS => "List backup: failed to retrieve backups",
            Self::MANAGEMENT_ERROR_LIST_BACKUP_JSON_VALUE => "List backup: invalid JSON value",
            Self::MANAGEMENT_ERROR_LIST_BACKUP_NETWORK => "List backup: network error",
            Self::MANAGEMENT_ERROR_LIST_BACKUP_NOSERVER => "List backup: no server",
            Self::MANAGEMENT_ERROR_LIST_BACKUP_NOFORK => "List backup: no fork",
            Self::MANAGEMENT_ERROR_LIST_BACKUP_INVALID_SORT => "List backup: invalid sort option",
            Self::MANAGEMENT_ERROR_LIST_BACKUP_ERROR => "List backup: error",

            Self::MANAGEMENT_ERROR_DELETE_SETUP => "Delete: setup failed",
            Self::MANAGEMENT_ERROR_DELETE_EXECUTE => "Delete: execution failed",
            Self::MANAGEMENT_ERROR_DELETE_TEARDOWN => "Delete: teardown failed",
            Self::MANAGEMENT_ERROR_DELETE_NOSERVER => "Delete: no server",
            Self::MANAGEMENT_ERROR_DELETE_NOFORK => "Delete: no fork",
            Self::MANAGEMENT_ERROR_DELETE_NETWORK => "Delete: network error",
            Self::MANAGEMENT_ERROR_DELETE_ERROR => "Delete: error",

            Self::MANAGEMENT_ERROR_DELETE_BACKUP_SETUP => "Delete backup: setup failed",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_EXECUTE => "Delete backup: execution failed",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_TEARDOWN => "Delete backup: teardown failed",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_ACTIVE => {
                "Delete: another active process happening"
            }
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_NOBACKUPS => "Delete backup: no backups available",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_NOBACKUP => "Delete backup: backup not found",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_RETAINED => "Delete backup: backup is retained",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_ROLLUP => "Delete backup: rollup failed",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_FULL => "Delete backup: full backup required",
            Self::MANAGEMENT_ERROR_DELETE_BACKUP_ERROR => "Delete backup: error",

            Self::MANAGEMENT_ERROR_RESTORE_NOBACKUP => "Restore: no backup available",
            Self::MANAGEMENT_ERROR_RESTORE_NODISK => "Restore: no disk available",
            Self::MANAGEMENT_ERROR_RESTORE_ACTIVE => "Restore: already active",
            Self::MANAGEMENT_ERROR_RESTORE_NOSERVER => "Restore: no server",
            Self::MANAGEMENT_ERROR_RESTORE_SETUP => "Restore: setup failed",
            Self::MANAGEMENT_ERROR_RESTORE_EXECUTE => "Restore: execution failed",
            Self::MANAGEMENT_ERROR_RESTORE_TEARDOWN => "Restore: teardown failed",
            Self::MANAGEMENT_ERROR_RESTORE_NOFORK => "Restore: no fork",
            Self::MANAGEMENT_ERROR_RESTORE_NETWORK => "Restore: network error",
            Self::MANAGEMENT_ERROR_RESTORE_ERROR => "Restore: error",

            Self::MANAGEMENT_ERROR_COMBINE_SETUP => "Combine: setup failed",
            Self::MANAGEMENT_ERROR_COMBINE_EXECUTE => "Combine: execution failed",
            Self::MANAGEMENT_ERROR_COMBINE_TEARDOWN => "Combine: teardown failed",

            Self::MANAGEMENT_ERROR_VERIFY_NOSERVER => "Verify: no server",
            Self::MANAGEMENT_ERROR_VERIFY_SETUP => "Verify: setup failed",
            Self::MANAGEMENT_ERROR_VERIFY_EXECUTE => "Verify: execution failed",
            Self::MANAGEMENT_ERROR_VERIFY_TEARDOWN => "Verify: teardown failed",
            Self::MANAGEMENT_ERROR_VERIFY_NOFORK => "Verify: no fork",
            Self::MANAGEMENT_ERROR_VERIFY_NETWORK => "Verify: network error",
            Self::MANAGEMENT_ERROR_VERIFY_ERROR => "Verify: error",

            Self::MANAGEMENT_ERROR_ARCHIVE_NOBACKUP => "Archive: no backup available",
            Self::MANAGEMENT_ERROR_ARCHIVE_NOSERVER => "Archive: no server",
            Self::MANAGEMENT_ERROR_ARCHIVE_ACTIVE => "Archive: already active",
            Self::MANAGEMENT_ERROR_ARCHIVE_SETUP => "Archive: setup failed",
            Self::MANAGEMENT_ERROR_ARCHIVE_EXECUTE => "Archive: execution failed",
            Self::MANAGEMENT_ERROR_ARCHIVE_TEARDOWN => "Archive: teardown failed",
            Self::MANAGEMENT_ERROR_ARCHIVE_NOFORK => "Archive: no fork",
            Self::MANAGEMENT_ERROR_ARCHIVE_NETWORK => "Archive: network error",
            Self::MANAGEMENT_ERROR_ARCHIVE_ERROR => "Archive: error",

            Self::MANAGEMENT_ERROR_STATUS_NOFORK => "Status: no fork",
            Self::MANAGEMENT_ERROR_STATUS_NETWORK => "Status: network error",

            Self::MANAGEMENT_ERROR_STATUS_DETAILS_NOFORK => "Status details: no fork",
            Self::MANAGEMENT_ERROR_STATUS_DETAILS_NETWORK => "Status details: network error",

            Self::MANAGEMENT_ERROR_RETAIN_NOBACKUP => "Retention: no backup available",
            Self::MANAGEMENT_ERROR_RETAIN_NOSERVER => "Retention: no server",
            Self::MANAGEMENT_ERROR_RETAIN_NOFORK => "Retention: no fork",
            Self::MANAGEMENT_ERROR_RETAIN_NETWORK => "Retention: network error",
            Self::MANAGEMENT_ERROR_RETAIN_ERROR => "Retention: error",

            Self::MANAGEMENT_ERROR_EXPUNGE_NOBACKUP => "Expunge: no backup available",
            Self::MANAGEMENT_ERROR_EXPUNGE_NOSERVER => "Expunge: no server",
            Self::MANAGEMENT_ERROR_EXPUNGE_NOFORK => "Expunge: no fork",
            Self::MANAGEMENT_ERROR_EXPUNGE_NETWORK => "Expunge: network error",
            Self::MANAGEMENT_ERROR_EXPUNGE_ERROR => "Expunge: error",

            Self::MANAGEMENT_ERROR_DECRYPT_NOFILE => "Decrypt: file not found",
            Self::MANAGEMENT_ERROR_DECRYPT_NOFORK => "Decrypt: no fork",
            Self::MANAGEMENT_ERROR_DECRYPT_NETWORK => "Decrypt: network error",
            Self::MANAGEMENT_ERROR_DECRYPT_ERROR => "Decrypt: error",

            Self::MANAGEMENT_ERROR_ENCRYPT_NOFILE => "Encrypt: file not found",
            Self::MANAGEMENT_ERROR_ENCRYPT_NOFORK => "Encrypt: no fork",
            Self::MANAGEMENT_ERROR_ENCRYPT_NETWORK => "Encrypt: network error",
            Self::MANAGEMENT_ERROR_ENCRYPT_ERROR => "Encrypt: error",

            Self::MANAGEMENT_ERROR_GZIP_NOFILE => "Gzip: file not found",
            Self::MANAGEMENT_ERROR_GZIP_NOFORK => "Gzip: no fork",
            Self::MANAGEMENT_ERROR_GZIP_NETWORK => "Gzip: network error",
            Self::MANAGEMENT_ERROR_GZIP_ERROR => "Gzip: error",

            Self::MANAGEMENT_ERROR_ZSTD_NOFILE => "Zstd: file not found",
            Self::MANAGEMENT_ERROR_ZSTD_NOFORK => "Zstd: no fork",
            Self::MANAGEMENT_ERROR_ZSTD_NETWORK => "Zstd: network error",
            Self::MANAGEMENT_ERROR_ZSTD_ERROR => "Zstd: error",

            Self::MANAGEMENT_ERROR_LZ4_NOFILE => "LZ4: file not found",
            Self::MANAGEMENT_ERROR_LZ4_NOFORK => "LZ4: no fork",
            Self::MANAGEMENT_ERROR_LZ4_NETWORK => "LZ4: network error",
            Self::MANAGEMENT_ERROR_LZ4_ERROR => "LZ4: error",

            Self::MANAGEMENT_ERROR_BZIP2_NOFILE => "Bzip2: file not found",
            Self::MANAGEMENT_ERROR_BZIP2_NOFORK => "Bzip2: no fork",
            Self::MANAGEMENT_ERROR_BZIP2_NETWORK => "Bzip2: network error",
            Self::MANAGEMENT_ERROR_BZIP2_ERROR => "Bzip2: error",

            Self::MANAGEMENT_ERROR_DECOMPRESS_NOFORK => "Decompress: no fork",
            Self::MANAGEMENT_ERROR_DECOMPRESS_UNKNOWN => "Decompress: unknown format",

            Self::MANAGEMENT_ERROR_COMPRESS_NOFORK => "Compress: no fork",
            Self::MANAGEMENT_ERROR_COMPRESS_UNKNOWN => "Compress: unknown format",

            Self::MANAGEMENT_ERROR_INFO_NOBACKUP => "Info: no backup available",
            Self::MANAGEMENT_ERROR_INFO_NOSERVER => "Info: no server",
            Self::MANAGEMENT_ERROR_INFO_NOFORK => "Info: no fork",
            Self::MANAGEMENT_ERROR_INFO_NETWORK => "Info: network error",
            Self::MANAGEMENT_ERROR_INFO_ERROR => "Info: error",

            Self::MANAGEMENT_ERROR_RETENTION_SETUP => "Retention: setup failed",
            Self::MANAGEMENT_ERROR_RETENTION_EXECUTE => "Retention: execution failed",
            Self::MANAGEMENT_ERROR_RETENTION_TEARDOWN => "Retention: teardown failed",
            Self::MANAGEMENT_ERROR_RETENTION_ERROR => "Retention: error",

            Self::MANAGEMENT_ERROR_WAL_SHIPPING_SETUP => "WAL shipping: setup failed",
            Self::MANAGEMENT_ERROR_WAL_SHIPPING_EXECUTE => "WAL shipping: execution failed",
            Self::MANAGEMENT_ERROR_WAL_SHIPPING_TEARDOWN => "WAL shipping: teardown failed",

            Self::MANAGEMENT_ERROR_ANNOTATE_NOBACKUP => "Annotate: no backup available",
            Self::MANAGEMENT_ERROR_ANNOTATE_NOSERVER => "Annotate: no server",
            Self::MANAGEMENT_ERROR_ANNOTATE_NOFORK => "Annotate: no fork",
            Self::MANAGEMENT_ERROR_ANNOTATE_FAILED => "Annotate: failed",
            Self::MANAGEMENT_ERROR_ANNOTATE_NETWORK => "Annotate: network error",
            Self::MANAGEMENT_ERROR_ANNOTATE_ERROR => "Annotate: error",
            Self::MANAGEMENT_ERROR_ANNOTATE_UNKNOWN_ACTION => "Annotate: unknown action",

            Self::MANAGEMENT_ERROR_CONF_GET_NOFORK => "Config get: no fork",
            Self::MANAGEMENT_ERROR_CONF_GET_NETWORK => "Config get: network error",
            Self::MANAGEMENT_ERROR_CONF_GET_ERROR => "Config get: error",

            Self::MANAGEMENT_ERROR_CONF_SET_NOFORK => "Config set: no fork",
            Self::MANAGEMENT_ERROR_CONF_SET_NOREQUEST => "Config set: no request",
            Self::MANAGEMENT_ERROR_CONF_SET_NOCONFIG_KEY_OR_VALUE => {
                "Config set: missing key or value"
            }
            Self::MANAGEMENT_ERROR_CONF_SET_NORESPONSE => "Config set: no response",
            Self::MANAGEMENT_ERROR_CONF_SET_UNKNOWN_CONFIGURATION_KEY => {
                "Config set: unknown configuration key"
            }
            Self::MANAGEMENT_ERROR_CONF_SET_UNKNOWN_SERVER => "Config set: unknown server",
            Self::MANAGEMENT_ERROR_CONF_SET_NETWORK => "Config set: network error",
            Self::MANAGEMENT_ERROR_CONF_SET_ERROR => "Config set: error",

            Self::MANAGEMENT_ERROR_MODE_NOSERVER => "Mode: no server",
            Self::MANAGEMENT_ERROR_MODE_NOFORK => "Mode: no fork",
            Self::MANAGEMENT_ERROR_MODE_FAILED => "Mode: failed",
            Self::MANAGEMENT_ERROR_MODE_NETWORK => "Mode: network error",
            Self::MANAGEMENT_ERROR_MODE_ERROR => "Mode: error",
            Self::MANAGEMENT_ERROR_MODE_UNKNOWN_ACTION => "Mode: unknown action",

            Self::MANAGEMENT_ERROR_LIST_S3_NOSERVER => "List S3: server not found",
            Self::MANAGEMENT_ERROR_LIST_S3_NOFORK => "List S3: failed to fork process",
            Self::MANAGEMENT_ERROR_LIST_S3_WORKFLOW => "List S3: workflow error",
            Self::MANAGEMENT_ERROR_LIST_S3_JSON_VALUE => "List S3: invalid JSON value",
            Self::MANAGEMENT_ERROR_LIST_S3_NETWORK => "List S3: network error",
            Self::MANAGEMENT_ERROR_LIST_S3_ERROR => "List S3: error",

            Self::MANAGEMENT_ERROR_PROGRESS_NOSERVER => "Progress: server not found",
            Self::MANAGEMENT_ERROR_PROGRESS_NOFORK => "Progress: no fork",
            Self::MANAGEMENT_ERROR_PROGRESS_NETWORK => "Progress: network error",
            Self::MANAGEMENT_ERROR_PROGRESS_ERROR => "Progress: error",

            Self::MANAGEMENT_ERROR_RESTORE_S3_NOSERVER => "S3 restore: server not found",
            Self::MANAGEMENT_ERROR_RESTORE_S3_NOFORK => "S3 restore: failed to fork process",
            Self::MANAGEMENT_ERROR_RESTORE_S3_WORKFLOW => "S3 restore: workflow error",
            Self::MANAGEMENT_ERROR_RESTORE_S3_NETWORK => "S3 restore: network error",
            Self::MANAGEMENT_ERROR_RESTORE_S3_ERROR => "S3 restore: error",
            Self::MANAGEMENT_ERROR_RESTORE_S3_DOWNLOAD => "S3 restore: download failed",
            Self::MANAGEMENT_ERROR_DELETE_S3_NOSERVER => "S3 delete: server not found",
            Self::MANAGEMENT_ERROR_DELETE_S3_NOFORK => "S3 delete: failed to fork process",
            Self::MANAGEMENT_ERROR_DELETE_S3_NETWORK => "S3 delete: network error",
            Self::MANAGEMENT_ERROR_DELETE_S3_ERROR => "S3 delete: error",
            Self::MANAGEMENT_ERROR_DELETE_S3_HAS_CHILD => {
                "S3 delete: backup has dependent children"
            }
            Self::MANAGEMENT_ERROR_DELETE_S3_UNVERIFIED => {
                "S3 delete: could not read the local catalog to verify the incremental backup chain"
            }
            Self::MANAGEMENT_ERROR_DELETE_S3_NOBACKUP => "S3 delete: backup not found",

            Self::MANAGEMENT_ERROR_LIST_AZURE_NOSERVER => "List Azure: server not found",
            Self::MANAGEMENT_ERROR_LIST_AZURE_NOFORK => "List Azure: failed to fork process",
            Self::MANAGEMENT_ERROR_LIST_AZURE_WORKFLOW => "List Azure: workflow error",
            Self::MANAGEMENT_ERROR_LIST_AZURE_JSON_VALUE => "List Azure: invalid JSON value",
            Self::MANAGEMENT_ERROR_LIST_AZURE_NETWORK => "List Azure: network error",
            Self::MANAGEMENT_ERROR_LIST_AZURE_ERROR => "List Azure: error",

            Self::MANAGEMENT_ERROR_JOB_NOSERVER => "Job: server not found",
            Self::MANAGEMENT_ERROR_JOB_NOT_FOUND => "Job: job not found",
            Self::MANAGEMENT_ERROR_JOB_ACTIVE => "Job: job is active",
            Self::MANAGEMENT_ERROR_JOB_NETWORK => "Job: network error",
            Self::MANAGEMENT_ERROR_JOB_NOFORK => "Job: no fork",
            Self::MANAGEMENT_ERROR_JOB_REMOVE_ACTIVE => "Job: cannot remove an active job",
            Self::MANAGEMENT_ERROR_JOB_DEQUE_CREATE => "Job: internal deque creation failed",
            Self::MANAGEMENT_ERROR_JOB_LIST_STATUS_INVALID => "Job: invalid list status",
            Self::MANAGEMENT_ERROR_JOB_ERROR => "Job: error",
            Self::MANAGEMENT_ERROR_JOB_ACTION_INVALID => "Job: invalid action",
            Self::MANAGEMENT_ERROR_JOB_REQUEST_INVALID => "Job: invalid request",

            _ => "Unknown error",
        }
    }
}

impl Sort {
    /// Sort in ascending order.
    pub const ASC: &str = "asc";
    /// Sort in descending order.
    pub const DESC: &str = "desc";
}

impl LogLevel {
    /// Trace-level logging.
    pub const TRACE: &str = "trace";
    /// Debug-level logging.
    pub const DEBUG: &str = "debug";
    /// Info-level logging.
    pub const INFO: &str = "info";
    /// Warn-level logging.
    pub const WARN: &str = "warn";
    /// Error-level logging.
    pub const ERROR: &str = "error";
}

impl LogType {
    /// Log to standard console output.
    pub const CONSOLE: &str = "console";
    /// Log to a file.
    pub const FILE: &str = "file";
    /// Log to system syslog.
    pub const SYSLOG: &str = "syslog";
}

impl LogMode {
    /// Append to the existing log file.
    pub const APPEND: &str = "append";
    /// Overwrite or create a new log file.
    pub const CREATE: &str = "create";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_from_config_name_accepts_supported_values() {
        assert_eq!(
            Compression::from_config_name("none").unwrap(),
            Compression::NONE
        );
        assert_eq!(
            Compression::from_config_name("gzip").unwrap(),
            Compression::GZIP
        );
        assert_eq!(
            Compression::from_config_name("zstd").unwrap(),
            Compression::ZSTD
        );
        assert_eq!(
            Compression::from_config_name("lz4").unwrap(),
            Compression::LZ4
        );
        assert_eq!(
            Compression::from_config_name("bzip2").unwrap(),
            Compression::BZIP2
        );
    }

    #[test]
    fn compression_from_config_name_ignores_case_and_spaces() {
        assert_eq!(
            Compression::from_config_name(" ZSTD ").unwrap(),
            Compression::ZSTD
        );
    }

    #[test]
    fn compression_from_config_name_rejects_unknown_values() {
        assert!(Compression::from_config_name("banana").is_err());
        assert!(Compression::from_config_name("").is_err());
        // Server-side variants are response codes, not something to configure.
        assert!(Compression::from_config_name("server-zstd").is_err());
    }

    #[test]
    fn encryption_from_config_name_accepts_supported_values() {
        assert_eq!(
            Encryption::from_config_name("none").unwrap(),
            Encryption::NONE
        );
        assert_eq!(
            Encryption::from_config_name("aes_256_gcm").unwrap(),
            Encryption::AES_256_GCM
        );
        assert_eq!(
            Encryption::from_config_name("aes_192_gcm").unwrap(),
            Encryption::AES_192_GCM
        );
        assert_eq!(
            Encryption::from_config_name("aes_128_gcm").unwrap(),
            Encryption::AES_128_GCM
        );
    }

    #[test]
    fn encryption_from_config_name_accepts_dashes_and_any_case() {
        assert_eq!(
            Encryption::from_config_name("AES-256-GCM").unwrap(),
            Encryption::AES_256_GCM
        );
    }

    #[test]
    fn encryption_from_config_name_rejects_unknown_values() {
        assert!(Encryption::from_config_name("banana").is_err());
        assert!(Encryption::from_config_name("").is_err());
    }
}
