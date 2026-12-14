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

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        event_log_messages::embed();
    }
}

#[cfg(windows)]
mod event_log_messages {
    use std::path::Path;

    const EVENT_ID: u32 = 1;

    pub fn embed() {
        let out_dir = std::env::var("OUT_DIR").unwrap();
        let bin_path = Path::new(&out_dir).join("eventmsgs.bin");
        let rc_path = Path::new(&out_dir).join("eventmsgs.rc");

        std::fs::write(&bin_path, message_table()).unwrap();
        let bin_path = bin_path.to_str().unwrap().replace('\\', "/");
        std::fs::write(&rc_path, format!("1 MESSAGETABLE \"{bin_path}\"\n")).unwrap();

        winresource::WindowsResource::new()
            .set_resource_file(rc_path.to_str().unwrap())
            .compile_for("pgmoneta-mcp-server")
            .unwrap();
    }

    fn message_table() -> Vec<u8> {
        let mut text: Vec<u8> = "%1!S!\r\n\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        while !text.len().is_multiple_of(4) {
            text.push(0);
        }
        let entry_length = (text.len() + 4) as u16;
        let entries_offset: u32 = 4 + 12;

        let mut table = Vec::new();
        table.extend_from_slice(&1u32.to_le_bytes());
        table.extend_from_slice(&EVENT_ID.to_le_bytes());
        table.extend_from_slice(&EVENT_ID.to_le_bytes());
        table.extend_from_slice(&entries_offset.to_le_bytes());
        table.extend_from_slice(&entry_length.to_le_bytes());
        table.extend_from_slice(&1u16.to_le_bytes());
        table.extend_from_slice(&text);
        table
    }
}
