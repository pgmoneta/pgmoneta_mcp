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

//! Shell completion scripts, printed by `-s` / `--shell-completions`.
//!
//! The scripts are generated from each binary's clap definition, so a new
//! flag or subcommand is completed without anyone updating a script.
//!
//! `-s bash` names the shell. A bare `-s` falls back to `$SHELL`, which is
//! the login shell, not necessarily the one the script is run from.

use anyhow::{Result, anyhow};
use clap::Command;
use clap_complete::{Shell, generate};
use std::io::{self, Write};

/// The shell `shell` names, as `$SHELL` gives it (`/bin/bash`, `zsh`,
/// `pwsh.exe`, ...). PowerShell when it is empty, as on Windows, where
/// `$SHELL` isn't set. `None` for a shell without completion here.
pub fn shell_from(shell: &str) -> Option<Shell> {
    let shell = shell.trim();
    if shell.is_empty() {
        return Some(Shell::PowerShell);
    }

    let name = shell
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match name.strip_suffix(".exe").unwrap_or(&name) {
        "bash" => Some(Shell::Bash),
        "zsh" => Some(Shell::Zsh),
        "fish" => Some(Shell::Fish),
        "pwsh" | "powershell" => Some(Shell::PowerShell),
        _ => None,
    }
}

/// The completion script for `command`, run as `binary`, in `shell`.
pub fn script(mut command: Command, binary: &str, shell: Shell) -> String {
    let mut buffer = Vec::new();
    generate(shell, &mut command, binary, &mut buffer);
    String::from_utf8_lossy(&buffer).into_owned()
}

/// The shell to complete for: `requested`, the value given to `-s`, or the
/// shell in `login` (`$SHELL`) when `-s` was given alone.
pub fn choose(binary: &str, requested: &str, login: &str) -> Result<Shell> {
    if requested.trim().is_empty() {
        shell_from(login).ok_or_else(|| unsupported(binary, &format!("$SHELL ({login})")))
    } else {
        shell_from(requested).ok_or_else(|| unsupported(binary, requested))
    }
}

/// Prints the completion script for `requested`, or for the shell in
/// `$SHELL` when it is empty, or says how to install one when that shell
/// has none.
pub fn print(command: Command, binary: &str, requested: &str) -> Result<()> {
    let login = std::env::var("SHELL").unwrap_or_default();
    let shell = choose(binary, requested, &login)?;
    // Written whole rather than through `generate`, which panics when the
    // reader goes away early (`-s bash | head`).
    match io::stdout().write_all(script(command, binary, shell).as_bytes()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

fn unsupported(binary: &str, shell: &str) -> anyhow::Error {
    anyhow!(
        "No shell completion for {shell}.\n\
         Supported shells: bash, zsh, fish and PowerShell:\n\
         \n\
         \x20 bash:       eval \"$({binary} -s bash)\"\n\
         \x20 zsh:        {binary} -s zsh > ~/.zsh/completions/_{binary}\n\
         \x20 fish:       {binary} -s fish > ~/.config/fish/completions/{binary}.fish\n\
         \x20 PowerShell: {binary} -s powershell | Out-String | Invoke-Expression"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Arg, ArgAction};

    #[test]
    fn detects_the_shell_from_its_path() {
        assert_eq!(shell_from("/bin/bash"), Some(Shell::Bash));
        assert_eq!(shell_from("/usr/bin/zsh"), Some(Shell::Zsh));
        assert_eq!(shell_from("/usr/local/bin/fish"), Some(Shell::Fish));
        assert_eq!(shell_from("bash"), Some(Shell::Bash));
        assert_eq!(
            shell_from(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            Some(Shell::PowerShell)
        );
        assert_eq!(shell_from("powershell"), Some(Shell::PowerShell));
    }

    #[test]
    fn no_shell_means_powershell() {
        assert_eq!(shell_from(""), Some(Shell::PowerShell));
        assert_eq!(shell_from("  "), Some(Shell::PowerShell));
    }

    #[test]
    fn an_unsupported_shell_is_none_and_the_error_says_how() {
        assert_eq!(shell_from("/bin/tcsh"), None);
        let message = unsupported("pgmoneta-mcp-admin", "/bin/tcsh").to_string();
        assert!(message.contains("/bin/tcsh"));
        assert!(message.contains("eval \"$(pgmoneta-mcp-admin -s bash)\""));
    }

    #[test]
    fn a_named_shell_wins_over_the_login_shell() {
        // bash run from a zsh login: `-s bash` must not get the zsh script.
        let chosen = choose("pgmoneta-mcp-admin", "bash", "/usr/bin/zsh").unwrap();
        assert_eq!(chosen, Shell::Bash);
        let chosen = choose("pgmoneta-mcp-admin", "pwsh", "/bin/bash").unwrap();
        assert_eq!(chosen, Shell::PowerShell);
    }

    #[test]
    fn a_bare_flag_falls_back_to_the_login_shell() {
        assert_eq!(
            choose("pgmoneta-mcp-admin", "", "/usr/bin/zsh").unwrap(),
            Shell::Zsh
        );
        assert_eq!(
            choose("pgmoneta-mcp-admin", "", "").unwrap(),
            Shell::PowerShell
        );
    }

    #[test]
    fn an_unsupported_choice_names_what_was_asked_for() {
        let named = choose("pgmoneta-mcp-admin", "tcsh", "/bin/bash").unwrap_err();
        assert!(
            named
                .to_string()
                .starts_with("No shell completion for tcsh.")
        );
        let login = choose("pgmoneta-mcp-admin", "", "/bin/tcsh").unwrap_err();
        assert!(
            login
                .to_string()
                .starts_with("No shell completion for $SHELL (/bin/tcsh).")
        );
    }

    #[test]
    fn scripts_complete_the_flags_under_the_binary_name() {
        let command = Command::new("pgmoneta-mcp").arg(
            Arg::new("conf")
                .short('c')
                .long("conf")
                .action(ArgAction::Set),
        );

        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let script = script(command.clone(), "pgmoneta-mcp-server", shell);
            assert!(script.contains("pgmoneta-mcp-server"), "{shell}");
            assert!(script.contains("conf"), "{shell}");
        }
    }
}
