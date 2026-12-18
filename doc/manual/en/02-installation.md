\newpage

# Installation

Install pgmoneta_mcp by building from source or using release artifacts.

## Install with the script

The repository includes an `install.sh` script that downloads the latest release
binaries for your platform and installs them into `~/.local/bin` by default.

```bash
curl -fsSL https://raw.githubusercontent.com/pgmoneta/pgmoneta_mcp/main/install.sh | sh
```

You can override the install directory if you want the binaries somewhere else:

```bash
INSTALL_DIR=/usr/local/bin curl -fsSL https://raw.githubusercontent.com/pgmoneta/pgmoneta_mcp/main/install.sh | sh
```

The script installs these binaries:

- `pgmoneta-mcp-server`
- `pgmoneta-mcp-admin`
- `pgmoneta-mcp-client`
- `pgmoneta-mcp-inspector`

## Build from source

```bash
cargo build
cargo build --release
```

The build produces the server, client, and inspector binaries in the Cargo target
directory.

## Install from release artifacts

Download the release archive for your platform, unpack it, and place the binaries
on your `PATH`.

## Shell completion

Each binary prints a completion script with `-s` / `--shell-completions`,
for the shell you name: `bash`, `zsh`, `fish` or `powershell`. Without a name
it reads the shell from `$SHELL`, and gives the PowerShell script when
`$SHELL` isn't set, as on Windows. `$SHELL` is your login shell, which may not
be the one you run it from, so naming the shell is the safer choice. Install
it once per binary (here `pgmoneta-mcp-admin`):

``` sh
# bash, in ~/.bashrc
eval "$(pgmoneta-mcp-admin -s bash)"

# zsh, with ~/.zsh/completions on your fpath
pgmoneta-mcp-admin -s zsh > ~/.zsh/completions/_pgmoneta-mcp-admin

# fish
pgmoneta-mcp-admin -s fish > ~/.config/fish/completions/pgmoneta-mcp-admin.fish
```

``` powershell
# PowerShell, in $PROFILE
pgmoneta-mcp-admin -s powershell | Out-String | Invoke-Expression
```

The same works for `pgmoneta-mcp-server`, `pgmoneta-mcp-client` and
`pgmoneta-mcp-inspector`. The scripts follow the binaries' options, so they
stay up to date with each release.

## External requirements

- Rust toolchain for building from source
- PostgreSQL and pgmoneta for runtime use
- A configured pgmoneta admin user and master key for pgmoneta_mcp


