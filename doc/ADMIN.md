# pgmoneta-mcp-admin user guide

The **pgmoneta-mcp-admin** command line interface manages your users and client tokens for [**pgmoneta-mcp**](https://github.com/pgmoneta/pgmoneta-mcp).

```
pgmoneta-mcp-admin
  Administration utility for pgmoneta-mcp

Usage:
  pgmoneta-mcp-admin [OPTIONS] [COMMAND]

Options:
  -f, --file <FILE>          The user or token configuration file
  -U, --user <USER>          The user name
  -P, --password <PASSWORD>  The password for the user
  -g, --generate             Generate a password
  -l, --length <LENGTH>      Password length (default: 64, ignored when --generate is not set) [default: 64]
  -F, --format <FORMAT>      Output format [default: text] [possible values: text, json]
  -h, --help                 Print help
  -V, --version              Print version

Commands:
  user        Manage a specific user
  token       Manage client tokens
```

Before you add or edit users, copy the pgmoneta master key into the MCP home
directory:

```sh
mkdir -p ~/.pgmoneta-mcp
cp ~/.pgmoneta/master.key ~/.pgmoneta-mcp/master.key
chmod 600 ~/.pgmoneta-mcp/master.key
```

`pgmoneta-mcp-admin` uses `~/.pgmoneta-mcp/master.key` to encrypt passwords in
`pgmoneta-mcp-users.conf`, and the running `pgmoneta-mcp-server` must be able to
read that same file. On Unix systems, `pgmoneta-mcp-admin` (`user add`,
`user edit`, and `user del`) atomically updates `pgmoneta-mcp-users.conf` with
`0600` permissions while preserving the existing file owner. On RPM installs
where `/etc/pgmoneta-mcp` is `root`-owned and `pgmoneta-mcp.service` runs as
`pgmoneta`, run `pgmoneta-mcp-admin` as `root` (`sudo`) and ensure
`/root/.pgmoneta-mcp/master.key` matches `/home/pgmoneta/.pgmoneta-mcp/master.key`
(see [RPM.md](./RPM.md)).

## user add

Add a user

Command

```sh
pgmoneta-mcp-admin user add
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-users.conf -U admin user add
```

## user edit

Update a user's password

Command

```sh
pgmoneta-mcp-admin user edit
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-users.conf -U admin user edit
```

## user del

Remove a user

Command

```sh
pgmoneta-mcp-admin user del
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-users.conf -U admin user del
```

## user ls

List all users

Command

```sh
pgmoneta-mcp-admin user ls
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-users.conf user ls
```

## token add

Create a token for a client. The client acts as the user given with `-U`.

The token is shown once, and only its SHA-256 hash is stored. The token commands
do not need the master key. `pgmoneta-mcp-server` does not check tokens yet.

Command

```sh
pgmoneta-mcp-admin token add <NAME>
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-tokens.conf -U admin token add laptop
```

## token del

Remove a token. To replace a token, remove it and add it again.

Command

```sh
pgmoneta-mcp-admin token del <NAME>
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-tokens.conf token del laptop
```

## token ls

List all tokens with their users. The hashes are not shown.

Command

```sh
pgmoneta-mcp-admin token ls
```

Example

```sh
pgmoneta-mcp-admin -f /etc/pgmoneta-mcp/pgmoneta-mcp-tokens.conf token ls
```
