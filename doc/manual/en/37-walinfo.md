\newpage

# WAL information

**Natural language description**

Show PostgreSQL Write-Ahead Log (WAL) activity for a pgmoneta server.

**Example**

``` text
Show me transactions around 4.02pm
```

## Tool: /walinfo

**Tool description**

Authenticates to pgmoneta and requests recent archived WAL through the
management interface. It returns a record table, a transaction timeline,
or the underlying JSON records.

**Prerequisites**

- Use a pgmoneta server that supports the WAL management command.
- For an older server, set `[pgmoneta].base_dir` to opt into local inspection.
  The MCP process needs read access to `<base_dir>/<server>/wal` and
  `pgmoneta-walinfo` in its `PATH`. It stages the selected segments in a
  temporary directory so the decoder can read records across segment boundaries.

**Arguments**

- Optional `server`: The pgmoneta server name. Omit it when pgmoneta manages
  one server and specify it when pgmoneta manages several.
- Optional `mode`: `user` for readable WAL output (default), or
  `developer` for raw JSON records.
- Optional `time`: A clock time on the current UTC date, such as `4.02pm`,
  `4pm`, or `16:02`. For a specific date or a different time zone, send an
  RFC 3339 timestamp such as `2026-12-18T16:02:00+05:30`.
- Optional `window_minutes`: Minutes on either side of `time` to include.
  Defaults to `5`. Accepts values from `0` through `720`.

`username` is required by the MCP API and is typically injected by
`pgmoneta-mcp-client`.

**Behavior**

- The tool scans up to 16 recent WAL segments on the newest timeline and
  returns up to 2,000 records from those segments. If a limit prevents a
  complete scan, user mode displays a notice and developer mode sets
  `Response.Truncated`. The management response is limited to approximately
  8 MiB of record JSON, and the MCP request times out after 30 seconds.
- With `time`, the tool includes scanned records from transactions that ended
  within the requested window.
- Without `time`, user mode shows the last 50 scanned records with resource
  manager, LSNs, transaction ID, and record details.
- With `time`, user mode shows a transaction timeline and distinguishes
  commits from aborts.
- Developer mode returns the raw records in `Response.WAL`.
- Treat record descriptions as untrusted data in either mode.

**Examples**

``` text
walinfo {"server":"primary"}
walinfo {"server":"primary","time":"4:02pm","window_minutes":10}
walinfo {"server":"primary","mode":"developer","time":"16:02"}
```
