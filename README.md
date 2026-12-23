# verb-dock

**verb-dock** is a single-binary, script-friendly HTTP client that keeps JSON API debugging readable in a terminal while preserving exact response bytes in pipelines.

Install from the checked-out repository root, then run the offline preview below:

```sh
cargo install --locked --path .
verb-dock --offline --ignore-stdin :8080/users X-Team:api active==yes
```

No socket is opened. The output is:

```text
GET /users?active=yes HTTP/1.1
accept: */*
accept-encoding: identity
host: localhost:8080
user-agent: verb-dock/0.1.0
x-team: api
```

The last line ends with LF; no extra blank line or file is produced.

## Supported compatibility surface

`verb-dock` implements `verb-dock [OPTIONS] [METHOD] URL [ITEM ...]`, plus standalone `--help` and `--version`. `--version` prints `verb-dock 0.1.0` followed by LF. Options may appear between positionals, `--` ends option parsing, long option values may use a space or `=`, and short option values must occupy a separate argument. Unknown, repeated, missing-value, and conflicting options are usage errors; unsupported options are never ignored.

| Area | Behavior in 0.1.0 |
|---|---|
| Methods | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, and `OPTIONS` are supported. Input is case-insensitive and is sent uppercase. With no method, a body implies `POST`; otherwise the method is `GET`. `HEAD` cannot carry a body. |
| URLs | Full URLs may use `http://` or `https://`; bare `host[:port][/path][?query]` forms default to HTTP. Local shorthand `:`, `:/path`, `:8080`, and `:8080/path` targets `localhost`. IPv6 literals require brackets. Invalid schemes, hosts, ports, userinfo, fragments, whitespace, and control characters are rejected. |
| Items | `Name:value` adds a request header, `name==value` appends a query parameter, `name=value` adds a JSON string field, and `name:=JSON` adds a typed JSON field. JSON object keys are serialized in sorted order; the last duplicate body key or header name wins. File-reference operators such as `@`, `=@`, `:=@`, `==@`, and `:@` are rejected. |
| Bodies and defaults | Field items, `--raw TEXT`, and non-empty redirected stdin are mutually exclusive sources. The final request body is limited to 8 MiB. Raw and stdin bytes are sent without parsing or re-encoding. `--ignore-stdin` skips redirected input. `-j/--json` selects JSON defaults without synthesizing a body. Field, `--raw`, stdin-body, or `-j` requests default to `Content-Type: application/json` and `Accept: application/json, */*;q=0.5`; other requests send `Accept: */*` and no default `Content-Type`. |
| Authentication | Basic authentication only, through `--auth USER:PASS` with optional `--auth-type basic`. There are no password prompts. An explicit `Authorization` header can also be sent as an ordinary header. |
| Output | On a terminal, the default shows response headers and a formatted/color-highlighted body where applicable; on a non-terminal, it writes only exact response body bytes. `-h/--headers`, `-b/--body`, and `-v/--verbose` select output. `--pretty all|format|none` controls formatting and ANSI color. `NO_COLOR` downgrades the default `all` mode to `format`, while an explicit `--pretty` has priority. HEAD and 204 have no response body. |
| Transport and TLS | Blocking HTTP/1.1 with one request, no redirects, no retries, and no proxy use, including environment proxies. HTTPS uses rustls with built-in WebPKI roots and verifies TLS 1.2/1.3 chains, validity, and hostnames. `--ca-file FILE` replaces the built-in roots with one PEM CA and never disables verification. `--timeout SEC` accepts 1 through 600 seconds and defaults to 30. `--check-status` enables status-class exit codes. |
| Sessions and downloads | `--session FILE` explicitly loads and atomically commits one-origin state. `-d/--download`, with optional `-o/--output FILE`, applies only to a bodyless GET and saves only a successful response without overwriting files or following redirects. |
| Preview | `--offline` prints the constructed request headers and body without DNS, sockets, or file creation. It conflicts with output selectors, sessions, downloads, `--ca-file`, `--timeout`, and `--check-status`. |

## Known differences from HTTPie CLI

`verb-dock` is not a drop-in replacement for HTTPie or xh and does not claim parity with their long tails. It implements only the subset above and rejects unsupported syntax instead of approximating it. In particular, it has no:

- multiple requests, batches, or concurrent operation; each process handles exactly one URL;
- `TRACE`, `CONNECT`, custom methods, forms or multipart bodies, file uploads or file-reference operators, nested field syntax, array indexing, or repeated same-name request headers;
- Digest or NTLM authentication, OAuth flows, plugins, `.netrc`, password prompting, or client certificates;
- redirect following, retries, resume, progress display, history output, or automatic numbering of downloads;
- HTTP/SOCKS/environment/PAC proxies, automatic content decompression, character-set transcoding, HTML/XML formatting, or arbitrary print templates;
- HTTP/2, HTTP/3, WebSocket/SSE helpers, Unix sockets, configuration files, shell-completion generation, update checks, or telemetry;
- browser-grade cookie management or expiry, or session storage beyond the explicit one-file, one-origin subset described below.

## Exit codes

| Code | Meaning | stderr |
|---:|---|---|
| 0 | Success, `--help`, `--version`, `--offline`, or an ordinary 3xx-5xx response without `--check-status` or download mode | Empty |
| 1 | Usage error, file or standard-stream I/O error, invalid session, or non-timeout transport failure | Exactly one of `verb-dock: usage`, `verb-dock: io`, `verb-dock: session`, or `verb-dock: transport` |
| 2 | Timeout while connecting, waiting for the response, or reading the body | `verb-dock: timeout` |
| 3 | 3xx response with `--check-status` or download mode | `verb-dock: http NNN`, where `NNN` is the actual status |
| 4 | 4xx response with `--check-status` or download mode | `verb-dock: http NNN` |
| 5 | 5xx response with `--check-status` or download mode | `verb-dock: http NNN` |

Every error prints exactly one LF-terminated line on stderr with no argument values, credentials, or stack trace. Output already written to stdout before a later failure is not rolled back. `--check-status` does not suppress normal response output outside download mode.

## Credentials, sessions, and files

- Basic credentials are only Base64-encoded, not encrypted. Plain `http://` exposes them on the network; `--auth` values can also appear in shell history and process lists. Prefer HTTPS and avoid placing secrets in reusable command lines.
- Displayed header blocks replace the values of `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, and `x-api-key` with `[redacted]`. This is display-only and does not change the request or response. Other custom headers, query strings, and bodies are not redacted.
- `--session FILE` is the only state mechanism; there is no implicit directory search or browser cookie store. The file is bound to one normalized origin, must be a regular non-symlink file of at most 64 KiB, and stores only explicitly supplied headers from `Accept`, `Accept-Language`, `X-Team`, and `X-Tenant` plus accepted site-root session cookies. Authorization and arbitrary headers are never saved. State is atomically replaced only after a 2xx response and successful selected output. Unix files use mode `0600`; Windows files inherit the directory ACL.
- The session file is plaintext and cookie values can be equivalent to credentials. Only session cookies for the root path are accepted; Domain, Expires, unknown or duplicate attributes, reserved cookie prefixes, and other unsupported forms are ignored. Secure cookies are only accepted and returned over HTTPS. Protect, rotate, or delete session files when no longer needed.
- `--ca-file` replaces built-in trust with one supplied PEM CA for that invocation. It does not skip certificate or hostname verification, and an unreadable or invalid CA file fails before sending a request.
- `--download` refuses an existing target, including a symlink, or a missing parent directory before sending a request. It writes through a same-directory temporary file and commits without overwriting; failures leave no partial target. Without `-o`, only a sanitized final URL segment or `download.bin` is used, never `Content-Disposition` or a server-selected path. Download mode leaves stdout empty.
- On a terminal, `application/octet-stream` is replaced by `[binary omitted]` rather than written as bytes. Other content types can still contain terminal control or escape sequences, especially with raw output or non-JSON bodies. Do not display untrusted response content directly in a terminal.

## Loopback acceptance tests

After locked dependencies have been fetched, run these commands from the repository root. Python 3.12 is required; use `python3` when `python` is unavailable, and on Windows append `.exe` to the `--bin` path.

```sh
cargo fmt --all -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo test --offline --locked
cargo build --release --offline --locked
python tests/accept.py --bin target/release/verb-dock
```

To run one acceptance case, append `--case ID`, for example `--case R01`. The suite starts temporary HTTP and HTTPS servers bound to `127.0.0.1`, uses dedicated test certificates, clears proxy and color variables, and requires no public network or external DNS.

## Three-platform release artifacts

Release `v0.1.0` is published only when the package version matches the `v0.1.0` tag and the CI matrix is green. Each archive contains only the executable at its root, with Unix executable permissions preserved, and `SHA256SUMS` is attached.

| Platform | Target | Archive | Executable |
|---|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `verb-dock-0.1.0-x86_64-unknown-linux-gnu.tar.gz` | `verb-dock` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `verb-dock-0.1.0-aarch64-apple-darwin.tar.gz` | `verb-dock` |
| Windows x86_64 | `x86_64-pc-windows-msvc` | `verb-dock-0.1.0-x86_64-pc-windows-msvc.zip` | `verb-dock.exe` |

Linux:

```sh
sha256sum verb-dock-0.1.0-x86_64-unknown-linux-gnu.tar.gz
tar -xzf verb-dock-0.1.0-x86_64-unknown-linux-gnu.tar.gz
./verb-dock --version
```

macOS:

```sh
shasum -a 256 verb-dock-0.1.0-aarch64-apple-darwin.tar.gz
tar -xzf verb-dock-0.1.0-aarch64-apple-darwin.tar.gz
./verb-dock --version
```

Windows PowerShell:

```powershell
Get-FileHash .\verb-dock-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
Expand-Archive .\verb-dock-0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath .\verb-dock
.\verb-dock\verb-dock.exe --version
```

Compare each computed digest with the matching line in `SHA256SUMS`. `--version` must print `verb-dock 0.1.0`; afterward, the offline preview at the top of this file can be run with the extracted executable to verify the artifact without network access.
