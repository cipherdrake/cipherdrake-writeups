---
title: "Field note: session-store SQL injection to forged identity, an internal-only vhost behind an open port, and a privileged helper that trusts the search path"
author: CipherDrake
category: fieldnote
date: "2026-11-24"
tags:
  - fieldnote
  - public
  - sqli
  - session-forgery
  - pivoting
  - credential-leak
  - suid
  - methodology
visibility: "public"
---

# Field note: forging the session instead of cracking the password

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

One Easy Linux machine, four small trust failures chained into root. Each one ports.

## 1. A management agent that tells anyone what every process was started with

The only data-bearing service outside the web server was a network-management agent on UDP, answering the default read community string. Its host-resources table includes the full argument string of every running process. A health-check job on the box had been started with a username and password as command-line flags, so one walk of the agent returned a working SSH login. No exploit, no bug, just an agent configured to answer.

Recognition calls:

- A management agent open on UDP with a default community is worth a complete walk before anything else. Grep the process-arguments column first: secrets passed as flags are visible to every local user and to this agent.
- "Open" in a UDP scan is not "accepted the default community". Walk it for real.
- A listener map built from the connection table alone can lie by omission: that table covers one address family, so a service bound only on the other family is missing. Use the listener table that carries both.

## 2. Instrument before path: a failed login is not a dead credential

The first two SSH attempts failed with the retry message, not a key-only error, so the server did accept passwords. I had typed the password by hand. The fix was to extract it from the evidence with a pattern match into a file, inspect the bytes for hidden characters, and validate it once with a non-interactive tool before judging it. It was valid. The path was fine and the instrument (my typing) was the fault.

The rule: when a credential from evidence fails, change the instrument before you change the theory. Extract, do not retype. Validate once, non-interactively.

## 3. A loopback-only vhost behind an already-open port is invisible to a scan

The login gave a shell but not the flag, because the flag belonged to another user. The web server's enabled-sites directory showed a second, name-based virtual host bound to loopback only, with a per-vhost directive that makes the server run that site's code as the second user. Scans see only the public vhost. Code execution in that internal app would therefore be code execution as the user I needed.

An SSH local forward (`-L`) put the internal vhost on my own loopback. It matched by bind address, so no `Host` header was needed.

Recognition calls:

- After a shell, read the web server's vhost config: bind address, server name, document root and any run-as directive. An internal-only app behind an open port is a pivot target.
- A per-vhost run-as user is the lateral path. Whoever owns the app's code runs as that user.

## 4. A public RCE that needs admin plus a pre-auth bug that returns a session

The internal app was an older release of a network-monitoring console. The only public RCE for that build needed an administrator session, and my one credential did not log in to the console (the login returned an "account restricted" message). That message turned out to prove nothing: the same message came back for a deliberately wrong password. A **negative control** killed the assumption before I built a plan on it. The message confirmed the account exists and is flagged restricted, which is itself a small disclosure, not a password check.

The missing link was a separate, unauthenticated SQL injection: an export-rendering page took a session identifier parameter and used it raw in a lookup against the session table.

- Single-quote probe, compared against a baseline on status, size and visible text, gave a verbose database error that printed the whole query. That showed the context in one request: quoted string, trailing row limit to comment out, `SELECT *` with an unknown column count.
- An `ORDER BY` ladder counted three columns. The page never reflected row content, so a UNION could not show values. The **error channel was the read channel**: an extraction function that puts query output into an XML-parse error message read the column names and then the user table, truncated to about 32 characters per read, so slice with `substring`.
- Read live rows to learn the real session format before writing one: a key name, then a language-native serialized value that carries a type tag and a byte length.
- Then **forge the row**: UNION three columns in the table's order, session id of my choosing (no hyphens, the PoC's argument parser rejects them), data a serialized identity for the administrator, comment out the tail. The forged cookie was accepted as an authenticated admin session. No password, no hash. The admin file-upload RCE then ran with `-p <session>` as the unprivileged web-vhost user.

Recognition calls:

- On a session-store injection, the target is the session row. Learn the format from live data, then write the identity you want. Credentials never enter it.
- A PoC that "needs auth" and a pre-auth bug that yields a session are two halves of one chain. Triage each exploit's requirement first, then go looking for what supplies it.
- A login message is not a password verdict. Run the negative control before acting on any message.
- Probing a session table without credentials adds rows with NULL data under your own ids. Filter on content (`length(data) > 0`), not recency. And an error-based extractor on a NULL value returns NULL silently: **a silent result is an unread instrument**, not a negative.
- Public PoCs: read before running. The header and the code disagreed on the module used, and the PoC left a web shell on disk. Log the artifact the moment it exists.

### Instrument traps from this step

- **A trailing newline ends a SQL comment.** vi writes a final newline, `curl --data-urlencode "x@file"` sends it as `%0A`, and a `-- ` comment runs only to end of line, so the original query tail landed on line two, un-commented. The payload was right, the file was not. `truncate -s -1` before sending.
- **An intercepting proxy's inspector may have two value boxes.** One is written raw to the wire, the other is re-encoded from the decoded text. Pasting readable text into the raw one produced a 400 from the web server itself (the app never ran). A 400 from the server, not the app, means a malformed request line, not a failed injection. A tiny helper that always URL-encodes removes the dependency.

## 5. A privileged helper that trusts the search path

As the second user, one non-stock setuid-root binary stood out: executable only by root and that user's group, which is why it was useless one account earlier. `strings` (copied off the box because the target had no binutils) showed it calls an archiver by bare name through `system()` after setting its real uid to root, and passes an unquoted glob over a directory the user owns.

The bare name is the bug. A fake executable of that name in a directory I own, placed first in `PATH`, runs with the helper's privileges. The helper checked only the exit status of whatever ran, so it reported success while handing out a root shell. (The unquoted glob over a user-owned directory is a second, archiver-argument-injection path; I noted it and did not need it.)

Recognition calls:

- A setuid binary calling a utility by bare name is a search-path hijack. Check `strings` for the command, `ls -l` for who may run it, and whether the real uid is raised before `system()`.
- A shell glob over a directory the attacker controls is an argument-injection primitive for any tool that parses options.
- Check the group and mode on the helper: "only root and group X may execute" tells you which account you need before you have it.

## Defensive mirror

- Management agents: no default community. Use the protocol's authenticated, encrypted version, restrict the view so it excludes the process table, and bind it to the management network.
- Never pass secrets as process arguments. Use a mode-600 credentials file or the init system's credential facility.
- Loopback is not a trust boundary. Internal apps need authentication, patching and non-verbose errors like any other. Keep run-as users for web apps isolated, with no login value.
- Session lookup is a database query: use a prepared statement, never string concatenation, and never print query text or database errors to the page.
- A privileged helper must call its utilities by absolute path (or `execve` directly), clear `PATH` and the environment, quote globs, and verify what ran. Prefer a service account and a timer over setuid.
