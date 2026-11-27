---
title: "Field note: SQL injection with the errors switched off, blind XXE proven by callback, and a credential chain that ends in a vault guarding root"
author: CipherDrake
category: fieldnote
date: "2026-11-26"
tags:
  - fieldnote
  - public
  - sqli
  - blind-sqli
  - xxe
  - oob
  - credential-reuse
  - cracking
  - methodology
visibility: "public"
---

# Field note: when the error channel is off, syntax discipline is the whole detection job

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

One Easy Linux machine. A content-managed site on a three-port host, five hops, no memory corruption anywhere. Each hop reuses a secret that sat in a place its owner never thought of as a credential store. Each lesson ports.

## 1. Two scan oddities, both killed by a slower scan

The first sweeps produced noise: fifteen UDP ports reported open|filtered, and 552 TCP ports reported filtered with a retransmission-cap warning. Neither was real. The UDP ports were ICMP unreachable replies being rate limited, so silence meant a dropped reply; a slow version probe against them came back closed on all but one (a DHCP client port). The 552 filtered TCP ports were dropped replies at an aggressive minimum rate; a slower SYN sweep showed zero filtered.

- Open|filtered on UDP, or a "filtered" count that appears only at a high scan rate, is an unread instrument until a slower scan confirms it.
- A service name printed next to a UDP port comes from the scanner's port table, not from detection.
- A scanner printing `ftp?` with no script output can mean a slow greeting, not a hidden service. Open the connection by hand with a generous timeout before deciding anything.

## 2. A plugin that is only on one page

The site's homepage loaded no plugin assets. One secondary page loaded a booking plugin with a front end that talks to the server over an anonymous AJAX action. A plugin absent from the homepage is not absent from the site. Version came from two independent sources, the asset query string and the plugin's own readme, and they agreed.

- Check asset URLs on every reachable page, not only the landing page.
- Confirm a version from two sources before you search for its advisory.
- A session cookie on a plain GET in a stack that does not normally use sessions points at plugin or theme code. It is a lead, not proof.
- A local exploit database returning nothing proves nothing. It lags and does not index every plugin advisory. Read the advisory sources.

## 3. Injection with the error channel off

The published advisory named an unauthenticated SQL injection in a numeric parameter of that anonymous action. The anti-forgery nonce the action requires was printed in the source of the page that loads the plugin, for any anonymous visitor, so the nonce protected nothing.

The hard part was detection. SQL errors were suppressed: a broken query returned an empty array, with no error text, and a false condition returned the same empty array. A lone quote therefore proved nothing. The working method:

- Capture a legitimate request in a proxy and replay it unmodified as the baseline. Compare status, length and body on every probe.
- The parameter was a numeric slot inside parentheses. A bare quote broke the query; a closing parenthesis kept it valid. Pair a true condition with a false one. Same syntax, true returns the row, false returns the empty array. That pair is the proof.
- Every later probe had to keep valid syntax, or an empty result was meaningless. Treat any empty result as unread until the syntax is known good.
- An `ORDER BY` ladder found the column count (nine). A UNION with nine distinct numeric values that cannot collide with live data showed which output field each position feeds. Two output fields were computed in application code after the query, so they were not columns at all. A text-friendly position carries strings; avoid any position the application reformats (a price).
- The input may be slashed by the framework before the plugin reads it, so a quoted literal could break. Use a hex literal for table names and constants. It removes the question without testing it.
- A query whose `FROM` clause sits inside the select list is a syntax error, which under suppressed errors looks exactly like a false condition. A wrong result here is far more likely to be your query than the target.
- Read the schema from the information-schema views, then the user table. Two accounts came back; the public user-listing endpoint had shown only one. A listing endpoint is a partial view.
- JSON escapes a forward slash as backslash-slash in the response. Strip the escape before cracking or the hash matches nothing. Identify the hash type with the cracker's own identify mode and inspect the file with `cat -A` before a long job.

## 4. Cracking with arithmetic, not hope

Both password hashes used an iterated, salted PHP-ecosystem scheme that a CPU runs at a few thousand guesses per second per salt. One account fell at under three percent of a standard wordlist. The other exhausted the whole list in just over an hour and was parked.

- Read the cracker's speed and ETA before letting it run, and bound the job with arithmetic. An hour is fine; two days on a short-lived machine is disqualified by construction.
- Run it in a separate pane and keep working. A parked hash is not a failure; it is a lane that is closed with a recorded reason.

## 5. A low-privilege CMS account is a different attack surface

The cracked account could log in with upload rights only: no posts, no pages, no plugins. That is enough. The CMS core, at the exact version running, had an authenticated XML external entity flaw in the parser that reads metadata chunks embedded in uploaded audio files. It needs only the upload capability and a PHP 8 runtime. The result is never reflected to the uploader, so it is blind.

- Check the exact core version against authenticated core advisories that need only the capability you hold. File-metadata parsers are a repeat source of XXE and deserialization bugs, reachable by any account that can upload.
- **Prove the channel with a callback before you try to read anything.** Stage the work: first, a file that makes the target fetch a URL from a server you control; confirm the hit in your server log (and run a local positive control against that server so a silent log means something). Second, a file that fetches a DTD that does not exist yet. A 404 in your log proves the target resolves your URL and has outbound access. Only then, a real DTD.
- **Split trigger from payload.** The uploaded file only references an external DTD. To read a different file, edit the DTD on your side and upload the same file again. The parser fired twice per upload, so expect duplicate hits.
- Carry file contents in the URL of a second request, wrapped in a PHP stream filter that base64-encodes the data. Add compression to the filter chain to keep long files inside a URL. The decode is a one-line pipeline on your side.
- A relative path can resolve because the upload handler runs from a subdirectory of the web root. If it does, `..` is the web root.
- Read the application's main configuration file first. It names every backing service and usually holds their credentials.

## 6. Every config file names another service

The configuration held a database credential (the database was not reachable from outside) and an FTP credential, because the CMS was configured to write its own files over FTP. That FTP account listed the CMS tree and a second directory holding a mail-sending script with a hardcoded SMTP username and password for a named employee.

- A config file that names another service carries that service's credential. Test each secret against each reachable service, once each, with a visible exit code.
- A mail or notification script with a hardcoded login is a credential for a named person. Try that password against SSH on the local part of the mailbox. The reuse worked on the first attempt.
- A test command run with the silent flag and no exit code cannot tell a refusal from an empty success. Show the exit code and keep a positive control.

## 7. A vault that keeps its key beside its data

As that employee: no sudo, but a hidden directory belonging to a command-line credential vault. It held one encrypted entry per account, including one for root, and, in the same directory, the vault's GPG keypair, private key included. The directory was readable by the same account. That leaves a single secret between the attacker and every stored entry: the key's passphrase.

- Convert the private key into a crackable hash with the cracker's key-conversion helper (on this rig it, and the cracker itself, resolved only by full path under `/usr/sbin`, not through PATH).
- The key derivation was deliberately slow, about 112 guesses per second. A full run of a standard wordlist would have been about 35 hours. The passphrase sat within the first few thousand entries and fell in a second. **Against a slow KDF, run a top-N slice of the wordlist before committing to the full list.**
- Read the vault tool's own help on the box instead of recalling syntax, then decrypt the root entry to standard output without writing the password to disk.

## 8. Maintenance scripts explain the state you found

After root, the box's reset scripts were worth reading. A root cron entry ran every two minutes, re-seeded the user table with the same two password hashes, and deleted uploaded media. That explains why one hash was static and why the uploaded files cleaned themselves. Read root's crontab and any restore directory after the flag; it tells you what state is real.

A confirmation page that accepts a base64-encoded sequential key and shows booking details to an anonymous visitor is an access-control weakness. Cross-customer exposure was unproven, because only one record existed; record it as inferred impact, not a demonstrated cross-user read.

## Defensive mirror

- Patch the CMS core and every plugin on a schedule, and keep an inventory of plugins that expose an anonymous AJAX action. Bind numeric input with a prepared statement or an integer cast. Alert on UNION and `ORDER BY` in request parameters.
- An anti-forgery token served to anonymous visitors is not authentication. Authorize server side.
- Enforce a length floor on CMS accounts, add MFA to any account with upload rights, and monitor logins. Restrict the public user-listing endpoint to authenticated callers.
- Run PHP with external entity loading disabled, reject uploaded media whose metadata carries a DOCTYPE, and restrict outbound traffic from the web tier to the destinations it needs.
- Keep service credentials out of files the web user can read when the web user can be made to read files. Use a mode-600 file owned by a non-web user or a secret store, one account per service, scoped to one directory for FTP. Never reuse a mailbox password as an operating-system login.
- Do not keep a vault's private key beside its entries. Use a passphrase from a password generator, six random words or more. Do not store root's password in any vault: lock root's password, use sudo with keys, and set `PermitRootLogin no`.
- Bind confirmation page identifiers to a session or sign them.
