---
title: "A correct guard, aimed at the wrong sink"
author: CipherDrake
date: "2026-09-20"
category: "field note"
visibility: public
tags:
  - lfi-to-rce
  - broken-authentication
  - sudo-misconfig
  - gtfobins
  - legacy-remote-login
  - privilege-escalation
---

# A correct guard, aimed at the wrong sink

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

## What happened, generalized

Two controls on this Linux host looked like the actual defence, and neither was. The first was a
file-path validator in front of a log-viewing feature: it resolved the requested path with the
language's canonical "give me the real, collapsed filesystem path" call and then checked that the
result started with an allowed base directory. That is a textbook-correct traversal guard. There was
no way to make it accept a path outside the intended directory, no literal-blocklist gap, no
double-encoding trick, nothing. The validator did exactly what a path validator is supposed to do.

It just wasn't protecting the thing that mattered. Once a candidate passed, the application handed
the resolved path to an include-style construct rather than a plain read function. An include
primitive parses and executes any code in the target file; a read primitive only ever returns bytes.
The output was captured through a buffer and HTML-escaped before being shown on the page, which
made every response look like inert, safely-rendered text, but the escaping happened after execution,
not before it. It protected the browser. It did nothing for the server. A reviewer scanning for a
path-traversal bug in this code finds a correctly written guard and moves on, because the guard
really is correct. The bug is one layer downstream of it.

Getting code through that include primitive didn't need an upload or a second vulnerability. The
web server's own request logs sat inside the directory the guard permitted, and the web process's
account happened to be a member of the system group that owns those logs, a group whose entire
purpose is letting administrators read the server's own audit trail. Putting a scripting-language
tag inside an attacker-controlled request header (a value like the Referer or User-Agent) gets it
written, verbatim, into that log by the web server itself. Reading that log back through the include
primitive runs it. No upload endpoint, no second app, no separate bug required; the log-reading
feature and the log-writing feature were both already present, and the group membership was the only
thing connecting them.

## The pattern that mattered most

Both controls in this chain were written by someone who solved the stated problem and never asked
the adjacent question. The path guard answers "is this file inside the allowed directory," which is
a complete answer to that specific question and says nothing about what happens to the file's
contents once the read succeeds. Later in the same engagement, a sudo grant showed the identical
shape: one exact binary path, one exact file argument, password required, about as narrow as a sudo
rule can be written. It was still a complete compromise, because the named binary was a text editor
with a built-in file-open dialog capable of shelling out, and that child process inherits the
editor's own privilege level. Restricting the file argument restricts which file gets edited. It does
nothing about the editor's own feature set.

The generalized lesson: a sudo grant (or any delegated privileged operation) is bounded by what the
named program *can do*, not by what it is *for*. Auditing a sudo rule means auditing the binary's
full capability surface, not just the path arguments a security-conscious admin thought to restrict.
A known-safe-looking counterexample sat in the same file: a grant naming a pure text-dump utility
with no shell-out or redirect capability is genuinely as narrow as it looks. Two lines, identical
syntax, one fatal and one harmless, purely because of what the two binaries are capable of once
running.

## Privilege escalation

Post-foothold enumeration found a family of legacy remote-login services enabled together on
adjacent ports, the kind that authenticate a client by trusting its own claimed identity plus proof
that it bound a low-numbered network port, rather than by any password. A permissive trust file
granted one specific account a shell to anyone claiming to be that account from any host, no
credential required at all.

Getting there took longer than it should have, for a reason worth generalizing past this one box.
The family had multiple daemons sharing one configuration file and a similar wire format, and an
early probe against one of them failed for reasons that had nothing to do with the trust
configuration: a resolver-availability problem meant the server could never complete the identity
check it insisted on running before consulting the trust file. That failure was read as evidence
against the whole family, when it was evidence about exactly one binary. A second daemon in the same
family, sharing the identical trust configuration, had a different implementation that skipped the
problematic check entirely, and it worked immediately once tried. Test every daemon in a shared
protocol family independently. A negative on one binary is not evidence about its siblings, even
when they read the same trust file.

The account reached that way had no password known and a very narrow footprint of its own. The
credential that ultimately mattered was not guessed, brute-forced, or cracked. The host had gone to
real effort to erase conventional forensic traces: shell history symlinked to a null device, and a
scheduled root job that periodically truncated the standard system and authentication logs. Neither
measure touches a detached terminal multiplexer session's scrollback, because that data lives in the
multiplexer server's own memory, never written to disk in the first place and never passed through a
history mechanism at all. A detached session left running since boot, found through ordinary process
enumeration, held the scrollback of an earlier interactive command that piped a password into a
privileged prompt. Reading that scrollback (without ever attaching to the live session) recovered the
credential outright. This is a realistic pattern, not a contrived one: any script or operator that
feeds a password into an unattended privileged prompt over standard input leaves it sitting in
whatever terminal captured that session's output, and a multiplexer's scrollback buffer is exactly
such a capture, unaffected by history-clearing or log-rotation controls aimed at on-disk artifacts.

That credential unlocked the narrowly scoped sudo grant described above, and the editor's own
file-open, execute-a-command feature did the rest.

One more detail ties the whole chain together. The single group membership that made the initial
log-poisoning foothold possible was the same membership that, later, made an independent audit
subsystem's own trail readable from the low-privileged foothold account. A log-reading group granted
to a web-facing service account is simultaneously the thing that turns a display bug into code
execution and a side channel for reading whatever a much more privileged audit process records about
the rest of the system. One group, two unrelated-looking payoffs.

## Portable lessons

- A path-traversal guard and an execution sink are two separate concerns. A correct `realpath()`-
  style guard proves nothing about what happens to the resolved file's contents; test any read
  feature for execution, not just disclosure, before ruling it out. Put a marker with unambiguous
  output into anything the app will read back, and check for that output, rather than inferring the
  sink type from how content is rendered.
- A sudo grant is bounded by what the program can do, not by what it is for. Before trusting a
  path-restricted sudoers entry, audit the named binary's own capability surface (shell-out, file
  write, arbitrary read) independent of the arguments the rule restricts.
- If the process account running a web-facing service is a member of any log-owning or audit-owning
  group, treat the service's own request logs as the highest-value read target for any log-reading
  or log-viewing feature in that application, ahead of generic system logs.
- Credentials survive in stores that conventional log-cleaning cannot reach. A terminal multiplexer's
  scrollback lives in the multiplexer's own memory, not on disk, and is unaffected by history
  redirection or scheduled log truncation aimed at files. Any detached session found during
  enumeration is worth capturing before anything else touches it.
- A single group membership can be both the foothold and the privilege-escalation side channel at
  once. Log-reading or audit-reading group access granted to a low-privileged service account is
  worth treating as two separate findings, one for what it discloses now and one for what a later,
  more privileged process might also write where that account can read it.
- Test each daemon in a shared protocol family independently. Two services can share a configuration
  file and a wire format and still differ in which pre-authentication checks they enforce; a failure
  on one says nothing about its siblings.
- An unauthenticated "reset" endpoint that returns the new secret directly in its response is not a
  password reset, it is an account-takeover primitive with an unauthenticated caller as the only
  input. Genuine credential resets require possession proof delivered out of band before any secret
  changes hands.
