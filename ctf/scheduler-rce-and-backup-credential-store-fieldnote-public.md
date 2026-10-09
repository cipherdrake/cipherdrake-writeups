---
title: "One Control Everywhere Except One: A Scheduler Tool and a Stale Backup Both Reached Root"
author: CipherDrake
category: "ctf"
difficulty: "medium"
date: "2026-09-24"
status: "complete"
tags:
  - ctf
  - linux
  - web-to-root
  - stored-xss
  - command-injection
  - credential-hygiene
  - privileged-tooling
visibility: "public"
---

# One Control Everywhere Except One

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

A recent Linux target ran end to end on a single recurring pattern: a security control implemented correctly across a whole family of near-identical code paths, and missing from exactly one member of that family. It showed up at three separate layers of the same box, and two of those layers are worth generalizing past the box itself, because both map to real operational mistakes rather than CTF-only puzzles.

## The pattern

An input-sanitization library was applied to six fields rendered into a privileged admin view. Five were wrapped correctly. One was not, and that one field was reachable from a low-privilege, self-registered account. The result was stored XSS that fired inside an automated reviewer, a headless browser running admin-review jobs on the host itself, with no `HttpOnly` flag on the session cookie to stop the payload reading it. A stolen admin session then reached a file-download route with an unsanitized path parameter, which is a plain path-traversal arbitrary file read. That read pulled the full application source, and the source named the one image-processing code path, out of five sibling paths, that built a shell command by raw string interpolation instead of passing an argument list. Four siblings were safe. One was not. That one gave command execution.

None of these individually is exotic. What made the box worth documenting is that a security review sampling two or three members of any of these families, "the sanitizer is applied, the subprocess calls use argument lists," would have concluded the family was safe, because it usually was. The lesson that ports to a different target: when a control exists across N similar things, test every one of the N before trusting the pattern. The outlier is where the actual finding lives, and it rarely shows up unless every sibling gets checked individually rather than the family as a whole.

## Lesson one: a world-readable encrypted backup is a credential store

Deep in the machine's local filesystem sat a large, world-readable, root-owned encrypted archive, an old build backup, encrypted with a password-based scheme. It was tempting to treat it as inert: it was ciphertext, permissions aside, and nothing pointed at a live process regenerating it. But "encrypted" is not "access-controlled," and a world-readable ciphertext blob is still worth pulling and attacking offline. Cracking the archive's password (an ordinary wordlist pass, no exotic technique) opened a data snapshot from an earlier point in the application's life, and that snapshot named accounts and password hashes that the live, currently-running instance of the application no longer exposed. Cracking one of those recovered hashes and reusing it as an *operating-system* login password (not just an app login) reached a real user shell.

The operational analog is exact: a backup file is a point-in-time copy of everything the live system currently protects, plus everything it used to protect and has since rotated, deleted, or forgotten about. Restricting backup file permissions to the owning service account, independent of whatever encryption is layered on top, is not optional hardening, it is the actual access control. Encryption without permission scoping just adds a step to an attack that permission scoping would have stopped outright. And any organization that assumes a backup's contents "don't matter anymore" because the live system has moved on is wrong exactly as often as this box was: the backup is frequently the only place old, still-valid credential material survives.

## Lesson two: a NOPASSWD entry on your own scheduler tool is root

The final hop used a `sudo` entry that let an unprivileged user run one specific, custom, in-house tool as root without a password, a common and reasonable-looking pattern for internal ops tooling ("let this one trusted binary do its one job as root, nothing else"). The tool happened to be a backup/scheduling utility, and one of its subcommands wrote scheduled jobs, taking a raw command string as an argument and never validating it, a fact its own help text disclosed outright. Since `sudo` ran the tool as root, any job it wrote ran as root. Writing a scheduled job that flipped a privilege bit on a shell binary, then waiting for the schedule to fire, was root.

The operational analog here is just as direct: a `NOPASSWD` sudo entry does not grant "this program's intended function" as root, it grants "everything this program's code path can be made to do" as root. If that code path includes writing arbitrary shell commands into a scheduler, writing arbitrary config, or executing anything derived from an argument the caller controls, that entry is equivalent to unrestricted root, whatever the tool's stated purpose. Homegrown automation is exactly where this gets missed, because the tool was written by the same team that trusts it, and "we control the source" quietly substitutes for "we validated the input."

## The throughline

Every stage of this box rewarded the same discipline: don't generalize a result from one member of a family to the whole family, test each one. And every escalation used the same underlying mistake in a different form, a control (sanitization, safe subprocess invocation, restrictive file permissions, scoped sudo) applied consistently almost everywhere and missing in exactly one place. That is a harder failure mode to catch in review than a single obviously-missing control, because most of the evidence you'd sample says the system is fine. The fix on the defensive side is the same shape as the offensive lesson: enumerate the full family (every sibling route, every sibling code branch, every backup and every sudoers entry) and check each member individually, rather than trusting that a control you found once is a control you'll find everywhere.
