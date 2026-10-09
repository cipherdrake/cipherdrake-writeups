---
title: "Two authorities, one namespace: DNS enumeration is not vhost enumeration"
author: CipherDrake
date: "2026-09-20"
category: "field note"
visibility: "public"
tags:
  - dns
  - axfr
  - vhost-enumeration
  - lfi
  - path-traversal
  - privilege-escalation
---

# Two authorities, one namespace: DNS enumeration is not vhost enumeration

> **VISIBILITY: PUBLIC.** Sanitized field note. No target, platform, IP, hostname, credential or flag from the source engagement appears below; only the generalized mechanics do.

## What happened, generalized

I was looking at a Linux host running a nameserver, a mail service and a web server. The web server's default site was an unmodified placeholder template, which is usually a tell that the real application lives somewhere the default vhost isn't. An unauthenticated zone transfer against the nameserver handed over the full DNS namespace, and one of the recovered names was a preproduction-flavored subdomain, something like `preprod-<business-function>`, that no directory or subdomain wordlist would ever have produced on its own.

That subdomain hosted a broken admin application, a payroll admin app as it turned out. Requesting its root returned an HTTP redirect to a login page, but the redirect carried a full page body, several kilobytes of it, rather than the empty or near-empty body a redirect should have. A client that follows redirects (a browser, `curl -L`) throws that body away and only ever sees the login page. Fetching it without following the redirect showed the entire authenticated admin dashboard rendered underneath, complete with live records from the backend. The root cause, confirmed later from source, was a classic one: the session check issued the redirect header but never called the language's equivalent of "stop executing here." The access-control decision was made and then ignored by the code that was supposed to enforce it.

A page-selecting query parameter on that same app turned out to resolve against the filesystem rather than an allowlist of known page names, with an extension automatically appended before the include. That confined direct reads to files ending in that extension, so I couldn't pull raw system files through it, but a file executed by an include-style primitive can still be read as data through the language's own stream-wrapper mechanism (a base64-encoding filter wrapper), which sidesteps execution entirely. That recovered the application's own source, which is worth doing before guessing filenames: the source named its own database connection file and its authentication class, filenames a wordlist would be unlikely to guess correctly, in the same read. The database credential I found there was not remotely usable and was a dead end on its own; a service account's database password does not automatically imply anything about a system account, and it didn't here.

The application's own unauthenticated data API (a separate handler behind the page router) had zero authentication of its own, not even the broken redirect the page router at least attempted. The lesson generalizes past this one app: a front-end page router making a token gesture toward a session check says nothing about whether the API it calls does the same, and the two need to be tested independently.

## The pivot that mattered most

Both DNS zones (forward and reverse) were fully and correctly enumerated, and I treated that as the complete picture of the reachable namespace. It wasn't. A second application existed on a second virtual host that DNS never advertised at all, discoverable only by fuzzing the web server's Host header directly. DNS answers "what names resolve"; a web server's own virtual-host configuration answers "what names this server will serve", and the second doesn't require the first, because the client supplies the hostname directly in the request rather than through a lookup. An internal or preproduction vhost is routinely kept out of DNS deliberately, as a control, and that control does nothing against anyone willing to fuzz the Host header instead of a DNS record.

The second application used the identical parameter name as the first for page selection, but the underlying code was structurally different: no extension was appended, and a traversal filter of some kind existed. It would have been easy to assume the same constraints carried over from the first app, purely because the parameter name matched, and conclude incorrectly that this one was equally confined. It wasn't; the filter here was a single-pass string replacement removing the literal `../` sequence once. That kind of filter can be defeated by nesting the pattern inside itself: a string like `....//` contains `../` starting partway through it, and deleting that occurrence leaves the remaining characters reassembled into exactly `../`. Removing a pattern once from a string that can rebuild the pattern from its own leftovers is not a filter, it's a transformation the attacker controls, and the same logic applies to single-pass stripping of any other pattern, not just path traversal.

That gave an unauthenticated arbitrary file read. Reading the system's account list named the one human account on the box, and reading that account's SSH private key (readable by the web server's own account, and therefore reachable by the same file-read primitive) gave a direct, unencrypted credential straight to a shell. No password guessing, no cracking, no brute force.

## Privilege escalation

Post-foothold enumeration found a narrowly scoped sudo rule: the account could restart one specific service as root, no password required. Alongside it, a custom group existed that had write, but not edit, access to that service's action-configuration directory. The service's binary itself was root-owned and immutable, exactly as it should be, but that's the wrong thing to check: a delegated privileged operation's actual attack surface is its inputs, the config files, environment files, or (as here) event-driven action definitions it reads, not the binary that gets invoked. Directory write without file write still permits deleting and recreating a file under the same name, since ownership of a file governs modifying it in place while ownership of its parent directory governs the file's existence.

The service in question ran literal shell commands in response to lifecycle events, one set for an activation event, another for a deactivation-style event that happened to be firing on a cycle outside my control. My first attempts targeted the more "obvious" hook, tied to the activation event that a restart could force unconditionally, and never landed. What actually worked came from noticing that the environment was continually and automatically reversing that state on its own short cycle, which is exactly what had been undoing every prior attempt. Rather than fighting that reversal, I moved the payload onto the hook tied to the reversal itself, the one already firing reliably and frequently, and it landed a root-owned SUID shell on the very next cycle.

The generalized lesson: when a service both applies and reverses a state on a schedule you don't control, either lifecycle hook is a code-execution sink, and the one firing more often is the more reliable trigger, independent of which hook name intuitively matches the attack you set out to perform.

## Portable lessons

- An unauthenticated DNS zone transfer enumerates a namespace no wordlist can reach. Attempt it against any authoritative-looking nameserver before falling back to brute force; a hostname built from an arbitrary business term will never appear in a generic list.
- DNS and a web server's own virtual-host list are two different authorities, and they do not have to agree. Fuzz the Host header directly even after DNS has already been fully and correctly enumerated; a "complete" answer from one authority is not a complete answer to "what is reachable."
- A redirect carrying a non-trivial response body is pre-auth data disclosure waiting to be noticed, and the client that faithfully follows the redirect is exactly the one that hides the bug. Fetch anything unusual with a client that shows you the raw response first.
- The same parameter name on two different applications can carry opposite constraints. Characterize each application's input handling from scratch; don't inherit a limitation (or an assumed safety) from a sibling app just because the surface looks the same.
- A delegated privileged operation's real attack surface is its inputs, not the binary being invoked. Audit every file a privileged, sudo-delegated command reads, and check who can write to its parent directories, not just the command's own permission bits.
- When a service applies and reverses the same kind of state on an uncontrolled cycle, treat both directions as execution sinks. If one direction resists your attack, ask what the frequent, uncontrolled direction is already doing, and use that instead.
