---
title: "Turning a Store-and-Serve Fetch Endpoint Into an Internal Port Scanner"
author: CipherDrake
category: fieldnote
tags: [ssrf, internal-api, port-scanning-oracle, credential-exposure, git-secrets, argument-injection, sudo-wildcard, methodology]
date: "2026-09-18"
status: published
sanitized: true (no target identity, platform, hostnames, IPs, usernames, or verbatim error strings)
visibility: public
---

# Turning a Store-and-Serve Fetch Endpoint Into an Internal Port Scanner

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

## The setup

A web application offered a "cover image from URL" feature on an upload form: paste a link, the server fetches it, and a small JavaScript handler assigns the server's response text directly into an `<img src>` attribute. The endpoint itself was never linked from any navigation or visible form action. It only existed inside the page's inline script.

Unlinked endpoints reachable only through client-side code are consistently under-tested relative to anything with a nav entry, and this one had a second tell: the client-side handler assigned the server's raw response into a DOM attribute, which meant the server almost certainly answered with something useful rather than staying silent. Both properties turned out to matter.

## Confirming a non-blind, storing fetch

A listener on an attacker-controlled host, pointed at by the URL field, received a request from the target itself, with a generic Python HTTP client's User-Agent string, no custom headers, and no proxy indicators: a stock server-side fetch, not a browser rendering an image tag.

The endpoint's two response shapes formed a clean, two-state oracle:

| response | meaning |
|---|---|
| a hardcoded placeholder image path | the fetch failed (still returns HTTP 200) |
| a generated-identifier path under an uploads directory | the fetch succeeded; the body was stored |

Reading the stored body back confirmed it was byte-for-byte whatever the listener had answered with, no content-type check, no magic-byte check, no size limit visible. That is non-blind SSRF with arbitrary-content readback: not just "can the server reach X," but "what did X actually say."

**A property worth naming on its own:** this kind of endpoint is a write primitive as well as a read primitive. Every probe writes attacker-influenced bytes to disk under a predictable path, with a server-chosen name. On a lab target that is inert; on a live one it is disk consumption, monitoring noise, and content served back to the public from inside the client's own web root. Count the writes a sweep will cause before running it through a storing fetcher, not after. A single overnight enumeration pass through an oracle like this can leave hundreds of files behind, one per probe, regardless of whether the probed target existed.

## The oracle changes shape once it moves from ports to paths

External scanning of the host had shown almost nothing open. That gap, between what an outside scanner sees and what the fetch endpoint can reach, is the actual attack surface once a storing SSRF exists.

Sweeping a candidate list of internal ports against loopback through the oracle worked cleanly: the two response shapes above (placeholder vs. stored identifier) discriminated a listening HTTP service from a refused connection with no ambiguity. One port answered, and it turned out to host a second, entirely internal web application with no authentication in front of it.

The same oracle failed the moment the sweep moved from ports to paths on that internal service. Every path against a live HTTP endpoint produces *some* response, even a 404, so the fetch always "succeeds" and every row reads identically. **When a signal saturates like this, the fix is to move the measurement one layer down**: establish the fixed-size baseline of the internal service's own "not found" response first, then treat only the rows that differ in size from that baseline as candidates. The framework's default error page becomes the negative control instead of the fetch outcome.

## Enumerating a framework-routed internal service

A breadth-first path sweep at the first path level came back entirely at baseline: zero hits across roughly 280 candidate strings, including common API-prefix and versioned-path guesses. The instinctive explanation was structural: a framework-routed backend has no directory concept the way a filesystem-backed server does, so a route two segments deep implies nothing about the segment above it, and a shallow, breadth-first sweep is structurally blind to anything deeper. That principle is true and generalizes well, but in this case it was not why the sweep actually missed. The wordlist used simply never contained the single bare token that turned out to be the live route; it had dozens of variations built on top of that token, but never the token by itself.

**The lesson that replaced the tidier one:** a satisfying structural explanation for a negative result is itself a hypothesis, and it needs to be checked against the actual candidate list before it gets trusted. Diffing a wordlist against whatever gets eventually found by other means takes seconds and would have caught the gap immediately, rather than letting an elegant theory stand in for a wordlist audit.

A second, smaller and more curated wordlist did land the hit: a single bare route that, once requested, returned a JSON document describing several other endpoints underneath it, with human-readable descriptions of what each one did. No authentication was required to read it.

## An API's self-description is a lead, not an inventory

The discovered index documented several endpoints. Fetching every single one, rather than reading only the two that sounded most interesting, mattered: half of what the index claimed to expose turned out to 404 when actually requested. The documentation had drifted from the implementation, and nobody had noticed, because nobody reads an internal API's own index except the person who wrote it. **An index that claims a route exists is a claim, not ground truth; conversely, an index that omits a route is not evidence that route is absent.**

Of the endpoints that did resolve, one returned machine-generated data (a short list of promotional codes), and it was inert. Another returned prose: a stored template of an onboarding welcome message, the kind of internal-facing communication that assumes its reader is already trusted. That one held a live, plaintext credential.

**The read-ordering heuristic that predicted this, applied after fetching everything, not instead of it:** when a self-describing API mixes machine-generated records with anything resembling prose written by one human for another (a welcome message, a how-to guide, a changelog with commentary), read the prose first. Data generated by a program rarely contains a secret typed in casually; text written by a person, for another person, inside a system nobody expected an outsider to reach, routinely does.

## Concealment inside a version control history

Credential reuse against a separate authentication surface succeeded with the recovered value, landing a foothold on the underlying system. That account's home directory held a version-control repository whose working tree had been deleted, leaving only the repository's internal object database behind.

**That is not an empty repository.** A version-control system built as a content-addressed object store keeps every committed version of every file as long as any reference still points at the history containing it, entirely independent of whether the corresponding file exists in the working directory or even in the most recent commit. Reading the commit log rather than restoring the working tree preserved that distinction, extracting the same content without writing anything back to a target's filesystem, the difference between an observation and an alteration when the target is live.

The commit history was short and linear. Its reflog matched the visible log exactly, one reflog entry per commit and nothing extra, closing off the possibility of amended-away or reset commits hiding outside the visible branch; worth the one command it costs to check explicitly rather than assume.

**The most valuable recognition: commit messages function as a triage index, not just a label.** One commit's message plainly described swapping a "production" value for a "development" one. A developer will describe the class of change they made honestly, even when the change itself is the mistake, because the message is written for a colleague reviewing history later, not for an auditor. That single message, read before any diff, correctly predicted that its diff would contain the actual production-grade secret the swap had replaced, and it did: the removed line was the real credential, still fully readable in the history that recorded its own removal. A trailing code comment in the replacement value acknowledged it was meant to be temporary; it never was replaced.

Commit metadata leaked independently of the file contents too: an author identity, an internal email address, and an internal domain name, none of which required looking at a single line of code. On a live target that is an OSINT input on its own, separate from anything the diff contains.

## The final privilege boundary: a wildcard handed to a wrapper library

The recovered production-tier credential authenticated against a second system account, which held a narrowly-scoped elevated-privilege rule for a single script: a wrapper around a popular version-control client library, invoked with one fixed interpreter, one fixed script path, and one trailing wildcard covering every argument that followed.

**A trailing wildcard on a privileged command grants the entire attack surface in one character.** The fixed interpreter and fixed script path close off the two most obvious substitution attacks, but the question a wildcard-terminated rule actually poses is never "is this program safe to run with elevated privilege," it is "is this program safe to run with elevated privilege and an argument I choose." The script's own permissions were checked before anything else, confirming the cheap path (editing the script directly) was closed, and that the real surface was the argument.

Reading the script's source showed a single command-line argument flowing, unvalidated, into a version-control client library's clone function. That library, in the version deployed, was affected by a known argument/transport-injection class: rather than executing the underlying VCS binary through a safely-separated argument list, it constructs a command line from caller-supplied input with no scheme validation and no explicit separator between arguments and positional data. A version-control system's remote-transport abstraction can itself be made to run an arbitrary command when a URL uses a "external command" style transport scheme, a capability the tool disables by default specifically because it is dangerous. The script in question explicitly re-enabled that disabled transport as part of its own configuration, on purpose, apparently to support some legitimate internal workflow, removing the one safeguard standing between "clone this repository" and "run this command."

**This is the general shape worth carrying forward, independent of the specific library:** whenever a wrapper library builds a shell command line out of caller-supplied input, whether it is a VCS client, an archive tool, a file-sync tool, or an HTTP client wrapping curl, the vulnerability class to check for is argument or transport injection, not whatever higher-level operation the wrapper's API claims to abstract away. Check the library's own changelog and advisory history for a "does not validate before invoking the underlying binary" class of fix before trusting it with any caller-controlled input, especially behind an elevated-privilege boundary.

## Constructing the payload from first principles

Two payloads were built directly from the transport's own documentation rather than from a public proof of concept, because the exact argument-escaping rules (which characters need protecting from the shell versus which need protecting from the transport's own parser) are transport-specific and worth understanding rather than copying. The transport's argument-splitting rule treats a literal escaped-space sequence as a single-space character inside one logical argument, which let a multi-word shell command be passed as one clean value without the outer shell or the sudo wrapper ever seeing an unescaped space to break on. Single quotes avoided a completely unrelated shell hazard, history expansion on an unescaped exclamation point, that had bitten a separate part of the same working session and was fresh enough to guard against here too.

The first payload redirected a file read to a file descriptor the calling process would surface even on failure, since the underlying transport was expected to reject whatever came back as "not a valid response," and it needed a path to the target's contents that survived that expected failure rather than depending on it succeeding cleanly. It worked on the first attempt.

One mechanical detail worth keeping for anyone building on top of a similar wrapper: the wrapping library in question captures the underlying process's error output and re-raises it inside its own exception object, rather than streaming it live to a terminal. A payload's output can end up sitting inside a caught exception's message text instead of appearing directly on screen, which matters if the payload is expected to behave interactively; it will not, because the wrapper owns both ends of that subprocess's standard streams.

The second payload built a persistent, privileged artifact instead of a one-time read: copying a shell binary to a new path and adjusting its permission bits so that running it directly (with the flag that keeps a shell's effective privilege level from being dropped automatically at startup) produced a durable elevated session rather than a single command's output. This mattered for the exercise's own standard: a file read demonstrates the vulnerability, but a held elevated shell demonstrates impact, and impact is what an assessment is actually judged on.

Before firing either payload, the destination path the wrapper's clone operation would write to was checked for a leftover from any earlier attempt; a first framing treated a leftover directory as close to a single unrecoverable attempt, since the account executing the script could not remove anything the process had created as a higher-privileged user. That framing turned out to be overstated: the underlying VCS client cleans up the destination directory it created whenever a clone genuinely fails, so a failed attempt ordinarily leaves nothing behind to block a retry. The caution was still reasonable, since the one path where cleanup does not happen really would be unrecoverable without already having the privilege being sought, but the probability of hitting that path had been stated more grimly than the evidence supported.

## Portable takeaways

- **A hidden fetch-and-store endpoint doubles as an internal port scanner and a file-write primitive at the same time.** Confirm the fetch is genuinely server-side first (a listener you control, checked for the request's true source), then build a two-state oracle from whatever the endpoint's own success/failure responses look like, before assuming a wordlist is needed at all.
- **When an enumeration signal saturates (everything reads as "hit"), move the discriminator one layer down.** A port-level oracle discriminates on connection outcome; once you are past the port and enumerating paths on a live HTTP service, the discriminator has to become response size or content relative to that service's own fixed "not found" baseline.
- **Framework-routed backends have no directory concept**; a shallow, breadth-first path sweep cannot discover a deep route and a clean shallow result proves nothing about what lies underneath. Prefer a route index the application already hands you, an error page, a self-describing API, a client bundle, over guessing.
- **When a sweep misses something later found another way, check the wordlist against the actual hit before trusting a structural theory about why it missed.** A believable explanation for a negative result is a hypothesis, not a conclusion, until it is checked against the input that produced the result.
- **An API's self-description is a lead source, not an inventory.** Fetch every documented endpoint regardless of which sounds most interesting; verify each one actually resolves before trusting what it claims to do, and remember that an omission from the index is not evidence of absence either.
- **Rank a mixed data/prose response set by "written by a human, for a human" before reading it.** Machine-generated records are usually inert; onboarding text, changelogs, and how-to guides are where a person types something they should not have.
- **A version-control directory with no working tree still holds every committed version of every file.** Read it from the object database (log, show, the object-inspection primitives) rather than restoring the working tree, which is the difference between an observation and a filesystem change on a live target.
- **Commit messages are a triage index.** A developer describes the class of change they made honestly even when the change is the mistake; grep history for words describing credential churn (downgrade, rotate, remove, temp, prod, revert) before reading diffs in chronological order.
- **A trailing wildcard on a privileged command's allowed arguments grants the whole attack surface.** The relevant question is never whether the program is safe, it is whether the program is safe with an argument the caller chooses.
- **Any wrapper library that builds a shell command line from caller-supplied input is a candidate for argument or transport injection**, independent of what higher-level operation its API claims to perform. Check the library's own security history for a "does not validate before shelling out" fix class before trusting it behind a privilege boundary.
- **Read the target's own documentation for the primitive you are about to abuse (transport syntax, escaping rules) rather than relying on memory or a copied proof of concept.** Building the exact payload yourself, from the documentation, surfaces the escaping and quoting rules that make the difference between a payload that parses correctly and one that silently truncates.

## The fix

Treat any URL-fetch feature as a network boundary, not a content feature: resolve and validate the destination against an address allowlist before connecting, never store the fetched body without a content-type and magic-byte check, and rate-limit or authenticate the endpoint regardless of whether it appears in any navigation. Require real authentication on internal services independent of network placement; loopback or internal-only binding is not equivalent to an authorization check once anything on the host can be coerced into proxying a request. Run a real secrets-scanning pass across version-control history as a pre-merge gate, not a post-incident review step, and treat any onboarding or welcome-message template as a class of document worth scanning for secrets on its own. Scope any privileged command's allowed arguments exactly; never terminate an elevated-privilege rule with a wildcard, and validate untrusted input inside a script before it reaches any library that will shell out on the caller's behalf. Keep wrapper libraries patched past the version that added URL or argument validation, and never explicitly re-enable a transport or scheme the underlying tool disables by default.
