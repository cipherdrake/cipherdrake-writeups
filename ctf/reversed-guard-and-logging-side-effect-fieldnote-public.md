---
title: "When a Security Check Reads Right and Tests Nothing: Reversed Arguments, Prefix Allowlists, and Logging as an Attacker Primitive"
author: CipherDrake
date: "2026-09-08"
tags:
 - ctf
 - web
 - path-traversal
 - access-control
 - error-handling
 - cwe-338
 - insecure-randomness
 - toctou
 - code-review
visibility: "public"
---

# When a Security Check Reads Right and Tests Nothing: Reversed Arguments, Prefix Allowlists, and Logging as an Attacker Primitive

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

A recent challenge put me in front of a small, hand-written HTTP server: single file, no framework,
no dependencies. That constraint turned out to be a gift for code review, because it forced every bug
to live in plain request-parsing logic rather than behind a library abstraction. What came out of
reading it is a set of lessons that generalize well past this one artifact: a security check that is
syntactically present and semantically inert, an allowlist broken by two independent small mistakes
stacking together, and a debug logging feature that turned out to be the real attacker primitive, not
the check that everyone assumes to be the target.

## Lesson one: a guard can read correct in English and test nothing

The server had an explicit traversal guard, something functionally equivalent to:

```c
if (strstr("..", path) != NULL) {
    return bad_request();
}
```

Read as English, this looks exactly like what it's trying to be: "reject the request if the path
contains `..`." It compiles cleanly, with no warnings, because both arguments to `strstr` are the
same type (`const char *`), so nothing in the type system distinguishes a correct call from a
backwards one.

But `strstr(haystack, needle)` searches for `needle` *inside* `haystack`. Written this way, the call
searches for the entire request path inside the two-character string `".."`. That condition is only
ever true when the path itself is empty, `.`, or `..`. Any real traversal payload, `../../etc/passwd`
and the like, sails straight through, because the *path* is not a substring of `".."` no matter what
it contains.

**The generalizable failure mode:** any two-argument function whose parameters share a type is a
candidate for exactly this mistake, and a compiler will never flag it. `strstr`, `strcmp`,
`memcpy`-style copy functions, custom `contains()`/`startsWith()` helpers, anything where the
`(needle, haystack)` vs `(haystack, needle)` order is easy to get backwards under time pressure. The
audit technique that catches it is deliberate and mechanical: **evaluate the call against the
function's actual signature, one argument position at a time, rather than reading the line as a
sentence.** Reading it as English is exactly what lets a reversed call slide past review, because
English doesn't have argument order.

## Lesson two: two small mistakes in an allowlist can compound into "accepts almost anything"

The same server gated file access with an extension allowlist. Two independent implementation choices
combined to break it entirely:

1. **The extension was extracted using the first delimiter in the path, not the last.** Something
   like `strchr(path, '.')` instead of `strrchr(path, '.')`. For a path like `a.b.c`, this yields `b`
   as the "extension," not `c`.
2. **The allowlist comparison was a bounded prefix match, not equality.** Something like
   `strncmp(extension, allowed, strlen(allowed))`, bounded by the length of the *allowed* string
   rather than the extension being tested.

Either mistake alone would narrow the allowlist in a predictable, probably-still-safe way. Together,
they compose into something much worse: a path whose *first* dot is followed by text that merely
*starts with* an allowed value passes the check, regardless of everything after it. A path like
`safe.html/../../secret` has a first-dot "extension" of `html/../../secret`, and `html/../../secret`
starts with `html`, check passed, and the traversal sequence rides along inside the very value that
was supposed to gate it.

**The generalizable lesson:** when auditing an allowlist, check two properties independently, not
just whether *an* allowlist exists. First delimiter or last? Exact match or prefix match? A `.js`
allowlist implemented with `startsWith` will pass `.js/../../whatever` and `.js-but-not-really` alike.
Both properties need to be correct for the allowlist to mean what it looks like it means.

## Lesson three: the real attacker primitive was a debug logging feature, not either check

Beating both checks was necessary but not sufficient. The actual read still needed to traverse
*through* something, and traversal requires walking through an existing filesystem directory whose
own name happens to carry an allowed extension. Nothing shipped in the target had such a directory - 
until a completely unrelated debug/stats feature was reviewed.

On every request, the server logged basic request metadata into a directory named, in part, from the
request path's own basename, created *before* either security check ran, and removed only *after*
the client's connection closed. Since removal was gated on the client disconnecting, and the client
fully controls when (or whether) it disconnects, an attacker could:

1. Request a path whose basename ends in an allowed extension (satisfying the allowlist requirement
   for a traversable directory).
2. Hold the connection open rather than closing it, keeping that directory alive indefinitely.
3. Fire the actual traversal payload through that now-permanent, attacker-named directory, in a
   second connection.

**The generalizable lesson:** a logging, telemetry, or debug side effect that constructs a filesystem
object name from user-controlled input is an attacker primitive for *authoring filesystem structure*
 - which is exactly the missing ingredient a traversal bug needs once its own checks are broken.
Security review tends to weight declared sinks (file reads, file writes, command execution) heavily
and side effects (a debug log directory, a cache file, a temp file named after a request parameter)
lightly. That weighting is backwards whenever the side effect creates state an attacker can name and
control the lifetime of.

## Lesson four: cleanup after a blocking, client-controlled call means the client owns the resource's lifetime

The logging directory's removal sat at the tail of the request-handling function, *after* a blocking
call that waits for the client to close the connection. That ordering has a second consequence beyond
enabling the traversal: **an attacker can extend a resource's life arbitrarily just by not closing the
socket**, and **any abrupt termination of the server process (a crash, an out-of-memory kill, a forced
restart) skips the cleanup entirely and orphans the resource permanently**, because the code path that
would remove it never runs.

This generalizes to any resource-cleanup pattern anywhere: a temp file deleted at the end of a
function, a lock released after a blocking operation, a connection returned to a pool once a handler
finishes normally. If the release step is reachable only via the happy path, an attacker who can
prevent the happy path from completing (or an unrelated crash) prevents the release, permanently. The
fix is structural: cleanup belongs in a signal handler, a `finally`/`defer`/`atexit` construct, or
whatever the language's guaranteed-execution mechanism is, not at the bottom of a function that
assumes it will always be reached.

## Lesson five: a constant-seeded PRNG is a published value, not a secret

The debug directory's name also carried a short hex prefix meant to make each request's log directory
unique. It was generated from a seeded pseudo-random number generator, seeded with a fixed constant.
A PRNG seeded with a constant produces the exact same output sequence on every single run, anyone
can compute the entire byte stream offline with the same library and the same seed. This is CWE-338,
"Use of Cryptographically Weak PRNG," and the practical consequence here was that the "random" prefix
was fully predictable, turning a would-be obstacle into a small enumeration problem instead of an
actual unknown.

**The generalizable lesson:** any place a fixed or hardcoded seed shows up feeding a value that is
meant to be unguessable, a session token, a filename, a nonce, a temporary credential, treat the seed
as a published constant, because it effectively is one. Debug-time reproducibility (a fixed seed makes
test runs deterministic, which is genuinely useful during development) is a completely different
requirement from unpredictability, and code that ships the debug-time choice into production conflates
the two.

## Methodology notes: how these were found and chained

**Find the response differential early, and use it as an oracle.** The target had exactly two
distinguishable failure responses: one meaning "the security check rejected this request" and one
meaning "the check passed but the requested resource wasn't found." That distinction, checkable from
outside with nothing more than the HTTP status code, told me *which* check failed on every single
probe from that point forward, turning what would otherwise be blind guessing into a directed search.
Any application with more than one distinguishable failure mode is handing out exactly this kind of
diagnostic, and it's worth finding before doing anything else.

**Prove one primitive with a single variable isolated before trying to chain the whole thing.**
Before working out how to make an attacker-controlled directory exist over the network, I confirmed
locally, with a directory created by hand, that traversing through a directory with an allowed
extension actually worked as a read primitive. That separated "does this technique work at all" from
"can I satisfy its precondition remotely," and made the eventual chain much faster to assemble because
each half had already been independently confirmed.

**A test whose instrument never actually ran is a null result, not a negative.** An early attempt to
observe the debug directory's existence used a client that closed its connection immediately, which
meant the very condition being tested (a held-open connection) never existed during the test. The
directory appeared to never get created; in reality it was created and destroyed within the same
instant, well before the observation check ran. Before concluding a hypothesis is disproven, it's
worth confirming the test actually exercised the condition it was supposed to be exercising.

## Defensive controls

- **Audit two-argument functions by signature, not by reading the call as a sentence**, especially
  anywhere both arguments share a type. Add a unit test that exercises the guard's *actual* behavior
  against a known-bad input (`../` and similar), not just a test that the function exists and returns
  something.
- **On any allowlist, verify two properties independently**: does the extraction take the last
  delimiter, and is the comparison an exact match rather than a prefix match. Prefer a dedicated,
  well-tested path/extension library over a hand-rolled string comparison wherever one is available.
- **Treat logging, telemetry, and debug side effects as sinks during review**, not as noise to skip
  past. Any code that constructs a filesystem path, cache key, or object name from user input is worth
  the same scrutiny as an explicit file-read or file-write call.
- **Move resource cleanup into a guaranteed-execution construct** (a signal handler, `finally`,
  `defer`, `atexit`), not the tail of a function that assumes the happy path will always complete.
- **Never seed a PRNG with a fixed constant anywhere the output needs to be unpredictable.** Draw
  entropy from the operating system's secure random source instead, and reserve fixed seeds for
  explicitly test-only, non-production code paths.

None of these five lessons requires an unusual or exotic bug class to matter. Each is a small,
easy-to-make implementation choice that reads as reasonable in isolation and only becomes dangerous
once it's read against what the function is actually supposed to guarantee.
