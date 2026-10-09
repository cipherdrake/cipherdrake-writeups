---
title: "Validated but unbound: a recovery token checked for existence, never for ownership"
author: CipherDrake
date: 2026-09-22
tags: [web, broken-auth, account-recovery, command-injection, template-engine, stored-xss, methodology]
visibility: public
---

# Validated but unbound: a recovery token checked for existence, never for ownership

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

A small web app chained a handful of ordinary-looking decisions into full compromise. None of the individual pieces are exotic. The value is in the pattern, which shows up constantly in real applications: a check that looks like it enforces the right thing, but actually enforces something adjacent to it.

## The scenario, generalized

The app had a public registration endpoint gated only by a uniqueness constraint on the email field, an internal mail-capture inbox for testing outbound mail, a password-reset flow, and an authenticated feature that rendered a user-supplied note field through a markdown-style renderer.

A separate, public-facing "mail viewer" app authenticated to the internal inbox on the caller's behalf and displayed messages, but only messages whose envelope recipient matched one hardcoded address exactly, such as `notifications@example.internal`. Because registration was open, anyone could create an account at that exact address and make themselves the recipient the viewer would show.

The password-reset endpoint accepted a token, a target email address, and a new password. It checked that the token existed and had not expired. It never checked that the token had actually been issued for the account named in the email field. Request a token for an account you control, then submit that valid, unexpired token alongside a different account's email address, and the other account's password gets overwritten.

Reset tokens were also never invalidated when a new one was issued, so every previously issued token for a user stayed live until its own natural expiry rather than until superseded. That widens the attack window: a captured older token is just as good as the newest one.

Once authenticated as an elevated account, a note field that fed a markdown-style renderer accepted an image-syntax URL and interpolated that URL directly into a shell command executed through a shell-invoking exec call, with the child process's output returned, base64-encoded, embedded back inside the rendered response. The renderer's own URL-capture pattern was a non-greedy regex terminating at the first closing parenthesis, so any working payload had to avoid that character inside the injected command. The stored, rendered note was retrievable through a listing view that filtered records by a recipient or owner field the same authenticated caller had set at write time, so pointing that field back at the caller's own account turned the stored payload into a message the caller could read through their own authorized view.

Separately, the template that rendered the note explicitly marked that one variable "safe" for output, silently overriding the template engine's own default auto-escaping, and the renderer itself was configured to allow raw HTML through. The same field was therefore also a stored cross-site-scripting vector, independent of the code-execution path.

## The portable recognition

Checking that a credential is genuine is not the same as checking that it authorizes this operation on this object. A recovery token can be real, unexpired, and issued through the legitimate flow, and still not authorize the specific state change a request attaches it to, if the code never compares the token's own subject against the request's stated target. Any endpoint that accepts a token plus a separately supplied identifier for what the token acts on needs an explicit equality check between the two. "The token exists and has not expired" answers "is this genuine," not "does this authorize this."

## Six lessons worth carrying to the next app

**1. A validated-but-unbound token is a distinct bug class from an invalid token.** Test recovery, invite, and magic-link flows by holding a legitimately issued, valid token for account A and pointing the state change it triggers at account B via whatever separate identifier the request accepts. If the server does not reject the mismatch, the binding check is missing even though the token itself is entirely real.

**2. Invalidate outstanding tokens on reissue, not just on use.** A token store that only clears the token that was consumed, and leaves every earlier issuance for the same subject live until natural expiry, means a captured older token remains a fully working credential. Reissuing should supersede, not append.

**3. A recipient or membership filter is only as good as the field it actually checks.** A filter applied to a raw protocol-level field (the envelope recipient, not the visible header a user would see) is easy to satisfy if the attacker controls how records get created in the first place, such as through open registration. Ask what value is actually being compared, not what value the UI implies is being compared.

**4. Template auto-escaping is a default, not a guarantee.** A template engine configured to auto-escape by default tells you nothing about what any individual template actually renders. A single per-variable "mark this output safe" filter silently overrides the default for that one line. Before concluding an application escapes its output, grep the templates themselves for the opt-out syntax, not just the engine's global configuration.

**5. String-interpolating user input into a shell-invoking exec call is command injection, full stop.** The moment any part of an interpolated string is attacker-controlled and the call goes through a shell (as opposed to an argument-array form that never invokes one), every shell metacharacter is live. Reaching for a shell for convenience, to fetch a URL or run a one-liner, is a common and easy route to full code execution. Prefer the argument-array exec form, which does not invoke a shell at all.

**6. A stored injection needs an output channel; look for the field that controls who sees it.** When a stored payload's command output or script comes back embedded in a rendered response, the interesting question is which account's authenticated view will actually render that stored record. A writer-controlled recipient or ownership field turns a stored payload into a self-addressed envelope: set the field to route the record back to your own session, and the stored injection becomes immediately readable without needing a second victim at all.

## The instrument-integrity lesson

Separately from the application bugs, the most consequential mistake of the exercise was not in the target at all, it was in the testing setup. A locally configured proxy environment variable pointed every outbound test request at a fixed local port. The application under test happened to occupy that exact same port for one of its own internal components. The proxy setting did not error; it silently handed every test request to that unrelated component instead, regardless of which host or port the request was actually addressed to.

Two test probes that should have produced different results (one addressed to the target's main application, one addressed to its secondary component) came back byte-identical. That uniformity was the signal that something was wrong with the instrument, not evidence that the two endpoints happened to render the same content. A follow-up check of an internal request counter confirmed it: the count tracked total probes issued, not probes actually reaching the intended port, meaning every request in the session, regardless of intended destination, was landing on the same misconfigured endpoint.

Left unnoticed, this would have been catastrophic to the exercise in a specific and deceptive way. A working exploit against the main application would have looked like a payload that did nothing, because the payload was correct and the request was simply never reaching the process it was meant to reach. The natural response to a silent payload is to keep rewriting the payload, the encoding, or the underlying analysis, all while the actual exploit is fine.

**Generalize this to any test setup, not just proxies:** before trusting a result from any probing instrument (a proxy, a scanner, a wrapper script, anything that sits between you and the thing you are testing), validate the instrument itself against a control where you already know the two answers should differ. If a control that is supposed to disagree comes back uniform, that is evidence about your tooling before it is evidence about your target.
