---
title: "The Allowlist That Trusted Its Own Answer: Client-Side Prototype Pollution to Session Theft"
author: CipherDrake
date: "2026-09-09"
tags:
  - ctf
  - web
  - owasp
  - prototype-pollution
  - dom-xss
  - client-side-vulnerabilities
  - csp
  - session-hijacking
  - fieldnote
visibility: "public"
---

# The Allowlist That Trusted Its Own Answer: Client-Side Prototype Pollution to Session Theft

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

A server-rendered web application validated a URL-carried flash message against an allowlist before rendering it. The check itself was correct, a strict equality comparison against a fixed list of permitted strings. The bug was not in the comparison. It was in where the list being compared against actually came from, and a chain that started there ended in full session theft, delivered without any human victim at all, through an unrelated automated service the application happened to share a host with.

## The shape of it

The login page read a settings object from a mutable global variable before deciding whether to fetch the real settings from the server:

```js
const settings = window.settings.allowedMessages
  ? window.settings
  : await fetchSettingsFromServer();
```

If the global already looked populated, the server was never consulted. That pattern, check a cache-shaped global first and only hit the network if it's empty, is common and usually harmless. It stops being harmless the moment anything on the page can populate that global with attacker-chosen content before the check runs.

The same page happened to read an attacker-supplied JSON blob from a URL query parameter and merge it into an application-defined default object, using a small hand-rolled recursive merge function:

```js
function merge(target, source) {
  for (let key in source) {                 // no hasOwnProperty guard
    if (typeof source[key] === 'object' && source[key] !== null) {
      target[key] = merge(target[key] || {}, source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}
```

`for...in` with no ownership check walks every enumerable key on the source object, including one specific key that turns this from a bug into a vulnerability: `__proto__`.

## Why `JSON.parse` is the specific ingredient that arms this

A JavaScript object literal written directly in source code cannot be used to smuggle a `__proto__` key as data. `{"__proto__": {"x": 1}}` written in source invokes the accessor property `Object.prototype.__proto__` and reassigns the object's actual prototype; it never creates an own, enumerable property named `__proto__`.

`JSON.parse` behaves differently. Parsing that same text from a JSON string produces a plain object with a genuine own, enumerable data property literally named `__proto__`. `for...in` enumerates it like any other key, and a recursive merge with no guard walks straight into it, resolves it to `Object.prototype`, and starts writing onto the actual prototype every object in the page inherits from.

This is the pattern worth carrying forward: prototype pollution through a merge/extend/assign helper is overwhelmingly a `JSON.parse`-input bug, specifically. A merge fed only from object literals defined in the application's own source is not exploitable the same way. When auditing (or building) a deep-merge helper, the question to ask is not "does this function have a guard," it's "what is the origin of anything that reaches this function," and `JSON.parse`d, attacker-controlled input is the signature to search for.

Once `Object.prototype` carries an attacker-chosen key, every plain object in the page inherits it, including the global settings object the login page's allowlist check reads from. The allowlist gate itself never runs against server-verified data again; it runs against whatever the attacker put on the prototype.

## Two gadgets from the same pollution, and why only one paid off

The polluted prototype fed two different pieces of application logic that both did a similar "check the global first" read. One controlled which messages the page's validation gate would accept, effectively bypassing the allowlist. The other controlled a list of script files the page dynamically loaded via `document.createElement('script')` and `appendChild`.

The first gadget looked promising and turned out to be a dead end: the function that actually wrote the bypassed message onto the page used `element.textContent = message`, not `innerHTML` or any HTML-parsing sink. Correct output encoding, sitting downstream of an already-broken trust boundary. Bypassing the gate got attacker text onto the page as inert text and nothing more. Worth stating plainly: the developer got the escaping right here. That did not save the app, because the actual defect was upstream of it.

The second gadget, the dynamic script loader, was the one that mattered: an attacker-controlled `src` value handed to a newly created `<script>` element, appended to the page. That is functionally arbitrary script execution, constrained only by whatever Content Security Policy governed the page.

## The CSP constraint, and the concept that widened the search past it

The application's CSP allowed script execution only from `'self'` (plus `unsafe-inline`), which at first glance looked like it closed the loaded-script gadget: a remote `src` is blocked outright. That constraint held, and forced the search toward a same-origin URL that could somehow serve attacker-controlled, browser-executable content.

Two facts widened what counted as "attacker-controlled, browser-executable content" past the obvious reading. First: browsers only enforce a script's declared MIME type when the response carries `X-Content-Type-Options: nosniff`. Without that header, a response can be served as plain text and still execute as a script if loaded via `<script src>`. Second, and less commonly appreciated: Content Security Policy is checked once, against the URL of the initial request. If that initial request is a redirect, the redirect's destination is never checked against `script-src`. This is deliberate in the CSP specification, to avoid the policy itself acting as an oracle for where a redirect goes, but the practical effect is that a same-origin URL satisfies `'self'` even if it immediately bounces the browser somewhere else entirely.

Both facts point at the same conclusion: a `script-src 'self'` policy is not a guarantee that only application-authored script can load. It is a guarantee only about the URL of the first request. Anything same-origin that either returns attacker-shaped bytes, or redirects off-origin, satisfies it.

## The endpoint that closed the chain, and why crawling would never have found it

The application had an unrelated feature, entirely separate from the settings/merge logic, that generated a shareable URL client-side and displayed it in a copy-to-clipboard box. That URL pointed at a small JSON API taking two parameters: one selecting what kind of data to return, one carrying the data itself. Neither parameter was ever linked from an `href` anywhere in the application; the URL existed only as a runtime JavaScript string. Pure link-scraping never would have surfaced it. Reading the application's own client-side script did.

The endpoint's response shape was fixed and simple: a JSON object with one key, taken directly from the selector parameter, and one string value, taken from the data parameter. The data parameter was properly JSON-string-escaped on the way into the response. The selector parameter was not escaped at all: every character tested, quotes, braces, semicolons, slashes, came back in the response exactly as sent, sitting at the very start of the body, with no authentication required to reach the endpoint and no `nosniff` header on the response.

A default response from an endpoint like this does not parse as JavaScript on its own. `{"key": "value"}` evaluated as a program opens a block, hits a string literal, then a colon, and a JavaScript label must be an Identifier, never a string literal, so it is an immediate syntax error, the same reason JSONP had to be invented as a pattern at all. But controlling the leading bytes of that body changes the question from "is this valid JavaScript" to "can a prefix be constructed that makes the entire body valid JavaScript, including the part that can't be controlled."

The working shape: close the JSON's own opening quote early, write real JavaScript statements, then open a line comment that swallows everything from that point to the end of the response, including the fixed trailing bytes that could never be removed. Verified offline against the target language's own parser before it was ever sent anywhere live.

## Character traps across the decode chain, worth knowing before they cost an afternoon

The full payload had to survive several layers of decoding on the way from a crafted URL to an executed script: a URL-parameter decode, a second explicit decode the application performed on top of it (a double-decode that was itself worth noticing, since any leftover `%` sequence from the first decode gets decoded again before the JSON parser sees it), a `JSON.parse`, assignment into a `script.src` attribute, the browser's own request construction from that attribute, and finally the receiving server's own query-string parsing. Four characters misbehave somewhere in that chain in ways that fail silently rather than with any visible error:

- A literal `+` in a query string decodes to a space on the server side. Naive string concatenation (`"..." + document.cookie`) becomes a syntax error once that `+` survives into the request and gets turned into whitespace.
- `&` terminates a query parameter. Anything after an unescaped `&` inside a payload is silently lost from the parameter carrying it.
- `#` terminates a URL outright; the fragment never reaches the server at all.
- `%` is vulnerable to any double-decoding step in the chain, so pre-encoding around any of the above requires stacking encodings in a way that is fragile and effectively undebuggable once wrong.

The reliable fix is not to encode around these characters but to avoid needing them: a template literal (or any concatenation method other than the `+` operator) builds the same string without introducing a bare `+`, and choosing a payload shape that never needs a literal `&`, `#`, or unencoded `%` sidesteps the rest. The general principle: when a payload has to survive several decoding layers, prefer a formulation that avoids the ambiguous characters entirely over one that tries to encode correctly for every layer. Every layer that needs a deliberate encoding decision is a layer that can be silently wrong, and the failure mode is the same every time, nothing renders, nothing errors visibly, and it looks exactly like a broken exploit chain rather than one bad character choice.

## The delivery mechanism: no human victim required

The final piece was structural rather than technical. The same host that ran the application also ran a small, separately unhardened automation service whose entire purpose was to accept a URL and have a headless browser visit it, part of a routine "report an issue" workflow. Because that service and the application shared a hostname, and cookies are scoped by host rather than by port under RFC 6265, any session the automation held for that host was sent on requests to the application as well.

Combined with a session cookie that carried no `HttpOnly` flag and a Content Security Policy whose `connect-src` directive was left open to any origin (the one channel deliberately left wide on an otherwise reasonably tight policy), the full chain needed no human at all: a crafted URL, handed to the automation service, executed the polluted script-load in the application's own origin under whatever privileged session the automation held, read the session cookie directly from `document.cookie`, and exfiltrated it out via `fetch()`.

## A validation error that answered a question nobody asked it

Delivering the crafted URL to the automation service was not quite as simple as pointing it at the application's public address. The service enforced its own allowlist on submitted URLs, restricted to an internal loopback address, and rejecting anything else with an error message that quoted the enforcement pattern back verbatim. That rejection was, incidentally, a complete disclosure of internal network topology: it stated exactly which internal address the application was reachable at from the automation service's own position, and the pattern's structure (no room for a port to be inserted before the required path separator) pinned down the internal port as well. A fact that would otherwise have needed a wide, noisy guess to land on arrived for free, as a side effect of the service correctly rejecting a request.

The filter itself was well built: properly anchored, correctly escaped, immune to the usual authority-confusion tricks. It didn't need bypassing, because the internal address it enforced was already the correct delivery target. The general lesson survives independent of that detail: a validation failure that echoes its own rule back to the caller, however precisely and however correctly the rule itself is written, is telling an attacker something true about the system's internals that a generic rejection would not.

A second, smaller mechanical point surfaced while building the exfiltration step of the same delivery: a `fetch()` call to a cross-origin collector with no CORS headers on the response still sends the request in full. The browser's same-origin policy blocks the calling script from reading the response, not from issuing the request, so a CORS error appearing in a console is not evidence that an exfiltration attempt failed. The data has already left by the time that rejection fires. Restructuring a payload in response to a CORS error on an exfiltration channel is very often solving a problem that doesn't exist.

## Key lessons

- **An allowlist read from mutable client state is not an allowlist.** The comparison logic can be entirely correct and the control still fails completely if the data it compares against can be set by the same input the check is meant to gate. Audit the provenance of what a client-side check compares against, not just the comparison itself.
- **A `JSON.parse`-fed merge, extend, or assign helper with no ownership guard is the concrete prototype-pollution signature to search for.** An object-literal-fed version of the same function is not exploitable the same way; the vulnerability is specifically about where the data enters, not about object merging in the abstract.
- **`script-src 'self'` is a guarantee about the first request's URL, not about what ultimately executes.** Any same-origin endpoint that either returns attacker-influenced bytes or can redirect elsewhere is in scope for a script-gadget search, because Content Security Policy is not re-checked after a redirect.
- **Absent `X-Content-Type-Options: nosniff`, declared content type does not gate script execution.** A plain-text response is executable as a script the moment something points a `<script src>` at it.
- **Any endpoint that echoes caller-supplied input unescaped into a structural position, not just a value position, is a script-source candidate the moment a script-loading gadget exists anywhere else in the application.** These findings are easy to dismiss individually as low-severity information reflection; read together against a pollution primitive, they complete a full chain.
- **Cookies are scoped by host, not by port.** Any secondary service sharing a hostname with the real application, regardless of what it is or how unrelated it looks, sits inside that application's cookie jar and should be treated as part of the same trust boundary during review.
- **An automated URL-visiting workflow with a privileged session is a victim, not just a convenience feature.** A delivery mechanism that needs no human interaction and no social engineering is strictly worse than one that does; any internal tool that fetches attacker-influenceable URLs under a real session deserves the same scrutiny as a phishing target.
- **A rejection message can leak more than an acceptance would have.** A URL-fetching feature's own allowlist validation error, if it echoes the pattern it enforces, discloses internal addressing as a side effect of doing its job correctly. Read every validation failure for what it reveals about the system, not just for whether the request passed.
- **A cross-origin `fetch()` with no CORS headers on the response still delivers the request.** Same-origin policy blocks reading the response, not sending it. A CORS error in a console is not proof an exfiltration attempt failed; check the receiving end before assuming the payload is broken.

## Remediation, generalized

- Add an explicit ownership guard (`Object.prototype.hasOwnProperty.call(source, key)`), a denylist on `__proto__`/`constructor`/`prototype`, or build merge targets with `Object.create(null)`, on every recursive merge, extend, or assign helper that can be reached, even indirectly, by attacker-controlled `JSON.parse`d input.
- Never source a security-relevant allowlist, configuration value, or feature flag from a mutable global; fetch it from a trusted source on every check, or freeze it immediately after legitimate population with `Object.freeze`.
- Set `X-Content-Type-Options: nosniff` on every response, not selectively. This single header is the control that would have blocked the script-gadget delivery outright, independent of fixing the pollution bug itself.
- Escape or reject characters that could redefine the structural shape of a hand-built JSON or JS response, not just characters landing inside string values. A key position and a value position both need the same discipline.
- Set `HttpOnly` on any session cookie that has no specific, documented reason to be readable from JavaScript.
- Scope `connect-src` in any CSP as tightly as the application's actual integrations require. A wildcard there is a guaranteed exfiltration channel the moment any script executes by any means, including means unrelated to the policy's own script-loading rules.
- Treat any co-hosted automation, bot, or internal tooling that fetches external or user-supplied URLs as holding a privileged session subject to theft, and isolate its cookie scope (a distinct hostname, not just a distinct port) from any application whose session would be worth stealing.
- Return a generic rejection from any URL-fetching feature's validation logic ("URL not permitted") rather than echoing the enforcement rule itself; a correct filter can still leak the internal topology it protects through its own error text.
