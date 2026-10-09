---
title: "Trusting the client twice: room id and sender identity on the same channel"
author: CipherDrake
date: "2026-09-21"
category: "field note"
visibility: public
tags:
  - broken-object-level-authorization
  - websocket-security
  - client-trusted-identifiers
  - message-forgery
  - session-cookie-hardening
---

# Trusting the client twice: room id and sender identity on the same channel

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

## What happened, generalized

A multi-user application let each account see and message a small set of other accounts through a persistent, authenticated channel: a normal login session, then a long-lived connection layered on top of it for real-time messaging. The connection itself really was authenticated. Anyone without a valid session was refused outright. The problem sat one layer downstream of that: once the channel was open, every individual action on it, which conversation to read, which conversation to join, who a message was from, was decided by a small integer or identifier the client itself supplied in that action's payload, and never checked against who the caller actually was or which conversations they actually belonged to.

The plain HTTP page that rendered a conversation took its conversation id from an ordinary query parameter and fetched that conversation with no participant check at all. Passing a different, still-valid id returned a different conversation, in full, that the caller had never been part of. The failure mode made this unambiguous: a nonexistent id crashed the handler outright rather than returning a clean "not found," which meant there was no authorization branch anywhere in that code path, only a database lookup that happened to also gate access whenever the row existed. Once existence was confirmed, so was disclosure.

The same identifier problem, and a second one alongside it, reappeared on the real-time layer. Asking to join a room the caller did not belong to was accepted and acknowledged exactly as if it had been the caller's own room, a read-only oracle in its own right, since the acknowledgment merely echoed the identifier back rather than asserting anything about membership. Sending a message into that same foreign room was accepted and stored. And sending a message with a different sender identifier than the caller's own, into the caller's own room, was also accepted and stored under that other identity: the rendered result flipped from the caller's own outgoing style to an incoming, someone-else-sent-this style, which is only possible if the server recorded a sender other than the authenticated user. What is proven there is that the stored sender was not the caller. It is not separately proven that the stored value was exactly the identifier claimed; the view available did not print message-level authorship, only conversation-level participant info, so pinning the literal stored value would need either an author-labeled view or watching the write from the other side.

## The pattern that mattered most

One authentication event was being asked to answer four different authorization questions, and it could only actually answer the first one. "Is this a valid session" was checked once, at connection time. "Does this session's owner belong to this conversation," "may this session join this room," "may this session write to this room," and "who actually sent this message" were never checked again after that, on any of the four occasions the app needed the answer. The developer's implicit reasoning was almost certainly that any identifier the legitimate client sends arrived from a link or a variable the server itself had rendered for that user, so it must already be theirs. A link the server renders for you does not stop being a value the client can substitute; the rendering is not the check.

The general shape: any authenticated, persistent, multiplexed channel, a chat feature, a live-collaboration session, a notification stream, anything that carries many logical conversations or rooms over one long-lived connection, needs per-action authorization independent of the connection-level authentication. Treating "the socket is authenticated" as equivalent to "this specific message on this specific room from this specific sender is authorized" is exactly backwards for a multiplexed channel. It is the same broken-object-level-authorization pattern seen on ordinary REST endpoints (an id in a URL with no ownership check), just relocated onto an event payload instead of a query string, and it is easy to miss there precisely because the connection itself passed a real check.

## Portable lessons

- A room, conversation, or resource identifier taken from the client, whether a URL parameter or a field in a real-time event payload, and never checked against a membership or ownership relation, is a broken object-level authorization bug regardless of how the identifier reached the client. The fix is a server-side membership lookup keyed on the authenticated session, not a harder-to-guess identifier.
- An authenticated persistent channel does not carry per-action authorization just because the handshake required a valid session. Test every individual event type independently of the connection: joining, reading, writing, and any identity-bearing field all need their own check.
- A join or subscribe acknowledgment that only echoes the identifier you sent, and never asserts a membership fact, is a free read-only oracle for testing this exact class of bug before ever attempting a write. Run it first; it risks no data.
- Never trust an actor-identity field (a sender id, an author id, a "posted by" field) carried in a client-sent event payload. Derive it server-side from the authenticated session on every write, with no exception for a value that merely looks internally consistent with the rest of the payload.
- A crash on a nonexistent resource, instead of a clean access-denied response, is itself a signal: it usually means there was never an authorization decision in that code path, only an unhandled lookup failure that happens to also gate access whenever the record exists. A three-state response set (own resource / someone else's resource / nonexistent resource) is what makes this pattern unambiguous; run the true control (your own resource) alongside the sweep, not as an afterthought.
- Note precisely what a spoofed-identity test actually proves. Proving the stored value differs from the caller's own identity is not the same as proving it is exactly the value you sent; if the view available does not print per-item authorship, say so rather than rounding up to the stronger claim.
- A real-time protocol that speaks in a friendly high-level API (join a room, emit an event) commonly negotiates its own transport underneath and can silently fall back to a plain request/response transport when its preferred one fails to establish. A traffic tool with a dedicated pane for the preferred transport can sit empty for that reason alone; check the general-purpose request history too before concluding the channel is not being used.
