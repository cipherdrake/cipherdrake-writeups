---
title: "CWES: how I prepared, and what the exam asks of you"
author: CipherDrake
date: 2026-11-29
tags: [htb, cwes, academy, web-penetration-tester, exam, reporting, methodology]
visibility: public
---

# CWES: how I prepared, and what the exam asks of you

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

I hold HTB's Certified Web Exploitation Specialist. This is how I got there, written for someone starting the Web Penetration Tester path. It contains nothing from inside the exam: no application names, no vulnerabilities, no chains, no flags, no screenshots. The exam's own rules of engagement forbid that, and a review that leaks the exam helps nobody pass it honestly.

## The exam, in one paragraph

Seven days, hands-on, against several web applications. You start as an unauthenticated or low-privileged user and work toward administrator on the application and on the server underneath it. Flags carry points, you need 80 of 100, and you submit a commercial-grade report that a human grader reads and reproduces. No multiple choice, nothing to memorize. If your notes cannot rebuild a finding, the finding does not exist.

## The path is the preparation

Eligibility means 100% of the Web Penetration Tester path, including every skills assessment. That gate is the best part of the program, because the skills assessments are where the learning actually happens.

What I would tell myself on day one:

- **A skills assessment is teaching material, not a hardened target.** When you are stuck, the answer is almost always a technique from the module you just finished that you have not yet tested against this app. Walk the module's own section list as a checklist before inventing anything exotic. I lost two days on one assessment to theories about race conditions and storage outside the web root. The intended answer was taught three sections earlier in the same module.
- **Do not reason past an empty or blocked result. Test it.** "That extension is surely filtered" and "that blank response means the parameter is sealed" were both wrong, and both would have been disproved by one request. A blank page is a result you have not read yet.
- **Before you abandon a path, find out whether the path failed or your instrument did.** A hand-written wordlist that returns nothing tells you about the wordlist, not the target. If the answer comes from a known set (colours, countries, status codes, file types), enumerate the real list instead of composing one from memory. A sweep is only evidence once it has a positive control in it.
- **Time-box by arithmetic, not by feel.** A path with no positive signal after a few minutes is probably wrong. A path that is merely long is fine: divide the candidates by the request rate and let the number decide. A brute force that finishes in two minutes is worth running. One that outlives the lab is not a plan.
- **Find where your input lands before choosing a payload.** Most failed injections are context mismatches, not filters. A field whose job is "hold a URL" is the one that tends to fall over, because it lands inside an attribute.
- **Client-side validation hides the server path.** It tells you exactly what the back end has never been tested with. Send that through a proxy.

## Machines after the modules, not alongside them

The path teaches recognition: what a vulnerability class looks like and how to confirm it. The exam also asks you to chain, from a web foothold to the server. Bug bounty work never trains that half, because it correctly stops at proof of impact.

HTB publishes an official CWES Preparation track of machines and web challenges. I started it only after the path was complete. Worked earlier, the machines turn into walkthrough reading. I did the Easy machines and some challenges, then ran one Medium as a **timed rehearsal**: a fixed window, exam-style notes, a report draft at the end. I stopped the rehearsal partway, deliberately, and it still taught me more about pacing and capture than any other single session. Do one before the real thing.

## Notes are the report

The exam score depends on a report someone else must be able to replay on their own machine. That changes how you take notes:

- **One notes file per application**, so the attack surfaces do not bleed together.
- **Write the note before you move on.** Not at the end of the day. A session can drop, a VPN can die, your memory will rewrite the order of events.
- **Capture the raw request and response**, not a description of them, plus every volatile value: cookies, tokens, the exact URL, file paths, byte counts.
- **Open a finding entry the moment something is confirmed**: title, affected component, steps, evidence, impact, remediation. Fill it while the context is fresh. Assembling the report later is then editing, not archaeology.
- **Keep a cleanup list** of everything you put on a target, and clear it before the window closes.

## The report

Write it like a pentest deliverable, not a bug bounty submission. Those are different documents with different readers. Separate the attack narrative (how you got from nothing to administrator) from the findings (each independently fixable problem with its own root cause). Name the root cause, not the symptom. Give remediation that names the setting or the code change, and say how the client confirms the fix. If one weak password let you in three times, that is one finding with three affected systems.

## Scheduling

Seven days sounds like a lot until a work week lands on top of it. Put the window where you control your time, ideally with full days at the weekend. Plan sleep on purpose. The days you think you will "just push through" are where note discipline quietly breaks.

## If you are starting now

Finish the path properly, skills assessments included, and use each one to learn the class rather than to collect the flag. Then do machines. Then do one timed rehearsal. Treat your notes as the deliverable from the first command onward. The exam rewards exactly what the path teaches, applied carefully and written up so someone else can follow it.
