# CipherDrake — Field Notes

Sanitized write-ups from CTF machines (HackTheBox, Hacker101 CTF) and bug-bounty engagements. Every note here generalizes the vulnerability class and the recognition/methodology lessons; none of them name a live program, a real company, or an active/unretired box. See [Sanitization standard](#sanitization-standard) below.

---

## Active Directory, Offense

- [ACL ladder + a credential vault + GenericWrite → Kerberoast → DCSync](ctf/ad-acl-ladder-vault-kerberoast-dcsync-fieldnote-public.md)
- [The AD object-control chain that ends in AD CS ESC9](ctf/ad-acl-chain-to-adcs-esc9-fieldnote-public.md)
- [The credential-laundering chain on an AD box](ctf/credential-laundering-chain-ad-fieldnote-public.md)
- [Patched Is Not Dead: BadSuccessor Scoped to Whatever You Can Write](ctf/badsuccessor-dmsa-genericwrite-fieldnote-public.md)
- [Phantom Published Templates: How a CA's Own Template List Becomes an ESC1 Primitive](ctf/adcs-phantom-published-template-esc1-fieldnote-public.md)
- [When a Privileged Remote Operation Returns Access-Denied, Suspect Your Output Path Before Your Privilege](ctf/access-denied-exfil-path-fieldnote-public.md)

## Detection & DFIR

- [One RC4 Ticket in a Field of AES: Detecting Kerberoasting Across the DC and the Endpoint](ctf/kerberoasting-detection-fieldnote-public.md)
- [Pre-Auth Type Zero: Detecting AS-REP Roasting from the Domain Controller Alone](ctf/asrep-roasting-detection-fieldnote-public.md)
- [One Typo, One Weak Password: Reading an LLMNR Poisoning Attack Out of a Packet Capture](ctf/llmnr-poisoning-netntlmv2-fieldnote-public.md)
- [Detecting NTLM relay by the hostname/IP mismatch](ctf/ntlm-relay-hostname-ip-mismatch-fieldnote-public.md)
- [Detecting NTDS.dit theft via volume shadow copy](ctf/vss-ntds-dump-detection-fieldnote-public.md)
- [Detecting NTDS.dit theft via ntdsutil (the ESENT trail)](ctf/ntdsutil-ntds-dump-detection-fieldnote-public.md)
- [Two Logs, One Intrusion: Correlating auth.log and wtmp to Expose an SSH Brute Force and Its Backdoor Account](ctf/linux-auth-log-wtmp-correlation-fieldnote-public.md)

## Web & API

- [Web Cache Deception via Nginx Proxy Cache + Dynamic Content at Static-Extension URLs](ctf/web-cache-deception-nginx-fieldnote-public.md)
- [The API-that-trusts-the-client chain](ctf/api-trust-boundary-chain-fieldnote-public.md)
- [Boundaries enforced in the wrong place](ctf/boundaries-in-the-wrong-place-fieldnote-public.md)
- [Multipart Parser Differentials and Blind-Exfil Routing on CTF Platforms](ctf/multipart-parser-differential-fieldnote-public.md)
- [Two Readers, One String: An Address-Validator Bypass That Ends in Template Injection](ctf/email-address-parser-differential-fieldnote-public.md)
- [Client-side JWT secrets and layered access-control gaps](ctf/owasp-a01-criticalops-fieldnote-public.md)
- [Client-Side Role Gate + Predictable Object ID: SQLi Bypass Chained to a BOLA/IDOR](ctf/client-side-role-gate-predictable-id-idor-fieldnote-public.md)
- [Two API Authorization Gaps That Chain: Registration Bypass + File Listing IDOR](ctf/registration-bypass-idor-fieldnote-public.md)
- [Unsigned-token deserialization and reflecting output through an existing render path](ctf/pickle-deserialization-template-reflection-fieldnote-public.md)
- [Render features that shell out, configs that store secrets, and privileged scripts that deserialize](ctf/unsafe-deserialization-privileged-helper-fieldnote-public.md)
- [The Gadget Isn't Always a Magic Method: PHP Object Injection via Implicit Interface Calls](ctf/php-pop-chain-iterator-gadget-fieldnote-public.md)
- [Response-returning SSRF as a tunnel to an internal service's RCE](ctf/ssrf-proxy-to-internal-rce-fieldnote-public.md)
- [Management-deploy interface on default creds → RCE as the service account](ctf/tomcat-manager-war-deploy-fieldnote-public.md)
- [Form Parser Encoding, IP Allowlist Bypass via Headless Bot, and the Explicit Escaping Bypass](ctf/pumpkinspice-fieldnote-public.md)
- [Print-Protocol Injection, Path-Traversal, and a Security Feature That Leaks Root](ctf/print-protocol-injection-fd-leak-fieldnote-public.md)
- [Counting `../` Instead of Resolving the Path: Upload-Filename Traversal to RCE](ctf/upload-traversal-execution-bypass-fieldnote-public.md)
- [String-boundary checks fall to equivalents, and diagnosing a no-op PoC by reading the binary](ctf/string-boundary-bypass-and-noop-poc-fieldnote-public.md)
- [When the right exploit's check passes but its trigger silently no-ops](ctf/printer-privesc-capability-mismatch-fieldnote-public.md)
- [Debug interpreter with OS primitives = unauth RCE](ctf/forth-diagnostic-interpreter-rce-fieldnote-public.md)
- [Redirects Don't Need Splitting: Cookie-Path Scoping as the Real CRLF Injection Payload](ctf/cookie-path-scoping-fieldnote-public.md)
- [Two Doors, One Failure: Framework Deserialization RCE and a Debugger Left Open to Root](ctf/nextjs-rsc-deserialization-rce-fieldnote-public.md)
- [Trusted By Location, Not By Identity: Dev-Tooling RCE and the Hidden-Tools Antipattern](ctf/dev-tooling-hidden-admin-tools-fieldnote-public.md)
- [The Gap Between Validate and Execute: A TOCTOU Race Against a Privileged File-Watcher](ctf/toctou-privileged-file-watcher-race-fieldnote-public.md)
- [Three Parameters, One Shell Command, One Unvalidated: Validator Asymmetry as an Injection Primitive](ctf/sibling-parameter-validator-asymmetry-fieldnote-public.md)
- [Client-side crypto is not a trust boundary, and neither is a filename sanitizer](ctf/client-side-crypto-trust-boundary-fieldnote-public.md)
- [The Same Deserialization Bug in Three Components, Across Three Trust Boundaries](ctf/recurring-deserialization-ml-checkpoint-chain-fieldnote-public.md)
- [SSRF Host-Blocklist Parser Differentials, and Why Concealment Isn't Access Control](ctf/ssrf-blocklist-parser-differential-fieldnote-public.md)
- [The Lock Was on the Wrong Door: When Authorization Binds to One HTTP Verb](ctf/per-verb-access-control-gap-fieldnote-public.md)
- [The Hash Is Not the Secret: When a Session Token Is Just a Guessable Value in Disguise](ctf/derived-session-token-fieldnote-public.md)
- [Turning a Store-and-Serve Fetch Endpoint Into an Internal Port Scanner](ctf/ssrf-fetch-oracle-to-internal-api-credential-fieldnote-public.md)
- [Two authorities, one namespace: DNS enumeration is not vhost enumeration](ctf/dns-enumeration-is-not-vhost-enumeration-fieldnote-public.md)
- [A correct guard, aimed at the wrong sink](ctf/correct-guard-wrong-sink-fieldnote-public.md)
- [Trusting the client twice: room id and sender identity on the same channel](ctf/client-trusted-room-and-sender-identifiers-fieldnote-public.md)
- [Validated but unbound: a recovery token checked for existence, never for ownership](ctf/validated-but-unbound-recovery-token-fieldnote-public.md)
- [One Control Everywhere Except One: A Scheduler Tool and a Stale Backup Both Reached Root](ctf/scheduler-rce-and-backup-credential-store-fieldnote-public.md)
- [The Allowlist That Trusted Its Own Answer: Client-Side Prototype Pollution to Session Theft](ctf/client-side-prototype-pollution-script-gadget-fieldnote-public.md)
- [When a Security Check Reads Right and Tests Nothing: Reversed Arguments, Prefix Allowlists, and Logging as an Attacker Primitive](ctf/reversed-guard-and-logging-side-effect-fieldnote-public.md)
- [SQL injection with the errors switched off, blind XXE proven by callback, and a credential chain that ends in a vault guarding root](ctf/suppressed-error-sqli-blind-xxe-and-credential-chain-fieldnote-public.md)
- [Session-store SQL injection to forged identity, an internal-only vhost behind an open port, and a privileged helper that trusts the search path](ctf/session-store-sqli-forged-identity-and-internal-vhost-fieldnote-public.md)
- [A CLI that expands @file arguments, a weak admin hash, and a stored root key that decrypts for any administrator](ctf/file-argument-expansion-read-to-stored-root-key-fieldnote-public.md)

## GraphQL & Object Authorization

- [Hidden Is Not Protected: Relay node(id:) IDOR and the Listing-Filter Illusion](ctf/graphql-node-id-idor-fieldnote-public.md)
- [The Sibling Type That Leaks: GraphQL Private-Field Exposure and the Unenforced Boolean](ctf/graphql-private-field-exposure-fieldnote-public.md)

## Cloud, Containers & Kubernetes

- [App-RCE to host-root via a bind-mounted host home](ctf/container-bindmount-host-escape-fieldnote-public.md)
- [Anonymous kubelet → SA token → create-pods = host root](ctf/k8s-anonymous-kubelet-hostpath-fieldnote-public.md)
- [Cloud-Native SSRF Chain, IAM Proxy Bypass, and Privileged Container Core-Pattern Escape](ctf/imds-chain-to-core-pattern-container-escape-fieldnote-public.md)

## Reversing & Firmware

- [Firmware secrets behind XOR + a hardware-check decoy](ctf/firmware-xor-secret-and-hw-decoy-fieldnote-public.md)

## Mobile

- [Secrets in the Bundle: Why a MAC Key Shipped in an App Is Not Integrity](ctf/h1-thermostat-client-secrets-fieldnote-public.md)

## Bug Bounty Methodology

- [Trust the Hostname, Not the Origin: How a Permissive Subdomain Pattern Becomes Code Execution](bugbounty/self-registerable-subdomain-code-execution-fieldnote-public.md)
- [Anatomy of a Clean No-Find: Manual IDOR Recon Against a Hardened GraphQL API](bugbounty/hardened-graphql-idor-fieldnote-public.md)
- [The Self-Alias Wall: IDOR Testing an API That Never Hands You an Object ID](bugbounty/hardened-selfalias-api-fieldnote-public.md)
- [When the Whole Bank Is Hardened: Recon Methodology, PII-Safe Auth Testing, and Knowing When to Stop](bugbounty/hardened-bank-vdp-recon-methodology-fieldnote-public.md)
- [Reading a Host by Differential: Baselines, Header Oracles, and Knowing When an Oracle Has Died](bugbounty/response-differential-recon-fieldnote-public.md)
- [The Control That Does Nothing Is Not Automatically a Finding](bugbounty/unenforced-declared-control-fieldnote-public.md)
- [Nine Things a Target That Doesn't Break Will Teach You](bugbounty/hardened-multitenant-negative-results-fieldnote-public.md)

---

## Exams

- [CWES: how I prepared, and what the exam asks of you](ctf/cwes-exam-review-public.md)

## Sanitization standard

Every note here is deliberately generalized to the vulnerability class and the recognition method, not the target:

- No program, company, box, or platform name where it would identify a live, unretired, or non-public target.
- No real endpoints, domains, IPs, usernames, tokens, or secrets. Illustrative values are clearly fake.
- No verbatim server error strings or response bodies — paraphrased to the general class.
- CTF machines are only written up once retired; anything from an active box is held until it retires.

The specifics are what bite. The lessons are always shareable.

## A note on how these were built

These are written by me (CipherDrake), working through each target by hand — every request sent, every command run, every flag captured personally. Where I used an AI assistant as a guide during a live engagement, it pointed at fields, named vulnerability classes, and explained methodology; it did not run the exploit or submit the answer. That distinction is tracked rigorously in my private working notes and reflected honestly here: these are my findings, not a transcript.

---

More from CipherDrake: [profile](https://github.com/cipherdrake) · [HackerOne](https://hackerone.com/cipherdrake) · [HackTheBox](https://profile.hackthebox.com/profile/019e371d-977c-7043-92f7-806afdc00fb3)
