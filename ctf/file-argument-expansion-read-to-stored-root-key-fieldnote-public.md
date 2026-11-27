---
title: "Field note: a CLI that expands @file arguments, a weak admin hash, and a stored root key that decrypts for any administrator"
author: CipherDrake
category: fieldnote
date: "2026-11-27"
tags:
  - fieldnote
  - public
  - arbitrary-file-read
  - cli
  - ci-cd
  - cracking
  - credential-store
  - ssh-key
  - container
  - methodology
visibility: "public"
---

# Field note: the argument parser read the file, the console decrypted the key

> **VISIBILITY: PUBLIC.** Sanitized; safe to post anywhere.

One Medium Linux machine. A self-hosted build-automation server on a two-port host, five hops, no memory corruption anywhere. The server handed an anonymous visitor a map, a client and a file read, and then kept a root key for the host it ran on. Each lesson ports.

## 1. Scan noise I did not chase

A fast TCP sweep showed two open ports and nothing filtered. A UDP top-100 at an aggressive timing template reported seventeen open|filtered ports and a retransmission-cap warning, and a script on the web port printed "potentially open proxy". I did not follow either, because the credential path reached root first. Both stay recorded as untested.

- Open|filtered on UDP is an unread instrument until a slower scan or a real probe confirms it. I never ran that confirmation here, so the result is untested either way, not negative.
- A script's "potentially open proxy" on an application port is a hint, not a measurement. Test it by hand before it enters a report as a finding.
- A timing template copied from a baseline is a choice. A thin result may be your own flags.

## 2. Map what anonymous can see, with controls

The application announced its exact version in a response header, in a page attribute and to a fingerprinting tool. That is three sources for one fact. The anonymous dashboard showed no jobs, but three other anonymous pages mattered:

- A credentials page listed one stored credential by ID, name and type (an SSH private key for a user named root). It showed no secret. It still chose the target.
- A people page named one user. The table was empty in a static fetch because the data is loaded by JavaScript after the page renders. Loading the page in a proxy-attached browser showed the data call and one user. A static fetch that shows an empty table is not a negative.
- The command-line client, and the page that documents it, were downloadable by anyone.

Method that kept the reads honest:

- Fetch a path you know is allowed (the root) and a path you know is blocked (the admin console). Record status, size, body shape and header set for each. The blocked one had a small body with a meta refresh to the login page and a fixed phrase. That is the denial fingerprint, and a later 403 only means something against it.
- Keep the allowed control in the loop. In zsh an unquoted array expansion drops empty elements, so the first run of my loop silently skipped the root path. Quote the expansion.
- A grep for hrefs that matches double quotes only will miss single-quoted links. A 302 with a zero-byte body can be a trailing-slash redirect, not a denial. A blob grep with no positive control returns zero for a secret it cannot recognise.
- Request helpers may add a research header by default. Check what your helper sends before the first request to anything you do not own.

## 3. Version, then advisory, with a control that can fail

The local exploit database returned nothing for the product and version, and nothing for the CVE identifier. The product search was a real negative for that term. The identifier search was weak, because the control proved coverage of the product, not matching on identifiers, and the tool matches titles by default. My first control (`searchsploit -c product | wc -l`) could not fail, because an empty result still prints two "no results" lines, so the count is never zero. A control that cannot fail proves nothing.

I read the vendor advisory for the exact version and wrote down which statements the advisory makes and which I was recalling. The advisory states the affected and fixed versions, the mechanism, and that callers without the read permission can read the first few lines of a file while callers with it can read all of it. Three of my recalled points stayed in an assumptions ledger because the advisory is silent on them: that the expansion runs before the permission check, that without the read permission every page redirects to login, and that a training module predates the issue.

## 4. A CLI parser that replaces @path with the file's contents

The command-line parser replaces an argument of the form `@/some/path` with the file's contents. Run on the server, that is a file read as the application's user.

- Reachability first, with no `@` argument: the client jar downloaded, ran on a much newer runtime than the one it was built for, and an anonymous identity query worked. Only then the first `@` read.
- Choose the carrier command by how it echoes its arguments. A command that takes one argument returned two lines, one in the command default and one in a "too many arguments" error. A command that takes a list of names and prints each in a "no such name" error returned the whole file, one line per error, in scrambled order.
- Do not take the permission from the server's word. The advisory says an unauthenticated caller reads at most a few lines. Reads of nineteen, ten and about sixty lines are above that limit, so the anonymous caller had the stronger permission. State it as inferred.
- Read by exact path, each hop from the last. The account file gave the application's home directory, the user index there mapped a user id to a directory, and that directory's config held an iterated salted password hash. Multi-line reads may collapse repeats and lose order, which matters for any file where either is meaningful.
- Binary key files can be read with limits: the parser reads them as strings in the default encoding, so bytes may be lost.

## 5. Cracking with arithmetic

The hash was an adaptive salted scheme at cost factor 10, about 52 guesses per second on a laptop CPU. The full standard wordlist would have run for about 77 hours. I ran a top-10,000 slice first and the password fell at candidate 16.

- Work out candidates divided by speed before you start. An hour is fine; days on a short-lived machine is disqualified by construction.
- A slice first is the cheapest test of the "weak password" hypothesis. The slice found it.
- Store the password with `printf '%s'` and check with `cat -A` so a newline does not turn a good credential into a failed login.

## 6. Administrator on a CI server is code execution

The cracked password logged in as an administrator. The scripting console answered 200 where anonymous got the 403 fingerprint from section 2. The console runs a JVM scripting language inside the controller, so administrator means OS commands as the controller user.

Prove it in order, smallest first:

- A harmless identity print: the OS user, the hostname and the interface addresses.
- A process spawn that prints `id`.
- Container markers: the marker file at the filesystem root, a hostname that is a hex id, and an address in a private bridge range.
- Then the shell: a one-line bash TCP callback started by the console. The callback arrived from the host's own address, which means the container's traffic is NATed out through the host.

## 7. Stabilising the shell: three attempts, three instrument lessons

- My listener helper wraps the listener in a line editor. That fights `stty raw -echo` and produced doubled echo. Use a plain listener when a full upgrade follows. (The cause of the doubled echo is my inference; I did not test it.)
- Read your own terminal size locally before suspending the shell, and set rows and columns from that number, not from a guess.
- A terminal-taking command, `script -qc /bin/bash /dev/null` here, must go alone in the paste. Pasted beside a `command -v` check it never took effect, and the next `stty` printed ioctl errors with no PTY.

## 8. The credential store decrypts for anyone who can run code in the controller

Inside the container the application's home directory held the credential file the anonymous page had pointed at, together with the secret key material. The stored credential was an SSH private key for root, with no passphrase. I did not crack anything. The scripting console asks the credential provider for its decrypted objects inside the controller JVM, and the provider returned the key.

- Anyone who can run scripts in the controller can read every stored credential as plaintext. The master key sits on the same disk, and the process holds it.
- Validate a stolen key locally before using it. `ssh-keygen -y -f <key>` parses it without any login attempt.
- Use `-o IdentitiesOnly=yes` so the agent offers only the key you intend to test.
- The key logged in as root, and the prompt, the banner and the bridge gateway address showed the login landed on the **host**, not in the container. A credential a CI system stores for a host account is the usual way out of its container.
- Putting the key into a file with a shell heredoc writes it to shell history. Move it to a protected directory, list it in the cleanup plan, and scrub history before anything else.

## Defensive mirror

- Patch the build server. The advisory names fixed versions, and its own workaround is to disable CLI access.
- Remove the read permission from the anonymous user so no page, including the credential and user listings, is visible before login. Do not expose the CLI client and its documentation page to the network that does not need it.
- Enforce a length floor and a generated password for any account with administrator rights, and put it behind SSO or MFA. A cost-10 hash does not save a password near the top of a public wordlist.
- Restrict the scripting console to a break-glass administrator and log every use.
- Do not keep a root SSH key in a CI credential store. Use a deploy account with a forced command and a source restriction, or short-lived certificates, and set the SSH daemon to refuse root logins.
- Run the controller as an unprivileged user without host mounts, and filter outbound traffic from it. A one-line TCP callback should have nowhere to go.
- Alert on CLI commands with `@` arguments, on scripting-console requests, on first-time administrator logins and on root SSH logins from new sources.
- Check what your request helpers send by default before the first request to a host you do not own.
