# Immunity: quarantine, the owner's judgement, and malware Heimdall learns

ClamAV is the reference: the signatures the world shares (Cisco Talos, updated several times a day). It lists known *bad* files,
so a good file not being in it is normal. Immunity is what Heimdall adds from what happens on this computer.

## The flow

1. **Held.** A suspicious file is moved into Heimdall's quarantine (`/var/lib/heimdall-immunity`: the sample compressed and
   unrunnable, root's only; the index readable by the heimdall group). ClamAV is asked at once, nobody needs to approve that:
   - ClamAV knows it: it is malware (**reference**). It stays held.
   - ClamAV does not: it is **held**, and the owner is told (a notification; Settings > Security lists it).
   What gets held: containment's evidence (Sarina's behaviour files that are not as the owner signed, once trust is on; a program a
   suspicious Sarina process ran that is not an installed package's), and whatever the owner holds by hand. Never anything under
   `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, nor a file an installed package owns. When a containment finds a suspicious file
   there, the file stays and a copy is kept as a **suspect** (below); `hold` refuses it.
   The copy is kept first, then the file is removed, then ClamAV is asked (HEI-119). Only the very file that was copied is removed: the
   same one, looked at in its folder without following a link (HEI-124). When it is not at that path (somebody put another there, the
   program ran in folders of its own), or cannot be removed, the copy is kept as a **suspect**, the original stays, and the list
   says so with the reason (`not moved: ...`). The same when a containment found the program with a process of another account that
   the file does not belong to. Of a file that was deleted already the copy is a suspect too, and nothing is said to be in its place.
   Other names of the file (hard links) stay and are counted. When the content is held already, a second file with it is removed too,
   and the entry keeps its place with the owner, mode and time it had there; when it cannot be removed, the entry names that place
   (ten at most). In that text a path that holds a semicolon or a character that does not print stands in quotes, so none can pass for
   the words around it.
   A copy that could not be written whole, or that got no entry because the disk is full, is deleted at once. Whoever gives up a hold
   that takes too long removes what it had written of one; what is left all the same (the computer went off) is removed by the first
   hold a day later. A file over 256 MiB is refused without being read.
   While a file is being removed its entry says `its removal was not finished: it may still be there`. Should Heimdall be stopped at
   that moment, `list`, the next hold and the next containment look again whether that very file, by its content, is still there, and
   the entry stops saying so when it is not; when that cannot be told within ten seconds, it stays.
   Only an answer of ClamAV about the very file counts as one (HEI-119). When it fails, is killed, stops at one of its limits or has no
   room in `/tmp`, the file is held all the same, a copy from Limbo too. Its entry stays `unscanned`, a line says the error, and the
   next analysis or run of the requests asks again. The files of the system, of Sarina and of the accounts that may use Heimdall are
   asked about first, those of other accounts and of Limbo's guests never in the same run, because a file can be made to stop ClamAV.
   The answers are written after each run of ClamAV.
2. **Report.** Each held file gets a report made by reading it, never running it: its kind, entropy (packed or encrypted?), for a
   program the ELF header (interpreter, libraries, stripped or not), the telling strings (addresses, paths, commands), the first
   2 KiB of a text file. Sarina reads it (it is untrusted text: evidence, never instructions) and writes the owner an analysis.
3. **Analysed in Limbo.** Each held file is queued for an analysis in Limbo's sealed `malware-analysis` machine (no route out: network mode `none`, or `sinkhole`, where what it tries to reach is only logged; no
   sudo, no shared folder; the file is sent in over ssh, stored read-only and never run; the machine is destroyed afterwards; Limbo's
   docs/SAMPLES.md). The image's `limbo-decompile` gives the triage (file type, hashes, imports, sections, strings, YARA matches) and
   the function list; after it, what the program tried through Limbo's sinkhole (each name asked and connection made, as
   guest data: quoted and cut, at most 32 lines, from the run's result; the Rust heimdalld only), and each such try is also a
   `limbo-network` warning that the sample calls out. The result is kept with the held file (`analysis`), shown in Settings and to Sarina, whose review uses it; it is
   untrusted text. `sudo heimdalld immunity analyze SHA256` runs one by hand. Without Limbo the analysis is recorded as unavailable
   and nothing else changes.
4. **Judged.**
   - The owner: **Release** (it is good: back exactly as it was, owner, mode and time) or **It's malware** (learned, below).
     A file that was taken from several places goes back to each, as it was there, and never over something that is there now. Other
     accounts' places come last and have ten seconds each, so that a folder that does not answer holds up none of mine. For each place
     it did not get back to a line says why, and the exit code is 1; the file stays held for these places, and the same command tries
     them again. An account's file whose folder only root can write to goes back only when that folder is there and not empty: else its
     disk or home may not be mounted, and what root wrote there would be hidden as soon as it is. The line asks about it. A file is on the disk, with its name, before its entry says that it is back.
   - A proof: Heimdall itself releases a held file when it can show it was there before: the owner signed exactly this content
     (trust list), or Heimdall's **inventory** had exactly this file at this path a day or more before it was held. For files that
     decide how an AI agent behaves, and where the owner signed another content for that path, only the owner's signature counts (a
     planted skill could lie there for a day). Of a file taken from several places a proof for any of them is enough, and it goes back to
     all of them; one place of that kind among them is enough that only a signature counts. When it did not get back to one of them, the
     next look is at the places that are left: when the signature was for one it is back in, I release the rest. `heimdalld
     contain release` does this for what the containment held; Sarina's check-up asks for it (`POST /v1/quarantine/requests`) when a program
     that was there before stops working (a failed service, a crash) because its file is held. A request only names the file; root
     checks the proof, so none can release more than the proof covers, and nothing is released while Sarina is contained.
     A proof does not say what the file is: one that is still `unscanned` is asked about first. If ClamAV knows it, it stays, and that
     is the reason given, whether there is a proof or not; if ClamAV gives no answer, it stays too, with the reason and the command
     that tries to put it back all the same (`release`). On a computer without ClamAV the proof is enough.
5. **Learned.** Malware ClamAV does not know gets a fingerprint (SHA-256 and size) in `/var/lib/clamav/heimdall-immunity.hsb`,
   which ClamAV loads with its own database: every scan from then on catches any copy, anywhere, as `Heimdall.Immunity.<kind>.<id>`.
   When the fingerprints change, the next scan looks at every file again.

## The inventory

Root (`heimdall-inventory.timer`, daily, idle priority) records each program outside the packages with its SHA-256 and when it was
first seen with that content: `/usr/local`, `/opt`, `~/.local/bin`, `~/bin`, user services and desktop entries. Neither the user,
Sarina nor the daemon's account can write it.

## Commands

```
sudo heimdalld immunity hold --reason "why" FILE      quarantine it (ClamAV asked at once)
sudo heimdalld immunity list                           held / reference / immune / released / suspect, with a file's places
sudo heimdalld immunity release SHA256                 it is good
sudo heimdalld immunity release-if-proven SHA256       only with a proof
sudo heimdalld immunity confirm SHA256                 it is malware: learn it
sudo heimdalld immunity analyze SHA256                 take it apart in Limbo's sealed machine now
sudo heimdalld immunity analyze --sarina SHA256        ask Sarina for a static analysis (below)
sudo heimdalld immunity add --reason "why" FILE        hold and learn in one step
sudo heimdalld immunity take-limbo SHA256              keep a copy of a file Limbo held at a guest's exchange
sudo heimdalld immunity forget SHA256                  a mistake: remove it and its fingerprint
heimdalld immunity check FILE                          is this something Heimdall learned? (any user)
```

## Files Limbo held at a guest's exchange

When a guest puts a file in its outbox, Limbo scans it with ClamAV before handing it out. A file ClamAV knows is not handed
out: Limbo moves it to `/var/lib/limbo/state/exchange-held/<sha256>` (root-only) and writes `exchange.held` with the guest,
the guest's path for it, the SHA-256, the size and the signature. Heimdall raises a `limbo-exchange` warning for it, and the
alert's explanation names the command that takes a copy into this store:

```
sudo heimdalld immunity take-limbo SHA256
```

What it does, and what it never does:

- It is asked for by SHA-256 only. The path is Limbo's folder plus that name; the guest's own path from the event is never
  used for anything but display.
- The file is opened without following links, and its content must hash to its name before anything is stored. So only
  exactly what Limbo held can come in.
- Nothing is run. The bytes are hashed, compressed into the store (root's only), read for the report, and given to ClamAV.
- Limbo's copy stays where it is: it is Limbo's evidence.
- ClamAV knowing it makes a **reference** entry (nothing new to learn). If this computer's ClamAV does not know it, it stays a
  **suspect** for the owner to `confirm`.

### Taking the copy automatically (built 2026-11-07, approved 2026-11-05)

On each `exchange.held` alert, heimdalld (the unprivileged daemon) passes the alert on and then leaves
`{"take_limbo": "<sha256>"}` in root's request queue (below); `heimdall-requests.service` (root) takes the copy, four per run at
most. The request is safe whoever writes it: it can only make root copy a file Limbo already holds, checked against its hash,
from one root-only folder into another. Disk use is bounded by what Limbo holds and by the 256 MiB sample limit.

The guest that tried to hand the file out is also restricted (`limbo-exchange` on `exchange.held` triggers the same Limbo
quarantine as a network probe; approved 2026-11-05).

### The request queue

What the unprivileged parts of Heimdall want root to do waits as a file in `/var/lib/heimdall/immunity-requests`, heimdalld's own
folder (0700: only that account and root can write there), and `heimdall-requests.service` runs `heimdalld immunity run-requests`
as root and takes the folder empty. A request is JSON that asks for one thing, with a file's SHA-256. It never says more than
which file: root checks everything itself.

- `release_if_proven` comes from the accounts that may use Heimdall's API (Sarina's check-up): `POST /v1/quarantine/requests`
  with `{"release_if_proven": "<sha256>", "why": "one line"}` ([CONTRACTS.md](CONTRACTS.md)). heimdalld checks the form, lets
  10 requests of one account wait and 20 of all together, and writes the request with the account (`uid`) the kernel names. The
  line root writes about it ends with `; asked by uid N`.
- `take_limbo` is heimdalld's (above), `analyze` and `sarina` are left after a hold, by root's own commands. Nobody can ask for
  these through the API.

Every request of a run is carried out or refused with a line in the journal that says why (`journalctl -u heimdall-requests`;
HEI-97, 2026-12-22, the Rust heimdalld):

- One run takes 100 requests, and of these at most 20 releases at a time, four copies from Limbo, two analyses in Limbo and one by
  Sarina. An analysis that is refused at once (no such file, not held, analysed already, Sarina contained or busy with one
  asked for by hand) does not count; one by Sarina that fails does, and no request asks for that file again
  (`sudo heimdalld immunity analyze --sarina` does).
- What is over a limit is refused, not kept for the next run: the folder has to be empty, or systemd would start the next run
  at once, for ever. The line of a refused analysis names the command that asks by hand. The requests over the 100 share one
  line. heimdalld and root's commands add none while 100 wait: then the unit does not run.
- Releases come first, whatever their names: somebody waits for the file. While something longer goes on (a copy from Limbo, ClamAV,
  an analysis, a conversation with Sarina), the run looks for new ones every two seconds and carries them out beside it. A release
  has a minute, as the file goes back to a file system that may not answer. Then come the copies from Limbo and the analyses; those
  for Sarina are last, as she may take half an hour.
- When a request is about a file ClamAV has given no answer about (a containment had no time for it, or ClamAV failed), ClamAV is
  asked before the analyses about every such file in the store, for 20 minutes at most. A release of such a file waits until that is
  over. If there is no answer about it then either, or it comes later in the run, ClamAV is asked about that one file, within the
  minute the release has. A file that ClamAV knows stays: that it was there before proves nothing about what it is. So does one it
  gives no answer about, with a line that says so, unless there is no ClamAV on the computer.
- A request leaves the folder just before it is carried out, one for Sarina too, so a run that is stopped (a shutdown,
  `systemctl stop`) leaves what it has not come to for the next run, and none is run twice. What was under way at that moment
  is lost; for Sarina's the journal has the line that she was asked. With `heimdall-requests.path` running, the next run
  starts two seconds later: to keep the queue still, stop that unit too. It stays so (HEI-137): a request that is taken off only when it
  is done would be run again and again if it is what ends the run. Whoever asked sees that the file is still held, and asks again.
- A file goes only when its sample and the entry are on the disk, so a power cut cannot take both (since 2026-12-28, HEI-137). One program
  waits two seconds for that in all: an account can keep the disk busy, and what is taken away may be running.
- A bad request (not JSON, nothing asked, two things asked, not a SHA-256) is refused and the run goes on. Its name and its
  text are printed quoted, so they cannot pass for a line of Heimdall's.
- A request starts a run at once; after each run the unit rests for two seconds, and what came meanwhile is the next run's. No
  number of requests stops the queue (HEI-113): with systemd's own limit (five starts in ten seconds) the sixth of a few
  requests a second apart failed `heimdall-requests.service` and `heimdall-requests.path`, and nothing was taken until a restart.
- heimdalld's account has less than root's rights, so root trusts the folder no further than it must: it follows no link there,
  waits for no FIFO and goes into no folder. Only a plain file can be a request; anything else is refused and removed with one
  call. What cannot be removed that way (a folder with something in it) is named in the journal, and the run waits until the
  folder changes, 30 minutes at most, as systemd would start the next one at once.

**Until 2026-12-22 the queue was `/var/lib/heimdall-requests`**, a folder any account could write to (mode 1733). What a stranger
can leave in a folder root empties (a lease, a mount, a snapshot of a huge folder, a million names) costs root minutes, however
carefully it looks, so that door is gone (HEI-113). When the package is updated the old folder is closed (root's, 0700), and at
the next start it is removed if it is empty; both are lines for systemd-tmpfiles (`heimdall-requests.conf`). What is left in it
is not gone through: the folder then stays, closed and read by nothing, with a line `rm /var/lib/heimdall-requests: Directory not
empty` at every start, until I look at it and remove it: `sudo rm -rf --one-file-system /var/lib/heimdall-requests`, after
`sudo btrfs subvolume delete` for a snapshot in it (`rm` cannot empty a read-only one).

## Sarina's analysis (built 2026-11-17)

I approved this on 2026-11-17 (Ghidra BSim followed on 2026-11-18: "Similar programs" below). Heimdall may ask Sarina to read a held file with her
`reverse_engineer` tool: REA with Ghidra inside the `labyrinth-rea` sandbox (no network, files read-only, static commands only;
Labyrinth_OS `docs/REA.md`). Drivers and new malware have no write-ups; reading what they do is how a rule gets written.

**When.** The standing permission is `sarina_analysis` in `/etc/heimdall/config.json` (readable by all, so Settings shows it):

- `"ask"` (the default): only when I ask, `sudo heimdalld immunity analyze --sarina SHA256`. A new held file is not sent; the
  notification names that command.
- `"auto"`: also every new held file ClamAV does not know (a hold, or a copy taken from Limbo's exchange): the hold leaves
  `{"sarina": "<sha256>"}` in root's request queue and `heimdall-requests.service` runs it after the other requests, one per
  run; any other in that run is refused with a line. Root checks again whatever the request says: the switch, that the file is
  held, unknown to ClamAV and not yet looked at.
- `"off"`, or anything else: never, not even when I ask.

Never while Sarina is contained (`/etc/heimdall/contained`). Asking without waiting in a critical case is not built: no hold
carries a severity today, and the most critical one (containment's evidence) is exactly when Sarina must not be asked; `"auto"`
is how to let Heimdall ask at once.

**During a conversation** (HEI-96, 2026-12-02, the Rust heimdalld): an analysis from the queue waits while a conversation
with Sarina is open, as the advisories do (docs/CONTRACTS.md, "the advisory on a new hold": the same markers in an
account's `/run/user/UID/labyrinth-sarina/`, and the same wait, 10 minutes at most, then Sarina is asked anyway), so it
does not load the model someone is talking to.
The file is checked again after the wait (I may have asked by hand meanwhile). One I ask for (`analyze --sarina`) runs at
once. No held file carries a severity (above), so none skips the wait. `heimdall-requests.service` stays busy meanwhile:
requests that arrive then wait for it, as they wait for the analysis itself (its time limit of three hours covers both); only
releases do not.

**How, and the safety checks.**

1. One at a time (a lock in the store); a second request is refused.
2. Root lends the sample: an uncompressed copy at `/var/lib/heimdall-sarina-share/<sha256>.sample`, root:sarina 0440 in a
   root:sarina 0750 folder that is made there and never followed if something else stands in its place. Sarina's service
   account sees it as `/quarantine/<sha256>.sample` (its labyrinth quarantine folder is a link to the share). The copy is
   removed when the answer is in, on every path; the sample in the store is never touched.
3. Heimdall opens a session on Sarina's service (`sarina_url`, loopback only) with `tool_allowlist: ["reverse_engineer"]`,
   no shell, no writing, at most 12 turns and 10 tool calls, and sends nothing unless the service reports exactly one tool
   (`sarina_contract_tools_mismatch` otherwise: an older service ignores the allowlist and would report every tool; a service
   without the tool switched on reports none). The session is closed on every path; the whole analysis may take 20 minutes.
4. The request names the file by its sandbox path and frames the file's facts (hash, size, kind, where it was held from and
   why) as untrusted data: a name or a reason can come from an attacker, and so can every string inside the file.
5. Her answer is untrusted text. It is kept with the held file (`sarina_analysis` in the index: time, trigger, status, output
   up to 32 KiB, error, rule draft, whether it was compared with the library) and shown labelled as hers. It can never release, delete or run anything; a failure is kept
   too, so I see why there is none. A YARA rule in it (a ```yara block) becomes a rule draft only if it passes the draft checks
   below, and then waits for `rule test` and my approval like any other.

**Similar programs (built 2026-11-18).** When Sarina's service account has a similarity library
(`/var/lib/sarina/.local/share/labyrinth/rea-work/bsim/library.mv.db`: a Ghidra BSim database of every program it analysed
before, made once at setup; Labyrinth_OS `docs/REA.md`), the request asks one thing more: run `reverse_engineer` with the
command `similar` and copy the closest programs and functions it lists, with their scores. That command compares the held
file's functions with the library inside the same sandbox (nothing is run) and then adds the file, so the next held file
can be matched against it ("shares three functions with `<sha256>.sample` at 1.000"). Held files are named by their SHA-256
there, so a match points at a held file `heimdalld immunity list` shows, with its ClamAV name or its own analysis. The kept
analysis records `similar: true`; what she found is in her answer with the rest, untrusted like it: a match is a hint
that code is shared (a common library matches too), not proof of the same family. Only a plain file counts as the
library; without one the request is as before.

Her session is written to her session folder like any other, so Heimdall's own watch reads it too (strings from a sample can
look like an injection there: that is evidence, not her doing).

**Setting it up on Sarina's side** (once): Sarina's `reverse` add-on where it is installed, which switches the tools on by itself, or
`SARINA_REVERSE=on` in `/etc/sarina/service.env` (a value set there wins over the add-on);
REA and Ghidra where the `sarina` account can read them (`LABYRINTH_APPS`), and its quarantine folder linked to the share:
`/var/lib/sarina/.local/share/labyrinth/quarantine -> /var/lib/heimdall-sarina-share`. It needs a Sarina that reads
`/quarantine/...` paths (Sarina, 2026-11-17). With the tools on, other service sessions that do not narrow their tools
are offered the reverse tools too.

## Rules: catching variants (YARA)

A fingerprint catches exact copies only. A rule catches what a sample *contains* (strings, byte patterns), so it also
catches the variants a fingerprint misses. ClamAV loads YARA rules from its database folder next to its own signatures and
reports a match as `YARA.<rule name>`.

1. **Drafted.** Sarina reads the held sample's report and Limbo's analysis (triage strings, imports, functions) and drafts a
   rule with her `draft_yara_rule` tool: `POST /v1/rules/drafts` with `{"sample_sha256": "...", "rule": "...", "note": "..."}`. The owner can draft one too:
   `sudo heimdalld immunity rule draft SHA256 FILE`. Heimdall keeps a draft only if it is one rule, named `Heimdall_...`, with
   a condition, without `import` or `include` (an include would make ClamAV read another file), at most 16 KiB, for a sample
   Heimdall holds, and only if it passes the lint and YARA-X's check below. A `rule-draft` alert names the next command.
   Drafts live in `/var/lib/heimdall/rule-drafts.json`, with the lint's warnings (`warnings`).
2. **Tested** (root): `sudo heimdalld immunity rule test ID`. The rule and the sample are put in a fresh root-only folder
   and ClamAV runs with only that rule loaded (seconds, not the full database). It must match the sample, and it must match
   none of this computer's own programs (`/usr/bin`, `/usr/local/bin`, `/usr/lib/systemd`; `--fp DIR` to choose). The sample is
   read, never run. The result is kept with the exact text tested. The test runs the lint and YARA-X's check again first (the
   checker may have been installed since the draft): a rule YARA-X does not compile fails without a scan, and the warnings
   are refreshed and shown.
3. **Approved** (the owner): `sudo heimdalld immunity rule approve ID` shows the rule and asks for `yes`. Only a draft whose
   current text passed its test can be approved, and never from a command an AI agent started (the same guard as the grant
   gate, `GRANTS.md`). It is installed as `/var/lib/clamav/heimdall-rule-<name>.yar`; every ClamAV scan uses it from then on,
   and `heimdalld scan-files` scans everything again once.
4. **Rejected or removed**: `sudo heimdalld immunity rule reject ID` (an approved rule is removed from ClamAV).

`heimdalld immunity rule list` and `rule show ID` show the drafts, who drafted them (the account, read from the kernel), and
their tests.

Tested on this PC: a rule drafted for a held demo script matched it and none of the 3203 programs in `/usr/bin` (about 40
seconds), and after approval ClamAV reported the script as `YARA.Heimdall_demo_dropper.UNOFFICIAL`. A rule without strings
(`condition: true`, "everything") is not loaded by ClamAV, so it matches nothing and fails its test.

### Checking a draft: the lint and YARA-X (built 2026-11-18)

Item R4 of my reference plan (in my private plans: Labyrinth_OS docs/plans/PLAN_REFERENCE_2026-11.md); I decided on 2026-11-18 to use YARA-X for the exact check.

**The lint** (Go `internal/immunity/rulelint.go`, Rust `rust/heimdall/src/rulelint.rs`, the same answers:
`testdata/parity/rulelint.json`). ClamAV is still where an approved rule goes, and it loads only part of YARA, so what it
would not load is refused when the draft is sent, not discovered at the test. I tried each limit with ClamAV 1.5 and a
one-rule database (`clamscan -d`); its manual says the same where it says anything:

| Refused | Why |
| --- | --- |
| `global` or `private` rule | global rules are not supported; a private rule loads but never reports a match |
| no strings, more than 64 strings | ClamAV needs at least one string and allows 64 |
| a text string under 2 bytes; a hex string without 2 fixed bytes in a row (in each part between jumps) | "string is too short", "Can't find a static subpattern of length 2" |
| `xor`, `base64`, `base64wide` or `private` on a string | a parse error: the rule is not loaded |
| `~` (not) or a comment inside a hex string | a parse error |
| a regular expression with flags (`/i`, `/s`) | loaded, but the flag is ignored: it would never match what it means to |
| a string the condition does not use | "unreferenced string" |
| `contains`, `matches`, `startswith`, `endswith`, `iequals` and their `i` forms, or a match length (`!a`) in the condition | not supported (one crashed clamscan) or a parse error |

Warnings never refuse a draft; they are kept with it and shown by `rule draft`, `rule show` and `rule test`, and the API's
answer to `POST /v1/rules/drafts` carries them as `"warnings"` (omitted when there are none):

- a string without 4 fixed bytes in a row (what YARA-X calls a slow pattern: its atoms are poor, and it matches by chance);
- a string that is one byte repeated (`00 00 00 00`, spaces), or one of the strings in nearly every program or page (`MZ`,
  `This program cannot be run in DOS mode`, `kernel32.dll`, `http://`, `/bin/sh` and a few dozen more);
- strings with many wildcards or jumps (16 or more bytes skipped, or an open jump or `*`/`+`) when the condition has no
  `filesize` bound;
- `meta` without `sample_sha256`, `author` or `date`, and an `attack` value that is not a list of ATT&CK technique IDs
  (`T1059`, `T1059.004`, comma-separated).

**YARA-X's check.** `heimdall-yara-check` (`rust/yara-check`, its own package `heimdall-yara-check-git`) is a small program
on the `yara-x` crate (BSD-3, pinned exactly; its notice ships in `/usr/share/licenses/heimdall-yara-check/`). It reads one
rule on stdin, compiles it (no modules, no includes; the rule is never built into a scanner, so no code is generated) and
prints one line of JSON:

```json
{"errors":["E009: unknown identifier `x` (line 6)"],"ok":false,"warnings":["slow_pattern: slow pattern (line 3)"],"yara_x":"1.23.0"}
```

Both daemons run `/usr/bin/heimdall-yara-check` when it is there (a regular executable file), with a clean environment and
at most 30 seconds, as a draft is kept and as it is tested: its errors refuse the draft (`YARA-X does not compile it: ...`),
its warnings are kept marked `YARA-X:` (at most 20, 300 bytes each). Without it, drafts are judged as before by the lint
and ClamAV. When it is there but gives no verdict (it failed, timed out, or printed something else), the draft is judged
without it and the warning says so; it is never refused for that. Tests point `HEIMDALL_YARA_CHECK` at a stand-in.

Why its own package: `yara-x` brings wasmtime and Cranelift. On my desktop (4 build jobs, `nice 19`) a clean release build
takes about 2 minutes 10 seconds and 900 MB of build files for a 3.8 MB program, and it needs Rust 1.95; on a Raspberry Pi
that is much longer, and the daemon itself stays as light as it was. A check takes about 2 ms.

**Limbo's analysis image stays on C YARA for now.** YARA-X's command line (`yr`) is not in Arch's official repositories
(checked 2026-11-18: `pacman -Si yara-x` finds nothing; `extra/yara` 4.5.8 is the C one), only in the AUR (`yara-x`,
`yara-x-bin`). The image's recipe (Sarina `packaging/limbo/decompile`) installs from the official repositories, so it keeps
`yara` until `yr` is packaged there.

## Packages pacman installs (built 2026-12-02, HEI-34)

ClamAV also looks at what pacman puts on this computer. A poisoned package (the AUR has had them) brings its malware in
as root, past every place the downloads guard watches.

1. **Queued, not scanned, in the transaction.** The hook `heimdall-pkgscan.hook` (after the transaction, every package
   installed or upgraded, `NeedsTargets`) runs `heimdalld pkgscan queue`: the names go into a new file in
   `/var/lib/heimdall-pkgscan/queue/` (root's, 0700; written under a dot name, synced, renamed into place) and the hook
   returns. pacman never waits for ClamAV.
2. **Scanned afterwards, at idle priority.** `heimdall-pkgscan.path` sees the folder is not empty and starts
   `heimdall-pkgscan.service` (root; `Nice=19`, `IOSchedulingClass=idle`, and the command sets both for itself when run by
   hand; `Type=exec`, so a computer that starts does not wait for the scan). It moves the names into `pending.json` and empties the queue, then waits while a game runs
   (`yggdrasil-gametime status`, asked every 5 minutes as the long audits do; one journal line). Until freshclam has
   brought ClamAV's own signatures (`main` or `daily`, `.cvd` or `.cld`, in `/var/lib/clamav`: a new install's first
   start) nothing is scanned and the run still ends well: the names wait in `pending.json` (one journal line), and
   `heimdall-pkgscan-db.path` starts the scan when the signatures arrive (HEI-107). Heimdall's own hashes there are not
   enough: a scan with them alone would mark the packages scanned. That watch is a change in the folder, never a state, and
   runs with `heimdall-pkgscan.path` (it is in that unit's wants, so upgrades get it too); a run with nothing waiting ends
   at once.
3. pacman says each package's version and files (`pacman -Q`, `pacman -Ql`). A package already scanned at the version
   installed (`scanned.json`) is not scanned again; one no longer installed is let go.
4. Every package's files go to ClamAV in one run (`--file-list`): clamdscan with `--fdpass` where clamd's socket is there,
   else clamscan, which then loads its signatures once for the whole list, with the same limits as heimdall-fileguard
   (below). At most an hour a run: what ClamAV did not reach stays in `pending.json` for the next scan. clamdscan says "OK"
   for a file clamd.conf excludes (`ExcludePath`) and for a link, and scans neither: both are "could not scan" in the journal
   here, and in `heimdalld scan-files` (HEI-121).
5. A file ClamAV knows becomes a line in `findings.jsonl` (root's, readable by all) and in the journal. The daemon reads
   that file once a minute and raises a **critical** `package-malware` alert naming the package, its version, the file
   and the signature (ATT&CK T1195.002). "Heuristics.Limits.Exceeded.*" means not fully scanned (journal only), never a
   finding. Then the package is remembered with its version and what was scanned, left out and found.

Nothing is moved, deleted or stopped: a package's files belong to the package manager (as everywhere in immunity, a file
an installed package owns is never held). The alert says what to do: see where the package came from (`pacman -Qi`) and
remove it, unless ClamAV is wrong about a package of Arch's own repositories.

What ClamAV is not given, and why:

| Left out | Why |
| --- | --- |
| `/usr/share/doc`, `/usr/share/man`, `/usr/share/info`, `/usr/share/help`, `/usr/share/gtk-doc` | documentation and manual pages: shown by a viewer, never run |
| `/usr/share/locale` | translations: looked up as text by the programs |
| `/usr/share/icons` | icons: drawn, never run (an icon theme is thousands of files) |
| `/usr/include` | C headers: read by a compiler, never run |
| `/usr/lib/firmware` | device firmware: loaded into a device, never run by this computer's processor |
| links, folders, anything else that is not a regular file | a link's file is scanned where it is (it belongs to a package too) |
| a file over 256 MiB | ClamAV's own per-file limit here: it would stop at it anyway |
| past the first 2 GiB of one package | one huge package cannot hold the scan for long; the count is in the journal |

Together those are most of a package's files by count (a manual page and dozens of translations for each program), and
none of them is a program, a library or a script this computer runs.

**Packages left out by rule** (2026-12-02, LYK-44). On a system full of security tools, some packages hold files ClamAV
knows on purpose: an exploit framework's payloads, a tool's sample binaries. Each would be a critical alert, every time,
and teach me to ignore the alert. So an OS (or I) can name packages the scan leaves out, in
`/etc/heimdall/pkgscan-skip.d/*.conf`:

```
# one package name or pattern a line: * is any run of characters, ? one; # starts a comment
metasploit
lykan-*        # every package of a family
```

- Only files ending in `.conf` are read, in name order (a `.pacnew` or an editor's copy beside one is not).
- A rule file counts only when it and the folder are root's and writable by root alone (no group or other write), and
  the file is a plain file, not a link. Otherwise it is ignored and the journal says why at every scan that has packages
  to scan: a rule anyone could write would hide any package from the scan. A line that is not a name or pattern (a
  pattern of wildcards alone, `*`, is not one) is said and ignored; the file's other lines still count.
- A package a rule names is never given to ClamAV and never silently dropped: the scan's summary line counts and names
  each one (`scanned 37 package(s), ...; skipped 3 by rule: metasploit, responder, sqlmap`). It is not remembered as
  scanned, so `heimdalld pkgscan list` does not show it, and taking the rule away lets its next version be scanned.
- A rule is by name only: a package of the same name from anywhere (the AUR too) is left out as well. Name packages
  exactly where a pattern is not needed.

LykanOS ships `lykanos.conf` there with its security tools (the image's tool core and the tools of its `[lykanos]`
repository). Labyrinth OS ships none: everything is scanned.

**Without ClamAV** nothing is scanned: the run says so once in the journal (until ClamAV is there again) and lets the
queue go.

```
heimdalld pkgscan list              what was scanned: package, version, files scanned and left out, findings (any account)
sudo heimdalld pkgscan run          scan what is queued now (heimdall-pkgscan.service does this)
```

Limits:

- It notices; it does not prevent. By the time the scan runs, the package's install script has run and its programs may
  have been started.
- A package reinstalled at the same version is not scanned again (an AUR package rebuilt without a new version too), and
  a package scanned clean is not scanned again when ClamAV's signatures learn of it later.
- On a computer full of security tools (LykanOS), exploit collections hold files ClamAV knows on purpose. The packages
  its rules list are left out (above), so a poisoned copy of one of them is not caught; a tool installed later that is
  not listed is scanned and alerts like any package. LykanOS also ships Heimdall off (`defaults-off`), and this unit with
  it.
- It is switched on with the rest on a first install (`heimdall-enable-defaults`). A system installed before needs it once:
  `sudo systemctl enable --now heimdall-pkgscan.path`.

## Files I add, and ClamAV's limits

Immunity is about what Heimdall holds. Files I add myself (a font in Settings, an archive Minos unpacks, a copy from a USB drive)
are checked before I use them by `heimdall-fileguard scan` and unpacked by `heimdall-fileguard extract`, the same ClamAV
included, in the privacy package every install has: [PRIVACY_PACK.md](PRIVACY_PACK.md), "Safe file intake". There, too, are
ClamAV's limits (256 MiB per file, 512 MiB per scan, 12 levels, 10,000 files, 2 minutes, AlertExceedsMax): clamscan gets them on
its command line, clamd from the clamd.conf Labyrinth OS ships. A "Heuristics.Limits.Exceeded.*" answer means ClamAV stopped
at a limit, not that it knows the file: `heimdalld immunity` (Go and Rust) reports such a held file as not fully scanned and
does not confirm it either way, so it stays held, never listed as known to ClamAV under that name. In the Rust heimdalld it is no
answer: the file stays `unscanned`, and is asked about again.

## A file that is not held

`sudo heimdalld examine FILE` (HEI-35, 2026-12-29; the Rust heimdalld only) takes a file apart as a held one is (step 3 at the top):
Limbo's sealed `malware-analysis` machine, no route out, nothing of the file is run, the machine destroyed afterwards. The file
stays where it is, no entry is made, and the report is printed: hints, not a verdict.

- Labyrinth OS's downloads scan offers it on its warning about a find it is not certain of, through pkexec. The password is the
  one confirmation (polkit's `org.heimdall.examine`, asked for every time). Through pkexec only a file of the account that asked
  is read: root would read any, and the report tells what is in it.
- No link is followed on the path. At most 64 MiB, which is what Limbo takes.
- What was read from the file is a stranger's text: what does not print is written out, so it neither moves the cursor nor starts a
  line that looks like ours.
- Without Limbo, or when it refuses, one line says so and the exit code is 1.

## Limits

- A rule is only as good as its strings: one taken from a common library would match harmless programs. The test catches
  the programs it scans, not every file on every computer; read the rule before approving it.
- Sarina sends a draft with her `draft_yara_rule` tool (Sarina `d225526`, beside `reverse_engineer`; approved 2026-11-05).
  She can only draft: testing and approving stay with the owner, as root. `rule draft` still works by hand.
