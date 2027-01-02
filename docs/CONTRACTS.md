# Contracts with other repositories

What other projects of the Artifex Ecosystem rely on from Heimdall, and what Heimdall relies on from them. One section per
contract: what it is, who uses it, where it lives in the code. Changing any of them is a contract change: the commit message
says `CONTRACT:`, this file changes in the same commit, and the other repository is told (its maintainers' handoff notes).
Adding an optional field or key is backwards compatible; renaming or removing one, or changing a shape, exit code or first
line, is not.

The daemon in charge is the Rust `heimdalld` (`rust/heimdall`, since 2026-11-19); the Go sources (`cmd/`, `internal/`)
remain the reference the parity fixtures are written from, and their package names appear below where a contract was first
written against them.

## Ports

`8930`: Heimdall's API, loopback only. `8931`: the mesh, off by default, on one non-loopback address I choose. Both are in
Sarina's `docs/ECOSYSTEM.md` port registry.

## The API and who may call it

- **What:** HTTP on `127.0.0.1:8930`. Every endpoint but `/healthz` answers only root, heimdalld's account, `api_users`
  (default `sarina`) and members of `api_groups` (default `wheel`), identified by the kernel from the socket at
  the other end; clients send nothing extra. A client running as another account needs adding to `api_users`.
- **Keep the connection open until the answer is there** (since 2026-12-23, HEI-122, the Rust heimdalld): a request whose
  sender has closed its socket is nobody's and refused (`403`). Ending only the sending side is fine.
- **Limits** (since 2026-12-23, HEI-123, the Rust heimdalld): connections are answered beside each other, 12 of one account
  (`429` for the next) and 48 in all (`503`), each at once and with a line of text; ask again in a moment. A whole request
  has 10 seconds to arrive, its answer 10 to be taken. An account that may not use the API is refused without a wait; it
  gets `/healthz` answered too, from 4 places that all these accounts share, each for 2 seconds: when they are taken, a check
  from such an account is told `403`. Since HEI-147 (2027-01-01) a caller also gets `503` when the computer has no thread for the
  answer; the connection was closed without one before. Draft rules: one of an account at a time and two in all (`503`). An answer of more than
  1 MiB (many alerts with long texts), and one made from a file of more than 128 KiB (held files, draft rules, the network's
  devices), goes out one at a time for an account and two at a time in all; the next one waits up to 10 seconds for its turn
  and is then told `503`: ask again, or for fewer alerts (`n=10`). Somebody who opens connections as fast as they can may
  still make others wait for a moment, never for longer than their own turn takes.
- **Who:** Sarina (service and CLI), Yggdrasil's panel and Settings, Labyrinth OS's `labyrinth-sarina-checkup` and
  `labyrinth-selfcheck` (`/healthz`), LykanOS's `lykanos-security.conf` (`api`).
- **Where:** `rust/heimdall/src/api.rs`, `api/peer.rs` (whose a connection is), `api/serve.rs` (the limits); Go `internal/api`
  (`access.go`, `status.go`'s `ListenAndServeLoopback`).

## Alerts: `GET /v1/alerts` and `/var/lib/heimdall/alerts.jsonl`

- **What:** one JSON object per alert, in the API and one per line in the file. Each carries `explain` (what happened, how
  serious, what Heimdall did, what to do; fixed text per detector and severity). Since 2026-11-18 an alert may carry
  `attack` (technique IDs such as `"T1557.002"`, in the map's order) and `explain.attack` (`[{"id", "name"}]`, the same IDs
  with MITRE's names, a sub-technique as "Parent: Sub"); both are left out when the detector has no tag. A tag says what the
  detector watches, never that a technique is covered. MITRE's page is
  `https://attack.mitre.org/techniques/<ID with "." as "/">/`, opened only on a click. Which detector gets which tag
  (`internal/attack/tags.tsv`) may change with a note; the reasons and the gap list are in [ATTACK.md](ATTACK.md).
- **Who:** Yggdrasil Settings > Security (the Explain button; the names from `explain.attack`), the panel's notifications
  ("What to do"; at a sign-in it reads the whole list, `n=500`, and announces the critical alerts the account does not know
  yet. It knows one by `detector_id`, `event_kind`, `summary`, `event_text`, `session_id` and, of these two, `fields.since`
  or else `time`; it leaves out one whose `fields.sha256` `GET /v1/quarantine` lists as `released` or `immune`: a person
  decided about that file), Sarina (both fields, from the API and the file).
  Field names in an alert's `fields` are stable (Sarina reads `verdict` and `verdict_reason` before advising); `hardening`
  alerts may carry `cve`, and `GET /v1/audit`'s `hardening` entries too (omitted when empty). Since 2026-12-02 (HEI-34)
  the detector `package-malware` (always critical, kind `package_malware`, ATT&CK T1195.002) names a file of an installed
  package that ClamAV knows, in `package`, `version`, `path` and `signature`. Its source, root's
  `/var/lib/heimdall-pkgscan/findings.jsonl` (written by `heimdalld pkgscan run`), is internal. Since 2026-12-02 (HEI-4)
  a `connection-watch` (or `remote-access`) alert on a connection this computer accepted carries `direction` `"in"`
  (absent for one made from here) and comes once per program, local port (`local_port`) and remote address, not once per
  client source port; its summary says "accepted a connection on port P from ADDR", and `remote_port` is the source port
  of the first such connection only. Since 2026-12-02 (HEI-47) no alert carries a `name` field from a `new_connection`
  event (the name a program looked up, while `heimdalld dns-names` is on): it stays in the daemon's memory, out of the
  alert log, the journal, `/v1/alerts` and the mesh; another event's `name` (a device) is kept as before.
- **A repeat, or something new:** `fields.since` (RFC 3339, HEI-110, 2026-12-23, the Rust heimdalld only) is on the alerts
  about something that stands and that heimdalld finds again each time it starts: a remote-access tool's package, module,
  tunnel interface or start file, a shell on a socket, a hidden process or socket, another machine in the router's place. It
  is the time heimdalld first saw it. Such an alert comes again at every start with a new `time` and the same `since`; once
  it was gone while heimdalld ran and came back, `since` is new. An alert without `since` is about something that happened
  at its `time` (a watched file that changed: `new_hash` says into what), and so are all alerts of an older heimdalld, which
  repeats what stands with nothing that says so. heimdalld keeps the times in `standing-remote-access.json`,
  `standing-crossview.json` and `standing-router.json` beside the alert log (root's, 0600, internal); without them what
  stands is new once.
- **After a restart** (since 2026-12-28, HEI-127, the Rust heimdalld): the list begins with the critical alerts from before, read
  from the end of the alert log, so one raised while nobody was signed in is still there: at most 100, none older than 30
  days, each as it was raised (its own `time` and `since`). They do not count in `/v1/alerts/wait`, whose count begins at 0 as before.
  Warnings and infos do not come back, nor do the alerts of Sarina's evals (`practice`). An alert with `since` that is raised
  again at the start takes the place of its earlier one in the list; the log has both.
- **A watched path that is no plain file any more** (since 2026-12-24, HEI-130, the Rust heimdalld): a `file-integrity` alert
  may carry `now`, what lies there instead, in plain words for people (`a named pipe`, `a folder`, `a link to X, where nothing
  is`, `a file larger than 1 GiB`): it has no `new_hash` then. `link` says where a link at the path leads when that is a plain
  file, and `new_hash` is that file's. Both are absent otherwise. New `error_code`s of `integration` alerts: `fim_unreadable`,
  `fim_too_many`, `fim_look_hangs`, `daemon_ended_unasked` ([INTEGRATION-FAILURES.md](INTEGRATION-FAILURES.md)). Since HEI-136
  also `source_look_hangs`, with the place as its path; since HEI-145 (2027-01-01) `limbo_quarantine_no_thread`, with the `guest`:
  no thread could be started to quarantine it, and it is quarantined all the same unless another alert says otherwise. Since
  HEI-147 (2027-01-01), for what is missing when threads, descriptors, memory, inotify watches or disk space are used up:
  `daemon_part_off`, `daemon_no_descriptors`, `alert_log_unwritable`, `vault_watch_incomplete` and `journal_unfollowed`, each with
  what it is about as its `path` (words or a path, for people); `api_no_thread`; and `root_request_failed` with `request`
  (`contain`, `hold` or `copy`). Since HEI-148 (2027-01-01) `vault_missing`, with the vault's folder as its `path`, and
  `daemon_fault`, with the audit or `the status API`; and `daemon_part_off` also tells of a refused mesh peers file without
  `mesh_listen`, and of entries in it that are left out. Since HEI-149 (2027-01-01) the `path` of a `daemon_fault` may also be
  `the detector ID` (one event was not checked by it) or `the mesh` (one connection was cut off, or alerts for a
  peer were lost), and `daemon_part_off` with `the mesh` also comes while heimdalld runs, when the peers file is refused then;
  since HEI-152 (2027-01-01) also when a connection of the mesh gets no thread, or no place because too many are open.
  `daemon_ended_unasked` also follows a start that ended because a watch or the response to Limbo's guests could not start, or the
  reader of the DNS cache's names stopped. Files
  whose names are no UTF-8 and read the same each have an alert of their own, with the same `path`.
- **What a program is built from** (HEI-136, the Rust heimdalld): a `remote-access` alert with `ra_signal` `gomod` or `gomod-dep` is about
  the program that runs, also in a container or when its file was deleted. `exe` is its path as the kernel gives it: in a
  container's own file system that is not the file at this path outside.
- **A connection told twice** (since 2026-12-24, HEI-130, the Rust heimdalld): when the file of a connection's program does not
  answer within half a second (a drive that does not), the alert comes without what the file would tell. If the program turns out
  to be a remote-access tool later, the same connection is told again, with the `remote-access` alert and a new `time`.
- **Waiting for the next alert** (2026-11-30, the Rust heimdalld only): `GET /v1/alerts/wait?after=N&timeout=S` answers
  `{"seq":M}`, the count of alerts raised since the daemon started. With `after` equal to the count now, it answers when
  an alert is raised or after `S` seconds (default 25, at most 60) with the count then; with another `after`, or none, at
  once. A caller keeps the count it was told, waits on it, and reads `/v1/alerts` when the answer differs: no asking
  again every few seconds. A restarted daemon counts from 0 again, which differs from any count kept, so the caller reads
  the list. At most 8 callers of one account and 16 in all wait at once (`503` for the next: ask `/v1/alerts` as before);
  those who wait do not count among the connections above. A heimdalld from before answers `404`. `400` for an `after` or
  `timeout` that is no whole number. The same accounts as every endpoint.
- **Where:** `rust/heimdall/src/alert.rs` (`Ring::watch`), `api.rs` (`wait_request`), `api/serve.rs`, `explain.rs`,
  `attack.rs`, `verify.rs`, `sources/standing.rs` (`since`).

## Telemetry's last hour: `GET /v1/telemetry`

- **What:** since 2026-11-25, each host-telemetry field's last hour minute by minute, for a strip beside its graph:
  `{"minutes":60,"until":"<the last minute, RFC 3339>","fields":{"load_per_cpu":"...","mem_percent":"..."}}`, each field
  a string of 60 characters, oldest first: `1` a value that minute was out of this host's usual range (the baseline's
  `baseline_z_threshold` standard deviations or more from its learned mean, either way: a minute can be `1` with no
  `baseline-drift` alert, which is upward only and above floors), `0` its values were all within, `-` none was scored (no
  telemetry, or the baseline still learning). A field appears once it has been scored. Kept in memory: after a restart
  the hour starts empty. Same access as every endpoint (above).
- **Who:** meant for Yggdrasil Settings > Security (nothing reads it yet).
- **Where:** `rust/heimdall/src/anomaly.rs` (marked by `detect/stateful.rs`'s `BaselineDriftDetector`), `api.rs`.

## Sarina's session files (Heimdall reads)

- **What:** `/var/lib/sarina/sessions/*.json`, the shared folder the Sarina service writes (`agent_session_dir`;
  `session_id`, `messages` as objects with `role`/`content`/`tool_calls`). A workspace's `.port_sessions/agent/<id>.json`
  has the same shape; the older flat `messages: []string` shape under `.port_sessions/` is still accepted. Sarina writes
  each file atomically (temp file and rename) and keeps the shape stable (`sarina doctor`'s `session_contract` check).
  Since 2027-01-02 no secret value stands in them in clear: where one was, a text has `[REDACTED:<kind>]`, or `[hidden]` in an
  assistant's message (Sarina's `docs/CONTRACTS.md`, "Session files"). `credential-shape` knows both marks and raises no alert
  for them.
  Heimdall never writes there and never imports Sarina's code. Access: an ACL for Heimdall's account (read and enter, never
  write), kept by `heimdall-sarina-access.path`. Since HEI-9 Heimdall also reads the arguments of an assistant message's
  file-writing tool calls by name: `write_file` and `vault_write` (`path`, `content`), `edit_file` (`path`, `new_text`),
  `forge_write` (`name`, `files[].path`, `files[].content`); each becomes an `agent_write` event for the `agent-watermark`
  detector. A renamed tool or argument is not seen (no error): renaming one is a contract change on both sides.
- **Who:** provided by Sarina (`docs/ECOSYSTEM.md` §4a); read by Heimdall.
- **Where:** `rust/heimdall/src/sources/agent.rs`; Go `internal/sources/agentsource`.

## Review: `POST /v1/review` (Sarina asks, opt-in)

- **What:** Sarina's shared scan gate (memory writes) asks Heimdall to review text after its own checks pass, opt-in via
  `HEIMDALL_REVIEW_URL` on Sarina's side (the old `SENTRY_REVIEW_URL` is read when the new one is unset). A `"deny"` folds
  into Sarina's blocked result. Fails open when Heimdall is absent, fails closed on an actual verdict
  ([ARCHITECTURE.md](ARCHITECTURE.md), Phase 4). A breaking change to the request or response JSON changes Sarina's
  `heimdall.rs` in the same step.
- **Who:** Sarina (`heimdall.rs`, called from `guard.rs`; `docs/ECOSYSTEM.md` §4b).
- **Where:** `rust/heimdall/src/governance.rs`, `api.rs`; Go `internal/governance`, `internal/api/review.go`.

## The grant gate: `POST /v1/requests` and `/etc/heimdall/grants.json`

- **What:** Sarina files requests (`POST /v1/requests`: `kind` escalation|access_tier, `detail`, `session_id`, `reason`) and
  reads my answers from `/etc/heimdall/grants.json` (root's; `access_tier` cap and `escalations` with `tier`,
  `session_id`, `until`), never over HTTP. Off until I switch it on (`sudo heimdalld grant tier N`). Either JSON shape
  changing is a contract change in both repositories. [GRANTS.md](GRANTS.md).
- **Who:** Sarina (`heimdall.rs`: the access-tier reading and the tiers' router).
- **Where:** `rust/heimdall/src/grants.rs`, `cli/grant.rs`.

## Heimdall asks Sarina: the advisory on a new hold

- **What:** after a new Limbo quarantine, Heimdall asks the local Sarina service (`sarina_url`, loopback) for an opinion:
  a session with `tool_allowlist: []`, the alert framed as untrusted data, the reply attached to the quarantine as an
  advisory. Heimdall verifies the service reports 0 tools and sends nothing otherwise (an older service ignores the field).
  An advisory never changes a record's status. Uses Sarina's `POST /v1/sessions` and `/chat`.
- **Waits for a conversation (HEI-42, 2026-12-02):** while a conversation with Sarina is open, an advisory (and the
  backlog note) waits, so it does not load the model someone is talking to; a critical alert's advisory never waits.
  Open means a marker, a file `conv-*.session` in an account's `/run/user/UID/labyrinth-sarina/`, whose newest time is
  less than 10 minutes old. Three programs of Sarina's write markers (Sarina's `docs/CONTRACTS.md` is the source):
  - `labyrinth-ask-sarina`, for typed and spoken questions: `conv-ID.session` is there before a conversation's first
    question is passed on, its time is made now before every later question, and `conv-ID.session.last` is rewritten after
    every answer (the newer of the two times counts); Yggdrasil's panel removes the marker when the conversation ends. A
    question without a conversation has `conv-once-PID-N.session` while it runs;
  - `sarina app-host`: `conv-app.session` while a run is in progress or waits on a card, and while a client is connected
    and has a conversation open; its time is made now every minute;
  - an interactive `sarina chat` (and `sarina resume` without a prompt): `conv-chat.PID-N.session` from its first prompt
    until it ends, its time made now every minute.
- **A marker left by a killed program (HEI-105, 2026-12-22):** `conv-once-PID-N.session` and `conv-chat.PID-N.session`
  name their process, and count only while it runs; when it ends during a wait, the wait ends. The number alone is not
  trusted, since it is given to a new process once the old one has ended: the process must run as the marker's owner and
  must have started before the marker's last time. If this cannot be read, and for every other marker, only the 10
  minutes count.
- **How it waits:** Heimdall only reads the markers (names, owners and times, never contents), with the
  connection log's read-only `CAP_DAC_READ_SEARCH`; without it no marker is seen and nothing waits. The wait sleeps on
  inotify and on those processes; it ends when no marker counts any more, or after 10 minutes in any case (then Sarina is
  asked anyway); at most 4 advisories wait (the next is `sarina_busy`), and a shutdown ends the waits with nothing
  asked. The backlog note waits for a later round. Renaming the folder or the files is a contract change on Sarina's
  side, the panel's and here.
- **Who:** Sarina's service (`docs/ECOSYSTEM.md` §4c); Sarina's three programs above and Yggdrasil's panel (the markers).
- **Where:** `rust/heimdall/src/advisor.rs` (`Conversations`), `response.rs`.

## Asking for a release: `POST /v1/quarantine/requests`

- **What:** since 2026-12-22 (HEI-113, the Rust heimdalld only) `{"release_if_proven": SHA, "why": TEXT}` asks root to put a
  held file back if it can prove that the file was there before. `SHA` is all 64 hex digits, as `GET /v1/quarantine` gives
  them; `why` is one line, 1000 bytes at most, for the notification. The answer is `{"status":"pending"}` (200): the request
  waits for root, who checks the proof. Its turn comes within seconds, also while root's program has an analysis running for
  half an hour: releases go before everything else and are looked for every two seconds meanwhile (since 2026-12-23; before
  that, one waited for the end of the analysis). Only the releases before it can hold it up, 19 at most, each for a minute at
  the very most, when the file system its file goes back to, or ClamAV, does not answer. A file that ClamAV has given no
  answer about yet is asked about first (20 minutes at most, together with the others there are). One that ClamAV knows stays,
  proof or not, and so does one it still gives no answer about, unless there is no ClamAV on the computer. The answer never
  says whether the file is held or was released: the next `GET /v1/quarantine` and the journal (`heimdall-requests.service`)
  do, with a line for each place the file was taken from: `released (WHY): PATH`, or `not released: SHA` and the reason, which
  begins with the place when it is about one. Each ends with `; asked by uid N`, the account's. The account is the kernel's
  word, as for every endpoint, never the body's. The same file asked for again while the first request waits is that one.
  Refused with a plain text: `400` for a body that is no such request, one with `analyze`, `take_limbo` or `sarina` in it too
  (Heimdall's own requests to root); `429` while 10 requests of the account wait, `503` while 20 wait in all; `500` when it
  cannot be written. A heimdalld from before answers `404`.
- **Before:** a file with that JSON in `/var/lib/heimdall-requests`, a folder any account could write to. The package closes
  that folder when it is updated and takes it away at the next start. Nothing reads it any more, and a request that waited
  there during the update is lost.
- **Who:** Sarina's check-up.
- **Where:** `rust/heimdall/src/api.rs` (`ask_release`), `immunity.rs` (`queue_release`), `cli/immunity.rs` (`run_requests`),
  `packaging/arch/heimdall-requests.*`. The folder the requests wait in, `/var/lib/heimdall/immunity-requests`, is internal.
  [IMMUNITY.md](IMMUNITY.md), "The request queue".

## Heimdall asks Sarina: analysis of a held file

- **What:** root's `heimdalld immunity analyze --sarina SHA256` (and, with `sarina_analysis` = `"auto"`, a queued request
  after a new hold ClamAV does not know) lends an uncompressed read-only copy at
  `/var/lib/heimdall-sarina-share/<sha256>.sample` (root:sarina 0440), named in the request as Sarina's sandbox sees it,
  `/quarantine/<sha256>.sample`. The session: `tool_allowlist: ["reverse_engineer"]`, `max_turns` 12, `max_tool_calls` 10,
  `timeout_seconds` 300; nothing is sent unless the service reports `tools: 1` (`sarina_contract_tools_mismatch`). When
  `/var/lib/sarina/.local/share/labyrinth/rea-work/bsim/library.mv.db` is a plain file, the request also asks
  `reverse_engineer` command `similar`, and the kept analysis records `similar: true`. The answer is untrusted, kept as
  `sarina_analysis` on the held file's index entry (a YARA block in it is only a rule draft); never while Sarina is
  contained; one at a time. `sarina_analysis` in `/etc/heimdall/config.json` is the switch Settings shows.
  [IMMUNITY.md](IMMUNITY.md), "Sarina's analysis".
- **Waits for a conversation (HEI-96, 2026-12-02, the Rust heimdalld):** a queued analysis (`sarina_analysis` "auto")
  waits while a conversation with Sarina is open, exactly as the advisory on a new hold does (above: the same markers, the
  same wait, 10 minutes at most, then Sarina is asked anyway); the file is checked again afterwards. It prints
  `Sarina's analysis waits: a conversation with Sarina is open (10 minutes at most)`, then `asking Sarina now, after Ns
  (the conversation ended)` or `the conversation is still open after Ns; asking Sarina now`. `analyze --sarina` (asked by
  hand) never waits. No held file carries a severity, so none skips the wait. Root reads the markers (names, owners and
  times only).
- **Who:** Sarina (`reverse.rs`; `docs/ECOSYSTEM.md` §4d), Yggdrasil Settings (the switch); Sarina's programs and
  Yggdrasil's panel (the conversation markers, since HEI-96).
- **Where:** `rust/heimdall/src/cli/immunity/sarina.rs`, `immunity.rs` (`wait_for_conversation`), `advisor.rs`
  (`Conversations`).

## Containment: `/etc/heimdall/contained` and `heimdalld contain`

- **What:** the lock `/etc/heimdall/contained` is written first when Sarina is contained; Sarina refuses to start while it
  exists, whatever is in it (on a full disk it is empty), and Limbo stops and refuses her agents' runs. `heimdalld contain
  status`, `sudo heimdalld contain release` (what was held goes back, then the approved files, then the lock is lifted).
  `contain now` and `run-request` exit with 1 when the containment did not hold or it could not be told (since
  2026-12-23, the Rust heimdalld only: systemctl refused or did not start, `/proc` could not be read). When only systemd says that
  one of Sarina's units runs, or gives no answer in 20 seconds, both take ten seconds longer, and exit with 1 only if
  something of Sarina's is started or runs in that time. A model that is loaded again makes neither exit with 1 while nothing
  of Sarina's runs; it is said and unloaded once more. Evidence that could not be written whole changes no exit code: it is
  said on standard error. `sudo heimdalld contain evidence` prints a folder a line, newest first; since 2026-12-23 two spaces
  and `(not finished)` or `(not whole)` follow the path of one that is not complete, so a program that reads the lines takes
  the path up to them. `contain release` prints a line for each place of a file the containment held, `put back PATH (WHY)` or
  `still held, for you to judge: PATH` (since 2026-12-23 with `: WHY` after it, unless there is just no proof), and before
  them `asking ClamAV about N files before they go back, for 4 minutes at most` when there are any; these change no exit code.
  Since 2026-12-24 (HEI-131, the Rust heimdalld only) they come before the `restored PATH (it was changed|deleted)` lines, there is
  also one for what was judged a threat since (`: ClamAV knows it as NAME: it stays`, `: it was confirmed as a threat: it stays`) and
  for a place whose file is held from somewhere else too, and `not restored: PATH: WHY` names a signed file that is not put back,
  as it is held or something was laid at its place meanwhile. The lock stays and the exit code is 1 when what is held cannot be read,
  or a signed file is not as approved after it: something else lies there, or it is a watched one and missing. It may be run again
  at any time, also after it was stopped. It also stays, with 1, when another containment begins during the release. `since` in the lock is
  the time of the first containment, also after a second one or the emergency step, which write their own `reason` and `level`. A lock
  without a time or a level (an empty one) is shown by `contain status` as `Sarina: contained since` the time of the file. Whoever
  writes or removes the lock holds `/run/heimdall-contain.lock` (flock; root's, 0600) while it does. Who lays the lock kills whoever
  still holds that file after 0.3 seconds, and lays the lock without it 0.3 seconds later: nothing but a look and a rename or a
  removal belongs under it. `still held, for you to judge: PATH: DIR is not there|is empty: is the disk or the home it belongs to
  mounted?` names an account's file that waits for its folder.
  In the lines, lists and notes of `contain`, `immunity` and `respond` a character that does not print is written as `\n` or
  `\x1b` (since 2026-12-23).
  [CONTAIN.md](CONTAIN.md).
- **Who:** Sarina (checks the lock), Yggdrasil Settings > Security ("Restore and release"), LykanOS and Labyrinth's
  security integration files (`contained`, `release`).
- **Where:** `rust/heimdall/src/contain.rs`, `cli/contain.rs`.

## Trust, origin, maintenance (commands others run)

- **What:** `heimdalld trust status|sign|restore` and the files it keeps (Sarina's `trust` reads the same files). Since
  2026-12-24 (HEI-130) `sign` names on standard error what it leaves out of a folder (links, pipes and such; Go passed over
  them without a word); its standard output, its exit code and the list are as before. No link is ever on the list. Since
  2026-12-24 (HEI-131) the list (`manifest.json`) has an optional member after `files`: `files_as`, with `{"mode": N, "uid": N,
  "gid": N}` for each path (numbers in decimal, the mode without setuid, setgid and the sticky bit): what the file had when it was
  signed, and what `restore` gives it. A reader that does not know it passes over it (Go, Sarina), and the signature covers it as
  all of the file. An older list has none, and neither has one after Go or an older heimdalld signed it again: `restore` then goes
  by the kind (0755 for a program, else 0644). Since 2026-12-28 (HEI-137) `verify` says `CHANGED` and `restore` puts back also what
  has the signed content but not the mode or the owner in `files_as`. `restore` names on standard error what it leaves because it is held (`not restored:
  PATH: WHY`) and then ends with 1;
  `heimdalld origin IP...` prints `IP  ORIGIN` lines; `heimdalld maintenance on|off|status`; `heimdalld scan-files` prints
  `INFECTED PATH: SIGNATURE` lines with exit codes 0 (nothing found), 1 (found), 2 (it did not run, or a file could not be
  scanned). Its last line on standard output is `scanned N files in T: X infected, Y could not be scanned`. A file past
  ClamAV's limits holds no malware ClamAV knows of: it has no `INFECTED` line (HEI-117) and is no error. The last line then
  ends in `, Z not scanned in full`, and standard error names the file. So with a file that clamd's own settings exclude
  (`ExcludePath`), which clamdscan calls "OK" without a look (HEI-121). Readers take 2 as "the scan did not run".
- **Who:** Sarina (trust, origin), Labyrinth OS (`labyrinth-agent` uses maintenance; the downloads scan uses scan-files),
  Yggdrasil Settings > Security ("Scan now", through `labyrinth-security-setting scan`).
- **Where:** `rust/heimdall/src/cli/trust.rs`, `cli/maintenance.rs`, `cli/scan.rs`, `ipintel.rs`.

## Held files: `heimdalld immunity release|confirm`

- **What:** `heimdalld immunity release ID` and `heimdalld immunity confirm ID`, with their exit codes and messages. Since 2026-12-23
  (the Rust heimdalld) `release` and `release-if-proven` print a line for each place the file was taken from: `released: PATH` (or
  `released (WHY): PATH`) on standard output, and on standard error `heimdalld immunity: PATH: WHY (if something is there now, move it
  away first)` for each it did not get back to. If there is one of these the exit code is 1, the entry stays `held` with the places
  that are left (the first of them is its `original`), and the same command tries them again.
  The held files as `GET /v1/quarantine` lists them (the store's `immunity.json`). Three optional fields since 2026-12-23
  (HEI-119, HEI-124, the Rust heimdalld): `left_in_place`, a text for people, `unscanned`, `true` as long as ClamAV has given
  no answer about it (not asked yet, failed, killed, stopped at a limit), and `copies_as`, a list with `path`, `uid`, `gid`,
  `mode` and `mtime` for each of `copies`: as what that copy goes back (without it, as the first one); since 2026-12-24 (HEI-131)
  also with `source`, who took the file from there, as the entry's own `source` (without it, the same one). When a second one took it from
  a place again, `copies_as` has one more record for that `path` with that `source`, after the first one, and for `original` too,
  which is not in `copies`. `left_in_place` says
  `not moved: WHY` of a file that is still where it was, how many other names (hard links) of a moved one there are,
  `; another copy at PATH was not moved: WHY` of files with the same content, and
  `its removal was not finished: it may still be there` while a hold is at it or after it was stopped there; it is absent when
  there is nothing to say. A `PATH` or `WHY` with a semicolon, ` was not moved: ` or a character that does not print in it is
  quoted there, the semicolon as `\x3b`. A file that was not moved has `status` `"suspect"`: its copy is kept, and there is
  nothing to release. So has one that was deleted before it could be held, without that text.
- **Who:** Yggdrasil Settings and the security integration files (`held_release`, `held_confirm`).
- **Where:** `rust/heimdall/src/cli/immunity.rs`, `cli/immunity/store.rs`, `immunity.rs` (`ENTRY`).

## Remote-access holds: `heimdalld respond` and `/etc/heimdall/remote-access-holds.json`

- **What:** the switch `/etc/heimdall/remote-access-holds.json` (root-owned, `{"auto_hold": true}`; missing, unreadable
  or anything else is off, the default). `heimdalld respond list` (any account; text: `automatic holds: on|off (...)`,
  then `hold ID: NAME (TOOL), held TIME, STATE` and a line per step), exit 0, 1 when the records do not read. `sudo
  heimdalld respond on|off` (2026-12-02): on enables and starts `heimdall-respond.path` where it is not
  (`heimdall-respond.path: enabled and started`, `... started`, `... enabled` or `... already enabled and running`),
  then writes the switch (`automatic holds: on (PATH)`); off writes the switch only (`automatic holds: off (PATH); ...`)
  and leaves the unit. The switch is written `{"auto_hold": true}` or `false`, root's, 0644, in one rename. Exit 0 done,
  1 not root or the unit or the switch could not be changed (on leaves the switch as it was when the unit cannot be
  enabled or started), 2 a usage error. polkit's action `org.heimdall.respond`
  (`/usr/share/polkit-1/actions/org.heimdall.respond.policy`, `auth_admin_keep`) covers `pkexec /usr/bin/heimdalld
  respond ...` (exec.path and exec.argv1) and nothing else of heimdalld; its file is there exactly when `respond on|off`
  is. `sudo heimdalld respond release ID|all`: exit 0 when released (or already), 1 when a step could not be undone (the
  hold stays; run it again) or not root, 2 for no such hold or a usage error. The records
  `/var/lib/heimdall-holds/holds.json` (root's, readable by all): `holds[]` with `id`, `provider`, `name`, `kind`,
  `reason`, `held`, `status` (`holding`, `held`, `released`), `released`, `steps[]` (`what`: `unit` with `unit`,
  `enabled`, `active`, `stop`, `disable`; `process` (2026-12-02: a process outside any service, or in a user service since
  HEI-94, frozen with SIGSTOP and continued on release) with `path`, `pid`, `unit` (the scope or user service it ran in,
  `""` for none; one ending in `.service` is always a user service), `start` (`/proc/PID/stat` field
  22) and `boot` (`/proc/sys/kernel/random/boot_id`); `connections` with `path`, `pid`, `sockets`; `program` with `path`,
  `mode`, `uid`, `gid`, `sha256`; each with `done` and `error`). A reader shows a `what` it does not know as it is.
  `release` says for each frozen process `PATH (pid N): continued (SIGCONT)`, or why nothing was sent (`it has ended
  since it was frozen`, `this computer has restarted since it was frozen`, `that id belongs to another process now`). A held program is in immunity's store with `source`
  `remote-access`; when the store took the same file from another place too, it goes back there with it (`PATH: put back, too`,
  or on standard error `not put back: PATH: WHY`, which changes nothing about this hold). The daemon's requests in
  `/var/lib/heimdall/hold-requests/` and `heimdalld respond run-requests` are internal. Rust only (2026-12-01).
  [REMOTE_ACCESS.md](REMOTE_ACCESS.md), "Phase 4: holds".
- **Who:** me, in a terminal; the root unit `heimdall-respond.path` / `.service`; Yggdrasil's Settings > Security reads
  the switch and the records file and, through pkexec, runs `heimdalld respond on|off` and `heimdalld respond release`
  (2026-12-02). It knows a Heimdall that has `respond on|off` by the policy file; for one from before (the first holds
  of 2026-12-01) it still writes the switch with `tee` and starts the path unit with `systemctl enable --now`.
- **Where:** `rust/heimdall/src/holds.rs` (`write_switch`), `cli/respond.rs`;
  `packaging/arch/org.heimdall.respond.policy`.

## Names beside addresses: `heimdalld dns-names` and NetworkManager's drop-in

- **What:** the switch is `/etc/systemd/system/NetworkManager.service.d/heimdall-dns-names.conf` (root's, 0644; there is
  on, missing is off, the default). `heimdalld dns-names` or `dns-names status` (any account): `names beside addresses:
  on|off`, exit 0. `sudo heimdalld dns-names on` (2026-12-02): refused with exit 1 and nothing changed unless
  NetworkManager answers on the bus with DNS mode `dnsmasq`; then the drop-in (`Wants=` and `After=`
  `heimdall-dns-names.socket`, `LogFilterPatterns=~` for dnsmasq's query lines), `systemctl daemon-reload`, the socket
  started (its `ExecStartPost` runs `heimdalld dns-names attach`, which writes
  `/etc/NetworkManager/dnsmasq.d/heimdall-dns-names.conf`: `log-queries`, `log-facility=/run/heimdall-dns-names/queries`),
  `heimdall.service` restarted (try-restart), then NetworkManager restarted where its control group does not carry the
  filters yet (`user.journald_log_filter_patterns`), else only its DNS cache (`nmcli general reload dns-full`); the last
  line `names beside addresses: on (PATH)`, or `... on (it was)` with nothing run when the drop-in, dnsmasq's file and the
  socket are all in place; exit 0, 1 when nothing changed (not dnsmasq, no answer, the drop-in or the
  socket failed: all undone) or a restart failed (on; dnsmasq logs into the FIFO from its next start). `sudo heimdalld
  dns-names off`: the drop-in and dnsmasq's file removed, `daemon-reload`, the DNS cache restarted, the socket stopped,
  `heimdall.service` try-restarted; `names beside addresses: off`, or `... off (it was)` with nothing run when nothing was
  on; exit 0, 1 when a file stayed. `attach` (exit 1 while switched off) and `detach` are the socket's. Exit 2 for a usage
  error, 1 for not root. The socket `heimdall-dns-names.socket` (`ListenFIFO=/run/heimdall-dns-names/queries`, 0600 in a
  0700 folder, `PipeSize=1M`, `FileDescriptorName=dns-names`, `Service=heimdall.service`, no `[Install]`: only the drop-in
  starts it). heimdalld takes the descriptor named `dns-names` (`LISTEN_FDNAMES`) and reads it while it runs; its
  `new_connection` events for connections made from here carry `name` (memory only: see Alerts). dnsmasq's lines that are
  not query lines go to the journal as `SYSLOG_IDENTIFIER=dnsmasq` from heimdall.service. polkit's action
  `org.heimdall.dns-names` (`/usr/share/polkit-1/actions/org.heimdall.dns-names.policy`, `auth_admin_keep`) covers
  `pkexec /usr/bin/heimdalld dns-names ...` and nothing else of heimdalld; its file is there exactly when `dns-names
  on|off` is. The pacman hook `heimdall-dns-names-off.hook` runs `off` before Heimdall is removed. While on, DNS waits
  whenever heimdalld runs but does not read and the FIFO is full ([ARCHITECTURE.md](ARCHITECTURE.md), "The risk of the
  switch"). Rust only.
- **Who:** me, in a terminal; Yggdrasil's Settings > Security reads the drop-in and, through pkexec, runs `heimdalld
  dns-names on|off`; it shows the switch only where the policy file is.
- **Where:** `rust/heimdall/src/cli/dnsnames.rs`, `rust/heimdall/src/sources/dnsnames.rs`;
  `packaging/net/units/heimdall-dns-names.socket`, `packaging/net/org.heimdall.dns-names.policy`,
  `packaging/net/heimdall-dns-names-off.hook`.

## Taking a file apart (Labyrinth's downloads scan calls Heimdall)

- **What:** `heimdalld examine FILE` (root; the whole path). Exit 0 with the report on standard output (its first line is the path,
  the second the SHA-256, the size and Limbo's run; then the text the machine printed, untrusted, with everything that does not
  print written out). Exit 1 with one line on standard error: the file cannot be read, or Limbo is not there, refused or failed.
  Exit 2 for a usage error or not root. It takes up to 25 minutes. polkit's action `org.heimdall.examine`
  (`/usr/share/polkit-1/actions/org.heimdall.examine.policy`, `auth_admin`) covers `pkexec /usr/bin/heimdalld examine ...` and
  nothing else of heimdalld; its file is there exactly when the command is. Under pkexec the file has to belong to `PKEXEC_UID`.
- **Who:** me, in a terminal; `labyrinth-scan-downloads`, which offers it only where the policy file and Limbo are.
- **Where:** `rust/heimdall/src/cli/examine.rs`, `packaging/arch/org.heimdall.examine.policy`. Rust only.

## Limbo's event log (Heimdall reads)

- **What:** Limbo's `events.jsonl` (spec: Limbo's `docs/EVENTS.md`: one JSON object per line with `time`, `kind`, `guest`
  and a flat string-valued `detail`). The live log `/var/lib/limbo/state/events.jsonl` is `root:limbo-heimdall` 0640;
  heimdalld gets that group from the drop-in `packaging/arch/limbo-integration.conf.example`. Detectors: `limbo-guest`
  (Limbo's safety ordering from outside: a guest started with no firewall policy first, a policy removed under a running
  guest; `image.rejected`, `gate.blocked`; since 2026-12-30 `policy.restore` with `rules`, `result` (`loaded`, `failed`) and
  `reason`, HEI-143), `limbo-network` (`net.anomaly` by `reason`, `net.capped`; `sinkhole.dns` and `sinkhole.connect`: a sealed guest calling
  out, each target once a guest, at most 8, guest data quoted and cut; `sinkhole.stop` starts a guest afresh), `limbo-exchange`
  (`exchange.held`, `exchange.fail`; detail `path` becomes alert field `guest_path`). `net.flow`, `net.blocked` and
  `exchange.file` are deliberately not alerts. Limbo adding kinds or keys is compatible; renaming or removing them is a
  contract change on both sides. Heimdall treats a tap `vl-<guest>` on its bridge `lb-<guest>` as Limbo's own (Limbo pins
  the names in its `virt` names). `lan-watch` reads `sinkhole.start` (detail `addr`, `dns_port`, `tcp_port`,
  `udp_port`) and `sinkhole.stop` (`addr`): between them a listener on that gateway address and those ports (the DNS port
  over UDP and TCP) is Limbo's sinkhole responder, not a new listener (HEI-6); outside a run it is reported as any other.
  `limbo-guest` also reads `wine.start` from `limbo wine`'s own log (the person's `~/.local/state/limbo/events.jsonl`, same
  line format, guest `wine:<prefix>`; `limbo_event_log` names one log, so pointing it there is a choice of that log): the
  detail `sha256` (the program file's) is looked up in the immunity store's index (`immunity.json`); a `held`, `immune` or
  `reference` sample is critical, a `suspect` a warning, a `released` one or an unknown hash nothing (HEI-10). Such an
  alert starts no response: a Wine run is no guest `control.sock` can restrict. The other `wine.*` kinds are not alerts.
- **Who:** provided by Limbo; read by Heimdall.
- **Where:** `rust/heimdall/src/sources/limbo.rs`, `detect/stateful.rs`.

## Heimdall restricts a Limbo guest: `control.sock` (restrict-only)

- **What:** I decided (2026-10-04) that Heimdall may cut a guest's network and that a human must approve any verdict.
  Heimdall calls Limbo's `control.sock` (`POST /v1/quarantine`, `POST /v1/quarantine/{id}/advisory`, and the read-only
  `GET /v1/guests/{name}` to skip a torn-down guest). That socket has no route to release a guest, lift a hold, lower a
  level, tear a guest down or give a verdict, so a compromised Heimdall can only make a guest more restricted. Triggers:
  `limbo-guest` critical on `guest.start` / `policy.remove`; `limbo-network` warning or higher on `net.anomaly` with
  `reason` `host_probe`, `lan_probe` or `scan`; `limbo-exchange` warning or higher on `exchange.held`; always a
  re-validated guest name, always level `restrict`. Only in `heimdalld run`, never `scan`. A Limbo outage never costs
  Heimdall its own alerts. Spec: Limbo's `docs/QUARANTINE.md`. Held files Limbo kept are copied into Heimdall's store by
  root's `heimdall-requests.service` (`immunity take-limbo`), and the analysis asks `POST /v1/sample-runs` on Limbo's
  admin socket.
- **Who:** provided by Limbo; used by Heimdall.
- **Where:** `rust/heimdall/src/response.rs`, `quarantine.rs`, `cli/immunity.rs`.

## A problem report's security section: `heimdalld report`

- **What:** since 2026-12-28 (HEI-83), plain English text on standard output, for a person who helps with a problem: whether
  Heimdall's daemon answers, the firewall, the block list (how many names, from which day), VPN or tunnel, what connects the
  computer, how the Wi-Fi network is locked, whether the internet is reached, Heimdall's units and their states, and of the
  last hour what the firewall turned away (protocol, port, sent to this computer, to all or by this computer) and what
  Heimdall noted (severity, detector, kind of event), each counted, at most 15 kinds. **It never holds an address, the name
  of a network, a device, a program or a file, or an alert's text**; a detector of the owner's own rules is only "a rule of
  the owner's own". What the account may not read is "not known". Exit status 0; 2 with an argument. The wording may change:
  it is for people, no program reads it.
- **Who:** Labyrinth OS and LykanOS name it in their `report` integration (`include.ID = Security | /usr/bin/heimdalld report`,
  Yggdrasil's docs/INTEGRATIONS.md); Settings > About > Report a problem runs it as the user and scrubs it like every text.
- **Where:** `rust/heimdall/src/cli/report.rs`, tests there and in `rust/heimdall/tests/cli_report.rs`.

## Game time (Heimdall asks Yggdrasil)

- **What:** before each package audit, kernel audit and hardening check, heimdalld runs `/usr/bin/yggdrasil-gametime
  status`: exit 0 means a game runs (the job waits, asks again every 5 minutes, and logs the reason from the first stdout
  line, `A game is running: REASON.`); exit 1 means none; a missing tool, any other exit or no answer within 10 s means run
  as before. The downloads guard's heavy half waits the same way (asked once a minute while something waits), and so
  does the package scan (`heimdalld pkgscan run`, root's `heimdall-pkgscan.service`, since 2026-12-02).
  `HEIMDALL_GAMETIME` names another tool (tests use it). Watching (alerts, detectors, the responder) never asks.
- **Who:** provided by Yggdrasil; used by heimdalld and heimdall-fileguard.
- **Where:** `rust/heimdall/src/audit/gametime.rs`, `daemon.rs`, `cli/pkgscan.rs`; `rust/privacy/src/gametime.rs`.

## The maker lookup crate (`rust/macvendor`)

- **What:** the crate `heimdall-macvendor`, used as a git dependency pinned to a commit (`rev`). Its public API (`global`,
  `lookup`, `lookup_str`, `Table::lookup_oui`, `Answer`, `Vendor`, `is_local`, `parse_mac`) changes only with a matching
  change where it is used. It stays free of dependencies, so it builds anywhere Settings does (a Raspberry Pi too).
- **Who:** Yggdrasil Settings (makers of Wi-Fi access points and their vendor extras), LykanOS's tools.
- **Where:** `rust/macvendor`. [DEVICES.md](DEVICES.md).

## The device list: `GET /v1/lan/devices`, `heimdalld lan`

- **What:** `GET /v1/lan/devices` returns `{networks: [{uuid, ssid, first_scan, last_scan, devices: [{mac, ip, name, names,
  vendor, model, kind, owner_kind, services, private_mac, first_seen, last_seen}]}], status, status_uuid, status_time}`.
  `kind` (the guess) is one of router, this, tv, speaker, printer, phone, computer, console, smart, private, other;
  `owner_kind` (omitted when unset) is what I said a device is: `pkexec /usr/bin/heimdalld lan kind MAC KIND|guess`.
  `status` can be `not_trusted`, `not_home`, `router_changed`, `offline`. "Scan now": `systemctl start --no-block
  heimdall-lan-scan.service` (polkit rule `50-heimdall-lan-scan.rules`: wheel, active local session).
- **A look at a network that is not home:** `heimdalld lan look [--wait SECONDS] [UUID]` (any account, no password; Rust
  only) listens for SECONDS (default 8, held to 1-60) on active connection UUID (none: the default route's) and prints one
  line of JSON: `{status: looked|offline, uuid, name, interface, mdns: listened|not_member|busy, listened, devices: [{mac, ip,
  name, names, vendor, model, kind, services, private_mac}]}`. `mac` is empty for a device heard but not in the neighbour
  table. It sends nothing and writes nothing.
- **Who:** Yggdrasil Settings (device page; the integration file's `devices_scan`, `devices_kind` and `devices_look`).
- **Where:** `rust/heimdall/src/cli/lan/`, `api.rs`. [DEVICES.md](DEVICES.md).

## Wi-Fi checks: `heimdalld wifi-health --json`

- **What:** `heimdalld wifi-health --json [--speed]` prints `connected`, `summary`, `verdict` (good|warn|bad), `link`
  {ssid, band, channel, width, signal_dbm, rx_mbps, tx_mbps}, `findings` [{check, status good|info|warn|bad, title,
  detail}], `speed` {down_mbps, server, error}. [WIFI_HEALTH.md](WIFI_HEALTH.md).
- **Who:** Yggdrasil Settings (the integration file's `wifi_check`).
- **Where:** `rust/heimdall/src/cli/wifihealth.rs`.

## Wi-Fi trust: `heimdall-wifi-guard`, `wifi-trusted.json`, `state.json`

- **What:** `/etc/heimdall/wifi-trusted.json` holds the trusted networks; an entry may carry `kind` (`mesh`,
  `phone-hotspot`, `travel`, `other`; absent or unknown means `home-router`) and `"discoverable": true`; a network that is
  not trusted but discoverable is `{"ssid", "level": "untrusted", "discoverable": true}`, which every reader counts as
  untrusted. Commands Settings runs: `pkexec /usr/bin/heimdall-wifi-guard trust [--home] [--real-address] --uuid UUID`,
  `pkexec /usr/bin/heimdall-wifi-guard untrust UUID`, `heimdall-wifi-guard kind [--uuid UUID]` (prints `NAME: kind KIND`)
  and `pkexec ... kind KIND --uuid UUID`, `heimdall-wifi-guard discoverable --uuid UUID` (prints `NAME: discoverable
  on|on (home)|off`), changed by starting `heimdall-wifi-discoverable-on@UUID.service` / `-off@UUID.service` over systemd's
  D-Bus (polkit's own default, the administrator's password). The Wi-Fi notification's "Trust this network" button
  (`heimdall-wifi-notify`, HEI-16) runs `pkexec /usr/bin/heimdall-wifi-guard trust --uuid UUID` (polkit's own default for
  pkexec, the administrator's password), UUID being `state.json`'s `wifi` while its `level` is `untrusted`.
  `heimdall-wifi-guard address [--uuid UUID]` (prints `NAME: address random|stable|real|typed`) and `sudo heimdall-wifi-guard
  address random|stable [--uuid UUID]` (HEI-28) choose a Wi-Fi or wired network's made-up hardware address: a new one each
  connection, or the same one each time (the default). The choice is kept only in the profile's own `cloned-mac-address`,
  the setting Settings' choice of hardware address writes too; while it is `random` the guard keeps the profile's
  `connection.stable-id` at `${RANDOM}` (so its IPv6 interface ID is new each connection too) and unsets it again when the
  profile says anything else, at `address` and when a network but home comes up; a `stable-id` of my own is kept.
  `/run/heimdall-wifi-guard/state.json` says whether a trusted network counts as trusted this time and which `protections`
  are on (`discoverable` among them); while a Wi-Fi network has them changed (HEI-29; every level since 2026-12-02, untrusted
  only before) it also keeps what the guard puts back: `tcp_timestamps_was` (net.ipv4.tcp_timestamps' value before, a string
  of digits) and `bluetooth_discoverable_was` (the adapters made not discoverable, `["hci0"]`).
  `/var/lib/heimdall-wifi-guard/kept.json` (root's; `{"connectivity_check_was": true}`, gone when nothing is kept, HEI-26) is
  what the guard puts back that must outlive a restart: NetworkManager's `ConnectivityCheckEnabled`, which the guard switches
  off over D-Bus on an untrusted or trusted Wi-Fi network without the VPN's lockdown once it is online (trusted too since
  2026-12-02), never at home (HEI-93: left as NetworkManager has it there, and put back when a network becomes home), and
  NetworkManager keeps across a restart. NetworkManager's dispatcher runs `heimdall-wifi-guard online` (root) when its
  connectivity becomes `FULL`. `/run/heimdall-wifi-guard/hidden.json` (`time`,
  `event` "hidden", `uuid`, `ssid`, `message`) is the notice that a hidden network is saved, read by `heimdall-wifi-notify`
  only.
  [WIFI_TRUST.md](WIFI_TRUST.md).
- **Who:** Yggdrasil Settings (`packages/settings/src/wifitrust.rs`), the device list (reads the levels), `heimdall-wifi-notify`
  (the button: reads `state.json`'s `wifi` and `level`, runs `trust --uuid`), Yggdrasil's game time
  (`packages/gametime/src/network.rs`, HEI-27: while `level` is `untrusted` and `protections.vpn` is not true, and internet
  traffic would leave over `iface`, the chores that download wait, `heimdall-intel-update` and `heimdall-dns-blocklist` among
  them, a day at most).
- **Where:** `rust/heimdall/src/cli/wifitools/guard.rs`; its tests `rust/heimdall/tests/cli_wifi_guard.rs` and `cli_wifitools.rs` (the runs recorded in `testdata/wifitools`).

## Several connections at once: `heimdall-multilink`

- **What:** `heimdall-multilink status --json` (the service's `/run/heimdall-multilink/status.json` while it runs: `state`
  active|paused|waiting, `reason`, `since`, `new_links`, `combined_rate`, `links[]` with `name role up ipv4 ipv6 healthy4
  healthy6 weight4 weight6 rtt_ms rate peak share_now share_limit data_cap_mb period used_bytes over_cap`; rates in bytes/s;
  while the service is off the command prints the same shape with `state` "off" and only `name role up ipv4 ipv6
  share_limit data_cap_mb period` per link); both also give `probe4` and `probe6`, the health checks' servers ("IP:port",
  IPv6 as "[IP]:port"). Best mode (HEI-88, 2026-12-01): both give `mode` ("best" or "spread") and each link's `kind`
  ("wifi", "phone", "ethernet", "other"); the running service also gives `in_use` and `in_use6` (the link new connections
  take, per family; null in spread mode or while no link has internet), `why` (in words, e.g. "the Wi-Fi (wlan0) lost 4 of
  the last 15 checks: on the phone (usb0) now", "the Wi-Fi (wlan0) is good again: back on it"; "" in spread mode),
  `last_switch` (null, or `at` in Unix seconds, `from`, `to`, and `closed`: the connections closed on the link left), and per
  link `poor` (bool), `poor_why` (text or null), `good_in` (seconds until a poor link counts as good again, or null), `lost`
  and `checks` (failed checks among its recent ones, and how many), `flaps` (returns within `flap_secs`). Changes:
  `pkexec /usr/bin/heimdall-multilink on|off|mode best|spread|set LINK use|backup|off [--share N|none] [--cap MB|none] [--per
  day|month]|new-links ROLE|probes 4|6 IP:PORT[,IP:PORT...]|probes 4|6 default` (1 to 8 servers a family, not loopback,
  unspecified or multicast). `/etc/heimdall/multilink.json` without `mode` is a file from before best mode and keeps
  spreading; with no file at all the service starts in best mode. [MULTILINK.md](MULTILINK.md).
- **Who:** Yggdrasil Settings > Wi-Fi & network > Several connections at once.
- **Where:** `rust/multilink` (`src/service.rs`, `status_json`).

## No network before a sign-in: `heimdall-net-gate`

- **What:** `heimdall-net-gate get` (any account) prints one JSON line: `connect_before_signin` (bool), `source`
  (`setting`, `os` or `built-in`), `signed_in` (bool, or null when the session records cannot be read), `gated` (bool:
  the gate holds networking off; null before its first run) and, since 2026-12-24 (HEI-134), `held`: how networking is
  held off, `{"in": "disk"|"memory"|"nowhere", "why": text or null}`. `disk` is the usual way (`why` null); `memory`:
  the disk took nothing, for the reason in `why`, and it is held off all the same; `nowhere`: it could not be held off,
  and networks may have connected (since HEI-135 also when the gate's word said held and NetworkManager's file did not,
  or when the addresses NetworkManager left behind could not be taken away; since HEI-146 also when NetworkManager could
  not be stopped, when it is not known which connection the system's disk needs, or when that connection could not be
  limited: `why` need not be about the disk). While `gated` is false, `held` is null, or how it was before the sign-in
  when that was not the usual way. Since 2027-01-01 (HEI-146) also `disk`: null, or, where the system's disk is on the
  network, what was done for it when networking was last held off: `{"kept": [interface, ...], "limited": bool,
  "unclear": [text, ...]}`. `kept`: the interfaces left on, with everything below them (an unmanaged interface on top of
  one of them stays on too, limited, and isn't listed); `limited`: the gate set its firewall table, which lets them
  reach the disk's server alone, and has not taken it away since (not a look at the table itself); `unclear`: disks on
  the network whose connection is not kept, and why, and the interfaces that the start itself switched on and that are
  left on without a limit, in words for a person. With a disk in `unclear` the computer may need the setting on. `disk`
  is also null until networking is held off for the first time since startup, so null doesn't prove that the disk is
  local. `gated` true and `held` `disk` don't mean that nobody can reach this computer: while `gated` is true it can be
  reached when `kept` isn't empty and `limited` is false (the table couldn't be set; the next run tries again), or when
  `unclear` names an interface that was left on. It can also be reached over an interface that NetworkManager doesn't
  manage and another program has switched on; `get` doesn't name those. Where the system's disk is on the network, don't
  run `nmcli networking off` or `on`: it can take the disk's address. `disk` being null doesn't rule that out. The
  change: `pkexec /usr/bin/heimdall-net-gate set yes|no` (the administrator's password; exit 0 done, 1 failed, with the
  reason on stderr, 2 not `yes` or `no`; `set yes` that cannot be saved still switches networking on, and ends with 1).
  `set no` can succeed (exit 0) and still print a warning on stderr, one line for each system disk whose connection
  won't be kept: show it, as the computer may lose that disk at the next sign-out. It also prints one when networking
  can't be held off as things are now. `set yes` prints a one-line report on stderr, which is no warning. The setting is
  `/etc/heimdall/net-before-signin` (`yes`/`no`); an operating system's default is
  `/usr/share/heimdall/net-before-signin`, shipped by its own Heimdall package where the answer is no (LykanOS).
  [NET_GATE.md](NET_GATE.md).
- **Files** (the gate's own: ask `get`): `/var/lib/heimdall-net-gate/state` (its word, `gated` or `open`) and, in
  `/run/heimdall-net-gate`, what the disk does not take: `state` (the word, which then counts; `gated?` or `open?` while
  a run has not finished), `NetworkManager` (the copy mounted over `/var/lib/NetworkManager`; root's alone) and
  `held.json` (`time` in Unix seconds, `in`, `why`, `message`: how networking was held off the last time, there only
  when that was not the usual way), which `heimdall-wifi-notify` shows; and `shares` (`yes` or `no`: whether a server's
  share was mounted when the computer started) and `left` (on the way back from rescue mode or a soft reboot, until a
  run has come to its end: the numbers of the interfaces that NetworkManager had in hand when it stopped). Where the
  system's disk is on the network also `up` and `before` (the numbers of the interfaces that were on, and that had an
  address, before NetworkManager first ran), `cards` (the hardware addresses of the first, each behind its number),
  `unasked` (in place of `before` when that could not be found out), `first` (the numbers of those that the disk's
  connections went through when all others were switched off at power-on), `opened` (there once networking has been let
  on since the computer started), `disk.json` (the `disk` of `get`), `rules.nft` (the table as it was last set; goes
  with it) and `stopped`, there while the gate has NetworkManager stopped: for a moment, or until the next run when the
  other addresses could not be taken away, NetworkManager did not start, or neither the disk nor the memory took the
  "off" that it would read. The nftables table is `inet heimdall_net_gate`, normally there exactly while `limited` is
  true. After a run that was cut off or an `nft` that failed it can be there with `limited` false; `rules.nft` is there
  whenever the gate may have left the table.
- **Who:** Yggdrasil Settings > Wi-Fi & network ("Connect before sign-in") and its Safe Mode without network (waits for
  `"gated":true`); the operating systems' package recipes; `heimdall-wifi-notify` (`held.json`).
- **Where:** `rust/heimdall/src/cli/netgate.rs`; the units in `packaging/net/units/heimdall-net-gate*`.

## Safe file intake: `heimdall-fileguard scan|extract --json`

- **What:** `heimdall-fileguard scan --json FILE...` prints `{"files":[{"path","verdict":"ok"|"warn"|"refused","reasons":[...],
  "clamav":"clean"|"infected:SIG"|"unavailable"|"not-fully-scanned"}]}`; `heimdall-fileguard extract --json [--allow-large] [--only EXT,EXT | --file NAME]
  ARCHIVE OUTDIR` prints `{"files":[{"name","path","size","verdict","reasons","clamav"}],"skipped":[{"name","reason"}],
  "refused":null|"..."}`. Exit 0 nothing refused, 1 refused, 2 usage or reading error. OUTDIR must not exist; on a refusal
  nothing is left. When `refused` is a string (the text older readers show, unchanged) the document also has
  `"kind"`: `"bomb"` (every size, ratio, entry and folder limit, and the overlapping entries and lying headers of a bomb),
  `"escape"` (a name that climbs out or is absolute), `"trick"` (a file named two ways), `"scan"` (a file unpacked from it was
  refused by the checks, malware included), `"write"` (HEI-102, 2026-12-22; `"other"` before: no verdict on the archive, the
  work could not be done: a full disk, too little room for it, a folder that could not be made, a sandbox that could not
  start, or a decompressor (xz, zstd, bzip2) that is not installed or could not start) or `"other"` (damaged, two entries
  with one name, unsupported, a usage error). A reader treats a kind it does not know as `"other"`. For a bomb that is a
  limit it also has `"limit"` (`"size"`: the archive in all; `"file-size"`: one file in it; `"ratio"`; or `"entries"`: its
  files, folders and links, or since HEI-115 (2026-12-22) the folders the run would make, those only named in a file's path
  included), `"value"` and `"max"` (numbers: bytes, times its packed size, entries or folders) and `"allowable"` (bool).
  `value` is what had been counted when the limit was crossed, where unpacking stopped: a lower bound, not the archive's
  final size (for a ZIP the sizes its directory gives, up to the file that crossed it; for the ratio the ratio at that
  moment). Only when `allowable` is true may a window offer Allow: it runs the same command again with `--allow-large`,
  which lifts, for that run only, the ratio limit, the limit of 10,000 folders (they count against the free space, below)
  and the ordinary size limits (512 MiB in all, 256 MiB a file, 10,000 entries), these up to caps no flag lifts (1 TiB
  unpacked in all or in one file, 100,000 entries); `allowable` is false when the refusal came from that run, and when
  `value` is already over those caps (that run would refuse at once).
  `--allow-large` never relaxes the `escape`, `trick` or overlapping-entries checks, and every file is scanned as before. It
  also leaves the disk a reserve (1 GiB, or a twentieth of a disk under 20 GiB): an archive that says it needs more than the
  rest is refused before anything is written, one that turns out to (every folder and file counts at least 4 KiB besides its bytes) is
  stopped and removed, both kind `"write"` (HEI-100); one that says it is over the caps is a `"bomb"` with its limit however
  full the disk is. Any document has `"scan": "partial"` when ClamAV ran but did not look at everything unpacked (a file over
  its limits is `"not-fully-scanned"`, a warning, not a refusal). A successful run has none of the other extra keys.
  [PRIVACY_PACK.md](PRIVACY_PACK.md), section 5.
- **One file** (HEI-118, 2026-12-22)**:** `--file NAME` (or `--file=NAME`) takes out only the file with that path in the archive
  (`docs/readme.txt`), for every format. NAME is cleaned as the archive's own names are before the two are compared, so the
  name a listing shows is found. The document is the one of any run, with that file alone in `files` and nothing about the
  others in `skipped`; OUTDIR holds it under its path and nothing else. The names of all entries are checked as ever, and
  overlapping entries, so an archive that would be refused for them is refused here too. The limits count what is unpacked:
  the one file, and of a compressed tar all of it, which has to be read to its end. What the other files hold or say they hold
  does not count, and there may be 100,000 of them. A NAME that is not in the archive, is a folder, is there twice, or is an
  entry never unpacked (a link, an encrypted file) is an error, not a refusal: exit 2, `"kind":"other"`, `refused` in plain words
  (`"docs/none.txt is not in the archive"`). `x.tar` is the tar in `x.tar.gz` itself, the one file 7-Zip lists there. Not together
  with `--only`.
- **An older Heimdall** does not know `--file`: whatever NAME is, it prints its usage on standard error, nothing on standard
  output, and exits 2, before it opens or makes anything. One that knows it always answers `--json` with a document. A reader
  that gets no document takes the whole archive out without `--file` and keeps the one file.
- **Who:** Yggdrasil Settings (fonts page; `packages/settings/src/fontlib.rs`), Minos (`packages/minos/src/archive.rs`,
  `guard_extract`: reads `refused`, offers Allow on `kind` `"bomb"` with `allowable` true, shows `"write"` as work that could
  not be done, and names the files a `"partial"` scan did not check in full; asks with `--file` for a file that is opened or
  copied out of an archive, YGG-527).
- **Where:** `rust/privacy`.

## The privacy pack's switches and `heimdall-strip`

- **What:** `~/.config/heimdall/privacy.json` `{"downloads_guard","remove_hidden_info","lookalike_warnings","folders_guard"}`,
  each missing = on; Settings writes it and the guard follows it live. `heimdall-strip --can IN` and `heimdall-strip --json
  IN OUT` (`{"wrote","removed","kind"}`; exit 0/1/2; never over a file); plain text is a kind, too (`text`, 2026-12-30). [PRIVACY_PACK.md](PRIVACY_PACK.md).
- **Who:** Yggdrasil Settings > Security > Privacy (the switches), Minos (Remove hidden info), Settings > Apps and Agora
  (look-alike warnings).
- **Where:** `rust/privacy`.

## The private microphone, the scrub and the voice disguise

- **What:** `heimdall-private-mic status --json` (`{"enforce","node","lykanos","sarina_raw","disguise","disguise_preset"}`:
  booleans, the preset `"lower"|"higher"`), `on|off`, `disguise on|off|lower|higher`, `sarina-raw on|off` (exit 1 off
  LykanOS); the voice input marked `heimdall.private-mic.exempt = "sarina-voice"` is the only stream `sarina-raw` lets
  through, on LykanOS only; `heimdall-scrub --progress IN OUT` (`progress 0.42` lines, then exactly `wrote OUT`; exit 0/1/2; never over IN
  or an existing OUT); `heimdall-scrub --disguise PRESET IN OUT`. [LOCATION_SOUNDS.md](LOCATION_SOUNDS.md),
  [VOICE_DISGUISE.md](VOICE_DISGUISE.md).
- **Who:** Yggdrasil Settings (Privacy, Peripherals > Microphone), Minos, the panel's Super+S recording; Sarina records the
  private microphone like every app.
- **Where:** `rust/scrub`, `rust/scrub-ladspa`, `packaging/privacy/`.

## What an OS sets for Heimdall: `defaults-off`, `security-tools`, `pkgscan-skip.d`

- **What:** `/etc/heimdall/defaults-off` makes the install hook (`heimdall-enable-defaults`) leave Heimdall off
  (`--force` switches it on anyway). When pacman was killed before that hook, the next upgrade switches Heimdall on
  (`--if-missed`, 2026-12-30: only when all its units are off and `/var/lib/heimdall` was never made; `defaults-off` counts
  there too). Each upgrade also starts a path unit of Heimdall's again that is on and had failed (2026-12-31). `/etc/heimdall/security-tools` lists the security tools whose activity the tool rules
  summarise instead of alerting on. [TOOL_RULES.md](TOOL_RULES.md), [STANDALONE.md](STANDALONE.md).
  `/etc/heimdall/pkgscan-skip.d/*.conf` (2026-12-02, LYK-44): the packages the package scan (`heimdalld pkgscan run`)
  leaves out, one package name or pattern a line (`*` any run of characters, `?` one; letters, digits and `@._+-`
  otherwise; at least one of those), `#` starting a comment; files read in name order, only those ending in `.conf`. A
  file counts only when it and the folder are root's and writable by root alone, and it is a plain file (not a link);
  otherwise the journal says `PATH is ignored: WHY` and the packages are scanned. A line that is no rule is said
  (`FILE:LINE: "TEXT" is not a package name or pattern ...; ignored`). The scan's summary line ends its counts with
  `; skipped N by rule: NAME, NAME` (each package named); such a package is not given to ClamAV, not remembered as
  scanned and not left pending. [IMMUNITY.md](IMMUNITY.md), "Packages left out by rule".
- **Who:** LykanOS ships `defaults-off`, `security-tools` and `pkgscan-skip.d/lykanos.conf`; Labyrinth OS's first boot
  and LykanOS's image build run `heimdall-enable-defaults` (paths, output and exit codes stable).
- **Where:** `rust/heimdall/src/cli/shtools.rs` (enable-defaults), `toolrules.rs`, `cli/pkgscan.rs` (`SkipRules`).

## Mesh (Heimdall to Heimdall)

- **What:** peers POST `/mesh/v1/alerts` over mutual TLS 1.3 (enrolled ed25519 keys only) on `mesh_listen` (port 8931, on
  my own WireGuard or LAN address, never a wildcard). Off by default. [MESH.md](MESH.md).
- **Who:** Heimdall on my other computers.
- **Where:** `rust/heimdall/src/mesh.rs`, `cli/mesh.rs`.
