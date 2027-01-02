# Sarina integration failures: runbook

For an operator or the Sarina agent. Heimdall touches Sarina in three ways; each
can fail without ever stopping Heimdall's detection loop.

| Path | Direction | Code prefix |
| --- | --- | --- |
| Advisory consultation after a Limbo quarantine (`internal/response`) | Heimdall -> `sarina-service` (`sarina_url`, loopback) | `sarina_*` |
| Reading Sarina's session files (`internal/sources/agentsource`) | Heimdall reads `<agent_session_dir>/agent/*.json` | `agent_session_*` |
| Memory-write review (`internal/governance`, `POST /v1/review`) | Sarina -> Heimdall (`api_addr`, default `127.0.0.1:8930`) | none; Sarina fails open |

Every failure is written to Heimdall's own alert stream (stdout, `alert_log_path`,
`GET /v1/alerts`) as an alert with `detector_id: "integration"`, `severity:
"warning"`, and `fields.error_code` / `fields.remedy`. The `summary` reads
`<code>: <what happened> (remedy: <next step>)`. Find them with:

```bash
curl -s 'http://127.0.0.1:8930/v1/alerts?n=500' | grep -o '"error_code":"[a-z_]*"'
grep '"detector_id":"integration"' /var/log/heimdall/alerts.jsonl   # path = alert_log_path
```

An advisory failure never costs the quarantine: the guest is already
restricted and the human still gets the evidence; only Sarina's opinion is
missing.

## Limbo quarantine (control socket)

The alert that triggers a quarantine is always stored first. The request is then
queued and run in the background: `Write` never waits for Limbo, so a hung Limbo
socket cannot stall the detection loop. Rules:

- **Queue, not drop.** Each call has a 10 s budget, the connect included (Limbo may have more callers waiting than it takes). At most 8 Limbo calls run at once; further requests wait
  in a pending queue and are all eventually sent. Triggers are coalesced per
  guest (one pending request per guest; a repeat while queued is merged, a repeat
  while its call is in flight is logged), so the queue is bounded by the number
  of guests. A hard cap of 1024 distinct waiting guests exists as a sanity
  limit; beyond it the request is recorded as `limbo_quarantine_overflow`.
- **No thread to be had.** Each call runs on a thread of its own. When the computer gives none (its limit, or no memory),
  the request stays in the queue and is tried again, a second later at most; when there is still none, the queue's own
  thread, there since heimdalld started, makes the calls itself, one guest after the other without a pause, and raises
  `limbo_quarantine_no_thread` for each. Sarina's advisory is skipped then (`sarina_busy`, with the reason). Up to
  2027-01-01 such a request was lost, its guest counted as in flight until the next restart, and every later alert about it
  was put with a call that did not exist.
- **Order** is deterministic and involves no model: highest alert severity first,
  then oldest first. A repeat trigger for a queued guest merges its event kinds
  into the request (Limbo's reason/evidence list them) and raises its priority if
  the new alert is more severe; it never lowers it.
- **Re-check before sending.** Immediately before the call Heimdall skips the
  request and records `quarantine_skipped` (with the reason and `queue_wait`) if:
  a later Limbo event for the guest shows `guest.stop` (guest gone) or
  `policy.apply` (condition cleared) after the trigger; or Limbo's read-only
  `GET /v1/quarantine` on the control socket shows a holding record (status
  `open` or `dangerous`) at level `isolate`, or at `restrict` opened *after* the
  trigger (a restrict hold older than the trigger may predate the change that
  triggered it, so the request is still sent to re-assert it). If the status
  cannot be determined (error, timeout, no `GET` support) the request is sent:
  the re-check fails toward acting.
- **Visibility.** Queue wait is sent to Limbo as evidence (`queue_wait`) and put
  on failure/skip alerts. A request waiting longer than 15 s
  (`limbo_quarantine_delay_seconds`) raises `limbo_quarantine_delayed` once.
  While more than 4 requests wait (`limbo_backlog_threshold`) a
  `limbo_quarantine_backlog` alert is raised at most once a minute; if Sarina is
  configured, ONE advisory (counts, guests, severities only) is requested for it
  and recorded as a separate `quarantine_backlog_advisory` alert marked
  `untrusted`. It is a note for a human: it never reorders, skips or acts.
- **Shutdown.** Heimdall stops accepting triggers, waits 3 s for the queue and
  in-flight calls, then cancels. Requests still queued are recorded as one
  `quarantine_not_completed_at_shutdown` alert naming the guests
  (`fields.guests`). Abandoned in-flight calls are still only logged. A trigger
  that arrives during shutdown is recorded the same way.

A successful quarantine is only logged, as before.

| Failure mode | Code | Symptom | How Heimdall detects it | Remedy |
| --- | --- | --- | --- | --- |
| Socket accepts but Limbo does not answer within 10 s | `limbo_quarantine_timeout` | guest alert stored, hold may not be in force | context deadline / client timeout | check `limbod` is not hung (`systemctl status limbo`); restrict the guest by hand meanwhile |
| Socket missing, refused, or wrong path | `limbo_unreachable` | guest alert stored, no quarantine | dial error | start Limbo; check `limbo_control_socket` |
| Limbo answered with an error or a malformed reply | `limbo_quarantine_failed` | guest alert stored, no quarantine | HTTP error or decode error; the message quotes Limbo's reason | `journalctl -u limbo`; restrict the guest by hand |
| A queued request has waited past `limbo_quarantine_delay_seconds` (default 15 s) | `limbo_quarantine_delayed` | guest alert stored, hold not yet requested (once per request; fields `guest`, `queue_wait`, `backlog`) | monitor tick over the pending queue | check `limbo_quarantine_timeout` / `limbo_unreachable` alerts and `systemctl status limbo`; restrict critical guests by hand |
| More than `limbo_backlog_threshold` (default 4) requests waiting | `limbo_quarantine_backlog` | many guests unrestricted while Limbo is slow (at most once a minute; fields `backlog`, `guests`, `in_flight`) | monitor tick | as above; optional Sarina note arrives as `quarantine_backlog_advisory` (untrusted, `fields.advisory`) |
| More than 1024 distinct guests waiting | `limbo_quarantine_overflow` | that guest was **not** queued | hard sanity cap | something is generating triggers for a huge number of guests; check Limbo; restrict the guest by hand |
| No thread could be started for a call, and on the next try (a second later at most) neither | `limbo_quarantine_no_thread` | none for the guest: it is quarantined all the same, one guest at a time; without an explanation or an advisory on the hold | the start of the thread is refused; the message has the system's reason | find what uses up the threads or the memory (`systemctl status heimdall`, `ps -eLf`); another alert says so if the guest could not be quarantined |
| Re-check found the request unnecessary | `quarantine_skipped` | no Limbo call; `fields.reason` says why (guest stopped, policy re-applied, already held at `isolate`, or at `restrict` after the trigger) | Limbo events seen after the trigger, plus a read-only `GET /v1/quarantine` | none needed if the guest is as restricted as intended |
| Heimdall shut down with requests still queued (or a trigger arrived during shutdown) | `quarantine_not_completed_at_shutdown` | guests never sent to Limbo (`fields.guests`) | pending queue non-empty after the 3 s grace | restrict those guests by hand with the Limbo CLI; Heimdall does not retry after restart |

Each is an integration alert (`detector_id: "integration"`, `fields.guest`,
`fields.error_code`, `fields.remedy`). A recorded-but-not-enforced hold
(`Applied: false`) is still only logged ("NOT enforced"). The human-visible
quarantine record is unchanged: source `heimdall:limbo-guest`, reason = the alert
summary, evidence = detector, event kind, alert time.

## Advisory consultation (Sarina service)

Behaviour that applies to all rows: session creation sends `tool_allowlist: []`;
evidence is sent only if the reply says `tools == 0`; the session is `DELETE`d
on every path (including errors and an already-expired context); a refused or
dropped connection is retried once after 2 s, nothing else is retried; at most
2 advisories run at once (a third is skipped as `sarina_busy`); one advisory has
a 3 minute budget and the HTTP client a 150 s timeout.

| Failure mode | Code | Symptom | How Heimdall detects it | Remedy |
| --- | --- | --- | --- | --- |
| Sarina down / restarting / wrong port | `sarina_unreachable` | quarantine exists, no advisory | connection error on both attempts | start `sarina-service`; check `sarina_url` |
| Slow model, chat exceeds budget | `sarina_timeout` | no advisory after ~2.5 min | client timeout or context deadline (not retried) | check the model server; Sarina keeps working on it, Heimdall has already `DELETE`d the session |
| Bad or missing token | `sarina_auth` | no advisory | HTTP 401 or 403 | set `sarina_token` or `HEIMDALL_SARINA_TOKEN` to Sarina's `SARINA_SERVICE_TOKEN` |
| Service ignores `tool_allowlist` (old build) or reports tools != 0 or omits `tools` | `sarina_contract_tools_nonzero` | no advisory; **no evidence was sent** | `tools` missing or not 0 in the create reply | upgrade `sarina-service`; verify with the create command below |
| Session evicted mid-conversation | `sarina_session_evicted` | no advisory | HTTP 404 on chat | transient (Sarina restart or `--max-sessions`); the next advisory opens a new session. Persistent: raise `--max-sessions` |
| Sarina internal error | `sarina_server_error` | no advisory | HTTP 5xx; the service's `detail` is quoted in the message | `journalctl -u sarina-service`; the message holds the reason |
| Malformed, truncated, empty or oversize reply; request rejected (4xx, e.g. `sarina_cwd` missing); unusable `session_id` | `sarina_bad_response` | no advisory | JSON decode error, empty `final_output`, body over 1 MiB, HTTP 4xx other than 401/403/404, `session_id` not `[A-Za-z0-9_-]{1,64}` | the message says which; check `sarina_cwd` exists, and that `sarina_url` is `sarina-service` and not another server |
| Model backend failed (HTTP 200 with `stop_reason: backend_error`) | `sarina_backend_error` | no advisory | `stop_reason` field | check `OPENAI_BASE_URL` and the model server |
| Too many advisories in flight, or no thread to be had for one | `sarina_busy` | advisory skipped | concurrency slot unavailable, or the start of the thread refused (the message says which) | wait; quarantine unaffected |
| Anything else in advisory code (including a panic) | `sarina_error` | no advisory | recovered panic | report as a Heimdall bug |

Replies longer than 16 KiB are truncated (valid UTF-8 boundary) and stored as an
advisory, labelled untrusted by Limbo's side.

### Commands to check

```bash
curl -s http://127.0.0.1:8899/healthz                       # {"status":"ok","active_sessions":N}
# Contract check. Expect {"session_id":"...","tools":0}. Anything else is sarina_contract_tools_nonzero.
curl -s -X POST http://127.0.0.1:8899/v1/sessions \
  -H "Authorization: Bearer $HEIMDALL_SARINA_TOKEN" -H 'Content-Type: application/json' \
  -d '{"cwd":"/var/lib/heimdall","tool_allowlist":[]}'
# 401 or 403 = sarina_auth. Clean up the test session:
curl -s -X DELETE http://127.0.0.1:8899/v1/sessions/<session_id> -H "Authorization: Bearer $HEIMDALL_SARINA_TOKEN"
journalctl -u sarina-service -n 50 --no-pager
journalctl -u heimdall -n 50 --no-pager | grep -i sarina
```

An empty `SARINA_SERVICE_TOKEN` means Sarina has auth off; a token set only on
Heimdall's side is harmless.

## Reading Sarina's session files

Heimdall reads a session when the kernel says it changed (inotify), looks at the
whole folder every 10 minutes, and polls every `poll_interval` only while the
folder cannot be watched (missing, unreadable, or no inotify watch left for it). A problem never stops the
reading, files that can be read are still scanned, and each distinct problem is
reported once per file version (a persistent directory error once until it
clears). A file whose permissions are fixed is read again at once.

| Failure mode | Code | Symptom | How Heimdall detects it | Remedy |
| --- | --- | --- | --- | --- |
| `agent_session_dir` missing, wrong, or not traversable | `agent_session_unreadable` | no agent alerts at all (looks like "clean") | `stat` of the directory fails | `ls -ld <dir>`; fix the config path or give heimdalld's user `x` on the path |
| A session file cannot be opened (permissions, it is a directory) | `agent_session_unreadable` | that session is not scanned | `ReadFile` error | `ls -l <file>`; grant heimdalld's group read |
| File is invalid JSON and has been unmodified for more than 5 s (damaged, or not Sarina's format) | `agent_session_malformed` | that session is not scanned | JSON decode error on a settled file | inspect the file; Sarina rewrites it on its next turn |
| A pipe, device, symbolic link or file over 32 MiB is named like a session (the folder is writable by more than Sarina) | `agent_session_not_a_file` | that entry is not read; the reader is not stalled or filled | file type and size checked on the open file, without following links | find out who made it (`ls -l`); remove it if it is not Sarina's |
| Message in a shape Heimdall cannot decode (a number, content as an array of parts, ...) | `agent_session_unknown_shape` | those messages are not scanned; the rest are | message is neither string nor `{role,content,tool_calls}` | Sarina's format changed: compare `docs/spec/01-agent-core.md` section 4.2 with `agentsource` and report it to Sarina's maintainers |
| Session file being written while read | none | none | invalid JSON on a file modified within 5 s: silently looked at again one `poll_interval` later | none needed |

`heimdalld scan` treats any of these as an incomplete audit: it prints
`heimdalld: warning: <code>: ...` and exits 2 even with no findings.

```bash
ls -ld /path/to/.port_sessions /path/to/.port_sessions/agent
ls -l /path/to/.port_sessions/agent | head
sudo -u heimdall head -c 300 /path/to/.port_sessions/agent/<id>.json   # can heimdalld's user read it?
python -c "import json,sys; json.load(open(sys.argv[1]))" /path/to/.port_sessions/agent/<id>.json
heimdalld scan --config /etc/heimdall/config.json                          # exit 2 + warnings = incomplete
```

## The file watch, and heimdalld itself

The watched files (`fim_paths`, and the agents' behaviour files while trust is on, [TRUST.md](TRUST.md)) are looked at every
30 s on a thread of their own, so nothing there holds up the rest of heimdalld. So are Sarina's sessions, the vaults and
Limbo's log, each on its own. A watched file that changed is an alert of the
detector `file-integrity`, and so is one that is no plain file any more. What the watch cannot do is an alert of these, each once
while it lasts (`fim.json` remembers it over a restart):

| Failure mode | Code | Symptom | How Heimdall detects it | Remedy |
| --- | --- | --- | --- | --- |
| A watched folder, one in it, or one on the way to a watched file cannot be read; or something else lies in a watched folder's place | `fim_unreadable` | what is in it is not watched | listing it fails, or it is no folder | let heimdalld's user read it, or take it off the list; if nobody meant to change it, find out who did |
| More than 5,000 files in a watched folder | `fim_too_many` | those past the limit are not watched, unless they were known before | counted, with links, pipes and folders that cannot be read | watch the files that matter by name, or a folder with fewer |
| A file or folder does not answer (a network drive, a dying disk) | `fim_look_hangs` | no change of a watched file is seen until it does; everything else goes on | the look has not come back after 5 minutes; told once an hour at most (another one within that hour is told at its end, if it still hangs), and the log says when it is back | see whether that drive answers; take what lies on it off the list |
| Sarina's sessions, a vault or Limbo's log lie on something that does not answer | `source_look_hangs` | nothing new from there is seen until it does; everything else goes on | as for the watched files: after 5 minutes, once an hour at most, and the log says when it is back | see whether that drive answers |
| heimdalld crashed, was killed, could not start one of its watches or the response to Limbo's guests, lost the reader of the DNS cache's names, or its loop stood still for 15 minutes and systemd ended it | `daemon_ended_unasked` | nothing was watched until systemd started it again | the file `running` beside the alert log is still there at the next start, and the heimdalld it names runs no more (not after a start of the computer; once an hour at most) | `journalctl -u heimdall -b`: `Failed with result 'watchdog'` means it stood still, `... couldn't start: ...` or `stopped reading ...` names what was missing |
| A vault's folder is not there, or is no folder heimdalld may read (a link in its place is not followed) | `vault_missing` | no note in it is checked | opening it fails, at the start or after something changed above it; told once an hour at most, and the log says when it is back | put it back, or let heimdalld's user read it, or correct `vault_dirs`. If it is meant to be away (a disk that is not plugged in), nothing: see below |
| The mesh's peers file is refused (not root's, writable by others, no valid JSON) or cannot be read, or an entry in it is no valid peer | `daemon_part_off` (`path` is `the mesh`) | nothing is sent to a peer and nothing received; of an invalid entry: that peer is left out | read at the start, also without `mesh_listen`. No such file is no error: there is no mesh | the alert names the file and the reason; `sudo heimdalld mesh list` shows who is in it. Then `sudo systemctl restart heimdall` |
| The same file is refused, cannot be read or has an invalid entry only after the start | `daemon_part_off` (`path` is `the mesh`) | no peer gets in (403, or cut off in the handshake); of an invalid entry: that peer does not. What is sent to the peers goes on | the file is read for every connection with `mesh_listen`, so it is seen when the next one comes. Told once for each cause while it lasts, and once an hour at most if it comes and goes; the log says when the file is in order again | correct the file; the next connection reads it, without a restart |
| A connection of the mesh gets no place: somebody has taken them all, from two addresses or more, or those of a peer's own address | `daemon_part_off` (`path` is `the mesh`) | a peer may be kept out for now; it tries again by itself | the connection is closed. Told once an hour at most; not when one address that is no peer's only has as many as it may ([MESH.md](MESH.md), "Limits") | let only your peers' addresses through the firewall to the port of `mesh_listen`; `sudo ss -tnp \| grep heimdalld` shows who is connected |
| A fault in heimdalld itself (a Rust panic) in one of the audits, in a detector, while the API or the mesh answers somebody, or while alerts are sent to a peer | `daemon_fault` (`path` says which) | that audit is missing until the next round (`package_audit_interval_hours`), that detector did not check that one event, that one caller or peer got no answer, or that peer misses at most 50 alerts | the fault is caught; of the API, the mesh's connections, each peer that is sent to and each detector told once an hour at most, and the log has every one | report it, with the lines that say `panicked` in `journalctl -u heimdall -b` |

`heimdalld scan` prints `heimdalld: warning: watched files: ...` for a watched file or folder it cannot read, `... vault: ...` for a
vault or a note it cannot read, and exits 2, unless it found something (1).

### A vault that is missing (HEI-148, 2027-01-01)

heimdalld does not ask again and again whether the folder is there. It watches the folders above it as far as they exist, and the
kernel's list of what is mounted, and a second after a change there it looks at the vaults as at a start: every note that is new
or changed since it was last read is checked. The same when a folder goes while heimdalld runs.

- **A disk that is plugged in or mounted later**, also one on the network: the vault is found when it is mounted, wherever that is.
  `vault_dirs` does not say that a vault lies on such a disk, so its absence is told like any other, and the alert names this
  reason. If the disk is mounted right at the vault's own path, an empty folder is left there without it: that is a vault
  without notes, and no alert.
- **When the kernel cannot say it**, everything is looked at every 10 minutes instead: when heimdalld's user may not list the nearest
  folder above (a home folder with mode 0711), or when a folder on the way is a link that leads nowhere yet.

### Why a fault in an audit, a detector, the API or the mesh does not end heimdalld

A fault in the loop or in a watch ends heimdalld, and systemd starts it again: without them nothing would be watched. An audit
that fails on a list would fail on it again at each start, and a caller of the API, a peer, or whoever writes what a detector
reads could end the whole watch again and again. So the fault ends the one audit, the one connection or the one look only: the
other audits have their turn, the next caller is answered, and the other detectors have the event.

The detector goes on with the next event and keeps what it remembers (HEI-149, 2027-01-01). That is counters, times and names, each
valid by itself wherever the fault stopped it. Made anew, it would forget which of Limbo's guests run without their policy, what
it has learned and what it has told, and whoever can cause the fault could have that wiped. What it was about to say of that
event is lost, and where a detector says a thing once an hour, it may stay silent about the same thing for that hour.

### When threads, descriptors, memory, inotify watches or disk space are used up

What protects must not be missing without a word (HEI-147, 2027-01-01). There are three ways, and which one it is depends on
what is left without the part:

- **heimdalld ends with 1, and systemd starts it again 5 seconds later**, when the response to Limbo's guests, the file
  watch, the reading of sessions, vaults and Limbo's log, or the reader of the DNS cache's names cannot start, or when that
  reader stops. Without these it would only look as if it watched, and the DNS cache would wait for its reader. The log says
  `... couldn't start: ...` (or `stopped reading the DNS cache's query log`), and the next start that gets further raises
  `daemon_ended_unasked`.
- **The rest runs on, and the part is tried again**, when the cause may last and another start would not help: another program
  has the API's port, the disk is full, a limit on inotify watches. Ending for these would leave the computer without any watch
  again and again.
- **systemd ends it**, when the running heimdalld has no file descriptor left. Its word to systemd needs one too, so after 15
  minutes without it systemd starts heimdalld again. The alert comes first.

When `fim.json` cannot be read for want of a descriptor or memory, the look at the watched files is put off until it can be (the log
says so each time): a look without it would take a file that changed while heimdalld was away as it is now.

| Failure mode | Code | Symptom | How Heimdall detects it | Remedy |
| --- | --- | --- | --- | --- |
| The status API (its port is taken, no thread) or the audits (no thread) cannot start; the mesh, a part of it, or the question to Tailscale cannot either (`path` says which) | `daemon_part_off` | API: the desktop shows no alerts, and Sarina's reviews fail open. Audits: no word of packages with known holes, old kernels and weak settings. Mesh: nothing is sent to a peer, or nothing received. Tailscale: no change of its settings is seen | the start is refused; told once | API and audits are tried again every minute, Tailscale every 5 minutes, the mesh at the next start: see what the message names (`ss -ltnp` for the port), then `sudo systemctl restart heimdall` |
| heimdalld can open no more files | `daemon_no_descriptors` | connections, listening programs, kernel modules and changed files are not seen | reading `/proc/meminfo` fails for want of a descriptor or memory; told once an hour at most | `sudo systemctl restart heimdall` (systemd does it after 15 minutes without a descriptor); if it comes back, report it with `sudo ls -l /proc/$(pidof heimdalld)/fd` |
| The alert log cannot be opened or written (a full disk, permissions) | `alert_log_unwritable` | alerts are missing in `alerts.jsonl`; the journal and the API have them | the write fails; told once an hour at most, with the number of missing alerts. The next alert is tried again, on a line of its own | make room, or let heimdalld's user write there; `journalctl -u heimdall` has the missing ones |
| A vault's folder cannot be watched or a note not be read, for want of inotify watches, descriptors or memory | `vault_watch_incomplete` | a changed note is seen up to 10 minutes late | adding the watch or opening the note fails; told once until the watch is whole again. Everything is looked at every 10 minutes meanwhile | fewer folders in `vault_dirs`, or a higher `fs.inotify.max_user_watches` |
| `journalctl` cannot start, or ends at once, twice in a row | `journal_unfollowed` | what the firewall blocks and who fails to sign in over SSH is not seen; nothing is lost, the next one that stays goes on at the same place | it ended within a minute and without a line; told once until a line comes or one stays longer | `journalctl -u heimdall \| grep 'firewall watch'` has what it said |
| No thread for a connection of the mesh | `daemon_part_off` (`path` is `the mesh`) | that connection is closed; the peer tries again by itself, after 5 seconds at first and 5 minutes at most | the start of the thread is refused; told once an hour at most | as for the API, the next line |
| No thread for a caller of the API | `api_no_thread` | that caller gets `503` and can ask again | the start of the thread is refused; told once an hour at most | find what uses up the threads or the memory (`systemctl status heimdall`, `ps -eLf`) |
| A request to root's unit cannot be written, or the switch for it not be read for want of a descriptor or memory (`request`: `contain`, `hold`, `copy`) | `root_request_failed` | the agents are not contained, the tool is not held, or no copy is made of a file Limbo holds | writing the request or reading the switch fails; told each time | by hand: `sudo heimdalld contain now` if the finding is right, or stop the tool. Containment is asked for again with the next such alert |

## Sarina consulting Heimdall (`POST /v1/review`)

Heimdall only answers; failures here show on Sarina's side (Sarina fails open on
absence and closed on `"deny"`). Check that Heimdall is up and the URL matches
Sarina's `SENTRY_REVIEW_URL`:

```bash
curl -s http://127.0.0.1:8930/healthz
curl -s -X POST http://127.0.0.1:8930/v1/review -H 'Content-Type: application/json' \
  -d '{"text":"remember the build command","kind":"memory"}'
```

## Who may use the API (`403 forbidden: this account isn't allowed to use Heimdall's API`)

Every endpoint but `/healthz` answers only root, Heimdall's own account, the accounts in `api_users` (default `sarina`) and
members of the groups in `api_groups` (default `wheel`). Heimdall reads the caller's account from the kernel's socket table
(`/proc/net/tcp`), so clients send nothing extra. A 403 with this text means the program runs as another account.

- Symptom on Sarina's side: a review that fails open, the doctor row `heimdall` saying the review URL answered 403.
- Symptom in Settings or the panel: no alerts, while `curl -s 127.0.0.1:8930/healthz` says `ok`.
- Check: `id` for the account the program runs as; `grep -E 'api_users|api_groups' /etc/heimdall/config.json`.
- Remedy: add the account to `api_users` (or it to a listed group), then `sudo systemctl restart heimdall`. Do not add
  accounts that run untrusted code (games, Limbo's guests' helpers, other people's accounts).
