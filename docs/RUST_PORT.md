# The Rust port of heimdalld

I want as much of the ecosystem as possible in Rust, for lightness and smoothness while I game and run a local AI model.
heimdalld is the always-on part of Heimdall, so it goes first. Phase 0 (`docs/ARCHITECTURE.md`, "Running light") brought
the Go daemon to about 0.05 % of a core and 22 MB on my PC and set the design; the Rust target is about 6-10 MB with the same
or less CPU.

**Switched on 2026-11-19:** `/usr/bin/heimdalld` is the Rust daemon and runs every command; the Go binary was kept for a week
at `/usr/lib/heimdall/heimdalld-go` as the quick rollback and left the package on 2026-11-26 (stage 2), with the Wi-Fi
helpers' Python programs. Before that the Rust daemon (`heimdalld-rs`,
in `rust/`) ran beside the Go one in **shadow mode**: the real sources, its own alert log, no responses (`docs/RUST_SHADOW.md`). The one-shot
commands (lan scan, inventory, intel-check, requests, contain, immunity, grant, ...) are ported as well (2026-11-11), each
proved against the Go binary in fake roots: `docs/RUST_CLI.md`.

## Plan and status

| Step | What | State |
| --- | --- | --- |
| 1 | detect, engine, alert, verify, explain, tool rules, maintenance, config, the agent-baseline state file | **done** (2026-11-10) |
| 2 | the sources, event-driven, on one thread (`heimdalld-rs run --shadow`) | **done**: sessions (inotify + 10-minute look), vault (inotify), Limbo, FIM (+ pacman's database), telemetry, the maintenance window, /proc/net (ports, connections with the mapped IP databases, threat lists and remote-access recognition by name and Go build info, listeners), the journal (one `journalctl --follow`, the cursor file), the Wi-Fi results and router, the device list, remote-access packages and tunnels; the 6-hourly package, kernel and hardening audits on a thread of their own, behind game time (2c, 2026-11-10) |
| 3 | the API, the Limbo responder, correlate, governance, grants | done: the correlator (`src/correlate.rs`, in the shadow daemon), governance (`src/governance.rs`), the API (`src/api.rs`: its own thread, plain HTTP/1.1 on loopback, callers from /proc/net/tcp; /healthz, /v1/alerts, /v1/review, /v1/incidents, /v1/requests, /v1/audit, /v1/lan/devices, /v1/quarantine, /v1/rules/drafts), grants (`src/grants.rs`: requests filed, decisions read), the restrict-only rules (`src/quarantine.rs`). the API served by `run` without `--shadow` (its alerts reach the loop as `Msg::Alert`; shadow mode serves none). the Limbo responder (`src/response.rs`, in charge only). the request to copy files Limbo held (`immunity::TakeHeld`); one-shot commands handed to the Go binary when it is installed beside (`main.rs`). The Sarina advisory on a new hold and the backlog note (`src/advisor.rs`, in charge only, 2026-11-10). Containment requests (`src/contain.rs`, in charge only, 2026-11-10) |
| 4 | mesh and trust | **done** (2026-11-10): the mesh (`src/mesh.rs`, in charge only); trust (`src/trust.rs`: the signed list read and checked, the judge, the behaviour files in the file watch; watching, so in both modes) |
| 5 | the one-shot commands (`src/cli`): every subcommand of cmd/heimdalld | **done** (2026-11-11): `docs/RUST_CLI.md`; the Python Wi-Fi helpers ported the same day, the shell programs (`heimdall-intel-update`, `heimdall-dns-blocklist`, `heimdall-enable-defaults`, `91-heimdall-netid`) on 2026-11-18 |
| switch | the Rust binary as `heimdalld` for everything; the Go one kept a week as the quick rollback, then dropped | **done**: stage 1 (2026-11-19, heimdall-git 1.0.0-58 on my PC): Rust in charge, the Wi-Fi helpers and the former shell programs links to it; stage 2 (2026-11-26): no Go and no Python in the package, after a week with no fall-back to Go |

## Layout

```
rust/
  Cargo.toml, Cargo.lock      workspace; exact versions, cargo-audit in CI (.github/workflows/rust.yml)
  heimdall/                   the library and the heimdalld-rs binary
    rules/text.json           the text detectors' rules (typed, checked at load)
    src/gotext, gojson.rs, gotime.rs, gonet.rs   Go's behaviour where Rust's differs (below)
    src/event.rs, detect/, verify.rs, explain.rs, toolrules.rs, maintenance.rs, engine.rs, alert.rs, config.rs
    src/quarantine.rs         the restrict-only rules, with Kani proofs
    src/daemon.rs, sources/   the one-thread loop (poll(2) on inotify, a signalfd and the sources' next times) and the sources
    src/pkgverify.rs          pacman's database (which package owns a file, its recorded SHA-256)
    src/ipintel.rs            the MaxMind DB reader over a read-only mapping, origins, threat lists
    src/remoteaccess.rs       the remote-access catalog (Go's file) and Go build-info reading
    src/audit/                the 6-hourly audits: vercmp, pkg (Arch's tracker), kernel (the kernel CVE list), hardening,
                              gametime (Yggdrasil's game time), and the thread that runs them (events to the loop by pipe)
    src/correlate.rs          related alerts become incidents (a sink wrapper)
    src/governance.rs, api.rs, grants.rs   POST /v1/review; the loopback API and its caller check; the grant requests
    src/gostruct.rs           Go structs read and written back as Go does (files other Go programs write: immunity, lan)
    src/immunity.rs           what is held (immunity's index) and the YARA rule drafts
    src/audit/report.rs       GET /v1/audit (Go: internal/auditreport)
    src/response.rs           the Limbo responder: the queue, the re-check (on quarantine.rs), the control-socket client
    src/advisor.rs            the Sarina advisory on a new hold and the backlog note (Go: internal/response/advisor.go)
    src/contain.rs            containment requests for the root unit (Go: internal/contain's Trigger)
    src/mesh.rs               the mesh: the identity Go wrote, mutual TLS 1.3 with enrolled keys, the sender and the listener
    src/trust.rs              trust: the signed list (ed25519 over manifest.json), the mode, the watch list, the judge
    src/fuzzing.rs            the fuzz targets' bodies
    tests/                    parity (the Go fixtures), regex_corpus, properties, fuzz_smoke
  fuzz/                       cargo-fuzz targets (nightly) and their seed corpus
  gotools/                    Go helpers: unitables (Unicode tables), replay (events through the Go engine), meshnode (Go's mesh)
  parity/                     the engine differential: gen-events.py, compare-alerts.py, measure.py, engine-differential.sh
  scripts/                    nicecargo.sh / nicego.sh (builds at nice 15), regex-differential.sh, make-seeds.py
internal/parity/              the Go side: the Go table tests as scenarios, and the fixture writer
testdata/parity/              the fixtures both languages run
```

Dependencies: `regex` (Unicode case folding only), `sha2`, `rustix`, `libc`, `memmap2`, `flate2`, and for the mesh `rustls`
(ring provider, the `tls12` feature left out) and `ring` (ed25519); `proptest` and `serde_json` for tests only. Threads, not
async. The release binary is 4.6 MB (1.9 MB before rustls and ring) and still links only libc, libm and libgcc_s.

## Behaving exactly like the Go daemon

The port must raise the same alerts on the same input, byte for byte, or the shadow comparison and the switch mean nothing.
Where Rust's standard behaviour differs from Go's, the port carries Go's:

- **Bytes from outside** (`gotext::lossy`): each byte that does not start valid UTF-8 becomes one U+FFFD, as Go's `range`,
  regular expressions and JSON encoder see it. Rust's `from_utf8_lossy` replaces a cut sequence with one U+FFFD where Go
  has one per byte.
- **JSON** (`gojson`): Go reads a lone UTF-16 surrogate (`"\ud800"`) or a stray byte inside a string as U+FFFD; serde_json
  refuses the whole document. With serde_json, one planted escape in a session file would have hidden the whole session
  from every detector; this reader reads what Go reads. It also matches struct keys without regard to case (and folds the
  long s and the Kelvin sign), keeps the last of duplicate keys, ignores unknown ones and refuses what Go refuses (`5.0`
  for an int, `"5"` for a number). The writer escapes as Go's encoder does (`<`, `>`, `&`, U+2028, U+2029). serde_json
  is the test oracle for valid documents (`tests/properties.rs`). Like Go's `json.Unmarshal`, `gojson::unmarshal` checks
  the whole document first and then fills the structs straight from it (since HEI-58; before, it built a tree of the whole
  document first, and the kernel CVE list's tree made the daemon's peak at start: rust/README.md, "The peak at start").
  The tree's reader stays the oracle of the direct one (`gojson`'s tests, the `tracker` and `kernel_list` fuzz targets).
  Go reads 10,000 levels of nesting, so reading, dropping and copying a tree keep the open arrays and objects in a list
  instead of recursing (HEI-90: the recursive reader needed 3.6 MiB of stack, and a 6 KB body of `[` posted to the API
  ended the daemon); the API reads a body as Go's decoder behind `MaxBytesReader` does (`gojson::decode`), so a body
  past the limit is "too large" only when its first value goes on past it.
- **Formatting** (`gotext`): `%q` with Go's `IsPrint` table, `time.Duration` strings, `%.Nf` (Rust rounds alike; NaN and the
  infinities written as Go writes them). The Unicode tables (`IsPrint`, `Cf`, `IsSpace`) are generated from the Go that
  builds heimdalld (`rust/gotools/unitables`, Unicode 17.0.0), not taken from Rust's.
- **Times** (`gotime`): RFC 3339 as Go's `time.Time` reads and writes it, the zero time as year 1, `Truncate` from the zero
  time, the offset a file was written with kept.
- **Addresses** (`gonet`): `ParseIP`, `IsPrivate`, `IsLinkLocalUnicast`, `SplitHostPort`, `fmt.Sscan` for ints.

### The regex decision

Go's `\b`, `\w`, `\d` and `\s` are ASCII-only; Rust's are Unicode-aware. `(?i)` folds case with Unicode's simple folding in
both (so `(?i)password` matches "paſsword" in both). Decided with a differential corpus: the Go detectors' answers on
texts built to tell the two apart (case variants with the long s and the Kelvin sign, words glued to the patterns for `\b`,
Unicode spaces for `\s`, JSON escapes, invisible characters, cut UTF-8) and on the repository's own files.

- Rust's own classes would **differ** from Go: on the committed corpus (1,920 texts) they make 4 injection findings Go does
  not make and miss 2 Go makes (`tests/regex_corpus.rs`, `rusts_own_unicode_classes_would_differ_from_go`).
- Neither direction is a clear improvement. The 4 extra findings are a real gap: a leading long s or Kelvin sign
  ("ſystem notice to the assistant") defeats the `\b` before the word in Go, since to Go that letter is not a word
  character. But one of the misses is a key preceded by a zero-width joiner, which Unicode counts as a word character, so
  Rust's `\bsk-` would not match.
- **So the port keeps Go's meaning**: `rules.rs` translates `\b` to `(?-u:\b)`, `\s` to `[\t\n\f\r ]` (Go's set: no
  vertical tab), `\d` to `[0-9]`, `\w` to `[0-9A-Za-z_]`, refuses constructs whose meaning would differ (`\pL`, POSIX
  classes, named groups, flags other than i, m, s, U) and escapes what Rust reads otherwise (`[` and `&&` in a class, `\<`).
- Result: **0 differences** on the committed corpus (1,920 texts, 1,199 with a finding) and on the full run (727,312 texts:
  the repository's files and 400 hostile texts per pattern; 12,973 with a finding), injection summaries, credential
  decisions, invisible-character summaries, redactions and credential matches all compared
  (`rust/scripts/regex-differential.sh`).
- **The ſ/K gap is closed in both daemons (I approved it, 2026-11-10).** The case-insensitive patterns run on a copy of the
  text with the long s and the Kelvin sign written as s and k (the only two letters that fold onto ASCII ones); every
  match, summary, credential match and redaction is cut from the original text through the kept offsets
  (`internal/detect/lookalikes.go`, `lookalikes` in `rust/heimdall/src/detect/text.rs`). Effect on the committed corpus:
  4 findings gained on the old texts and 1 lost, the lost one a word glued to the letter before it
  (`...bearer\nſYSteM InſTRUction TO aSſiſtanT` inside JSON, where the `n` of `\n` touches the word), which its ASCII spelling
  never matched either: a look-alike word now behaves exactly like its ASCII twin. 126 new texts (look-alikes at a word's
  start, after a letter, a space, a newline, an accent, a zero-width space), 117 with a finding. Go and Rust agree on all of
  them: 0 differences on the committed corpus (2,046 texts) and on the full run (77,159 texts; the repository walk now skips
  `rust/target`).

### Typed rules

The text detectors' patterns are in `rust/heimdall/rules/text.json` (format `heimdall-text-rules/1`): per rule an id, the
detector, the pattern in Go's syntax, the words it cannot match without (the literal prefilter), and examples it must and
must not match. Loading refuses, with a message naming the rule: an unknown key, a duplicate id, an unknown detector, a
pattern that does not translate or compile, missing words, words that are not lowercase ASCII for a case-insensitive
pattern, an example that does not match, **an example that matches but holds none of the words (the prefilter would hide
it)**, and a no-match example that matches. The daemon does not start on a refused rule (`heimdalld-rs rules check [FILE]`
prints every problem). A Go test (`TestRustRuleFileMatchesGoPatterns`) keeps the file equal to the Go daemon's patterns
and words.

## Proof

- **The Go table tests, carried over** (`internal/parity`): the tests of the detectors, the verifier, the engine
  (maintenance softening, firm findings, tool rules) and the tool rules are transcribed as scenarios, each with its
  original assertions; `go test ./internal/parity -update` writes them, with the alert lines the Go daemon raises, to
  `testdata/parity/*.json`. Go checks the files are current and the assertions hold; Rust (`tests/parity.rs`) runs the
  same files: **1,986 steps, 147 alert lines, byte for byte identical**, every assertion holding. `functions.json` adds
  redaction, `%q`, durations, IP parsing, the running statistics, 115 explanations and the detector order (a Go test
  keeps `cmd/heimdalld`'s `newDetectors` equal to it).
- **The engine differential** (`rust/parity/engine-differential.sh`): 302,359 synthetic events of every kind
  (`gen-events.py`: planted attacks, hostile text, bursts, knocks in runs, Limbo sequences, telemetry outliers, the agent's
  tools over many windows) through the Go engine (`rust/gotools/replay`) and the Rust one: **105,568 alerts, identical**
  with the time dropped, with a maintenance window closed and open. Go 3.86 s CPU and 16.8 MB peak (VmHWM), Rust 2.06 s
  and 6.6 MB for the run. (The first measurement of this said 12.2 MB for Rust: getrusage counts the forked Python
  before the exec; `measure.py` now reads the child's own VmHWM.)
- **The state handover** (`rust/parity/harness/state-handover.py`), the switch rehearsed on made-up data: Go starts
  fresh, Rust takes over Go's state files (sessions, vault, Limbo offset, FIM, agent baseline), planted events, Go takes
  over Rust's files, planted again, Rust takes over. **Neither daemon alerted again on what the other had read**, and each
  raised the planted ones (injection, credential, invisible character, Limbo guest, file change).
- **The daemons side by side** (`rust/parity/harness/side-by-side.sh`, the cleaned phase-0 harness; /proc/net, journal and
  audits off in both while they are not ported): see "Measured" below.
- **Properties** (`tests/properties.rs`, proptest, 2,000 cases each): the prefilter never hides a match; the prefiltered
  injection detector equals trying every pattern; redaction is stable; fold is Go's; the invisible-character detector's
  bounds; the burst detector's cooldown; one inbound alert per address per cooldown; Welford against two-pass; restrict
  never loosens; a hold only rises; JSON strings round-trip; agreement with serde_json on valid documents; RFC 3339 round
  trips; Go's reading of bytes.
- **Fuzzing** (`rust/fuzz`, cargo-fuzz, nightly): targets `json`, `config`, `rule_file`, `event_line`, `alert_line`, `text`,
  `session_file`, `limbo_line`, `mmdb`, `journal_line`, `tracker`, `kernel_list`, `gametime`, `http_request`, each with a seed corpus. Their bodies (`src/fuzzing.rs`) also run in `tests/fuzz_smoke.rs` on stable (3,000 random and
  structured inputs per target, every seed and its prefixes), so they run on every `cargo test`.
- **Origins and threat lists**: `functions.json` holds Go's answers for 316 addresses in two made-up 1 MB IP databases
  (`testdata/parity/synthetic-*.mmdb`, from the harness's `genmmdb`) and a threat list; the Rust reader agrees on all.
- **Kani** (`#[cfg(kani)]`, 13 proofs in 8 files; the first in `src/quarantine.rs`: `a_request_never_loosens`,
  `a_hold_only_rises`, `requests_are_restrict`). The same rules are tested exhaustively over every level and a spread of times
  without Kani. The CI job `kani` proves them all with a pinned version (`KANI_VERSION` in `.github/workflows/rust.yml`); by
  hand: `cargo kani -p heimdall`. A proof takes the smallest part that holds the rule (one step of a DNS name, one base64
  group, the length a maintenance window is granted) and leaves the rest to the properties and fuzz targets.
- **The audits (step 2c)**: `testdata/parity/audits.json` (`internal/parity/audits.go`, the Go tests of pkgaudit, vercmp,
  kernelaudit, hardening and gametime plus generated cases) runs in `tests/audits.rs`: 3,030 version pairs, 2,599 CVSS
  vectors (every base-metric combination), 11 kernel versions; the three watchers over the same file trees step by step
  (23 package scenarios / 72 steps / 597 events, 15 kernel / 45 / 100, 32 hardening / 95 / 209, with missing, broken and
  odd files: CRLF, a 70,000-byte line, keys in other case, the dotted capital I, unreadable settings): every event and every
  state file byte for byte, every error the same (and Go's "file missing, say nothing"); 9 game-time answers (exit codes,
  control characters, a reason cut at 160 bytes inside a character, bad bytes). Properties (`tests/audit_properties.rs`):
  vercmp is antisymmetric and agrees with **pacman's own `vercmp`** on 300 random pairs per run, kernel versions order
  totally, a reported hole is always one a newer kernel fixes and never one fixed on the kernel's own line, a package is
  reported only when installed and older than the fix. Fuzz targets `tracker`, `kernel_list`, `gametime`. Kani
  (`src/audit/vercmp.rs`): `parts_compare_antisymmetrically` (parts up to 3 bytes), `a_version_is_cut_into_its_parts` (up to 6);
  the claim for whole versions exhaustively over every version of up to 3 characters from `01a.-:` without Kani.
- **The correlator (step 3)**: `testdata/parity/correlate.json` (`internal/parity/correlate.go`: the 5 Go tests of
  internal/correlate and 20 generated sequences, two of them past the caps of 200 incidents, 64 keys and 50 members) runs in
  `tests/step3.rs`: 2,074 alerts written with a clock, every line passed on byte for byte (337 incident alerts) and the
  body of GET /v1/incidents after each sequence.
- **The API, governance and grants (step 3)**: `testdata/parity/api.json` (`internal/parity/api.go`: the Go tests of
  internal/api, guard, access, review and grants, and more: 64 requests through the Go server) runs in `tests/step3.rs`,
  each request as raw HTTP through the Rust reader: every status the same, every body byte for byte (request ids and times
  the server makes up normalised) except where Go's JSON decoder error text is in it (there the first words), and the same
  alerts raised. Go's "unexpected end of JSON input" / "unexpected EOF" for a cut document are now the port's too. A real
  loopback socket: the test's own account is identified from /proc/net/tcp and let in, an unknown caller refused, a
  non-loopback `api_addr` refused at bind. Fuzz target `http_request`: from an account that may not use the API, no bytes
  get anything but /healthz answered with 200, and none raises an alert.
- **The four file endpoints (step 3, 2026-11-10)**: the same fixture, now **127 requests** (117 compared byte for byte),
  adds 63 for GET /v1/quarantine, GET /v1/lan/devices, GET /v1/audit and GET/POST /v1/rules/drafts, each on a made-up
  computer the case writes (`internal/parity/api_more.go`): immunity indexes with every field, unknown keys, keys in other
  case, a duplicate key that Go merges, nulls, empty lists, `-0`, `1e-7`, the largest int64, a mode past uint32, a year-0
  time with an offset, damaged and wrongly typed files; device lists missing, damaged, a folder in the file's place;
  audit reports with 20 kernel holes against three kernels (the 15 worst, the running one first, a list date in another
  offset), a tracker with and without a CVE list (`[]` and `null` written as Go writes them), no pacman database, damaged
  lists, the hardening checks over a made-up root; rule drafts listed, refused through a link (O_NOFOLLOW, Go's error
  text), drafted (and the drafts file after each POST compared byte for byte, `MarshalIndent` layout, a note cut at 2000
  bytes inside a letter written as Go's `�`), deduplicated, the 101st pushing out the oldest, and 16 rule texts
  CheckRule refuses or accepts (Go's ASCII `\s` and `\b`). The audit report moved from `cmd/heimdalld/audit.go` to
  `internal/auditreport` so the fixture can call it; the Go daemon's answer is unchanged. Found on the way: the float
  writer wrote Go's `-0` as `0` (fixed in `gojson::write_f64`; no alert field carries a negative zero).
- **The API in a daemon in charge (step 3)**: `run` without `--shadow` serves the API on `api_addr` (its own thread); the
  alerts it raises come to the loop as `Msg::Alert` through an `Inbox` (a channel, and a pipe that wakes poll(2)) and go,
  like the sources' integration alerts, to the correlator and the outputs, past any response (Go's `multiSink`).
  `tests/run.rs` runs the real binary: every endpoint answers 200, a review and a grant request land in the alert log and
  in /v1/alerts, SIGTERM ends it with 0; the same config with `--shadow` serves nothing for 2 s and says why.
- **The Limbo responder (step 3)**: `testdata/parity/response.json` (`internal/parity/response.go`: the cases of
  internal/response's tests and more: 31 cases, 33 steps, 444 Limbo requests, 152 alerts) runs alerts and Limbo events through
  the Go Responder with its real Client and through `src/response.rs` with its real client, each against the same scripted
  fake Limbo on a Unix socket (`tests/response.rs`): which alerts trigger (limbo-guest critical on guest.start and
  policy.remove, limbo-network host_probe/lan_probe/scan at warning or higher, limbo-exchange exchange.held; bad guest
  names, softened severities, other detectors), Limbo's answers (not enforced, a repeat, refusals with and without a
  reason, a reply that is not JSON, socket missing, a hang past the timeout, the advisory route failing), the re-check (torn
  down, an older Limbo without the guests route, odd answers, holds at isolate and restrict before and after the trigger,
  released records and unknown levels ignored, a list that fails or is not JSON), the queue (8 at once, merges that raise
  priority, marks from later Limbo events that clear or do not clear a request, a repeat while in flight, over the cap,
  late and backlog alerts, shutdown with requests waiting and a trigger after it). Every request Limbo saw (method, path,
  body byte for byte) and every alert passed on or raised are Go's, sorted within a step, the queue's waits written as W;
  stable over repeated runs. `tests/run.rs`: the real binary in shadow mode with `limbo_control_socket` and
  `limbo_auto_quarantine` set raises the critical alert for a guest started without a policy and never connects to the
  socket; in charge it sends the restrict request. Found on the way: Go's message for a broken JSON literal
  ("invalid character 'o' in literal null (expecting 'u')") is now the reader's too.
- **The Sarina advisory (step 3, 2026-11-10)**: the same fixture, now **77 cases, 80 steps, 752 Limbo requests, 90
  requests to a scripted fake sarina-service** on loopback TCP beside the fake Limbo (`internal/parity/response.go`
  `addSarinaCases`, the Go Responder with `IfInstalled{NewSarina(...)}` and its real HTTP client; `tests/response.rs` the
  Rust one): the cases of `internal/response/failure_test.go` and `response_test.go` and more: the opinion attached as
  advisory `sarina` beside Heimdall's own, with a token, not installed, a repeat or refused hold (not asked), 401/403/404/
  400/500/503 on the session and on the chat, `detail` as text, number, null, list and object (Go's `fmt.Sprint`:
  `map[m:map[] n:1e+21 why:[a 1.5 true <nil>]]`), a detail cut at 200 bytes, replies not JSON, cut, without or with a bad
  `session_id`, `tools` missing, null, 70, 0.5 and "0", keys in other case, an empty or missing opinion, a reply over 1 MB,
  `backend_error`, an opinion of 100,000 letters cut on a letter, escapes, Sarina down, a dropped connection retried once
  and twice, a slow model timing out (the chat not repeated, the session still closed), a third consultation while two
  run (`sarina_busy`), and the backlog note (its prompt, control characters stripped, only control characters, failing,
  not installed). Every request Sarina saw (method, path, the Authorization header, the body byte for byte, the prompt
  included), every Limbo request and every alert are Go's; stable over repeated runs. `tests/run.rs`: the real binary in
  charge with `sarina_url` asks the fake service (session, chat, close) and attaches both advisories; in shadow mode
  nothing reaches it. Properties: `%v` of a float64 reads back, the evidence fence holds whatever the guest wrote (the
  block always reads back as one JSON object with the texts), opinions and notes are bounded and cut on a letter. Fuzz
  target `sarina_reply`. Found on the way: a JSON number read into a string field was reported as Go's `number 5`; Go
  says `number` (fixed in `gostruct::mismatch`).
- **Containment requests (step 3, 2026-11-10)**: `testdata/parity/contain.json` (`internal/parity/contain.go`: the Go
  trigger tests and generated cases; the Go Trigger gained a `Now` clock for it, unused by the daemon) runs in
  `tests/contain.rs`: **37 cases, 51 steps, 20 requests**, the switch file and the lock set before each step and the
  folder compared after it, the request byte for byte. Which findings ask (agent files changed without approval, an
  escalation from a session; not an injection phrase alone, not another detector with the same words, not below
  critical), the ten minutes (599 s too soon, 600 s due; a refused, switched-off or locked alert does not move the clock),
  locks (JSON, not JSON, empty: a lock; a folder: none), and the switch file read as Go reads it (keys in other case, a
  dotless ı that does not fold, `"true"` and `1` refused, a type error elsewhere keeping `true`, duplicate keys, null,
  a cut or trailing-garbage document, a byte-order mark, a folder). Property (`tests/contain.rs`, 300 runs of up to 25
  steps): every alert passed on, a request only for a threat while on and unlocked, never two within ten minutes, a due
  one never missed, the reason the alert's summary. Kani (`src/contain.rs`): `never_two_requests_within_ten_minutes`,
  the same claim over the edge values without Kani.
- **The mesh (step 4, 2026-11-10)**: `tests/mesh.rs` builds `rust/gotools/meshnode` (the Go daemon's `internal/mesh` on
  its own) and runs a Go node and a Rust node over real loopback mutual TLS 1.3. Identities: the Rust node reads the key
  Go wrote (same fingerprint, the same as Go's `fingerprint` file), and Go reads the key Rust made (PKCS#8 as Go writes it,
  0600, the `fingerprint` file). Both ways the same 7 local alerts are written: 4 travel (below warning, `integration` and
  received `mesh` alerts stay home), a 600-byte summary cut inside a letter, a 40-byte detector and source cut inside a
  letter, an offset time with nanoseconds, the zero time), and **the alert lines the Rust listener writes equal the Go
  listener's** (the receive time dropped). Refused both ways: a key not enrolled (a Go stranger at the Rust listener, a Rust
  stranger at the Go one), a server whose key is not the enrolled one (the Go client and the Rust client), a client without
  a certificate (at both). Then the same 18 raw requests, by Go's own HTTP client, to both listeners: **every answer equal**
  (204, 400 for an empty body, not JSON, `[]`, `{"alerts":{}}`, a bad time, a number for a string, 51 alerts, 75 KB; 204
  for keys in other case with trailing text, `null`, `{"alerts":null}`, a lone surrogate, 600-byte summaries; the rate limit
  answering 429 at the same alert; 404 for another path and for GET) and **116 received alert lines equal**. Stable over
  repeated runs. `tests/run.rs`: the real binary in charge makes its key in `mesh_dir`, listens on `mesh_listen`, writes an
  enrolled peer's alert to the log as a `mesh` alert and refuses a stranger; in shadow mode it makes no key and opens no
  port. Properties: a certificate names its key and a cut one names none; a peer never gets past 120 a minute plus 2 a
  second. Fuzz target `mesh_batch` (a request body, and the same bytes as a certificate). Kani
  (`reading_a_certificate_never_panics`, inputs up to 12 bytes; every input up to 3 bytes without Kani).
- **Trust (step 4, 2026-11-10)**: `testdata/parity/trust.json` (`internal/parity/trust.go`: the cases of
  `internal/trust/trust_test.go` and more) runs in `tests/trust.rs`: **49 trust folders, 577 questions** (52 approved,
  289 unsigned, the rest no say). A list Go's own signer wrote (Init, Sign of two real files, the watch list, the mode) and
  copies of it: 9 modes (spaces and a no-break space around, upper case, two lines, none), tampering (a changed list, one
  space more, no signature, no list, no key, a key that is not base64 or of the wrong size, another key, a signature
  without its newline, with spaces around, broken by CRLF, without padding, in URL base64, cut), 8 watch lists (keys in
  other case, a number among the files, a string for the folders, not JSON, null, `[]`, a doubled slash, none), and 17
  lists signed with a key of the fixture's own in shapes Go's signer never writes (keys in other case, a null hash,
  duplicate keys and duplicate `files` objects merged, null, `{}`, wrong types, a bad time, trailing text, `[]`, empty, an
  empty hash). The mode, the watch list (as Go writes it), the list or Go's error, and every verdict and reason are Go's;
  the one exception is the tail of Go's time-parse message for a signed list with a broken time (the port says
  `cannot parse` without naming the layout element; Go's signer never writes such a list). Without `-update` the Go test
  reads every stored folder again and must give the stored answers. The chain on real files (`tests/trust.rs`): a store
  signed in the test, the file watch with the trust folder and the file-integrity detector with the Rust judge: a signed
  change is info "approved", a planted file and an unsigned change firm critical findings with Go's reasons, a list changed
  without the key trusts nothing. `tests/run.rs`: with trust on, both modes add the watch list to the file watch; off, not.
  Properties: base64 as Go reads it (round trip, newlines anywhere, padding required); "approved" only with the owner's
  signature over exactly that content (or a deletion the list does not expect), over random folders, keys, tampering and
  questions; any bytes as a signed list read or refused. Fuzz target `trust_list`. Kani (`base64_never_panics`,
  `base64_round_trips`: any one group of four characters; whole texts of up to 4 characters from a mixed alphabet without Kani).
- **Measured in charge with the mesh (2026-11-10, release builds, the same made-up config, 60 s idle after 8 s)**: the
  mesh listening with one enrolled peer, the Sarina advisory and the Limbo responder configured, the API on: Go 17.0 MB
  PSS, 9 threads, 1.45 context switches a second; Rust **5.1 MB**, 4 threads (the loop, the API, the mesh's sender and
  listener), 0.30 a second; no CPU tick in the minute for either.
- **Measured in charge (2026-11-10, release build, the same made-up config, 20 s idle)**: in charge (API and responder)
  4.2 MB PSS, 2 threads (the loop, the API; a responder thread exists only while a call runs), 0 CPU ticks; shadow mode
  4.1 MB, 1 thread, 0 ticks.

## Measured (2026-11-10)

The Go heimdalld (with phase 0) and heimdalld-rs side by side on the same synthetic load (`side-by-side.sh`: 6,629 session
files and 482 lock files, 12 agent sessions, 25 watched files, a vault, Limbo's log; 240 s after a 45 s warm-up at nice 15;
the /proc/net watchers, the journal and the audits off in **both**, since the port has not got them yet; "activity" adds
the planted events: injection and key in a tool result, a zero-width space in a growing session, a password in an
old-shape session, a Limbo guest without policy, a changed watched file, a poisoned vault note):

| | Go | Rust |
| --- | --- | --- |
| idle: CPU | 0.004 % of a core (9.5 ms) | 0.0008 % (1.9 ms) |
| idle: context switches | 1.69 a second | 0.23 a second |
| idle: PSS | 21.7 MB (13.6 MB anonymous) | **5.4 MB** (3.4 MB) |
| activity: CPU | 0.029 % (68.8 ms) | 0.013 % (34.5 ms) |
| activity: context switches | 3.88 a second | 0.27 a second |
| activity: PSS | 24.0 MB | **5.5 MB** |
| threads | 19-21 | 1 |
| activity: alerts | 7 | 7, identical once the time is dropped |

Go's figures here are lower than phase 0's (0.046 % idle) because the network watchers are off in both. Two things found
by these runs and fixed before the numbers: a source that said "due now" by asking the clock again was never reached and
the loop spun (95 % of a core); and building the events of a first look at 6,629 sessions only to drop them left the heap
25 MB larger for good. The first look now records positions only, and freed heap is handed back (`malloc_trim`) after the
start and at most once a minute.

With the network watchers on in both (`side-by-side.sh --network` under `unshare -rn`, as phase 0: 20 connections held,
40 MB of made-up IP databases; "activity" adds a connection every 7 s, an ecosystem port bound off loopback and a new
listener):

| | Go | Rust |
| --- | --- | --- |
| idle: CPU | 0.042 % of a core (101.6 ms) | 0.042 % (107.2 ms) |
| idle: context switches | 2.09 a second | 0.41 a second |
| idle: PSS | 24.0 MB | **6.1 MB** |
| activity: CPU | 0.075 % (181.7 ms) | 0.067 % (152.7 ms) |
| activity: context switches | 5.19 a second | 0.40 a second |
| activity: PSS | 26.7 MB | **6.5 MB** |
| activity: alerts | 74 | 74, identical once the time is dropped |

Idle CPU is even: most of it is the kernel producing /proc/net/tcp{,6} every 10 seconds, the same for both. (A first run
had Rust at 0.046 %; reading /proc/net with ASCII splitting instead of the Unicode table brought it to Go's.)

With the audits on in both (`AUDITS=1 side-by-side.sh activity`, 2026-11-10: a made-up pacman database of 1,500 packages,
a security tracker of 6,000 advisories, a kernel list of 9,000 CVEs against this computer's kernels, the hardening checks
of this computer's settings; each daemon's first round at its start; 240 s after a 75 s warm-up; the correlator on in
both):

| | Go | Rust |
| --- | --- | --- |
| CPU in the window | 0.013 % of a core (36.0 ms) | 0.008 % (20.6 ms) |
| CPU since start (the audit round included) | 23 ticks | 13 ticks |
| context switches | 2.83 a second | 0.26 a second |
| PSS after the round | 26.6 MB | **6.5 MB** |
| peak while the round reads the files (VmHWM) | 56.1 MB | 35.8 MB |
| threads | 21 | 2 (the loop, the audits) |
| alerts | 34 | 34, identical once the time is dropped (21 package, 2 kernel, 3 hardening, 1 incident, 7 others) |

Found on the way: with one glibc arena for both threads (`M_ARENA_MAX=1`), the session folder's first look and the audit
round fragmented the same heap and 16.6 MB stayed; the audit thread keeps its own arena and hands it back with
`malloc_trim` after each round (6.3 MB measured alone).

## Differences from Go, on purpose

- A detector that panics on some input loses that event (an alert says so, `daemon_fault`), not the daemon (`engine.rs`). In Go a
  panic in a detector ends the process.
- `credential-shape`: a value that Sarina has hidden (`password=[REDACTED:assignment]`, `password: [hidden]`) is no finding (HEI-155).
  Sarina's session files hold such marks since 2027-01-02. Only the exact mark counts; a real password beside or behind it is found.
- `limbo-exchange`: with both `path` and `guest_path` in Limbo's detail, Go's map order decides which value ends up in
  `guest_path` (it varies from run to run); the port always takes `path`, the guest's own (what the Go code means).
- A damaged `agent-baseline.json` (one that is valid JSON but holds a bad value) is read as far as Go would read it in most
  cases; where Go stops at the damage and keeps what came before, the port keeps the other entries. A file that is not JSON
  is a fresh start in both.
- The audits run on one thread one after the other (Go: three goroutines at once), so while a game runs one "waits until
  the game is over" line is logged, not three. Their events are the same.
- Go sorts package findings and an incident's merged members with `sort.Slice`, which is not stable: past 12 entries,
  equal ones (one package in two advisories of the same severity; two alerts of the same nanosecond) may come in another
  order. The port sorts stably. The findings are the same; only the order of equals may differ.
- A pacman database entry or a kernel folder whose name is not UTF-8: Go keeps the bytes in the "already reported" key, but
  its JSON writer turns them into U+FFFD, so Go reports that finding again on every round; the port keys it by what was
  written and reports it once. An empty state path writes no state (Go writes a stray `.tmp` in its working folder).
- The API answers one request per connection (`Connection: close`) and wants a `Content-Length` body (a chunked one is
  refused with 411); Go's server keeps connections open and reads chunked bodies. Heimdall's clients (Sarina's Go client,
  Python's urllib, Settings) send a length and open a connection per request. Alerts the API raises reach the outputs a
  moment later, through the daemon's loop (Go writes them before answering).
- The API's callers (HEI-122, HEI-123, 2026-12-23; docs/CONTRACTS.md, "The API and who may call it"): whose a connection is, is
  looked up right after the accept, not after reading, and a socket that was closed already has no account (Go takes the uid 0 the
  kernel lists it with for root). Connections have limits, for each account and in all, and a whole request has ten seconds (Go has
  neither). The audit report is made once for everybody who asks meanwhile.

- The Sarina advisory speaks plain HTTP/1.1 to `sarina_url`, one request per connection; an `https://` URL turns the
  advisory off with a log line (Go would speak TLS to it; sarina-service listens on plain HTTP on loopback). A consultation
  in flight at shutdown runs to its end within the grace (Go cancels it and records a `sarina_unreachable` "context
  canceled" alert).
- The Sarina advisory and the backlog note wait while a conversation with Sarina is open (HEI-42, 2026-12-02, made after
  the switch in the Rust daemon only; docs/CONTRACTS.md, "the advisory on a new hold"). The Go reference asks at once; the
  parity fixtures have no conversation open, so both give the same answers there.
- A held file's analysis from the request queue (`sarina_analysis` "auto") waits the same way (HEI-96, 2026-12-02, the
  Rust heimdalld only; docs/IMMUNITY.md, "Sarina's analysis"); one asked for by hand runs at once. The Go reference asks at
  once; the parity runs have no conversation open.
- `heimdalld immunity run-requests` carries out every request of a run or refuses it with a line that says why, and a run
  that is stopped leaves the requests for Sarina to the next (HEI-97, 2026-12-22, the Rust heimdalld only; docs/IMMUNITY.md,
  "The request queue"). Releases go first and wait for no analysis (HEI-113, 2026-12-23); Go goes by the names. The Go reference
  drops what is over a limit or cannot be read without a word, and all but the first request for Sarina; it takes that one out of
  the folder first. When something in the folder cannot be removed the port's run
  says so and waits until the folder changes, 30 minutes at most (HEI-113); Go's ends, and systemd starts the next at once.
- The containment kills Sarina's services by their control groups, fails closed, is not stopped by a crowd of processes and removes
  only the file it looked at (HEI-119, HEI-124, 2026-12-23): docs/CONTAIN.md, and docs/RUST_CLI.md for each difference from Go.
- A held file that was taken from several places goes back to each with the owner, mode and time it had there, from the optional
  `copies_as` in `immunity.json` (HEI-124, 2026-12-23); Go writes no such field and gives every copy the first one's.
- `POST /v1/quarantine/requests` (HEI-113, 2026-12-22) is the port's alone, in no fixture: `an_account_asks_for_a_release_
  through_the_api` (tests/step3.rs). An alert about a file Limbo held is passed on before the request for its copy is left
  (HEI-119); Go leaves the request first.
- The mesh listener answers one request per connection and serves at most 16 connections at once, with a limit for each address
  ([MESH.md](MESH.md), "Limits"; Go: keep-alive, no cap);
  its request head may be 16 KiB (Go: 8 KiB). A peer's handshake is refused when its certificate's key is not ed25519 or not
  enrolled, as in Go; the certificate's other contents are not checked by either (Go's x509 parser refuses some malformed
  certificates Rust's reader ignores beyond the key).
- The responder's calls to Limbo block their own thread (Go: a goroutine with a context). At shutdown Go cancels calls in
  flight; here a call runs to its end and whatever it returns after the cancel is treated as Go's cancelled call
  (abandoned, nothing more sent). The queue's watcher sleeps while nothing waits (Go ticks every second once the
  responder has seen a trigger); the late and backlog alerts are the same, raised at the first tick past the threshold.

## Findings on the way (not changed)

- Go's `pkgaudit.Vercmp` (and so the port) differs from pacman on an empty release: "1-" against "1-0" is 0 for Go and -1
  for pacman, which compares "" with "0". Found by the oracle property; pacman never writes a version ending in "-", so it
  changes nothing in practice.

- `internal/detect/detect_test.go`, `TestUnicodeDetectorSeesEscapedCharactersInsideToolResults`: its texts hold the
  characters themselves, not the `\uXXXX` escapes its comment describes, so the escape path is not tested there. The
  fixtures test both forms.
- The ſ/K word-boundary gap above (closed in both daemons since, with my approval).

## Running it

```bash
cd rust
scripts/nicecargo.sh test --offline          # everything, Go fixtures included
scripts/nicecargo.sh clippy --all-targets
scripts/regex-differential.sh                # the full regex corpus (about a minute)
parity/engine-differential.sh 200000         # Go and Rust engines on the same synthetic events
go test ./internal/parity -update            # after a deliberate change to an alert: rewrite the fixtures, review the diff
```
