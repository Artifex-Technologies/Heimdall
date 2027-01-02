# What Heimdall does

Every detector and protection, with the page that has the details. The short version is the [README](../README.md).

## The AI agent's behaviour

| Detector | Catches |
| --- | --- |
| `injection-phrase` | Text that reads as an instruction override ("ignore all previous instructions", "you are now...") |
| `credential-shape` | Private keys, cloud and API tokens, password-looking assignments |
| `invisible-unicode` | Zero-width, bidi-override and tag characters that hide instructions from a human reader |
| `agent-watermark` | Hidden marks in a file an AI agent wrote: invisible characters, variation selectors, look-alike letters from another alphabet, trailing whitespace that spells something |
| `permission-escalation` | A session reporting permission denials (critical from 3) |
| `session-burst` | An abnormally high rate of new sessions (leaky bucket, CrowdSec-style) |

**Governance.** `POST /v1/review` runs the same injection, credential and invisible-Unicode checks on text Sarina is about to
store, and answers allow or deny. Sarina asks when `HEIMDALL_REVIEW_URL` is set. It fails open when Heimdall is not there; an
actual deny is respected. Every review is logged as an alert.

## Trust: the AI's behaviour files, signed by the owner ([TRUST.md](TRUST.md))

Sarina's rules, tool connections, skills and agent profiles are plain files. Most are writable by the user's account, so any
program running as the user could change how Sarina behaves. The owner keeps a list of the approved content, signed with a key only
root can read. Heimdall then raises a critical alert for any change, planted file or deletion that does not match (an approved
change is info). In enforce mode Sarina also refuses unapproved files. Every signed version is kept as a known-good copy, which
`heimdalld trust restore` puts back.

**Off by default** (`heimdalld trust mode off`), while Sarina and Heimdall are still being trained.

## Containment: stopping a compromised AI agent ([CONTAIN.md](CONTAIN.md))

Each step goes further only when the step before did not hold:

0. **Evidence.** Heimdall saves what it needs to learn what happened, in a root-only folder, and lets Sarina run on
   for it for five seconds at most:
   - every process (Sarina's with the hash of the program that is really running);
   - connections, the graphics card and the loaded models;
   - the last hour of logs and Sarina's newest sessions;
   - copies of the behaviour files that are not as approved.
1. **Contain.** A lock (`/etc/heimdall/contained`) keeps Sarina from starting, also after a restart. Then Sarina's service and processes
   are stopped and the models are unloaded from the graphics card.
2. **Check.** A minute later: is anything back?
3. **Emergency, the last resort.** The approved files are restored. The login screen, the model server and everything on the
   graphics card are stopped. The card is reset and the computer restarts. The lock stays.

The owner releases Sarina in Settings > Security ("Restore and release", password asked) or with `sudo heimdalld contain release`.
The daemon only writes a request; a root unit (`heimdall-contain.path`) acts on it. **Automatic containment and the automatic
emergency are both off** until `/etc/heimdall/contain.json` switches them on.

## Quarantine and immunity ([IMMUNITY.md](IMMUNITY.md))

ClamAV is the reference: the signatures the world shares. Immunity is what Heimdall learns on top of it.

- **Held.** A suspicious file is moved into a root-only quarantine and ClamAV is asked at once. If ClamAV knows it, it is
  malware and stays held. If not, it is held and the owner is told. Heimdall also writes a report by reading the file, never
  running it: its kind, entropy, its ELF header for a program, the strings that stand out, and the first lines of a text file.
  Sarina reads the report and gives the owner an analysis (one Heimdall asks for by itself waits while a conversation with
  Sarina is open, ten minutes at most; one the owner asks for runs at once).
- **Judged.** The owner can **Release** it (put back exactly as it was) or mark **It's malware**. Heimdall releases a file by
  itself only on proof that it was there before: the owner's signature, or its root-only daily **inventory** of the programs
  outside the packages, which must have seen exactly this file a day or more earlier. A request to release (from Sarina when a
  program that was there before breaks, or from anyone) only names the file; root checks the proof.
- **Learned.** Malware ClamAV does not know gets a fingerprint in `/var/lib/clamav/heimdall-immunity.hsb`, which ClamAV loads
  with its own database. Every scan from then on catches any copy of it.

Never moved: anything under `/usr`, `/boot`, `/proc`, `/sys`, `/dev` or `/run`, and any file an installed package owns.
`heimdalld scan-files` scans folders with ClamAV for the desktop (the downloads watch, Settings' scan).

## Known holes and safer settings ([AUDITS.md](AUDITS.md))

| Detector | Catches |
| --- | --- |
| `package-vulnerability` | An installed package version with a known vulnerability (Arch's security tracker, daily), with the fixed version and the update command |
| `kernel-vulnerability` | An installed kernel with known holes that a newer kernel fixes (the kernel CVE team's records from osv.dev, and CISA's list of vulnerabilities exploited in the wild, weekly). Critical only for an exploited hole in the running kernel |
| `package-malware` | A file a package pacman installed or upgraded that ClamAV knows (the package scan: a pacman hook queues the names, a root unit scans the files after the transaction, at idle priority and after any game; [IMMUNITY.md](IMMUNITY.md)); critical, with the package, its version, the file and the signature |
| `hardening` | A setting that leaves a known kind of hole open where closing it costs nothing noticeable (a world-writable `/dev/kvm`, nested KVM, a few kernel settings, an SSH server that takes passwords, Bluetooth without address privacy), with the exact fix; critical only for the SSHole build of sshd (CVE-2026-123158). Nothing is changed by itself |

`GET /v1/audit` answers what is open right now. Sarina's security advisor reads it and proposes the fixes to the owner in
order. `sudo heimdalld kernel-check` lists the holes per kernel.

## The computer and its network

| Detector | Catches |
| --- | --- |
| `file-integrity` | A watched file (`fim_paths`, and the agents' files when trust is on) changed, created, deleted, or replaced by something that is no plain file (a named pipe, a folder, a link that leads nowhere); a link laid into a watched folder |
| `resource-pressure` | Memory or load crossed a threshold; cleared only 5 points (memory) or a fifth (load) under it, so a value hovering at the threshold alerts once |
| `baseline-drift` | A telemetry value that is an outlier against this computer's own learned normal range (streaming statistics, not a model); cleared only under three quarters of the threshold |
| `network-exposure` | An ecosystem port (8765, 8899, 44700, 8930) bound or reached from somewhere other than loopback |
| `connection-watch` | Each program's first connection to a new destination, each new address a server here takes a connection from (on that port), and any connection to or from an address on a threat list (Spamhaus DROP, FireHOL Level 1, Emerging Threats): critical, with the `ufw` command to cut it off. With names beside addresses switched on (`sudo heimdalld dns-names on`, off by default; DNS then waits for Heimdall to read the DNS cache's log, [ARCHITECTURE.md](ARCHITECTURE.md)), the name a program looked up is kept beside the address in memory only, never in an alert |
| `inbound` | Failed SSH logins from one address, port scans, an address the firewall keeps blocking |
| `crossview` | A process or socket hidden the way rootkits hide them: a PID the cgroups list and `/proc/PID` answers for but `/proc`'s listing leaves out, or a listening TCP or a UDP socket the kernel's socket table gives (netlink, what `ss` reads) but `/proc/net` leaves out; compared every five minutes, reported when it stays hidden on two looks in a row; critical |
| `wifi-safety` | The verdict on each Wi-Fi network joined: encryption, evil twins, sign-in pages, ARP and DNS spoofing, untrusted certificates, injected pages; "protected" (info) when other devices can see the computer but verified protections cover it |

- **Where an address belongs.** Every remote address is named with its country and network from an offline IP database
  (IPinfo Lite or DB-IP Lite). Nothing is looked up online.
- **Wi-Fi guard ([WIFI_TRUST.md](WIFI_TRUST.md)).** `heimdall-wifi-guard` keeps the computer quiet on every network
  but home: no announcing (its own nftables table, in place from power-on, drops mDNS, LLMNR, SSDP, NetBIOS, WS-Discovery,
  KDE Connect, Syncthing, Steam and Dropbox discovery out on Wi-Fi, while Avahi keeps running), no name sent, a hardware
  address of its own per network (the same each time, or a new one each connection with `address random`), and a VPN with a
  kill switch if one is set up. `trust` marks a network trusted: no more "untrusted" notices, every protection kept,
  recognized by its password, so a phone hotspot stays trusted. `trust --home` is the separate choice to open up (device
  list, discovery, no VPN); `discoverable on` lets the computer announce itself on one network whatever its level, every
  other protection kept. A device on the network itself starting a connection to this computer, sending it a packet or
  pinging it over Wi-Fi is a `lan-watch` warning on every network but home (with heimdalld's firewall watch on). On every
  Wi-Fi network, trusted and home ones too, TCP timestamps are off and Bluetooth is not discoverable (paired devices still
  connect), both put back afterwards. On untrusted and trusted ones where the VPN's lockdown does not hold, NetworkManager's
  plain-HTTP online check runs at connect (a sign-in page is still found) and is off once the network is online, not every few
  minutes; home keeps it as it is (the network icon shows an outage, and NetworkManager moves to a link with internet), and
  wired networks keep all three as they are. A saved hidden network, whose name the computer then calls everywhere, is told
  once.
- **No network before a sign-in ([NET_GATE.md](NET_GATE.md)).** One switch, changed with the administrator's
  password: with it off, no saved network (Wi-Fi or Ethernet) comes up from power-on until a person signs in, and networking
  goes off again when the last one signs out. `heimdall-net-gate` holds NetworkManager's own switch at boot and on every
  sign-in and sign-out, acts on a change only (networking switched off by hand stays off) and keeps no program running. A
  full or read-only disk does not open it: what the disk does not take is kept in memory, and whoever signs in is told.
  A computer whose own disk is on the network (iSCSI, NVMe over TCP, NFS) keeps that one connection, limited to the disk's
  server by a firewall table.
- **A second router ([WIFI_TRUST.md](WIFI_TRUST.md), "A second router").** On every network, wired too: a DHCP
  server other than the one that answered first (or than the one a trusted network remembers), another device announcing
  itself as the IPv6 router, a new IPv6 prefix in the middle of a connection, or IPv6 appearing on a network that never had
  it. A `lan-watch` warning (critical where it contradicts what a trusted network remembers), with a confidence; nothing is
  blocked and nothing is sent.
- **DNS block list.** NetworkManager's local DNS cache refuses malware, phishing and scam domains, updated daily.
- **Limbo.** Heimdall reads Limbo's audit log. With `limbo_auto_quarantine`, it restricts a guest that misbehaves and attaches
  Sarina's advisory (which waits while a conversation with Sarina is open, ten minutes at most; a critical alert's never
  waits). It can tighten a guest but never loosen one. Detectors: `limbo-guest` (a guest started without its
  firewall, or the firewall removed under it; also when another program took it away and Limbo loaded it again), `limbo-network` (a guest reaching for this computer or the home network:
  critical; a scan or IPv6: warning; reaching for this computer, the home network, or scanning also restricts it) and
  `limbo-exchange` (a guest tried to hand out a file ClamAV knows: warning; the guest is restricted and root keeps a copy by
  itself, or by hand with `sudo heimdalld immunity take-limbo SHA256`). Normal guest traffic (`net.flow`) is never an alert.
- **Device list ([DEVICES.md](DEVICES.md)).** On a network you trust, `heimdalld lan scan` (every 5 minutes, its own
  sandboxed unit) lists the devices on it: what each one is, who made it, its name, first and last seen. A device new to the
  network is a `lan-watch` warning; a known device's address answered by another device (ARP spoofing a device) is critical.
  Settings shows the list under Wi-Fi & network > Devices, where a wrong guess of what a device is can be corrected
  (`heimdalld lan kind`).
- **Wi-Fi checks ([WIFI_HEALTH.md](WIFI_HEALTH.md)).** `heimdalld wifi-health` measures the connection for about ten
  seconds and names the likely cause of slow Wi-Fi: weak signal, crowded channel, other devices, the router, or the internet
  provider. `--speed` adds a download test. It changes nothing, and any user may run it.
- **Verdicts.** Before a finding becomes an alert, `rust/heimdall/src/verify.rs` tries to disprove it separately from the detector:
  `confirmed`, `needs_validation` or `rejected` (a documentation example key drops to info). A verdict never raises a severity.
- **Maintenance windows.** `heimdalld maintenance on --for 2h --reason ...` (root, at most 4 h) turns routine alerts into info
  while the owner works on the system.

## Location sounds ([LOCATION_SOUNDS.md](LOCATION_SOUNDS.md))

An aircraft nobody can hear leaves a Doppler-gliding tone that, matched against public flight tracks, places a recording to
within a few hundred metres; mains hum dates it and names the power grid. **The private microphone** scrubs both from the
microphone as it is recorded (21 ms added, 1.4 % of a desktop core) and WirePlumber makes it the input every app records:
calls in the browser, Teams, Zoom, Webex, Discord, and every recording. `heimdall-private-mic on|off` (Settings > Security >
Privacy) switches it. **`heimdall-scrub IN OUT`** writes a scrubbed copy of an audio file or a video (video untouched,
metadata removed). Speech and everything above 2 kHz are kept. Both are the package `heimdall-private-mic-git`, which every
Labyrinth OS and LykanOS install has, with or without Heimdall. A Rust rewrite of
[flyover-scrub](https://github.com/lizTheDeveloper/flyover-scrub) (MIT).

## Disguise my voice ([VOICE_DISGUISE.md](VOICE_DISGUISE.md))

Off by default. On, the private microphone (after the scrub) shifts my voice's pitch and formants, with a little variation
per session, so it is not recognised at a casual listen: `heimdall-private-mic disguise lower|higher|off` (Settings >
Security > Privacy), or `heimdall-scrub --disguise lower IN OUT` for a file. Light signal processing (TD-PSOLA): 32 ms added,
0.7 % of a desktop core. A determined listener can partly undo it; it never claims more.

## The privacy pack ([PRIVACY_PACK.md](PRIVACY_PACK.md))

Files that give you away, on by default. **The downloads guard** (`heimdall-fileguard`, a user service) watches the download
folder and the torrent clients' folders (Deluge, qBittorrent, Transmission) and, when a file is finished, says so if it would
contact a server as soon as it is opened: an Office document's remote template or picture, a PDF that opens a web address by
itself, an SVG or web page loading from outside, a playlist on a server, a shortcut, such files inside a ZIP. It never
changes the file (a torrent keeps seeding). **Remove hidden info** (`heimdall-strip IN [OUT]`, Minos' right-click menu) writes
"name (clean).ext" without the GPS position, camera, author, company, template path and the rest: JPEG, PNG, WebP, HEIC,
TIFF, PDF, Office, OpenDocument, ZIP, MP3, FLAC, WAV and plain text by its own code, videos with ffmpeg (streams copied). A shared
**look-alike check** flags names that imitate others ("Vivаldi" with a Cyrillic а). Same package as the private microphone.
