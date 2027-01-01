# Remote access watch

Malware that wants to stay on a computer usually brings its own way back in: a tunnel (ngrok, cloudflared, frp, chisel), a
mesh VPN (Tailscale, ZeroTier, Netbird), a remote desktop (AnyDesk, RustDesk, Sunshine, a VNC server) or a command-and-control implant
(Sliver, Merlin). Heimdall watches for all of these whether or not the owner ever installed one, and says which tool it is.

## What is watched (phase 1)

| Signal | How | Cost |
|---|---|---|
| A package of a known tool is installed | `rasource` reads the names in `/var/lib/pacman/local` when that folder changes | one `stat` every 15 s |
| A tool's network interface appears (`tailscale0`, `zt*`, `wt0`, ...) | `rasource` lists `/sys/class/net` | one `readdir` every 15 s |
| A new WireGuard or tun interface no catalog entry explains | same; interfaces present at start count as the computer's own | same |
| A program of a known tool makes a connection | `ConnWatcher` names the program behind each new connection (`/proc/PID/exe`); a connection it accepted is new once per port and address (a client reconnecting from a new source port is not, HEI-4) | only on new connections |
| The same, renamed (`systemd-helper` that is really chisel) | Go build info in the binary (`debug/buildinfo`), cached by path, file, size and time. The Rust heimdalld reads the program that runs (`/proc/PID/exe`), also in a container or when its file was deleted; after the process has ended, the file at its path | read once per binary |

The catalog is `internal/remoteaccess/remote-access.json`, built into heimdalld. Each entry gives package names, program
names, interface patterns, Go module paths and a kind (`mesh-vpn`, `tunnel`, `remote-desktop`, `anonymizer`, `c2`).

## The kernel's side (phase 2, HEI-12)

A way in does not need a program with an open port. `rasource` also looks, every 15 seconds, at:

| Signal | How | Alert |
|---|---|---|
| A kernel module that makes the kernel itself serve the network is loaded: ksmbd (SMB), nfsd (NFS), an NVMe over Fabrics or iSCSI target, USB/IP (`usbip_host`), RDS | one read of `/proc/modules`, matched against the catalog's `modules` (kind `kernel`); one loaded before Heimdall started counts too | **critical** unless approved (`heimdalld remote approve ksmbd`), then info |
| A program holds a raw packet socket: it sees every packet and can wait for a secret one with no open port, as BPFDoor does | `/proc/net/packet`; the owner is looked up (a walk of `/proc/*/fd`) only for a socket not seen before | **warning**, except the usual holders: DHCP clients and servers, Wi-Fi supplicants, packet captures (`tcpdump`, `dumpcap`, ...), `nmap`, `arp-scan`, `lldpd` |
| An eBPF program attached to a network interface: on its XDP hook, or a tc `bpf` filter on its ingress or egress (HEI-78); it sees every packet before the firewall and can wait for a secret one | rtnetlink's dumps, as `ip link` and `tc filter show` make them, without privilege: each link's `IFLA_XDP`, and the `bpf` filters of interfaces that have an ingress or clsact hook | **warning**, once while it stays attached (the program's id, hook and name) |
| A shell (`sh`, `bash`, `dash`, `zsh`, ...) whose input is a TCP or UDP socket: a reverse shell | each process's name, then the shell's `fd/0`, looked up in `/proc/net/{tcp,udp}{,6}` | **critical**, never approvable |
| A shell on a terminal (`/dev/pts/N`) whose other side a program feeds from a connection to another computer: a reverse shell given a real terminal (Python's `pty.spawn`, `socat ... pty`) (HEI-79) | for a shell on a terminal not seen before: one walk of `/proc/*/fd` for the terminal's master (`/dev/ptmx`, `tty-index: N` in its `fdinfo`), then the holder's sockets in `/proc/net/{tcp,udp}{,6}`, counting only those connected to an address that is not loopback | **critical** (the same `socket-shell` alert, with `terminal`, `holder` and `holder_pid`), except remote logins (`sshd`, `sshd-session`, `dropbear`, `mosh-server`) and holders whose connections stay on this computer or only listen |

Other users' processes (a root service's packet socket, a shell started by a web server) are seen only with the connection
watcher's rights (`CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`, `packaging/arch/heimdall-connwatch.conf.example`); without
them a socket whose owner cannot be seen is passed over, never guessed.

## Footholds (HEI-11)

What makes a program start again by itself, in the system-wide places the daemon can read (`rasource`, `footholds.go`): systemd
services and their drop-ins in `/etc/systemd/system` and `/etc/systemd/user` (every `Exec...=` line), autostart entries in
`/etc/xdg/autostart` (`Exec=`, `TryExec=`), `/etc/crontab` and `/etc/cron.d` (the command after the time and the user),
`/etc/ld.so.preload`, and Python's `.pth` files (`import` lines run at every Python start). Each path in those lines is
checked; a file is read again only when its size or time changes (a `stat` per file every 15 seconds otherwise).

| What a path is | Alert |
|---|---|
| In a temporary place (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`) | **critical** |
| A remote-access tool of the catalog (`/usr/bin/ngrok` in a unit of mine) | **critical** unless approved, then info |
| Under a hidden folder (`/home/u/.cache/x`) | **warning** |
| Any `ld.so.preload` entry (every program loads it first) | **warning** (critical when temporary) |

Packages' own units (`/usr/lib/systemd`) are not looked at: what a package brings is the package's (`pacman -Qkk`, and
Heimdall's package audit).

## Tailscale's posture (phase 3, HEI-13)

Where Tailscale is installed (`/usr/bin/tailscale`), the daemon asks it every five minutes (`sources/tailscale.rs`):
`tailscale status --json`, `tailscale debug prefs` and `tailscale serve status --json`. The three commands run on a thread
of their own with five seconds each, so a Tailscale that hangs never holds the daemon; when there is no thread for them, an
alert says so (`daemon_part_off`) and they are run five minutes later. These are said whether or not I
approved Tailscale, because an approved tool can still open more than I meant:

| What Tailscale has on | Alert |
|---|---|
| Tailscale SSH (`RunSSH`): anyone the tailnet's rules allow can open a shell here; October 2026's flaws went through it | **warning** |
| Funnel (`AllowFunnel` in the serve settings): a port of this computer published to the whole internet | **warning** |
| Serve: a port shared with the tailnet only | **info** |
| The web interface (`RunWebClient`): Tailscale's settings page served to the tailnet | **warning** |
| A device new to the tailnet (by its node id) | **warning** |

Each is said when it starts, and again only after it stopped and came back. On the first look the devices in the tailnet
are only remembered (`/var/lib/heimdall/tailscale-peers.json`, their node ids); a device that joins after that is said once,
also across restarts. Each warning says how to turn the thing off (`sudo tailscale set --ssh=false`, `sudo tailscale funnel
reset`, `sudo tailscale set --webclient=false`) or, for a device, to remove it in Tailscale's admin console. Nothing in
Tailscale is changed and nothing leaves this computer. Tested: a recorded status, prefs and serve setting read into the
posture, and a Funnel and a new device each giving one alert (once while it lasts, again when it comes back, a restart
not repeating the known devices). The alerts are in the parity scenario `TestTailscalePosture`, Go and Rust alike.

## Alerts

- A tool that is not approved: **critical**, with what was seen and where.
- An approved tool: **info** (it is expected, but a record is kept).
- A `c2` implant: always **critical**. It cannot be approved.
- A program that only *contains* a tool's code (ngrok's library, Tailscale's tsnet): **warning**. Some of these really open a
  tunnel; others only borrow a small utility package.
- A new tunnel interface nothing explains: **warning**.
- One alert per tool and signal per hour.

Nothing is stopped or removed unless I switch holds on (phase 4, below).

## Phase 4: holds (HEI-14)

Off unless I switch it on. When it is on, a critical alert about a remote-access tool I have not approved, or about a
command-and-control implant, makes Heimdall hold the tool: take it out of use at once, remove nothing, and let me put
everything back with one command. Each step is written to `/var/lib/heimdall-holds/holds.json` before it is done, with
what undoes it:

| Step, in this order | Recorded first | What release does |
|---|---|---|
| The tool's system services stopped and disabled: the catalog's units for it, and a service whose main process is the tool | each unit's `systemctl is-enabled` and `is-active` | enables and starts again what was enabled and running, nothing else |
| Its processes that run outside any service frozen (SIGSTOP): started by hand, from a terminal, in a login or app scope (2026-12-02); and those in a user service, a person's own (`systemd-run --user`, a user unit; HEI-94, 2026-12-02) | each process's id, its start time (`/proc/PID/stat` field 22) and this boot's id | continues it (SIGCONT) only while that id still names the same process: the same boot and, read through a pidfd, the same start time. One that has ended, an id given to a new process, or a restart since leaves nothing to continue, and release says which |
| Its processes' connections and listening sockets closed (`ss -K`) | each socket, both ends | nothing: a closed connection cannot be opened again, and need not be; the tool makes new ones when it runs again |
| Its program moved into quarantine, as immunity holds a file (`/var/lib/heimdall-immunity`, kept with its fingerprint; never deleted) | the path, mode and owner | puts it back exactly: the same bytes, mode, owner and time, never over a file that is there now |

**Who does what.** heimdalld runs unprivileged: on such an alert it only leaves a request in
`/var/lib/heimdall/hold-requests/` (its own folder; one file per tool and process seen). The root unit
`heimdall-respond.path` / `.service` runs `heimdalld respond run-requests`, which takes every request and, only while the
switch is on, decides again by itself: the tool must be in the built-in catalog, not approved (an implant never can be),
and not one of the kernel's own servers. A program a request names is held only when root itself recognises it as that
tool, by its name or by the Go modules it is built from. A request can therefore never make root act on anything else.
However many requests come, the unit does not give up: it rests for a second after each run and takes what came meanwhile in the
next one (since 2026-12-31; before, more than five in ten seconds switched it off until the computer was restarted).

**Never held:**
- A tool I approved (`sudo heimdalld remote approve ID`). Approving a tool that is held releases nothing by itself;
  `heimdalld respond release` does.
- The kernel's own servers (ksmbd, nfsd, ...): unloading a module is not one of the holds, so the alert is all there is.
- Anything without a tool of the catalog: a reverse shell, a raw packet reader, an eBPF program, a startup entry in a
  temporary or hidden folder, a tunnel interface nothing explains, a program that only contains a tool's code (a warning).
- What Heimdall or the package manager needs: Heimdall's own services, systemd's, D-Bus, polkit, pacman's and the users'
  service managers (`PROTECTED` in `rust/heimdall/src/cli/respond.rs`). A program under `/usr` or owned by a package is
  left where it is (immunity never moves those either); `pacman -R` removes it, and its service is still stopped.
- Anything during a maintenance window: its alerts are info then, so nothing asks.

**Switching it on and off** (as root; the switch missing, unreadable, or anything but `true` is off, which is the default):

```
sudo heimdalld respond on     # heimdall-respond.path enabled and started where it is not, then the switch on
sudo heimdalld respond off    # the switch off; what is held stays held until released
```

`on` enables and starts the root unit first where it is not enabled or not running (a new install enables it; one from
before holds needs it), so the switch is never on with nothing to carry out the holds; when the unit cannot be enabled or
started, the switch stays as it was. Both write `/etc/heimdall/remote-access-holds.json` (`{"auto_hold": true}` or
`false`) in one step: a new file beside it, root's and 0644 whatever the umask, synced, then renamed over the switch (a
link there is replaced, never written through). Each says what it did; exit 0 done, 1 not root or the unit or the switch
could not be changed, 2 a usage error. `off` leaves the unit running: with the switch off a request that still arrives is
taken and ignored, with a line in the journal.

Yggdrasil's Settings > Security shows the switch, every hold and its steps, and Release (Yggdrasil d5f6d51, 2026-12-02).
It runs `pkexec /usr/bin/heimdalld respond on|off` and `respond release`, which polkit's action `org.heimdall.respond`
covers (`packaging/arch/org.heimdall.respond.policy`): one password box that says what it is for ("change whether
Heimdall holds remote-access tools you have not approved, or release a hold"), the administrator's password, remembered
for a few minutes. The action is picked by the program and its first argument, `respond`, so no other heimdalld command run
through pkexec gets it.

**Seeing and releasing holds:**

```
heimdalld respond list                # whether holds are on, then each hold: what was stopped, frozen, cut and moved, and why
sudo heimdalld respond release 3      # put back what hold 3 stopped, froze, disabled or moved
sudo heimdalld respond release all
```

Each hold is said in a desktop notification and in the journal (`journalctl -u heimdall-respond`); the alert that caused it
is in the alert log as always. Release puts the programs back first, then enables and starts the services that were, then
continues the processes it froze. A release that cannot finish (something is at the program's place now) keeps the hold,
and running it again finishes it. A program ClamAV knows as malware stays in quarantine (`sudo heimdalld immunity list`).
A tool that is already held and comes back is held again into the same record, which keeps the state from before the
first hold: that is what release puts back. A frozen process its owner continued (`kill -CONT`) is frozen again when the
next alert about the tool asks.

**Why freezing, and where** (I decided 2026-12-02): a tool someone started by hand has no service to stop, so before this
its sockets were closed and its program moved, but the process went on and could connect again. Freezing stops it where it
is without ending it, so nothing it holds is lost and release lets it go on. Which processes are frozen is read from each
process's cgroup:
- **outside any service**: its innermost unit is a scope (`session-2.scope`, a terminal's `app-...scope`, a
  `systemd-run --scope`), or there is none;
- **in a user service** (HEI-94): anywhere under a person's own service manager (`user@UID.service`), a user unit or a
  `systemd-run --user` one among them. That was the easiest way round a hold for someone using the account. Freezing beats
  stopping the unit through that person's manager here: release continues the very process that was frozen, where a
  stopped transient unit (`systemd-run --user`) is gone and could not be started again, and the manager may not even run any
  more by then (the person logged out). Stopping would not last longer either: the account starts and stops its own units
  as it likes. A frozen process is not ended, so its manager does not restart it (only a service with a watchdog,
  `WatchdogSec=`, or a run-time limit, `RuntimeMaxSec=`, is ended by its manager while frozen, and with `Restart=` started
  again);
- **in a system service**, a process is left to the service: the tool's own service is stopped instead, and another
  program's system service is not frozen from under its manager (the alert, and the journal line `left running: it runs
  inside the system service ...`, say it).

Freezing goes through a pidfd and is checked against the start time first, so the signal reaches the process Heimdall
identified as the tool and no other.

The Go daemon never had holds, and no detector, alert or explanation changed for them, so holds are Rust only, as
`attack-layer` and `lan look` are (docs/RUST_CLI.md).

Tested (`rust/heimdall/tests/cli_respond.rs`, fake roots with a fake systemctl that keeps each unit's state, a fake `ss`
and a fake pacman): a tool with an enabled, running service and a real process holding a connection and a listening socket
in the fake root's own process and network namespaces is held (the unit stopped and disabled, both ends of its connection
and its listening socket given to `ss -K`, its program moved) and released (the unit enabled and running again, the
program back byte for byte with its mode, owner and time); a script named like the tool has its sockets closed and its
process frozen while its interpreter stays where it is; a tool started by hand (outside any service, in the fake root's own
process and cgroup namespaces) is left running while approved, then frozen (state T), frozen again after its owner
continued it, by a new heimdalld reading the record, and continued by release (state S); a tool in a user service (its
cgroup file replaced by a user service's, in the test's own mount and process namespaces) is left running while approved,
then frozen, its record read by a new heimdalld and continued by release, while a copy in another program's system service
keeps running and is said; a release never continues a
stopped process whose record has another start time or another boot, and says which, nor one that has ended; with the
switch missing, off or unreadable nothing is done; an
approved tool, a kernel module, an unknown tool and broken requests are never held; an implant is held although its id is
in the approvals file, and a file a forged request names is not taken for it; a program of a package is left; an unknown
hold id and a user who is not root are refused. The switch: `respond on` enables the unit only where it is not enabled and
starts it only where it does not run (four states), writes the switch 0644 and root's under a umask of 077 with no
temporary file left, and replaces a link at the switch's place without touching what it points at; without its unit it
leaves the switch as it was (missing or off) and exits 1; `respond off` asks systemctl nothing, leaves the unit and every
hold as they were, and makes a missing `/etc/heimdall` 0755; `on` and `off` are refused for a user who is not root and
with an extra word. `packaging/tests/test_install_layout.py` checks that every installed polkit action names an installed
program, that `org.heimdall.respond` is `/usr/bin/heimdalld` with `respond` and `auth_admin_keep`, and that no action takes
every heimdalld command.

## Approving a tool you installed yourself

```
heimdalld remote list                 # the catalog, and what is approved
sudo heimdalld remote approve tailscale
sudo heimdalld remote forget tailscale
```

Approvals live in `/etc/heimdall/remote-access-approved.json` (root only). heimdalld reads the file again when it changes.

## Using Tailscale safely (when the owner adopts it)

The "Tailworm" flaws of October 2026 need Tailscale SSH with forwarding turned on. The profile below leaves out every part
that was attacked, and keeps the part that is useful (reaching home from a phone or laptop):

```
sudo tailscale up --ssh=false --shields-up --accept-routes=false --accept-dns=true
sudo tailscale set --auto-update
sudo heimdalld remote approve tailscale
```

- **No Tailscale SSH.** If remote shell access is ever needed, use OpenSSH bound to the tailnet address with keys only.
- **No Funnel, no Serve** (they put a local service on the internet or the tailnet).
- **`--shields-up`** on desktops: other tailnet devices cannot open connections to this one unless that is changed on purpose.
- **Tailnet Lock** on, so a stolen or compromised coordination server cannot add a device.
- **ACLs default-deny** in the admin console; allow only the device pairs that need to talk.
- Keep it updated (`--auto-update`), and check the version against Heimdall's intel when a new advisory appears.

### Without Tailscale's servers

- **Plain WireGuard** (`wg-quick`, in the kernel): one small configuration per device, no coordination server, no extra
  daemon. Best when there are only a few devices. Heimdall's new-tunnel warning will fire once for the interface; approve it
  by name in the catalog's own-setup entry when that is added.
- **Headscale** (self-hosted coordination server) with the official clients: the Tailscale experience without the hosted
  service, but the same client and its flaws, so the profile above still applies.

## Known limitations

- Footholds in a person's own places (`~/.config/autostart`, `~/.config/systemd/user`, their crontab, their Python's `.pth`
  files) are not watched: the daemon cannot read home folders. Timers are covered through the service each one starts. A
  command that downloads and runs (`curl ... | sh`) is not recognised unless a path in it is temporary or hidden.
- Of the kernel's side, an eBPF program attached to an interface (XDP, tc) is seen by its id, hook and name only: reading
  the program itself needs `CAP_BPF`, which Heimdall's daemon does not have. Programs attached elsewhere (to cgroups,
  sockets of one program, tracepoints) are not looked at. A raw packet socket with a filter (the classic BPF that BPFDoor
  uses) is seen.
- A reverse shell that is not a shell (a Python or Perl one-liner reading a socket) is not recognised as one.
- A terminal app that keeps its own connection to the internet open (an update check, a built-in SSH client, a cloud
  feature) gives the terminal alert for a shell opened while that connection is up: Heimdall cannot tell its connection
  from one that feeds the terminal. A shell whose terminal is reached through a tunnel to this computer's own loopback
  address (`ssh -R`) is passed over, as an editor's local language server is.
- Tailscale's version is not compared with its security advisories. A device that left the tailnet is not said.
- Holds (phase 4): a frozen process can be continued by the account it runs as (`kill -CONT`, or `systemctl --user kill
  -s CONT` for a user service), and a user service restarted (`systemctl --user restart`, which ends the frozen process and
  starts a new one; with its program moved into quarantine there is nothing to start, unless it is a package's, as
  Sunshine's, or the account has another copy); either runs until a new alert about the tool asks, which freezes it again.
  A tool running inside another program's system service (as a cron job's) is not frozen and keeps running; its sockets
  are still closed.
- Holds stop system services only: a person's own (`systemctl --user`, where Sunshine usually runs) is not stopped; its
  processes of the tool are frozen instead (HEI-94).
- A socket in another network namespace (a container's) is not closed. A UDP socket that is not connected is told to close
  but can stay bound until its program closes it.
- A held service that is started again (by hand, or by a socket unit) is stopped again only when a new alert asks.
- A program that deleted itself after it started is not kept (its connections are still closed). Only a program that is
  the tool itself is moved: a tool run as a script keeps its script and its interpreter (its sockets are still closed).
- An alert's explanation does not say that a hold followed; the notification, the journal and `heimdalld respond list` do.
