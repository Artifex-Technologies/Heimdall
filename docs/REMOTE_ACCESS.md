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
| A program of a known tool makes a connection | `ConnWatcher` names the program behind each new connection (`/proc/PID/exe`) | only on new connections |
| The same, renamed (`systemd-helper` that is really chisel) | Go build info in the binary (`debug/buildinfo`), cached by path, size and time | read once per binary |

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
of their own with five seconds each, so a Tailscale that hangs never holds the daemon. These are said whether or not I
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

Nothing is stopped or removed in phase 1. Holding a tool (stop its service, cut its connections, quarantine the binary) comes
later, behind its own switch, and only after the watch has run for a while without false alarms.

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
- Heimdall reports a remote-access tool; it does not stop its service, cut its connections or quarantine its binary.
