# No network before a sign-in

Saved networks belong to the system, so NetworkManager connects to them at power-on, before a login screen is shown: a
computer that is switched on is on the network, whoever is in front of it. I wanted that to be a choice. **Connect before
sign-in** (Settings > Wi-Fi & Network) is one switch for the whole computer, Wi-Fi and Ethernet alike, changed only with
the administrator's password.

- **On** (the default, unless the operating system says otherwise): as it always was. The gate switches nothing.
- **Off**: from power-on until a person signs in, no saved network comes up. Signing in switches networking on. A locked
  screen keeps it. When the last person has signed out, networking goes off again.

With it off, nothing reaches the computer after a restart until someone signs in at it: no remote desktop, no VPN, no
updates, no remote shell.

## How

`heimdall-net-gate` (the Rust `heimdalld` under that name, `rust/heimdall/src/cli/netgate.rs`) holds NetworkManager's own
"networking" switch, the one `nmcli networking off` turns. No program stays running for it:

| When | What runs | What it does |
| --- | --- | --- |
| power-on, before NetworkManager starts | `heimdall-net-gate boot` (`heimdall-net-gate-boot.service`) | with the setting off: marks networking off in NetworkManager's state file, unless it says so already, so nothing connects in the seconds before a login screen is up |
| someone signs in or out | `heimdall-net-gate sync` (`heimdall-net-gate.path` watches logind's session records) | networking on when a person is signed in; off when nobody is and the setting is off |
| the switch in Settings | `pkexec /usr/bin/heimdall-net-gate set yes\|no` | writes the setting; `yes` switches networking on at once, always; `no` takes effect at the next sign-out |
| power-off, once NetworkManager has stopped | `heimdall-net-gate shutdown` (the boot unit's `ExecStop=`) | with the setting off: marks the next start already, so that it has nothing to write |
| Settings reads the switch | `heimdall-net-gate get` (any account) | `{"connect_before_signin":true,"source":"setting","signed_in":true,"gated":false,"held":null}` |

- **The setting** is `/etc/heimdall/net-before-signin`, `yes` or `no`. Without it, the operating system's default counts:
  `/usr/share/heimdall/net-before-signin`, shipped by its Heimdall package where the answer is no. Without either: yes.
  `source` in `get` says which (`setting`, `os`, `built-in`).
- **How networking is held off** is `held` in `get`: `{"in":"disk","why":null}` is the usual way, `"memory"` and
  `"nowhere"` are the next section's, with the reason in `why`. In a session it says how it was before the sign-in when
  that was not the usual way, otherwise null.
- **Who is a person:** a session of logind's class `user` that is not closing: a desktop, a text console, a remote shell.
  The login screen's own session, a user's service manager, background and lock-screen sessions are not.
- **It acts on a change only.** The gate keeps one word, `gated` or `open` (`/var/lib/heimdall-net-gate/state`): whether it
  is the gate that holds networking off. It switches networking only when what it wants differs from that word. So
  networking I switch off by hand while signed in stays off (a lock, an idle screen or a second sign-in runs `sync` again
  and changes nothing), and the gate never fights another switch.
- **It never leaves a computer without a network by accident:** `set yes` switches networking on whoever switched it off;
  a start with the setting on lets go of what the gate held when the computer was switched off; a first run with no word
  and someone signed in switches networking on; and session records that cannot be read change nothing (a fault must
  not look like "everyone signed out").
- **When NetworkManager does not run**, its state file is switched instead, for its next start, and what it left on the
  interfaces is taken away ("Rescue mode and back", below).
- The units are part of the package (wanted by `multi-user.target`), not of the first-install hook, so an upgrade has them.
- **The watch never gives up.** A sign-in writes the session records several times within a second and each write starts
  `sync`; the job has no start limit and the path unit no trigger limit, because systemd's usual limit (five starts in ten
  seconds) would fail both until the next restart, and nobody would be let onto the network again.

## A disk that takes nothing (HEI-134)

Up to 2026-12-24 the gate needed the disk. On a full one, or one that came up read-only, it could not mark networking
off: NetworkManager came up with networking on and my saved networks connected with nobody signed in, until the login
screen's session switched it off about four seconds later; on a text console nothing did. It could not write its own word
either, and went by the old one: whoever signed in then had no network at all, or networking stayed on after the
sign-out. Nobody was told. The measurements are below ("The proof of HEI-134"). Now:

- **What says so already is not written again:** a state file that says off and a word that says `gated` stay as they are.
  Most starts find both, because the last sign-out left them so, or the power-off did (a computer I switch off while I am
  signed in would otherwise leave "on" and `open`). Such a start does not need the disk.
- **What the disk does not take is kept in memory.** The gate copies NetworkManager's folder to
  `/run/heimdall-net-gate/NetworkManager` (root's alone, like the real one; modes and dates kept), says off in the copy's
  state file and lays the copy over `/var/lib/NetworkManager` (a bind mount). NetworkManager then comes up with networking
  off by its own switch, as on every other day: Wi-Fi, Ethernet and whatever else it manages are held alike, no setting of
  its own speaks against it, and it holds when NetworkManager crashes and starts again. A sign-in switches networking on
  and takes the copy away; NetworkManager is not restarted.
- **The word too:** `/run/heimdall-net-gate/state` counts before the one on the disk while it is there. So the sign-out,
  the second sign-in and `set` work as on a good disk.
- **Signed in on a disk that says off** (marked at the last power-off, and read-only now) the copy says on instead: should
  NetworkManager start anew in my session, networking stays on.
- **A disk that has room again** gets it all at the next run in a session (a locked screen is enough): the word and the
  file are written, and nothing is kept in memory any more. While nobody is signed in, the next run writes only the word:
  NetworkManager goes on working on the copy, and its file is written at the sign-in or at the power-off.
- **A run that is cut off half way** leaves its word with a question mark, and the next run switches again, whichever way
  is right by then. The word on the disk becomes `open` only when the gate's "off" is gone from NetworkManager's file
  there: an "off" beside `gated` is the gate's, which a start with the setting on takes back, and any other is a person's
  own, which the gate leaves alone. One run waits for another (`/run/heimdall-net-gate/lock`).
- **A restart leaves nothing of it:** everything is in `/run`.
- **When neither works** (no `nsenter`, say), the boot unit fails and networks can connect; the login screen's session
  switches networking off, and every later run tries again to hold it off for NetworkManager's next start.
- **`set yes` that cannot be saved** still switches networking on at once, says that it goes off again once nobody is
  signed in, and ends with 1. `set no` that cannot be saved changes nothing. What the setting says already need not be
  saved.

Whoever should know is told in three places:

- the journal, as an error (`journalctl -b -p err -t heimdall-net-gate`): "the disk takes nothing (...: No space left on
  device (os error 28)): networking is held off in memory until someone signs in";
- `get`: `"held":{"in":"memory","why":"/var/lib/NetworkManager/NetworkManager.state: No space left on device (os error 28)"}`;
- a notification for whoever signs in next, by the notifier that shows the Wi-Fi guard's events (`heimdall-wifi-notify`,
  [WIFI_TRUST.md](WIFI_TRUST.md), "When a notice is shown"): "The disk could not be written before the sign-in" or,
  critical, "Networks could connect before the sign-in". It reads `/run/heimdall-net-gate/held.json`.

The copy is mounted through `nsenter --mount=/proc/1/ns/mnt`: the gate's units look at the mounts from a view of their own
(`ProtectSystem=` and the rest), and NetworkManager would not see a mount made in there. I tried it: networking came up on.

## Rescue mode and back (HEI-135)

NetworkManager leaves the interfaces up, with their addresses, when it stops, and a NetworkManager that comes up with
networking off does not touch them. So the computer stayed on the network in two cases the gate had called held: after
`systemctl isolate rescue.target` and back to the normal system, with nobody signed in, and when the last person signed out
while NetworkManager was stopped. Now the gate does what NetworkManager's own "off" does: each interface that
NetworkManager had in hand (`managed=true` in `/run/NetworkManager/devices`) is switched off and loses its addresses. The
loopback, and what NetworkManager is told to leave alone, stays as it is.

- **Bridges and tunnels of other programs** (Docker's, libvirt's, a VPN's) are in NetworkManager's hand too, as "connected
  (externally)", unless it is told to leave them alone. Its own "off" takes their addresses at every sign-out with the
  setting off, and no sign-in brings them back: the program that made them has to (seen in
  the container with made-up ones: a bridge, a WireGuard interface). The gate takes them in the same way and
  switches the interface off besides, as NetworkManager's files do not tell them apart.
- **The first start after power-on takes no address away.** NetworkManager has not run yet, so an address there is the
  start's own: on a computer whose disk is on the network, without it nothing would go on.
- **Addresses that cannot be taken away** (no `ip`, no `nsenter`) are an error in the journal and `"nowhere"` in `get`, and
  the next run tries again.
- **In rescue mode itself** the addresses stay until the way back: the gate runs when the normal system starts. Going
  to rescue mode stops the ordinary services, and its shell asks for root's password.

**A soft reboot is held too.** `systemctl soft-reboot` ends every program and starts the system anew under the same kernel. The
interfaces keep their addresses, and `/run` keeps its files, so to the gate this start is another way back: what
NetworkManager had in hand is switched off. The gate could tell the two apart (systemd counts soft reboots:
`SoftRebootsCount`, since version 256), but it does not: counted as a first start, a soft reboot would leave the computer
on every network it was on, with nobody signed in, which is what the setting is there to prevent (measured below). The price is paid by a computer whose disk is on the network: it loses its disk there. But that one cannot live
with the setting off anyway: NetworkManager's own "off" takes the same address at every sign-out.

**The word alone holds nothing.** The power can go after the gate wrote `gated` and before NetworkManager's file said off. The
next start puts that right, unless it is cut off too (systemd stopped it, say): then networks came up, and `get` said they
were held. Now a start that fails is followed by `heimdall-net-gate sync` as soon as NetworkManager is there
(`OnFailure=`), on a text console too. A run that finds the word `gated` beside a file that says on switches networking off,
and says so: an error in the journal, `"nowhere"` in `get`, and the notification at the next sign-in.

### Why a copy of the folder

I tried what there is with the real NetworkManager (1.58.1) in a container, on a full disk and on a read-only one:

| What | What came of it |
| --- | --- |
| a settings file in `/run/NetworkManager/conf.d` that leaves every device unmanaged (`[keyfile] unmanaged-devices=*`), taken away with a reload | held; after the sign-in the networks were back within 0.3 seconds, one with DHCP after 3. But NetworkManager reads `/etc` after `/run`: a person's own `unmanaged-devices=` there wins, and networks connect |
| the same with `[device] managed=0` | held, and after the reload the devices stayed unmanaged: no network for whoever signs in |
| `[main] allowed-connections=except:*` | held, and nothing came back after the reload |
| NetworkManager not started until someone signs in | held, back after 0.7 and 3.7 seconds. But the desktop's Wi-Fi password dialog signs up with NetworkManager once, when the session starts, and nobody could switch networking on by hand if the gate broke |
| the state file covered, not the folder | held, but there may be no state file yet to lay one over (NetworkManager writes it when something is switched for the first time), and then networks connect |
| the folder covered | held in every case, also without a state file and with NetworkManager killed; networks back after 0.1 to 0.2 seconds, DHCP after 3 |

## Known limitations

- **A computer whose disk is on the network needs the setting on.** With it off, the address the start itself brought up
  stays only until the first sign-out, the way back from rescue mode or a soft reboot; and NetworkManager may replace it at
  the sign-in already, when no saved network has the same address. The gate does not see that the disk needs it, and says
  nothing.
- It is NetworkManager's switch: a network that something else brings up (another network manager, a hand-made interface)
  is not held.
- Removing Heimdall while the gate holds networking off leaves it off: `nmcli networking on` (any signed-in account may).
  Removed, or its units masked, while someone is signed in, it leaves networking on, also after the next start; only when
  the disk said off and took nothing at that sign-in, the next start is off, and the same command helps.
- The boot unit cannot be started or stopped by hand (`RefuseManualStart=`, `RefuseManualStop=`): it speaks of a
  NetworkManager that is not running. `sudo heimdall-net-gate sync` is what a running computer needs.
- What NetworkManager saves while it works on the copy (a switch of my own, its online check, leases) goes to the disk when
  the copy is taken away, if the disk has room by then. Otherwise it is lost, as it would be without the copy.
- The notification needs a graphical session, as all of the notifier's do; the journal and `get` have it anyway.
- A person who signs in through a remote shell counts as signed in, so the network stays while that shell is open.
- With the setting off, whatever waits for the network or for the clock at boot waits until someone signs in (in the test
  machine the remote-shell server started 100 seconds late, behind the wait for a synchronised clock). The login screen
  does not wait for it.

## Tests

- `cargo test -p heimdall --lib netgate`: the setting's answer, who is a person (every session class), NetworkManager's
  state file switched and every other line left alone, and the whole decision table.
- `cargo test -p heimdall --test cli_netgate`: in fake roots with made-up session records and a stand-in `nmcli`: a boot,
  the login screen, a sign-in, locks, the sign-out, with the setting off and on; networking switched off by hand; `set`
  both ways; no NetworkManager; the first run; unreadable session records; `get`; and that only root changes anything. The
  second half runs whole evenings on a small disk that is full, has no room for new files or is read-only (a tmpfs; the
  copy is really mounted, in the fake root): every step above, the disk with room again, each run cut off before and after
  everything it asks of others, the power-off, the copy's contents, and what the journal and `get` say. The addresses
  NetworkManager leaves behind are real ones, on interfaces in a network namespace of the test's own.
- `how_networking_was_held_off_before_the_sign_in_is_shown_once` and `on_a_full_home_disk_each_notice_is_shown_once` in
  `rust/heimdall/tests/cli_wifitools.rs`: the notification.
- `python3 -m unittest discover -s packaging/tests -p test_install_layout.py`: the link, the units, that they are on with
  the package, that the boot unit comes before NetworkManager, and that it runs again at power-off and not by hand.

No test reaches this computer's network or its NetworkManager.

## The proof (2026-11-30, in a virtual machine)

An Arch guest with NetworkManager and one wired network, the gate installed as the package lays it out, a console that
asks for a name and a password, and a small observer in the guest that wrote one line a second (NetworkManager's switch,
the number of addresses, the people signed in, the gate's word). The guest was reached from outside only through its
network, so "not reachable" below is the network being off.

1. **The setting on, a restart.** NetworkManager had an address 7 seconds after power-on with nobody signed in, and the
   guest was reachable at the login prompt. The gate wrote `open` and switched nothing.
2. **`set no` over a remote shell.** Exit 0, nothing switched while that shell was open; when it closed, the last person
   was gone: "nobody is signed in: networking is off until someone is", no address, not reachable.
3. **The setting off, a restart.** The boot unit finished 6.13 seconds after power-on ("nothing connects until someone
   signs in"), NetworkManager started at 6.92 seconds and came up with networking disabled. For the next 62 seconds, at the
   login prompt: networking disabled, no address, nobody signed in, not reachable (three tries).
4. **The sign-in**, typed at the console: "someone signed in: networking is on" at 68.56 seconds, an address one second
   later, reachable.
5. **The sign-out** (`exit` at the console): networking off within the same second, no address for the 30 seconds until
   the next sign-in, not reachable; signing in again switched it back on.
6. **`set yes`** switched networking on at once ("networks may connect before a sign-in; networking is on"), and the
   restart after it was as in 1.

The machine found one fault that no fake root could: the session records are written several times at a sign-in, the
fifth start of the job within ten seconds hit systemd's start limit, and the path unit stopped for good. Both limits are
off now and the install test holds them off. After it the watch ran 20 times in one boot and stayed active.

Not tried there: a graphical login screen (the guest signs in on a text console) and Wi-Fi. Both were tried on my PC
the same day, below.

## On my PC (2026-11-30)

The packaged gate (heimdall-git 1.0.0-100), the switch set to off in Settings > Wi-Fi & Network with my password, then a
restart; the network is Wi-Fi, the login screen is Yggdrasil's (greetd):

| Since power-on | What happened |
| --- | --- |
| 5.4 s | the boot unit: "nothing connects until someone signs in" |
| 6.8 s | the login screen started; its own session is no person, and networking stayed off |
| 12.4 s | I signed in: "someone signed in: networking is on" |
| 15.8 s | the first address (the Wi-Fi's lease) |

The watch ran 13 times in the first minutes of that session (the session records are written often) and stayed active;
no start limit was hit.

## The proof of HEI-134 (2026-12-24, in a container)

A container with systemd 262.3 and the real NetworkManager 1.58.1, no connection to the outside, and the gate's units as
the package installs them. Two wired networks lead to a router of its own (one gives addresses by DHCP, one is set by
hand); a bridge, a VLAN and a tunnel are saved too. `/var/lib` is a small file system: full, without room for new files,
or read-only. The session records are made by hand: the login screen at 5 seconds, a sign-in at 9, a sign-out at 15, a
second sign-in at 19. An onlooker noted NetworkManager's switch and addresses eight times a second, and whether the
router reached a port of the computer. Seconds since power-on, the setting off, the disk saying on and `open`:

| Before | networking on | first address | reached from outside | off again | whoever signed in at 9 and at 19 |
| --- | --- | --- | --- | --- | --- |
| full | 1.5 | 1.6 | 4.6 | 5.4 | had no network |
| read-only | 1.6 | 1.8 | 4.8 | 5.3 | had no network |
| no room for new files | 1.5 | 1.6 | 4.7 | 5.7 | had no network |
| full, a text console and nobody signing in | 2.0 | 2.2 | 5.2 | never, in 40 seconds | |
| full, the disk saying off and `gated` | no | | | | was on the network, and after the sign-out it stayed on: reached all the time until the next sign-in |

In each of them the boot unit failed, in the last one for nothing.

| Now | NetworkManager comes up, off | the first sign-in: networking on, addresses set by hand, DHCP and reached | off after the sign-out | the second: on, all addresses |
| --- | --- | --- | --- | --- |
| full | 1.5 | 9.4, 9.6, 12.5 | 15.3 | 19.5, 19.6 |
| read-only | 1.6 | 9.6, 9.7, 12.7 | 15.3 | 19.8, 20.0 |
| no room for new files | 1.5 | 9.7, 10.0, 12.9 | 15.3 | 19.4, 19.6 |

Nothing had an address or was reached before a sign-in or after a sign-out, the boot unit succeeded, and with nobody
signing in nothing happened for the 40 seconds I watched. I also tried, with the same units:

- the disk saying off and `gated`: nothing written or mounted at the start, both sessions on the network (with the copy that
  says on), off in between;
- a read-only disk on which NetworkManager has no state file yet;
- NetworkManager killed while networking was held off, in the session and after the sign-out: each time it came back as
  it was;
- the disk with room again, before a sign-in and in a session; `set yes` and `set no` with a setting that could not be
  saved;
- the setting on while the disk still says off: networking came up with the computer;
- a power-off out of a session, with the real logind: the disk said off and `gated` afterwards; with the units masked or
  removed in that session, on and `open`;
- the gate killed at every single step of every run, on a good, a full and a read-only disk (6,212 cases, NetworkManager a
  stand-in there): the next run always put things right.

Not tried: Wi-Fi hardware on such a disk (a container has none; the switch is the one that was proven with Wi-Fi above),
and a real disk that is full.

## The proof of HEI-135 (2027-01-01, in a container)

The same kind of container (systemd 263, NetworkManager 1.58.1, no connection to the outside), the gate's units as the
package installs them, the setting off, two wired networks (one set by hand, one with DHCP) and a second network namespace as
the outside. I went to rescue mode with `systemctl isolate` and back:

| | Before | Now |
| --- | --- | --- |
| back from rescue mode, nobody signed in | both interfaces up with their addresses, reached from outside on both | both off, no address, not reached |
| the sign-in after it | not looked at | both networks back |
| the same a second time | not looked at | the same |
| the last sign-out while NetworkManager is stopped | reached from outside | not reached |
| the word `gated`, the file saying on, the boot unit killed, a text console | networks up, and `get` said held (`disk`) | networking off once NetworkManager was there, `get` says `nowhere` and why |

**A NetworkManager with mounts of its own.** I also gave its unit `ReadWritePaths=`, and `ProtectSystem=strict` with it, as a
drop-in could, and looked whether it goes on writing into the copy after that was taken away. It does not: systemd
passes the mounts on to the service, so the copy went there too, and networking was held in every case, also with
NetworkManager killed. Only with `strict`, and NetworkManager started while the copy was there, a Wi-Fi switch of my own
was not saved until NetworkManager started again. Nothing was changed for that.

The session records were made by hand, and I did not try Wi-Fi hardware or a computer whose disk is on the network.

## A soft reboot (HEI-145, 2027-01-01, in a container)

The same versions, the setting off. `disk0` had its address before systemd started, as on a computer whose disk is on the
network, `lan1` is an ordinary saved network; a second network namespace is the outside.

| | `disk0` | `lan1` |
| --- | --- | --- |
| power-on, nobody signed in | on, reached | off |
| signed in, `disk0` saved with the same address | on, reached | on, reached |
| signed in, `disk0` not saved | on, its address gone | on, reached |
| after `systemctl soft-reboot` out of that session, nobody signed in | off, not reached | off, not reached |
| the same, the soft reboot made to count as a first start | on, reached | **on, reached** |
| an ordinary sign-out, NetworkManager running (its own "off") | off, not reached | off, not reached |
| the setting on: all of these, and rescue mode and back | on, reached | on, reached |

No disk was on the network there: the address stood in for it.
