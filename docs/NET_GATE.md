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
| power-on, before NetworkManager starts | `heimdall-net-gate boot` (`heimdall-net-gate-boot.service`) | with the setting off: marks networking off in NetworkManager's state file, so nothing connects in the seconds before a login screen is up |
| someone signs in or out | `heimdall-net-gate sync` (`heimdall-net-gate.path` watches logind's session records) | networking on when a person is signed in; off when nobody is and the setting is off |
| the switch in Settings | `pkexec /usr/bin/heimdall-net-gate set yes\|no` | writes the setting; `yes` switches networking on at once, always; `no` takes effect at the next sign-out |
| Settings reads the switch | `heimdall-net-gate get` (any account) | `{"connect_before_signin":true,"source":"setting","signed_in":true,"gated":false}` |

- **The setting** is `/etc/heimdall/net-before-signin`, `yes` or `no`. Without it, the operating system's default counts:
  `/usr/share/heimdall/net-before-signin`, shipped by its Heimdall package where the answer is no. Without either: yes.
  `source` in `get` says which (`setting`, `os`, `built-in`).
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
- **When NetworkManager does not run**, its state file is switched instead, for its next start.
- The units are part of the package (wanted by `multi-user.target`), not of the first-install hook, so an upgrade has them.
- **The watch never gives up.** A sign-in writes the session records several times within a second and each write starts
  `sync`; the job has no start limit and the path unit no trigger limit, because systemd's usual limit (five starts in ten
  seconds) would fail both until the next restart, and nobody would be let onto the network again.

## Known limitations

- It is NetworkManager's switch: a network that something else brings up (another network manager, a hand-made interface)
  is not held.
- Removing Heimdall while the gate holds networking off leaves it off: `nmcli networking on` (any signed-in account may).
- A person who signs in through a remote shell counts as signed in, so the network stays while that shell is open.
- With the setting off, whatever waits for the network or for the clock at boot waits until someone signs in (in the test
  machine the remote-shell server started 100 seconds late, behind the wait for a synchronised clock). The login screen
  does not wait for it.

## Tests

- `cargo test -p heimdall --lib netgate`: the setting's answer, who is a person (every session class), NetworkManager's
  state file switched and every other line left alone, and the whole decision table.
- `cargo test -p heimdall --test cli_netgate`: in fake roots with made-up session records and a stand-in `nmcli`: a boot,
  the login screen, a sign-in, locks, the sign-out, with the setting off and on; networking switched off by hand; `set`
  both ways; no NetworkManager; the first run; unreadable session records; `get`; and that only root changes anything.
- `python3 -m unittest discover -s packaging/tests -p test_install_layout.py`: the link, the units, that they are on with
  the package and that the boot unit comes before NetworkManager.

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
