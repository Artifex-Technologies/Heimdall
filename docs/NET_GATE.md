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

## Known limitations

- It is NetworkManager's switch: a network that something else brings up (another network manager, a hand-made interface)
  is not held.
- Removing Heimdall while the gate holds networking off leaves it off: `nmcli networking on` (any signed-in account may).
- A person who signs in through a remote shell counts as signed in, so the network stays while that shell is open.

## Tests

- `cargo test -p heimdall --lib netgate`: the setting's answer, who is a person (every session class), NetworkManager's
  state file switched and every other line left alone, and the whole decision table.
- `cargo test -p heimdall --test cli_netgate`: in fake roots with made-up session records and a stand-in `nmcli`: a boot,
  the login screen, a sign-in, locks, the sign-out, with the setting off and on; networking switched off by hand; `set`
  both ways; no NetworkManager; the first run; unreadable session records; `get`; and that only root changes anything.
- `python3 -m unittest discover -s packaging/tests -p test_install_layout.py`: the link, the units, that they are on with
  the package and that the boot unit comes before NetworkManager.

No test reaches this computer's network or its NetworkManager.
