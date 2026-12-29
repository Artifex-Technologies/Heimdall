# Trusting a Wi-Fi network

Marking a network as trusted stops the "untrusted" notices on it. That is all it does. Every protection stays on, and
Heimdall keeps reporting devices that try to reach this computer. Opening up for a home network is a separate choice. On
every Wi-Fi network, whatever its level, TCP timestamps are off and Bluetooth is not discoverable; on every one but home
NetworkManager's online check runs once per connection (below).

All examples use made-up names.

## The three levels

| Level | How you set it | What changes compared with untrusted |
|---|---|---|
| **untrusted** (every network you have not marked) | – | Nothing: all protections are on. The VPN connects if one is set up, and the Wi-Fi is dropped if it cannot. |
| **trusted** | `sudo heimdall-wifi-guard trust` while on the network | **Notices only.** There are no "untrusted" or "no VPN" notices. Nothing is loosened: the firewall, not announcing this computer, its own hardware address for the network, no computer name sent, the router warning (unless the router is a phone hotspot, below), and the VPN if one is set up all stay. |
| **home** | `sudo heimdall-wifi-guard trust --home` | Everything `trust` did before the levels: the device list (`heimdalld lan scan`), discovery (Avahi), no router watch and no VPN. Add `--real-address` to also send the computer's real hardware address and name there. |

At every level, while the Wi-Fi network is connected, TCP timestamps are off and Bluetooth is not discoverable; both are put
back when the network goes, and the level changes neither. On untrusted and trusted networks NetworkManager's online check
also runs at connect and is off once the network is online, not every few minutes (where the VPN's lockdown holds, with the
VPN set up, that check never leaves on the Wi-Fi and is left as it is); it is back when the network goes. I decided on
2026-12-02 to have all three on trusted networks (the phone hotspot) and at home too, not on untrusted networks only as at
first (HEI-29, HEI-26), and later that day that home keeps NetworkManager's online check as it is (HEI-93): with it off
there, the network icon goes on saying online through an outage, and NetworkManager no longer moves the route to a link
with internet (wired, the phone's cable). Wired networks keep all three as they are.

`sudo heimdall-wifi-guard untrust NAME` returns a network to untrusted. Its profile goes back to a private address with no
name sent. On the network connected now it takes effect at once (the quiet table); the VPN and the private address apply
from the next connection, and it says so.
`heimdall-wifi-guard status` shows each network's level, what is in force on the current one, what that network
can still see, and whether devices reaching this computer are reported. `trust` takes only `--home`, `--real-address` and
`--uuid UUID`; any other word stops it with nothing changed.

Making a home network only trusted (`trust` on it) closes it up at once: the quiet table is loaded. Its
private hardware address, no name sent and the VPN apply from the next connection, so `trust` asks you to reconnect.

The firewall (ufw) is never changed at any level. Heimdall only reads it: that it is on, that it drops incoming connections, and
which ports its own rules let in.

### What changes on a computer that does not use the new commands

On the **desktop** (wired): since 2026-11-18 its wired network is untrusted until I make it home, so it gets a hardware address
of its own, sends no computer name and uses IPv6 privacy addresses (below, "Wired networks"). If the router keeps an address
for it (a reservation, a port forward), run `sudo heimdall-wifi-guard trust --home --real-address` on it once. Nothing else
changes there: the lockdown, the VPN, the quiet table and the check act on Wi-Fi only. An entry in
`/etc/heimdall/wifi-trusted.json` from before the levels (no `level` key) is **home**, exactly as before.

On a **laptop**, even without a new command:
- the quiet table is loaded on every Wi-Fi network but home, and its profile gets `connection.llmnr no` and `connection.mdns no`;
- on every Wi-Fi network, trusted and home ones too (2026-12-02), TCP timestamps are off and Bluetooth is not discoverable,
  and on every one but home NetworkManager's online check runs once per connection, all back when the network goes;
- the "no VPN" notice still comes on every connection to an untrusted network, as before (the owner's choice); a trusted
  network never shows it;
- a home entry from before the levels whose router is a different one counts as trusted (it was untrusted). It keeps every
  protection and the VPN, and you get one notice a day instead of one per connection. The check's router warning stays as it
  was;
- DNS answers outside a site's own network are decided by the site's certificate (below);
- `results.jsonl` is made mode 0640 and records how many other devices were heard, not who.

## Wired networks

I decided on 2026-11-18 that untrusted wired networks get a random address by default, like Wi-Fi. A wired (Ethernet) network
is untrusted unless I make it home; there is no "trusted" level for it, because a wired network has no notices to stop
(`trust` alone on one stops with nothing changed and says so).

On an untrusted wired network the profile gets the same private settings as an untrusted Wi-Fi profile:
`ethernet.cloned-mac-address stable` (unless I chose an address in Settings), no computer name in DHCP, the DHCP client ID and
DHCPv6 DUID made from that address, and IPv6 privacy addresses (below). The guard writes them into the profile when the
connection comes up (they apply from the next connection), and `heimdall-wifi-privacy.conf` gives every wired profile that sets
none of its own the same from its first connection. Nothing else: no lockdown, no VPN, no quiet table, no Avahi change,
TCP timestamps, Bluetooth and NetworkManager's online check as they are (they change on Wi-Fi only), and `state.json` stays
Wi-Fi's. While the real address is still in use (the profile said `permanent`, or NetworkManager had not
read the new defaults yet), the guard tells me once a day (event `wired`, "Wired: NAME"): from the next connection on, the
address is one of its own, and what to run at home.

```
sudo heimdall-wifi-guard trust --home                  make the wired network I am on home (the device list may look around)
sudo heimdall-wifi-guard trust --home --real-address   ... and use the real hardware address and computer name there
sudo heimdall-wifi-guard trust --home --uuid UUID      the wired one by its profile, when Wi-Fi is connected too
sudo heimdall-wifi-guard untrust NAME|UUID             back to untrusted: a private address and no name from the next connection
```

**A home wired network whose router keeps an address for this computer** (a DHCP reservation, a port forward, a device list
in the router's page) needs `trust --home --real-address`, exactly as a Wi-Fi home network does; without it the router sees
a new device. Reconnect afterwards (`nmcli connection up UUID`, or unplug and plug in).

Trust is by the profile's UUID, in the same file as Wi-Fi: `{"name": "Wired connection 1", "wired": true, "level": "home",
"trusted_at": ..., "routers": [...]}` (no `ssid`; `kind` is kept if set). A wired profile is not tied to one network:
NetworkManager uses "Wired connection 1" for whatever the cable is plugged into. So home is bound to the router's hardware
address (as a Wi-Fi home network is). On another router the guard puts the profile back to private (from the next
connection), and if it used the real address there it says so; back home, `trust --home --real-address` again. A router
that does not answer leaves the profile as it is.

What this does not cover:
- `stable` is per profile: the address is made from the profile's stable ID (its UUID unless set), so one wired profile shows
  the same made-up address on every network it joins. It hides the real address and its maker, but two networks can tell
  it is the same computer. `sudo heimdall-wifi-guard address random --uuid UUID` (or a new address every time in Settings)
  gives the profile a new address on each connection, and a new IPv6 address with it (below, "A new hardware address each
  connection"); a profile per place is the other way.
- The first connection of a profile made before NetworkManager read the new defaults uses the real address (the notice says so).
- The device list (`heimdalld lan scan`) looks around a home wired network as on Wi-Fi; the router watch, the check and the
  inbound alerts stay Wi-Fi only (a wired connection is judged within the connection, "A second router" below).

## A phone on the cable and the same phone's hotspot

A phone shared over USB and the same phone's Wi-Fi hotspot are one connection twice: the second gains nothing, and which one
carries the traffic is unclear (I thought I was on my phone and a restaurant's Wi-Fi; it was the phone over both). So, for
every user and without asking, a phone on the cable makes the guard leave that phone's hotspot alone (my decision,
2026-11-22). It knows the hotspot is the same phone two ways, neither of which asks anyone or the network:

- **by name**: an iPhone names its hotspot after itself, and over the USB pairing (`idevicename` with the USB serial, which
  is the iPhone's UDID) it tells that name; a saved Wi-Fi profile with that network name is its hotspot;
- **by the router**: when the Wi-Fi connected now has the same router hardware address as the cable's link, it is the phone
  itself on both (any phone that joins its hotspot and its cable into one network).

The hotspot's profile then gets autoconnect off in memory only (`nmcli connection modify --temporary`: nothing written to
disk, a restart forgets it), it is taken down if it was up, and a notice says why (event `same-phone`, "Wi-Fi: NAME"). When
the cable is out (the guard runs on every connection's up and down), its autoconnect goes back to what it was. Any other Wi-Fi
network is never touched: a café's Wi-Fi stays connected the whole time. The held profiles are listed in
`/run/heimdall-wifi-guard/held-hotspots.json`.

A phone that tells neither (an Android phone whose cable and hotspot are separate networks, with a hotspot name of its own)
is paired by hand once, while it is on the cable: `sudo heimdall-wifi-guard pair-phone "Hotspot name"` keeps the phone's USB
serial and its hotspot's name in `/etc/heimdall/wifi-phones.json` and applies it at once; from then on that phone is handled
as an iPhone is. `sudo heimdall-wifi-guard pair-phone --undo` (the phone on the cable) forgets it; `pair-phone --help` says
both.

## IPv6 privacy and DHCP identifiers

On every untrusted network, Wi-Fi and wired, the guard also sets `ipv6.ip6-privacy 2` (temporary addresses, RFC 8981, for
the connections this computer makes) and `ipv6.addr-gen-mode stable-privacy` (an interface ID that is not made from the
hardware address, RFC 7217, different on each network). They go in a `nmcli connection modify` of their own, so a profile
NetworkManager refuses them for (an IPv6 `token` needs `eui64`) keeps the other private settings. It also sets
`ipv4.dhcp-client-id mac` and `ipv6.dhcp-duid ll`: both made from the hardware address in use, the made-up one. Left alone,
NetworkManager's DHCPv6 DUID comes from the machine-id, the same on every network.

I chose both places, as for the hardware address: `heimdall-wifi-privacy.conf` sets them as NetworkManager's defaults (for
Wi-Fi and wired devices only, not bridges or VPNs) so a new profile has them from its first connection, and the guard writes
them into each untrusted profile so a profile that set weaker values of its own gets them too. Home keeps them; they cost
nothing there. Every made-up address is locally administered (the bit phones set); when the guard sets `stable` it also
clears `generate-mac-address-mask`, so no maker's prefix is kept or borrowed.

## A new hardware address each connection

Every network but home sees a hardware address this computer made up for it, never its real one. By default (`stable`) it is
the same on each connection to that network: a sign-in page remembers this computer, and the network can tell it is the same
computer as the last time. Since 2026-12-02 (HEI-28) I can choose a new one on each connection instead, per network:

```
heimdall-wifi-guard address [--uuid UUID]               says it (no root needed): NAME: address random|stable|real|typed
sudo heimdall-wifi-guard address random [--uuid UUID]   a new made-up address on each connection to this network
sudo heimdall-wifi-guard address stable [--uuid UUID]   the same one on each connection again (the default)
```

Without `--uuid` it is the network connected now (Wi-Fi first, then wired). It applies from the next connection (`nmcli
connection up UUID`, or reconnect), as every hardware address does.

- **Where the choice is kept.** In the network's own NetworkManager profile: `802-11-wireless.cloned-mac-address` (wired:
  `802-3-ethernet.cloned-mac-address`), `random` or `stable`, NetworkManager's own values and the setting Settings' choice of
  hardware address writes, so there is no second copy to disagree with it. The guard keeps it at every level: it writes
  `stable` only into a profile that would otherwise use the real address. `trust` and `untrust` keep it.
- **Its IPv6 address changes with it.** NetworkManager makes a profile's IPv6 interface ID (`stable-privacy`, above) from the
  profile's identity (`connection.stable-id`, its UUID unless set), not from the hardware address, so a new hardware address
  alone would leave the IPv6 address the same on each connection. `address random` therefore also sets `connection.stable-id
  ${RANDOM}`, NetworkManager's new identity on each connection. A profile Settings made `random` gets the same from the guard
  when it comes up on any network but home (it applies from the connection after), and a profile that says anything but
  `random` gets its own identity back the same way. An identity I set myself is kept. The DHCP client ID and DUID are made
  from the hardware address in use already, so they are new each time too.
- **What it costs.** A sign-in page asks again on each connection, the router may hand out a new IP address each time, and a
  router that lists its devices sees a new device each time.
- **Home with the real address** (`trust --home --real-address`) sends the real address and the computer's name there, so
  `address` leaves it alone and says so (nothing changed); `untrust` gives the network a made-up address again (`stable`).
  `trust --home --real-address` also gives the profile its own identity back, so its IPv6 address there stays the same.
- **Wired** profiles take the same command (`802-3-ethernet.cloned-mac-address random`): one profile joins whatever network
  its cable is plugged into, so `random` is what keeps two of those networks from telling it is the same computer. An
  iPhone's USB link is refused: its address is the phone's (above, "Wired networks").

`status` says it for the network connected now:

```
hardware address: random, a new made-up one each connection
wired hardware address: stable, made up, the same on every network this profile joins
```

Tests in `rust/heimdall/tests/cli_wifi_guard.rs`: `a_new_address_each_connection_is_the_owners_choice_per_network` (a stand-in
NetworkManager makes each connection's address from the profile as NetworkManager does: `random`, `stable` from the
identity, `${RANDOM}`; two connections to a `random` network get two hardware addresses and two IPv6 interface IDs, a
`stable` one the same twice, the default is unchanged; another network, Settings' own choice, trust, untrust and home with
the real address, wired, the refusals) and `address_mode_names_the_profiles_setting`.

## On every Wi-Fi network: TCP timestamps off, Bluetooth not discoverable

On every Wi-Fi network, whatever its level (untrusted, trusted or home), the guard changes two settings of the whole computer
while the network is connected, and puts them back when it goes. At first (HEI-29) this was for untrusted networks only; on
2026-12-02 I decided that trusted networks, my phone's hotspot among them, and home get it too.

- **TCP timestamps off** (`net.ipv4.tcp_timestamps = 0`, which covers TCP over IPv6 too). Every TCP connection otherwise
  carries a clock of this computer's. With the kernel's default (1, since Linux 4.10) the clock starts at a random value, so it
  no longer gives the uptime away (it does with the value 2), but its rate can still be measured and tells computers apart.
  Without timestamps TCP loses a finer measure of round trips and the guard against wrapped sequence numbers, which matters
  only where an old packet could linger in the network for tens of seconds at gigabit speeds; Wi-Fi, at home too, comes
  nowhere near that. Every Wi-Fi connection gets this in the synchronous `pre-up`, before it carries any traffic. The setting
  is the whole computer's: while Wi-Fi is connected, a wired connection beside it goes without timestamps too.
- **Bluetooth not discoverable.** Each Bluetooth adapter that BlueZ has discoverable is made not discoverable (its
  `Discoverable` property, over D-Bus with `busctl`, which never starts BlueZ), at `up`. Only that property changes: whether
  the adapter is on, connectable and pairable stays as it is. Devices already paired (headphones, a controller, the phone)
  still connect, and pairing that this computer starts (looking for a device and pairing it from here) works as before; only
  another device looking for this computer cannot find it. To pair from the other device's side, I make this computer
  discoverable while pairing (`bluetoothctl discoverable on`): the guard changes it again only at the next Wi-Fi connection,
  and BlueZ's own discoverable timeout ends it. With no adapter, or BlueZ not running, nothing is done.

What each was is kept in `/run/heimdall-wifi-guard/state.json` before it is changed (`tcp_timestamps_was`, the value;
`bluetooth_discoverable_was`, the adapters made not discoverable). Both are put back when the Wi-Fi network goes. Moving from
one Wi-Fi network to another (the first one's `down` came late, or never), `trust` and `untrust` change neither. A second
Wi-Fi connection, or the guard run again after a crash, finds them off already and keeps what was kept, so the guard's own
"off" is never taken for what was there. TCP timestamps go back only while they are still 0: a value I set by hand in
between stays, and if I keep them off myself, nothing is kept and they stay off. An adapter becomes discoverable again only if
it was before and is not now; BlueZ's own discoverable timeout then counts again, as it did. The state is in /run, so after a
restart both start from the system's own settings.

Wired networks are not part of this: a wired connection changes neither, and with no Wi-Fi connected both are as the system
has them. `status` says what is in force on the Wi-Fi network connected now:

```
TCP timestamps: off on this Wi-Fi network (back to 1 when you leave it)
Bluetooth: not discoverable on this Wi-Fi network (hci0; discoverable again when you leave it)
```

Tests in `rust/heimdall/tests/cli_wifi_guard.rs`: `tcp_timestamps_are_off_on_an_untrusted_network_and_back_after_it`,
`bluetooth_is_not_discoverable_on_an_untrusted_network`, `every_wifi_network_changes_tcp_timestamps_and_bluetooth` (a
trusted phone hotspot and home, NetworkManager's check asked about on the first only, status there, from one network to
another, trust and untrust, only `Discoverable` asked of BlueZ, a wired connection), and the guard's own functions in
`tcp_timestamps_steps` and `bluetooth_adapters_and_busctl_answers`. Every guard run in the tests has a network namespace of
its own with a file mounted over `/proc/sys/net/ipv4/tcp_timestamps`, and a stand-in busctl answers as BlueZ does.

## On untrusted and trusted Wi-Fi: NetworkManager's online check once per connection

NetworkManager finds out whether a connection reaches the internet by fetching a page over plain HTTP (Arch Linux's
`http://ping.archlinux.org/nm-check.txt`, its `[connectivity]` setting): when a connection comes up, and every 5 minutes
after, on every network. Everyone on the network sees that request, and in it "an Arch Linux computer, active now", for as
long as I am connected. Since 2026-12-02 (HEI-26, untrusted networks first, trusted ones later that day), on an untrusted or
trusted Wi-Fi network without the VPN's lockdown it runs at connect and is then switched off; home keeps it (below):

- **At connect.** When the network comes up, the guard asks NetworkManager for one check (`nmcli networking connectivity
  check`). When it finds the network online (`full`), the guard switches NetworkManager's check off with its
  `ConnectivityCheckEnabled` property over D-Bus (`busctl`, which never starts NetworkManager), the switch privacy panels use.
  NetworkManager's own check as the connection comes up runs in the same seconds; after that, none.
- **A sign-in page is still found, and seen passed.** That check is what finds a captive portal: NetworkManager answers
  `portal`, `heimdall-wifi-check` says "the network wants you to sign in first", and the desktop shows its "Sign in to this
  Wi-Fi network" notice and keeps preferring the network while I sign in. So on a sign-in page (or with no internet yet,
  `limited`, `none`) the check stays on, and NetworkManager goes on checking until it finds the internet, which is how it
  sees the sign-in done. Then its dispatcher (connectivity changed to `FULL`) runs `heimdall-wifi-guard online`, which
  switches the check off there too. With the check off, NetworkManager counts every connection with a route as online, which
  is what its last check had found. A travel router behind a hotel's sign-in page is the same case.
- **Where the VPN's lockdown holds nothing changes.** With the VPN set up, untrusted and trusted networks have the lockdown:
  it lets nothing out on the Wi-Fi but the VPN, so the check's plain requests never leave there, and the VPN's own
  connection is checked through the VPN. `sign-in` (the network open for 5 minutes on a sign-in page, then the VPN) waits for
  that check to see the sign-in done, so it stays on, and `sign-in` puts it back first if it is off (the VPN set up while on
  the network). `vpn-remove` on an untrusted or trusted Wi-Fi network checks once and switches it off at once.
- **Home keeps it** (HEI-93). At home the guard leaves NetworkManager's check as NetworkManager has it (on, unless I switched
  it off myself): it asks for no check, switches nothing and keeps nothing there, whether a VPN is set up or not, and
  `online` and `vpn-remove` leave it too. On, the check shows an outage at home in the network icon (the router's line down),
  and when the home network loses its internet NetworkManager moves the default route to a connection that has it (a cable,
  the phone's); off, neither would happen. A network made home while connected (`trust --home`, also where the lockdown held
  and is lifted) gets the check back if the guard had switched it off. One that stops being home while connected (`trust` or
  `untrust` on it) has no lockdown until it reconnects, so the check runs once there and is switched off.
- **Back as it was** when the network goes, and at the next connection's synchronous `pre-up`, so that each connection's own
  check at connect is a real one. Moving from one untrusted or trusted network to another (the first one's `down` came
  late, or never), and `trust` and `untrust` between those two levels, leave it as it is; moving on to a home network puts
  it back. It is switched on again only while it is still off. If I switched the check off myself, the guard leaves it
  off, asks for no check and keeps nothing.
- **Across a restart.** NetworkManager keeps a value set over D-Bus in its own
  `/var/lib/NetworkManager/NetworkManager-intern.conf`, so it survives a restart, while `/run` does not. The guard therefore
  keeps that the check was on in `/var/lib/heimdall-wifi-guard/kept.json` (`connectivity_check_was`): a laptop switched off
  on a café's network gets the check back at its next connection, Wi-Fi or wired. `NetworkManager.conf` is never touched.

Wired networks are left as they are. `status` says it on the Wi-Fi network connected now:

```
NetworkManager's online check: off on this Wi-Fi network once it was found online (on again when you leave it)
```

To look at it by hand: `busctl get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager
org.freedesktop.NetworkManager ConnectivityCheckEnabled` says `b false` on a Wi-Fi network once it is online, and `b true`
after it.

What this does not cover:
- The switch is NetworkManager's, for the whole computer: while a Wi-Fi network has it off, a connection beside it (wired, a
  phone's cable) is not checked either, and NetworkManager no longer moves the default route away from one of them that has
  no internet (it adds 20000 to the route metric of a connection its check finds offline). Home keeps the check for this.
- Once it is off, NetworkManager (and the desktop's network icon) goes on saying the computer is online if the network loses
  its internet later: a café's line goes down, or the phone's hotspot runs out of mobile data. The next connection checks
  again. At home, where the check stays on, the icon shows it.
- A network that never reaches the internet (`limited` or `none` to the end) is checked until it goes, as before: the check
  goes off only once the network is online.
- NetworkManager's answer is the computer's as a whole, as before: beside a wired connection that reaches the internet, a
  café's sign-in page counts as online, and the check goes off at connect.

Tests in `rust/heimdall/tests/cli_wifi_guard.rs`:
`networkmanagers_online_check_runs_once_per_connection_on_an_untrusted_network` (two connections, the guard run again, a
sign-in page and no internet yet until `online`, status, a restart on the network, then a wired connection first),
`networkmanagers_online_check_changes_on_untrusted_and_trusted_networks_and_never_at_home` (the levels, the VPN, home left
alone with and without it, from one network to another, trust and untrust, a network made home while the check was off and
where the lockdown held, home made trusted or untrusted while connected, vpn-remove at home),
`networkmanagers_online_check_off_by_my_choice_or_not_answering` and `networkmanagers_online_check_when_the_vpn_comes_or_goes`
(sign-in, vpn-remove): a stand-in busctl answers as NetworkManager does, and the stand-in nmcli counts the checks made over
the network. The dispatcher script: `packaging/tests/test_wifi_guard_dispatcher.py`.

## A saved hidden network

A hidden network does not say its name, so NetworkManager finds it by asking for it by name: a computer that has one saved
calls that name wherever it goes. Devices nearby can learn it, recognize this computer by it (whatever hardware address it
uses), and set up a network of that name. When a Wi-Fi profile marked hidden (`802-11-wireless.hidden yes`) comes up, at any
level, the guard says so in a notice of its own, `/run/heimdall-wifi-guard/hidden.json` (beside the connection's one note in
`last.json`, which it never replaces), and `heimdall-wifi-notify` shows it once per profile: "Hidden network saved: NAME". The
notifier remembers it by a digest of the profile's UUID, not by the network's name.

What to do about it:
- my own network: let the router show its name, then forget the hidden profile and join the network as usual;
- anyone else's: forget it (`nmcli connection delete UUID`, or Forget in Settings) and join it by hand, typing its name, when I
  am there.

Test: `a_saved_hidden_network_is_told_once_per_profile` in `rust/heimdall/tests/cli_wifi_guard.rs` (the guard and the notifier
together: a network with a name, a hidden one, the same one again, a second one).

## How a trusted network is recognized

A trusted network is matched by its saved NetworkManager profile, the network name in it, and its lock (WPA2-Personal
`wpa-psk` or WPA3-Personal `sae`). It is not matched by the router's hardware address. NetworkManager brings the profile up only
after the access point has proved it knows the password: through WPA2's 4-way handshake or WPA3's SAE exchange. A look-alike
network without the password never gets that far.

`trust` also keeps a fingerprint of the profile's saved password (sha256 of the profile and the password) in
`/etc/heimdall/wifi-trusted-keys.json`, readable by root only. Editing a saved profile to another password is all it takes to
make it join somebody else's network of the same name. The guard compares the fingerprint each time the network comes up, and
a profile with another password is untrusted and you are told. A password kept in the desktop's keyring instead of by the
system is not readable by root, so nothing is kept or compared for it.

This is why a **phone hotspot** stays trusted when it changes its hardware address on restart. The check's router warning
("the router's hardware address is different from the last time") is "ok" only when all of these hold: the network is trusted
at the trusted level (not home, not an entry from before the levels), the guard did not find its profile changed (its saved
password), and the new router address is one a device made up (locally administered, as phone hotspots use). Anywhere else a new router address is still a warning: another device on the
network taking the router's place looks the same.

What this does not cover:
- Anyone who knows the password can run a copy of the network.
- Under WPA2, someone with the password who captures the handshake can read traffic, and a weak password can be cracked
  offline. WPA3 has neither weakness. Use a long password, and WPA3 if the phone offers it.

**Never trustable:** open networks, Enhanced Open (OWE), WEP and enterprise (EAP) networks. None of them has a password that
every device must prove it knows. `trust` refuses them.

A **home** network is also bound to its router's hardware address, because the device list must never sweep a stranger's
network. When the router of a home network is a different one, the network counts only as trusted. The device list pauses,
the computer stays private, and you are told once a day. If you replaced the router, run `trust --home` again. If it is a phone
hotspot trusted before the levels, run `trust` (trusted, not home) on it.

The device list reads the same file: only an entry with no `level`, or with `"level": "home"`, is looked around. `"trusted"`
gives the status `not_home`; any other value (empty, null, a number) counts as untrusted (`not_trusted`), as the guard and the
check count it.

## Trusting a network from its notification

When the check says a Wi-Fi network I joined needs care ("Be careful on NAME") or is not safe ("Wi-Fi is not safe: NAME"), its
notification has a **Trust this network** button (since 2026-12-01). It runs `pkexec /usr/bin/heimdall-wifi-guard trust --uuid
UUID`, so it asks for the administrator's password, and it is the same `trust` as above: the "untrusted" notices stop, every
protection stays. The guard trusts the network only while it is the one connected (`--uuid`), and refuses one without a
password. After that, a second notification says what the guard said: "Wi-Fi trusted: NAME", or "Wi-Fi not trusted: NAME"
with its reason. Closing the password dialog changes nothing, and nothing more is said.

The button is there only where trusting makes sense, and otherwise the notification is the one it always was:

- on the "needs care" and "not safe" notices, never on "Wi-Fi checked" or "Wi-Fi protected";
- when the guard has the network as untrusted (not already trusted or home);
- when the network's UUID is known: the guard's `/run/heimdall-wifi-guard/state.json` names the connection it brought up (the
  check's `current.json` names it too, but that file is heimdall's alone), and it is used only when it is a UUID as
  NetworkManager writes it, since it goes on a command line;
- when the profile's lock can be trusted (WPA2/WPA3-Personal, asked of NetworkManager): an open, Enhanced Open, WEP or
  enterprise network gets no button, as the guard would refuse it.

The network's name is chosen by whoever runs the access point. It stays after `--` in every `notify-send` call and never goes
on a command line of its own.

`notify-send` waits until a notification with a button is answered or closed, while `heimdall-wifi-notify` is a oneshot unit
that its path unit starts, and everything left in that unit is stopped when it ends. So the notifier hands this one notice to
a unit of its own, `systemd-run --user --collect --service-type=notify --unit=heimdall-wifi-trust-STAMP
/usr/bin/heimdall-wifi-notify trust-ask UUID STAMP` (STAMP is a digest of the verdict's time). That unit shows the notice with
the button, says so to the user manager once it is on the screen (only then is the notifier done, and the verdict noted as
shown), waits at most an hour for the answer, and runs pkexec when the button is pressed. It ends with the graphical session.
Only the UUID and the stamp are on its command line. If the user manager cannot start it, or it cannot show the notice, the
notice is shown without the button. If a newer verdict has come in by then, that unit shows nothing: the newer verdict has its
own notice.

To try it, on a WPA2 or WPA3 network I have not trusted:

```
heimdall-wifi-guard status                        # "now on: NAME, untrusted (WPA2-Personal)"
nmcli connection up UUID                          # a new check; its notice has the button when it says "Be careful" or "not safe"
systemctl --user list-units 'heimdall-wifi-trust-*'   # a notice waiting for its answer
journalctl --user -u heimdall-wifi-notify -u 'heimdall-wifi-trust-*'
heimdall-wifi-guard status                        # after the button: "NAME: trusted (WPA2-Personal)"
```

`sudo heimdall-wifi-guard untrust NAME` puts it back.

Tests: `notify_trust_button` in `rust/heimdall/tests/cli_wifitools.rs` (fakes of nmcli, systemd-run, notify-send and pkexec:
the arguments of each call, the cases without a button, the answers, both sides together) and
`the_trust_buttons_side_says_when_it_is_shown`.

## When a notice is shown (HEI-110)

The verdicts, the guard's events and the hidden network's notice are shown by `heimdall-wifi-notify` in my graphical session,
and nowhere else: a text-only login has nothing that shows a notification. Its path unit (`heimdall-wifi-notify.path`) and its
service belong to `graphical-session.target`, as the desktop's own user units do. They start and stop with it.

- **At the start of a session** the notifier runs once, so a verdict from before the sign-in is shown then. It waits up to 30
  seconds for the panel to come up. Where nothing can show a notice yet and `notify-send` fails at once, it tries again for
  five minutes (`--retry 300` in its service: after 5 seconds, then less often, at last every 30).
- **Shown means shown.** `~/.local/state/heimdall/wifi-notified.json` notes a notice only when `notify-send` succeeded. One that
  could not be shown in those five minutes is tried again at the next verdict or event, and at the next start of a session. A
  session that crashes and starts again shows nothing twice.
- **Not systemd's `Restart=`.** Tried on 2026-12-22 in a container: once the service reaches its start limit, systemd switches
  the path unit off too (`unit-start-limit-hit`), and no later verdict is shown in that session.
- **A network I have left:** "Disconnect, or turn on a VPN" makes no sense hours later. When the guard knows no Wi-Fi
  connection and NetworkManager has none either, a verdict that was not shown yet is dropped (the file keeps its time as
  `left`), and so are the guard's words about the VPN and the router there. "Disconnected from NAME" is still shown.
- **How networking was held off before the sign-in** (HEI-134, [NET_GATE.md](NET_GATE.md)) is shown first, at the start of a
  session, when that was not the usual way: "The disk could not be written before the sign-in", or, critical, "Networks could
  connect before the sign-in". It is one notice for each such time.
- **On a full home disk** (HEI-134) the list of what was shown goes to `$XDG_RUNTIME_DIR/heimdall-wifi-notified.json` until
  the disk takes it again, and the list on the disk stays whole. Before, the first notice came again at every run there and
  the ones after it never.
- **Another desktop** gets the notices if it starts `graphical-session.target`, as GNOME and Plasma do. A bare window manager
  that does not start it shows none (the file guard of the privacy pack is started the same way).

The path unit is on for every account (`systemctl --global enable heimdall-wifi-notify.path`, on a first install) and is the one
switch for both. Up to 2026-12-22 it belonged to `default.target`, so it ran in every login, and in a text-only one a verdict
failed to show and still counted as shown. An upgrade moves the old link (`packaging/net/heimdall-wifi-notify.hook`); where I
had switched the unit off, it stays off. A removed package leaves its link behind, so the hook also runs when the package is
installed again (which switches the notifier on, as every first install does). A text-only login that is open during the
upgrade keeps the old unit until it ends.

`heimdall-wifi-aps-ask.path` (the "Join it" question, next section; with the package) belongs to the graphical session too
since 2026-12-28 (HEI-126); its link comes with the package, so an upgrade moves it. Since 2026-12-18 both are only for people's accounts (`ConditionUser=!@system`, HEI-108): the login screen's greeter is a system
account with a user manager of its own, and there the notifier would fail to make `/.local/state/heimdall` (the greeter's home
is `/`; read in its code and run with that home, not yet seen at a real login screen), and the question would go where no one
could answer it. The notifier's service has the same condition, because the path unit also starts it by itself.

Tests: `UserUnits` in `packaging/tests/test_install_layout.py` (every user unit on for every account has the condition;
systemd's own answer as the greeter, uid 955 in a virtual machine, and as uids 1000 and 60000; the units' targets; the
upgrade's hook), `what_could_not_be_shown_is_not_noted_as_shown`,
`a_notice_that_cannot_be_shown_yet_is_tried_again_for_a_while`, `a_verdict_that_comes_while_one_is_shown_is_shown_too`,
`a_verdict_on_a_network_the_computer_has_left_is_not_shown`, `how_networking_was_held_off_before_the_sign_in_is_shown_once`
and `on_a_full_home_disk_each_notice_is_shown_once` in `rust/heimdall/tests/cli_wifitools.rs`. On 2026-12-22 I also
ran the units in real user managers in a container: a text-only login, a graphical one whose panel took three seconds, a
session that crashed and started again, a login screen's account, and an upgrade with pacman while two people were signed in.

## Only access points it has joined (every saved network)

NetworkManager knows a saved Wi-Fi network by its name. Near another network of the same name (a café's, a friend's
restaurant's) my laptop kept trying it: the password exchange failed again and again, and it asked me for the password.
Since 2026-12-01 a saved network joins only through access points it has joined before (`heimdall-wifi-aps`, a small
service that follows NetworkManager's device monitor):

- **Learned by itself.** The access point a saved network joins (NetworkManager says "connected") becomes one of its own. A
  network that has never joined anything joins as before and learns its first one then.
- **Checked before the password.** When a saved network starts joining (NetworkManager's "prepare", before any password is
  exchanged) through an access point it has never joined, one of its own in range is joined instead; with none in range the
  join is stopped and I get a notification: "Join it" (the administrator's password) makes that access point the network's
  own and joins it, "Not now" leaves it. While a network is held, its own access points are looked for every 30 seconds in
  NetworkManager's last scan (no new scan is started), and it joins as soon as one is in range.
- **Nothing about places is kept.** Each access point is kept as a keyed hash of its hardware address (HMAC-SHA256 with a key
  of this computer's, `/var/lib/heimdall-wifi-aps/key`, root's alone), in `/var/lib/heimdall-wifi-aps/book`, so the file cannot be
  looked up against maps of access points. Nothing is sent anywhere.
- Roaming between access points while connected is NetworkManager's and the Wi-Fi chip's own and is not checked: the network
  keeps the password exchange it passed.

```
heimdall-wifi-aps status [--json]      what each saved network has learned, and the one held now (any account)
sudo heimdall-wifi-aps allow UUID      the held network joins through that access point, which is its own from now on
sudo heimdall-wifi-aps forget UUID     the network forgets its access points; its next join learns again
```

Tests: `rust/heimdall/tests/cli_wifiaps.rs` (a stand-in NetworkManager: the first join learned, the same name through
another access point held and asked, one of its own joined instead, "Join it", forget), the unit tests in
`src/cli/wifiaps.rs` (the hash against RFC 4231, NetworkManager's terse lines, the decision).

## What Heimdall still tells you on a trusted network

- **unsafe** (critical): any sign of an attack, at every level. That covers ARP spoofing, DNS answers that lead to a
  certificate this computer does not trust, intercepted HTTPS, changed web pages, and a look-alike network with different
  security nearby.
- **A network with the name of one you trust but not its lock** (critical), for example an open copy of your hotspot.
- **A device tried to reach this computer** (`lan-watch` info: listed, not notified), on every network but home. This covers a device on the
  network itself (a private or link-local address) starting a connection to this computer (a TCP SYN), sending it a new UDP
  packet (a direct question such as NetBIOS's "what is your name", unicast mDNS, LLMNR or SNMP) or pinging it. Packets of
  connections this computer made, late or stray packets, and anything from an internet address are never reported. Devices
  ask about others all the time, so each one is listed (an info alert: Settings shows it on the network's page under "Asked
  about this computer" and in Security under Everything) without a notification (my decision, 2026-11-22), once per device an
  hour and at most 30 devices an hour. A **warning** (a notification) comes only for what looks like a sweep: 6 different
  devices within 10 minutes (one device sweeping the network with made-up addresses, or someone scanning it), once an hour;
  one device trying many ports is the `inbound` check's port scan (10 ports in 10 minutes, from ufw's blocks). The hours are
  kept in memory, so they start again when heimdalld restarts.
- It needs heimdalld's firewall watch: `"firewall"` not turned off in `/etc/heimdall/config.json`, and the `systemd-journal`
  group (`packaging/arch/heimdall-firewall.conf.example`). `status` says whether these alerts are reported.
- The alert names the device's address and hardware address. Both go into the kernel journal and `alerts.jsonl`, and to your
  other computers if the mesh is on.

## A second router (rogue DHCP and IPv6 router advertisements)

A device on the network can put itself between this computer and the internet without touching the router: by answering
the request for an address before the router does (a second DHCP server handing out itself as the router or DNS server), or
by announcing itself as the IPv6 router. heimdalld watches for both on every network, wired ones too, at every level:

| What | Alert |
|---|---|
| A DHCP server, router or DNS servers different from those of the first lease of this connection | warning |
| A device other than the first IPv6 router of this connection announcing itself as a router | warning |
| A new IPv6 prefix announced more than a minute after the router's first announcement | warning; none on a phone's USB link (below) |
| An IPv6 router appearing more than 2 minutes after joining a network that had none | warning |
| On a trusted or home network, at the start of a connection: **one** of its DHCP server, router, DNS servers, the router's hardware address or IPv6 router differs from what it remembers | info ("changed, maybe a firmware update") |
| ... **two or more** of them at once | critical ("a different device may be posing as your router") |
| On a trusted or home network: a DHCP server or IPv6 router it does not know appearing in the middle of a connection | critical |
| On a home network: the router's hardware address changing in the middle of a connection, whatever its kind (on every other network the router watch reports it) | critical |
| On a trusted or home network that never had IPv6 on 3 connections: an IPv6 router appearing | warning |

**A phone's USB link** (an iPhone's `ipheth`, an Android phone's `rndis_host`, read from the interface's driver in `/sys`):
only the phone is on that cable, and carriers change the IPv6 prefixes they hand out, so a new prefix there is noted in
heimdalld's log (`rogue-router: ... is a phone's USB link`) and is not an alert (my decision, 2026-11-22, after 19 warnings in
four minutes on an iPhone's link). Every other signal is watched there as everywhere, and a phone's Wi-Fi hotspot is watched
like any Wi-Fi network.

Each alert (`lan-watch`, event kind `rogue_router`) is one per connection for the same values and carries what was seen
before and after, so how often the checks fire can be counted per network: `via` (`dhcp` or `ra`),
`signals` (which changed together, comma-separated: `dhcp_server`, `dhcp_router`, `dns4`, `dns6`, `gateway_mac`, `ra_router`,
`ra_prefix`, `ipv6_new`, `ipv6_late`), `judged` (`info`, `warning` or `critical`, by the table above), `network_kind` (the
network's kind, below; empty on a network that is not trusted), `before` and `after` (`signal=value;...`; `remembered` where a trusted network keeps only a hash),
`learned` (whether it contradicts what a trusted network remembers), `confidence` (`high`: a trusted network's memory and two
or more signals agree; `medium`: one of the two; `low`: neither), `level`, `ssid`, `iface`. Nothing is blocked: everyone else
on the network can still use it. The alert says what was seen and what to do.

How it looks, without sending anything:
- **DHCP** from what NetworkManager accepted. The dispatcher `91-heimdall-netid` (root) writes one line per connection coming
  up or going and per lease change: the server's identifier, the router and DNS servers handed out, the IPv6 DNS servers, the
  interface and the profile's UUID (no network name), to `/run/heimdall-net/netid.jsonl` (root's folder, mode 0750, group
  heimdall; the file 0640, cut to its last 200 lines past 64 KiB; gone at reboot). A rogue server that answers this computer
  first, or later at a renewal, is seen; one whose offer NetworkManager never takes is not (that would need a listener on the
  network, which heimdalld does not have: it runs as its own user without the capability to open one).
- **IPv6** from the kernel's routing table (`/proc/net/ipv6_route`, every 10 seconds): the link-local next hops of the default
  routes are the routers that announced themselves, the on-link prefixes are what they announced. A router announcing a
  lifetime of 0 (withdrawing itself) is not reported, and changes to the IPv6 DNS servers between leases are not seen.

**What a trusted or home network remembers** is kept in `/var/lib/heimdall/wifi/routers.json` (heimdalld's own, mode 0600): per
network a hash of its UUID, and per signal hashes of the values seen (sha256 of the UUID, the signal and the value), the number
of connections and whether it has had IPv6. These hashes are the router's fingerprint: the DHCP server, the router and DNS servers it hands out, the router's hardware
address (from the kernel's neighbour table) and the IPv6 routers. No address, name or hardware address is kept, and nothing at all for a network that
is not trusted (that would be a list of the places this computer has been). A new router is taken as the network's own once it
has been seen on 3 connections, so replacing the router gives a critical alert on each of the next 3 connections and then
stops. Only Wi-Fi networks have a level (from `heimdall-wifi-check`'s `current.json`); a wired connection is judged within the
connection only.

## Protective mode

Not built: Heimdall warns when someone looks to be in the middle; it does not act on the connection itself (pinning the
router's address, dropping other routers' offers, keeping DNS, forcing the VPN).

## What kind of network a trusted one is

A trusted or home network can be given a kind, my choice for it:

```
heimdall-wifi-guard kind [--uuid UUID]                 says it (no root needed)
sudo heimdall-wifi-guard kind KIND [--uuid UUID]       sets it: home-router, mesh, phone-hotspot, travel, other
```

It is stored as `"kind"` in the network's entry in `/etc/heimdall/wifi-trusted.json`; no `kind` (or `home-router`, which removes
it) means a home router, as before. `trust` and `trust --home` keep it; `untrust` removes the entry and the kind with it. A
network that is not trusted has no kind (`kind` refuses it). heimdalld judges a different router on the network by it:
- **home router:** its hardware address is the anchor;
- **phone hotspot:** a different router address after the hotspot restarts (a new connection) is expected. The anchors are the
  WPA2/WPA3-Personal handshake (a copy without the password cannot complete it), and the addresses and DNS servers it hands out;
- **mesh:** several router addresses of the same mesh are normal; the set learned is the anchor;
- **travel, other:** judged like a home router.

In heimdalld today: on a phone hotspot the router's hardware address and its IPv6 router address at the start of a connection
are neither compared nor remembered; on a mesh, each address is learned like a new router (after 3 connections), so the set
of the mesh's addresses is the anchor; the other kinds remember every signal.

On every kind, the router's address changing during a connection, or two addresses answering as the router at once, stays a sign
of someone in the middle. Heimdall never sets a kind. **In Settings:** "This network is" next to the trust level
and the discoverable switch on a saved Wi-Fi network's page (Yggdrasil 2026-11-17), read with `heimdall-wifi-guard kind --uuid
UUID` (`NAME: kind KIND`) and set with `pkexec /usr/bin/heimdall-wifi-guard kind KIND --uuid UUID` (polkit's default: the
administrator's password); on an untrusted network it is shown off, "Trust this network first".

Heimdall does not suggest a kind; it is always my choice.

## Discoverable: announcing on a network, whatever its level

Not announcing (discovery traffic held back by the quiet table) is the default on every network but home. A network can be made
**discoverable** on its own, independent of its trust level:

```
heimdall-wifi-guard discoverable [--uuid UUID]            says whether it is (no root needed)
sudo heimdall-wifi-guard discoverable on|off [--uuid UUID]   the network connected now, or the saved profile UUID
```

On a discoverable network this computer announces itself: what Avahi announces gets out, as the quiet table is loaded with its
outgoing discovery drops left out (its comment then reads `heimdall quiet 4 discoverable`). Every other protection stays: the
inbound log and alerts, ufw, the VPN and its lockdown, the router watch, its own hardware address there and no computer name in
its address requests. On the network connected now it applies at once. Home is always discoverable.

The choice is stored in the network's entry in `/etc/heimdall/wifi-trusted.json` (`"discoverable": true`). A network that is not
trusted gets an entry of its own, `{"ssid": ..., "level": "untrusted", "discoverable": true}`, which counts as untrusted
everywhere (the guard, the check, the device list). `trust` and `untrust` keep the choice; `discoverable off` on such an entry
removes it. A profile renamed to another network, or a trusted profile found changed (its lock, its saved password), is not
discoverable. `status` lists it (", discoverable") and says "discoverable here: yes" for the network connected now. The check
then does not ask for "not announcing": a covered network is still "protected", and the notice says what this computer
announces there.

**For Yggdrasil Settings** (a switch on a Wi-Fi network's page), asking for an administrator's password (remembered for a few
minutes; the owner's choice):
- read: `heimdall-wifi-guard discoverable --uuid UUID` prints `NAME: discoverable on`, `on (home)` or `off`;
- change: start the unit `heimdall-wifi-discoverable-on@UUID.service` or `heimdall-wifi-discoverable-off@UUID.service`
  (systemd's D-Bus `org.freedesktop.systemd1.Manager.StartUnit(name, "replace")`, or `systemctl start NAME`). The units run
  `heimdall-wifi-guard discoverable on|off --uuid UUID` as root. Starting a unit is polkit's
  `org.freedesktop.systemd1.manage-units`, whose own default for an active local session is the administrator's password,
  remembered for a few minutes (`auth_admin_keep`): exactly what the owner asked for, so Heimdall ships no rule of its own for
  it. The guard takes only a UUID as NetworkManager writes it (8-4-4-4-12 lowercase hex digits) and refuses one that is not a
  saved Wi-Fi profile.

What being discoverable means beyond "this computer announces itself":
- On a network nobody needs a password for (open, or a discoverable untrusted network generally), this computer also announces
  itself to any copy of the network with the same name, since nothing tells the two apart.
- Devices answering what it announces (or what it asks, such as mDNS questions) send packets to this computer that the quiet
  table counts as starting something; on a busy network these are listed as "a device tried to reach this computer" for
  those devices.

## The quiet table

On every network but home, the guard loads its own nftables table, `inet heimdall_wifi_quiet`, alongside ufw. It matches Wi-Fi
interfaces only (`wl*`), so a wired network, and the desktop, are never affected.

- **Output:** it drops this computer's discovery traffic on its way to the local network (multicast, broadcast, private and
  link-local addresses): NetBIOS (UDP 137, 138), KDE Connect (UDP and TCP 1714-1764), SSDP (UDP 1900), WS-Discovery (UDP
  3702), mDNS (UDP 5353), LLMNR (UDP and TCP 5355), Dropbox LAN sync (UDP 17500), Syncthing (UDP 21027), Steam (UDP 27036) and Spotify Connect (UDP 57621; Spotify also answers
  on mDNS and SSDP, held back above).
  Traffic to an internet address on these ports is not touched (PPTP 1723 and H.323 1719/1720 share the KDE Connect range).
  The computer does not announce itself with these, whatever program tries and however quickly it does so after joining. A
  program announcing itself some other way is not covered. The cost is that on these networks this computer cannot discover
  casting targets, printers or the other devices of those programs itself, unless the network is made discoverable.
- **Input:** it only logs and accepts. It logs only a packet that starts something (`ct state new`, and for TCP a SYN without
  ACK), aimed at this computer (unicast, not broadcast or multicast), from a private or link-local address: once per sender an
  hour, with the prefix `heimdall-wifi-in:`, at most 30 a minute. The network's router (its IPv4 gateway, which the guard puts
  in the table's `router4` set on each connection) is logged once per connection instead, with the prefix
  `heimdall-wifi-in-router:`, and is an info alert, not a warning: routers that keep a list of their devices (a device map)
  look at each one regularly. A router on IPv6 only counts as a device. heimdalld reads only the kernel's lines with that prefix, for
  a Wi-Fi interface and a private or link-local sender. ufw's own chains still decide, and they drop anything not allowed: a
  packet has to pass every base chain.
  IPv4 and IPv6 alike: `rust/heimdall/tests/quiet_netns.rs` loads the guard's own ruleset in a throwaway network namespace
  and writes TCP SYNs onto a veth named like Wi-Fi; one from a link-local IPv6 sender is logged once (the second is
  remembered and passes), one from a global address not at all.

Since 2026-12-02 (HEI-17) the table is in place from power-on: `heimdall-wifi-quiet.service` runs `heimdall-wifi-guard
boot` before NetworkManager brings any network up (and after a firewall that loads a whole ruleset at boot, such as an
`nftables.conf` that starts with `flush ruleset`). Before any connection every Wi-Fi interface counts as not home, as the table
has always matched every Wi-Fi interface: whatever announces this computer first after power-on, on whatever network, stays
in. The unit is on with the package, as the guard's dispatcher scripts are, so an upgrade gets it too. The table is loaded again
in the synchronous `pre-up` (when a home network took it away), before the connection carries traffic. It stays in place when
the network goes, ready for the next one, and is removed only when a home network comes up. `sudo heimdall-wifi-guard
quiet-check` prints the table and checks it with `nft -c`. `status` (as root) shows how many discovery packets it held back.

**Avahi keeps running** on every network (since HEI-17; before, the guard stopped it on every network but home). The table
holds back what it announces and answers on Wi-Fi, so stopping it only broke what uses it on this computer. The kernel refuses
its packets to the network (`sendmsg`: Operation not permitted), and Avahi carries on. Avahi stopped by a guard from before
this (`avahi_was_on` in `state.json`) is started again at the next connection. Wired networks see what Avahi announces, as
they always did with only a wired network connected (the table is Wi-Fi's). At home, what Avahi announced in the seconds
between the connection coming up and the guard's `up` taking the table away is not sent again; a device that asks for this
computer gets its answer once the table is gone.
`rust/heimdall/tests/quiet_netns.rs` runs `heimdall-wifi-guard boot` itself in a throwaway network namespace while a stand-in
for Avahi keeps announcing out of a veth named like Wi-Fi: before, its mDNS (IPv4 and IPv6) arrives on the other end; after,
none does, while the sender keeps running and a packet to a port that is not discovery's still arrives. The guard's own
tests: `the_quiet_table_is_in_place_from_boot_and_avahi_keeps_running` in `cli_wifi_guard.rs`.

The table was loaded in a throwaway network namespace
on a real kernel and sent packets: a SYN, a UDP packet and a ping from a private address were logged; a lone ACK, the answers of
a connection this computer made and packets from a public address were not; the discovery ports above were held back and DNS
was not.

## The verdict: protected

`heimdall-wifi-check` no longer counts the router or the phone hotspot itself as "another device". Its gateway address, and any
address carrying the gateway's hardware address, are left out. `results.jsonl` records how many devices were heard, never their
addresses, and is created mode 0640 (readable by heimdall only).

When other devices are heard, the network is not simply "needs care". If the guard has checked that the protections which
make being seen harmless are in force, the check is **covered**. Those protections are:
- ufw on, dropping incoming connections by default, and none of its own allow rules (`user.rules`, `user6.rules`) letting in a
  service that listens here beyond this computer (`ss`). They are read as ufw's backend reads them: a rule's comment
  (`comment=` in hex) comes off first, logged rules (`allow_log`, `limit_log`, `allow_log-all`) count, application rules
  ("OpenSSH") count, a rule with no direction is incoming, forwarded (`route:`) rules do not count. A rule that does is named in
  the caution and in `status`. `docs/MESH.md`'s own rule for the mesh port is one;
- the quiet table loaded, muting discovery, on this Wi-Fi interface (not asked on a network made discoverable);
- the computer's own hardware address in use.

A covered check gives the verdict **protected**, along with a plain list of what is still visible: that this computer is there
and answers pings (ufw's default rules answer them), the names of the sites you visit (DNS is not encrypted) and how much you
send. A VPN hides the last two. A protected network is one low-priority notification the first time, and an info alert in
Heimdall.

A protection that is not in force yet keeps the verdict at caution and names what is missing. On the first connection to a
network, for example, the private hardware address applies only from the next connection on.

The guard's `up` and the check both start when the connection comes up, and neither waits for the other. The guard's `pre-up`
marks the connection as coming up in its state, and the check waits for the guard's `up` to finish (at most 45 seconds) before
reading the protections. A mark older than two minutes is ignored. A late `down` of the previous connection leaves the next one
alone: its state, its lockdown and its VPN. When the guard finds the profile untrusted (its saved password changed), the check
records it as untrusted too.

## Time

The check may take `HEIMDALL_WIFI_CHECK_LIMIT` seconds (240 by default; its unit allows 300). Past half of that, no more secure
connections are asked of DNS answers ("could not confirm"). When the limit is reached, the check writes what it found so far,
with a warning "the check could not finish within N seconds", so a network that holds answers back cannot keep it from
reporting.

An Enhanced Open (OWE) network with the name of the one joined, nearby, is an evil twin: anyone can make one without the
password.

## DNS answers outside a site's own network

A well-known name that resolves outside its owner's network is not called spoofing on that ground alone, and no other company's
network is taken as the owner's. Heimdall opens one secure connection to each such address (at most 4 for each name), using the
name, and checks the certificate:
- a genuine certificate is "ok", because the answer leads to the real site;
- a certificate this computer does not trust is "bad: DNS spoofing";
- no answer is "caution: could not confirm", and so is an address beyond the 4 asked.

An answer that is a local address (private, link-local) must show the genuine certificate too; anything else is "bad". An
answer that points at this computer itself (127.0.0.0/8, 0.0.0.0/8) is "bad" without asking.

## Known limitations

- The notification's button only trusts. Home, the real address and discoverable are Settings' choices (or `sudo
  heimdall-wifi-guard trust --home`, `discoverable on`).
- Devices that look up this computer, and new devices on trusted networks that are not home, are not reported.
- The router's fingerprint does not include the DHCP option set (NetworkManager's dispatcher does not pass it), the router's
  admin certificate or SSH key, or the RA lifetimes.
- A known device on a home network announcing another device's name is not reported (a device taking another's address is:
  [DEVICES.md](DEVICES.md)).
- Enterprise (EAP) networks cannot be trusted.
- DNS is not encrypted.
