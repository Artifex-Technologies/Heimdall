<p align="center"><img src="docs/icon.png" width="112" alt="Heimdall icon"></p>

<h1 align="center">Heimdall</h1>

<p align="center">The security agent of Labyrinth OS and LykanOS. It watches the computer, its network and the AI agent on it,<br>
and says in plain words what is wrong and what to do.</p>

<p align="center">
  <a href="#start-here">Start here</a> ·
  <a href="docs/FEATURES.md">Everything it does</a> ·
  <a href="docs/COMMANDS.md">Commands</a> ·
  <a href="docs/BUILDING.md">Build it</a>
</p>

<p align="center">
  <a href="https://github.com/Artifex-Technologies/Heimdall/actions/workflows/rust.yml"><img src="https://github.com/Artifex-Technologies/Heimdall/actions/workflows/rust.yml/badge.svg" alt="rust"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MPL--2.0-blue.svg" alt="License"></a>
</p>

<p align="center"><img src="docs/pictures/security.png" width="860" alt="Settings, Security: Heimdall is watching, no critical alerts and no warnings in the last 24 hours"></p>

**Every check runs on this computer, and nothing about it is ever sent.** Heimdall itself never connects off the machine. A separate
updater downloads the public lists it checks against.

## Start here

| You want to | Go to |
| --- | --- |
| Install it on Labyrinth OS | Tick it on the installer's Optional software page, or get it in Agora later |
| See what it found | Settings > Security |
| Know all it looks for | [What Heimdall does](docs/FEATURES.md) |
| Use it in a terminal, or from a program | [Commands and the local API](docs/COMMANDS.md) |
| Build it or change it | [Building, testing and packaging](docs/BUILDING.md) |

## What it looks after

- **The computer:** changed system files, hidden processes, packages and kernels with known holes, settings that could be safer.
- **The network:** first connections, addresses on threat lists, port scans, fake access points and routers, new devices on networks you trust.
- **Files that arrive:** malware goes into quarantine, and what ClamAV does not know yet can be learned.
- **Your privacy:** hidden information in files, sounds that give away where a recording was made, names sent over Wi-Fi.
- **The AI agent:** hidden instructions, leaked passwords, changed rules. A compromised agent can be stopped and locked out.

Heimdall runs by itself, as its own user, and works the same [without an AI agent](docs/STANDALONE.md).

## What it looks like

<p align="center"><img src="docs/pictures/network.png" width="860" alt="Settings, a Wi-Fi network's page: devices on it, Wi-Fi checks and Heimdall's choices"></p>
<p align="center"><sub>Each network has a page: the devices on it, a check for slow Wi-Fi, and whether others may find this computer.</sub></p>

<p align="center"><img src="docs/pictures/privacy.png" width="860" alt="Settings, Security, the privacy switches"></p>
<p align="center"><sub>The privacy switches: the private microphone, checked downloads, hidden information and look-alike names.</sub></p>

## Try it

```
heimdalld wifi-health
heimdalld origin 9.9.9.9
sudo heimdalld kernel-check
```

Why the Wi-Fi is slow, where an address belongs (looked up offline), and which known holes the installed kernels have.

## Off until you switch it on

Heimdall watches and warns from the first start. These wait for you:

- the [signed list](docs/TRUST.md) of the AI agent's behavior files
- [automatic containment](docs/CONTAIN.md) of a compromised agent, and its emergency step
- [holding back](docs/REMOTE_ACCESS.md) remote-access tools you did not approve
- [disguising your voice](docs/VOICE_DISGUISE.md)
- [alerts shared](docs/MESH.md) with your other computers

## More

| | |
| --- | --- |
| How it is built inside | [Architecture](docs/ARCHITECTURE.md), and the [contracts](docs/CONTRACTS.md) other projects rely on |
| Why Rust, measured | [Rust migration](docs/RUST_MIGRATION.md) |
| Whose ideas and data it uses | [References](docs/REFERENCES.md) and MITRE's [ATT&CK notice](NOTICE-ATTACK) |
| When it and Sarina do not reach each other | [Integration failures](docs/INTEGRATION-FAILURES.md) |

<details>
<summary><b>The Artifex Ecosystem</b></summary>

| Repository | What it is |
| --- | --- |
| [Labyrinth_OS](https://github.com/Artifex-Technologies/Labyrinth_OS) | privacy- and security-first Linux distribution (CachyOS-based), made for gaming too |
| [LykanOS](https://github.com/Artifex-Technologies/LykanOS) | the security edition, built on the same desktop and tools |
| [Yggdrasil](https://github.com/Artifex-Technologies/Yggdrasil) | the desktop environment both systems use (panel, Settings, Agora, Minos, the compositor) |
| [Sarina](https://github.com/Artifex-Technologies/Sarina) | optional local AI assistant that runs on this computer |
| [Heimdall](https://github.com/Artifex-Technologies/Heimdall) | **this repository**: the security agent: watches the computer, its network and Sarina |
| [Limbo](https://github.com/Artifex-Technologies/Limbo) | disposable sandboxes for apps, Windows programs and untrusted files |
| [Kairos](https://github.com/Artifex-Technologies/Kairos) | frame generation for games (a Vulkan layer) |
| [Argus_App](https://github.com/Artifex-Technologies/Argus_App) | desktop console for the Flipper Zero (a qFlipper fork) |
| [Argus_Firmware](https://github.com/Artifex-Technologies/Argus_Firmware) | Flipper Zero firmware fork |
| [Daedalus_CAD](https://github.com/Artifex-Technologies/Daedalus_CAD) | 3D modelling and CAD (SketchUp-style) |
| [Icarus](https://github.com/Artifex-Technologies/Icarus) | vehicle diagnostics and tuning |

How they fit together: Sarina's [ECOSYSTEM.md](https://github.com/Artifex-Technologies/Sarina/blob/main/docs/ECOSYSTEM.md).

</details>
