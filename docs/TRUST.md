# Trust: the signed list of the AI agents' behaviour files

**Why.** Sarina's behaviour is set by files: Sarina's rules (`~/.sarina/policy.json`), Sarina's tool connections (`mcp.json`), Sarina's skills
and skill collections (`~/.sarina/skills`, `skills.json`, `vendor/`), Sarina's agent profiles (`~/.sarina/agents`), and the settings
of Sarina's service (`/etc/sarina`) and of Heimdall (`/etc/heimdall/config.json`). The add-ons that packages bring
(`/usr/share/sarina/addons`) say which programs Sarina starts and which tools a turn gets. Most of them are writable by the user's account, so
any program running as the user (an AI-aimed virus, a poisoned download) could change how Sarina behaves by editing a Markdown file.

**What.** The owner keeps a list of those files with the SHA-256 of the content they approved, signed with an Ed25519 key that only
root can read. Approving needs the owner's password (sudo); a program running as the user cannot sign anything. Anyone can check a
file against the list.

- **Heimdall** watches the listed files and folders. A change that matches the signed list is an *info* finding (an approved change);
  a change, a new file in a watched folder (a planted skill) or a deletion that does not match is *critical*. Changes are judged after
  a two-minute grace, so a change made and then signed is quiet.
  A file under `/usr` that is just as its package ships it, by pacman's own list, is *info* without a signature: an add-on installed
  or brought up to date by pacman. One that no package has, or that differs from the package's, is critical (HEI-104, 2026-12-31).
  What takes the place of a watched file and is no plain file (a named pipe, a folder, a socket, a link that leads nowhere, a file
  larger than 1 GiB) is critical too, whatever the list says: nobody can check what an agent reads there. So is a link laid into a
  watched folder; the alert names where it leads, and a change of the file it leads to is told as well (HEI-130, 2026-12-24).
- **Sarina** (in enforce mode) checks every behaviour file before using it: an unapproved skill, section, agent or tool connection
  file is not used, and an unapproved rules file (policy.json) stops Sarina, since ignoring it could drop the owner's own restrictions.
  Files under `/usr` belong to installed packages and are not checked.
- **Known-good copies.** Every signed content is also kept, root-only. `heimdalld trust restore` puts back what was approved, so after
  an attack the agents come back exactly as they were approved, without anything to relearn.

Nothing here hides anything from the owner: every file stays plain text and readable; the protection is that changes need the
owner's signature.

## Modes (`/etc/heimdall/trust/mode`, root-owned)

| mode | Heimdall | Sarina |
| --- | --- | --- |
| `off` (default) | watches only its own list (`fim_paths`), as before | uses every file |
| `watch` | also the agents' files: unsigned change = critical alert, signed = info | uses every file |
| `enforce` | as watch | refuses unapproved files |

`off` while the agents are still being trained and their files change daily; `watch` once they settle; `enforce` when they are done.

## Commands

```
sudo heimdalld trust init                 # the signing key, and the default watch list for the user who ran sudo
sudo heimdalld trust sign --watched       # approve everything watched as it is now (the starting point)
sudo heimdalld trust mode watch           # restarts heimdalld so it watches the agents' files
heimdalld trust status                    # mode, signed files, what is watched
heimdalld trust verify                    # each watched file and link: ok, CHANGED, MISSING or UNSIGNED (exit 1 if any is not ok)
sudo heimdalld trust sign ~/.sarina/skills/my-skill    # approve a change you made
sudo heimdalld trust forget PATH          # take a file off the list (after deleting it on purpose)
sudo heimdalld trust restore [PATH]       # put back the approved content of changed or deleted files
sudo heimdalld trust watch add|remove PATH
```

`restore` never deletes a file the list does not know (a planted file): the alert names it, and removing it is the owner's decision.
Nor does it lay a copy where a file is missing because Heimdall holds it, or bring back what ClamAV knows or I confirmed as a threat: it
names the file with the reason and ends with 1 (since 2026-12-24, HEI-131). A held file goes back as it was with `heimdalld immunity
release`. That can fail: its copy in quarantine is damaged, or it was root's in a folder that an account can write to, where root writes
nothing. Then `heimdalld immunity forget` lets go of it, and after that `trust restore` lays the signed copy. The line names all three
commands. `heimdalld contain release` lays that copy by itself.

A file whose content is as signed but whose mode or owner was changed is `CHANGED` too, with a line on standard error that says how,
and `restore` gives it back what it had (since 2026-12-28, HEI-137; only for a file signed since 2026-12-24, as the older lists do not
say). A file of root's in a folder that an account can write to comes back as that account's: then that is right too. The file watch
goes by the content alone, so a change of the mode raises no alert by itself. Two restores at once take turns.

It ends within limits also when a folder does not answer: five minutes to read or write one file, and two for all files together that are
right already but were written within the last minutes, so that they are on the disk. The first file that fails ends it, with its name.

A file comes back with the mode, the owner and the group it had when it was signed. In a folder that an account can write to only that
account writes, so there it is the account's. A list that was signed before 2026-12-24 or by the Go heimdalld does not say what they were:
then a program (ELF, or a script that begins with `#!`) comes back as 0755, all else as 0644, and it belongs to the owner of its folder.
Signing a file again adds it.

What a package ships under `/usr` needs no signature: `sign --watched` leaves it out and says so, and `verify` calls it `ok` while it is
as shipped. So `restore` never lays an outdated copy over a newer package's.

A watch list made before 2026-12-31 does not have the add-ons yet: `sudo heimdalld trust watch add /usr/share/sarina/addons`.

`sign` leaves out what is no plain file and every link in a folder, and names each on standard error: a link can lead to a file that
only root can read, and whoever laid it there must not get that approved. To approve what a link leads to, put the file itself in
the folder.

## Files (`/etc/heimdall/trust`)

`owner.key` (0600 root), `owner.pub`, `manifest.json` + `manifest.sig` (the list and its signature over the exact bytes), `mode`,
`watch.json`, `approved/<sha256>` (0700 root: the known-good copies). The list has the SHA-256 of each file (`files`) and its mode, owner
and group (`files_as`, [CONTRACTS.md](CONTRACTS.md)).

## Limits

- Root defeats it: a program running as root can sign. The protection is against everything that runs as the user, which is where
  an infection usually starts; the root password and Heimdall's other detectors guard the rest.
- The signing key is a file readable by root. Sealing it with the TPM (`systemd-creds`) is the next step; a lost key means signing
  everything again after `trust init` on a new key (nothing is lost but the old signatures).
- Heimdall reads watched files in a home folder with the read-only capability `CAP_DAC_READ_SEARCH`, which the connection-watch drop-in
  (`heimdall-connwatch.conf.example`) gives it; without that drop-in it only sees files its own account may read. It cannot write them.
  A folder it cannot look into is said once (`fim_unreadable`, [INTEGRATION-FAILURES.md](INTEGRATION-FAILURES.md)).
- A link in a watched folder is followed to the file it leads to with heimdalld's own rights. With the capability above that can be a
  file only root may read: the alert then tells whoever may read the alerts that it exists, and the SHA-256 of what is in it.
- A link to a folder is told and not followed: what is in that folder is not watched. A watched folder is looked through up to 5,000
  files; one with more is said once.
