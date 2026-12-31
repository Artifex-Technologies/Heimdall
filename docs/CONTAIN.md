# Containment: stopping a compromised AI agent

When Sarina (or anything posing as Sarina) may be compromised, Heimdall stops Sarina in steps. Each step goes further only when the one
before did not hold.

0. **Evidence.** Heimdall saves what is needed to learn what happened, in a root-only folder
   (`/var/lib/heimdall-evidence/<time>/`, `sudo heimdalld contain evidence` lists them): every process (Sarina's with the SHA-256 of
   the program actually running, its memory map, open files, connections and environment with secrets hidden), the network connections,
   what is on the graphics card and in the model server, the last hour of the system log, copies of Sarina's behaviour files that are
   not as approved, and Sarina's newest sessions. Capped at 256 MiB. What only running processes can show is saved before Sarina is
   stopped, and Sarina's services run on for five seconds at most for it. These count from the beginning of the command, with the
   removal of the request and the lock's second in them. The rest is saved after.
   The behaviour files that are not as approved, and the programs outside `/usr` that Sarina's processes ran, go into quarantine
   ([IMMUNITY.md](IMMUNITY.md)). That is quick and comes first; ClamAV is asked about the copies afterwards.
   `evidence saved in ...` is printed only when every file of it was written. When the disk is full, for example, or the process
   that collects it ended before it was done, the line says that the evidence is not whole, what is missing and why; whether the
   containment itself held is said separately.
1. **Contain.** A lock (`/etc/heimdall/contained`) is written first, so a Sarina that is just starting refuses. Then Sarina's
   services are killed, each whole; after them what else runs under Sarina's name; Sarina's services and timers (`sarina*`) are
   stopped in systemd too, also one that only waits for its next start, and the AI models are unloaded from the graphics card
   (Ollama, `keep_alive 0`). When the lock cannot be written, or not within a second (any account can keep the disk busy), Sarina is
   stopped all the same. The lock is tried once more, for half a minute at most: before the check, where it counts if that fails
   again, and in the emergency step before the restart.
   On a full disk the lock is there without its text, which makes it no less a lock, and a line says that its reason is missing. One
   that was there already keeps what it says. A file system without a free inode (ext4 has a fixed number of them) takes no new file
   at all: then there is no lock, the containment did not hold, and the restart of the emergency step finds none either.
   When Sarina is contained once more, or the emergency step follows, the lock gets the new reason and keeps the time of the first
   containment (since 2026-12-24, HEI-131).
   The lock survives a restart: nothing comes back until the owner releases Sarina. Limbo stops the runs Sarina's agents started
   and refuses new ones while the lock exists.
2. **Check.** A minute later: does a Sarina process run, or does systemd call one of Sarina's services, timers or scopes active? A
   program that hands on to a new process before it can be looked at counts too, when ten looks in a row find new numbers in
   Sarina's services and none of them running any more. If nothing runs, containment held, and the desktop, games and everything else keep running. When only systemd says so, Sarina's services are
   watched for ten seconds more, and what happens there decides (see below). What came back is stopped once more, but the
   containment did not hold. A model that is loaded again is unloaded once more, and a line says it; it counts only together with
   something of Sarina's that runs (see below).
3. **Emergency (the last resort).** The approved behaviour files are put back from the known-good copies (`heimdalld trust
   restore`, see TRUST.md), so a file the attacker changed cannot corrupt Sarina when Sarina comes back; the place of a held file
   is left to the release. The login screen (and with it the desktop) and the model server are stopped, every program using the
   graphics card is killed (games too), an NVIDIA card is reset (its memory is cleared), and the computer restarts. The lock
   stays, so the restart does not bring Sarina back.

## What other accounts can do about it

Part of what Heimdall looks at is in the hands of ordinary accounts: their processes, their folders, a file system whose program
never answers. They can also start as many processes as they like and call them what they like. Neither keeps Sarina running
(HEI-119).

**What stops Sarina does not depend on a look at anybody else's processes.** Sarina's services are found by the place systemd gives
them: the control groups below `/sys/fs/cgroup/system.slice` that belong to the units named `sarina...`. Only root can put a process
there, and none gets out by starting others.

- Their processes are listed by these groups, so what they show is saved without a walk through `/proc`. Then each group is killed
  whole (`cgroup.kill`): everything in it at once, however fast it starts more. systemd is told right after to stop them, or it would
  start them again; what it had started by then is killed the same way.
- Sarina can have a crowd of processes in a service too. Those there was no time to look at are killed with the others, and
  `notes.json` says how many they were.
- Right before a service is killed Heimdall looks into its group once more, for a quarter of a second at most, the newest process
  first: a program that was started after the first look goes into quarantine too. What this look does not get to is killed with the
  rest, and `notes.json` says how many processes that were (since 2026-12-24, HEI-133).
- Only then Heimdall goes through all processes, for what was started by hand under Sarina's name (in my terminal, by my own
  systemd). It may run for five seconds more, so that what it shows is saved too. The list of process numbers is read first and
  quickly, then each process is looked at, and in the stop each of Sarina's is killed as soon as it is found and its program is
  opened, so what only the stop finds goes into quarantine like the rest. A process is held by the kernel (a pidfd) from before its
  name is read until it is killed, so its number cannot be another's by then.
- `ss`, which lists the network connections of the whole computer, goes through everybody's processes itself. So it is waited for one
  second only; the connections of each Sarina process are saved with it, from the kernel's own tables.
- What somebody else can still slow down is the second part, which looks at their processes.
- Where the kernel has no such groups, or no `cgroup.kill` (before Linux 5.14), Sarina's services are stopped by the walk like
  everything else, and a line says so.

**What does not answer is left behind.** Whatever looks at these things works in a process of its own, which is killed when it
takes too long and at the latest when the containment ends:

- What Sarina's services show is waited for four seconds at most, what else runs under Sarina's name four more, the rest of the
  evidence a minute. A suspicious file has ten seconds to get into quarantine; one that needs longer has a second turn later, of two
  minutes. Whatever part of its copy was written by then is removed.
- The check comes a minute after the stop, whatever the evidence does. After it, the evidence gets ten more minutes, and a line
  says that Heimdall is still working on it and for how long at most; before the emergency step puts files back, two. What is not
  done by then is left, and about the files ClamAV gave no answer about it is asked when their analysis runs
  ([IMMUNITY.md](IMMUNITY.md), "The request queue").
- `notes.json` in the evidence folder names what did not answer in time, what could not be written, and every suspicious file that is
  not in quarantine, with the reason; of more than 200 of a kind it names 200 and says how many more there are. The line in the
  journal counts them. It also says when processes of Sarina's had ended before they could be looked at, and when nothing of
  Sarina's was running at all, nor had to be stopped.
- A behaviour file that cannot be opened or read is named there with the reason, and so is a folder of them, or one in it, that cannot
  be gone through. A device or a FIFO in the place of a behaviour file is not opened, also where a link leads to it (`not a regular
  file`). A link in such a folder is compared by the file it leads to; that file is copied when it is not as approved, and never moved.
- What is found when nothing can be held any more, right before the emergency step restarts the computer, is named too.
- As soon as Sarina is stopped `notes.json` lists the programs that are `to be held`, before the first file goes into quarantine the
  behaviour files too, and it is written again after each. A containment that is killed meanwhile leaves this list, beginning with
  `not finished`. The next containment does not carry it on; `heimdalld contain evidence` marks such a folder `(not finished)`, and
  `(not whole)` one with files that could not be written.
- A Sarina process that was killed and cannot end yet, because such a file system does not answer it, runs no more: the check counts
  it as stopped. A process of which one thread still runs is not.

**A crowd takes only its own part.** Heimdall keeps 128 of the programs open that Sarina's processes run, each once and Sarina's
first, and 32 of those that only carry the name; it names the others. A program is Sarina's as soon as one of Sarina's processes runs
it, whoever was seen with it before. The memory map, environment, open files and connections are saved of 256 Sarina processes and of
32 that only carry the name. Accounts that may not use Heimdall share 64 MiB of the evidence, and their files go into quarantine after
mine and Sarina's. A line, the lock and a notification name 20 of a crowd and say how many more there are.

**A large file takes no time from the small ones.** An account can make a file of 1 TB that takes no room on the disk. What is larger
than quarantine keeps (256 MiB) is neither read, compared nor held, only named with that reason, and of the others the small ones come
first. Such a behaviour file is still put back from the approved copy by `release` and by the emergency step.

**What cannot be told did not hold.** If `/proc` cannot be read, if systemctl does not start or says no, or if a process cannot be
killed, then the containment did not hold: the line says why and the exit code is 1. It never counts as "nobody is left". That there
is no such unit is an answer. A process counts as one that could not be looked at only when neither its own name nor its program's can
be read, and never when it is somebody else's: otherwise any account could make every containment fail with a program in a folder so
deep that its path cannot be read.

**systemd's word alone does not count.** Every account can ask systemd questions, so many that it does not get to stopping a unit and
gives no answer within 20 seconds. So when no process of Sarina's is left, and systemd says that one of the units runs or is being
started, or says nothing in time, Heimdall watches the control groups of Sarina's services for ten seconds: longer than the five after
which systemd starts Sarina's service again. When something is started in one of them meanwhile, or a process of Sarina's runs after
all, the containment did not hold. Otherwise a line gives systemd's word and says that it does not count, and systemd is asked to stop
the units once more. If the groups cannot be watched, the containment did not hold.

**A loaded model alone does not count.** Whoever can reach the model server can load a model into it again: every account of this
computer, and whoever else it is open to. If that made a containment fail, any of them could restart the computer where
`auto_emergency` is on. So at the check a model that is loaded again, and a model server that does not say, count only when something
of Sarina's runs too; otherwise a line says it, the model is unloaded once more, and the containment held. A model does nothing by
itself: what acts is the agent, and that is stopped. It also means that a model somebody loads after the check stays loaded.

**Somebody else's process with Sarina's name** (`sarina`, `sarina-...`) is killed too and a line names it, but it does not count at the
check: otherwise anybody could make every containment fail by starting one again and again, and with `auto_emergency` restart the
computer. Whose a process is, Heimdall tells by what its account cannot choose: Sarina's are those of root, of the accounts that may
use Heimdall (`api_users`, `api_groups`), those in a system service named `sarina...`, and those in the session of such an account
(its containers have other ids). A process of root is somebody else's when it runs in the session of an account that may not use
Heimdall, or was started from its login (a job of cron): anybody can start a program that becomes root, such as `sudo`, under any
name. If whose it is cannot be read, it counts as Sarina's. In the same way a program of another account that listens at the model
server's address is not asked.

**Only the file that was looked at is removed.** A process can live in folders of its own, so the path of its program may be
another file for everybody else, the lock itself for example. Heimdall copies the file the process runs and then removes it only if
it is the one at that path, without following links. From a process of another account it removes a file only when the file belongs
to that same account: anybody can start my program under Sarina's name. Nor does it remove a file where nothing is ever moved from:
under `/run` or `/dev`, for example, or one that belongs to an installed package. In all these cases the file stays, the copy is kept
as a suspect, and `notes.json` and `heimdalld immunity list` say that it was not moved and why.

What this does not cover:

- systemd is asked about the system's units. Those of an account's own systemd (Sarina's app host) are seen by their processes only.
- A socket or path unit of Sarina's that is active does not count: it starts a service, and the lock keeps that one from starting.
- An account can still make the evidence slower and longer, hide its own things in a crowd, and keep what was started by hand under
  Sarina's name running for some seconds longer.
- A program that was started by hand under Sarina's name, so outside of Sarina's services, can start new processes as fast as Heimdall
  finds them. A stop goes through all processes up to ten times and kills what it finds. In my trials with 200 processes that each
  start others without a pause that was mostly enough, and all were gone within two seconds. In one of them some got through and ran
  until the check, which stopped them and said that the containment did not hold. The check goes through the processes once: a program
  that goes on in a new process every fraction of a millisecond can be missed there, and then the line says "held" while it runs.
- A program outside Sarina's services that carries another name, itself and its file, is not found. So is one in a folder so deep
  that the path of its file cannot be read, when its own name is another.

## Who does what

`heimdalld` runs unprivileged. On a critical finding about the agents it only writes a request
(`/var/lib/heimdall/contain-request.json`); the root unit `heimdall-contain.path` / `.service` carries it out. The findings that
count: an unapproved change to one of the agents' behaviour files (trust in watch or enforce mode), and a session that kept asking
for tools its tier does not allow. An injection phrase alone does not: it is often only text Sarina read. At most one request every
ten minutes, none while the lock is there. However often that file changes, the units do not give up (since 2026-12-31).

## Switches (`/etc/heimdall/contain.json`, root-owned)

```json
{ "auto_contain": false, "auto_emergency": false }
```

Missing means both off, which is the default (while Sarina and Heimdall are still being trained). `auto_contain` lets Heimdall
contain by itself; `auto_emergency` also lets it take the emergency step when containment did not hold. Without it the owner is told
and decides.

## Commands

```
heimdalld contain status                         contained or not, and the switches
sudo heimdalld contain now [--reason R] [--escalate]   contain by hand (--escalate: the emergency follows if it did not hold)
sudo heimdalld contain emergency --yes           the last resort, by hand
sudo heimdalld contain evidence                  the evidence folders, newest first, and which are not finished or not whole
sudo heimdalld contain release                   what was held goes back, then the approved files, then the lock is lifted
```

`release` goes in this order (since 2026-12-24, HEI-131):

1. What the containment took into quarantine goes back as it was, with its owner, group, mode and time, as far as it is proven to have
   been there before ([IMMUNITY.md](IMMUNITY.md), "Judged"); it has five minutes for all of it. Those of these files that ClamAV has given
   no answer about are first asked about together, for four minutes at most, and a line says so. One that ClamAV gives no answer about
   even then stays held. If it is a signed program, step 2 lays its signed copy, and the lock is lifted. Then a line for each place says
   that the file was put back there, or that it is still held. So it does for what ClamAV or I judged a threat since the first
   containment, and for a place the containment took a file from that was held already, also when I had held it from that very place. An
   account's file waits for its home or its disk: when only root can write to its folder, and that folder is not there or is empty, the
   file stays held, and the line asks whether the disk or the home is mounted. When it is, run the release again, or `heimdalld immunity
   release`. Heimdall cannot tell a disk that is not there from a folder whose last file the containment itself took: that one goes back
   once anything lies in the folder. Files of root's go back last, so that they do not make the folder of such a disk look filled.
2. The approved files that are missing or changed come back from their signed copies ([TRUST.md](TRUST.md)). So does one that is still
   held because it could not go back (its copy in quarantine is damaged, or it was root's in a folder that an account can write to), but
   not one that was judged a threat. A signed copy does not wait for a home or a disk: root makes the folder, as before. What was laid at
   the place of a held file meanwhile is not written over, and a line says how to go on.
3. The lock is lifted. It stays, and the exit code is 1, when a signed file is not as approved then: something else lies at its place, or
   it is one that decides how Sarina behaves and is missing. To go on without it, take it off the list (`heimdalld trust forget PATH`). A
   held program that is just not there keeps nobody locked out.

A release lifts the lock that was there when it began, and no other. It looks for another containment before each file it puts back,
held or signed. When one has begun meanwhile, the release puts nothing more back, leaves the lock and ends with 1. When another release
has lifted the lock meanwhile, it says so instead of saying that the lock stays, and lays none.

Laying the lock and lifting it take turns (`/run/heimdall-contain.lock`, which only root can open), so no containment lays its lock
between a release's last look and the removal. But a containment never waits long for that: an account can freeze a release that runs in
its session. Whoever still has the turn after 0.3 seconds is killed, and if it is not free 0.3 seconds later either, the lock is laid
without it. A release that was killed so is run again.

A release that was stopped in the middle, at whatever step, is run again and ends the same. Every file that goes back is on the disk
before quarantine lets go of it and before the lock is lifted, so a power cut takes none of them. For signed files that were right
already, but written within the last minutes, this has two minutes for all of them together. When the disk does not take one, the line
names it and the lock stays; only a file system that knows no such request passes. A file gets its name only when it is
whole, so none is left in half (on a file system that has no files without a name, exFAT or NFS for example, half a file can be left; it is
then in the way, and a line names it). Before HEI-131 the signed copies came first, as plain data: a signed program the containment
held was not executable after a release, and its file could not go back.

Settings > Security shows the lock with a **Restore and release** button: it asks for the owner's password and runs `release`.

## Limits

- A program running as root can undo all of this; the protection is against what runs as the user and as Sarina.
- Clearing the graphics card's memory works by a reset on NVIDIA cards (`nvidia-smi --gpu-reset`). Other cards are cleared by the
  restart.
- `release` never deletes planted files the signed list does not know; the alert names them.
