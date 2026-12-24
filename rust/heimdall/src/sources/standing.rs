//! Since when something stands. The sources that look at a state (an installed package, a loaded module, a hidden process)
//! find it again each time heimdalld starts, and raise its alert again. The event's `since` tells such a repeat from
//! something new: the time heimdalld first saw it, the same after every restart while it stands, and a new one when it was
//! gone and came back (HEI-110: the panel must not announce the first again, and never miss the second).

use crate::event::Event;
use crate::gojson;
use crate::gotime::Time;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// The kinds that go on over a restart of the computer. The others are named by numbers of this start (a pid, an inode), or
/// belong to a connection that ended with it.
const OUTLIVE: &[&str] = &["package", "iface", "module", "foothold"];
/// Those of them that come up some time after the computer has started, often after heimdalld (a VPN's own service): missing at
/// the first looks is not gone.
const LATE: &[&str] = &["iface", "module"];
const LATE_FOR: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Kept {
    boot: String,
    /// "kind|key" -> since (RFC 3339)
    since: BTreeMap<String, String>,
}
crate::go_struct!(Kept { boot: "boot", since: "since" });

#[derive(Default)]
pub struct Standing {
    /// "" keeps nothing beyond this run.
    path: String,
    boot: String,
    since: BTreeMap<String, String>,
    changed: bool,
    /// Kept from before the computer started and not found again yet, and how long they are waited for.
    awaited: BTreeSet<String>,
    until: Option<Instant>,
}

impl Standing {
    /// What stood when heimdalld last ran, from `path`; one that is missing or damaged is empty (what stands is then new).
    pub fn load(path: &str, proc_dir: &str) -> Standing {
        let boot = crate::state::kernel_text(format!("{proc_dir}/sys/kernel/random/boot_id")).unwrap_or_default().trim().to_string();
        let kept = crate::state::read(path).ok().and_then(|b| gojson::unmarshal(&b, Kept::default()).ok()).unwrap_or_default();
        let same_boot = !boot.is_empty() && kept.boot == boot;
        let mut since = kept.since;
        since.retain(|k, _| same_boot || OUTLIVE.contains(&k.split('|').next().unwrap_or("")));
        let late = |k: &&String| !same_boot && LATE.contains(&k.split('|').next().unwrap_or(""));
        let awaited: BTreeSet<String> = since.keys().filter(late).cloned().collect();
        Standing { path: path.into(), boot, since, changed: false, awaited, until: Some(Instant::now() + LATE_FOR) }
    }

    /// Says in the event since when it stands.
    pub fn mark(&mut self, kind: &str, key: &str, e: &mut Event) {
        let changed = &mut self.changed;
        let name = format!("{kind}|{key}");
        self.awaited.remove(&name);
        let since = self.since.entry(name).or_insert_with(|| {
            *changed = true;
            Time::now().rfc3339_nano()
        });
        e.fields.insert("since".into(), since.clone());
    }

    /// Forgets what no longer stands of this kind.
    pub fn keep(&mut self, kind: &str, stands: impl Fn(&str) -> bool) {
        if self.until.is_none_or(|t| Instant::now() > t) {
            self.awaited.clear();
        }
        let (had, awaited) = (self.since.len(), &self.awaited);
        self.since.retain(|k, _| awaited.contains(k) || k.strip_prefix(kind).and_then(|k| k.strip_prefix('|')).is_none_or(&stands));
        self.changed |= self.since.len() != had;
    }

    /// Writes it down when it changed.
    pub fn save(&mut self) {
        if !std::mem::take(&mut self.changed) || self.path.is_empty() {
            return;
        }
        let mut out = String::from("{\"boot\":");
        gojson::write_str(&mut out, &self.boot);
        out.push_str(",\"since\":{");
        for (i, (k, t)) in self.since.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            gojson::write_str(&mut out, k);
            out.push(':');
            gojson::write_str(&mut out, t);
        }
        out.push_str("}}\n");
        if let Err(e) = crate::state::write_atomic(&self.path, out.as_bytes(), 0o600) {
            eprintln!("heimdalld: cannot keep {}: {e}", self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn since(s: &mut Standing, kind: &str, key: &str) -> String {
        let mut e = Event::default();
        s.mark(kind, key, &mut e);
        s.save();
        e.f("since").to_string()
    }

    #[test]
    fn the_same_over_a_restart_and_new_when_it_came_back() {
        let d = std::env::temp_dir().join(format!("heimdall-standing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sys/kernel/random")).unwrap();
        let boot = |id: &str| std::fs::write(d.join("sys/kernel/random/boot_id"), id).unwrap();
        let (file, proc) = (d.join("standing.json"), d.to_str().unwrap().to_string());
        let start = || Standing::load(file.to_str().unwrap(), &proc);
        boot("one\n");
        let mut s = start();
        let (tool, shell) = (since(&mut s, "package", "a|\"b\""), since(&mut s, "shell", "7|99"));
        assert!(Time::parse_rfc3339(&tool).is_some());
        assert_eq!(since(&mut s, "package", "a|\"b\""), tool);
        // heimdalld starts again: both still stand
        let mut s = start();
        s.keep("package", |k| k == "a|\"b\"");
        assert_eq!((since(&mut s, "package", "a|\"b\""), since(&mut s, "shell", "7|99")), (tool.clone(), shell.clone()));
        // the computer starts again: the same numbers are another process
        boot("two\n");
        let mut s = start();
        assert_eq!(since(&mut s, "package", "a|\"b\""), tool);
        assert_ne!(since(&mut s, "shell", "7|99"), shell);
        // gone, and back
        s.keep("package", |_| false);
        s.save();
        assert_ne!(since(&mut start(), "package", "a|\"b\""), tool);
        std::fs::write(&file, "{\"since\":{\"package").unwrap();
        assert_ne!(since(&mut start(), "package", "a|\"b\""), tool, "a damaged file: as new");
        // a tunnel comes up after heimdalld at every start of the computer, a package does not
        let looks = |s: &mut Standing| {
            s.keep("iface", |_| false);
            s.keep("package", |_| false);
        };
        let mut s = start();
        let (tunnel, tool) = (since(&mut s, "iface", "tailscale0"), since(&mut s, "package", "c"));
        boot("three\n");
        let mut s = start();
        looks(&mut s);
        assert_eq!(since(&mut s, "iface", "tailscale0"), tunnel);
        assert_ne!(since(&mut s, "package", "c"), tool);
        // it was up, and went away
        looks(&mut s);
        let again = since(&mut s, "iface", "tailscale0");
        assert_ne!(again, tunnel);
        // heimdalld alone starts again, and it is not there: gone
        let mut s = start();
        looks(&mut s);
        let third = since(&mut s, "iface", "tailscale0");
        assert_ne!(third, again);
        // and not for ever
        boot("four\n");
        let mut s = start();
        s.until = Some(Instant::now() - Duration::from_secs(1));
        looks(&mut s);
        assert_ne!(since(&mut s, "iface", "tailscale0"), third);
        let _ = std::fs::remove_dir_all(&d);
    }
}
