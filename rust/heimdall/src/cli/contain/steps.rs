//! What containment does to the computer (Go: internal/contain: the Runner in contain.go, Real in system.go): the lock, the
//! evidence (`evidence.rs`), Sarina stopped, the models unloaded, the check a minute later, and the emergency step. The same
//! calls to systemctl, fuser, nvidia-smi and the model server as Go's, the same files; but Sarina is stopped as soon as the
//! evidence no longer needs her running, and nothing an ordinary account holds up is waited for without a limit (HEI-119).
//!
//! What stops her does not depend on a look at anybody else's processes: her services are killed first, each whole, by their
//! place in the cgroup tree. Only then comes what was started by hand under her name, which only a walk through /proc finds.
//!
//! It fails closed: what could not be looked at, asked or done counts as "did not hold", with a line that says what it was. A
//! look at /proc that failed is no "nobody is left", and systemd is asked too.

use super::evidence::Evidence;
use super::hers::{look, services, started_within, Accounts, Whose};
use crate::cli::apart;
use crate::cli::immunity::store;
use crate::gojson;
use crate::gotime::Time;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

/// The model server (Go: Real.Ollama's default).
const OLLAMA: &str = "127.0.0.1:11434";

/// When the containment is checked.
const CHECK: Duration = Duration::from_secs(60);
/// How often she is looked for and killed in one stop, should she start again as fast.
const PASSES: usize = 10;
/// How long her services run on for a last look at them, right before they are killed.
pub const LAST_LOOK: Duration = Duration::from_millis(250);
/// How long her services are watched when nothing but systemd's word is left: longer than the 5 seconds after which it starts one
/// again.
const RESTART: Duration = Duration::from_secs(10);
/// How long the lock's disk may take, which any account can keep busy, before Sarina is stopped without it; and once she is.
const LOCK: Duration = Duration::from_secs(1);
const LOCK_AGAIN: Duration = Duration::from_secs(30);
/// Her units. systemctl's exit code 5: there is no such unit.
const STOPS: [&[&str]; 2] = [&["stop", "sarina-service.service"], &["stop", "sarina*.timer", "sarina*.service"]];
/// The same for a service that was killed: systemd starts it again a few seconds later, unless it knows that it is to stop.
const STOP_SOON: [&str; 4] = ["stop", "--no-block", "sarina*.timer", "sarina*.service"];
const NO_SUCH_UNIT: &str = "exit status 5";
/// How many things a line, a notification or the lock names.
const NAMED: usize = 20;
/// How long the evidence may still take after that check, and before the emergency step goes on.
const EVIDENCE_AFTER: Duration = Duration::from_secs(10 * 60);
const EVIDENCE_EMERGENCY: Duration = Duration::from_secs(2 * 60);

/// What systemctl printed; else how it ended, and after that its own words. For `limit` at most: a unit's stop can take long.
fn systemctl(args: &[&str], limit: Duration) -> Result<String, String> {
    apart::within(limit, || {
        let o = std::process::Command::new("systemctl").args(args).stdin(std::process::Stdio::null()).output();
        let o = o.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "exec: \"systemctl\": executable file not found in $PATH".to_string(),
            _ => format!("systemctl did not start: {}", crate::goerr::text(&e)),
        })?;
        if o.status.success() {
            return Ok(crate::gotext::lossy(&o.stdout));
        }
        let both = [o.stdout, o.stderr].concat();
        Err(format!("{}: {}", exit_text(&o.status), crate::gotext::trim_space(&crate::gotext::lossy(&both[..both.len().min(400)]))))
    })
}

/// One HTTP request to the model server; Go's url.Error text when it does not answer. While the model server is not running any
/// account can listen there, so all of it is over at `until`.
fn http(method: &str, path: &str, body: Option<&str>, until: Instant) -> Result<Vec<u8>, String> {
    let left = || Some(until.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero());
    let verb = format!("{}{}", &method[..1], method[1..].to_ascii_lowercase());
    let url = format!("http://{OLLAMA}{path}");
    let addr: std::net::SocketAddr = OLLAMA.parse().unwrap();
    let late = || format!("{verb} \"{url}\": no answer in time");
    let mut s = std::net::TcpStream::connect_timeout(&addr, left().ok_or_else(late)?)
        .map_err(|e| format!("{verb} \"{url}\": dial tcp {OLLAMA}: connect: {}", crate::goerr::text(&e)))?;
    let _ = s.set_write_timeout(Some(left().ok_or_else(late)?));
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {OLLAMA}\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n");
    match body {
        Some(b) => req.push_str(&format!("Content-Length: {}\r\nContent-Type: application/json\r\n\r\n{b}", b.len())),
        None => req.push_str("\r\n"),
    }
    s.write_all(req.as_bytes()).map_err(|e| format!("{verb} \"{url}\": {}", crate::goerr::text(&e)))?;
    let (mut raw, mut b) = (Vec::new(), [0u8; 8192]);
    while raw.len() < 2 << 20 {
        let _ = s.set_read_timeout(Some(left().ok_or_else(late)?));
        match s.read(&mut b) {
            Ok(n) if n > 0 => raw.extend_from_slice(&b[..n]),
            _ => break,
        }
    }
    crate::response::parse_reply(&raw, 1 << 20).map(|r| r.body).ok_or_else(|| format!("{verb} \"{url}\": malformed HTTP response"))
}

/// Go's `ModelsLoaded`: the model server's loaded models (None when it does not answer, or has none).
pub fn models_loaded() -> Option<Vec<String>> {
    ask_models().ok().filter(|names| !names.is_empty())
}

fn ask_models() -> Result<Vec<String>, String> {
    let b = http("GET", "/api/ps", None, Instant::now() + Duration::from_secs(5))?;
    let not_known = || "its answer can't be read".to_string();
    let v = gojson::parse_first(&b).map_err(|_| not_known())?;
    let mut names = Vec::new();
    for (_, models) in gojson::struct_members(&v, &["models"], "").map_err(|_| not_known())?.ok_or_else(not_known)? {
        names.clear();
        match models {
            gojson::Value::Array(a) => {
                for x in a {
                    let mut n = String::new();
                    for (_, y) in gojson::struct_members(x, &["name"], "").map_err(|_| not_known())?.unwrap_or_default() {
                        match y {
                            gojson::Value::String(s) => n = s.clone(),
                            gojson::Value::Null => {}
                            _ => return Err(not_known()),
                        }
                    }
                    names.push(n);
                }
            }
            gojson::Value::Null => {}
            _ => return Err(not_known()),
        }
    }
    Ok(names)
}

/// Whose program listens at the model server's address; None: nobody's.
fn model_server(accounts: &Accounts) -> Option<Whose> {
    listener(["/proc/net/tcp", "/proc/net/tcp6"]).map(|uid| accounts.whose(uid))
}

/// The account of that program, by the kernel's tables (which list the listeners first).
fn listener(tables: [&str; 2]) -> Option<u32> {
    use std::io::BufRead;
    let port: std::net::SocketAddr = OLLAMA.parse().unwrap();
    let mut at: Vec<(String, u32)> = Vec::new();
    for table in tables {
        #[expect(clippy::disallowed_methods, reason = "the kernel's own table, a line at a time: it can be long")]
        let Ok(f) = std::fs::File::open(table) else {
            continue;
        };
        for row in std::io::BufReader::new(f).lines().skip(1).map_while(Result::ok) {
            let f: Vec<&str> = row.split_whitespace().collect();
            let [_, local, _, "0A", _, _, _, uid, ..] = f[..] else { break };
            let Some((ip, p)) = local.split_once(':') else { continue };
            if u16::from_str_radix(p, 16) == Ok(port.port()) {
                at.push((ip.into(), uid.parse().unwrap_or(0)));
            }
        }
    }
    // this address itself before every address
    let of = |ip: &str| at.iter().find(|(a, _)| a == ip).map(|(_, uid)| *uid);
    of("0100007F").or_else(|| of("0000000000000000FFFF00000100007F")).or_else(|| of("00000000")).or_else(|| of(&"0".repeat(32)))
}

/// Some things for a line; of a crowd the first, and how many more there are.
fn some(v: &[String], between: &str) -> String {
    match v.len() {
        n if n > NAMED => format!("{} and {} more", v[..NAMED].join(between), n - NAMED),
        _ => v.join(between),
    }
}

pub fn list(names: &[String]) -> String {
    if names.is_empty() {
        "none".into()
    } else {
        some(names, ", ")
    }
}

/// What a stop killed.
#[derive(Default)]
struct Killed {
    /// Her services, and how many processes each had.
    services: BTreeMap<String, usize>,
    /// The others by their numbers: the name, and whether it was hers.
    others: BTreeMap<i32, (String, bool)>,
    /// Why a service could not be killed whole.
    trouble: BTreeSet<String>,
}

impl Killed {
    fn names(&self, hers: bool) -> Vec<String> {
        let mut names: Vec<String> = self.others.values().filter(|(_, h)| *h == hers).map(|(name, _)| name.clone()).collect();
        names.sort();
        let services = self.services.iter().filter(|_| hers);
        let of = |(name, n): (&String, &usize)| format!("{} ({n} process{})", short(name), if *n == 1 { "" } else { "es" });
        services.map(of).chain(names).collect()
    }
}

pub struct Runner {
    marker: String,
    begun: Instant,
    /// The folder of sessions Heimdall watches (kept as evidence, with each user's own).
    sessions: Option<String>,
    log: fn(&str),
    evidence: Option<Evidence>,
    accounts: Accounts,
}

impl Runner {
    /// `begun`: when the containment did, with all that came before this.
    pub fn new(marker: String, sessions: Option<String>, begun: Instant, log: fn(&str)) -> Runner {
        Runner { marker, begun, sessions, log, evidence: None, accounts: Accounts::load() }
    }

    fn write_marker(&self, reason: &str, level: &str, limit: Duration) -> Result<(), String> {
        // (when it began, and not when the disk took it: some may be held by then)
        let begun = Time::now().add(-(self.begun.elapsed().as_nanos() as i64));
        // (a name of its own: another containment may write its lock at the same time. The next try of this one takes it over, should this
        // one end before it is done)
        let tmp = format!("{}.tmp-{}", self.marker, std::process::id());
        let said = apart::soon(limit, || {
            // (she is contained since the first of them, and the release tells what was held from then on)
            let before = crate::contain::read_marker(&self.marker).map(|m| m.since);
            let since = before.filter(|t| !t.is_zero() && !t.after(&begun)).unwrap_or(begun);
            let mut b = String::from("{\n  \"since\": \"");
            b.push_str(&since.utc().truncate(1_000_000_000).rfc3339_nano());
            b.push_str("\",\n  \"reason\": ");
            gojson::write_str(&mut b, reason);
            b.push_str(",\n  \"level\": ");
            gojson::write_str(&mut b, level);
            b.push_str("\n}\n");
            let written = crate::gopath::write_file(&tmp, b.as_bytes(), 0o644);
            let no_tmp = |_: &String| drop(std::fs::remove_file(&tmp));
            // (or a release that has just looked at the lock that was there would remove this one)
            let _turn = super::turn_at_last();
            let written = written.and_then(|()| crate::gopath::rename(&tmp, &self.marker)).inspect_err(no_tmp);
            // any account can fill a disk: a lock without its text takes no room, and is one too
            #[expect(clippy::disallowed_methods, reason = "in root's folder")]
            let bare = || std::fs::File::options().append(true).create(true).open(&self.marker);
            // (it is this one's lock too now: a release that has begun sees by its ctime that it is not the one it was)
            let bare = || bare().inspect(|f| drop(f.set_permissions(std::fs::Permissions::from_mode(0o644))));
            written.map(|()| String::new()).or_else(|e| match bare() {
                Ok(f) if f.metadata().is_ok_and(|m| m.len() > 0) => Ok(format!("the lock was there and still says what it did: {e}")),
                Ok(_) => Ok(format!("the lock is there without its reason: {e}")),
                Err(_) => Err(e),
            })
        })?;
        if !said.is_empty() {
            (self.log)(&said);
        }
        Ok(())
    }

    /// Starts the evidence, once; Sarina need not run for it any longer when this comes back.
    fn save_evidence(&mut self, reason: &str) -> &mut Evidence {
        let (sessions, accounts, log, begun) = (&self.sessions, &self.accounts, self.log, self.begun);
        self.evidence.get_or_insert_with(|| Evidence::start(reason, sessions.clone(), accounts, log, begun))
    }

    /// Kills her services, each whole, after a last look at what they started since the evidence looked.
    fn kill_services(&mut self, killed: &mut Killed) {
        let one_by_one = |e: String| format!("Sarina's services could not be killed whole, but process by process: {e}");
        let services = services().unwrap_or_else(|e| {
            killed.trouble.insert(one_by_one(e));
            Vec::new()
        });
        let until = Instant::now() + LAST_LOOK;
        for s in services {
            if let Some(e) = &mut self.evidence {
                e.look_again(&s, until);
            }
            match s.kill() {
                Ok(0) => {}
                Ok(n) => *killed.services.entry(s.name).or_default() += n,
                Err(e) => drop(killed.trouble.insert(one_by_one(e))),
            }
        }
    }

    /// Kills her services, then what is hers besides and what only carries her name, each as soon as it is found and the evidence
    /// has its program; and looks again until nothing of hers is left.
    fn kill_sarina(&mut self, killed: &mut Killed) {
        for _ in 0..PASSES {
            self.kill_services(killed);
            let evidence = &mut self.evidence;
            let found = look(&self.accounts, &mut |n, handle| {
                evidence.iter_mut().for_each(|e| e.take(n, &handle));
                if handle.kill() {
                    killed.others.insert(n.pid, (n.to_string(), n.stranger.is_none()));
                }
            });
            if found.hers().next().is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if let Some(e) = self.evidence.as_mut().filter(|_| !(killed.services.is_empty() && killed.others.is_empty())) {
            e.stopped(!killed.names(true).is_empty());
        }
    }

    /// The evidence and the stop, so that she runs no longer for it than she must: what her services' processes show, then these
    /// services killed; what the others show that carry her name, then these stopped too. Comes back as `stop_sarina` does.
    fn collect_and_stop(&mut self, reason: &str) -> (Vec<String>, Vec<String>) {
        self.save_evidence(reason);
        let mut killed = Killed::default();
        self.kill_services(&mut killed);
        if !killed.services.is_empty() {
            let _ = systemctl(&STOP_SOON, Duration::from_secs(5));
            // (what it had started again by then)
            self.kill_services(&mut killed);
        }
        if let Some(e) = &mut self.evidence {
            e.of_the_others(&self.accounts);
        }
        self.stop_sarina(killed)
    }

    /// Her processes are killed before systemd is asked to stop her units: it would wait for one that does not go by itself. What
    /// came back meanwhile is killed after. Comes back with what was stopped, and what systemd did not do.
    fn stop_sarina(&mut self, mut killed: Killed) -> (Vec<String>, Vec<String>) {
        self.kill_sarina(&mut killed);
        let mut refused = Vec::new();
        for units in STOPS {
            match systemctl(units, Duration::from_secs(20)) {
                Err(e) if !e.starts_with(NO_SUCH_UNIT) => refused.push(format!("systemctl {}: {e}", units.join(" "))),
                _ => {}
            }
        }
        let _ = apart::within(Duration::from_secs(20), || {
            stop_limbo_agent_runs();
            Ok(String::new())
        });
        self.kill_sarina(&mut killed);
        killed.trouble.iter().for_each(|e| (self.log)(e));
        let strangers = killed.names(false);
        if !strangers.is_empty() {
            (self.log)(&format!("named like Sarina, but another account's, killed too: {}", list(&strangers)));
        }
        (killed.names(true), refused)
    }

    /// What of Sarina still runs, or cannot be told, by the processes.
    fn still_running(&self) -> Vec<String> {
        // (one that hands on to a next process before it is looked at is found by no single look: each has a new number)
        let (mut looks, mut before) = (0, BTreeSet::new());
        let look = loop {
            let mut look = look(&self.accounts, &mut |_, _| {});
            let slipped = std::mem::take(&mut look.slipped);
            if look.hers().next().is_some() || slipped.is_subset(&before) {
                looks = 0;
                break look;
            }
            looks += 1;
            if looks == PASSES {
                break look;
            }
            before.extend(slipped);
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut hers: Vec<String> = look.hers().map(|n| n.to_string()).collect();
        hers.sort();
        let mut left: Vec<String> = hers.iter().take(NAMED).map(|p| format!("Sarina process still running: {p}")).collect();
        if hers.len() > NAMED {
            left.push(format!("{} more Sarina processes still running", hers.len() - NAMED));
        }
        if looks > 0 {
            left.push(format!("processes in Sarina's services start and end faster than they can be checked ({looks} checks)"));
        }
        left.extend(look.trouble.as_ref().map(|t| format!("couldn't check every process: {t}")));
        let strangers: Vec<String> = look.strangers().map(|n| n.to_string()).collect();
        if !strangers.is_empty() {
            (self.log)(&format!("named like Sarina, but another account's (it does not count): {}", list(&strangers)));
        }
        left
    }

    /// What systemd says against it that her units are stopped, no answer in time being such a word too. Err: it cannot be asked.
    fn units(&self) -> Result<Vec<String>, String> {
        let limit = Duration::from_secs(20);
        let unsaid = |e: &str| format!("systemd didn't say whether Sarina's services are stopped: {e}");
        match systemctl(&["list-units", "--all", "--plain", "--no-legend", "--full", "sarina*"], limit) {
            Ok(units) => Ok(units_running(&units)),
            Err(e) if e == apart::no_answer(limit) => Ok(vec![unsaid(&e)]),
            Err(e) => Err(unsaid(&e)),
        }
    }

    /// Nothing of hers runs, and only systemd's word (`said`) is against it. Any account can keep systemd busy with questions, so
    /// that it never gets to the stop it was asked for: whether something is started in her services decides, not that word.
    fn watched(&self, said: Vec<String>) -> Vec<String> {
        let mut left = match started_within(RESTART) {
            Ok(None) => self.still_running(),
            Ok(Some(name)) => vec![format!("{} was started again", short(&name))],
            Err(e) => vec![format!("couldn't watch Sarina's services: {e}")],
        };
        if !left.is_empty() {
            left.extend(said);
            return left;
        }
        let waited = RESTART.as_secs();
        (self.log)(&format!("{}; that does not count, as nothing of Sarina's ran in the {waited} seconds after it", some(&said, "; ")));
        // (it may get to it by now)
        let _ = systemctl(&STOP_SOON, Duration::from_secs(5));
        left
    }

    fn unload_models(&self) -> (Vec<String>, Option<String>) {
        if model_server(&self.accounts) == Some(Whose::Stranger) {
            return (Vec::new(), Some("what listens at the model server's address is another account's program: not asked".into()));
        }
        let names = models_loaded().unwrap_or_default();
        let until = Instant::now() + Duration::from_secs(60);
        let mut errs = Vec::new();
        for n in &names {
            let mut body = String::from("{\"keep_alive\":0,\"model\":");
            gojson::write_str(&mut body, n);
            body.push('}');
            if let Err(e) = http("POST", "/api/generate", Some(&body), until.min(Instant::now() + Duration::from_secs(30))) {
                errs.push(e);
            }
            if Instant::now() >= until {
                errs.push("the rest was not waited for".into());
                break;
            }
        }
        errs.truncate(NAMED);
        (names.iter().map(|n| short(n)).collect(), (!errs.is_empty()).then(|| errs.join("; ")))
    }

    /// Go's `Contain`, but Sarina is stopped without the lock too. Comes back with whether that is there.
    fn contain(&mut self, reason: &str) -> Result<(), String> {
        let locked = self.write_marker(reason, "contained", LOCK).map_err(|e| format!("couldn't write the lock: {e}"));
        if let Err(e) = &locked {
            (self.log)(e);
        }
        let (stopped, refused) = self.collect_and_stop(reason);
        (self.log)(&format!("stopped Sarina: {}", list(&stopped)));
        // (asked again at the check, which decides)
        refused.iter().for_each(|e| (self.log)(e));
        match self.unload_models() {
            (_, Some(e)) => (self.log)(&format!("unloading the models: {e}")),
            (m, None) => (self.log)(&format!("unloaded from the graphics card: {}", list(&m))),
        }
        crate::cli::immunity::notify(&format!(
            "Heimdall contained Sarina: {reason}. She stays stopped until you release her (Settings > Security, or: sudo heimdalld contain release)."
        ));
        locked
    }

    /// Go's `Verify`; what came back is stopped once more, though this containment did not hold.
    fn verify(&mut self) -> Vec<String> {
        let mut left = self.still_running();
        match self.units() {
            Ok(said) if left.is_empty() && !said.is_empty() => left = self.watched(said),
            said => left.extend(said.unwrap_or_else(|e| vec![e])),
        }
        if !left.is_empty() {
            left.extend(self.stop_sarina(Killed::default()).1);
        }
        let loaded = self.models_back();
        if loaded.is_empty() {
            return left;
        }
        if let (_, Some(e)) = self.unload_models() {
            (self.log)(&format!("unloading the models: {e}"));
        }
        if left.is_empty() {
            // whoever can reach the model server can load one, and that must not be enough to restart the computer
            (self.log)(&format!("{}; unloaded once more; that does not count, as nothing of Sarina's runs", some(&loaded, "; ")));
        } else {
            left.extend(loaded);
        }
        left
    }

    /// What the model server has loaded again, or that it does not say.
    fn models_back(&self) -> Vec<String> {
        if matches!(model_server(&self.accounts), None | Some(Whose::Stranger)) {
            return Vec::new();
        }
        let models = match ask_models() {
            Ok(models) => models,
            Err(e) => return vec![format!("the model server didn't say whether a model is loaded: {e}")],
        };
        let mut back: Vec<String> = models.iter().take(NAMED).map(|m| format!("a model is loaded again: {}", short(m))).collect();
        if models.len() > NAMED {
            back.push(format!("{} more models are loaded again", models.len() - NAMED));
        }
        back
    }

    /// Go's `Emergency`.
    pub fn emergency(&mut self, reason: &str) -> Result<(), String> {
        let mut errs = Vec::new();
        let locked = self.write_marker(reason, "emergency", LOCK);
        self.collect_and_stop(reason);
        // (the restart must find it)
        if let Err(e) = locked.or_else(|_| self.write_marker(reason, "emergency", LOCK_AGAIN)) {
            errs.push(format!("lock: {e}"));
        }
        // before the files are put back and the restart
        self.save_evidence(reason).finish_within(EVIDENCE_EMERGENCY);
        match apart::within(Duration::from_secs(60), restore_approved) {
            Err(e) => errs.push(format!("restore: {e}")),
            Ok(back) => (self.log)(&format!("approved files put back: {back}")),
        }
        crate::cli::immunity::notify(&format!(
            "Heimdall emergency: {reason}. This closes everything that uses the graphics card, clears the card, and restarts your computer."
        ));
        let mut stop_errs = Vec::new();
        for u in ["display-manager.service", "ollama.service"] {
            if let Err(e) = systemctl(&["stop", u], Duration::from_secs(2 * 60)) {
                stop_errs.push(format!("{u}: {e}"));
            }
        }
        if !stop_errs.is_empty() {
            errs.push(format!("stopping the desktop and the model server: {}", stop_errs.join("; ")));
        }
        self.kill_sarina(&mut Killed::default());
        if let Some(e) = &mut self.evidence {
            e.name_the_rest();
        }
        let mut left = self.still_running();
        left.extend(self.units().unwrap_or_else(|e| vec![e]));
        errs.extend(Some(some(&left, "; ")).filter(|left| !left.is_empty()));
        match apart::within(Duration::from_secs(30), || Ok(list(&kill_graphics_users()))) {
            Err(e) => errs.push(format!("killing what uses the graphics card: {e}")),
            Ok(killed) => (self.log)(&format!("killed on the graphics card: {killed}")),
        }
        match apart::within(Duration::from_secs(60), || reset_graphics().map(|()| String::new())) {
            Err(e) => errs.push(format!("graphics reset: {e} (the restart clears it)")),
            Ok(_) => (self.log)("graphics card reset: its memory is cleared"),
        }
        if let Err(e) = systemctl(&["reboot"], Duration::from_secs(60)) {
            errs.push(format!("restart: {e}"));
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }

    /// Go's `Run`: contain, wait a minute, check; the emergency step only where allowed.
    pub fn run(&mut self, reason: &str, auto: bool, auto_emergency: bool, emergency_allowed: bool) -> Result<(), String> {
        let locked = self.contain(reason);
        let check = Instant::now() + CHECK;
        self.save_evidence(reason).finish(check);
        std::thread::sleep(check.saturating_duration_since(Instant::now()));
        // (there may be room for it by now; and nothing of hers waits for it any more)
        let locked = locked.or_else(|_| self.write_marker(reason, "contained", LOCK_AGAIN));
        let mut left = self.verify();
        left.extend(locked.err().map(|e| format!("couldn't write the lock: {e}")));
        if left.is_empty() {
            (self.log)("containment held");
            self.save_evidence(reason).finish_within(EVIDENCE_AFTER);
            return Ok(());
        }
        let left = some(&left, "; ");
        (self.log)(&format!("containment did not hold: {left}"));
        if auto && !auto_emergency || !auto && !emergency_allowed {
            crate::cli::immunity::notify(&format!(
                "Heimdall couldn't fully contain the AI ({}). You can start the emergency step, which closes your desktop, clears the graphics card, and restarts your computer: sudo heimdalld contain emergency --yes",
                left
            ));
            self.save_evidence(reason).finish_within(EVIDENCE_AFTER);
            return Err(format!("containment did not hold: {left}"));
        }
        self.emergency(&format!("{reason}; containment did not hold: {left}"))
    }
}

/// Her units that run, or are being started, by `systemctl list-units --plain --no-legend` (a unit and its three states a line).
/// One that is being stopped may only wait for a process that was killed and cannot end yet: the processes tell.
fn units_running(units: &str) -> Vec<String> {
    let runs = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let [unit, _, state @ ("active" | "activating" | "reloading" | "refreshing"), ..] = f[..] else { return None };
        // (a socket or a path only starts a service, and the lock keeps that one out)
        [".service", ".timer", ".scope"].iter().any(|s| unit.ends_with(s)).then(|| format!("systemd: {} is {state}", short(unit)))
    };
    let mut on: Vec<String> = units.lines().filter_map(runs).collect();
    let more = on.len().saturating_sub(NAMED);
    on.truncate(NAMED);
    if more > 0 {
        on.push(format!("systemd: {more} more of Sarina's units run"));
    }
    on
}

/// A name for a line, 100 characters of it at most.
pub fn short(name: &str) -> String {
    name.chars().take(100).map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Go's `exec.ExitError` text.
pub fn exit_text(s: &std::process::ExitStatus) -> String {
    match s.code() {
        Some(c) => format!("exit status {c}"),
        None => "signal: killed".into(),
    }
}

/// Go's `stopLimboAgentRuns`: asks Limbo to end every run Sarina's agents started (nothing without Limbo).
fn stop_limbo_agent_runs() {
    let sock = "/run/limbo/admin.sock";
    if std::fs::metadata(sock).is_err() {
        return;
    }
    if let Ok(mut s) = std::os::unix::net::UnixStream::connect(sock) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.write_all(
            b"POST /v1/agent-runs/stop HTTP/1.1\r\nHost: limbo\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
        );
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink);
    }
}

/// Go's `RestoreApproved`: the behaviour files put back from the signed list, in a word for the journal. Not where a held file has to
/// go back to, which the release sees to.
fn restore_approved() -> Result<String, String> {
    let done = super::restore_approved(&store::Store::default_store(), false, &|| Ok(()))?
        .map_err(|e| format!("no signed list to restore from ({e})"))?;
    let back: Vec<String> = done.back.into_iter().map(|r| r.path).collect();
    let left = done.left.iter().map(|l| format!("; not {}: {}", l.path, l.why)).collect::<String>();
    done.trouble.map_or(Ok(format!("{}{left}", list(&back))), Err)
}

/// Go's `KillGraphicsUsers`: fuser -k on the graphics devices.
fn kill_graphics_users() -> Vec<String> {
    let mut devs: Vec<String> = Vec::new();
    for pat in ["/dev/nvidia*", "/dev/dri/*"] {
        devs.extend(store::glob(pat).into_iter().map(|d| crate::gotext::lossy(&d)));
    }
    if devs.is_empty() {
        return Vec::new();
    }
    let mut args = vec!["-k".to_string(), "-KILL".to_string()];
    args.extend(devs);
    let out = std::process::Command::new("fuser").args(&args).stdin(std::process::Stdio::null()).output();
    match out {
        Ok(o) => {
            let mut both = o.stdout.clone();
            both.extend_from_slice(&o.stderr);
            crate::gotext::fields(&crate::gotext::lossy(&both)).map(String::from).collect()
        }
        Err(_) => Vec::new(),
    }
}

/// Go's `ResetGraphics`.
fn reset_graphics() -> Result<(), String> {
    if crate::cli::immunity::scan::look_path("nvidia-smi").is_none() {
        return Err("no NVIDIA tools; the restart clears the card".into());
    }
    std::thread::sleep(Duration::from_secs(2));
    match std::process::Command::new("nvidia-smi").arg("--gpu-reset").stdin(std::process::Stdio::null()).output() {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            let mut both = o.stdout.clone();
            both.extend_from_slice(&o.stderr);
            Err(crate::gotext::trim_space(&crate::gotext::lossy(&both)).to_string())
        }
        Err(e) => Err(crate::goerr::text(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_says_which_of_her_units_run() {
        let units = "sarina-service.service loaded active running Sarina integration service\n\
                     sarina-x.service loaded activating auto-restart X\n\
                     sarina-daily.timer loaded inactive dead Y\n\
                     sarina-app-host.socket loaded active listening Z\n\
                     sarina-old.service not-found failed failed active\n\
                     sarina-slow.service loaded deactivating stop-sigkill S\n\n";
        assert_eq!(units_running(units), ["systemd: sarina-service.service is active", "systemd: sarina-x.service is activating"]);
        let many: String = (0..50).map(|n| format!("sarina-{n}.scope loaded active running\n")).collect();
        let told = units_running(&many);
        assert_eq!((told.len(), told[NAMED].as_str()), (NAMED + 1, "systemd: 30 more of Sarina's units run"));
    }

    #[test]
    fn a_line_names_a_few_of_a_crowd() {
        let names: Vec<String> = (0..1100).map(|n| format!("sarina-x ({n})")).collect();
        let line = list(&names);
        assert!(line.starts_with("sarina-x (0), sarina-x (1), ") && line.ends_with("sarina-x (19) and 1080 more"), "{line}");
        assert_eq!((list(&[]).as_str(), list(&names[..2]).as_str()), ("none", "sarina-x (0), sarina-x (1)"));
        assert!(some(&names, "; ").starts_with("sarina-x (0); ") && some(&[], "; ").is_empty());
        assert_eq!(short(&format!("a\nb{}", "c".repeat(200))).len(), 100);
    }

    /// While the model server is not running, any account can listen at its port.
    #[test]
    fn who_listens_at_the_model_servers_address_is_told_by_the_kernels_tables() {
        let at = |n: usize| format!("{}/heimdall-listener-{}-{n}", std::env::temp_dir().display(), std::process::id());
        let row = |ip: &str, state: &str, uid: u32| {
            format!("   0: {ip}:2CAA 00000000:0000 {state} 00000000:00000000 00:00000000 00000000  {uid}        0 12345 1 0 100 0 0 10 0\n")
        };
        let of = |four: &[String], six: &[String]| {
            for (n, rows) in [four, six].into_iter().enumerate() {
                std::fs::write(at(n), format!("  sl  local_address rem_address   st\n{}", rows.concat())).unwrap();
            }
            listener([&at(0), &at(1)])
        };
        let (here, everywhere, everywhere6) = ("0100007F", "00000000", "0".repeat(32));
        assert_eq!(of(&[], &[]), None);
        assert_eq!(of(&[row(everywhere, "0A", 1002), row(here, "0A", 970)], &[row(&everywhere6, "0A", 1003)]), Some(970));
        assert_eq!(of(&[row(everywhere, "0A", 1002)], &[row(&everywhere6, "0A", 970)]), Some(1002));
        assert_eq!(of(&[], &[row(&everywhere6, "0A", 1003)]), Some(1003));
        // a connection to it is no listener, nor is who listens at another address
        assert_eq!(of(&[row("0500A8C0", "0A", 1002), row(here, "01", 1002)], &[]), None);
        for n in 0..2 {
            std::fs::remove_file(at(n)).unwrap();
        }
    }
}
