//! The owner's choices: `/etc/heimdall/multilink.json` (root's, readable by all: it holds no secret).
//!
//! ```json
//! {"mode": "best", "new_links": "use",
//!  "links": {"wlan0": {"role": "use"},
//!            "usb0":  {"role": "use", "share": 30, "data_cap_mb": 2000, "period": "month", "phone": true}}}
//! ```
//!
//! A link is a network interface that has a default route in the main table (NetworkManager puts one there for every
//! connection). Links are named by their interface, as NetworkManager and Settings show them. `mode` is best (one link at a
//! time, the better one) or spread (new connections over all of them); a file without it is from before best mode existed
//! and keeps spreading. Best mode's `recover_secs` and `flap_secs` are there for tests, which cannot wait minutes.

use std::collections::BTreeMap;
use std::path::Path;

/// What a link is used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// New connections are spread over it.
    Use,
    /// Only while no link set to Use works.
    Backup,
    /// Never: it keeps NetworkManager's normal routing and nothing of ours touches it.
    Off,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "use" => Some(Role::Use),
            "backup" => Some(Role::Backup),
            "off" => Some(Role::Off),
            _ => None,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Role::Use => "use",
            Role::Backup => "backup",
            Role::Off => "off",
        }
    }
}

/// How the links are used (HEI-88).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// One link at a time, the better one: not a phone while one is good, a phone when no other link is.
    Best,
    /// New connections spread over every link (the feature's first behaviour).
    Spread,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "best" => Some(Mode::Best),
            "spread" => Some(Mode::Spread),
            _ => None,
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Mode::Best => "best",
            Mode::Spread => "spread",
        }
    }
}

/// How long a data cap counts before it starts again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Period {
    Day,
    Month,
}

impl Period {
    pub fn id(self) -> &'static str {
        match self {
            Period::Day => "day",
            Period::Month => "month",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct LinkConf {
    pub role: Role,
    /// At most this share of new connections (percent, 1-99); None: no limit.
    pub share: Option<u8>,
    /// At most this much data (sent and received) per period; past it the link is kept for backup only.
    pub data_cap_mb: Option<u64>,
    pub period: Period,
    /// Some: the owner says whether this link is a phone (kind.rs); None: told from sysfs.
    pub phone: Option<bool>,
}

impl Default for LinkConf {
    fn default() -> Self {
        LinkConf { role: Role::Use, share: None, data_cap_mb: None, period: Period::Month, phone: None }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub mode: Mode,
    /// The role of a link that is not in `links` (a phone plugged in for the first time).
    pub new_links: Role,
    pub links: BTreeMap<String, LinkConf>,
    /// Where the health checks connect (TCP, IP:port). A refused connection counts as reached: something on the internet
    /// answered.
    pub probe4: Vec<String>,
    pub probe6: Vec<String>,
    /// How often each link is checked, in milliseconds.
    pub probe_every_ms: u64,
    /// Best mode: a link that was poor counts as good again after this long with nothing wrong.
    pub recover_secs: u64,
    /// Best mode: a link that dropped and came back twice within this long is poor.
    pub flap_secs: u64,
}

pub const DEFAULT_PROBE4: [&str; 2] = ["1.1.1.1:443", "9.9.9.9:443"];
pub const DEFAULT_PROBE6: [&str; 2] = ["[2606:4700:4700::1111]:443", "[2620:fe::fe]:443"];

/// A probes list as given: "default", or 1 to 8 distinct ADDRESS:PORT of the family, written back in the standard form.
pub fn probe_list(v6: bool, list: &str) -> Result<Vec<String>, String> {
    if list == "default" {
        let d: &[&str] = if v6 { &DEFAULT_PROBE6 } else { &DEFAULT_PROBE4 };
        return Ok(d.iter().map(|s| s.to_string()).collect());
    }
    let mut out: Vec<String> = Vec::new();
    for t in list.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let a: std::net::SocketAddr = t.parse().map_err(|_| {
            format!("{t}: write ADDRESS:PORT{}", if v6 { " with the address in brackets, [2620:fe::fe]:443" } else { ", 9.9.9.9:443" })
        })?;
        if a.is_ipv6() != v6 {
            return Err(format!("{t}: this isn't an IPv{} address", if v6 { 6 } else { 4 }));
        }
        if a.port() == 0 || a.ip().is_unspecified() || a.ip().is_loopback() || a.ip().is_multicast() {
            return Err(format!("{t}: a server on the internet, with a port"));
        }
        let s = a.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.is_empty() || out.len() > 8 {
        return Err("give 1 to 8 servers".into());
    }
    Ok(out)
}

impl Default for Config {
    fn default() -> Self {
        Config {
            // a computer without the file yet starts in best mode; a file from before it keeps spreading (`parse`)
            mode: Mode::Best,
            new_links: Role::Use,
            links: BTreeMap::new(),
            probe4: DEFAULT_PROBE4.iter().map(|s| s.to_string()).collect(),
            probe6: DEFAULT_PROBE6.iter().map(|s| s.to_string()).collect(),
            probe_every_ms: 2000,
            recover_secs: 180,
            flap_secs: 300,
        }
    }
}

/// An interface name as the kernel allows it (at most 15 bytes, no slash, no space); anything else is refused, so a
/// name never becomes a second argument of `ip`.
pub fn valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s != "."
        && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        && !s.starts_with('-')
}

impl Config {
    pub fn link(&self, name: &str) -> LinkConf {
        self.links.get(name).cloned().unwrap_or(LinkConf { role: self.new_links, ..LinkConf::default() })
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        let mode = match v.get("mode") {
            None => Mode::Spread,
            Some(m) => m.as_str().and_then(Mode::parse).ok_or(format!("mode: {m} is not best or spread"))?,
        };
        let mut c = Config { mode, ..Config::default() };
        if let Some(r) = v.get("new_links").and_then(|r| r.as_str()) {
            c.new_links = Role::parse(r).ok_or(format!("new_links: unknown role {r}"))?;
        }
        if let Some(m) = v.get("links").and_then(|l| l.as_object()) {
            for (name, l) in m {
                if !valid_ifname(name) {
                    return Err(format!("links: {name:?} isn't an interface name"));
                }
                let mut lc = LinkConf::default();
                if let Some(r) = l.get("role").and_then(|r| r.as_str()) {
                    lc.role = Role::parse(r).ok_or(format!("{name}: unknown role {r}"))?;
                }
                if let Some(s) = l.get("share").and_then(|s| s.as_u64()) {
                    if !(1..=99).contains(&s) {
                        return Err(format!("{name}: share must be 1 to 99"));
                    }
                    lc.share = Some(s as u8);
                }
                lc.data_cap_mb = l.get("data_cap_mb").and_then(|s| s.as_u64()).filter(|&n| n > 0);
                lc.period = match l.get("period").and_then(|p| p.as_str()) {
                    Some("day") => Period::Day,
                    None | Some("month") => Period::Month,
                    Some(p) => return Err(format!("{name}: unknown period {p}")),
                };
                lc.phone = match l.get("phone") {
                    None => None,
                    Some(p) => Some(p.as_bool().ok_or(format!("{name}: phone must be true or false"))?),
                };
                c.links.insert(name.clone(), lc);
            }
        }
        let list = |k: &str| -> Option<Vec<String>> {
            v.get(k).and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|s| s.as_str()).map(String::from).collect())
        };
        if let Some(p) = list("probe4") {
            c.probe4 = p;
        }
        if let Some(p) = list("probe6") {
            c.probe6 = p;
        }
        if let Some(ms) = v.get("probe_every_ms").and_then(|n| n.as_u64()) {
            c.probe_every_ms = ms.clamp(200, 60_000);
        }
        if let Some(s) = v.get("recover_secs").and_then(|n| n.as_u64()) {
            c.recover_secs = s.clamp(1, 3600);
        }
        if let Some(s) = v.get("flap_secs").and_then(|n| n.as_u64()) {
            c.flap_secs = s.clamp(1, 3600);
        }
        Ok(c)
    }

    pub fn to_json(&self) -> serde_json::Value {
        let links: serde_json::Map<String, serde_json::Value> = self
            .links
            .iter()
            .map(|(n, l)| {
                let mut o = serde_json::json!({"role": l.role.id()});
                if let Some(s) = l.share {
                    o["share"] = s.into();
                }
                if let Some(c) = l.data_cap_mb {
                    o["data_cap_mb"] = c.into();
                    o["period"] = l.period.id().into();
                }
                if let Some(p) = l.phone {
                    o["phone"] = p.into();
                }
                (n.clone(), o)
            })
            .collect();
        let mut v = serde_json::json!({"mode": self.mode.id(), "new_links": self.new_links.id(), "links": links});
        if self.probe4 != Config::default().probe4 {
            v["probe4"] = self.probe4.clone().into();
        }
        if self.probe6 != Config::default().probe6 {
            v["probe6"] = self.probe6.clone().into();
        }
        if self.probe_every_ms != Config::default().probe_every_ms {
            v["probe_every_ms"] = self.probe_every_ms.into();
        }
        if self.recover_secs != Config::default().recover_secs {
            v["recover_secs"] = self.recover_secs.into();
        }
        if self.flap_secs != Config::default().flap_secs {
            v["flap_secs"] = self.flap_secs.into();
        }
        v
    }

    /// The file, or the defaults when there is none; a broken file is an error (the service then keeps what it had).
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => Config::parse(&t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Written whole to a new file and renamed over the old one, so the service never reads half a file.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let tmp = path.with_extension("json.new");
        let text = serde_json::to_string_pretty(&self.to_json()).map_err(|e| e.to_string())? + "\n";
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    /// YGG-74: the probes Settings sends are checked and written in the standard form; anything else is refused.
    #[test]
    fn probe_lists() {
        assert_eq!(probe_list(false, "9.9.9.9:443, 1.0.0.1:443,9.9.9.9:443").unwrap(), ["9.9.9.9:443", "1.0.0.1:443"]);
        assert_eq!(probe_list(true, "[2620:fe::fe]:443").unwrap(), ["[2620:fe::fe]:443"]);
        assert_eq!(probe_list(false, "default").unwrap(), super::DEFAULT_PROBE4);
        assert_eq!(probe_list(true, "default").unwrap(), super::DEFAULT_PROBE6);
        for (v6, bad) in [
            (false, ""),
            (false, "9.9.9.9"),
            (false, "[2620:fe::fe]:443"),
            (true, "9.9.9.9:443"),
            (false, "127.0.0.1:443"),
            (false, "0.0.0.0:443"),
            (false, "9.9.9.9:0"),
            (false, "224.0.0.1:443"),
            (false, "example.org:443"),
            (false, "1.1.1.1:1,1.1.1.2:1,1.1.1.3:1,1.1.1.4:1,1.1.1.5:1,1.1.1.6:1,1.1.1.7:1,1.1.1.8:1,1.1.1.9:1"),
        ] {
            assert!(probe_list(v6, bad).is_err(), "{bad}");
        }
    }

    use super::*;

    #[test]
    fn a_file_round_trips_and_unknown_links_get_new_links() {
        let c = Config::parse(
            r#"{"new_links":"backup","links":{"wlan0":{"role":"use"},"usb0":{"role":"use","share":30,"data_cap_mb":2000,"period":"day"}}}"#,
        )
        .unwrap();
        assert_eq!(c.link("wlan0").role, Role::Use);
        assert_eq!(c.link("usb0").share, Some(30));
        assert_eq!(c.link("usb0").period, Period::Day);
        assert_eq!(c.link("eth9").role, Role::Backup);
        assert_eq!(Config::parse(&c.to_json().to_string()).unwrap(), c);
    }

    /// HEI-88: a file from before best mode keeps spreading; a computer with no file yet starts in best mode, and the key is
    /// written from then on, so a file says which mode it is in.
    #[test]
    fn best_for_a_new_config_spread_for_a_file_without_the_key() {
        assert_eq!(Config::default().mode, Mode::Best);
        assert_eq!(Config::parse(r#"{"new_links":"use","links":{}}"#).unwrap().mode, Mode::Spread);
        assert_eq!(Config::parse(r#"{"mode":"best"}"#).unwrap().mode, Mode::Best);
        assert_eq!(Config::parse(r#"{"mode":"spread"}"#).unwrap().mode, Mode::Spread);
        assert!(Config::parse(r#"{"mode":"fast"}"#).is_err());
        let c = Config::default();
        assert_eq!(c.to_json()["mode"], "best");
        assert_eq!(Config::parse(&c.to_json().to_string()).unwrap(), c);
        assert_eq!(Mode::parse("spread"), Some(Mode::Spread));
        assert_eq!(Mode::parse("x"), None);
    }

    /// HEI-88: best mode's timings (short ones for the namespace test) and a link marked as a phone, or as not one, by hand.
    #[test]
    fn best_mode_timings_and_the_phone_mark() {
        let c = Config::parse(
            r#"{"mode":"best","recover_secs":6,"flap_secs":20,"links":{"p2":{"phone":true},"usb0":{"role":"backup","phone":false}}}"#,
        )
        .unwrap();
        assert_eq!((c.recover_secs, c.flap_secs), (6, 20));
        assert_eq!(c.link("p2").phone, Some(true));
        assert_eq!(c.link("usb0").phone, Some(false));
        assert_eq!(c.link("wlan0").phone, None);
        assert_eq!(Config::parse(&c.to_json().to_string()).unwrap(), c);
        let d = Config::parse("{}").unwrap();
        assert_eq!((d.recover_secs, d.flap_secs), (180, 300));
        assert!(d.to_json().get("recover_secs").is_none() && d.to_json().get("flap_secs").is_none());
        let e = Config::parse(r#"{"recover_secs":0,"flap_secs":999999}"#).unwrap();
        assert_eq!((e.recover_secs, e.flap_secs), (1, 3600));
        assert!(Config::parse(r#"{"links":{"p2":{"phone":"yes"}}}"#).is_err());
    }

    #[test]
    fn bad_values_are_refused() {
        assert!(Config::parse(r#"{"links":{"wlan0":{"role":"fast"}}}"#).is_err());
        assert!(Config::parse(r#"{"links":{"wlan0":{"share":100}}}"#).is_err());
        assert!(Config::parse(r#"{"links":{"-x y":{}}}"#).is_err());
        assert!(Config::parse("{").is_err());
    }

    #[test]
    fn interface_names() {
        for ok in ["wlan0", "enp0s20f0u1", "usb0", "eth0.5", "wwan0"] {
            assert!(valid_ifname(ok), "{ok}");
        }
        for bad in ["", "-a", "a b", "a/b", "..", "sixteen-letters!", "abcdefghijklmnop"] {
            assert!(!valid_ifname(bad), "{bad}");
        }
    }
}
