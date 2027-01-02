//! Best mode (HEI-88): one link at a time, the better one.
//!
//! With a phone plugged in beside a poor Wi-Fi, connections opened on the Wi-Fi stay on it and stall. In best mode the
//! multipath route has one nexthop, the link in use: a link that is not a phone (Wi-Fi, Ethernet) while one is good, a phone
//! when none is. A link is poor when it has no internet (the health check: 3 failed checks in a row), lost 2 or more of its
//! last 15 checks, answers much slower than the phone, dropped, or dropped and came back twice within `flap_secs`. It counts
//! as good again only after `recover_secs` with none of that. Switching away from a poor link closes the connections left on
//! it (service.rs), so programs reconnect at once over the new one.
//!
//! This file is the decision only: no clock, no kernel. Time is milliseconds from any start; the service feeds it what it saw.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::config::Role;
use crate::kind::Kind;

/// The checks looked at: the last 15 (30 seconds at one every 2 seconds).
pub const WINDOW: usize = 15;
/// This many failed checks among them make a link poor.
pub const LOSS_MAX: usize = 2;
/// This many returns within `flap_secs` make a link poor.
pub const FLAPS_MAX: usize = 2;
/// A link's time to answer is judged on at least this many checks.
const RTT_SAMPLES: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timings {
    pub recover_ms: u64,
    pub flap_ms: u64,
}

/// One health check of a link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// None: no answer in time.
    pub rtt: Option<Duration>,
    /// The link was carrying much then (its own downloads fill the queues), so its time to answer says little about it.
    pub busy: bool,
}

/// One link as one address family sees it now.
#[derive(Clone, Debug)]
pub struct LinkIn {
    pub name: String,
    pub kind: Kind,
    /// Use or Backup (a link set to Off is not given at all).
    pub role: Role,
    pub over_cap: bool,
    /// NetworkManager's route metric: among equals, the one NetworkManager prefers.
    pub metric: u64,
    /// It went away (no route, no address, no carrier) and has not come back.
    pub away: bool,
    /// It has been checked at least once since it (re)appeared.
    pub checked: bool,
    /// The health check says it reaches the internet.
    pub healthy: bool,
    /// Its recent checks, oldest first.
    pub checks: Vec<Sample>,
    /// When it came back after going away.
    pub returns: Vec<u64>,
}

/// What the decision remembers from one time to the next (one per address family).
#[derive(Clone, Debug, Default)]
pub struct Memory {
    pub in_use: Option<String>,
    /// Why that link, in words for the status.
    pub why: String,
    /// Each link that was poor within `recover_ms`: when it was last seen poor, and why.
    pub poor: BTreeMap<String, (u64, String)>,
    /// Links that were poor and are good again, not yet used since.
    recovered: BTreeSet<String>,
    /// The link in use, when it was taken back after it recovered.
    back: Option<String>,
}

/// A change of the link in use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    pub from: Option<String>,
    pub to: Option<String>,
    /// Close the connections left on `from`: it was poor or gone, and there is another link to reconnect over.
    pub close: bool,
}

fn recent(l: &LinkIn) -> &[Sample] {
    &l.checks[l.checks.len().saturating_sub(WINDOW)..]
}

/// A link's usual time to answer: the median of its recent checks that got through while it was not busy.
pub fn rtt(l: &LinkIn) -> Option<Duration> {
    let mut v: Vec<Duration> = recent(l).iter().filter(|s| !s.busy).filter_map(|s| s.rtt).collect();
    if v.len() < RTT_SAMPLES {
        return None;
    }
    v.sort();
    Some(v[v.len() / 2])
}

/// How many failed checks among the recent ones, of how many.
pub fn lost(l: &LinkIn) -> (usize, usize) {
    let r = recent(l);
    (r.iter().filter(|s| s.rtt.is_none()).count(), r.len())
}

/// How many times it came back within `flap_ms`.
pub fn flaps(l: &LinkIn, now: u64, t: &Timings) -> usize {
    l.returns.iter().filter(|&&at| now.saturating_sub(at) < t.flap_ms).count()
}

fn span(ms: u64) -> String {
    match ms / 1000 {
        60 => "1 minute".into(),
        s if s >= 60 && s % 60 == 0 => format!("{} minutes", s / 60),
        1 => "1 second".into(),
        s => format!("{s} seconds"),
    }
}

/// Why link `l` is poor right now, if it is. `all` are the other links of the family (the phone's time to answer).
pub fn poor_now(l: &LinkIn, all: &[LinkIn], now: u64, t: &Timings) -> Option<String> {
    let label = l.kind.label(&l.name);
    if l.away {
        return Some(format!("{label} dropped"));
    }
    if l.checked && !l.healthy {
        return Some(format!("{label} has no internet"));
    }
    let (lost, of) = lost(l);
    if lost >= LOSS_MAX {
        return Some(format!("{label} lost {lost} of the last {of} checks"));
    }
    let n = flaps(l, now, t);
    if n >= FLAPS_MAX {
        return Some(format!("{label} dropped and came back {n} times in {}", span(t.flap_ms)));
    }
    // much slower than the phone: the existing rule of the weights (weights.rs), more than twice as long and 80 ms more
    if l.kind != Kind::Phone {
        let mine = rtt(l)?;
        let (p, theirs) = all
            .iter()
            .filter(|p| p.kind == Kind::Phone && !p.away && p.healthy)
            .filter_map(|p| rtt(p).map(|r| (p, r)))
            .min_by_key(|(_, r)| *r)?;
        if mine > theirs * 2 && mine > theirs + Duration::from_millis(80) {
            return Some(format!("{label} answers in {} ms, {} in {} ms", mine.as_millis(), p.kind.label(&p.name), theirs.as_millis()));
        }
    }
    None
}

/// The order of preference: a link set to use and within its cap before the others, a link that is not a phone before a
/// phone, then NetworkManager's metric.
fn rank(l: &LinkIn) -> (bool, bool, u64, &str) {
    (l.role != Role::Use || l.over_cap, l.kind == Kind::Phone, l.metric, &l.name)
}

/// Pick the link in use; Some when it changed. A link that is not set to use, or is past its cap, is used only while no
/// link set to use has internet (as in spread mode); among the others a good one before a poor one, then `rank`. When the
/// link in use and the best other one are both poor, it stays: moving would only close connections again.
pub fn decide(links: &[LinkIn], mem: &mut Memory, now: u64, t: &Timings) -> Option<Switch> {
    for l in links {
        if let Some(why) = poor_now(l, links, now, t) {
            mem.poor.insert(l.name.clone(), (now, why));
            mem.recovered.remove(&l.name);
            if mem.back.as_deref() == Some(l.name.as_str()) {
                mem.back = None;
            }
        }
    }
    let good_again: Vec<String> =
        mem.poor.iter().filter(|(_, (at, _))| now.saturating_sub(*at) >= t.recover_ms).map(|(n, _)| n.clone()).collect();
    for n in good_again {
        mem.poor.remove(&n);
        mem.recovered.insert(n);
    }
    mem.recovered.retain(|n| links.iter().any(|l| l.name == *n));

    let poor = |n: &str| mem.poor.contains_key(n);
    let cands: Vec<&LinkIn> = links.iter().filter(|l| !l.away && l.healthy).collect();
    let primary: Vec<&LinkIn> = cands.iter().copied().filter(|l| l.role == Role::Use && !l.over_cap).collect();
    let group = if primary.is_empty() { cands } else { primary };
    let best = group.iter().copied().min_by_key(|l| (poor(&l.name), rank(l)));
    let cur = mem.in_use.as_deref().and_then(|p| group.iter().copied().find(|l| l.name == p));
    let chosen = match (cur, best) {
        (Some(c), Some(b)) if poor(&c.name) && poor(&b.name) => Some(c),
        (_, b) => b,
    };
    let to = chosen.map(|l| l.name.clone());
    let mut change = None;
    if to != mem.in_use {
        let from = mem.in_use.take();
        // a link no longer given (set to off) is left alone; one that dropped, lost its internet or is poor is not
        let bad = from.as_deref().is_some_and(|f| links.iter().any(|l| l.name == f && (l.away || !l.healthy || poor(f))));
        mem.back = to.clone().filter(|n| mem.recovered.remove(n));
        change = Some(Switch { from, to: to.clone(), close: bad && to.is_some() });
        mem.in_use = to;
    }
    mem.why = why(chosen, links, mem);
    change
}

/// The reason in words: what is wrong with the links preferred to the one in use, or that it is good.
fn why(chosen: Option<&LinkIn>, links: &[LinkIn], mem: &Memory) -> String {
    let Some(c) = chosen else {
        return if links.is_empty() { String::new() } else { "no link has internet".into() };
    };
    let label = c.kind.label(&c.name);
    let mut better: Vec<&LinkIn> = links.iter().filter(|l| l.name != c.name && rank(l) < rank(c)).collect();
    better.sort_by(|a, b| rank(a).cmp(&rank(b)));
    if let Some((_, r)) = better.iter().find_map(|l| mem.poor.get(&l.name)) {
        return format!("{r}: on {label} now");
    }
    if let Some((_, r)) = mem.poor.get(&c.name) {
        return format!("{r}, but no better link works");
    }
    if c.role != Role::Use || c.over_cap {
        return format!("no connection that's set to be used has internet, so {label} is used now");
    }
    if mem.back.as_deref() == Some(c.name.as_str()) {
        return format!("{label} is good again: back on it");
    }
    format!("{label} is good")
}

/// How long until link `name` counts as good again (None: it is good).
pub fn good_in(mem: &Memory, name: &str, now: u64, t: &Timings) -> Option<u64> {
    mem.poor.get(name).map(|(at, _)| t.recover_ms.saturating_sub(now.saturating_sub(*at)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Timings = Timings { recover_ms: 180_000, flap_ms: 300_000 };
    const PHONE: &str = "enp0s20f0u1c4i2";

    fn answers(ms: u64) -> Vec<Sample> {
        vec![Sample { rtt: Some(Duration::from_millis(ms)), busy: false }; WINDOW]
    }
    fn wifi() -> LinkIn {
        LinkIn {
            name: "wlan0".into(),
            kind: Kind::Wifi,
            role: Role::Use,
            over_cap: false,
            metric: 600,
            away: false,
            checked: true,
            healthy: true,
            checks: answers(30),
            returns: vec![],
        }
    }
    fn phone() -> LinkIn {
        LinkIn { name: PHONE.into(), kind: Kind::Phone, metric: 100, checks: answers(40), ..wifi() }
    }
    /// the last `n` checks failed
    fn losing(mut l: LinkIn, n: usize) -> LinkIn {
        for s in l.checks.iter_mut().rev().take(n) {
            s.rtt = None;
        }
        l
    }
    fn switch(from: Option<&str>, to: Option<&str>, close: bool) -> Option<Switch> {
        Some(Switch { from: from.map(String::from), to: to.map(String::from), close })
    }
    /// A memory on the Wi-Fi, as after a first good look.
    fn on_wifi() -> Memory {
        let mut m = Memory::default();
        assert_eq!(decide(&[wifi(), phone()], &mut m, 0, &T), switch(None, Some("wlan0"), false));
        m
    }

    #[test]
    fn a_good_wifi_is_preferred_over_the_phone() {
        let mut m = Memory::default();
        assert_eq!(decide(&[phone(), wifi()], &mut m, 0, &T), switch(None, Some("wlan0"), false));
        assert_eq!(m.why, "the Wi-Fi (wlan0) is good");
        assert_eq!(decide(&[phone(), wifi()], &mut m, 2000, &T), None, "nothing changed");
        assert_eq!(m.in_use.as_deref(), Some("wlan0"));
    }

    #[test]
    fn a_lossy_wifi_moves_to_the_phone_and_its_connections_are_closed() {
        let mut m = on_wifi();
        assert_eq!(decide(&[losing(wifi(), 1), phone()], &mut m, 2000, &T), None, "one lost check is not enough");
        assert_eq!(decide(&[losing(wifi(), 4), phone()], &mut m, 4000, &T), switch(Some("wlan0"), Some(PHONE), true));
        assert_eq!(m.why, format!("the Wi-Fi (wlan0) lost 4 of the last 15 checks: on the phone ({PHONE}) now"));
        assert_eq!(good_in(&m, "wlan0", 4000, &T), Some(180_000));
    }

    #[test]
    fn a_wifi_much_slower_than_the_phone_moves_to_the_phone() {
        let mut m = on_wifi();
        let mut slow = wifi();
        slow.checks = answers(400);
        assert_eq!(decide(&[slow.clone(), phone()], &mut m, 2000, &T), switch(Some("wlan0"), Some(PHONE), true));
        assert_eq!(m.why, format!("the Wi-Fi (wlan0) answers in 400 ms, the phone ({PHONE}) in 40 ms: on the phone ({PHONE}) now"));
        // twice as long but not 80 ms more is not slow; neither is a link that is busy with its own downloads
        let mut m = on_wifi();
        let mut a_bit = wifi();
        a_bit.checks = answers(100);
        assert_eq!(decide(&[a_bit, phone()], &mut m, 2000, &T), None);
        for s in slow.checks.iter_mut() {
            s.busy = true;
        }
        assert_eq!(decide(&[slow, phone()], &mut m, 4000, &T), None, "the queues it fills itself");
    }

    #[test]
    fn a_wifi_that_drops_or_flaps_moves_to_the_phone() {
        let mut m = on_wifi();
        let gone = LinkIn { away: true, healthy: false, checked: false, ..wifi() };
        assert_eq!(decide(&[gone, phone()], &mut m, 2000, &T), switch(Some("wlan0"), Some(PHONE), true));
        assert_eq!(m.why, format!("the Wi-Fi (wlan0) dropped: on the phone ({PHONE}) now"));

        let mut m = on_wifi();
        let once = LinkIn { returns: vec![1000], ..wifi() };
        assert_eq!(decide(&[once, phone()], &mut m, 2000, &T), None, "back once is not flapping");
        let twice = LinkIn { returns: vec![1000, 61_000], ..wifi() };
        assert_eq!(decide(&[twice, phone()], &mut m, 62_000, &T), switch(Some("wlan0"), Some(PHONE), true));
        assert_eq!(m.why, format!("the Wi-Fi (wlan0) dropped and came back 2 times in 5 minutes: on the phone ({PHONE}) now"));
        let long_ago = LinkIn { returns: vec![1000, 61_000], ..wifi() };
        assert!(poor_now(&long_ago, &[], 302_000, &T).is_none(), "the first return is older than 5 minutes");
    }

    #[test]
    fn back_on_the_wifi_only_after_recover_secs_of_good() {
        let mut m = on_wifi();
        decide(&[losing(wifi(), 3), phone()], &mut m, 10_000, &T);
        assert_eq!(m.in_use.as_deref(), Some(PHONE));
        // good from here on, but not for long enough
        assert_eq!(decide(&[wifi(), phone()], &mut m, 150_000, &T), None);
        assert_eq!(good_in(&m, "wlan0", 150_000, &T), Some(40_000));
        // poor again during the wait: the wait starts again
        assert_eq!(decide(&[losing(wifi(), 2), phone()], &mut m, 160_000, &T), None);
        assert_eq!(decide(&[wifi(), phone()], &mut m, 339_999, &T), None);
        assert_eq!(good_in(&m, "wlan0", 339_999, &T), Some(1));
        assert_eq!(
            decide(&[wifi(), phone()], &mut m, 340_000, &T),
            switch(Some(PHONE), Some("wlan0"), false),
            "the phone was fine: its connections stay"
        );
        assert_eq!(m.why, "the Wi-Fi (wlan0) is good again: back on it");
        assert_eq!(good_in(&m, "wlan0", 340_000, &T), None);
    }

    #[test]
    fn a_phone_past_its_cap_or_kept_for_backup_steps_in_only_when_nothing_else_has_internet() {
        for capped in [LinkIn { over_cap: true, ..phone() }, LinkIn { role: Role::Backup, ..phone() }] {
            let mut m = on_wifi();
            assert_eq!(decide(&[losing(wifi(), 5), capped.clone()], &mut m, 2000, &T), None, "a lossy Wi-Fi still has internet");
            assert_eq!(m.why, "the Wi-Fi (wlan0) lost 5 of the last 15 checks, but no better link works");
            let down = LinkIn { healthy: false, ..losing(wifi(), 5) };
            assert_eq!(decide(&[down, capped], &mut m, 4000, &T), switch(Some("wlan0"), Some(PHONE), true));
            assert_eq!(m.why, format!("the Wi-Fi (wlan0) has no internet: on the phone ({PHONE}) now"));
        }
    }

    #[test]
    fn one_link_only_changes_nothing() {
        let mut m = Memory::default();
        assert_eq!(decide(&[wifi()], &mut m, 0, &T), switch(None, Some("wlan0"), false));
        assert_eq!(decide(&[losing(wifi(), 6)], &mut m, 2000, &T), None, "nothing better to go to");
        let gone = LinkIn { away: true, healthy: false, ..wifi() };
        assert_eq!(decide(&[gone], &mut m, 4000, &T), switch(Some("wlan0"), None, false), "nothing to reconnect over: nothing closed");
        assert_eq!(m.why, "no link has internet");
    }

    #[test]
    fn two_poor_links_stay_where_they_are() {
        let mut m = on_wifi();
        decide(&[losing(wifi(), 3), phone()], &mut m, 2000, &T);
        assert_eq!(m.in_use.as_deref(), Some(PHONE));
        // now the phone loses checks too: moving back would only close connections again
        assert_eq!(decide(&[losing(wifi(), 3), losing(phone(), 3)], &mut m, 4000, &T), None);
        assert_eq!(m.in_use.as_deref(), Some(PHONE));
    }

    #[test]
    fn unchecked_links_wait_and_ethernet_before_wifi_by_metric() {
        let mut m = Memory::default();
        let new_wifi = LinkIn { checked: false, healthy: false, ..wifi() };
        assert_eq!(decide(&[new_wifi.clone(), phone()], &mut m, 0, &T), switch(None, Some(PHONE), false));
        assert!(m.poor.is_empty(), "not checked yet is not poor");
        assert_eq!(decide(&[wifi(), phone()], &mut m, 2000, &T), switch(Some(PHONE), Some("wlan0"), false));
        let eth = LinkIn { name: "eth0".into(), kind: Kind::Ethernet, metric: 100, ..wifi() };
        assert_eq!(decide(&[wifi(), eth, phone()], &mut m, 4000, &T), switch(Some("wlan0"), Some("eth0"), false));
        assert_eq!(m.why, "Ethernet (eth0) is good");
    }

    #[test]
    fn a_link_set_to_off_is_left_alone() {
        let mut m = on_wifi();
        // the Wi-Fi set to off is no longer given: its connections are not ours to close
        assert_eq!(decide(&[phone()], &mut m, 2000, &T), switch(Some("wlan0"), Some(PHONE), false));
        assert_eq!(m.why, format!("the phone ({PHONE}) is good"));
    }
}
