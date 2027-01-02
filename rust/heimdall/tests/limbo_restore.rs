//! Limbo's event `policy.restore` (its LIM-77, HEI-143): something else on this computer took a guest's firewall table away.

use heimdall::detect::LimboGuestDetector;
use heimdall::event::{Detector, Event, Fields, Finding, Severity};
use heimdall::{attack, explain};

fn event(kind: &str, fields: &[(&str, &str)]) -> Event {
    let mut f: Fields = fields.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    f.insert("guest".into(), "lab".into());
    Event { source: "limbo".into(), kind: kind.into(), fields: f, ..Default::default() }
}

fn one(d: &mut LimboGuestDetector, e: &Event) -> Finding {
    let mut found = d.inspect(e);
    assert_eq!(found.len(), 1, "{e:?}");
    found.remove(0)
}

#[test]
fn a_table_that_was_taken_away_is_an_alert() {
    let mut d = LimboGuestDetector::default();
    let back = event("policy.restore", &[("table", "limbo_lab"), ("rules", "manifest"), ("result", "loaded")]);
    let f = one(&mut d, &back);
    assert_eq!(f.severity, Severity::Warning);
    assert_eq!(f.summary, "The firewall of Limbo guest \"lab\" was removed and loaded again. Nothing restricted the guest in between");
    let words = explain::for_alert("limbo-guest", "policy.restore", "warning", &back.fields);
    assert!(words.what.contains("Limbo sandbox") && words.what.contains("lab"), "{}", words.what);
    // (nobody asked Limbo to cut the guest off, and the words do not say so)
    assert!(words.done == "Limbo loaded the rules again." && !words.done.contains("quarantine"), "{}", words.done);
    assert_eq!(attack::tags_for("limbo-guest", "policy.restore", &back.fields), ["T1686"]);
}

#[test]
fn one_that_could_not_be_loaded_weighs_more() {
    let mut d = LimboGuestDetector::default();
    let gone = event("policy.restore", &[("rules", "hold"), ("result", "failed"), ("reason", "nft: exit status 1")]);
    let f = one(&mut d, &gone);
    assert_eq!(f.severity, Severity::Critical);
    assert!(
        f.summary.contains("guest \"lab\", which is in quarantine, and Limbo couldn't load it again (nft: exit status 1)"),
        "{}",
        f.summary
    );
    let words = explain::for_alert("limbo-guest", "policy.restore", "critical", &gone.fields);
    assert!(words.done.contains("network connection"), "{}", words.done);
}

/// A result that this Heimdall has no words for is told all the same; and the events of an older Limbo mean what they did.
#[test]
fn what_is_new_or_old_is_understood() {
    let mut d = LimboGuestDetector::default();
    let f = one(&mut d, &event("policy.restore", &[("result", "put off")]));
    assert!(f.severity == Severity::Warning && f.summary.contains("\"put off\""), "{}", f.summary);

    let mut d = LimboGuestDetector::default();
    assert!(d.inspect(&event("policy.apply", &[])).is_empty());
    assert!(d.inspect(&event("guest.start", &[])).is_empty());
    assert_eq!(one(&mut d, &event("policy.remove", &[])).severity, Severity::Critical);
}
