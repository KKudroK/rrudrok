//! Interpret typed authentication histories when their fields describe an actual attempt.
//! No application package, fixture name, URL path or test account is part of the rule.
use super::Observation;
use chrono::DateTime;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

pub(super) const IDS: &[&str] = &[
    "T1078",
    "T1078.001",
    "T1110",
    "T1110.001",
    "T1110.003",
    "T1496",
    "T1496.002",
];
fn field<'a>(v: &'a Value, names: &[&str]) -> Option<&'a Value> {
    let mut vs = v
        .as_object()?
        .iter()
        .filter(|(key, _)| names.iter().any(|name| key.eq_ignore_ascii_case(name)));
    let (_, val) = vs.next()?;
    vs.next().is_none().then_some(val)
}
fn text<'a>(v: &'a Value, names: &[&str]) -> Option<&'a str> {
    field(v, names)?.as_str().filter(|s| !s.is_empty())
}
fn ip(v: &Value) -> Option<IpAddr> {
    let raw = text(
        v,
        &[
            "sourceip",
            "source_ip",
            "remoteaddr",
            "remote_addr",
            "client_ip",
        ],
    )?;
    raw.parse()
        .ok()
        .or_else(|| raw.parse::<SocketAddr>().ok().map(|s| s.ip()))
        .filter(|ip: &IpAddr| !ip.is_unspecified())
}
type Credentials<'a> = (&'a str, &'a str);
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Attempt<'a> {
    ts: i64,
    user: &'a str,
    pass: &'a str,
    success: bool,
}
fn attempt(v: &Value) -> Option<((IpAddr, &str), Attempt<'_>)> {
    let ts = DateTime::parse_from_rfc3339(text(v, &["at", "timestamp", "event_time"])?)
        .ok()?
        .timestamp_nanos_opt()?;
    Some((
        (ip(v)?, text(v, &["service", "service_name", "realm"])?),
        Attempt {
            ts,
            user: text(v, &["username", "user_name", "login"])?,
            pass: text(v, &["password", "passphrase"])?,
            success: field(v, &["success", "authenticated"])?.as_bool()?,
        },
    ))
}
// The concrete Go contract identifies the producer. A generic byte counter also fits many normal services.
fn provided_session(v: &Value) -> Option<(Value, Value)> {
    let typ = v["type_name"].as_str()?.trim_start_matches('*');
    let fields = &v["fields"];
    let basis = json!({
        "go_type":typ,"object_address":v["address"],"session":fields["ID"],"provider":fields["ProviderID"],
        "consumer":fields["ConsumerID"],"received_bytes":fields["BytesReceived"],"sent_bytes":fields["BytesSent"],
        "duration_seconds":fields["Duration"],"service":fields["ServiceType"]
    });
    let inputs = json!({
        "producer_module":v["producer_module"],"direction":fields["Direction"],"session_status":fields["Status"],
        "created_at":fields["CreatedAt"]
    });
    let matched = crate::attack::formula::evaluate(
        "T1496.002",
        "provided_bandwidth",
        (
            "provided_bandwidth",
            crate::attack::patterns::PROVIDED_BANDWIDTH,
        ),
        &basis,
        &inputs,
    )
    .met;
    matched.then_some((basis, inputs))
}
fn entries(m: &Map<String, Value>) -> impl Iterator<Item = &Value> {
    m.values()
        .filter_map(Value::as_array)
        .flatten()
        .map(|v| v.get("value").unwrap_or(v))
}
pub(super) fn observe(v: &Value, record: String, want: Option<&str>, out: &mut Vec<Observation>) {
    let Some(fields) = v.get("fields").and_then(Value::as_object) else {
        return;
    };
    if want.is_none_or(|id| matches!(id, "T1496" | "T1496.002")) {
        if let Some((session, inputs)) = provided_session(v) {
            for id in ["T1496", "T1496.002"] {
                if want.is_none_or(|w| w == id) {
                    out.push(Observation {
                        id,
                        kind: "provided_bandwidth",
                        english:
                            "A provider completed a relay session with traffic in both directions.",
                        korean: crate::attack::patterns::PROVIDED_BANDWIDTH,
                        inputs: inputs.clone(),
                        basis: session.clone(),
                        refs: vec![record.clone()],
                    });
                }
            }
        }
    }
    let mut batches: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    let mut accounts = BTreeSet::<(Credentials<'_>, u64, bool)>::new();
    let mut sessions = BTreeSet::new();
    for item in entries(fields) {
        if let Some((k, a)) = attempt(item) {
            batches.entry(k).or_default().insert(a);
            continue;
        }
        let Some(user) = text(item, &["username", "user_name", "login"]) else {
            continue;
        };
        let Some(uid) = field(item, &["uid", "user_id"]).and_then(Value::as_u64) else {
            continue;
        };
        if let (Some(pw), Some(default)) = (
            text(item, &["password", "passphrase"]),
            field(item, &["isdefault", "is_default"]).and_then(Value::as_bool),
        ) {
            accounts.insert(((user, pw), uid, default));
        }
        if let (Some(address), Some(_token)) =
            (ip(item), text(item, &["token", "session_id", "sessionid"]))
        {
            sessions.insert((user, uid, address));
        }
    }
    for ((address, service), attempts) in batches {
        let mut add = |id, english, korean, kind, mut basis: Value, inputs: Value| {
            if want.is_some_and(|x| x != id) {
                return;
            }
            basis["object_address"] = v["address"].clone();
            basis["go_type"] = v["type_name"].clone();
            basis["source_ip"] = address.to_string().into();
            basis["service"] = service.into();
            out.push(Observation {
                id,
                english,
                korean,
                kind,
                inputs,
                basis,
                refs: vec![record.clone()],
            });
        };
        for a in attempts.iter().filter(|a| a.success) {
            let candidates = accounts.iter().filter(|((user, pw), uid, _)| {
                *user == a.user && *pw == a.pass && sessions.contains(&(*user, *uid, address))
            });
            let candidates = candidates.collect::<Vec<_>>();
            let [(_, uid, is_default)] = candidates.as_slice() else {
                continue;
            };
            for id in ["T1078", "T1078.001"] {
                if id == "T1078.001" && !is_default {
                    continue;
                }
                add(
                    id,
                    "The service recorded a successful login and a matching live account session.",
                    crate::attack::patterns::TYPED_LOGIN_SESSION,
                    "typed_login_session",
                    json!({"account":a.user,"account_uid":uid,"default_account":is_default,"timestamp_ns":a.ts}),
                    json!({"attempt_authenticated":a.success,"matching_accounts":candidates.len(),"session_uid":sessions.get(&(a.user,*uid,address)).map(|s|s.1),"session_ip":sessions.get(&(a.user,*uid,address)).map(|s|s.2.to_string())}),
                );
            }
        }
        let ordered: Vec<_> = attempts.iter().collect();
        // Use sliding time windows. Count distinct submitted values within each account, not retries of one request.
        let mut reported = BTreeSet::new();
        for (start, first) in ordered.iter().enumerate() {
            let tail = &ordered[start..];
            let end = tail.partition_point(|a| a.ts <= first.ts.saturating_add(300_000_000_000));
            let window = &tail[..end];
            if window.len() < 3 {
                continue;
            }
            let mut by_user = BTreeMap::<&str, BTreeSet<&str>>::new();
            let mut by_pass = BTreeMap::<&str, BTreeSet<&str>>::new();
            let failures = window.iter().filter(|a| !a.success).count();
            for a in window.iter().filter(|a| !a.success) {
                by_user.entry(a.user).or_default().insert(a.pass);
                by_pass.entry(a.pass).or_default().insert(a.user);
            }
            for (id, korean) in [
                (
                    "T1110",
                    crate::attack::patterns::TYPED_PASSWORD_HISTORY_T1110,
                ),
                (
                    "T1110.001",
                    crate::attack::patterns::TYPED_PASSWORD_HISTORY_T1110_001,
                ),
                (
                    "T1110.003",
                    crate::attack::patterns::TYPED_PASSWORD_HISTORY_T1110_003,
                ),
            ] {
                let inputs = json!({"failed_events":failures,"window_ns":window.last().unwrap().ts.abs_diff(first.ts),"max_passwords_per_account":by_user.values().map(BTreeSet::len).max(),"max_accounts_per_password":by_pass.values().map(BTreeSet::len).max()});
                if crate::attack::formula::evaluate(
                    id,
                    "typed_password_history",
                    ("typed_password_history", korean),
                    &Value::Null,
                    &inputs,
                )
                .met && reported.insert(id)
                {
                    add(id,"A typed authentication history contained a repeated password attempt pattern.",korean,"typed_password_history",
                        json!({"failed_events":failures,"accounts":by_user.keys().collect::<Vec<_>>(),"distinct_passwords":by_pass.len(),"first_ns":first.ts,"last_ns":window.last().unwrap().ts}),inputs);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_windows_ignore_earlier_isolated_and_duplicate_records() {
        let event = |sec: &str, pw: &str| json!({"source_ip":"10.1.2.3","service":"one","user_name":"reader","password":pw,"authenticated":false,"timestamp":format!("2026-01-01T{sec}Z")});
        let run = |rows: Vec<Value>| {
            let mut o = vec![];
            observe(
                &json!({"fields":{"events":rows}}),
                "ref".into(),
                Some("T1110.001"),
                &mut o,
            );
            o.len()
        };
        let a = event("02:00:00", "one");
        let b = event("02:00:01", "two");
        let c = event("02:00:02", "three");
        assert_eq!(
            run(vec![
                event("00:00:00", "old"),
                a.clone(),
                b.clone(),
                c.clone()
            ]),
            1
        );
        assert_eq!(run(vec![a.clone(), a, b.clone()]), 0);
        assert_eq!(run(vec![event("00:00:00", "one"), b, c]), 0);

        let pre_epoch = [
            json!({"source_ip":"10.1.2.3","service":"one","user_name":"reader","password":"p1","authenticated":false,"timestamp":"1969-12-31T23:59:50Z"}),
            json!({"source_ip":"10.1.2.3","service":"one","user_name":"reader","password":"p2","authenticated":false,"timestamp":"1969-12-31T23:59:55Z"}),
            json!({"source_ip":"10.1.2.3","service":"one","user_name":"reader","password":"p3","authenticated":false,"timestamp":"1969-12-31T23:59:59Z"}),
        ];
        let mut out = vec![];
        observe(
            &json!({"fields":{"events":pre_epoch}}),
            "ref".into(),
            Some("T1110.001"),
            &mut out,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].inputs["window_ns"], 9_000_000_000_u64);
    }
    #[test]
    fn provider_requires_successful_bidirectional_service_and_real_producer() {
        let mut v = json!({"type_name":"contract.SessionDTO","producer_module":"github.com/mysteriumnetwork/node","fields":{"ID":"43210abc-1234-4321-8000-123456789012","Direction":"Provided","Status":"Completed","ServiceType":"wireguard","ProviderID":format!("0x{}","1".repeat(40)),"ConsumerID":format!("0x{}","2".repeat(40)),"Duration":20,"BytesSent":30,"BytesReceived":40,"CreatedAt":"2026-01-01T02:00:00Z"}});
        let mut found = vec![];
        observe(&v, "typed-session".into(), None, &mut found);
        assert_eq!(
            found.iter().map(|o| o.id).collect::<Vec<_>>(),
            ["T1496", "T1496.002"]
        );
        for (key, val) in [
            ("Direction", json!("Consumed")),
            ("BytesReceived", json!(0)),
            ("Status", json!("New")),
        ] {
            let mut sample = v.clone();
            sample["fields"][key] = val;
            assert!(provided_session(&sample).is_none());
        }
        v["producer_module"] = Value::Null;
        assert!(provided_session(&v).is_none());
    }
}
