use super::{CapturedFile, DcacheFileRecord, Finding};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn configured_resource(group: &str, resource: &str) -> bool {
    matches!(
        (group, resource),
        (
            "apps",
            "deployments" | "daemonsets" | "replicasets" | "statefulsets"
        ) | ("batch", "jobs" | "cronjobs")
            | (
                "rbac.authorization.k8s.io",
                "roles" | "rolebindings" | "clusterroles" | "clusterrolebindings"
            )
    )
}

pub(crate) fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

// Only the API server's completed response can establish a successful list.
// The authenticated bound UID is a credential identity until matched to client memory.
fn pod_list(v: &Value) -> Option<Finding> {
    let text = |p: &str| v.pointer(p)?.as_str().filter(|s| !s.is_empty());
    if text("/apiVersion")? != "audit.k8s.io/v1"
        || text("/kind")? != "Event"
        || text("/stage")? != "ResponseComplete"
        || text("/verb")? != "list"
        || text("/objectRef/resource")? != "pods"
        || text("/objectRef/apiGroup").is_some()
        || text("/objectRef/subresource").is_some()
        || text("/objectRef/name").is_some()
        || v.pointer("/responseStatus/code")?.as_u64()? != 200
        || !v["impersonatedUser"].is_null()
    {
        return None;
    }
    let ns = text("/objectRef/namespace")?;
    let uri = text("/requestURI")?;
    if uri.split('?').next()? != format!("/api/v1/namespaces/{ns}/pods") {
        return None;
    }
    let uid = v
        .pointer("/user/extra/authentication.kubernetes.io~1pod-uid")?
        .as_array()?;
    let [uid] = uid.as_slice() else { return None };
    let uid = uid.as_str()?;
    let id = text("/auditID")?;
    let user = text("/user/username")?;
    let (sa_ns, sa) = user
        .strip_prefix("system:serviceaccount:")?
        .split_once(':')?;
    if !uuid(uid) || !uuid(id) || sa_ns.is_empty() || sa.is_empty() || sa.contains(':') {
        return None;
    }
    Some(Finding {
        kind: "k8s_pod_list_audit",
        actor: user.into(),
        subject: format!("pods/{ns}"),
        summary: format!("{user} listed Pods in {ns} (HTTP 200)"),
        basis: json!({"audit_id":id,"verb":"list","authenticated_user":user,"bound_pod_uid":uid,
            "object": v["objectRef"],"response_code":200,"request_uri":uri,"time":text("/stageTimestamp")?}),
    })
}

fn api_change(v: &Value) -> Option<Finding> {
    let text = |key: &str| v.pointer(key)?.as_str().filter(|s| !s.is_empty());
    if text("/apiVersion")? != "audit.k8s.io/v1"
        || text("/kind")? != "Event"
        || text("/stage")? != "ResponseComplete"
    {
        return None;
    }
    let verb = text("/verb")?;
    let code = v.pointer("/responseStatus/code")?.as_u64()?;
    let uri = text("/requestURI")?;
    // Escaped/ambiguous option names cannot establish that this was a real mutation.
    let dry_or_unknown = uri.split_once('?').is_some_and(|(_, query)| {
        query.split('&').any(|kv| {
            let k = kv.split('=').next().unwrap_or("");
            k == "dryRun" || k.contains(['%', '+', ';']) || kv.contains(';')
        })
    });
    if !matches!(verb, "create" | "update" | "patch")
        || !(200..300).contains(&code)
        || dry_or_unknown
        || text("/objectRef/subresource").is_some()
    {
        return None;
    }
    // Retain only the fields needed to join a completed Pod creation to a captured workload.
    if text("/objectRef/resource") == Some("pods")
        && text("/objectRef/apiGroup").unwrap_or("").is_empty()
    {
        let ns = text("/objectRef/namespace")?;
        let uid = text("/responseObject/metadata/uid")?;
        let id = text("/auditID")?;
        if verb != "create"
            || code != 201
            || text("/objectRef/apiVersion") != Some("v1")
            || text("/responseObject/kind") != Some("Pod")
            || text("/responseObject/metadata/namespace") != Some(ns)
            || !uuid(uid)
            || !uuid(id)
            || text("/objectRef/uid").is_some_and(|other| other != uid)
            || uri.split('?').next()? != format!("/api/v1/namespaces/{ns}/pods")
        {
            return None;
        }
        let name = text("/responseObject/metadata/name")?;
        if text("/objectRef/name").is_some_and(|v| v != name) {
            return None;
        }
        let user = text("/user/username")?;
        return Some(Finding {
            kind: "k8s_pod_created",
            actor: user.into(),
            subject: name.into(),
            summary: format!("API server created Pod {ns}/{name} (HTTP 201)."),
            basis: json!({"audit_id":id,"verb":verb,"response_code":code,"authenticated_user":user,"object_uid":uid,"object_name":name,"namespace":ns,"request_uri":uri,"time":text("/stageTimestamp")?}),
        });
    }
    let group = text("/objectRef/apiGroup")?;
    let resource = text("/objectRef/resource")?;
    if !configured_resource(group, resource) {
        return None;
    }
    let ns = text("/objectRef/namespace");
    let name = text("/objectRef/name").or_else(|| text("/responseObject/metadata/name"))?;
    let user = text("/user/username")?;
    let effective = text("/impersonatedUser/username").unwrap_or(user);
    let subject = if let Some(ns) = ns {
        format!("{resource}/{ns}/{name}")
    } else {
        format!("{resource}/{name}")
    };
    let id = text("/auditID")?;
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    let delegation = if user == effective {
        String::new()
    } else {
        format!(" acting as {effective}")
    };
    Some(Finding {
        kind: "k8s_api_change",
        actor: user.to_owned(),
        subject: subject.clone(),
        summary: format!("{user}{delegation}: {verb} {subject} (HTTP {code})"),
        basis: json!({"audit_id":id,"verb":verb,"authenticated_user":user,
            "effective_user":effective,"object":v["objectRef"],"response_code":code,"time":v["stageTimestamp"]}),
    })
}

#[cfg(test)]
pub(super) fn kubernetes(
    data: &CapturedFile,
    file: &DcacheFileRecord,
    out: &mut Vec<Finding>,
) -> usize {
    kubernetes_records(
        data.lines()
            .filter_map(|(off, line)| serde_json::from_slice(line).ok().map(|v| (off, v))),
        file,
        out,
    )
}

pub(super) fn kubernetes_records(
    rows: impl IntoIterator<Item = (usize, Value)>,
    file: &DcacheFileRecord,
    out: &mut Vec<Finding>,
) -> usize {
    let mut records = 0;
    let mut events = BTreeMap::new();
    for (off, raw) in rows {
        if raw["apiVersion"] == "audit.k8s.io/v1"
            && raw["kind"] == "Event"
            && raw["auditID"].is_string()
        {
            records += 1;
        }
        for mut event in [
            api_change(&raw).or_else(|| pod_list(&raw)),
            super::operations::operation(&raw),
        ]
        .into_iter()
        .flatten()
        {
            let key = (
                event.kind,
                event.basis["audit_id"]
                    .as_str()
                    .expect("validated audit ID")
                    .to_owned(),
            );
            let identity = event.basis.clone();
            event.basis["source"] = super::source("apiserver_audit", file, Some(off as u64));
            events
                .entry(key)
                .and_modify(|prior: &mut Option<(Value, Finding)>| {
                    if prior.as_ref().is_some_and(|(first, _)| first != &identity) {
                        *prior = None;
                    }
                })
                .or_insert(Some((identity, event)));
        }
    }
    out.extend(events.into_values().flatten().map(|(_, event)| event));
    records
}

// Linux audit RAW/ENRICHED records. Quoted values are a single field, even if
// their contents resemble another key. Discard the optional human-readable suffix.
pub(super) fn fields(line: &str) -> Option<BTreeMap<&str, &str>> {
    let mut s = line.split('\x1d').next()?.trim();
    let mut fields = BTreeMap::new();
    while !s.is_empty() {
        let (key, rest) = s.split_once('=')?;
        if key.is_empty()
            || key
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        {
            return None;
        }
        let (value, tail) = if let Some(q) = rest.strip_prefix('"') {
            let end = q.find('"')? + 2;
            (rest.get(..end)?, rest.get(end..)?)
        } else {
            rest.split_at(rest.find(char::is_whitespace).unwrap_or(rest.len()))
        };
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return None;
        }
        if fields.insert(key, value).is_some() {
            return None;
        }
        s = tail.trim_start();
    }
    Some(fields)
}

pub(super) fn audit_string(s: &str) -> Option<String> {
    if let Some(quoted) = s.strip_prefix('"') {
        return Some(quoted.strip_suffix('"')?.into());
    }
    String::from_utf8(hex::decode(s).ok()?).ok()
}

type Fields<'a> = BTreeMap<&'a str, &'a str>;
#[derive(Default)]
struct LinuxEvent<'a> {
    syscall: Option<(usize, Fields<'a>)>,
    paths: BTreeMap<u64, Fields<'a>>,
    invalid: bool,
}

fn operation(s: &Fields, nametype: &str) -> Option<&'static str> {
    if *s.get("arch")? != "c000003e" || *s.get("success")? != "yes" {
        return None;
    }
    let ret = s.get("exit")?.parse::<i64>().ok()?;
    if ret < 0 {
        return None;
    }
    match (*s.get("syscall")?, nametype) {
        ("2" | "257" | "85", "CREATE") => Some("created"),
        ("76", "NORMAL") if ret == 0 => Some("truncated"),
        ("2" | "257", "NORMAL") => {
            let key = if s["syscall"] == "2" { "a1" } else { "a2" };
            let flags = u64::from_str_radix(s.get(key)?, 16).ok()?;
            (flags & 0x200 != 0 && matches!(flags & 3, 1 | 2)).then_some("truncated")
        }
        ("1" | "18" | "20" | "296" | "328", "NORMAL") if ret > 0 => Some("wrote"),
        ("82" | "264", "CREATE") if ret == 0 => Some("renamed into place"),
        _ => None,
    }
}

fn relevant(path: &str) -> bool {
    path.ends_with("/.ssh/authorized_keys")
        || path == "/etc/crontab"
        || path.starts_with("/etc/cron.d/")
        || path.starts_with("/var/spool/cron/")
        || [
            "/etc/systemd/system/",
            "/run/systemd/system/",
            "/usr/lib/systemd/system/",
            "/lib/systemd/system/",
        ]
        .iter()
        .any(|d| path.starts_with(d))
}

fn linux_finding(id: &str, e: LinuxEvent, file: &DcacheFileRecord) -> Option<Finding> {
    let (offset, sys) = e.syscall?;
    let items = sys.get("items")?.parse::<usize>().ok()?;
    if e.invalid || items != e.paths.len() || !(0..items as u64).all(|i| e.paths.contains_key(&i)) {
        return None;
    }
    let mut candidates = e.paths.values().filter_map(|p| {
        let action = operation(&sys, p.get("nametype")?)?;
        let path = audit_string(p.get("name")?)?;
        let inode = p.get("inode")?.parse::<u64>().ok()?;
        let mode = u32::from_str_radix(p.get("mode")?, 8).ok()?;
        if mode & 0o170000 != 0o100000
            || !path.starts_with('/')
            || path.split('/').any(|p| matches!(p, "." | ".."))
            || !(relevant(&path)
                || (sys
                    .get("exe")
                    .and_then(|s| audit_string(s))
                    .is_some_and(|s| s == "/usr/bin/shred" || s == "/bin/shred")
                    && sys.get("syscall") == Some(&"18")
                    && sys.get("a3").and_then(|s| u64::from_str_radix(s, 16).ok()) == Some(0)
                    && action == "wrote"))
            || inode == 0
        {
            return None;
        }
        Some((action, path, inode, *p.get("dev")?))
    });
    let (action, path, inode, device) = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    let euid = sys.get("euid")?.parse::<u32>().ok()?;
    let pid = sys.get("pid")?.parse::<u32>().ok()?;
    let exe = audit_string(sys.get("exe")?)?;
    Some(Finding {
        kind: "audited_file_change",
        actor: format!("euid={euid} {exe}"),
        subject: path.clone(),
        summary: format!("{exe} (pid {pid}, euid {euid}) {action} {path}"),
        basis: json!({"source":super::source("linux_audit",file,Some(offset as u64)),"event":id,
            "operation":action,"path":path,"device":device,"inode":inode,"pid_at_event":pid,"executable":exe,
            "syscall":sys.get("syscall"),"write_offset":sys.get("a3"),"return_value":sys.get("exit"),"euid":euid,"uid":sys.get("uid"),"login_uid":sys.get("auid"),"session":sys.get("ses"),"fsuid":sys.get("fsuid")}),
    })
}

fn account_fields<'a>(kind: &str, payload: &'a str) -> Option<BTreeMap<&'a str, &'a str>> {
    let rest = if kind == "ADD_USER" && payload.starts_with("op=") {
        payload
            .match_indices(' ')
            .map(|(i, _)| payload[i + 1..].trim_start())
            .find(|rest| {
                rest.split_ascii_whitespace()
                    .next()
                    .is_some_and(|word| word.contains('='))
            })?
    } else {
        payload
    };
    fields(rest)
}
fn account_record(line: &str, node: &str, file: &DcacheFileRecord, off: u64) -> Option<Finding> {
    let (outer, body) = line.split_once(" msg='")?;
    let prefix = fields(outer)?;
    if prefix.get("node").is_some_and(|n| *n != node) {
        return None;
    }
    let kind = *prefix.get("type")?;
    if !matches!(
        kind,
        "ADD_USER" | "USER_MGMT" | "GRP_MGMT" | "USER_CHAUTHTOK" | "USER_AUTH" | "USER_LOGIN"
    ) {
        return None;
    }
    let event = prefix
        .get("msg")?
        .strip_prefix("audit(")?
        .strip_suffix("):")?;
    let (time, serial) = event.split_once(':')?;
    let secs = time.split('.').next()?.parse::<u64>().ok()?;
    serial.parse::<u64>().ok()?;
    let (raw_body, enriched_tail) = match body.split_once('\x1d') {
        Some((r, t)) => (r, Some(t.trim())),
        None => (body, None),
    };
    let payload = raw_body.trim().strip_suffix('\'')?;
    // shadow-utils and OpenSSH can emit numeric id=<uid> in raw msg and resolved ID="<name>" after \x1d.
    let f = account_fields(kind, payload)?;
    let account_uid = f
        .get("id")
        .and_then(|id| id.parse::<u32>().ok())
        .filter(|n| *n != u32::MAX);
    let enriched_id = enriched_tail
        .filter(|_| account_uid.is_some())
        .and_then(fields)
        .and_then(|ef| ef.get("ID").copied())
        .and_then(audit_string)
        .filter(|s| !s.is_empty() && s != "?" && !s.starts_with("unknown("));
    let account = f
        .get("acct")
        .and_then(|s| audit_string(s))
        .filter(|s| !s.is_empty() && s != "?")
        .or(enriched_id);
    let target = account.clone().or_else(|| {
        if kind == "ADD_USER" {
            account_uid.map(|n| format!("UID {n}"))
        } else {
            None
        }
    })?;
    let exe = audit_string(f.get("exe")?)?;
    if !exe.starts_with('/') {
        return None;
    }
    let ip = f
        .get("addr")
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .filter(|a| !a.is_unspecified());
    let success = match *f.get("res")? {
        "success" => true,
        "failed" => false,
        _ => return None,
    };
    let password = f.get("op") == Some(&"password")
        || (f.get("op") == Some(&"PAM:authentication")
            && f.get("grantors")
                .is_some_and(|m| m.split(',').any(|v| v == "pam_unix")));
    if !success && !(kind == "USER_AUTH" && password && ip.is_some()) {
        return None;
    }
    let login_uid = prefix
        .get("auid")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n != u32::MAX);
    let session = prefix
        .get("ses")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n != u32::MAX);
    Some(Finding {
        kind: "linux_account_event",
        actor: exe.clone(),
        subject: target.clone(),
        summary: format!("Linux {kind} for {target}"),
        basis: json!({"event_type":kind,"account":account,"account_uid":account_uid,"executable":exe,"success":success,"password_method":password,"local_unix_auth":f.get("op")==Some(&"PAM:authentication") && f.get("grantors").is_some_and(|s|s.split(',').any(|v|v=="pam_unix")),
        "remote_address":ip.map(|a|a.to_string()),"login_uid":login_uid,"session":session,"time_seconds":secs,"event":event,"source":super::source("linux_audit",file,Some(off))}),
    })
}

pub(super) fn linux(
    data: &CapturedFile,
    file: &DcacheFileRecord,
    node: &str,
    out: &mut Vec<Finding>,
) -> usize {
    let mut records = 0;
    let mut events: BTreeMap<&str, LinuxEvent> = BTreeMap::new();
    let mut account_events = BTreeMap::<String, Option<Finding>>::new();
    for (off, line) in data.lines() {
        if let Some(event) = std::str::from_utf8(line)
            .ok()
            .and_then(|s| account_record(s, node, file, off as u64))
        {
            records += 1;
            let key = format!("{}:{}", event.basis["event"], event.basis["event_type"]);
            account_events
                .entry(key)
                .and_modify(|old| {
                    if old.as_ref().is_some_and(|o| {
                        [
                            "account",
                            "account_uid",
                            "executable",
                            "success",
                            "remote_address",
                        ]
                        .iter()
                        .any(|k| o.basis[k] != event.basis[k])
                    }) {
                        *old = None
                    }
                })
                .or_insert(Some(event));
            continue;
        }
        let Some(f) = std::str::from_utf8(line).ok().and_then(fields) else {
            continue;
        };
        if f.get("node").is_some_and(|n| *n != node) {
            continue;
        }
        let Some(&kind) = f.get("type") else { continue };
        if !matches!(kind, "SYSCALL" | "PATH") {
            continue;
        }
        let Some(id) = f
            .get("msg")
            .and_then(|s| s.strip_prefix("audit("))
            .and_then(|s| s.strip_suffix("):"))
        else {
            continue;
        };
        let Some((stamp, seq)) = id.split_once(':') else {
            continue;
        };
        if !stamp.split_once('.').is_some_and(|(a, b)| {
            a.parse::<u64>().is_ok() && b.len() == 3 && b.bytes().all(|c| c.is_ascii_digit())
        }) || seq.parse::<u64>().is_err()
        {
            continue;
        }
        records += 1;
        let event = events.entry(id).or_default();
        if kind == "SYSCALL" {
            event.invalid |= event.syscall.replace((off, f)).is_some();
        } else if let Some(i) = f.get("item").and_then(|n| n.parse().ok()) {
            event.invalid |= event.paths.insert(i, f).is_some();
        }
    }
    let mut failures = BTreeMap::<(&str, &str), Vec<&Finding>>::new();
    let account_events: Vec<_> = account_events.into_values().flatten().collect();
    let mut previous = std::collections::BTreeMap::<String, Vec<&Finding>>::new();
    let folded = |s: &str| {
        s.chars()
            .map(|c| match c.to_ascii_lowercase() {
                '0' => 'o',
                '1' | 'i' => 'l',
                other => other,
            })
            .collect::<String>()
    };
    let parse_audit_order = |id: &str| -> Option<(u64, u32, u64)> {
        let (stamp, seq) = id.split_once(':')?;
        let (s, ms) = stamp.split_once('.')?;
        (ms.len() == 3)
            .then(|| Some((s.parse().ok()?, ms.parse().ok()?, seq.parse().ok()?)))
            .flatten()
    };
    for e in &account_events {
        if e.basis["success"] == true && e.basis["event_type"] == "USER_LOGIN" {
            previous.entry(folded(&e.subject)).or_default().push(e);
        }
    }
    for e in account_events.iter().filter(|e| {
        e.basis["event_type"] == "ADD_USER"
            && e.basis["success"] == true
            && e.basis["account"].is_string()
    }) {
        if let Some(reference) = previous.get(&folded(&e.subject)).and_then(|es| {
            es.iter().find(|r| {
                let earlier = match (
                    r.basis["event"].as_str().and_then(parse_audit_order),
                    e.basis["event"].as_str().and_then(parse_audit_order),
                ) {
                    (Some(ro), Some(eo)) => ro < eo,
                    _ => r.basis["time_seconds"].as_u64() < e.basis["time_seconds"].as_u64(),
                };
                r.subject != e.subject && earlier
            })
        }) {
            out.push(Finding{kind:"similar_account_creation",actor:e.actor.clone(),subject:e.subject.clone(),
                summary:"A newly created account has a name similar to an earlier login.".into(),
                basis:json!({"source":e.basis["source"],"account":e.subject,"event":e.basis["event"],"login_uid":e.basis["login_uid"],"session":e.basis["session"],"reference_account":reference.subject,
                    "reference_event":reference.basis["event"],"reference_offset":reference.basis["source"]["offset"]})});
        }
    }
    for event in &account_events {
        let b = &event.basis;
        if b["success"] == false {
            failures
                .entry((b["remote_address"].as_str().unwrap_or(""), &event.actor))
                .or_default()
                .push(event);
        }
    }
    for ((ip, exe), mut batch) in failures {
        batch.sort_by_key(|f| f.basis["time_seconds"].as_u64());
        let mut rest = batch.as_slice();
        while !rest.is_empty() {
            let start = rest[0].basis["time_seconds"].as_u64().unwrap_or(0);
            let len = rest.partition_point(|r| {
                r.basis["time_seconds"]
                    .as_u64()
                    .is_some_and(|s| s <= start.saturating_add(300))
            });
            let (window, tail) = rest.split_at(len);
            rest = tail;
            if window.len() < 3 {
                continue;
            }
            let accounts: std::collections::BTreeSet<_> =
                window.iter().map(|r| r.subject.as_str()).collect();
            out.push(Finding{kind:"linux_password_pattern",actor:exe.into(),subject:ip.into(),summary:"Repeated failed password authentication".into(),
                basis:json!({"source":window[0].basis["source"],"remote_address":ip,"account_count":accounts.len(),"event_count":window.len(),"first_second":start,
                    "events":window.iter().map(|f|json!({"id":f.basis["event"],"account":f.subject,"offset":f.basis["source"]["offset"]})).collect::<Vec<_>>()})});
        }
    }
    out.extend(
        account_events
            .into_iter()
            .filter(|e| e.basis["success"] == true),
    );
    struct OpenShredTarget {
        path: String,
        inode: u64,
        device: String,
        at_offset_zero: bool,
    }
    let event_order = |id: &str| -> (u64, u32, u64) {
        let Some((stamp, seq)) = id.split_once(':') else {
            return (0, 0, 0);
        };
        let Some((s, ms)) = stamp.split_once('.') else {
            return (0, 0, 0);
        };
        (
            s.parse().unwrap_or(0),
            ms.parse().unwrap_or(0),
            seq.parse().unwrap_or(0),
        )
    };
    let mut ordered_events: Vec<_> = events.into_iter().collect();
    ordered_events.sort_by_key(|(id, _)| event_order(id));
    let mut open_shred_fds: BTreeMap<(u32, String, u64), OpenShredTarget> = BTreeMap::new();
    for (id, e) in ordered_events {
        let fd_finding = (|| -> Option<Finding> {
            let (offset, sys) = e.syscall.as_ref()?;
            let items = sys.get("items")?.parse::<usize>().ok()?;
            if e.invalid
                || items != e.paths.len()
                || !(0..items as u64).all(|i| e.paths.contains_key(&i))
                || *sys.get("arch")? != "c000003e"
                || *sys.get("success")? != "yes"
            {
                return None;
            }
            let exe = audit_string(sys.get("exe")?)?;
            if exe != "/usr/bin/shred" && exe != "/bin/shred" {
                return None;
            }
            let pid = sys.get("pid")?.parse::<u32>().ok()?;
            let ret = sys.get("exit")?.parse::<i64>().ok()?;
            let syscall = *sys.get("syscall")?;
            if matches!(syscall, "2" | "257") && ret >= 0 {
                let flag_key = if syscall == "2" { "a1" } else { "a2" };
                let flags = u64::from_str_radix(sys.get(flag_key)?, 16).ok()?;
                if !matches!(flags & 3, 1 | 2) {
                    return None;
                }
                let mut candidates = e.paths.values().filter_map(|p| {
                    if !matches!(p.get("nametype").copied(), Some("NORMAL" | "CREATE")) {
                        return None;
                    }
                    let path = audit_string(p.get("name")?)?;
                    let inode = p.get("inode")?.parse::<u64>().ok()?;
                    let mode = u32::from_str_radix(p.get("mode")?, 8).ok()?;
                    if mode & 0o170000 != 0o100000
                        || !path.starts_with('/')
                        || path.split('/').any(|seg| matches!(seg, "." | ".."))
                        || inode == 0
                    {
                        return None;
                    }
                    Some((path, inode, (*p.get("dev")?).to_owned()))
                });
                let (path, inode, device) = candidates.next()?;
                if candidates.next().is_some() {
                    return None;
                }
                open_shred_fds.insert(
                    (pid, exe, ret as u64),
                    OpenShredTarget {
                        path,
                        inode,
                        device,
                        at_offset_zero: (flags & 0x400) == 0,
                    },
                );
                return None;
            }
            let fd = sys
                .get("a0")
                .and_then(|s| u64::from_str_radix(s, 16).ok())?;
            if syscall == "8" && ret >= 0 {
                if let Some(target) = open_shred_fds.get_mut(&(pid, exe, fd)) {
                    target.at_offset_zero = ret == 0;
                }
                return None;
            }
            if syscall == "3" && ret == 0 {
                open_shred_fds.remove(&(pid, exe, fd));
                return None;
            }
            if items == 0 && ret > 0 && matches!(syscall, "1" | "18") {
                let target = open_shred_fds.get_mut(&(pid, exe.clone(), fd))?;
                let offset_is_zero = if syscall == "18" {
                    sys.get("a3").and_then(|s| u64::from_str_radix(s, 16).ok()) == Some(0)
                } else {
                    let was_zero = target.at_offset_zero;
                    target.at_offset_zero = false;
                    was_zero
                };
                if !offset_is_zero {
                    return None;
                }
                let euid = sys.get("euid")?.parse::<u32>().ok()?;
                return Some(Finding {
                    kind: "audited_file_change",
                    actor: format!("euid={euid} {exe}"),
                    subject: target.path.clone(),
                    summary: format!("{exe} (pid {pid}, euid {euid}) wrote {}", target.path),
                    basis: json!({
                        "source": super::source("linux_audit", file, Some(*offset as u64)),
                        "event": id,
                        "operation": "wrote",
                        "path": target.path,
                        "device": target.device,
                        "inode": target.inode,
                        "pid_at_event": pid,
                        "executable": exe,
                        "syscall": syscall,
                        "write_offset": "0",
                        "return_value": sys.get("exit"),
                        "euid": euid,
                        "uid": sys.get("uid"),
                        "login_uid": sys.get("auid"),
                        "session": sys.get("ses"),
                        "fsuid": sys.get("fsuid")
                    }),
                });
            }
            None
        })();
        if let Some(f) = fd_finding.or_else(|| linux_finding(id, e, file)) {
            out.push(f);
        }
    }
    records
}

#[cfg(test)]
mod pod_list_tests {
    use super::*;
    #[test]
    fn numeric_account_ids_survive_unquoted_shadow_utils_operation_text() {
        let sample = r#"op=adding user id=1832 exe="/usr/sbin/useradd" terminal=? res=success"#;
        let f = super::account_fields("ADD_USER", sample).unwrap();
        assert_eq!(f.get("id"), Some(&"1832"));
        assert!(!f.contains_key("acct"));
        assert!(super::account_fields("ADD_USER", &format!("{sample} id=9")).is_none());
    }
    #[test]
    fn pod_creation_requires_a_completed_non_dry_run_with_one_object_identity() {
        let uid = "947b47d5-0394-4baf-86c1-702b37f12a6d";
        let event = json!({"apiVersion":"audit.k8s.io/v1","kind":"Event","stage":"ResponseComplete","auditID":"63c1cf40-25d2-490b-9b27-dc27ac9287e8",
            "stageTimestamp":"2026-01-01T00:00:00Z","verb":"create","requestURI":"/api/v1/namespaces/field/pods",
            "objectRef":{"resource":"pods","apiVersion":"v1","namespace":"field","name":"grain","uid":uid},
            "responseObject":{"kind":"Pod","metadata":{"name":"grain","namespace":"field","uid":uid}},
            "responseStatus":{"code":201},"user":{"username":"operator"}});
        assert_eq!(api_change(&event).unwrap().basis["object_uid"], uid);
        for (path, value) in [
            (
                "/requestURI",
                json!("/api/v1/namespaces/field/pods?dryRun=All"),
            ),
            (
                "/requestURI",
                json!("/api/v1/namespaces/field/pods?%64ryRun=All"),
            ),
            ("/responseStatus/code", json!(202)),
            ("/responseStatus/code", json!(403)),
            ("/stage", json!("RequestReceived")),
            ("/responseObject/metadata/uid", Value::Null),
            ("/objectRef/uid", json!("different")),
            ("/responseObject/metadata/namespace", json!("other")),
            ("/responseObject/metadata/name", json!("other")),
            ("/verb", json!("get")),
        ] {
            let mut alt = event.clone();
            *alt.pointer_mut(path).unwrap() = value;
            assert!(api_change(&alt).is_none(), "{path}");
        }
    }

    #[test]
    fn require_successful_bound_pod_list() {
        let id = "a433d5f6-d187-4544-a64e-569f54c8f553";
        let event = json!({"apiVersion":"audit.k8s.io/v1","kind":"Event","stage":"ResponseComplete","auditID":id,
          "stageTimestamp":"2026-01-01T00:00:00Z","verb":"list","requestURI":"/api/v1/namespaces/app/pods?limit=5",
          "objectRef":{"resource":"pods","namespace":"app"},"responseStatus":{"code":200},
          "user":{"username":"system:serviceaccount:infra:reader","extra":{"authentication.kubernetes.io/pod-uid":[id]}}});
        assert!(pod_list(&event).is_some());
        for (field, value) in [
            ("/responseStatus/code", json!(403)),
            ("/verb", json!("watch")),
            ("/stage", json!("RequestReceived")),
            ("/user/username", json!("admin")),
            (
                "/user/extra/authentication.kubernetes.io~1pod-uid",
                json!([id, id]),
            ),
            ("/objectRef/resource", json!("secrets")),
            ("/requestURI", json!("/api/v1/namespaces/other/pods")),
        ] {
            let mut bad = event.clone();
            *bad.pointer_mut(field).unwrap() = value;
            assert!(pod_list(&bad).is_none(), "{field}");
        }
        let mut impersonated = event;
        impersonated["impersonatedUser"] = json!({"username":"other"});
        assert!(pod_list(&impersonated).is_none());
    }
}
