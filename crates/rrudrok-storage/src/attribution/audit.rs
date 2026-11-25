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

fn uuid(s: &str) -> bool {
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

pub(super) fn kubernetes(
    data: &CapturedFile,
    file: &DcacheFileRecord,
    out: &mut Vec<Finding>,
) -> usize {
    let mut records = 0;
    let mut events = BTreeMap::new();
    for (off, line) in data.lines() {
        let Ok(raw) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if raw["apiVersion"] == "audit.k8s.io/v1"
            && raw["kind"] == "Event"
            && raw["auditID"].is_string()
        {
            records += 1;
        }
        let Some(mut event) = api_change(&raw).or_else(|| pod_list(&raw)) else {
            continue;
        };
        let key = event.basis["audit_id"].as_str().unwrap().to_owned();
        event.basis["source"] = super::source("apiserver_audit", file, Some(off as u64));
        events
            .entry(key)
            .and_modify(|v: &mut Option<Finding>| {
                if v.as_ref().is_some_and(|old| {
                    old.summary != event.summary
                        || old.basis["object"] != event.basis["object"]
                        || old.basis["bound_pod_uid"] != event.basis["bound_pod_uid"]
                        || old.basis["request_uri"] != event.basis["request_uri"]
                        || old.basis["object_uid"] != event.basis["object_uid"]
                        || old.basis["object_name"] != event.basis["object_name"]
                }) {
                    *v = None;
                }
            })
            .or_insert(Some(event));
    }
    out.extend(events.into_values().flatten());
    records
}

// Linux audit RAW/ENRICHED records. Quoted values are a single field, even if
// their contents resemble another key. Discard the optional human-readable suffix.
fn fields(line: &str) -> Option<BTreeMap<&str, &str>> {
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

fn audit_string(s: &str) -> Option<String> {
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
            || !relevant(&path)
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
            "euid":euid,"uid":sys.get("uid"),"login_uid":sys.get("auid"),"fsuid":sys.get("fsuid")}),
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
    for (off, line) in data.lines() {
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
    out.extend(
        events
            .into_iter()
            .filter_map(|(id, e)| linux_finding(id, e, file)),
    );
    records
}

#[cfg(test)]
mod pod_list_tests {
    use super::*;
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
