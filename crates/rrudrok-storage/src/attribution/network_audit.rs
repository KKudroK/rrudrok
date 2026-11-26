//! Retain successful and refused connect events from a verified auditd file.
use super::{audit::fields, CapturedFile, Finding};
use rrudrok_kernel::dcache::DcacheFileRecord;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};

fn socket(raw: &str) -> Option<SocketAddr> {
    let b = hex::decode(raw).ok()?;
    let family = u16::from_le_bytes(b.get(..2)?.try_into().ok()?);
    let port = u16::from_be_bytes(b.get(2..4)?.try_into().ok()?);
    let ip = match family {
        2 => IpAddr::V4(<[u8; 4]>::try_from(b.get(4..8)?).ok()?.into()),
        10 => IpAddr::V6(<[u8; 16]>::try_from(b.get(8..24)?).ok()?.into()),
        _ => return None,
    };
    (port != 0 && !ip.is_unspecified()).then(|| SocketAddr::new(ip, port))
}
#[derive(Default)]
struct Event<'a> {
    sys: Option<(usize, BTreeMap<&'a str, &'a str>)>,
    dst: Option<(usize, SocketAddr)>,
    ambiguous: bool,
}
pub(super) fn collect(
    data: &CapturedFile,
    file: &DcacheFileRecord,
    node: &str,
    out: &mut Vec<Finding>,
) {
    let mut events = BTreeMap::<&str, Event>::new();
    for (off, line) in data.lines() {
        let Some(f) = std::str::from_utf8(line).ok().and_then(fields) else {
            continue;
        };
        if f.get("node").is_some_and(|n| *n != node) {
            continue;
        }
        let Some(id) = f
            .get("msg")
            .and_then(|s| s.strip_prefix("audit(")?.strip_suffix("):"))
        else {
            continue;
        };
        let Some((stamp, seq)) = id.split_once(':') else {
            continue;
        };
        if seq.parse::<u64>().is_err()
            || !stamp.split_once('.').is_some_and(|(s, ms)| {
                s.parse::<u64>().is_ok() && ms.len() == 3 && ms.bytes().all(|b| b.is_ascii_digit())
            })
        {
            continue;
        }
        match f.get("type").copied() {
            Some("CONFIG_CHANGE")
                if f.get("res") == Some(&"1")
                    && (matches!(f.get("op"), Some(&"remove_rule"))
                        || (f.get("audit_enabled") == Some(&"0")
                            && matches!(f.get("old"), Some(&"1" | &"2"))))
                    && f.get("auid")
                        .is_some_and(|v| v.parse::<u32>().is_ok_and(|n| n != u32::MAX)) =>
            {
                let session = f
                    .get("ses")
                    .filter(|v| v.parse::<u32>().is_ok_and(|n| n != u32::MAX))
                    .copied();
                out.push(Finding{kind:"audit_policy_reduced",actor:f["auid"].into(),subject:"Linux audit policy".into(),summary:"The Linux audit policy was reduced.".into(),basis:json!({"source":super::source("linux_audit",file,Some(off as u64)),"event":id,"login_uid":f["auid"],"session":session,"operation":f.get("op"),"enabled":f.get("audit_enabled"),"old":f.get("old"),"result":1})});
            }
            Some("SYSCALL")
                if f.get("arch") == Some(&"c000003e") && f.get("syscall") == Some(&"42") =>
            {
                let e = events.entry(id).or_default();
                e.ambiguous |= e.sys.replace((off, f)).is_some();
            }
            Some("SOCKADDR") => {
                if let Some(dst) = f.get("saddr").and_then(|s| socket(s)) {
                    let e = events.entry(id).or_default();
                    e.ambiguous |= e.dst.replace((off, dst)).is_some();
                }
            }
            _ => {}
        }
    }
    let mut groups = BTreeMap::new();
    for (id, e) in events {
        if e.ambiguous {
            continue;
        }
        let (Some((off, f)), Some((addr_off, dst))) = (e.sys, e.dst) else {
            continue;
        };
        let connected = match (f.get("exit"), f.get("success")) {
            (Some(&"0"), Some(&"yes")) => true,
            (Some(&"-111"), Some(&"no")) => false,
            _ => continue,
        };
        let (Some(pid), Some(ppid), Some(exe), Some(uid), Some(ses)) = (
            f.get("pid"),
            f.get("ppid"),
            f.get("exe"),
            f.get("euid"),
            f.get("ses"),
        ) else {
            continue;
        };
        if pid.parse::<u32>().ok().is_none_or(|n| n == 0)
            || ppid.parse::<u32>().is_err()
            || uid.parse::<u32>().is_err()
        {
            continue;
        }
        let Some(exe) = super::audit::audit_string(exe).filter(|s| s.starts_with('/')) else {
            continue;
        };
        let Some(seconds) = id.split_once('.').and_then(|(s, _)| s.parse::<u64>().ok()) else {
            continue;
        };
        let auid = f
            .get("auid")
            .filter(|v| v.parse::<u32>().is_ok_and(|n| n != u32::MAX))
            .copied();
        groups
            .entry((*pid, *ppid, exe, *uid, *ses, auid))
            .or_insert_with(Vec::new)
            .push((seconds, id, off, addr_off, dst, connected));
    }
    for ((pid, ppid, exe, uid, session, auid), mut rows) in groups {
        rows.sort();
        for (i, first) in rows.iter().enumerate() {
            let tail = &rows[i..];
            let end = tail.partition_point(|r| r.0 <= first.0.saturating_add(60));
            let within = &tail[..end];
            if within.iter().map(|r| r.4).collect::<BTreeSet<_>>().len() < 3
                || !within.iter().any(|r| r.5)
                || !within.iter().any(|r| !r.5)
            {
                continue;
            }
            out.push(Finding{kind:"audited_service_probe",actor:exe.clone(),subject:pid.into(),summary:"Connected and refused probes reached distinct service endpoints.".into(),
                basis:json!({"source":super::source("linux_audit",file,Some(first.2 as u64)),"pid_at_event":pid,"ppid_at_event":ppid,"executable":exe,"euid":uid,"login_uid":auid,"session":session,"audit_session":session,
                "events":within.iter().map(|r|json!({"event":r.1,"syscall_offset":r.2,"sockaddr_offset":r.3,"destination":r.4.to_string(),"connected":r.5})).collect::<Vec<_>>()})});
            break;
        }
    }
}
