use super::{audit::fields, CapturedFile, Finding};
use crate::image_identity::manifest_digest;
use rrudrok_kernel::{dcache::DcacheFileRecord, KernelAnalysisReport};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
fn reference(command: &str) -> Option<&str> {
    let mut words = command.split_ascii_whitespace();
    if !matches!(words.next()?, "podman" | "/usr/bin/podman" | "/bin/podman")
        || words.next()? != "run"
    {
        return None;
    }
    let mut image = None;
    for word in words {
        if image.is_none()
            && matches!(
                word,
                "--rm" | "-i" | "-t" | "-it" | "-ti" | "--interactive" | "--tty"
            )
        {
            continue;
        }
        if image.is_some() {
            return None;
        }
        let (repo, digest) = word.rsplit_once('@')?;
        if repo.is_empty()
            || !repo
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.:-_".contains(&b))
        {
            return None;
        }
        manifest_digest(digest)?;
        image = Some(word)
    }
    image
}
pub(crate) fn terminal_reference(command: &str) -> Option<&str> {
    reference(command)
}
pub(super) fn terminal(
    data: &CapturedFile,
    file: &DcacheFileRecord,
    node: &str,
    out: &mut Vec<Finding>,
) {
    for (off, line) in data.lines() {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        // Linux labels keyboard input with a literal "tty" token; injected TIOCSTI events have a different label.
        let Some((head, tail)) = line.split_once("): tty pid=") else {
            continue;
        };
        let record = format!("{head}): pid={tail}");
        let Some(f) = fields(&record) else { continue };
        if f.get("type") != Some(&"TTY")
            || f.get("node").is_some_and(|v| *v != node)
            || f.contains_key("ioctl")
        {
            continue;
        }
        let Some(raw) = f
            .get("data")
            .filter(|s| s.len() <= 8192)
            .and_then(|s| hex::decode(s).ok())
            .and_then(|s| String::from_utf8(s).ok())
        else {
            continue;
        };
        let Some(cmd) = raw
            .strip_suffix(['\r', '\n'])
            .filter(|s| !s.contains(char::is_control))
        else {
            continue;
        };
        let Some(img) = reference(cmd) else { continue };
        let number = |k: &str| f.get(k)?.parse::<u32>().ok().filter(|n| *n != u32::MAX);
        let (Some(uid), Some(ses), Some(major), Some(minor)) = (
            number("auid"),
            number("ses"),
            number("major"),
            number("minor"),
        ) else {
            continue;
        };
        if major == 0 {
            continue;
        }
        let Some(time) = f
            .get("msg")
            .and_then(|s| {
                s.strip_prefix("audit(")?
                    .strip_suffix("):")?
                    .split_once(':')?
                    .0
                    .split_once('.')
            })
            .and_then(|(sec, ms)| {
                if ms.len() != 3 {
                    return None;
                }
                sec.parse::<u64>()
                    .ok()?
                    .checked_mul(1_000_000)?
                    .checked_add(ms.parse::<u64>().ok()? * 1000)
            })
        else {
            continue;
        };
        out.push(Finding{kind:"terminal_image_request",actor:uid.to_string(),subject:img.into(),summary:"The audit service recorded a digest-pinned image command entered at a terminal.".into(),basis:json!({"source":super::source("linux_audit",file,Some(off as u64)),"login_uid":uid,"session":ses,"terminal":[major,minor],"image":img,"time_us":time})});
    }
}
pub(super) fn link_terminal(records: &mut Vec<Finding>) {
    let mut links = Vec::new();
    for started in records.iter().filter(|r| r.kind == "journal_image_start") {
        let b = &started.basis;
        let mut matches = records.iter().filter(|r| {
            let a = &r.basis;
            r.kind == "terminal_image_request"
                && r.subject == started.subject
                && a["login_uid"] == b["login_uid"]
                && a["session"] == b["session"]
                && b["time_us"]
                    .as_u64()
                    .zip(a["time_us"].as_u64())
                    .is_some_and(|(end, start)| {
                        end.checked_sub(start).is_some_and(|n| n <= 60_000_000)
                    })
        });
        let Some(a) = matches.next() else { continue };
        if matches.next().is_some() {
            continue;
        }
        let mut basis = b.clone();
        basis["terminal_source"] = a.basis["source"].clone();
        basis["terminal"] = a.basis["terminal"].clone();
        links.push(Finding{kind:"terminal_image_start",actor:started.actor.clone(),subject:started.subject.clone(),summary:"A terminal command and container start identified the same pinned image and login session.".into(),basis});
    }
    records.retain(|r| !matches!(r.kind, "terminal_image_request" | "journal_image_start"));
    records.extend(links)
}
fn registry_put(v: &Value) -> Option<(&str, &str, &str)> {
    if v["msg"] != "response completed"
        || v["http.request.method"] != "PUT"
        || v["http.response.status"] != 201
    {
        return None;
    }
    let id = v["http.request.id"].as_str()?;
    if !super::audit_uuid(id) {
        return None;
    }
    let host = v["http.request.host"].as_str()?.split(':').next()?;
    let labels = host.split('.').collect::<Vec<_>>();
    if labels.len() < 3
        || labels[2] != "svc"
        || !labels
            .iter()
            .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        return None;
    }
    let (repo, digest) = v["http.request.uri"]
        .as_str()?
        .strip_prefix("/v2/")?
        .split_once("/manifests/")?;
    if repo.split('/').any(|p| {
        p.is_empty()
            || p == "."
            || p == ".."
            || !p
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
    }) {
        return None;
    }
    Some((repo, manifest_digest(digest)?, id))
}
pub(super) fn registry(report: &KernelAnalysisReport, out: &mut Vec<Finding>) {
    let servers = report.processes.iter().filter(|p| {
        p.pod_uid.is_some()
            && p.exe_path
                .as_deref()
                .is_some_and(|s| s.ends_with("/registry"))
    });
    let Some(flags) = report.kernel.isf.field_offset("file", "f_flags") else {
        return;
    };
    let files: BTreeMap<_, _> = report
        .dcache_files
        .iter()
        .filter(|f| f.unlinked == 0 && !f.extents.is_empty())
        .map(|f| (&f.inode_address, f))
        .collect();
    for p in servers {
        for fd in report
            .fds
            .iter()
            .filter(|fd| fd.process_key == p.process_key && fd.kind == "file")
        {
            let Some(log) = fd.inode_address.as_ref().and_then(|ino| files.get(ino)) else {
                continue;
            };
            if !u64::from_str_radix(fd.file_address.trim_start_matches("0x"), 16)
                .ok()
                .and_then(|a| a.checked_add(flags))
                .and_then(|a| report.kernel.layer.read_u32(a).ok())
                .is_some_and(|v| matches!(v & 3, 1 | 2))
            {
                continue;
            }
            if log.size_bytes <= 0 || log.size_bytes > 64 * 1024 * 1024 {
                continue;
            }
            let Some(data) = CapturedFile::read(report, log) else {
                continue;
            };
            for (off, line) in data.lines() {
                let Ok(event) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                let Some((repo, digest, id)) = registry_put(&event) else {
                    continue;
                };
                let hash = &digest[7..];
                let suffix = format!(
                    "/docker/registry/v2/blobs/sha256/{}/{hash}/data",
                    &hash[..2]
                );
                for blob in files.values().filter(|f| {
                    f.path.ends_with(&suffix) && (1..=4 * 1024 * 1024).contains(&f.size_bytes)
                }) {
                    let Some(content) = CapturedFile::read(report, blob) else {
                        continue;
                    };
                    let Some(raw) = content.get(0, content.size) else {
                        continue;
                    };
                    if hex::encode(Sha256::digest(raw)) != hash {
                        continue;
                    }
                    let Ok(m) = serde_json::from_slice::<Value>(raw) else {
                        continue;
                    };
                    if m["schemaVersion"] != 2
                        || !m
                            .pointer("/config/digest")
                            .and_then(Value::as_str)
                            .is_some_and(|v| manifest_digest(v).is_some())
                        || !m["layers"].is_array()
                    {
                        continue;
                    }
                    let Some(root) = blob.path.strip_suffix(&suffix) else {
                        continue;
                    };
                    let link_path=format!("{root}/docker/registry/v2/repositories/{repo}/_manifests/revisions/sha256/{hash}/link");
                    let Some(link) = files
                        .values()
                        .find(|f| f.path == link_path && f.size_bytes == digest.len() as i64)
                    else {
                        continue;
                    };
                    if !CapturedFile::read(report, link)
                        .is_some_and(|f| f.get(0, f.size) == Some(digest.as_bytes()))
                    {
                        continue;
                    }
                    out.push(Finding{kind:"registry_manifest_put",actor:p.process_key.clone(),subject:repo.into(),summary:"A cluster registry accepted a manifest whose retained bytes match its digest.".into(),basis:json!({"source":super::source("registry_access",log,Some(off as u64)),"blob":super::source("registry_blob",blob,Some(0)),"repository_link":super::source("registry_revision",link,Some(0)),"boot_id":report.boot_id,"registry_pod":p.pod_uid,"process_key":p.process_key,"request_id":id,"digest":digest,"repository":repo,"host":event["http.request.host"],"status":201})});
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_operations_require_digest_and_internal_registry() {
        let d = format!("sha256:{}", "a1".repeat(32));
        let image = format!("example.invalid/r@{d}");
        assert_eq!(
            reference(&format!("podman run -it {image}")),
            Some(image.as_str())
        );
        for s in [
            "podman pull test:latest",
            "podman run example.invalid/account:tag",
            "sh -c example",
        ] {
            assert!(reference(s).is_none());
        }
        let v = json!({"msg":"response completed","http.request.method":"PUT","http.response.status":201,"http.request.id":"15285199-2a22-4333-9001-86ff598fcbd9","http.request.host":"registry.images.svc:5000","http.request.uri":format!("/v2/team/test/manifests/{d}")});
        assert_eq!(registry_put(&v).unwrap().1, d);
        for (k, val) in [
            ("http.request.host", json!("registry.example.org")),
            ("http.response.status", json!(403)),
            ("http.request.method", json!("GET")),
        ] {
            let mut bad = v.clone();
            bad[k] = val;
            assert!(registry_put(&bad).is_none());
        }
    }
}
