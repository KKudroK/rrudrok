//! Match a value in an identified, open file to an independently recovered process copy.
use super::{CapturedFile, Finding};
use anyhow::Result;
use rrudrok_kernel::KernelAnalysisReport;
use rusqlite::Transaction;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn collect(
    tx: &Transaction<'_>,
    report: &KernelAnalysisReport,
    node: &str,
    out: &mut Vec<Finding>,
) -> Result<()> {
    let mut stmt=tx.prepare("SELECT DISTINCT p.process_key,p.host_pid,IFNULL(p.pod_uid,''),IFNULL(p.container_id,''),p.core_input_id,s.address_or_path,
        s.secret_id,l.raw_value,l.key_or_label
        FROM secret_sightings s JOIN secret_lineage l USING(secret_id)
        JOIN processes p ON p.node_name=s.node_name AND p.host_pid=s.host_pid
         AND ((IFNULL(p.pod_uid,'')<>'' AND p.pod_uid=s.pod_uid)
              OR (IFNULL(p.pod_uid,'')='' AND p.target_id LIKE 'container:%' AND IFNULL(p.container_id,'')<>'' AND IFNULL(s.pod_uid,'')=''))
        WHERE p.node_name=?1 AND p.match_status='matched' AND p.core_input_id='core:'||p.target_id
          AND p.starttime_ticks>0 AND s.location_kind IN ('core_rw_kv','go_runtime_object')
          AND s.address_or_path IS NOT NULL AND length(l.raw_value)>=8 AND length(l.key_or_label)>0")?;
    let mut values =
        BTreeMap::<String, Vec<(String, String, String, String, String, String, String)>>::new();
    let rows = stmt.query_map([node], |r| {
        Ok((
            r.get::<_, String>(0)?,
            (
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ),
        ))
    })?;
    for row in rows {
        let (key, v) = row?;
        values.entry(key).or_default().push(v);
    }
    if values.is_empty() {
        return Ok(());
    }
    let mut files = BTreeMap::new();
    for f in &report.dcache_files {
        if !f.extents.is_empty() && f.size_bytes > 0 && f.size_bytes <= 1024 * 1024 {
            files
                .entry((&f.inode_address, &f.inode_number))
                .or_insert(f);
        }
    }
    let mut seen = BTreeSet::new();
    for fd in &report.fds {
        let Some(found) = values.get(&fd.process_key) else {
            continue;
        };
        let (Some(ino), Some(num)) = (&fd.inode_address, &fd.inode_number) else {
            continue;
        };
        let Some(file) = files.get(&(ino, num)) else {
            continue;
        };
        if fd.kind != "file"
            || !fd.path.starts_with('/')
            || fd.path.contains("/secrets/kubernetes.io/serviceaccount/")
            || fd.path.contains("/kube-api-access-")
            || !seen.insert((&fd.process_key, fd.fd, ino))
        {
            continue;
        }
        let Some(bytes) = CapturedFile::read(report, file) else {
            continue;
        };
        for (uid, cid, core, addr, secret, value, key) in found {
            if !addr.starts_with("0x") {
                continue;
            }
            let needle = value.as_bytes();
            let hit = bytes.runs.iter().find_map(|(off, buf)| {
                buf.windows(needle.len()).enumerate().find_map(|(i, w)| {
                    if w != needle {
                        return None;
                    }
                    let prefix = &buf[..i];
                    let begin = prefix
                        .iter()
                        .rposition(|b| b == &b'\n')
                        .map_or(0, |n| n + 1);
                    let line = std::str::from_utf8(&prefix[begin..]).ok()?.trim();
                    let label = line
                        .trim_end_matches([' ', '\t', '"', '\'', '=', ':'])
                        .trim_matches(['"', '\'']);
                    label.eq_ignore_ascii_case(key).then_some(off + i)
                })
            });
            let Some(off) = hit else { continue };
            out.push(Finding{kind:"open_credential_file",actor:fd.process_key.clone(),subject:fd.path.clone(),summary:"Credential value matched between an open file and the process Core.".into(),
                basis:json!({"source":super::source("kernel_file_cache",file,Some(off as u64)),"pod_uid":(!uid.is_empty()).then_some(uid.as_str()),"container_id":(!cid.is_empty()).then_some(cid.as_str()),"process_key":fd.process_key,"pid":fd.host_pid,"core":core,
                "core_address":addr,"credential_id":secret,"key":key,"length":needle.len(),"fd":fd.fd,"inode":ino,"path":fd.path})});
        }
    }
    Ok(())
}
