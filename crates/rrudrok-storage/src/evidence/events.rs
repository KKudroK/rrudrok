use super::{coverage, fact};
use crate::captured_file::CapturedFile;
use crate::writer::{BinPackWriter, WriteParams};
use anyhow::{ensure, Context, Result};
use rrudrok_kernel::{dcache::DcacheFileRecord, KernelAnalysisReport};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Producer {
    Linux,
    Kubernetes,
}

fn audit_writers(
    report: &KernelAnalysisReport,
) -> (BTreeSet<Producer>, BTreeMap<&str, BTreeSet<Producer>>) {
    let mut writers = BTreeMap::new();
    for p in &report.processes {
        let Some(exe) = p.exe_path.as_deref() else {
            continue;
        };
        if p.container_id.is_some() || p.pod_uid.is_some() {
            continue;
        }
        let service = p
            .cgroup_path
            .as_deref()
            .and_then(|path| path.rsplit('/').next())
            .filter(|s| !s.is_empty());
        let producer = match (service, exe.rsplit('/').next()) {
            (Some("auditd.service"), Some("auditd"))
                if matches!(exe, "/usr/sbin/auditd" | "/sbin/auditd") =>
            {
                Producer::Linux
            }
            (_, Some("auditd"))
                if matches!(exe, "/usr/sbin/auditd" | "/sbin/auditd")
                    && p.ppid == 1
                    && p.comm == "auditd" =>
            {
                Producer::Linux
            }
            (Some("k3s.service"), Some("k3s")) if p.comm == "k3s-server" => Producer::Kubernetes,
            (Some("kube-apiserver.service"), Some("kube-apiserver")) => Producer::Kubernetes,
            _ => continue,
        };
        writers.insert(p.process_key.as_str(), producer);
    }
    let mut files: BTreeMap<&str, BTreeSet<Producer>> = BTreeMap::new();
    let observed = writers.values().copied().collect();
    let Some(flags) = report.kernel.isf.field_offset("file", "f_flags") else {
        return (observed, files);
    };
    for fd in &report.fds {
        let Some(producer) = writers.get(fd.process_key.as_str()) else {
            continue;
        };
        if fd.kind != "file" {
            continue;
        }
        let Some(file) = u64::from_str_radix(fd.file_address.trim_start_matches("0x"), 16)
            .ok()
            .and_then(|p| p.checked_add(flags))
        else {
            continue;
        };
        if !report
            .kernel
            .layer
            .read_u32(file)
            .is_ok_and(|f| matches!(f & 3, 1 | 2))
        {
            continue;
        }
        if let Some(inode) = fd.inode_address.as_deref() {
            files.entry(inode).or_default().insert(*producer);
        }
    }
    (observed, files)
}

// A known binary header can exclude a database. Missing bytes cannot exclude a log.
fn known_binary(report: &KernelAnalysisReport, file: &DcacheFileRecord) -> bool {
    file.extents
        .iter()
        .find(|e| e.file_offset == 0)
        .and_then(|e| {
            report
                .kernel
                .case
                .read_physical(e.phys_addr, e.length.min(16) as usize)
                .ok()
        })
        .is_some_and(|bytes| {
            bytes.starts_with(b"SQLite format 3\0") || bytes.starts_with(b"\x7fELF")
        })
}

impl Producer {
    fn family(self) -> &'static str {
        match self {
            Self::Linux => "linux_audit",
            Self::Kubernetes => "kubernetes_audit",
        }
    }
}

const AUDIT_PACK: &str = "blobs/audit_runs.bin";

pub(super) fn collect(db: &Connection, p: &WriteParams<'_>) -> Result<()> {
    let report = p.kernel_report;
    let (observed, writers) = audit_writers(report);
    let mut pack = BinPackWriter::create(p.out_dir, AUDIT_PACK)?;
    let mut seen = BTreeSet::new();
    for producer in [Producer::Linux, Producer::Kubernetes] {
        let count = writers
            .values()
            .filter(|set| set.len() == 1 && set.contains(&producer))
            .count();
        let id = coverage(
            db,
            producer.family(),
            "writer",
            "verified host writers",
            if observed.contains(&producer) {
                "complete"
            } else {
                "unknown"
            },
        )?;
        db.execute(
            "UPDATE read_coverage SET recovered=?,count_unit='writable inodes' WHERE coverage_id=?",
            params![count, id],
        )?;
    }
    for file in &report.dcache_files {
        if file.unlinked != 0 || file.extents.is_empty() {
            continue;
        }
        let Some(set) = writers.get(file.inode_address.as_str()) else {
            continue;
        };
        if set.len() != 1 || seen.contains(&file.inode_address) || known_binary(report, file) {
            continue;
        }
        seen.insert(&file.inode_address);
        let producer = *set.first().expect("one writer");
        let cov = coverage(
            db,
            producer.family(),
            &file.file_id,
            "verified audit file",
            "read_error",
        )?;
        let Some(data) = CapturedFile::read(report, file) else {
            continue;
        };
        let got: usize = data.runs.iter().map(|(_, b)| b.len()).sum();
        db.execute("UPDATE read_coverage SET state=?,attempted=?,recovered=?,count_unit='bytes' WHERE coverage_id=?",
                   params![if got==data.size{"complete"}else{"partial"},data.size,got,cov])?;
        let file_fact:i64=db.query_row("SELECT fact_id FROM fact WHERE fact_set_id=1 AND capture_id=1 AND kind='file' AND natural_key=?",
                                       [&file.file_id],|r|r.get(0))?;
        if producer == Producer::Linux {
            for (offset, bytes) in data.runs {
                if bytes.is_empty() {
                    continue;
                }
                let digest = Sha256::digest(&bytes);
                let exists: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM stored_blob WHERE digest=?)",
                    [&digest[..]],
                    |r| r.get(0),
                )?;
                if !exists {
                    let (pos, n, _) = pack.append_bytes(&bytes)?;
                    db.execute(
                        "INSERT INTO stored_blob VALUES(?,?,?,?)",
                        params![&digest[..], AUDIT_PACK, pos, n],
                    )?;
                }
                db.execute(
                    "INSERT INTO fact_payload VALUES(?,'audit_run',?,'bytes','1',?)",
                    params![file_fact, offset, &digest[..]],
                )?;
            }
        } else {
            for (offset, line) in data.lines() {
                let Ok(v) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                if v["kind"] != "Event"
                    || v["apiVersion"] != "audit.k8s.io/v1"
                    || !v["auditID"].is_string()
                {
                    continue;
                }
                let key = format!("{}/{offset}", file.file_id);
                let mut spans = Vec::new();
                let end = (offset + line.len()) as u64;
                for extent in &file.extents {
                    let mut lo = extent.file_offset.max(offset as u64);
                    let hi = (extent.file_offset + extent.length).min(end);
                    while lo < hi {
                        let pa = extent.phys_addr + (lo - extent.file_offset);
                        let range = report
                            .kernel
                            .case
                            .find_range(pa)
                            .context("audit bytes outside LiME range")?;
                        let length = (hi - lo).min(range.end - pa);
                        let raw = range
                            .payload_offset
                            .context("audit bytes outside retained LiME")?
                            + pa
                            - range.start;
                        let span:i64=db.query_row("INSERT INTO source_span(capture_id,input_id,span_key,form,file_offset,byte_length,address_space,address_be)
                            SELECT 1,input_id,?,'bytes',?,?,'physical',? FROM source_input WHERE input_key='lime:primary' RETURNING span_id",
                            params![format!("audit/{key}/{lo}"),raw,length,&pa.to_be_bytes()[..]],|r|r.get(0))?;
                        spans.push((lo, span));
                        lo += length;
                    }
                }
                spans.sort_unstable();
                let first = spans.first().context("missing audit line extent")?.1;
                let id = fact(
                    db,
                    "api",
                    &key,
                    first,
                    cov,
                    "apiserver_audit",
                    Some(std::str::from_utf8(line)?),
                )?;
                let field = |path: &str| v.pointer(path).and_then(Value::as_str);
                let status = v
                    .pointer("/responseStatus/code")
                    .and_then(Value::as_i64)
                    .filter(|s| (100..600).contains(s));
                db.execute("INSERT INTO api_obs(fact_id,audit_id,stage,verb,request_uri,resource,subresource,api_group,namespace,object_name,object_uid,authenticated_user,effective_user,response_code)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",params![id,field("/auditID"),field("/stage"),field("/verb"),field("/requestURI"),field("/objectRef/resource"),
                     field("/objectRef/subresource"),field("/objectRef/apiGroup"),field("/objectRef/namespace"),field("/objectRef/name"),field("/objectRef/uid"),
                     field("/user/username"),field("/impersonatedUser/username"),status])?;
                db.execute(
                    "INSERT INTO record_position VALUES(?,?,?,?)",
                    params![id, file.file_id, offset, line.len()],
                )?;
                for (i, (_, sid)) in spans.into_iter().enumerate() {
                    db.execute(
                        "INSERT INTO fact_proof VALUES(?,1,?,'line_fragment',?)",
                        params![id, sid, i],
                    )?;
                }
                if status.is_none() {
                    db.execute("INSERT INTO field_gap VALUES(?,'response_code','unknown','response code absent or invalid')",[id])?;
                }
            }
        }
    }
    let (path, len, hash) = pack.finish()?;
    db.execute(
        "INSERT INTO artifacts(path,kind,sha256,size_bytes) VALUES(?,'audit_runs',?,?)",
        params![path, hash, len],
    )?;
    collect_messages(db, report, p.out_dir)
}

pub(crate) fn writer_counts(db: &Connection) -> Result<BTreeMap<Producer, (bool, usize)>> {
    let mut result = BTreeMap::new();
    for p in [Producer::Linux, Producer::Kubernetes] {
        let counts=db.query_row("SELECT state='complete',recovered FROM read_coverage WHERE fact_set_id=1 AND capture_id=1 AND family=? AND subject_key='writer' AND scope_key='verified host writers'",
                                [p.family()],|r|Ok((r.get(0)?,r.get(1)?)))?;
        result.insert(p, counts);
    }
    Ok(result)
}
pub(crate) fn file_producer(db: &Connection, file: &str) -> Result<Option<Producer>> {
    let kind=db.query_row("SELECT family FROM read_coverage WHERE fact_set_id=1 AND capture_id=1 AND subject_key=? AND scope_key='verified audit file' AND state IN ('complete','partial')",
                          [file],|r|r.get::<_,String>(0)).optional()?;
    Ok(kind.map(|s| {
        if s == "linux_audit" {
            Producer::Linux
        } else {
            Producer::Kubernetes
        }
    }))
}
pub(crate) fn linux_bytes(
    db: &Connection,
    root: &Path,
    file: &DcacheFileRecord,
) -> Result<CapturedFile> {
    let mut stmt=db.prepare("SELECT p.ordinal,b.pack_path,b.pack_offset,b.byte_length,b.digest FROM current_fact f JOIN fact_payload p USING(fact_id) JOIN stored_blob b USING(digest)
             WHERE f.kind='file' AND f.natural_key=? AND p.role='audit_run' ORDER BY p.ordinal")?;
    let mut rows = stmt.query([&file.file_id])?;
    let mut runs = Vec::new();
    while let Some(row) = rows.next()? {
        let rel: String = row.get(1)?;
        ensure!(
            matches!(rel.as_str(), AUDIT_PACK),
            "invalid audit pack path"
        );
        let mut input = File::open(root.join(rel))?;
        input.seek(SeekFrom::Start(row.get(2)?))?;
        let mut data = vec![0; row.get(3)?];
        input.read_exact(&mut data)?;
        let expected: Vec<u8> = row.get(4)?;
        ensure!(
            Sha256::digest(&data)[..] == expected,
            "audit pack digest mismatch"
        );
        runs.push((row.get(0)?, data));
    }
    Ok(CapturedFile {
        size: file.size_bytes.try_into()?,
        runs,
    })
}
pub(crate) fn api_records(db: &Connection, file: &str) -> Result<Vec<(usize, Value)>> {
    let mut stmt=db.prepare("SELECT p.byte_offset,f.detail_json FROM record_position p JOIN current_fact f USING(fact_id)
         WHERE p.stream_key=? AND f.kind='api' ORDER BY p.byte_offset")?;
    let mut rows = stmt.query([file])?;
    let mut records = Vec::new();
    while let Some(row) = rows.next()? {
        records.push((
            row.get(0)?,
            serde_json::from_str(row.get_ref(1)?.as_str()?)?,
        ));
    }
    Ok(records)
}

pub(crate) struct Message {
    pub socket: String,
    pub direction: String,
    pub skb: String,
    pub offset: usize,
    pub value: Value,
}
fn collect_messages(db: &Connection, report: &KernelAnalysisReport, out: &Path) -> Result<()> {
    const PACK: &str = "blobs/socket_messages.bin";
    let mut pack = BinPackWriter::create(out, PACK)?;
    let cov = coverage(
        db,
        "message",
        "node",
        "complete JSON lines in socket queue samples",
        "unknown",
    )?;
    for (i, pkt) in report.network.socket_payloads.iter().enumerate() {
        let Some(bytes) = pkt.payload_hex.as_ref().and_then(|v| hex::decode(v).ok()) else {
            continue;
        };
        if bytes.len() as i64 != pkt.bytes_len
            || !matches!(pkt.direction.as_str(), "write" | "receive")
        {
            continue;
        }
        let mut off = 0;
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            if line.last() == Some(&b'\n') {
                if let Ok(value) = serde_json::from_slice::<Value>(line) {
                    let key = format!("{i}/{off}");
                    let (offset, length, _) = pack.append_bytes(line)?;
                    let span: i64 = db.query_row(
                        "INSERT INTO source_span(capture_id,input_id,span_key,form,file_offset,byte_length)
                         SELECT 1,input_id,?,'bytes',?,? FROM source_input
                         WHERE input_key='pack:blobs/socket_messages.bin' RETURNING span_id",
                        params![format!("socket_queue/{key}"), offset, length], |r| r.get(0),
                    )?;
                    let id = fact(
                        db,
                        "message",
                        &key,
                        span,
                        cov,
                        "socket_queue_json",
                        Some(std::str::from_utf8(line)?),
                    )?;
                    db.execute("INSERT INTO message_obs(fact_id,channel_ref,protocol,direction,message_type,request_id,method,result_json,error_json)
                        VALUES(?,?,'json-line',?,'message',?,?,?,?)",params![id,pkt.sock_address,pkt.direction,value.get("id").map(Value::to_string),
                        value["method"].as_str(),value.get("result").map(Value::to_string),value.get("error").map(Value::to_string)])?;
                    db.execute(
                        "INSERT INTO record_position VALUES(?,?,?,?)",
                        params![id, pkt.skb_address, off, line.len()],
                    )?;
                }
            }
            off += line.len();
        }
    }
    let (path, length, digest) = pack.finish()?;
    db.execute(
        "INSERT INTO artifacts(path,kind,sha256,size_bytes) VALUES(?,'socket_messages',?,?)",
        params![path, digest, length],
    )?;
    Ok(())
}
pub(crate) fn messages(db: &Connection) -> Result<Vec<Message>> {
    let mut stmt = db.prepare(
        "SELECT m.channel_ref,m.direction,p.stream_key,p.byte_offset,f.detail_json
       FROM current_fact f JOIN message_obs m USING(fact_id) JOIN record_position p USING(fact_id)
       WHERE f.decoder='socket_queue_json' ORDER BY f.fact_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut result = Vec::new();
    while let Some(r) = rows.next()? {
        result.push(Message {
            socket: r.get(0)?,
            direction: r.get(1)?,
            skb: r.get(2)?,
            offset: r.get(3)?,
            value: serde_json::from_str(r.get_ref(4)?.as_str()?)?,
        });
    }
    Ok(result)
}
