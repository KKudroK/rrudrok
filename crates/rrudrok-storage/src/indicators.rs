use anyhow::Result;
use rusqlite::{params, Connection};
use std::net::{IpAddr, SocketAddr};

fn host_indicator(value: &str) -> Option<(&'static str, String)> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(("ip", ip.to_string()));
    }
    if let Ok(socket) = value.parse::<SocketAddr>() {
        return Some(("ip", socket.ip().to_string()));
    }
    if let Some(ip) = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .and_then(|v| v.parse::<std::net::Ipv6Addr>().ok())
    {
        return Some(("ip", ip.to_string()));
    }
    let host = match value.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => value,
    }
    .trim_end_matches('.');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(("ip", ip.to_string()));
    }
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    (host.len() <= 253
        && host.contains('.')
        && host.split('.').all(label_ok)
        && host.bytes().any(|b| b.is_ascii_alphabetic()))
    .then(|| ("domain", host.to_ascii_lowercase()))
}
pub(crate) fn materialize(db: &Connection) -> Result<()> {
    db.execute_batch("UPDATE kernel_sockets SET capture_node_id=(SELECT node_id FROM capture_nodes n
        WHERE coalesce(n.sub_output_dir,'')='' OR instr(kernel_sockets.detail_file,n.sub_output_dir||'/')=1);
        INSERT INTO indicator_evidence(indicator_kind,indicator_value,drift_id)
        SELECT 'sha256',lower(sha256),drift_id FROM container_drift_files
        WHERE length(sha256)=64 AND lower(sha256) NOT GLOB '*[^0-9a-f]*' AND recovered_bytes>0;")?;
    let mut ip_insert=db.prepare("INSERT INTO indicator_evidence(indicator_kind,indicator_value,socket_id) VALUES ('ip',?,?)")?;
    let mut sockets =
        db.prepare("SELECT id,dst_ip FROM kernel_sockets WHERE dst_ip IS NOT NULL")?;
    let mut rows = sockets.query([])?;
    while let Some(r) = rows.next()? {
        if let Ok(ip) = r.get_ref(1)?.as_str()?.parse::<IpAddr>() {
            if !ip.is_unspecified() {
                ip_insert.execute(params![ip.to_string(), r.get::<_, i64>(0)?])?;
            }
        }
    }
    let mut put = db.prepare(
        "INSERT INTO indicator_evidence(indicator_kind,indicator_value,session_id) VALUES(?,?,?)",
    )?;
    let mut sessions=db.prepare("SELECT session_id,host_header,path_or_uri FROM session_buffers WHERE host_header IS NOT NULL OR path_or_uri IS NOT NULL")?;
    let mut rows = sessions.query([])?;
    while let Some(r) = rows.next()? {
        let id = r.get_ref(0)?.as_str()?;
        if let Some((kind, value)) = r
            .get::<_, Option<String>>(1)?
            .as_deref()
            .and_then(host_indicator)
        {
            put.execute(params![kind, value, id])?;
        }
        if let Some(url) = r.get::<_, Option<String>>(2)? {
            if let Some(tail) = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"))
            {
                let authority = tail.split(['/', '?', '#']).next().unwrap_or("");
                if host_indicator(authority).is_some()
                    && !url.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    put.execute(params!["url", url, id])?;
                }
            }
        }
    }
    Ok(())
}

/// One locally observed value and the exact socket, session or file that supplied it.
#[derive(Debug, serde::Serialize)]
pub struct IndicatorCandidate {
    pub indicator_evidence_id: i64,
    pub indicator_kind: String,
    pub indicator_value: String,
    pub node_name: Option<String>,
    pub pod_uid: Option<String>,
    pub host_pid: Option<i64>,
    pub socket_id: Option<i64>,
    pub session_id: Option<String>,
    pub drift_id: Option<String>,
    pub file_path: Option<String>,
    pub recovered_bytes: Option<i64>,
    pub size_bytes: Option<i64>,
    pub hash_coverage: Option<String>,
}
impl crate::AnalysisReader {
    /// Page through local evidence, optionally selecting ip, domain, url or sha256.
    pub fn indicator_candidates(
        &self,
        kind: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<IndicatorCandidate>> {
        anyhow::ensure!(
            self.caps.has_table("indicator_candidates"),
            "This result predates stored indicator candidates"
        );
        let mut stmt=self.conn.prepare("SELECT indicator_evidence_id,indicator_kind,indicator_value,node_name,pod_uid,host_pid,
            socket_id,session_id,drift_id,file_path,recovered_bytes,size_bytes,hash_coverage FROM indicator_candidates
            WHERE ?1 IS NULL OR indicator_kind=?1 ORDER BY indicator_evidence_id LIMIT ?2 OFFSET ?3")?;
        let rows = stmt.query_map(
            params![
                kind,
                i64::try_from(limit).unwrap_or(i64::MAX),
                i64::try_from(offset).unwrap_or(i64::MAX)
            ],
            |r| {
                Ok(IndicatorCandidate {
                    indicator_evidence_id: r.get(0)?,
                    indicator_kind: r.get(1)?,
                    indicator_value: r.get(2)?,
                    node_name: r.get(3)?,
                    pod_uid: r.get(4)?,
                    host_pid: r.get(5)?,
                    socket_id: r.get(6)?,
                    session_id: r.get(7)?,
                    drift_id: r.get(8)?,
                    file_path: r.get(9)?,
                    recovered_bytes: r.get(10)?,
                    size_bytes: r.get(11)?,
                    hash_coverage: r.get(12)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
