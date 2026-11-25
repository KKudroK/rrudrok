use super::{Observation, Packs, Task};
use crate::reader::DbCapabilities;
use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

pub(super) const IDS: &[&str] = &[
    "T1053",
    "T1059",
    "T1611",
    "T1036.005",
    "T1036",
    "T1068",
    "T1499",
    "T1078",
    "T1078.003",
];
pub(super) struct Processes {
    identities: BTreeMap<i64, (String, Value)>,
    isolation: BTreeMap<String, (String, Value)>,
    host: Option<Value>,
    init: Option<(String, String)>,
    accounts: BTreeMap<String, Vec<(String, Value)>>,
    drops: Vec<(String, i64, u64, String, String)>,
    credential_alerts: Vec<(i64, i64, u64, i64, String)>,
}
pub(super) fn load(
    conn: &Connection,
    caps: &DbCapabilities,
    dir: &Path,
    node: &str,
    boot: &str,
    run: &str,
) -> Result<Processes> {
    let mut p = Processes {
        identities: BTreeMap::new(),
        isolation: BTreeMap::new(),
        host: None,
        init: None,
        accounts: BTreeMap::new(),
        drops: Vec::new(),
        credential_alerts: Vec::new(),
    };
    if caps.has_table("cross_layer_chains") {
        let mut stmt=conn.prepare("SELECT chain_id,basis_json FROM cross_layer_chains WHERE src_node=?1 AND chain_kind='local_account_record'")?;
        let mut rs = stmt.query([node])?;
        while let Some(r) = rs.next()? {
            let b: Value = serde_json::from_str(r.get_ref(1)?.as_str()?)?;
            if let Some(key) = b["parent_key"].as_str().filter(|_| {
                b["boot_id"] == boot && b["core_address"].as_u64().is_some_and(|n| n > 0)
            }) {
                p.accounts
                    .entry(key.into())
                    .or_default()
                    .push((r.get(0)?, b));
            }
        }
    }
    let mut packs = Packs::new(dir)?;
    if caps.has_table("process_sections") && caps.has_table("record_refs") {
        let mut s=conn.prepare("SELECT p.host_pid,p.process_key,r.record_id,r.path,r.byte_offset,r.byte_length,p.pod_uid,p.starttime_ticks,p.container_id
            FROM processes p JOIN process_sections s ON s.process_key=p.process_key JOIN record_refs r ON s.record_id=r.record_id
            WHERE p.node_name=?1 AND s.engine='kernel' AND r.kind='identity' AND p.core_input_id='core:'||p.target_id AND p.match_status='matched'
            AND p.pod_uid<>'' AND p.container_id<>'' AND p.starttime_ticks>0 ORDER BY p.host_pid")?;
        let mut rows = s.query([node])?;
        while let Some(r) = rows.next()? {
            let v = packs.record(r.get_ref(3)?.as_str()?, r.get(4)?, r.get(5)?)?;
            let pid: i64 = r.get(0)?;
            let start: i64 = r.get(7)?;
            if v["process_key"] != r.get_ref(1)?.as_str()?
                || v["host_pid"] != pid
                || v["pod_uid"] != r.get_ref(6)?.as_str()?
                || v["starttime_ticks"] != start
                || v["container_id"] != r.get_ref(8)?.as_str()?
            {
                continue;
            }
            p.identities.insert(pid, (r.get(2)?, v));
        }
    }
    if caps.has_table("record_refs") && caps.has_table("process_sections") {
        let mut q=conn.prepare("SELECT r.record_id,r.path,r.byte_offset,r.byte_length FROM processes p JOIN process_sections s ON s.process_key=p.process_key JOIN record_refs r ON r.record_id=s.record_id WHERE p.node_name=?1 AND p.host_pid=1 AND coalesce(p.pod_uid,'')='' AND s.engine='kernel' AND r.kind='identity'")?;
        let mut rs = q.query([node])?;
        if let Some(r) = rs.next()? {
            let v = packs.record(r.get_ref(1)?.as_str()?, r.get(2)?, r.get(3)?)?;
            if v["host_pid"] == 1
                && v["comm"] == "systemd"
                && matches!(
                    v["exe_path"].as_str(),
                    Some("/usr/lib/systemd/systemd" | "/lib/systemd/systemd")
                )
            {
                p.init = Some((r.get(0)?, v["exe_path"].as_str().unwrap().into()));
            }
        }
    }
    if caps.has_table("printk_events") {
        let mut stmt=conn.prepare("SELECT id,seq,ts_nsec,message FROM printk_events WHERE facility=0 AND message LIKE '%DETECT: Task: euid corruption (%'")?;
        let mut rs = stmt.query([])?;
        while let Some(r) = rs.next()? {
            let msg: String = r.get(3)?;
            let Some((pid, old, comm)) = credential_alert(&msg) else {
                continue;
            };
            if let Some(ts) = r
                .get::<_, Option<String>>(2)?
                .and_then(|s| s.parse::<u64>().ok())
            {
                p.credential_alerts
                    .push((r.get(0)?, pid, ts, old, comm.into()));
            }
        }
    }
    if caps.has_table("printk_events")
        && caps.has_table("kernel_sockets")
        && caps.has_table("kernel_fds")
    {
        let mut msgs=conn.prepare("SELECT id,ts_nsec,message FROM printk_events WHERE facility=0 AND message LIKE '%Possible SYN flooding on port %. Dropping request.%'")?;
        let mut rs = msgs.query([])?;
        while let Some(r) = rs.next()? {
            let msg: String = r.get(2)?;
            let Some(ep) = dropped_listener(&msg) else {
                continue;
            };
            let Some(ts) = r.get::<_, Option<String>>(1)?.and_then(|s| s.parse().ok()) else {
                continue;
            };
            let mut stmt=conn.prepare("SELECT s.sock_address,f.process_key FROM kernel_sockets s LEFT JOIN kernel_fds f ON f.sk_address=s.sock_address
                WHERE upper(s.protocol)='TCP' AND s.state='LISTEN' AND s.src_ip=?1 AND s.src_port=?2 ORDER BY s.sock_address,f.process_key")?;
            let holders = stmt
                .query_map(params![ep.ip().to_string(), ep.port()], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
            if holders.len() == 1 {
                if let Some((sk, Some(key))) = holders.into_iter().next() {
                    p.drops.push((key, r.get(0)?, ts, ep.to_string(), sk))
                }
            }
        }
    }
    if caps.has_table("isolation_tasks") && caps.has_table("isolation_scopes") {
        let mut stmt=conn.prepare("SELECT id,detail_file,byte_offset,byte_length FROM isolation_scopes WHERE node_name=?1 AND boot_id=?2 AND capture_id=?3 LIMIT 2")?;
        let mut rows = stmt.query(params![node, boot, run])?;
        if let Some(r) = rows.next()? {
            let v = packs.record(r.get_ref(1)?.as_str()?, r.get(2)?, r.get(3)?)?;
            if rows.next()?.is_none()
                && v["host"]["scope"]["boot_id"] == boot
                && v["host"]["scope"]["capture_id"] == run
            {
                p.host = Some(v["host"].clone());
            }
        }
        let mut stmt=conn.prepare("SELECT id,process_key,detail_file,byte_offset,byte_length FROM isolation_tasks WHERE node_name=?1 AND boot_id=?2 AND capture_id=?3 AND host_tgid=host_tid AND pod_uid<>''")?;
        let mut rows = stmt.query(params![node, boot, run])?;
        while let Some(r) = rows.next()? {
            let v = packs.record(r.get_ref(2)?.as_str()?, r.get(3)?, r.get(4)?)?;
            let key: String = r.get(1)?;
            if v["process_key"] == key
                && v["scope"]["boot_id"] == boot
                && v["scope"]["capture_id"] == run
            {
                p.isolation.insert(key, (r.get(0)?, v));
            }
        }
    }
    Ok(p)
}
fn observed<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    let f = &v[k];
    (f["state"] == "observed"
        && !f["value"].is_null()
        && f["evidence"].as_array().is_some_and(|a| !a.is_empty()))
    .then_some(&f["value"])
}
impl Processes {
    pub(super) fn observe(&self, t: &Task, out: &mut Vec<Observation>) {
        let Some((child_id, c)) = self.identities.get(&t.pid) else {
            return;
        };
        if let Some((id, path)) = &self.init {
            let argv = [&c["stack_argv"], &c["argv"]]
                .iter()
                .filter_map(|v| v.as_array())
                .find_map(|a| a.first().and_then(Value::as_str));
            if argv == Some(path)
                && c["comm"] == "systemd"
                && c["spoofed_comm"] == true
                && c["exe_path"]
                    .as_str()
                    .is_some_and(|s| s.starts_with('/') && !s.ends_with("/systemd"))
            {
                for tid in ["T1036", "T1036.005"] {
                    out.push(Observation{id:tid,english:"The process advertised the host init executable path while running a different executable.",korean:"실제 호스트 초기화 프로그램과 같은 이름과 절대 경로를 표시하지만 커널이 확인한 실행 파일은 다릅니다.",kind:"init_identity_mismatch",basis:json!({"advertised":path,"actual":c["exe_path"]}),refs:vec![id.clone(),child_id.clone()]});
                }
            }
        }
        if let Some((id, iso)) = self.isolation.get(&t.key) {
            if let Some(start) = observed(iso, "starttime").and_then(Value::as_u64) {
                for (key, ev, ts, endpoint, socket) in &self.drops {
                    if key == &t.key && *ts >= start {
                        out.push(Observation{id:"T1499",kind:"listener_request_drop",english:"The kernel dropped a TCP request at a full SYN backlog on this listener.",korean:"TCP 연결 대기열이 차서 커널이 요청을 버렸습니다. 당시 주소를 듣는 소켓과 파드 프로세스가 하나로 연결됩니다.",basis:json!({"endpoint":endpoint,"socket":socket,"kernel_time_ns":ts,"task_start_ns":start}),refs:vec![id.clone(),child_id.clone(),format!("printk:{ev}")]});
                    }
                }
            }
            let cred = &iso["credentials"];
            if iso["pod_uid"] == t.uid && observed(cred, "euid").and_then(Value::as_u64) == Some(0)
            {
                if let Some(start) = observed(iso, "starttime").and_then(Value::as_u64) {
                    for (event, pid, ts, old, comm) in &self.credential_alerts {
                        if *pid == t.pid && *ts >= start && c["comm"] == comm.as_str() {
                            out.push(Observation{id:"T1068",english:"The kernel integrity monitor found unexpected root credentials, corroborated by the live task.",korean:"커널 무결성 감시기가 예상과 다른 관리자 권한을 기록했고 같은 실행 프로세스에서도 유효 사용자 번호 0을 확인했습니다.",kind:"kernel_credential_corruption",
                                basis:json!({"expected_euid":old,"observed_euid":0,"kernel_seq_record":event,"kernel_time_ns":ts,"task_start_ns":start}),refs:vec![id.clone(),child_id.clone(),format!("printk:{event}")]});
                        }
                    }
                }
            }
        }
        let Some((parent_id, p)) = c["ppid"].as_i64().and_then(|pid| self.identities.get(&pid))
        else {
            return;
        };
        if c["process_key"] != t.key
            || p["container_id"] != c["container_id"]
            || p["pod_uid"] != c["pod_uid"]
            || !p["starttime_ticks"].as_i64().is_some_and(|n| n <= t.start)
            || p["process_key"] == c["process_key"]
        {
            return;
        }
        let (Some(parent), Some(child)) = (p["exe_path"].as_str(), c["exe_path"].as_str()) else {
            return;
        };
        let refs = vec![parent_id.clone(), child_id.clone()];
        let basis = json!({"parent_process_key":p["process_key"],"parent_exe":parent,"child_exe":child,"parent_pid":p["host_pid"]});
        if matches!(parent, "/usr/sbin/cron" | "/usr/sbin/crond" | "/sbin/crond")
            && child.starts_with('/')
            && child != parent
        {
            out.push(Observation{id:"T1053",english:"A captured container cron process dispatched a live child process.",korean:"같은 컨테이너에서 예약 실행 프로그램 cron과 이 프로그램이 시작한 자식 프로세스를 확인했습니다.",kind:"container_cron_dispatch",basis:basis.clone(),refs:refs.clone()});
        }
        let argv = [&p["argv"], &p["stack_argv"]]
            .into_iter()
            .filter_map(Value::as_array)
            .find(|v| !v.is_empty());
        if matches!(
            parent,
            "/bin/sh"
                | "/usr/bin/sh"
                | "/bin/bash"
                | "/usr/bin/bash"
                | "/usr/bin/dash"
                | "/bin/dash"
                | "/usr/bin/zsh"
                | "/bin/zsh"
        ) && argv.is_some_and(|a| {
            a.windows(2).any(|args| {
                args[0] == "-c" && args[1].as_str().is_some_and(|v| !v.trim().is_empty())
            })
        }) && child.starts_with('/')
        {
            out.push(Observation{id:"T1059",english:"A captured shell running an inline command had a live child process.",korean:"명령을 인자로 받은 셸과 같은 컨테이너에서 셸이 실행한 자식 프로세스를 확인했습니다.",kind:"shell_dispatch",basis:basis.clone(),refs:refs.clone()});
        }
        let (Some(h), Some((ca, ci)), Some((pa, pi))) = (
            &self.host,
            self.isolation.get(&t.key),
            p["process_key"]
                .as_str()
                .and_then(|key| self.isolation.get(key)),
        ) else {
            return;
        };
        if ci["pod_uid"] != t.uid || pi["pod_uid"] != t.uid {
            return;
        }
        if matches!(parent, "/usr/bin/su" | "/bin/su") {
            let args = argv
                .map(|a| a.iter().filter_map(Value::as_str).collect::<Vec<_>>())
                .unwrap_or_default();
            if let Some(user) = crate::attribution::local_accounts::su_account(&args) {
                let uid = observed(&ci["credentials"], "uid").and_then(Value::as_u64);
                let euid = observed(&ci["credentials"], "euid").and_then(Value::as_u64);
                let gid = observed(&ci["credentials"], "gid").and_then(Value::as_u64);
                if uid.is_some()
                    && uid == euid
                    && gid.is_some()
                    && observed(&pi["credentials"], "euid")
                        .and_then(Value::as_u64)
                        .is_some_and(|n| Some(n) != uid)
                {
                    for id in ["T1078", "T1078.003"] {
                        let mut proof =
                            vec![parent_id.clone(), child_id.clone(), pa.clone(), ca.clone()];
                        let mut b = basis.clone();
                        b["account"] = user.clone().into();
                        b["account_uid"] = json!(uid);
                        b["account_gid"] = json!(gid);
                        if id == "T1078.003" {
                            let Some(records) =
                                p["process_key"].as_str().and_then(|k| self.accounts.get(k))
                            else {
                                continue;
                            };
                            let mut matches = records.iter().filter(|(_, v)| {
                                v["account"] == user
                                    && v["uid"].as_u64() == uid
                                    && v["gid"].as_u64() == gid
                                    && v["pod_uid"] == t.uid
                                    && v["container"] == c["container_id"]
                            });
                            let Some((rid, row)) = matches.next() else {
                                continue;
                            };
                            if matches.next().is_some() {
                                continue;
                            }
                            proof.push(rid.clone());
                            b["account_record"] = row.clone();
                        }
                        out.push(Observation{id,kind:"unix_account_switch",english:"The account switcher launched a child with the requested identity.",korean:"계정 전환 프로그램이 지정한 계정으로 자식 프로세스를 시작했고 커널에서 부모와 다른 사용자 번호를 확인했습니다.",basis:b,refs:proof});
                    }
                }
            }
        }
        let (Some(hr), Some(cr), Some(pr)) = (
            observed(h, "root"),
            observed(ci, "root"),
            observed(pi, "root"),
        ) else {
            return;
        };
        let ns = |v: &Value| {
            ["mnt", "mnt_ns", "mount"]
                .iter()
                .find_map(|key| observed(&v["namespaces"], key).and_then(|v| v["address"].as_u64()))
                .filter(|n| *n > 0)
        };
        if hr["mnt"].as_u64().is_some_and(|n| n > 0)
            && hr["dentry"].as_u64().is_some_and(|n| n > 0)
            && hr == cr
            && pr != hr
            && ns(h).is_some()
            && ns(h) == ns(ci)
            && ns(pi).is_some()
            && ns(pi) != ns(h)
        {
            out.push(Observation{id:"T1611",english:"A container child had the host mount namespace and root while its parent remained in the container root.",korean:"같은 컨테이너의 부모는 파드 파일시스템 안에 있지만 자식의 마운트 공간과 루트가 호스트와 일치합니다.",kind:"host_root_transition",
                basis:json!({"parent_process_key":p["process_key"],"parent_exe":parent,"child_exe":child,"host_mount_namespace":ns(h),"parent_mount_namespace":ns(pi),"host_root":hr}),refs:[refs,vec![ca.clone(),pa.clone()]].concat()});
        }
    }
}

fn dropped_listener(msg: &str) -> Option<std::net::SocketAddr> {
    let (proto, addr) = msg.trim().split_once(": Possible SYN flooding on port ")?;
    if !matches!(
        proto,
        "TCP" | "TCPv6" | "request_sock_TCP" | "request_sock_TCPv6"
    ) {
        return None;
    }
    let ep: std::net::SocketAddr = addr.strip_suffix(". Dropping request.")?.parse().ok()?;
    (ep.port() != 0 && !ep.ip().is_unspecified()).then_some(ep)
}
fn credential_alert(msg: &str) -> Option<(i64, i64, &str)> {
    let tail = msg
        .trim()
        .strip_prefix("LKRG: ALERT: DETECT: Task: euid corruption (expected ")?;
    let (old, tail) = tail.split_once(" vs. actual 0) for pid ")?;
    let (pid, comm) = tail.split_once(", name ")?;
    let (old, pid) = (old.parse().ok()?, pid.parse().ok()?);
    (old > 0 && pid > 0 && !comm.is_empty()).then_some((pid, old, comm))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn findings_follow_task_lifetime_and_distinct_mount_roots() {
        let task = Task {
            key: "42:8".into(),
            target: "42:8".into(),
            node: "node",
            boot: "boot",
            run: "run",
            uid: "pod".into(),
            name: None,
            pid: 42,
            start: 8,
            core: "core:42:8".into(),
        };
        let fact =
            |value: Value| json!({"state":"observed", "value":value,"evidence":["fixture:kernel"]});
        let isolation = |mount, root| {
            json!({"pod_uid":"pod","starttime":fact(json!(80)),
            "credentials":{"euid":fact(json!(0))}, "namespaces":{"mnt":fact(json!({"address":mount}))},
            "root":fact(json!({"mnt":mount,"dentry":root}))})
        };
        let host = isolation(100, 10);
        let parent = json!({"process_key":"41:4","starttime_ticks":4,"host_pid":41,"container_id":"c","pod_uid":"pod","exe_path":"/bin/parent"});
        let child = json!({"process_key":"42:8","ppid":41,"container_id":"c","pod_uid":"pod",
            "comm":"systemd","spoofed_comm":true,"stack_argv":["/usr/lib/systemd/systemd"],"exe_path":"/opt/worker"});
        let mut ps = Processes {
            identities: BTreeMap::from([(41, ("p".into(), parent)), (42, ("c".into(), child))]),
            isolation: BTreeMap::from([
                ("41:4".into(), ("pi".into(), isolation(200, 20))),
                ("42:8".into(), ("ci".into(), host.clone())),
            ]),
            host: Some(host.clone()),
            init: Some(("i".into(), "/usr/lib/systemd/systemd".into())),
            accounts: BTreeMap::new(),
            drops: vec![("42:8".into(), 7, 81, "127.0.0.1:443".into(), "sk".into())],
            credential_alerts: vec![(8, 42, 81, 1000, "systemd".into())],
        };
        let ids = |p: &Processes| {
            let mut out = vec![];
            p.observe(&task, &mut out);
            out.into_iter()
                .map(|o| o.id)
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(
            ids(&ps),
            std::collections::BTreeSet::from(["T1036", "T1036.005", "T1068", "T1499", "T1611"])
        );
        ps.drops[0].2 = 79;
        ps.credential_alerts[0].2 = 79;
        ps.isolation.get_mut("41:4").unwrap().1 = host;
        ps.identities.get_mut(&42).unwrap().1["spoofed_comm"] = false.into();
        assert!(ids(&ps).is_empty());
    }
    #[test]
    fn kernel_pressure_needs_a_specific_listener_and_a_dropped_request() {
        let msg = "TCP: Possible SYN flooding on port 10.1.2.3:443. Dropping request.";
        assert_eq!(dropped_listener(msg).unwrap().port(), 443);
        for other in [
            msg.replace("10.1.2.3", "0.0.0.0"),
            msg.replace("Dropping request", "Sending cookies"),
            msg.replace("TCP:", "user:"),
        ] {
            assert!(dropped_listener(&other).is_none());
        }
    }
    #[test]
    fn credential_event_requires_an_unexpected_root_uid_and_named_task() {
        let msg="LKRG: ALERT: DETECT: Task: euid corruption (expected 1000 vs. actual 0) for pid 124, name worker";
        assert_eq!(credential_alert(msg), Some((124, 1000, "worker")));
        assert!(credential_alert(&msg.replace("actual 0", "actual 1000")).is_none());
    }
}
