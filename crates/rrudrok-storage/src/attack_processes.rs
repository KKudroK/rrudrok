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
pub(super) struct KernelEscapeChild {
    process_key: String,
    pid: i64,
    start_ticks: i64,
    exe: String,
    comm: String,
    isolation_id: String,
    mount_namespace: u64,
    root: Value,
}
pub(super) struct Processes {
    identities: BTreeMap<i64, (String, Value)>,
    isolation: BTreeMap<String, (String, Value)>,
    host: Option<Value>,
    init: Option<(String, String)>,
    accounts: BTreeMap<String, Vec<(String, Value)>>,
    drops: Vec<(String, i64, u64, String, String)>,
    credential_alerts: Vec<(i64, i64, u64, i64, String)>,
    kernel_children_by_ppid: BTreeMap<i64, Vec<KernelEscapeChild>>,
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
        kernel_children_by_ppid: BTreeMap::new(),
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
    let mut packs = Packs::new(conn, dir);
    if caps.has_table("process_sections") && caps.has_table("record_refs") {
        let mut s=conn.prepare("SELECT p.host_pid,p.process_key,r.record_id,r.path,r.byte_offset,r.byte_length,IFNULL(p.pod_uid,''),p.starttime_ticks,p.container_id
            FROM processes p JOIN process_sections s ON s.process_key=p.process_key JOIN record_refs r ON s.record_id=r.record_id
            WHERE p.node_name=?1 AND s.engine='kernel' AND r.kind='identity' AND p.core_input_id='core:'||p.target_id AND p.match_status='matched'
            AND (IFNULL(p.pod_uid,'')<>'' OR (p.target_id LIKE 'container:%' AND IFNULL(p.container_id,'')<>'')) AND p.container_id<>'' AND p.starttime_ticks>0
            AND p.host_pid IN (SELECT host_pid FROM processes WHERE node_name=?1 GROUP BY host_pid HAVING count(DISTINCT process_key)=1) ORDER BY p.host_pid")?;
        let mut rows = s.query([node])?;
        while let Some(r) = rows.next()? {
            let v = packs.record(r.get_ref(3)?.as_str()?, r.get(4)?, r.get(5)?)?;
            let pid: i64 = r.get(0)?;
            let start: i64 = r.get(7)?;
            let db_uid = r.get_ref(6)?.as_str()?;
            if v["process_key"] != r.get_ref(1)?.as_str()?
                || v["host_pid"] != pid
                || v["pod_uid"].as_str().unwrap_or("") != db_uid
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
        let mut unique_pod_by_ip: BTreeMap<String, Option<String>> = BTreeMap::new();
        if caps.has_table("pod_inventory") {
            let mut inv = conn.prepare(
                "SELECT pod_ip, pod_uid FROM pod_inventory WHERE node_name=?1 AND IFNULL(pod_ip,'')<>'' AND IFNULL(pod_uid,'')<>''",
            )?;
            let mut irows = inv.query([node])?;
            while let Some(ir) = irows.next()? {
                let ip: String = ir.get(0)?;
                let uid: String = ir.get(1)?;
                unique_pod_by_ip
                    .entry(ip)
                    .and_modify(|slot| {
                        if slot.as_deref() != Some(uid.as_str()) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(uid));
            }
        }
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
            let ep_ip = ep.ip().to_string();
            let unique_uid = unique_pod_by_ip.get(&ep_ip).and_then(|o| o.as_deref());
            let mut stmt=conn.prepare("SELECT s.sock_address,f.process_key,s.src_ip,IFNULL(p.pod_uid,'') FROM kernel_sockets s LEFT JOIN kernel_fds f ON f.sk_address=s.sock_address LEFT JOIN processes p ON p.process_key=f.process_key AND p.node_name=?2
                WHERE upper(s.protocol)='TCP' AND s.state='LISTEN' AND s.src_port=?1 ORDER BY s.sock_address,f.process_key")?;
            let holders = stmt
                .query_map(params![ep.port(), node], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?
                .filter_map(|res| {
                    res.ok().and_then(|(sk, pk, sip, puid)| {
                        let ip_matches = sip.as_deref() == Some(ep_ip.as_str())
                            || (matches!(sip.as_deref(), Some("0.0.0.0" | "::" | "*"))
                                && !puid.is_empty()
                                && unique_uid == Some(puid.as_str()));
                        ip_matches.then_some((sk, pk))
                    })
                })
                .collect::<std::collections::BTreeSet<_>>();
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
        let mut iso_all: BTreeMap<String, (String, Value)> = BTreeMap::new();
        let mut stmt=conn.prepare("SELECT id,process_key,detail_file,byte_offset,byte_length FROM isolation_tasks WHERE node_name=?1 AND boot_id=?2 AND capture_id=?3 AND host_tgid=host_tid")?;
        let mut rows = stmt.query(params![node, boot, run])?;
        while let Some(r) = rows.next()? {
            let v = packs.record(r.get_ref(2)?.as_str()?, r.get(3)?, r.get(4)?)?;
            let key: String = r.get(1)?;
            if v["process_key"] == key
                && v["scope"]["boot_id"] == boot
                && v["scope"]["capture_id"] == run
            {
                let id: String = r.get(0)?;
                if v["pod_uid"].as_str().is_some_and(|s| !s.is_empty())
                    || p.identities
                        .values()
                        .any(|(_, idv)| idv["process_key"] == key)
                {
                    p.isolation.insert(key.clone(), (id.clone(), v.clone()));
                }
                iso_all.insert(key, (id, v));
            }
        }
        if let Some(h) = &p.host {
            if let (Some(hr), Some(h_ns)) = (observed(h, "root"), ns_mnt(h)) {
                if hr["mnt"].as_u64().is_some_and(|n| n > 0)
                    && hr["dentry"].as_u64().is_some_and(|n| n > 0)
                {
                    let mut ks = conn.prepare(
                        "SELECT host_pid, ppid, starttime_ticks, process_key, comm FROM processes WHERE node_name=?1 AND host_pid>0 AND starttime_ticks>0 AND ppid>0",
                    )?;
                    let mut krows = ks.query([node])?;
                    while let Some(r) = krows.next()? {
                        let pid: i64 = r.get(0)?;
                        let ppid: i64 = r.get(1)?;
                        let start: i64 = r.get(2)?;
                        let key: String = r.get(3)?;
                        let comm: String = r.get(4)?;
                        if let Some((cid, ci)) = iso_all.get(&key) {
                            if let Some((child_root, child_ns)) = observed(ci, "root")
                                .zip(ns_mnt(ci))
                                .filter(|(root, ns)| *root == hr && *ns == h_ns)
                            {
                                p.kernel_children_by_ppid.entry(ppid).or_default().push(
                                    KernelEscapeChild {
                                        process_key: key,
                                        pid,
                                        start_ticks: start,
                                        exe: ci["exe_path"].as_str().unwrap_or("").to_string(),
                                        comm,
                                        isolation_id: cid.clone(),
                                        mount_namespace: child_ns,
                                        root: child_root.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(p)
}
fn ns_mnt(v: &Value) -> Option<u64> {
    ["mnt", "mnt_ns", "mount"]
        .iter()
        .find_map(|key| observed(&v["namespaces"], key).and_then(|v| v["address"].as_u64()))
        .filter(|n| *n > 0)
}
fn is_legit_wrapper(name: &str) -> bool {
    matches!(
        name,
        "busybox"
            | "toybox"
            | "coreutils"
            | "kmod"
            | "bash"
            | "sh"
            | "dash"
            | "zsh"
            | "ash"
            | "node"
            | "java"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "env"
    ) || name.starts_with("python")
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
        if c["process_key"] != t.key {
            return;
        }
        let argv0 = [&c["stack_argv"], &c["argv"]]
            .iter()
            .filter_map(|v| v.as_array())
            .find_map(|a| a.first().and_then(Value::as_str));
        let mut emitted_init_masq = false;
        if let Some((id, path)) = &self.init {
            if argv0 == Some(path.as_str())
                && c["comm"] == "systemd"
                && c["spoofed_comm"] == true
                && c["exe_path"]
                    .as_str()
                    .is_some_and(|s| s.starts_with('/') && !s.ends_with("/systemd"))
            {
                emitted_init_masq = true;
                for tid in ["T1036", "T1036.005"] {
                    out.push(Observation{id:tid,english:"The process advertised the host init executable path while running a different executable.",korean:crate::attack::patterns::INIT_IDENTITY_MISMATCH,kind:"init_identity_mismatch",inputs:json!({"argv0":argv0,"comm":c["comm"],"spoofed_comm":c["spoofed_comm"],"actual_is_systemd":c["exe_path"].as_str().is_some_and(|s|s.ends_with("/systemd"))}),basis:json!({"advertised":path,"actual":c["exe_path"]}),refs:vec![id.clone(),child_id.clone()]});
                }
            }
        }
        if !emitted_init_masq && c["spoofed_comm"] == true {
            if let Some(exe) = c["exe_path"].as_str() {
                let exe_clean = exe.trim_end_matches(" (deleted)");
                let exe_base = exe_clean.rsplit('/').next().unwrap_or("");
                let comm = c["comm"].as_str().unwrap_or("");
                let adv = argv0.unwrap_or("");
                let adv_base = adv.rsplit('/').next().unwrap_or(adv);
                let bracketed_adv = adv
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .filter(|s| !s.is_empty());
                let claims_system_or_kthread = (comm.starts_with('[') && comm.ends_with(']'))
                    || bracketed_adv.is_some()
                    || ((adv.starts_with("/usr/lib/systemd/")
                        || adv.starts_with("/lib/systemd/")
                        || adv.starts_with("/usr/sbin/")
                        || adv.starts_with("/sbin/")
                        || adv.starts_with("/usr/bin/")
                        || adv.starts_with("/bin/")
                        || matches!(
                            adv_base,
                            "systemd"
                                | "kube-proxy"
                                | "kubelet"
                                | "coredns"
                                | "pause"
                                | "sshd"
                                | "crond"
                                | "cron"
                                | "rsyslogd"
                                | "containerd"
                                | "containerd-shim"
                        ))
                        && !adv_base.is_empty());
                let exe_prefix: String = exe_base.chars().take(15).collect();
                let comm_differs_from_exe = !exe_base.is_empty()
                    && !comm.is_empty()
                    && comm != exe_prefix
                    && !exe_base.starts_with(comm);
                let advertised_identity_matches_comm = (comm.starts_with('[')
                    && comm.ends_with(']'))
                    || bracketed_adv.is_some_and(|inner| {
                        inner.starts_with(comm)
                            || comm == inner.chars().take(15).collect::<String>()
                    })
                    || (!adv_base.is_empty()
                        && (adv_base.starts_with(comm)
                            || comm == adv_base.chars().take(15).collect::<String>()));
                let wrapper_excluded = !is_legit_wrapper(exe_base)
                    && !is_legit_wrapper(adv_base)
                    && bracketed_adv.is_none_or(|inner| !is_legit_wrapper(inner));
                if claims_system_or_kthread
                    && comm_differs_from_exe
                    && advertised_identity_matches_comm
                    && wrapper_excluded
                {
                    let adv_label = if adv.is_empty() { comm } else { adv };
                    for tid in ["T1036", "T1036.005"] {
                        out.push(Observation {
                            id: tid,
                            english: "The process advertised a system binary or kernel thread identity that differs from its kernel executable file.",
                            korean: crate::attack::patterns::PROCESS_IDENTITY_MISMATCH,
                            kind: "process_identity_mismatch",
                            inputs: json!({
                                "spoofed_comm": c["spoofed_comm"],
                                "system_or_kthread_claim": claims_system_or_kthread,
                                "comm_differs_from_exe": comm_differs_from_exe,
                                "advertised_matches_comm": advertised_identity_matches_comm,
                                "wrapper_excluded": wrapper_excluded,
                            }),
                            basis: json!({"advertised":adv_label,"comm":comm,"actual":exe}),
                            refs: vec![child_id.clone()],
                        });
                    }
                }
            }
        }
        if let (Some(h), Some((ca, ci))) = (&self.host, self.isolation.get(&t.key)) {
            if let (Some(hr), Some(cr), Some(h_ns), Some(c_ns)) = (
                observed(h, "root"),
                observed(ci, "root"),
                ns_mnt(h),
                ns_mnt(ci),
            ) {
                if hr["mnt"].as_u64().is_some_and(|n| n > 0)
                    && hr["dentry"].as_u64().is_some_and(|n| n > 0)
                    && cr != hr
                    && c_ns != h_ns
                {
                    if let Some(children) = self.kernel_children_by_ppid.get(&t.pid) {
                        for kc in children {
                            if kc.start_ticks >= t.start && !self.identities.contains_key(&kc.pid) {
                                out.push(Observation {
                                    id: "T1611",
                                    english: "A container parent spawned a live kernel child running in the host mount namespace and host root.",
                                    korean: crate::attack::patterns::HOST_ROOT_TRANSITION_KERNEL_CHILD,
                                    kind: "host_root_transition_kernel_child",inputs:json!({"child_mount_namespace":kc.mount_namespace,"child_root_matches_host":kc.root==*hr,"parent_root_matches_host":cr==hr}),
                                    basis: json!({"parent_process_key":t.key,"child_process_key":kc.process_key,"child_pid":kc.pid,"child_comm":kc.comm,"child_exe":kc.exe,"host_mount_namespace":h_ns,"parent_mount_namespace":c_ns,"host_root":hr}),
                                    refs: vec![child_id.clone(), ca.clone(), kc.isolation_id.clone(), kc.process_key.clone()],
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Some((id, iso)) = self.isolation.get(&t.key) {
            if let Some(start) = observed(iso, "starttime").and_then(Value::as_u64) {
                for (key, ev, ts, endpoint, socket) in &self.drops {
                    if key == &t.key && *ts >= start {
                        out.push(Observation{id:"T1499",kind:"listener_request_drop",inputs:json!({"listener_process_key":key}),english:"The kernel dropped a TCP request at a full SYN backlog on this listener.",korean:crate::attack::patterns::LISTENER_REQUEST_DROP,basis:json!({"endpoint":endpoint,"socket":socket,"kernel_time_ns":ts,"task_start_ns":start}),refs:vec![id.clone(),child_id.clone(),format!("printk:{ev}")]});
                    }
                }
            }
            let cred = &iso["credentials"];
            if t.uid.as_deref().is_none_or(|u| iso["pod_uid"] == u)
                && observed(cred, "euid").and_then(Value::as_u64) == Some(0)
            {
                if let Some(start) = observed(iso, "starttime").and_then(Value::as_u64) {
                    for (event, pid, ts, old, comm) in &self.credential_alerts {
                        if *pid == t.pid && *ts >= start && c["comm"] == comm.as_str() {
                            out.push(Observation{id:"T1068",english:"The kernel integrity monitor found unexpected root credentials, corroborated by the live task.",korean:crate::attack::patterns::KERNEL_CREDENTIAL_CORRUPTION,kind:"kernel_credential_corruption",inputs:json!({"event_pid":pid,"observed_euid":observed(cred,"euid")}),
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
        if p["container_id"] != c["container_id"]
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
            out.push(Observation {
                id: "T1053",
                english: "A captured container cron process dispatched a live child process.",
                korean: crate::attack::patterns::CONTAINER_CRON_DISPATCH,
                kind: "container_cron_dispatch",
                inputs: json!({"child_start":t.start,"parent_start":p["starttime_ticks"]}),
                basis: basis.clone(),
                refs: refs.clone(),
            });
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
            out.push(Observation {
                id: "T1059",
                english: "A captured shell running an inline command had a live child process.",
                korean: crate::attack::patterns::SHELL_DISPATCH,
                kind: "shell_dispatch", inputs:json!({"child_start":t.start,"parent_start":p["starttime_ticks"],"inline_command":argv.into_iter().flat_map(|a|a.windows(2)).find_map(|args|(args[0]=="-c").then(||args[1].as_str()).flatten().filter(|s|!s.trim().is_empty()))}),
                basis: basis.clone(),
                refs: refs.clone(),
            });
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
        if ci["pod_uid"].as_str().filter(|s| !s.is_empty()) != t.uid.as_deref()
            || pi["pod_uid"].as_str().filter(|s| !s.is_empty()) != t.uid.as_deref()
        {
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
                                    && v["pod_uid"].as_str().filter(|s| !s.is_empty())
                                        == t.uid.as_deref()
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
                        out.push(Observation{id,kind:"unix_account_switch",inputs:json!({"child_euid":euid,"parent_euid":observed(&pi["credentials"],"euid")}),english:"The account switcher launched a child with the requested identity.",korean:crate::attack::patterns::UNIX_ACCOUNT_SWITCH,basis:b,refs:proof});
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
        let ns = ns_mnt;
        if hr["mnt"].as_u64().is_some_and(|n| n > 0)
            && hr["dentry"].as_u64().is_some_and(|n| n > 0)
            && hr == cr
            && pr != hr
            && ns(h).is_some()
            && ns(h) == ns(ci)
            && ns(pi).is_some()
            && ns(pi) != ns(h)
        {
            out.push(Observation{id:"T1611",english:"A container child had the host mount namespace and root while its parent remained in the container root.",korean:crate::attack::patterns::HOST_ROOT_TRANSITION,kind:"host_root_transition",inputs:json!({"child_mount_namespace":ns(ci),"child_root_matches_host":cr==hr,"parent_root_matches_host":pr==hr}),
                basis:json!({"parent_process_key":p["process_key"],"parent_exe":parent,"child_exe":child,"host_mount_namespace":ns(h),"parent_mount_namespace":ns(pi),"host_root":hr}),refs:[refs,vec![ca.clone(),pa.clone()]].concat()});
        }
    }
}

fn dropped_listener(msg: &str) -> Option<std::net::SocketAddr> {
    let (proto, addr) = msg.trim().split_once(": Possible SYN flooding on port ")?;
    if !matches!(
        proto,
        "TCP"
            | "TCPv6"
            | "request_sock_TCP"
            | "request_sock_TCPv6"
            | "TCP: request_sock_TCP"
            | "TCP: request_sock_TCPv6"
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
            uid: Some("pod".into()),
            cid: "c".into(),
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
            kernel_children_by_ppid: BTreeMap::new(),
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
        let linux68_msg =
            "TCP: request_sock_TCP: Possible SYN flooding on port 10.42.0.9:8080. Dropping request.";
        assert_eq!(
            dropped_listener(linux68_msg).unwrap().to_string(),
            "10.42.0.9:8080"
        );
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
    #[test]
    fn general_masquerading_and_kernel_escape_child_reject_legit_wrappers() {
        let task = Task {
            key: "42:8".into(),
            target: "42:8".into(),
            node: "node",
            boot: "boot",
            run: "run",
            uid: Some("pod".into()),
            cid: "c".into(),
            name: None,
            pid: 42,
            start: 8,
            core: "core:42:8".into(),
        };
        let fact =
            |value: Value| json!({"state":"observed","value":value,"evidence":["fixture:kernel"]});
        let isolation = |mount, root| {
            json!({"pod_uid":"pod","starttime":fact(json!(80)),
            "namespaces":{"mnt":fact(json!({"address":mount}))},
            "root":fact(json!({"mnt":mount,"dentry":root}))})
        };
        let host = isolation(100, 10);
        let child = json!({"process_key":"42:8","ppid":1,"container_id":"c","pod_uid":"pod",
            "comm":"kube-proxy","spoofed_comm":true,"stack_argv":["/usr/local/bin/kube-proxy"],"exe_path":"/tmp/implant"});
        let ps = Processes {
            identities: BTreeMap::from([(42, ("c".into(), child))]),
            isolation: BTreeMap::from([("42:8".into(), ("ci".into(), isolation(200, 20)))]),
            host: Some(host),
            init: None,
            accounts: BTreeMap::new(),
            drops: vec![],
            credential_alerts: vec![],
            kernel_children_by_ppid: BTreeMap::from([(
                42,
                vec![KernelEscapeChild {
                    process_key: "43:9".into(),
                    pid: 43,
                    start_ticks: 9,
                    exe: "/bin/sh".into(),
                    comm: "sh".into(),
                    isolation_id: "ki".into(),
                    mount_namespace: 100,
                    root: json!({"mnt":100,"dentry":10}),
                }],
            )]),
        };
        let mut out = vec![];
        ps.observe(&task, &mut out);
        let ids: std::collections::BTreeSet<_> = out.iter().map(|o| o.id).collect();
        assert!(ids.contains("T1036.005"));
        assert!(ids.contains("T1611"));

        let busybox = json!({"process_key":"42:8","ppid":1,"container_id":"c","pod_uid":"pod",
            "comm":"nslookup","spoofed_comm":true,"stack_argv":["/usr/bin/nslookup"],"exe_path":"/bin/busybox"});
        let ps_benign = Processes {
            identities: BTreeMap::from([(42, ("c".into(), busybox))]),
            isolation: BTreeMap::new(),
            host: None,
            init: None,
            accounts: BTreeMap::new(),
            drops: vec![],
            credential_alerts: vec![],
            kernel_children_by_ppid: BTreeMap::new(),
        };
        let mut out_b = vec![];
        ps_benign.observe(&task, &mut out_b);
        assert!(out_b.is_empty());

        let kthread_spoof = json!({
            "process_key": "42:8",
            "ppid": 1,
            "container_id": "c",
            "pod_uid": "pod",
            "comm": "kthreadd_worker",
            "spoofed_comm": true,
            "stack_argv": ["[kthreadd_worker]", "arg1"],
            "exe_path": "/usr/local/bin/worker"
        });
        let ps_kthread = Processes {
            identities: BTreeMap::from([(42, ("c".into(), kthread_spoof))]),
            isolation: BTreeMap::new(),
            host: None,
            init: None,
            accounts: BTreeMap::new(),
            drops: vec![],
            credential_alerts: vec![],
            kernel_children_by_ppid: BTreeMap::new(),
        };
        let mut out_k = vec![];
        ps_kthread.observe(&task, &mut out_k);
        let k_checks: Vec<_> = out_k.iter_mut().map(|o| o.bind_task(&task)).collect();
        let k_ids: std::collections::BTreeSet<_> = out_k.iter().map(|o| o.id).collect();
        assert_eq!(
            k_ids,
            std::collections::BTreeSet::from(["T1036", "T1036.005"])
        );
        assert!(k_checks.iter().all(|c| c.met));
        let op_names: std::collections::BTreeSet<_> = k_checks[0]
            .evaluation
            .operands
            .iter()
            .map(|o| o.name.as_str())
            .collect();
        assert!(
            op_names.contains("advertised")
                && op_names.contains("comm")
                && op_names.contains("actual")
        );

        let mismatched_bracket = json!({
            "process_key": "42:8",
            "ppid": 1,
            "container_id": "c",
            "pod_uid": "pod",
            "comm": "other_name",
            "spoofed_comm": true,
            "stack_argv": ["[kthreadd_worker]"],
            "exe_path": "/usr/local/bin/worker"
        });
        let ps_mismatch = Processes {
            identities: BTreeMap::from([(42, ("c".into(), mismatched_bracket))]),
            isolation: BTreeMap::new(),
            host: None,
            init: None,
            accounts: BTreeMap::new(),
            drops: vec![],
            credential_alerts: vec![],
            kernel_children_by_ppid: BTreeMap::new(),
        };
        let mut out_m = vec![];
        ps_mismatch.observe(&task, &mut out_m);
        assert!(out_m.is_empty());
    }
}
