//! A captured Stratum share, the matching pool job and a successful reply on one socket.
use super::Finding;
use rrudrok_kernel::KernelAnalysisReport;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) fn collect(report: &KernelAnalysisReport, out: &mut Vec<Finding>) {
    let mut sockets = BTreeMap::<&str, Vec<(&str, &str, usize, Value)>>::new();
    for pkt in &report.network.socket_payloads {
        let Some(bytes) = pkt.payload_hex.as_ref().and_then(|v| hex::decode(v).ok()) else {
            continue;
        };
        if bytes.len() as i64 != pkt.bytes_len
            || !matches!(pkt.direction.as_str(), "write" | "receive")
        {
            continue;
        }
        let mut offset = 0;
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            if line.last() == Some(&b'\n') {
                if let Ok(msg) = serde_json::from_slice::<Value>(line) {
                    sockets.entry(&pkt.sock_address).or_default().push((
                        &pkt.direction,
                        &pkt.skb_address,
                        offset,
                        msg,
                    ));
                }
            }
            offset += line.len();
        }
    }
    for (sk, frames) in sockets {
        let Some(socket) = report.network.sockets.iter().find(|s| s.sock_address == sk) else {
            continue;
        };
        let [pid] = socket.owner_pids.as_slice() else {
            continue;
        };
        let Some(p) = report
            .processes
            .iter()
            .find(|p| p.host_pid == *pid && (p.pod_uid.is_some() || p.container_id.is_some()))
        else {
            continue;
        };
        let Some(fd) = report
            .fds
            .iter()
            .find(|f| f.process_key == p.process_key && f.sk_address.as_deref() == Some(sk))
        else {
            continue;
        };
        for (direction, submit, off, msg) in &frames {
            let Some(params) = msg["params"].as_array() else {
                continue;
            };
            if *direction != "write"
                || msg["method"] != "mining.submit"
                || !(5..=6).contains(&params.len())
                || !params
                    .iter()
                    .all(|p| p.as_str().is_some_and(|s| !s.is_empty()))
                || !params[2..5].iter().all(|v| {
                    v.as_str().is_some_and(|s| {
                        s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                })
            {
                continue;
            }
            let Some(id) = msg["id"].as_u64() else {
                continue;
            };
            let job = &params[1];
            if frames
                .iter()
                .filter(|(dir, _, _, m)| *dir == "write" && m["id"] == id)
                .count()
                != 1
            {
                continue;
            }
            let Some((_, announcement, job_off, _)) = frames.iter().find(|(dir, _, _, m)| {
                *dir == "receive"
                    && m["method"] == "mining.notify"
                    && m["params"].get(0) == Some(job)
            }) else {
                continue;
            };
            let mut replies = frames.iter().filter(|(dir, _, _, m)| {
                *dir == "receive" && m["id"] == id && m.get("result").is_some()
            });
            let Some((_, reply, reply_off, v)) = replies.next() else {
                continue;
            };
            if replies.next().is_some() || v["result"] != true || !v["error"].is_null() {
                continue;
            }
            out.push(Finding{kind:"accepted_mining_share",actor:p.process_key.clone(),subject:sk.into(),summary:"A pool accepted a share for a matching mining job.".into(),basis:json!({"source":"kernel_socket_queues","pod_uid":p.pod_uid,"container_id":p.container_id,"pid":pid,"process_key":p.process_key,"fd":fd.fd,"sock_address":sk,"endpoint":socket.dst_ip,"port":socket.dst_port,"request_id":id,"job":job,
                "job_skb":announcement,"job_offset":job_off,"submit_skb":submit,"submit_offset":off,"reply_skb":reply,"reply_offset":reply_off})});
        }
    }
}
