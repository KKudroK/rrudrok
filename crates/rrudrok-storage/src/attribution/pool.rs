//! A captured Stratum share, the matching pool job and a successful reply on one socket.
use super::Finding;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) fn collect(
    db: &Connection,
    frames: &[crate::evidence::events::Message],
    out: &mut Vec<Finding>,
) -> Result<()> {
    let mut sockets = BTreeMap::<&str, Vec<(&str, &str, usize, Value)>>::new();
    for frame in frames {
        sockets.entry(&frame.socket).or_default().push((
            &frame.direction,
            &frame.skb,
            frame.offset,
            frame.value.clone(),
        ));
    }
    for (sk, frames) in sockets {
        let owner=db.query_row("WITH socket AS (SELECT id,owner_pids_json FROM kernel_sockets WHERE sock_address=? LIMIT 1)
            SELECT tf.natural_key,t.pod_uid,t.container_id,t.pid,d.fd,s.remote_addr,s.remote_port
            FROM socket k JOIN current_fact sf ON sf.kind='socket' AND sf.natural_key=CAST(k.id AS TEXT)
            JOIN socket_obs s ON s.fact_id=sf.fact_id JOIN task_obs t ON t.pid=json_extract(k.owner_pids_json,'$[0]')
            JOIN current_fact tf ON tf.fact_id=t.fact_id JOIN fd_obs d ON d.process_ref=tf.natural_key AND d.socket_addr=s.socket_addr
            WHERE json_array_length(k.owner_pids_json)=1 AND (t.pod_uid IS NOT NULL OR t.container_id IS NOT NULL)
            ORDER BY t.fact_id,d.fact_id LIMIT 1",[sk],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,
                r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<i64>>(6)?))).optional()?;
        let Some((process_key, pod_uid, container_id, pid, fd, endpoint, port)) = owner else {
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
            out.push(Finding{kind:"accepted_mining_share",actor:process_key.clone(),subject:sk.into(),summary:"A pool accepted a share for a matching mining job.".into(),basis:json!({"source":"kernel_socket_queues","pod_uid":pod_uid,"container_id":container_id,"pid":pid,"process_key":process_key,"fd":fd,"sock_address":sk,"endpoint":endpoint,"port":port,"request_id":id,"job":job,
                "job_skb":announcement,"job_offset":job_off,"submit_skb":submit,"submit_offset":off,"reply_skb":reply,"reply_offset":reply_off})});
        }
    }
    Ok(())
}
