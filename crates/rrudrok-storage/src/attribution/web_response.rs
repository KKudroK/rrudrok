//! Attribute a completed file disclosure to an HTTP transaction and the server's open files.
use super::{CapturedFile, Finding};
use rrudrok_kernel::KernelAnalysisReport;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub(crate) fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_loopback()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && matches!(b, 18 | 19))
        || (a == 192 && (b == 0 || (b == 88 && c == 99))))
}
fn escaped_file(uri: &str, file: &str) -> bool {
    let mut raw = uri.bytes();
    let mut decoded = Vec::new();
    while let Some(b) = raw.next() {
        decoded.push(if b == b'%' {
            let digits = [raw.next(), raw.next()];
            let [Some(a), Some(b)] = digits else {
                return false;
            };
            let (Some(hi), Some(lo)) = ((a as char).to_digit(16), (b as char).to_digit(16)) else {
                return false;
            };
            (hi * 16 + lo) as u8
        } else {
            b
        });
    }
    let Ok(path) = std::str::from_utf8(&decoded) else {
        return false;
    };
    path.split(['?', '&', '='])
        .any(|p| p.split('/').any(|s| s == "..") && p.ends_with(file))
}
pub(super) fn collect(report: &KernelAnalysisReport, out: &mut Vec<Finding>) {
    let servers: Vec<_> = report
        .processes
        .iter()
        .filter(|p| {
            matches!(
                p.exe_path.as_deref(),
                Some("/usr/sbin/nginx" | "/usr/sbin/apache2" | "/usr/sbin/httpd")
            )
        })
        .collect();
    if servers.is_empty() {
        return;
    }
    let Some(flags) = report.kernel.isf.field_offset("file", "f_flags") else {
        return;
    };
    let files: BTreeMap<_, _> = report
        .dcache_files
        .iter()
        .filter(|f| !f.extents.is_empty() && f.unlinked == 0)
        .map(|f| (&f.inode_address, f))
        .collect();
    for p in servers {
        let fds: Vec<_> = report
            .fds
            .iter()
            .filter(|f| f.process_key == p.process_key && f.kind == "file")
            .collect();
        let protected: Vec<_> = fds
            .iter()
            .filter(|f| {
                matches!(
                    f.path.as_str(),
                    "/etc/passwd" | "/etc/shadow" | "/etc/gshadow"
                )
            })
            .filter_map(|f| {
                let file = files.get(f.inode_address.as_ref()?)?;
                let size = usize::try_from(file.size_bytes)
                    .ok()
                    .filter(|n| (32..=65536).contains(n))?;
                let capture = CapturedFile::read(report, file)?;
                Some((*f, *file, capture.get(0, size)?.to_owned()))
            })
            .collect();
        if protected.is_empty() {
            continue;
        }
        for log in &fds {
            let Some(file) = log.inode_address.as_ref().and_then(|i| files.get(i)) else {
                continue;
            };
            if !(1..=64 * 1024 * 1024).contains(&file.size_bytes) {
                continue;
            }
            let Some(flag_addr) =
                u64::from_str_radix(log.file_address.trim_start_matches("0x"), 16)
                    .ok()
                    .and_then(|addr| addr.checked_add(flags))
            else {
                continue;
            };
            if !report
                .kernel
                .layer
                .read_u32(flag_addr)
                .is_ok_and(|f| matches!(f & 3, 1 | 2))
            {
                continue;
            }
            let Some(bytes) = CapturedFile::read(report, file) else {
                continue;
            };
            for (offset, line) in bytes.lines() {
                let Ok(v) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                let tx = &v["transaction"];
                if !tx["producer"]["modsecurity"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("ModSecurity v3."))
                    || tx["request"]["method"] != "GET"
                    || tx["response"]["http_code"] != 200
                {
                    continue;
                }
                let (
                    Some(client),
                    Some(local),
                    Some(port),
                    Some(remote_port),
                    Some(uri),
                    Some(body),
                    Some(event),
                ) = (
                    tx["client_ip"].as_str(),
                    tx["host_ip"].as_str(),
                    tx["host_port"].as_i64(),
                    tx["client_port"].as_i64(),
                    tx["request"]["uri"].as_str(),
                    tx["response"]["body"].as_str(),
                    tx["unique_id"].as_str(),
                )
                else {
                    continue;
                };
                if event.is_empty() || !client.parse().is_ok_and(public_ipv4) {
                    continue;
                }
                let sock = report.network.sockets.iter().find(|s| {
                    s.owner_pids.contains(&p.host_pid)
                        && s.src_ip.as_deref() == Some(local)
                        && s.src_port == Some(port)
                        && s.dst_ip.as_deref() == Some(client)
                        && s.dst_port == Some(remote_port)
                });
                let Some(sock) = sock else { continue };
                for (fd, data, content) in &protected {
                    if body.as_bytes() != content || !escaped_file(uri, &fd.path) {
                        continue;
                    }
                    out.push(Finding{kind:"web_file_disclosure",actor:p.process_key.clone(),subject:fd.path.clone(),summary:"A public HTTP request received the contents of a local system file.".into(),
                        basis:json!({"source":super::source("modsecurity_transaction",file,Some(offset as u64)),"event":event,"pod_uid":p.pod_uid,"process_key":p.process_key,"pid":p.host_pid,"client_ip":client,
                        "sock_address":sock.sock_address,"status":200,"path":fd.path,"file_id":data.file_id,"inode":fd.inode_address,"fd":fd.fd,"response_length":content.len()})});
                }
            }
        }
    }
}
