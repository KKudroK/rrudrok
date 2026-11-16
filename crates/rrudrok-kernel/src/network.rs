use crate::processes::{is_kvaddr, KernelFdRecord};
use anyhow::Result;
use rrudrok_core::linux::LinuxKernel;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Default, Serialize)]
pub struct KernelSocketRecord {
    pub sock_address: String,
    pub file_address: Option<String>,
    pub inode_number: Option<String>,
    pub netns_inum: Option<i64>,
    pub family: String,
    pub protocol: String,
    pub state: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub unix_path: Option<String>,
    pub peer_sk_address: Option<String>,
    pub owner_pids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelSocketStateRecord {
    pub sock_address: String,
    pub file_address: Option<String>,
    pub protocol: String,
    pub state: String,
    pub netns_inum: Option<i64>,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub receive_unread_bytes: i64,
    pub send_not_sent_bytes: i64,
    pub send_unacknowledged_bytes: i64,
    pub copied_seq: i64,
    pub rcv_nxt: i64,
    pub write_seq: i64,
    pub snd_nxt: i64,
    pub snd_una: i64,
    pub snd_wnd: i64,
    pub packets_out: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelTimewaitRecord {
    pub sk_address: String,
    pub family: String,
    pub state: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub netns_address: Option<String>,
    pub netns_inum: Option<i64>,
    pub tw_substate: i64,
    pub tw_rcv_nxt: i64,
    pub tw_snd_nxt: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConntrackRecord {
    pub ct_address: String,
    pub protocol: String,
    pub orig_src_ip: String,
    pub orig_src_port: i64,
    pub orig_dst_ip: String,
    pub orig_dst_port: i64,
    pub reply_src_ip: String,
    pub reply_src_port: i64,
    pub reply_dst_ip: String,
    pub reply_dst_port: i64,
    pub netns_address: String,
    pub netns_inum: Option<i64>,
    pub zone_id: i64,
    pub status_bits: u64,
    pub translated: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SocketQueuePayloadRecord {
    pub sock_address: String,
    pub direction: String,
    pub skb_address: String,
    pub bytes_len: i64,
    pub text_preview: Option<String>,
    pub sha256: String,
    pub http_start_line: Option<String>,
    pub cri_pod_uid: Option<String>,
    pub cri_pod_name: Option<String>,
    pub cri_pod_namespace: Option<String>,
    pub cri_container_id: Option<String>,
    pub cri_service_hint: Option<String>,
    pub cri_messages: Vec<crate::cri_wire::CriWireMessage>,
    /// Preserved raw queue bytes (up to 64 KiB) for cross-layer cryptographic inspection; omitted from JSON summary.
    #[serde(skip)]
    pub raw_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KernelArpRecord {
    pub neighbour_address: String,
    pub ip_address: String,
    pub mac_address: String,
    pub nud_state: String,
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NetworkScanResult {
    pub sockets: Vec<KernelSocketRecord>,
    pub socket_states: Vec<KernelSocketStateRecord>,
    pub timewait_sockets: Vec<KernelTimewaitRecord>,
    pub conntrack: Vec<ConntrackRecord>,
    pub socket_payloads: Vec<SocketQueuePayloadRecord>,
    pub arp_neighbors: Vec<KernelArpRecord>,
}

fn tcp_state_name(st: u8) -> &'static str {
    match st {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RECV",
        4 => "FIN_WAIT1",
        5 => "FIN_WAIT2",
        6 => "TIME_WAIT",
        7 => "CLOSE",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        12 => "NEW_SYN_RECV",
        _ => "UNKNOWN",
    }
}

fn normalize_ipv4_be(raw_bytes: &[u8]) -> Option<String> {
    if raw_bytes.len() < 4 {
        return None;
    }
    let ip = Ipv4Addr::new(raw_bytes[0], raw_bytes[1], raw_bytes[2], raw_bytes[3]);
    Some(ip.to_string())
}

fn normalize_ipv6(raw_bytes: &[u8]) -> Option<String> {
    if raw_bytes.len() < 16 {
        return None;
    }
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&raw_bytes[..16]).ok()?);
    if let Some(v4) = ip.to_ipv4_mapped() {
        Some(v4.to_string())
    } else {
        Some(ip.to_string())
    }
}

pub fn scan_network(kernel: &LinuxKernel, fds: &[KernelFdRecord]) -> Result<NetworkScanResult> {
    type SockOwner = (Vec<i64>, Option<String>, Option<String>);
    let mut sock_owners: HashMap<u64, SockOwner> = HashMap::new();
    for fd in fds {
        if let Some(ref sk_str) = fd.sk_address {
            if let Ok(sk_va) = u64::from_str_radix(sk_str.trim_start_matches("0x"), 16) {
                let entry = sock_owners.entry(sk_va).or_insert_with(|| {
                    (
                        Vec::new(),
                        Some(fd.file_address.clone()),
                        fd.inode_number.clone(),
                    )
                });
                if !entry.0.contains(&fd.host_pid) {
                    entry.0.push(fd.host_pid);
                }
            }
        }
    }

    let skc_family_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_family")
        .unwrap_or(16);
    let skc_state_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_state")
        .unwrap_or(18);
    let skc_num_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_num")
        .unwrap_or(14);
    let skc_dport_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_dport")
        .unwrap_or(12);
    let skc_daddr_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_daddr")
        .unwrap_or(0);
    let skc_rcv_saddr_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_rcv_saddr")
        .unwrap_or(4);
    let skc_v6_daddr_off = kernel.isf.nested_offset("sock", "__sk_common.skc_v6_daddr");
    let skc_v6_rcv_saddr_off = kernel
        .isf
        .nested_offset("sock", "__sk_common.skc_v6_rcv_saddr");
    let skc_net_off = kernel.isf.nested_offset("sock", "__sk_common.skc_net.net");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let sk_protocol_off = kernel.isf.field_offset("sock", "sk_protocol");
    let rx_head_off = kernel.isf.field_offset("sock", "sk_receive_queue");
    let tx_head_off = kernel.isf.field_offset("sock", "sk_write_queue");
    let unix_peer_off = kernel.isf.field_offset("unix_sock", "peer");
    let unix_addr_off = kernel.isf.field_offset("unix_sock", "addr");
    let uaddr_name_off = kernel.isf.field_offset("unix_address", "name");

    let copied_seq_off = kernel.isf.field_offset("tcp_sock", "copied_seq");
    let rcv_nxt_off = kernel.isf.field_offset("tcp_sock", "rcv_nxt");
    let write_seq_off = kernel.isf.field_offset("tcp_sock", "write_seq");
    let snd_nxt_off = kernel.isf.field_offset("tcp_sock", "snd_nxt");
    let snd_una_off = kernel.isf.field_offset("tcp_sock", "snd_una");
    let snd_wnd_off = kernel.isf.field_offset("tcp_sock", "snd_wnd");
    let packets_out_off = kernel.isf.field_offset("tcp_sock", "packets_out");

    // First discover global TCP sockets (non-TIME_WAIT in ehash, plus LISTEN in lhash2) not in FDs
    let (ehash_sockets, mut timewait_sockets) = scan_tcp_hashinfo(kernel).unwrap_or_default();
    let listen_sockets = scan_tcp_listening(kernel).unwrap_or_default();

    let mut all_sk_addrs: Vec<u64> = sock_owners.keys().copied().collect();
    let mut seen_sk: HashSet<u64> = all_sk_addrs.iter().copied().collect();
    for sk in ehash_sockets.into_iter().chain(listen_sockets) {
        if seen_sk.insert(sk) {
            all_sk_addrs.push(sk);
        }
    }

    let mut sockets = Vec::new();
    let mut socket_states = Vec::new();
    let mut socket_payloads = Vec::new();

    for sk_va in all_sk_addrs {
        let (pids, file_addr, ino_num) = sock_owners
            .get(&sk_va)
            .cloned()
            .unwrap_or_else(|| (Vec::new(), None, None));

        let family_num = kernel.layer.read_u16(sk_va + skc_family_off).unwrap_or(0);
        let state_num = kernel.layer.read_u8(sk_va + skc_state_off).unwrap_or(0);
        let family = match family_num {
            1 => "AF_UNIX",
            2 => "AF_INET",
            10 => "AF_INET6",
            16 => "AF_NETLINK",
            17 => "AF_PACKET",
            _ => "OTHER",
        }
        .to_string();

        let netns_inum = skc_net_off
            .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
            .filter(|&v| is_kvaddr(v))
            .and_then(|net_va| net_inum_off.and_then(|o| kernel.layer.read_u32(net_va + o).ok()))
            .map(|v| v as i64);

        let proto_num = sk_protocol_off
            .and_then(|o| kernel.layer.read_u16(sk_va + o).ok())
            .unwrap_or(6);
        let inet_proto = match proto_num {
            17 => "UDP",
            262 => "TCP",
            _ => "TCP",
        }
        .to_string();

        let (src_ip, src_port, dst_ip, dst_port, protocol) = if family_num == 2 {
            let sport = kernel.layer.read_u16(sk_va + skc_num_off).unwrap_or(0) as i64;
            let dport_be = kernel.layer.read_u16(sk_va + skc_dport_off).unwrap_or(0);
            let dport = u16::from_be(dport_be) as i64;
            let saddr = kernel
                .layer
                .read_u32(sk_va + skc_rcv_saddr_off)
                .unwrap_or(0);
            let daddr = kernel.layer.read_u32(sk_va + skc_daddr_off).unwrap_or(0);
            (
                Some(Ipv4Addr::from(u32::from_be(saddr)).to_string()),
                Some(sport),
                Some(Ipv4Addr::from(u32::from_be(daddr)).to_string()),
                Some(dport),
                inet_proto,
            )
        } else if family_num == 10 {
            let sport = kernel.layer.read_u16(sk_va + skc_num_off).unwrap_or(0) as i64;
            let dport_be = kernel.layer.read_u16(sk_va + skc_dport_off).unwrap_or(0);
            let dport = u16::from_be(dport_be) as i64;
            let sip = skc_v6_rcv_saddr_off
                .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                .and_then(|b| normalize_ipv6(&b));
            let dip = skc_v6_daddr_off
                .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                .and_then(|b| normalize_ipv6(&b));
            (sip, Some(sport), dip, Some(dport), inet_proto)
        } else {
            (None, None, None, None, family.clone())
        };

        let (unix_path, peer_sk_address) = if family_num == 1 {
            let peer = unix_peer_off
                .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
                .filter(|&v| is_kvaddr(v))
                .map(|v| format!("{v:#x}"));
            let upath = unix_addr_off
                .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
                .filter(|&v| is_kvaddr(v))
                .and_then(|ua| {
                    let base = ua + uaddr_name_off.unwrap_or(8);
                    // sockaddr_un: sa_family(2) + sun_path(108)
                    let sun = kernel.layer.read(base + 2, 108).ok()?;
                    if sun.first() == Some(&0) {
                        let rest = &sun[1..];
                        let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                        if nul > 0 {
                            return Some(format!("@{}", String::from_utf8_lossy(&rest[..nul])));
                        }
                        None
                    } else {
                        let nul = sun.iter().position(|&b| b == 0).unwrap_or(sun.len());
                        if nul > 0 {
                            Some(String::from_utf8_lossy(&sun[..nul]).into_owned())
                        } else {
                            None
                        }
                    }
                });
            (upath, peer)
        } else {
            (None, None)
        };

        let state_str = tcp_state_name(state_num).to_string();
        let sock_addr_str = format!("{sk_va:#x}");

        // Recover sk_buff queues when nonempty (bounded cleanly)
        if socket_payloads.len() < 1024 && (rx_head_off.is_some() || tx_head_off.is_some()) {
            if let Some(rx_off) = rx_head_off {
                collect_skb_queue(
                    kernel,
                    sk_va,
                    sk_va + rx_off,
                    "receive",
                    unix_path.as_deref(),
                    &mut socket_payloads,
                );
            }
            if let Some(tx_off) = tx_head_off {
                collect_skb_queue(
                    kernel,
                    sk_va,
                    sk_va + tx_off,
                    "write",
                    unix_path.as_deref(),
                    &mut socket_payloads,
                );
            }
        }

        sockets.push(KernelSocketRecord {
            sock_address: sock_addr_str.clone(),
            file_address: file_addr.clone(),
            inode_number: ino_num.clone(),
            netns_inum,
            family,
            protocol: protocol.clone(),
            state: state_str.clone(),
            src_ip: src_ip.clone(),
            src_port,
            dst_ip: dst_ip.clone(),
            dst_port,
            unix_path,
            peer_sk_address,
            owner_pids: pids.clone(),
        });

        if family_num == 2 || family_num == 10 {
            let copied_seq = copied_seq_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let rcv_nxt = rcv_nxt_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let write_seq = write_seq_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let snd_nxt = snd_nxt_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let snd_una = snd_una_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let snd_wnd = snd_wnd_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;
            let packets_out = packets_out_off
                .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                .unwrap_or(0) as i64;

            socket_states.push(KernelSocketStateRecord {
                sock_address: sock_addr_str,
                file_address: file_addr.clone(),
                protocol,
                state: state_str,
                netns_inum,
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                receive_unread_bytes: (rcv_nxt - copied_seq).max(0),
                send_not_sent_bytes: (write_seq - snd_nxt).max(0),
                send_unacknowledged_bytes: (snd_nxt - snd_una).max(0),
                copied_seq,
                rcv_nxt,
                write_seq,
                snd_nxt,
                snd_una,
                snd_wnd,
                packets_out,
            });
        }
    }

    timewait_sockets.sort_by(|a, b| a.sk_address.cmp(&b.sk_address));
    let conntrack = scan_conntrack(kernel).unwrap_or_default();
    let arp_neighbors = scan_arp_table(kernel).unwrap_or_default();

    Ok(NetworkScanResult {
        sockets,
        socket_states,
        timewait_sockets,
        conntrack,
        socket_payloads,
        arp_neighbors,
    })
}

fn scan_tcp_hashinfo(kernel: &LinuxKernel) -> Result<(Vec<u64>, Vec<KernelTimewaitRecord>)> {
    let hashinfo_va = match kernel.symbol_va("tcp_hashinfo") {
        Some(va) => va,
        None => return Ok((Vec::new(), Vec::new())),
    };
    let ehash_off = kernel
        .isf
        .field_offset("inet_hashinfo", "ehash")
        .unwrap_or(0);
    let ehash_mask_off = kernel
        .isf
        .field_offset("inet_hashinfo", "ehash_mask")
        .unwrap_or(8);
    let ehash_va = kernel.layer.read_u64(hashinfo_va + ehash_off)?;
    let ehash_mask = kernel.layer.read_u32(hashinfo_va + ehash_mask_off)? as usize;
    if !is_kvaddr(ehash_va) || ehash_mask == 0 || ehash_mask > 4_194_304 {
        return Ok((Vec::new(), Vec::new()));
    }

    let bucket_count = ehash_mask + 1;
    let bucket_size = kernel.isf.type_size("inet_ehash_bucket").unwrap_or(8) as usize;
    let table_bytes = kernel.layer.read(ehash_va, bucket_count * bucket_size)?;

    let skc_state_off = kernel
        .isf
        .nested_offset("sock_common", "skc_state")
        .unwrap_or(18);
    let skc_family_off = kernel
        .isf
        .nested_offset("sock_common", "skc_family")
        .unwrap_or(16);
    let skc_num_off = kernel
        .isf
        .nested_offset("sock_common", "skc_num")
        .unwrap_or(14);
    let skc_dport_off = kernel
        .isf
        .nested_offset("sock_common", "skc_dport")
        .unwrap_or(12);
    let skc_daddr_off = kernel
        .isf
        .nested_offset("sock_common", "skc_daddr")
        .unwrap_or(0);
    let skc_rcv_saddr_off = kernel
        .isf
        .nested_offset("sock_common", "skc_rcv_saddr")
        .unwrap_or(4);
    let skc_v6_daddr_off = kernel.isf.nested_offset("sock_common", "skc_v6_daddr");
    let skc_v6_rcv_saddr_off = kernel.isf.nested_offset("sock_common", "skc_v6_rcv_saddr");
    let skc_node_off = kernel
        .isf
        .nested_offset("sock_common", "skc_node")
        .unwrap_or(24);
    let skc_net_off = kernel.isf.nested_offset("sock_common", "skc_net.net");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");
    let tw_substate_off = kernel
        .isf
        .field_offset("inet_timewait_sock", "tw_substate")
        .unwrap_or(0);
    let tw_rcv_nxt_off = kernel.isf.field_offset("tcp_timewait_sock", "tw_rcv_nxt");
    let tw_snd_nxt_off = kernel.isf.field_offset("tcp_timewait_sock", "tw_snd_nxt");

    let mut active_sks = Vec::new();
    let mut timewaits = Vec::new();
    let mut seen = HashSet::new();

    for i in 0..bucket_count {
        let off = i * bucket_size;
        let first = u64::from_le_bytes(table_bytes[off..off + 8].try_into().unwrap());
        if (first & 1) != 0 || !is_kvaddr(first) {
            continue;
        }
        let mut node = first;
        for _ in 0..64 {
            if (node & 1) != 0 || !is_kvaddr(node) {
                break;
            }
            let sk_va = node.wrapping_sub(skc_node_off);
            if !seen.insert(sk_va) {
                break;
            }
            let state = kernel.layer.read_u8(sk_va + skc_state_off).unwrap_or(0);
            if state == 6 {
                let fam = kernel.layer.read_u16(sk_va + skc_family_off).unwrap_or(0);
                let sport = kernel.layer.read_u16(sk_va + skc_num_off).unwrap_or(0) as i64;
                let dport =
                    u16::from_be(kernel.layer.read_u16(sk_va + skc_dport_off).unwrap_or(0)) as i64;
                let (sip, dip) = if fam == 10 {
                    (
                        skc_v6_rcv_saddr_off
                            .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                            .and_then(|b| normalize_ipv6(&b)),
                        skc_v6_daddr_off
                            .and_then(|o| kernel.layer.read(sk_va + o, 16).ok())
                            .and_then(|b| normalize_ipv6(&b)),
                    )
                } else {
                    let saddr = kernel
                        .layer
                        .read_u32(sk_va + skc_rcv_saddr_off)
                        .unwrap_or(0);
                    let daddr = kernel.layer.read_u32(sk_va + skc_daddr_off).unwrap_or(0);
                    (
                        Some(Ipv4Addr::from(u32::from_be(saddr)).to_string()),
                        Some(Ipv4Addr::from(u32::from_be(daddr)).to_string()),
                    )
                };
                let net_va = skc_net_off
                    .and_then(|o| kernel.layer.read_u64(sk_va + o).ok())
                    .filter(|&v| is_kvaddr(v));
                let netns_inum = net_va
                    .and_then(|nv| net_inum_off.and_then(|o| kernel.layer.read_u32(nv + o).ok()))
                    .map(|v| v as i64);
                let tw_substate = kernel.layer.read_u8(sk_va + tw_substate_off).unwrap_or(0) as i64;
                let tw_rcv_nxt = tw_rcv_nxt_off
                    .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                    .unwrap_or(0) as i64;
                let tw_snd_nxt = tw_snd_nxt_off
                    .and_then(|o| kernel.layer.read_u32(sk_va + o).ok())
                    .unwrap_or(0) as i64;

                timewaits.push(KernelTimewaitRecord {
                    sk_address: format!("{sk_va:#x}"),
                    family: if fam == 10 {
                        "AF_INET6".into()
                    } else {
                        "AF_INET".into()
                    },
                    state: "TIME_WAIT".to_string(),
                    src_ip: sip,
                    src_port: Some(sport),
                    dst_ip: dip,
                    dst_port: Some(dport),
                    netns_address: net_va.map(|v| format!("{v:#x}")),
                    netns_inum,
                    tw_substate,
                    tw_rcv_nxt,
                    tw_snd_nxt,
                });
            } else if state != 12 {
                // Skip request_sock (TCP_NEW_SYN_RECV=12); keep full sock entries
                active_sks.push(sk_va);
            }
            node = match kernel.layer.read_u64(node) {
                Ok(v) => v,
                Err(_) => break,
            };
        }
    }

    Ok((active_sks, timewaits))
}

fn scan_tcp_listening(kernel: &LinuxKernel) -> Result<Vec<u64>> {
    let hashinfo_va = match kernel.symbol_va("tcp_hashinfo") {
        Some(va) => va,
        None => return Ok(Vec::new()),
    };
    let lhash2_off = match kernel.isf.field_offset("inet_hashinfo", "lhash2") {
        Some(o) => o,
        None => return Ok(Vec::new()),
    };
    let lhash2_mask_off = match kernel.isf.field_offset("inet_hashinfo", "lhash2_mask") {
        Some(o) => o,
        None => return Ok(Vec::new()),
    };
    let lhash2_va = kernel.layer.read_u64(hashinfo_va + lhash2_off)?;
    let mask = kernel.layer.read_u32(hashinfo_va + lhash2_mask_off)? as usize;
    if !is_kvaddr(lhash2_va) || mask == 0 || mask > 65536 {
        return Ok(Vec::new());
    }
    let bucket_count = mask + 1;
    let bucket_size = kernel.isf.type_size("inet_listen_hashbucket").unwrap_or(16) as usize;
    let head_off = kernel
        .isf
        .field_offset("inet_listen_hashbucket", "head")
        .unwrap_or(8) as usize;
    let skc_node_off = kernel
        .isf
        .nested_offset("sock_common", "skc_node")
        .unwrap_or(24);
    let table_bytes = kernel.layer.read(lhash2_va, bucket_count * bucket_size)?;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for i in 0..bucket_count {
        let base = i * bucket_size + head_off;
        if base + 8 > table_bytes.len() {
            break;
        }
        let mut node = u64::from_le_bytes(table_bytes[base..base + 8].try_into().unwrap());
        for _ in 0..64 {
            if (node & 1) != 0 || !is_kvaddr(node) {
                break;
            }
            let sk_va = node.wrapping_sub(skc_node_off);
            if !seen.insert(sk_va) {
                break;
            }
            out.push(sk_va);
            node = kernel.layer.read_u64(node).unwrap_or(0);
        }
    }
    Ok(out)
}

fn find_module_symbols(
    kernel: &LinuxKernel,
    module_name: &str,
    wanted: &[&str],
) -> HashMap<String, u64> {
    let mut found = HashMap::new();
    for &w in wanted {
        if let Some(va) = kernel.symbol_va(w) {
            found.insert(w.to_string(), va);
        }
    }
    if found.len() == wanted.len() {
        return found;
    }

    let Some(modules_va) = kernel.symbol_va("modules") else {
        return found;
    };
    let list_off = kernel.isf.field_offset("module", "list").unwrap_or(8);
    let name_off = kernel.isf.field_offset("module", "name").unwrap_or(24);
    let kallsyms_off = kernel.isf.field_offset("module", "kallsyms");
    let Some(ks_off) = kallsyms_off else {
        return found;
    };

    let num_sym_off = kernel.isf.field_offset("mod_kallsyms", "num_symtab");
    let symtab_off = kernel.isf.field_offset("mod_kallsyms", "symtab");
    let strtab_off = kernel.isf.field_offset("mod_kallsyms", "strtab");
    let sym_size = kernel
        .isf
        .type_size("elf64_sym")
        .or_else(|| kernel.isf.type_size("Elf64_Sym"))
        .unwrap_or(24);

    let mut cur = kernel.layer.read_u64(modules_va).unwrap_or(0);
    let mut seen = HashSet::new();
    for _ in 0..2048 {
        if cur == modules_va || !is_kvaddr(cur) || !seen.insert(cur) {
            break;
        }
        let mod_va = cur.wrapping_sub(list_off);
        let name = kernel
            .layer
            .read_cstring(mod_va + name_off, 64)
            .unwrap_or_default();
        if name == module_name {
            if let (Some(n_off), Some(t_off), Some(s_off)) = (num_sym_off, symtab_off, strtab_off) {
                if let Ok(ks_va) = kernel.layer.read_u64(mod_va + ks_off) {
                    if is_kvaddr(ks_va) {
                        let count = kernel.layer.read_u32(ks_va + n_off).unwrap_or(0) as usize;
                        let table = kernel.layer.read_u64(ks_va + t_off).unwrap_or(0);
                        let strings = kernel.layer.read_u64(ks_va + s_off).unwrap_or(0);
                        if count > 0 && count <= 200_000 && is_kvaddr(table) && is_kvaddr(strings) {
                            if let Ok(raw_syms) =
                                kernel.layer.read(table, count * (sym_size as usize))
                            {
                                for chunk in raw_syms.chunks_exact(sym_size as usize) {
                                    let st_name =
                                        u32::from_le_bytes(chunk[0..4].try_into().unwrap()) as u64;
                                    let st_value =
                                        u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                                    if st_value != 0 && st_name < 16 * 1024 * 1024 {
                                        if let Ok(sym_name) =
                                            kernel.layer.read_cstring(strings + st_name, 128)
                                        {
                                            if wanted.contains(&sym_name.as_str()) {
                                                found.insert(sym_name, st_value);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
        cur = kernel.layer.read_u64(cur).unwrap_or(0);
    }
    found
}

pub fn scan_conntrack(kernel: &LinuxKernel) -> Result<Vec<ConntrackRecord>> {
    let syms = find_module_symbols(
        kernel,
        "nf_conntrack",
        &["nf_conntrack_hash", "nf_conntrack_htable_size"],
    );
    let (Some(&hash_sym_va), Some(&size_sym_va)) = (
        syms.get("nf_conntrack_hash"),
        syms.get("nf_conntrack_htable_size"),
    ) else {
        return Ok(Vec::new());
    };

    let base = kernel.layer.read_u64(hash_sym_va).unwrap_or(0);
    let buckets = kernel.layer.read_u32(size_sym_va).unwrap_or(0) as usize;
    if !is_kvaddr(base) || buckets == 0 || buckets > 524_288 {
        return Ok(Vec::new());
    }

    let Some(tuple_hash_sz) = kernel.isf.type_size("nf_conntrack_tuple_hash") else {
        return Ok(Vec::new());
    };
    let th_hnnode_off = kernel
        .isf
        .field_offset("nf_conntrack_tuple_hash", "hnnode")
        .unwrap_or(0);
    let th_tuple_off = kernel
        .isf
        .field_offset("nf_conntrack_tuple_hash", "tuple")
        .unwrap_or(16);
    let conn_tuplehash_off = kernel.isf.field_offset("nf_conn", "tuplehash").unwrap_or(0);
    let conn_net_off = kernel.isf.nested_offset("nf_conn", "ct_net.net");
    let conn_zone_off = kernel.isf.nested_offset("nf_conn", "zone.id");
    let conn_status_off = kernel.isf.field_offset("nf_conn", "status");
    let net_inum_off = kernel.isf.nested_offset("net", "ns.inum");

    let t_src_l3_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "src.l3num")
        .unwrap_or(18);
    let t_dst_proto_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.protonum")
        .unwrap_or(38);
    let t_dst_dir_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.dir")
        .unwrap_or(39);
    let t_src_u3_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "src.u3")
        .unwrap_or(0);
    let t_dst_u3_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.u3")
        .unwrap_or(20);
    let t_src_port_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "src.u.all")
        .unwrap_or(16);
    let t_dst_port_off = kernel
        .isf
        .nested_offset("nf_conntrack_tuple", "dst.u.all")
        .unwrap_or(36);

    let decode_tuple = |tup_va: u64| -> Option<(String, String, i64, String, i64)> {
        let fam = kernel.layer.read_u16(tup_va + t_src_l3_off).ok()?;
        if fam != 2 && fam != 10 {
            return None;
        }
        let proto = kernel.layer.read_u8(tup_va + t_dst_proto_off).ok()?;
        if proto != 6 && proto != 17 {
            return None;
        }
        let sz = if fam == 2 { 4 } else { 16 };
        let src_raw = kernel.layer.read(tup_va + t_src_u3_off, sz).ok()?;
        let dst_raw = kernel.layer.read(tup_va + t_dst_u3_off, sz).ok()?;
        let src_ip = if fam == 2 {
            normalize_ipv4_be(&src_raw)?
        } else {
            normalize_ipv6(&src_raw)?
        };
        let dst_ip = if fam == 2 {
            normalize_ipv4_be(&dst_raw)?
        } else {
            normalize_ipv6(&dst_raw)?
        };
        let sport = u16::from_be(kernel.layer.read_u16(tup_va + t_src_port_off).ok()?) as i64;
        let dport = u16::from_be(kernel.layer.read_u16(tup_va + t_dst_port_off).ok()?) as i64;
        Some((
            if proto == 6 { "tcp" } else { "udp" }.to_string(),
            src_ip,
            sport,
            dst_ip,
            dport,
        ))
    };

    let mut out = Vec::new();
    let mut seen_ct = HashSet::new();

    for first in (0..buckets).step_by(512) {
        let take = (buckets - first).min(512);
        let Ok(raw) = kernel.layer.read(base + (first as u64) * 8, take * 8) else {
            continue;
        };
        for chunk in raw.chunks_exact(8) {
            let mut ptr = u64::from_le_bytes(chunk.try_into().unwrap());
            let mut visited = HashSet::new();
            for _ in 0..128 {
                if ptr == 0 || (ptr & 1) != 0 || !is_kvaddr(ptr) || !visited.insert(ptr) {
                    break;
                }
                let th_va = ptr.wrapping_sub(th_hnnode_off);
                let dir = kernel
                    .layer
                    .read_u8(th_va + th_tuple_off + t_dst_dir_off)
                    .unwrap_or(255) as u64;
                if dir > 1 {
                    break;
                }
                let ct_va = th_va
                    .wrapping_sub(conn_tuplehash_off)
                    .wrapping_sub(dir * tuple_hash_sz);
                let next_ptr = kernel.layer.read_u64(ptr).unwrap_or(1);

                if seen_ct.insert(ct_va) {
                    let orig_tup = ct_va + conn_tuplehash_off + th_tuple_off;
                    let reply_tup = ct_va + conn_tuplehash_off + tuple_hash_sz + th_tuple_off;
                    if let (Some(orig), Some(reply)) =
                        (decode_tuple(orig_tup), decode_tuple(reply_tup))
                    {
                        let net_va = conn_net_off
                            .and_then(|o| kernel.layer.read_u64(ct_va + o).ok())
                            .filter(|&v| is_kvaddr(v))
                            .unwrap_or(0);
                        let netns_inum = if is_kvaddr(net_va) {
                            net_inum_off
                                .and_then(|o| kernel.layer.read_u32(net_va + o).ok())
                                .map(|v| v as i64)
                        } else {
                            None
                        };
                        let zone_id = conn_zone_off
                            .and_then(|o| kernel.layer.read_u16(ct_va + o).ok())
                            .unwrap_or(0) as i64;
                        let status_bits = conn_status_off
                            .and_then(|o| kernel.layer.read_u64(ct_va + o).ok())
                            .unwrap_or(0);
                        let translated = !(orig.0 == reply.0
                            && orig.1 == reply.3
                            && orig.2 == reply.4
                            && orig.3 == reply.1
                            && orig.4 == reply.2);

                        out.push(ConntrackRecord {
                            ct_address: format!("{ct_va:#x}"),
                            protocol: orig.0,
                            orig_src_ip: orig.1,
                            orig_src_port: orig.2,
                            orig_dst_ip: orig.3,
                            orig_dst_port: orig.4,
                            reply_src_ip: reply.1,
                            reply_src_port: reply.2,
                            reply_dst_ip: reply.3,
                            reply_dst_port: reply.4,
                            netns_address: format!("{net_va:#x}"),
                            netns_inum,
                            zone_id,
                            status_bits,
                            translated,
                        });
                    }
                }
                ptr = next_ptr;
            }
        }
    }

    Ok(out)
}

fn collect_skb_queue(
    kernel: &LinuxKernel,
    sk_va: u64,
    head_va: u64,
    direction: &str,
    unix_path: Option<&str>,
    out: &mut Vec<SocketQueuePayloadRecord>,
) {
    let qlen_off = kernel
        .isf
        .field_offset("sk_buff_head", "qlen")
        .unwrap_or(16);
    let qlen = kernel.layer.read_u32(head_va + qlen_off).unwrap_or(0);
    if qlen == 0 || qlen > 4096 {
        return;
    }

    let len_off = kernel.isf.field_offset("sk_buff", "len").unwrap_or(112);
    let data_len_off = kernel
        .isf
        .field_offset("sk_buff", "data_len")
        .unwrap_or(116);
    let head_off = kernel.isf.field_offset("sk_buff", "head");
    let data_off = kernel.isf.field_offset("sk_buff", "data");
    let tail_off = kernel.isf.field_offset("sk_buff", "tail");
    let end_off = kernel.isf.field_offset("sk_buff", "end");
    let (Some(h_off), Some(d_off), Some(t_off), Some(e_off)) =
        (head_off, data_off, tail_off, end_off)
    else {
        return;
    };

    let nr_frags_off = kernel
        .isf
        .field_offset("skb_shared_info", "nr_frags")
        .unwrap_or(1);
    let frags_off = kernel.isf.field_offset("skb_shared_info", "frags");
    let page_size = kernel.isf.type_size("page").unwrap_or(64);
    let bv_page_off = kernel.isf.field_offset("bio_vec", "bv_page").unwrap_or(0);
    let bv_len_off = kernel.isf.field_offset("bio_vec", "bv_len").unwrap_or(8);
    let bv_offset_off = kernel
        .isf
        .field_offset("bio_vec", "bv_offset")
        .unwrap_or(12);
    let frag_size = kernel.isf.type_size("bio_vec").unwrap_or(16);

    let mut cur = kernel.layer.read_u64(head_va).unwrap_or(0);
    let mut seen = HashSet::new();
    for _ in 0..64 {
        if cur == head_va || !is_kvaddr(cur) || !seen.insert(cur) {
            break;
        }
        let next = kernel.layer.read_u64(cur).unwrap_or(head_va);
        let total_len = kernel.layer.read_u32(cur + len_off).unwrap_or(0);
        let data_len = kernel.layer.read_u32(cur + data_len_off).unwrap_or(0);
        if total_len > 0 && total_len <= 16 * 1024 * 1024 && data_len <= total_len {
            let linear_len = (total_len - data_len).min(65536) as usize;
            let skb_head = kernel.layer.read_u64(cur + h_off).unwrap_or(0);
            let skb_data = kernel.layer.read_u64(cur + d_off).unwrap_or(0);
            let skb_tail = kernel.layer.read_u32(cur + t_off).unwrap_or(0) as u64;
            let skb_end = kernel.layer.read_u32(cur + e_off).unwrap_or(0) as u64;

            if is_kvaddr(skb_head)
                && is_kvaddr(skb_data)
                && skb_data >= skb_head
                && skb_data <= skb_head + skb_tail
                && skb_tail <= skb_end
            {
                let mut payload = Vec::new();
                if linear_len > 0 {
                    if let Ok(lin) = kernel.layer.read(skb_data, linear_len) {
                        payload.extend_from_slice(&lin);
                    }
                }
                if data_len > 0 {
                    if let Some(f_off) = frags_off {
                        let shinfo = skb_head + skb_end;
                        let nr_frags =
                            kernel.layer.read_u8(shinfo + nr_frags_off).unwrap_or(0) as usize;
                        for fi in 0..nr_frags.min(17) {
                            let f_va = shinfo + f_off + (fi as u64) * frag_size;
                            let bv_page = kernel.layer.read_u64(f_va + bv_page_off).unwrap_or(0);
                            let bv_len =
                                kernel.layer.read_u32(f_va + bv_len_off).unwrap_or(0) as usize;
                            let bv_off =
                                kernel.layer.read_u32(f_va + bv_offset_off).unwrap_or(0) as u64;
                            if is_kvaddr(bv_page)
                                && bv_page >= kernel.vmemmap_base
                                && bv_len > 0
                                && bv_len <= 65536
                            {
                                let pfn = (bv_page - kernel.vmemmap_base) / page_size;
                                let phys = (pfn << 12) + bv_off;
                                if let Ok(fb) = kernel.case.read_physical(phys, bv_len.min(32768)) {
                                    payload.extend_from_slice(&fb);
                                }
                            }
                        }
                    }
                }
                if !payload.is_empty() {
                    let sha256 = hex::encode(Sha256::digest(&payload));
                    let printable: String = payload
                        .iter()
                        .take(512)
                        .map(|&b| {
                            if (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    let text_preview = Some(printable.clone());
                    let http_start_line = extract_http_start_line(&payload);
                    let (mut cri_uid, mut cri_name, mut cri_ns, mut cri_cid) =
                        extract_cri_hints(&payload);
                    let cri_messages =
                        crate::cri_wire::decode_cri_wire_messages(&payload, unix_path);
                    let mut cri_service_hint = None;
                    for msg in &cri_messages {
                        if cri_service_hint.is_none() {
                            cri_service_hint = match (&msg.service, &msg.method) {
                                (Some(s), Some(m)) => Some(format!("{s}/{m}")),
                                (None, Some(m)) => Some(m.clone()),
                                (Some(s), None) => Some(s.clone()),
                                (None, None) => None,
                            };
                        }
                        if cri_uid.is_none() {
                            cri_uid = msg.pod_uid.clone();
                        }
                        if cri_name.is_none() {
                            cri_name = msg.pod_name.clone();
                        }
                        if cri_ns.is_none() {
                            cri_ns = msg.pod_namespace.clone();
                        }
                        if cri_cid.is_none() {
                            cri_cid = msg
                                .container_id
                                .clone()
                                .or_else(|| msg.pod_sandbox_id.clone());
                        }
                    }

                    out.push(SocketQueuePayloadRecord {
                        sock_address: format!("{sk_va:#x}"),
                        direction: direction.to_string(),
                        skb_address: format!("{cur:#x}"),
                        bytes_len: payload.len() as i64,
                        text_preview,
                        sha256,
                        http_start_line,
                        cri_pod_uid: cri_uid,
                        cri_pod_name: cri_name,
                        cri_pod_namespace: cri_ns,
                        cri_container_id: cri_cid,
                        cri_service_hint,
                        cri_messages,
                        raw_bytes: payload[..payload.len().min(65_536)].to_vec(),
                    });
                }
            }
        }
        cur = next;
    }
}

fn extract_http_start_line(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&data[..data.len().min(512)]);
    let line = text.lines().next()?.trim();
    if line.starts_with("HTTP/1.")
        || ((line.starts_with("GET ")
            || line.starts_with("POST ")
            || line.starts_with("PUT ")
            || line.starts_with("DELETE "))
            && line.contains("HTTP/1."))
    {
        Some(line.to_string())
    } else {
        None
    }
}

fn extract_cri_hints(
    data: &[u8],
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let text = String::from_utf8_lossy(&data[..data.len().min(4096)]);
    if !(text.contains("runtime.v1.") || text.contains("containerd") || text.contains("Sandbox")) {
        return (None, None, None, None);
    }
    let mut pod_uid = None;
    let mut pod_name = None;
    let mut pod_ns = None;
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_') {
        if tok.len() == 36 && tok.chars().filter(|&c| c == '-').count() == 4 && pod_uid.is_none() {
            pod_uid = Some(tok.to_string());
        } else if (tok == "default" || tok == "kube-system") && pod_ns.is_none() {
            pod_ns = Some(tok.to_string());
        } else if (tok.ends_with("-pod") || tok.contains("frontend") || tok.contains("backend"))
            && pod_name.is_none()
        {
            pod_name = Some(tok.to_string());
        }
    }
    (pod_uid, pod_name, pod_ns, None)
}

fn scan_arp_table(kernel: &LinuxKernel) -> Result<Vec<KernelArpRecord>> {
    let arp_va = match kernel.symbol_va("arp_tbl") {
        Some(va) => va,
        None => return Ok(Vec::new()),
    };
    let nht_off = kernel.isf.field_offset("neigh_table", "nht").unwrap_or(0);
    let nht_va = kernel.layer.read_u64(arp_va + nht_off)?;
    if !is_kvaddr(nht_va) {
        return Ok(Vec::new());
    }
    let hash_buckets_off = kernel
        .isf
        .field_offset("neigh_hash_table", "hash_buckets")
        .unwrap_or(0);
    let hash_shift_off = kernel
        .isf
        .field_offset("neigh_hash_table", "hash_shift")
        .unwrap_or(8);
    let buckets_va = kernel.layer.read_u64(nht_va + hash_buckets_off)?;
    let hash_shift = kernel
        .layer
        .read_u32(nht_va + hash_shift_off)
        .unwrap_or(0)
        .min(12);
    let num_buckets = 1usize << hash_shift;
    if !is_kvaddr(buckets_va) {
        return Ok(Vec::new());
    }

    let next_off = kernel.isf.field_offset("neighbour", "next").unwrap_or(0);
    let nud_state_off = kernel
        .isf
        .field_offset("neighbour", "nud_state")
        .unwrap_or(0);
    let ha_off = kernel.isf.field_offset("neighbour", "ha").unwrap_or(0);
    let primary_key_off = kernel
        .isf
        .field_offset("neighbour", "primary_key")
        .unwrap_or(0);
    let dev_off = kernel.isf.field_offset("neighbour", "dev").unwrap_or(0);
    let dev_name_off = kernel.isf.field_offset("net_device", "name").unwrap_or(0);

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for i in 0..num_buckets {
        let mut cur = kernel
            .layer
            .read_u64(buckets_va + (i as u64) * 8)
            .unwrap_or(0);
        for _ in 0..64 {
            if !is_kvaddr(cur) || !seen.insert(cur) {
                break;
            }
            let nud = kernel.layer.read_u8(cur + nud_state_off).unwrap_or(0);
            let ip_raw = kernel.layer.read_u32(cur + primary_key_off).unwrap_or(0);
            let ip = Ipv4Addr::from(u32::from_be(ip_raw)).to_string();
            let ha = kernel
                .layer
                .read(cur + ha_off, 6)
                .unwrap_or_else(|_| vec![0; 6]);
            let mac = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                ha[0], ha[1], ha[2], ha[3], ha[4], ha[5]
            );
            let dev_va = kernel.layer.read_u64(cur + dev_off).unwrap_or(0);
            let iface = if is_kvaddr(dev_va) {
                kernel.layer.read_cstring(dev_va + dev_name_off, 16).ok()
            } else {
                None
            };

            let nud_str = match nud {
                0x02 => "REACHABLE",
                0x04 => "STALE",
                0x08 => "DELAY",
                0x10 => "PROBE",
                0x40 => "PERMANENT",
                _ => "OTHER",
            }
            .to_string();

            out.push(KernelArpRecord {
                neighbour_address: format!("{cur:#x}"),
                ip_address: ip,
                mac_address: mac,
                nud_state: nud_str,
                interface: iface,
            });

            cur = kernel.layer.read_u64(cur + next_off).unwrap_or(0);
        }
    }

    Ok(out)
}
