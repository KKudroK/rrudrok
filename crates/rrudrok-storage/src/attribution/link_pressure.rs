//! Compare a local sFlow agent's sampled ingress traffic with counters for the same interface.
//! sFlow v5, standard (enterprise 0) flow and counter samples only.
use super::Finding;
use rrudrok_kernel::KernelAnalysisReport;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

struct Words<'a>(&'a [u8]);
impl<'a> Words<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn word(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn long(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn record(&mut self) -> Option<(u32, Words<'a>)> {
        let tag = self.word()?;
        let len = self.word()? as usize;
        let b = self.take(len)?;
        self.take((4 - len % 4) % 4)?;
        Some((tag, Words(b)))
    }
}
#[derive(Default)]
struct Sample {
    speed: u64,
    octets: u64,
    drops: u32,
    flows: Vec<(Ipv4Addr, Ipv4Addr, u64)>,
}
struct Datagram {
    agent: Ipv4Addr,
    sub: u32,
    seq: u32,
    time: u32,
    interfaces: BTreeMap<u32, Sample>,
}
fn decode(raw: &[u8]) -> Option<Datagram> {
    let mut d = Words(raw);
    if d.word()? != 5 || d.word()? != 1 {
        return None;
    }
    let mut packet = Datagram {
        agent: d.word()?.into(),
        sub: d.word()?,
        seq: d.word()?,
        time: d.word()?,
        interfaces: BTreeMap::new(),
    };
    for _ in 0..d.word()? {
        let (ty, mut v) = d.record()?;
        if !matches!(ty, 1 | 2) {
            continue;
        }
        v.word()?;
        let iface = v.word()?;
        if iface == 0 || iface >> 24 != 0 {
            continue;
        }
        let rate = if ty == 1 {
            let rate = v.word()?;
            v.take(8)?;
            let input = v.word()?;
            v.word()?;
            if input != iface || rate == 0 {
                continue;
            }
            rate
        } else {
            0
        };
        for _ in 0..v.word()? {
            let (format, mut r) = v.record()?;
            if ty == 2 && format == 1 {
                if r.0.len() != 88 || r.word()? != iface {
                    continue;
                }
                r.word()?;
                let speed = r.long()?;
                r.word()?;
                let status = r.word()?;
                let octets = r.long()?;
                r.take(12)?;
                let drops = r.word()?;
                if status & 3 != 3 || speed == 0 {
                    continue;
                }
                let s = packet.interfaces.entry(iface).or_default();
                if s.speed != 0 {
                    return None;
                }
                s.speed = speed;
                s.octets = octets;
                s.drops = drops;
            } else if ty == 1 && format == 3 && r.0.len() == 32 {
                let bytes = r.word()?;
                let proto = r.word()?;
                let src = Ipv4Addr::from(r.word()?);
                let dst = Ipv4Addr::from(r.word()?);
                let sport = r.word()?;
                let dport = r.word()?;
                if proto == 17
                    && sport == 53
                    && dport > 1023
                    && (512..=65535).contains(&bytes)
                    && src != dst
                    && !dst.is_multicast()
                    && !dst.is_unspecified()
                {
                    packet.interfaces.entry(iface).or_default().flows.push((
                        src,
                        dst,
                        u64::from(bytes) * u64::from(rate),
                    ));
                }
            }
        }
    }
    d.0.is_empty().then_some(packet)
}
fn pressure(a: &Datagram, b: &Datagram) -> Vec<(u32, Ipv4Addr, usize, u64, u32)> {
    let mut found = Vec::new();
    let Some(ms) = b
        .time
        .checked_sub(a.time)
        .filter(|ms| (1000..=30000).contains(ms))
    else {
        return found;
    };
    if a.agent != b.agent || a.sub != b.sub || a.seq.checked_add(1) != Some(b.seq) {
        return found;
    }
    for (iface, after) in &b.interfaces {
        let Some(before) = a.interfaces.get(iface) else {
            continue;
        };
        let Some(bytes) = after.octets.checked_sub(before.octets).filter(|n| *n > 0) else {
            continue;
        };
        let Some(drops) = after.drops.checked_sub(before.drops).filter(|n| *n > 0) else {
            continue;
        };
        if before.speed != after.speed
            || before.speed == 0
            || u128::from(bytes) * 8000 < u128::from(ms) * u128::from(before.speed) * 9 / 10
        {
            continue;
        }
        let mut groups: BTreeMap<_, (BTreeSet<_>, u64)> = BTreeMap::new();
        for (src, dst, n) in &after.flows {
            let (sources, total) = groups.entry(*dst).or_default();
            sources.insert(*src);
            *total = total.saturating_add(*n)
        }
        for (dst, (sources, sampled)) in groups {
            if sources.len() >= 16 && u128::from(sampled) * 10 >= u128::from(bytes) * 8 {
                found.push((*iface, dst, sources.len(), bytes, drops));
            }
        }
    }
    found
}
pub(super) fn collect(report: &KernelAnalysisReport, out: &mut Vec<Finding>) {
    for p in report.processes.iter().filter(|p| {
        p.comm == "hsflowd"
            && p.exe_path
                .as_deref()
                .is_some_and(|v| v.rsplit('/').next() == Some("hsflowd"))
    }) {
        for fd in report
            .fds
            .iter()
            .filter(|fd| fd.process_key == p.process_key)
        {
            let Some(sk) = fd.sk_address.as_deref() else {
                continue;
            };
            let agent_sock = report
                .network
                .sockets
                .iter()
                .find(|s| s.sock_address == sk && s.protocol.eq_ignore_ascii_case("UDP"));
            let collector_sock = agent_sock.and_then(|ag| {
                let dst_ip = ag.dst_ip.as_deref().filter(|s| !s.is_empty())?;
                let dst_port = ag.dst_port.filter(|&p| p > 0)?;
                let mut peers = report.network.sockets.iter().filter(|s| {
                    s.sock_address != sk
                        && s.netns_inum == ag.netns_inum
                        && s.protocol.eq_ignore_ascii_case("UDP")
                        && s.src_ip.as_deref() == Some(dst_ip)
                        && s.src_port == Some(dst_port)
                        && s.dst_port.is_none_or(|p| {
                            p == 0 || (Some(p) == ag.src_port && s.dst_ip == ag.src_ip)
                        })
                });
                let one = peers.next()?;
                peers.next().is_none().then_some(one)
            });
            let mut seen_skbs = BTreeSet::new();
            let mut packets = Vec::new();
            for pkt in &report.network.socket_payloads {
                let matched = (pkt.sock_address == sk && pkt.direction == "write")
                    || collector_sock.is_some_and(|cs| {
                        pkt.sock_address == cs.sock_address && pkt.direction == "receive"
                    });
                if !matched || pkt.raw_bytes.len() as i64 != pkt.bytes_len {
                    continue;
                }
                if !seen_skbs.insert((&pkt.sock_address, &pkt.skb_address)) {
                    continue;
                }
                if let Some(d) = decode(&pkt.raw_bytes) {
                    packets.push((d, &pkt.skb_address))
                }
            }
            packets.sort_by_key(|(d, _)| (d.agent, d.sub, d.seq));
            for pair in packets.windows(2) {
                let [(a, first), (b, last)] = pair else {
                    continue;
                };
                for (iface, dst, sources, bytes, drops) in pressure(a, b) {
                    let mut basis = json!({"source":"local_sflow_agent","boot_id":report.boot_id,"fd":fd.fd,"process_key":p.process_key,"socket":sk,"agent":a.agent,"interface":iface,"destination":dst,"sources":sources,"interval_ms":b.time-a.time,"input_bytes":bytes,"discarded":drops,"first_packet":first,"last_packet":last});
                    if let Some(cs) = collector_sock {
                        basis["collector_socket"] = json!(cs.sock_address);
                    }
                    out.push(Finding{kind:"sampled_link_pressure",actor:p.process_key.clone(),subject:dst.to_string(),summary:"Sampled DNS-source UDP traffic coincided with saturated ingress and interface discards.".into(),basis});
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn samples_must_show_load_discards_and_traffic_concentration_together() {
        let packet = |seq: u32, octets: u64, drops: u32| {
            let flows = (1..=16)
                .map(|i| (Ipv4Addr::new(10, 1, 0, i), Ipv4Addr::new(10, 2, 1, 1), 8000))
                .collect();
            Datagram {
                agent: Ipv4Addr::LOCALHOST,
                sub: 0,
                seq,
                time: seq * 1000,
                interfaces: BTreeMap::from([(
                    2,
                    Sample {
                        speed: 1_000_000,
                        octets,
                        drops,
                        flows,
                    },
                )]),
            }
        };
        let first = packet(5, 98, 1);
        let last = packet(6, 120098, 12);
        assert_eq!(pressure(&first, &last).len(), 1);
        for other in [
            packet(7, 120098, 12),
            packet(6, 1000, 12),
            packet(6, 120098, 1),
        ] {
            assert!(pressure(&first, &other).is_empty());
        }
        let mut same = packet(6, 120098, 12);
        same.interfaces.get_mut(&2).unwrap().flows.truncate(1);
        assert!(pressure(&first, &same).is_empty());
    }
    #[test]
    fn wire_counters_use_matching_source_index_and_operational_interface() {
        fn words(values: &[u32]) -> Vec<u8> {
            values.iter().flat_map(|x| x.to_be_bytes()).collect()
        }
        let mut generic = words(&[3, 6, 0, 1_000_000, 1, 3, 0, 120000, 4, 5, 6, 7]);
        generic.resize(88, 0);
        let mut sample = words(&[5, 3, 1, 1, 88]);
        sample.extend(generic);
        let mut datagram = words(&[5, 1, 0x0a000001, 1, 3, 12340, 1, 2, sample.len() as u32]);
        datagram.extend(sample);
        let record = decode(&datagram).unwrap();
        let s = &record.interfaces[&3];
        assert_eq!((s.speed, s.octets, s.drops), (1_000_000, 120000, 7));
        datagram.pop();
        assert!(decode(&datagram).is_none());
    }
    #[test]
    fn truncated_datagrams_do_not_supply_counters() {
        assert!(decode(&[0, 0, 0, 5]).is_none());
    }
}
