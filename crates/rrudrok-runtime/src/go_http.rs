//! HTTP/1 and crypto/tls state relationships read from typed Go memory, never string proximity.
use super::*;
use rrudrok_core::tls_crypto::{
    cipher_suite_name, tls_version_label, TlsAeadMode, TlsHalfConnState,
};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
struct Cursor {
    addr: u64,
    typ: u64,
}

fn resolve(core: &ElfCore, cat: &TypeCatalog, mut c: Cursor) -> Option<Cursor> {
    for _ in 0..8 {
        let ty = cat.types.get(&c.typ)?;
        match ty.kind {
            KIND_PTR => {
                c = Cursor {
                    addr: core.read_u64(c.addr)?,
                    typ: ty.elem,
                };
            }
            KIND_INTERFACE => {
                let tab = core.read_u64(c.addr)?;
                let concrete = if let Some(&(_, concrete)) = cat.itabs.get(&tab) {
                    concrete
                } else if cat.types.contains_key(&tab) {
                    // Empty interface (`any` / eface) stores *abi.Type directly in word 0.
                    tab
                } else {
                    return None;
                };
                let t = cat.types.get(&concrete)?;
                // Non-pointer direct interfaces are not network/crypto pointer objects.
                if t.kind != KIND_PTR {
                    return None;
                }
                c = Cursor {
                    addr: core.read_u64(c.addr + 8)?,
                    typ: t.elem,
                };
            }
            _ => return (c.addr != 0 && core.find_mapping(c.addr)?.is_readable()).then_some(c),
        }
    }
    None
}

fn field(core: &ElfCore, cat: &TypeCatalog, c: Cursor, name: &str) -> Option<Cursor> {
    let c = resolve(core, cat, c)?;
    let ty = cat.types.get(&c.typ)?;
    if ty.kind != KIND_STRUCT {
        return None;
    }
    let f = ty.fields.iter().find(|f| f.name == name)?;
    Some(Cursor {
        addr: c.addr.checked_add(f.offset)?,
        typ: f.typ,
    })
}

fn path(core: &ElfCore, cat: &TypeCatalog, mut c: Cursor, names: &[&str]) -> Option<Cursor> {
    for name in names {
        c = field(core, cat, c, name)?;
    }
    Some(c)
}

fn string(core: &ElfCore, cat: &TypeCatalog, c: Cursor, name: &str) -> Option<String> {
    let f = field(core, cat, c, name)?;
    (cat.types.get(&f.typ)?.kind == KIND_STRING).then(|| read_go_string(core, f.addr))?
}

fn endpoint(core: &ElfCore, cat: &TypeCatalog, c: Cursor) -> Option<String> {
    let c = resolve(core, cat, c)?;
    let tname = cat.types.get(&c.typ)?.name.as_str();
    match tname {
        "net.UnixAddr" => {
            let name = string(core, cat, c, "Name")?;
            if name.is_empty() {
                return None;
            }
            if name.starts_with('@') {
                return Some(format!("unix:{name}"));
            }
            let net = string(core, cat, c, "Net")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unix".to_string());
            Some(format!("{net}://{name}"))
        }
        "net.TCPAddr" | "net.UDPAddr" | "net.IPAddr" => {
            let ip = field(core, cat, c, "IP")?;
            let ptr = core.read_u64(ip.addr)?;
            let len = core.read_u64(ip.addr + 8)?;
            let ip = match len {
                4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    <[u8; 4]>::try_from(core.read_virt(ptr, 4)?).ok()?,
                )),
                16 => {
                    let v = std::net::Ipv6Addr::from(
                        <[u8; 16]>::try_from(core.read_virt(ptr, 16)?).ok()?,
                    );
                    v.to_ipv4_mapped()
                        .map(std::net::IpAddr::V4)
                        .unwrap_or(std::net::IpAddr::V6(v))
                }
                _ => return None,
            };
            if tname == "net.IPAddr" {
                return Some(ip.to_string());
            }
            let port = core.read_u64(field(core, cat, c, "Port")?.addr)?;
            if !(1..=65535).contains(&port) {
                return None;
            }
            let sa = std::net::SocketAddr::new(ip, port as u16).to_string();
            if tname == "net.UDPAddr" {
                Some(format!("udp://{sa}"))
            } else {
                Some(sa)
            }
        }
        _ => None,
    }
}

pub(super) struct HttpAndCriRecovery {
    pub requests: Vec<Value>,
    pub clients: Vec<Value>,
    pub cri_objects: Vec<Value>,
    pub tls_sessions: Vec<Value>,
}

fn is_tls_conn_type_name(name: &str) -> bool {
    name == "tls.Conn" || name == "crypto/tls.Conn" || name.ends_with("/tls.Conn")
}

fn read_byte_array(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    exact_len: usize,
) -> Option<Vec<u8>> {
    let ty = cat.types.get(&c.typ)?;
    if ty.kind != KIND_ARRAY || ty.size < exact_len as u64 {
        return None;
    }
    core.read_virt(c.addr, exact_len)
}

fn read_byte_slice(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    max_len: usize,
) -> Option<Vec<u8>> {
    let ty = cat.types.get(&c.typ)?;
    if ty.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(c.addr)?;
    let len = core.read_u64(c.addr + 8)?;
    if len == 0 || ptr == 0 || len > 262_144 {
        return None;
    }
    core.read_virt(ptr, (len as usize).min(max_len))
}

fn read_u32_array_or_slice(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    min_bytes: usize,
) -> Option<Vec<u8>> {
    let ty = cat.types.get(&c.typ)?;
    match ty.kind {
        KIND_ARRAY => {
            if ty.size < min_bytes as u64 {
                return None;
            }
            core.read_virt(c.addr, min_bytes)
        }
        KIND_SLICE => {
            let ptr = core.read_u64(c.addr)?;
            let len = core.read_u64(c.addr + 8)?;
            if ptr == 0 || len > 4096 || len.saturating_mul(4) < min_bytes as u64 {
                return None;
            }
            core.read_virt(ptr, min_bytes)
        }
        _ => None,
    }
}

fn extract_aes_keys(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    depth: usize,
) -> Option<Vec<Vec<u8>>> {
    if depth > 6 {
        return None;
    }
    let resolved = resolve(core, cat, c)?;
    let ty = cat.types.get(&resolved.typ)?;
    if ty.kind != KIND_STRUCT {
        return None;
    }

    if let (Some(rf), Some(ef)) = (
        field(core, cat, resolved, "rounds"),
        field(core, cat, resolved, "enc"),
    ) {
        let rounds = match cat.types.get(&rf.typ).map(|t| t.size) {
            Some(4) => core.read_u32(rf.addr).map(u64::from)?,
            _ => core.read_u64(rf.addr)?,
        };
        let key_len = match rounds {
            10 => 16usize,
            12 => 24usize,
            14 => 32usize,
            _ => return None,
        };
        let raw = read_u32_array_or_slice(core, cat, ef, key_len)?;
        if raw.len() != key_len || raw.iter().all(|&b| b == 0) {
            return None;
        }
        let mut swapped = Vec::with_capacity(key_len);
        for chunk in raw.chunks_exact(4) {
            swapped.extend_from_slice(&[chunk[3], chunk[2], chunk[1], chunk[0]]);
        }
        let mut candidates = vec![raw];
        if swapped != candidates[0] {
            candidates.push(swapped);
        }
        return Some(candidates);
    }

    for f in &ty.fields {
        let Some(fty) = cat.types.get(&f.typ) else {
            continue;
        };
        if !matches!(fty.kind, KIND_STRUCT | KIND_PTR | KIND_INTERFACE) {
            continue;
        }
        let sub = Cursor {
            addr: resolved.addr.checked_add(f.offset)?,
            typ: f.typ,
        };
        if let Some(found) = extract_aes_keys(core, cat, sub, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn extract_chacha_key(
    core: &ElfCore,
    cat: &TypeCatalog,
    c: Cursor,
    depth: usize,
) -> Option<Vec<u8>> {
    if depth > 4 {
        return None;
    }
    let resolved = resolve(core, cat, c)?;
    let ty = cat.types.get(&resolved.typ)?;
    if ty.kind != KIND_STRUCT {
        return None;
    }
    if ty.name.contains("chacha20poly1305") && !ty.name.contains("xchacha") {
        if let Some(kf) = field(core, cat, resolved, "key") {
            let key = read_byte_array(core, cat, kf, 32)?;
            if key.iter().any(|&b| b != 0) {
                return Some(key);
            }
        }
    }
    for f in &ty.fields {
        let Some(fty) = cat.types.get(&f.typ) else {
            continue;
        };
        if !matches!(fty.kind, KIND_STRUCT | KIND_PTR | KIND_INTERFACE) {
            continue;
        }
        let sub = Cursor {
            addr: resolved.addr.checked_add(f.offset)?,
            typ: f.typ,
        };
        if let Some(found) = extract_chacha_key(core, cat, sub, depth + 1) {
            return Some(found);
        }
    }
    None
}

fn extract_half_conn_state(
    core: &ElfCore,
    cat: &TypeCatalog,
    hc_cur: Cursor,
    fallback_vers: Option<u16>,
    cipher_suite: Option<u16>,
) -> Option<(TlsHalfConnState, Option<String>)> {
    let hc = resolve(core, cat, hc_cur)?;
    let version = field(core, cat, hc, "version")
        .and_then(|f| read_u16(core, f.addr))
        .filter(|&v| v != 0)
        .or(fallback_vers)?;
    let seq_bytes = field(core, cat, hc, "seq").and_then(|f| read_byte_array(core, cat, f, 8))?;
    let seq = u64::from_be_bytes(<[u8; 8]>::try_from(seq_bytes.as_slice()).ok()?);
    let traffic_secret_hex = field(core, cat, hc, "trafficSecret")
        .and_then(|f| read_byte_slice(core, cat, f, 128))
        .filter(|b| !b.is_empty())
        .map(hex::encode);

    let wrapper = field(core, cat, hc, "cipher").and_then(|c| resolve(core, cat, c))?;
    let wrapper_name = cat.types.get(&wrapper.typ)?.name.as_str();
    let short_name = wrapper_name.rsplit('.').next().unwrap_or(wrapper_name);

    let (mode, nonce_material, key_candidates) = match short_name {
        "prefixNonceAEAD" => {
            let nonce12 = field(core, cat, wrapper, "nonce")
                .and_then(|f| read_byte_array(core, cat, f, 12))?;
            let aead = field(core, cat, wrapper, "aead")?;
            let keys = extract_aes_keys(core, cat, aead, 0)?;
            (TlsAeadMode::PrefixNonceAesGcm, nonce12[..4].to_vec(), keys)
        }
        "xorNonceAEAD" => {
            let mask = field(core, cat, wrapper, "nonceMask")
                .and_then(|f| read_byte_array(core, cat, f, 12))?;
            let aead = field(core, cat, wrapper, "aead")?;
            if let Some(chacha_key) = extract_chacha_key(core, cat, aead, 0) {
                (
                    TlsAeadMode::XorNonceChaCha20Poly1305,
                    mask,
                    vec![chacha_key],
                )
            } else {
                let keys = extract_aes_keys(core, cat, aead, 0)?;
                (TlsAeadMode::XorNonceAesGcm, mask, keys)
            }
        }
        _ => return None,
    };

    Some((
        TlsHalfConnState {
            tls_version: version,
            cipher_suite,
            mode,
            key_candidates,
            nonce_material,
            seq,
        },
        traffic_secret_hex,
    ))
}

fn read_bytes_buffer_unread(core: &ElfCore, cat: &TypeCatalog, buf_cur: Cursor) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, buf_cur)?;
    let slice_f = field(core, cat, resolved, "buf")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let len = core.read_u64(slice_f.addr + 8)?;
    let off = field(core, cat, resolved, "off")
        .and_then(|f| core.read_u64(f.addr))
        .unwrap_or(0);
    if ptr == 0 || (off as i64) < 0 || off >= len || len > 262_144 {
        return None;
    }
    let avail = ((len - off) as usize).min(65_536);
    let slice_va = ptr.checked_add(off)?;
    core.read_virt(slice_va, avail)
}

fn read_bytes_reader_unread(core: &ElfCore, cat: &TypeCatalog, rdr_cur: Cursor) -> Option<Vec<u8>> {
    let resolved = resolve(core, cat, rdr_cur)?;
    let slice_f = field(core, cat, resolved, "s")?;
    if cat.types.get(&slice_f.typ)?.kind != KIND_SLICE {
        return None;
    }
    let ptr = core.read_u64(slice_f.addr)?;
    let len = core.read_u64(slice_f.addr + 8)?;
    let idx = field(core, cat, resolved, "i")
        .and_then(|f| core.read_u64(f.addr))
        .unwrap_or(0);
    if ptr == 0 || (idx as i64) < 0 || idx >= len || len > 262_144 {
        return None;
    }
    let avail = ((len - idx) as usize).min(65_536);
    let slice_va = ptr.checked_add(idx)?;
    core.read_virt(slice_va, avail)
}

struct ConnDetails {
    conn_kind: String,
    fd: Option<u64>,
    local_endpoint: Option<String>,
    remote_endpoint: Option<String>,
    tls: Option<Value>,
}

fn extract_conn_details(core: &ElfCore, cat: &TypeCatalog, mut cur: Cursor) -> Option<ConnDetails> {
    let mut tls: Option<Value> = None;
    for _ in 0..4 {
        let resolved = resolve(core, cat, cur)?;
        let ty = cat.types.get(&resolved.typ)?;
        let tname = ty.name.as_str();
        if tname == "tls.Conn" || tname.ends_with("/tls.Conn") {
            let is_client = field(core, cat, resolved, "isClient")
                .and_then(|f| read_u8(core, f.addr))
                .map(|b| b != 0);
            let server_name = string(core, cat, resolved, "serverName")
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    field(core, cat, resolved, "config")
                        .and_then(|cfg| string(core, cat, cfg, "ServerName"))
                        .filter(|s| !s.is_empty())
                });
            let vers = field(core, cat, resolved, "vers").and_then(|f| read_u16(core, f.addr));
            let cipher_suite =
                field(core, cat, resolved, "cipherSuite").and_then(|f| read_u16(core, f.addr));
            let handshakes = field(core, cat, resolved, "handshakes")
                .and_then(|f| core.read_u64(f.addr))
                .map(|v| v as i64);
            tls = Some(json!({
                "is_client": is_client,
                "server_name": server_name,
                "tls_version": vers.map(|v| format!("{v:#x}")),
                "cipher_suite": cipher_suite.map(|v| format!("{v:#x}")),
                "handshakes": handshakes,
                "tls_conn_address": format!("{:#x}", resolved.addr),
            }));
            if let Some(inner) = field(core, cat, resolved, "conn") {
                cur = inner;
                continue;
            }
            return Some(ConnDetails {
                conn_kind: tname.to_string(),
                fd: None,
                local_endpoint: None,
                remote_endpoint: None,
                tls,
            });
        }

        let is_net_conn = matches!(tname, "net.TCPConn" | "net.UnixConn" | "net.UDPConn");
        let netfd = if tname == "net.netFD" {
            Some(resolved)
        } else if is_net_conn {
            path(core, cat, resolved, &["conn", "fd"]).and_then(|c| resolve(core, cat, c))
        } else {
            return tls.map(|t| ConnDetails {
                conn_kind: tname.to_string(),
                fd: None,
                local_endpoint: None,
                remote_endpoint: None,
                tls: Some(t),
            });
        };

        let fd = netfd
            .and_then(|c| path(core, cat, c, &["pfd", "Sysfd"]))
            .and_then(|c| core.read_u64(c.addr))
            .filter(|&n| n < 1 << 20);
        let local = netfd
            .and_then(|c| field(core, cat, c, "laddr"))
            .and_then(|c| endpoint(core, cat, c));
        let remote = netfd
            .and_then(|c| field(core, cat, c, "raddr"))
            .and_then(|c| endpoint(core, cat, c));
        let conn_kind = if tls.is_some() {
            format!("tls+{tname}")
        } else {
            tname.to_string()
        };
        return Some(ConnDetails {
            conn_kind,
            fd,
            local_endpoint: local,
            remote_endpoint: remote,
            tls,
        });
    }
    None
}

fn find_stack_refs(
    core: &ElfCore,
    stacks: &[(u64, u64, u64, u64)],
    needles: &[u64],
) -> Vec<(u64, Vec<u64>)> {
    let mut matched = Vec::new();
    for &(goid, lo, hi, sp) in stacks {
        if sp < lo || sp >= hi || hi - sp > 256 << 10 {
            continue;
        }
        let Some(bytes) = core.read_virt(sp, (hi - sp) as usize) else {
            continue;
        };
        let mut found_for_g = vec![Vec::new(); needles.len()];
        for (i, b) in bytes.chunks_exact(8).enumerate() {
            let word = u64::from_le_bytes(b.try_into().unwrap());
            for (ni, &target) in needles.iter().enumerate() {
                if word == target {
                    found_for_g[ni].push(sp + i as u64 * 8);
                }
            }
        }
        if found_for_g.iter().all(|v| !v.is_empty()) {
            let flat: Vec<u64> = found_for_g.into_iter().flatten().collect();
            matched.push((goid, flat));
        }
    }
    matched
}

fn decode_http_headers(core: &ElfCore, cat: &TypeCatalog, req: Cursor) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(hdr_f) = field(core, cat, req, "Header") else {
        return out;
    };
    let Some(hdr_ty) = cat.types.get(&hdr_f.typ) else {
        return out;
    };
    if hdr_ty.kind != KIND_MAP {
        return out;
    }
    let Some(map_va) = core.read_u64(hdr_f.addr) else {
        return out;
    };
    if map_va == 0 {
        return out;
    }
    let mut guard = DecodeGuard::new();
    let entries = decode_swiss_map(core, cat, hdr_ty, map_va, 0, &mut guard);
    for entry in entries.into_iter().take(24) {
        let Some(k) = entry.get("key").and_then(|v| v.as_str()) else {
            continue;
        };
        let val = entry.get("value").cloned().unwrap_or(Value::Null);
        let first_str = match &val {
            Value::Array(arr) => arr.first().and_then(|v| v.as_str()).map(|s| s.to_string()),
            Value::String(s) => Some(s.clone()),
            _ => None,
        };
        if let Some(sv) = first_str {
            if !sv.is_empty() {
                out.insert(k.to_string(), json!(sv));
            }
        }
    }
    out
}

fn extract_request_url(core: &ElfCore, cat: &TypeCatalog, req: Cursor) -> Option<String> {
    let url_cur = field(core, cat, req, "URL").and_then(|c| resolve(core, cat, c))?;
    let scheme = string(core, cat, url_cur, "Scheme").unwrap_or_default();
    let host = string(core, cat, url_cur, "Host").unwrap_or_default();
    let path_str = string(core, cat, url_cur, "Path").unwrap_or_default();
    let query = string(core, cat, url_cur, "RawQuery").unwrap_or_default();
    if scheme.is_empty() && host.is_empty() && path_str.is_empty() {
        return None;
    }
    let mut full = if !scheme.is_empty() || !host.is_empty() {
        format!("{scheme}://{host}{path_str}")
    } else {
        path_str
    };
    if !query.is_empty() {
        full.push('?');
        full.push_str(&query);
    }
    Some(full)
}

pub(super) fn recover_all(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    extra_tls_addrs: &[u64],
) -> HttpAndCriRecovery {
    let (requests, server_req_addrs, server_conn_fds, mut all_tls_addrs) =
        recover_server_requests(core, cat, objects, stacks);
    let (clients, client_tls_addrs) = recover_http_clients(
        core,
        cat,
        objects,
        stacks,
        &server_req_addrs,
        &server_conn_fds,
        &all_tls_addrs,
        extra_tls_addrs,
    );
    all_tls_addrs.extend(client_tls_addrs);
    for o in objects {
        if is_tls_conn_type_name(&o.type_name) {
            all_tls_addrs.insert(o.address);
        }
    }
    all_tls_addrs.extend(extra_tls_addrs.iter().copied());
    let tls_sessions = recover_tls_sessions(core, cat, stacks, &all_tls_addrs);
    let cri_objects = recover_cri_objects(core, cat, objects, stacks);
    HttpAndCriRecovery {
        requests,
        clients,
        cri_objects,
        tls_sessions,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn recover(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
) -> Vec<Value> {
    recover_all(core, cat, objects, stacks, &[]).requests
}

fn recover_server_requests(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
) -> (Vec<Value>, HashSet<u64>, HashSet<u64>, HashSet<u64>) {
    let mut server_req_addrs = HashSet::new();
    let mut server_conn_fds = HashSet::new();
    let mut tls_addrs_seen = HashSet::new();
    let Some(response_ty) = cat
        .types
        .values()
        .find(|t| t.name == "http.response" && t.kind == KIND_STRUCT)
    else {
        return (
            Vec::new(),
            server_req_addrs,
            server_conn_fds,
            tls_addrs_seen,
        );
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for obj in objects.iter().filter(|o| o.type_name == "http.response") {
        if !seen.insert(obj.address) {
            continue;
        }
        let response = Cursor {
            addr: obj.address,
            typ: response_ty.addr,
        };
        let Some(req) = field(core, cat, response, "req").and_then(|c| resolve(core, cat, c))
        else {
            continue;
        };
        if cat.types.get(&req.typ).map(|t| t.name.as_str()) != Some("http.Request") {
            continue;
        }
        let Some(method) = string(core, cat, req, "Method").filter(|m| {
            !m.is_empty() && m.len() <= 32 && m.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        }) else {
            continue;
        };
        let uri = string(core, cat, req, "RequestURI");
        let Some(conn) = field(core, cat, response, "conn").and_then(|c| resolve(core, cat, c))
        else {
            continue;
        };
        if cat.types.get(&conn.typ).map(|t| t.name.as_str()) != Some("http.conn") {
            continue;
        }
        server_req_addrs.insert(req.addr);
        let current = path(core, cat, conn, &["curReq", "v"]).and_then(|c| core.read_u64(c.addr));
        let proto = string(core, cat, req, "Proto");
        let active = current == Some(response.addr)
            && matches!(proto.as_deref(), Some("HTTP/1.0" | "HTTP/1.1"));
        let rwc = field(core, cat, conn, "rwc");
        let conn_details = rwc.and_then(|c| extract_conn_details(core, cat, c));
        if let Some(ref cd) = conn_details {
            if let Some(fd) = cd.fd {
                server_conn_fds.insert(fd);
            }
            if let Some(addr) = cd
                .tls
                .as_ref()
                .and_then(|t| t.get("tls_conn_address"))
                .and_then(|v| v.as_str())
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            {
                tls_addrs_seen.insert(addr);
            }
        }
        let fd = conn_details.as_ref().and_then(|c| c.fd);
        let local = conn_details.as_ref().and_then(|c| c.local_endpoint.clone());
        let remote = conn_details
            .as_ref()
            .and_then(|c| c.remote_endpoint.clone());
        let tls = conn_details.as_ref().and_then(|c| c.tls.clone());
        let mut refs = Vec::new();
        if active {
            for &(goid, lo, hi, sp) in stacks {
                if sp < lo || sp >= hi || hi - sp > 256 << 10 {
                    continue;
                }
                let Some(bytes) = core.read_virt(sp, (hi - sp) as usize) else {
                    continue;
                };
                let mut req_slots = Vec::new();
                let mut response_slots = Vec::new();
                for (i, b) in bytes.chunks_exact(8).enumerate() {
                    let word = u64::from_le_bytes(b.try_into().unwrap());
                    if word == req.addr {
                        req_slots.push(format!("{:#x}", sp + i as u64 * 8));
                    }
                    if word == response.addr {
                        response_slots.push(format!("{:#x}", sp + i as u64 * 8));
                    }
                }
                if !req_slots.is_empty() && !response_slots.is_empty() {
                    refs.push(json!({"goid":goid,"request_slots":req_slots,"response_slots":response_slots}));
                }
            }
        }
        let goid = (refs.len() == 1).then(|| refs[0]["goid"].clone());
        let mut rec = json!({
            "request_address":format!("{:#x}",req.addr),"response_address":format!("{:#x}",response.addr),
            "connection_address":format!("{:#x}",conn.addr),"current_response":current.map(|a|format!("{a:#x}")),
            "request_state":if active {"current"} else {"not_current"},"method":method,"uri":uri,
            "host":string(core,cat,req,"Host"),"protocol":proto,"request_remote":string(core,cat,req,"RemoteAddr"),
            "fd":if active {fd} else {None},"observed_fd":fd,"local_endpoint":local,"remote_endpoint":remote,
            "goid":goid,"stack_references":refs,
            "goroutine_basis":"unique active-stack references to both request and response; not execution history or GC pointer-map proof",
            "basis":"abi.Type field offsets: http.response.req/conn -> http.conn.curReq.v/rwc -> (optional tls.Conn) -> net.TCPConn/UnixConn.conn.fd -> net.netFD.pfd.Sysfd/laddr/raddr",
            "execution_history":false
        });
        if let Some(t) = tls {
            rec["tls"] = t;
        }
        if let Some(ref cd) = conn_details {
            rec["conn_kind"] = json!(cd.conn_kind);
        }
        out.push(rec);
    }
    (out, server_req_addrs, server_conn_fds, tls_addrs_seen)
}

#[allow(clippy::too_many_arguments)]
fn recover_http_clients(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
    server_req_addrs: &HashSet<u64>,
    server_conn_fds: &HashSet<u64>,
    server_tls_addrs: &HashSet<u64>,
    extra_tls_addrs: &[u64],
) -> (Vec<Value>, HashSet<u64>) {
    let mut out = Vec::new();
    let mut seen_persist = HashSet::new();
    let mut seen_req = HashSet::new();
    let mut seen_tls = server_tls_addrs.clone();
    let mut client_fds_emitted = HashSet::new();

    let req_ty = cat
        .types
        .values()
        .find(|t| t.name == "http.Request" && t.kind == KIND_STRUCT);
    let persist_ty = cat
        .types
        .values()
        .find(|t| t.name == "http.persistConn" && t.kind == KIND_STRUCT);
    let tls_ty = cat
        .types
        .values()
        .find(|t| (t.name == "tls.Conn" || t.name == "crypto/tls.Conn") && t.kind == KIND_STRUCT);

    // Pre-collect outbound client `http.Request` candidates (distinct from server `http.response.req`).
    let mut client_reqs: Vec<Cursor> = Vec::new();
    if let Some(rty) = req_ty {
        for obj in objects.iter().filter(|o| o.type_name == "http.Request") {
            if server_req_addrs.contains(&obj.address) || !seen_req.insert(obj.address) {
                continue;
            }
            let cur = Cursor {
                addr: obj.address,
                typ: rty.addr,
            };
            let method = string(core, cat, cur, "Method").unwrap_or_default();
            if method.is_empty()
                || method.len() > 32
                || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
            {
                continue;
            }
            // Server requests carry RequestURI or RemoteAddr; client requests carry URL.Host / URL.Path.
            let url_opt = extract_request_url(core, cat, cur);
            let req_uri = string(core, cat, cur, "RequestURI").unwrap_or_default();
            let req_remote = string(core, cat, cur, "RemoteAddr").unwrap_or_default();
            if url_opt.is_some() || (req_uri.is_empty() && req_remote.is_empty()) {
                client_reqs.push(cur);
            }
        }
    }

    let mut matched_reqs = HashSet::new();

    if let Some(pty) = persist_ty {
        for obj in objects.iter().filter(|o| o.type_name == "http.persistConn") {
            if !seen_persist.insert(obj.address) {
                continue;
            }
            let pcur = Cursor {
                addr: obj.address,
                typ: pty.addr,
            };
            let cd =
                field(core, cat, pcur, "conn").and_then(|c| extract_conn_details(core, cat, c));
            let Some(details) = cd else {
                continue;
            };
            if let Some(taddr) = details
                .tls
                .as_ref()
                .and_then(|t| t.get("tls_conn_address"))
                .and_then(|v| v.as_str())
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            {
                seen_tls.insert(taddr);
            }
            if let Some(fd) = details.fd {
                client_fds_emitted.insert(fd);
            }

            let persist_stacks = find_stack_refs(core, stacks, &[obj.address]);
            let persist_goid = (persist_stacks.len() == 1).then(|| persist_stacks[0].0);

            // Match an outbound `http.Request` referenced alongside this persistConn on a goroutine stack.
            let mut linked_req: Option<(Cursor, Option<u64>)> = None;
            for &rc in &client_reqs {
                let both = find_stack_refs(core, stacks, &[obj.address, rc.addr]);
                if both.len() == 1 {
                    linked_req = Some((rc, Some(both[0].0)));
                    break;
                }
            }
            let (method, url_str, host, headers, req_addr, goid, state) =
                if let Some((rc, rg)) = linked_req {
                    matched_reqs.insert(rc.addr);
                    let m = string(core, cat, rc, "Method");
                    let u = extract_request_url(core, cat, rc);
                    let h = string(core, cat, rc, "Host");
                    let hdrs = decode_http_headers(core, cat, rc);
                    (
                        m,
                        u,
                        h,
                        if hdrs.is_empty() {
                            None
                        } else {
                            Some(Value::Object(hdrs))
                        },
                        Some(format!("{:#x}", rc.addr)),
                        rg.or(persist_goid),
                        "current",
                    )
                } else {
                    (None, None, None, None, None, persist_goid, "retained")
                };

            let mut rec = json!({
                "record_kind": "http_persist_conn",
                "connection_address": format!("{:#x}", obj.address),
                "request_address": req_addr,
                "request_state": state,
                "conn_kind": details.conn_kind,
                "method": method,
                "url": url_str,
                "host": host,
                "headers": headers,
                "fd": details.fd,
                "observed_fd": details.fd,
                "local_endpoint": details.local_endpoint,
                "remote_endpoint": details.remote_endpoint,
                "tls": details.tls,
                "goid": goid,
                "basis": "net/http.persistConn.conn -> (optional tls.Conn) -> net.TCPConn/UnixConn.conn.fd",
                "execution_history": false,
            });
            if rec["tls"].is_null() {
                if let Some(obj) = rec.as_object_mut() {
                    obj.remove("tls");
                }
            }
            out.push(rec);
        }
    }

    // Standalone unmatched outbound `http.Request` objects
    for rc in client_reqs {
        if matched_reqs.contains(&rc.addr) {
            continue;
        }
        let req_stacks = find_stack_refs(core, stacks, &[rc.addr]);
        let goid = (req_stacks.len() == 1).then(|| req_stacks[0].0);
        let hdrs = decode_http_headers(core, cat, rc);
        let url_str = extract_request_url(core, cat, rc);
        let host = string(core, cat, rc, "Host");
        let method = string(core, cat, rc, "Method");
        out.push(json!({
            "record_kind": "http_client_request",
            "connection_address": Value::Null,
            "request_address": format!("{:#x}", rc.addr),
            "request_state": if goid.is_some() { "current" } else { "retained" },
            "method": method,
            "url": url_str,
            "host": host,
            "headers": if hdrs.is_empty() { Value::Null } else { Value::Object(hdrs) },
            "fd": Value::Null,
            "observed_fd": Value::Null,
            "local_endpoint": Value::Null,
            "remote_endpoint": Value::Null,
            "goid": goid,
            "basis": "net/http.Request outbound client struct + URL/Header map decode",
            "execution_history": false,
        }));
    }

    // Standalone active `tls.Conn` client/custom TLS sessions not already covered above
    if let Some(tty) = tls_ty {
        let candidate_tls_addrs: BTreeSet<u64> = objects
            .iter()
            .filter(|o| is_tls_conn_type_name(&o.type_name))
            .map(|o| o.address)
            .chain(extra_tls_addrs.iter().copied())
            .collect();
        for addr in candidate_tls_addrs {
            if !seen_tls.insert(addr) {
                continue;
            }
            let cur = Cursor {
                addr,
                typ: tty.addr,
            };
            let Some(details) = extract_conn_details(core, cat, cur) else {
                continue;
            };
            let Some(fd) = details.fd else {
                continue;
            };
            if server_conn_fds.contains(&fd) || client_fds_emitted.contains(&fd) {
                continue;
            }
            let tls_stacks = find_stack_refs(core, stacks, &[addr]);
            let goid = (tls_stacks.len() == 1).then(|| tls_stacks[0].0);
            out.push(json!({
                "record_kind": "tls_conn",
                "connection_address": format!("{addr:#x}"),
                "request_state": if goid.is_some() { "current" } else { "retained" },
                "conn_kind": details.conn_kind,
                "fd": Some(fd),
                "observed_fd": Some(fd),
                "local_endpoint": details.local_endpoint,
                "remote_endpoint": details.remote_endpoint,
                "tls": details.tls,
                "goid": goid,
                "basis": "crypto/tls.Conn -> underlying net.TCPConn/UnixConn.conn.fd -> net.netFD",
                "execution_history": false,
            }));
        }
    }

    (out, seen_tls)
}

fn recover_tls_sessions(
    core: &ElfCore,
    cat: &TypeCatalog,
    stacks: &[(u64, u64, u64, u64)],
    tls_addrs: &HashSet<u64>,
) -> Vec<Value> {
    let Some(tty) = cat
        .types
        .values()
        .find(|t| is_tls_conn_type_name(&t.name) && t.kind == KIND_STRUCT)
    else {
        return Vec::new();
    };
    let mut sorted: Vec<u64> = tls_addrs.iter().copied().collect();
    sorted.sort_unstable();
    let mut out = Vec::new();
    for addr in sorted {
        let cur = Cursor {
            addr,
            typ: tty.addr,
        };
        let Some(resolved) = resolve(core, cat, cur) else {
            continue;
        };
        let details = extract_conn_details(core, cat, resolved);
        let is_client = field(core, cat, resolved, "isClient")
            .and_then(|f| read_u8(core, f.addr))
            .map(|b| b != 0);
        let vers = field(core, cat, resolved, "vers")
            .and_then(|f| read_u16(core, f.addr))
            .filter(|&v| (0x0301..=0x0304).contains(&v));
        let cipher_suite = field(core, cat, resolved, "cipherSuite")
            .and_then(|f| read_u16(core, f.addr))
            .filter(|&c| c != 0);
        let server_name = string(core, cat, resolved, "serverName")
            .filter(|s| !s.is_empty())
            .or_else(|| {
                field(core, cat, resolved, "config")
                    .and_then(|cfg| string(core, cat, cfg, "ServerName"))
                    .filter(|s| !s.is_empty())
            });
        let alpn = string(core, cat, resolved, "clientProtocol").filter(|s| !s.is_empty());
        let handshakes = field(core, cat, resolved, "handshakes")
            .and_then(|f| core.read_u64(f.addr))
            .map(|v| v as i64);

        let in_state = field(core, cat, resolved, "in")
            .and_then(|hc| extract_half_conn_state(core, cat, hc, vers, cipher_suite));
        let out_state = field(core, cat, resolved, "out")
            .and_then(|hc| extract_half_conn_state(core, cat, hc, vers, cipher_suite));
        let raw_input = field(core, cat, resolved, "rawInput")
            .and_then(|b| read_bytes_buffer_unread(core, cat, b));
        let unread_input = field(core, cat, resolved, "input")
            .and_then(|r| read_bytes_reader_unread(core, cat, r));

        if in_state.is_none()
            && out_state.is_none()
            && raw_input.is_none()
            && unread_input.is_none()
        {
            continue;
        }

        let tls_stacks = find_stack_refs(core, stacks, &[addr]);
        let goid = (tls_stacks.len() == 1).then(|| tls_stacks[0].0);

        let mut rec = json!({
            "tls_conn_address": format!("{addr:#x}"),
            "is_client": is_client,
            "vers": vers,
            "tls_version_label": vers.map(tls_version_label),
            "cipher_suite": cipher_suite,
            "cipher_suite_name": cipher_suite.and_then(cipher_suite_name),
            "server_name": server_name,
            "alpn": alpn,
            "handshakes": handshakes,
            "goid": goid,
            "conn_kind": details.as_ref().map(|d| d.conn_kind.clone()),
            "fd": details.as_ref().and_then(|d| d.fd),
            "local_endpoint": details.as_ref().and_then(|d| d.local_endpoint.clone()),
            "remote_endpoint": details.as_ref().and_then(|d| d.remote_endpoint.clone()),
        });
        if let Some((st, ts_hex)) = in_state {
            rec["in_cipher"] = serde_json::to_value(st).unwrap_or(Value::Null);
            if let Some(hex_s) = ts_hex {
                rec["in_traffic_secret_hex"] = Value::String(hex_s);
            }
        }
        if let Some((st, ts_hex)) = out_state {
            rec["out_cipher"] = serde_json::to_value(st).unwrap_or(Value::Null);
            if let Some(hex_s) = ts_hex {
                rec["out_traffic_secret_hex"] = Value::String(hex_s);
            }
        }
        if let Some(raw) = raw_input {
            rec["raw_input_hex"] = Value::String(hex::encode(raw));
        }
        if let Some(inp) = unread_input {
            rec["unread_input_hex"] = Value::String(hex::encode(inp));
        }
        out.push(rec);
    }
    out
}

fn recover_cri_objects(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for obj in objects {
        let short = obj.type_name.rsplit('.').next().unwrap_or(&obj.type_name);
        let cri_kind = match short {
            "ExecSyncRequest"
            | "ExecSyncResponse"
            | "ExecRequest"
            | "RunPodSandboxRequest"
            | "CreateContainerRequest"
            | "StopContainerRequest"
            | "RemoveContainerRequest"
            | "StartContainerRequest" => short,
            _ => continue,
        };
        if !seen.insert(obj.address) {
            continue;
        }
        let Some(map_obj) = obj.fields.as_ref().and_then(|v| v.as_object()) else {
            continue;
        };
        let refs = find_stack_refs(core, stacks, &[obj.address]);
        let goid = (refs.len() == 1).then(|| refs[0].0);
        let container_id = map_obj
            .get("ContainerId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let pod_sandbox_id = map_obj
            .get("PodSandboxId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let mut cmd: Vec<String> = map_obj
            .get("Cmd")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let timeout_sec = map_obj.get("Timeout").and_then(|v| v.as_i64());
        let exit_code = map_obj.get("ExitCode").and_then(|v| v.as_i64());
        let stdout_preview = map_obj
            .get("Stdout")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(256).collect::<String>());
        let stderr_preview = map_obj
            .get("Stderr")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(256).collect::<String>());

        let (mut pod_uid, mut pod_name, mut pod_ns, mut cname, mut image) =
            (None, None, None, None, None);
        if let Some(cfg) = map_obj.get("Config").and_then(|v| v.as_object()) {
            if let Some(meta) = cfg.get("Metadata").and_then(|v| v.as_object()) {
                let mname = meta
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let muid = meta
                    .get("Uid")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                let mns = meta
                    .get("Namespace")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                if cri_kind == "RunPodSandboxRequest" {
                    pod_name = mname;
                    pod_uid = muid;
                    pod_ns = mns;
                } else {
                    cname = mname;
                }
            }
            if let Some(img) = cfg.get("Image").and_then(|v| v.as_object()) {
                image = img
                    .get("Image")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
            }
            if cmd.is_empty() {
                if let Some(arr) = cfg.get("Command").and_then(|v| v.as_array()) {
                    cmd.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())));
                }
                if let Some(arr) = cfg.get("Args").and_then(|v| v.as_array()) {
                    cmd.extend(arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())));
                }
            }
        }
        let _ = cat;
        out.push(json!({
            "address": format!("{:#x}", obj.address),
            "holder": obj.holder,
            "type_name": obj.type_name,
            "cri_method_kind": cri_kind,
            "container_id": container_id,
            "pod_sandbox_id": pod_sandbox_id,
            "pod_uid": pod_uid,
            "pod_name": pod_name,
            "pod_namespace": pod_ns,
            "container_name": cname,
            "image": image,
            "cmd": cmd,
            "timeout_sec": timeout_sec,
            "exit_code": exit_code,
            "exit_code_basis": if exit_code.is_some() { Some("go_struct_field") } else { None },
            "stdout_preview": stdout_preview,
            "stderr_preview": stderr_preview,
            "goid": goid,
            "basis": "abi.Type CRI runtime.v1 Go struct decode",
            "execution_history": false,
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::NamedTempFile, TypeCatalog, Vec<GoDecodedObject>) {
        let mut mem = vec![0u8; 0x6000];
        fn word(m: &mut [u8], a: usize, v: u64) {
            m[a - 0x10000..a - 0x10000 + 8].copy_from_slice(&v.to_le_bytes());
        }
        fn string(m: &mut [u8], a: usize, p: usize, s: &str) {
            word(m, a, p as u64);
            word(m, a + 8, s.len() as u64);
            m[p - 0x10000..p - 0x10000 + s.len()].copy_from_slice(s.as_bytes());
        }
        for (response, request) in [(0x10100, 0x10200), (0x10120, 0x10280)] {
            word(&mut mem, response, 0x10300);
            word(&mut mem, response + 8, request as u64);
            string(&mut mem, request, 0x13000, "GET");
            string(&mut mem, request + 16, 0x13010, "/same-text");
            string(&mut mem, request + 32, 0x13030, "peer");
            string(&mut mem, request + 48, 0x13040, "HTTP/1.1");
            string(&mut mem, request + 64, 0x13060, "10.0.0.2:4567");
        }
        for (a, v) in [
            (0x10300, 0x15000),
            (0x10308, 0x10400),
            (0x10340, 0x10100),
            (0x10400, 0x10500),
            (0x10500, 5),
            (0x10508, 0x15020),
            (0x10510, 0x10600),
            (0x10518, 0x15020),
            (0x10520, 0x10700),
            (0x10600, 0x14000),
            (0x10608, 4),
            (0x10610, 4),
            (0x10618, 8080),
            (0x10700, 0x14010),
            (0x10708, 4),
            (0x10710, 4),
            (0x10718, 4567),
            (0x11010, 0x10200),
            (0x11018, 0x10100),
            (0x11210, 0x10200),
            (0x11218, 0x10100),
        ] {
            word(&mut mem, a, v);
        }
        mem[0x4000..0x4004].copy_from_slice(&[10, 0, 0, 1]);
        mem[0x4010..0x4014].copy_from_slice(&[10, 0, 0, 2]);
        let mut elf = vec![0u8; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        for (off, value) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let mut types = HashMap::new();
        let mut add = |id, name: &str, kind, elem, fields: Vec<(&str, u64, u64)>| {
            types.insert(
                id,
                AbiTypeInfo {
                    addr: id,
                    size: 128,
                    ptr_bytes: 8,
                    tflag: 0,
                    _align: 8,
                    kind_raw: kind,
                    kind,
                    name: name.into(),
                    elem,
                    array_len: 0,
                    map_layout: None,
                    fields: fields
                        .into_iter()
                        .map(|(n, t, o)| AbiStructField {
                            name: n.into(),
                            typ: t,
                            offset: o,
                        })
                        .collect(),
                },
            );
        };
        add(
            1,
            "http.response",
            KIND_STRUCT,
            0,
            vec![("conn", 2, 0), ("req", 3, 8)],
        );
        add(2, "*http.conn", KIND_PTR, 6, vec![]);
        add(3, "*http.Request", KIND_PTR, 4, vec![]);
        add(
            4,
            "http.Request",
            KIND_STRUCT,
            0,
            vec![
                ("Method", 5, 0),
                ("RequestURI", 5, 16),
                ("Host", 5, 32),
                ("Proto", 5, 48),
                ("RemoteAddr", 5, 64),
            ],
        );
        add(5, "string", KIND_STRING, 0, vec![]);
        add(
            6,
            "http.conn",
            KIND_STRUCT,
            0,
            vec![("rwc", 8, 0), ("curReq", 7, 64)],
        );
        add(
            7,
            "atomic.Pointer[http.response]",
            KIND_STRUCT,
            0,
            vec![("v", 9, 0)],
        );
        add(8, "net.Conn", KIND_INTERFACE, 0, vec![]);
        add(9, "unsafe.Pointer", KIND_UNSAFE_PTR, 0, vec![]);
        add(10, "*net.TCPConn", KIND_PTR, 11, vec![]);
        add(11, "net.TCPConn", KIND_STRUCT, 0, vec![("conn", 12, 0)]);
        add(12, "net.conn", KIND_STRUCT, 0, vec![("fd", 13, 0)]);
        add(13, "*net.netFD", KIND_PTR, 14, vec![]);
        add(
            14,
            "net.netFD",
            KIND_STRUCT,
            0,
            vec![("pfd", 15, 0), ("laddr", 8, 8), ("raddr", 8, 24)],
        );
        add(15, "poll.FD", KIND_STRUCT, 0, vec![("Sysfd", 16, 0)]);
        add(16, "int", KIND_INT, 0, vec![]);
        add(
            17,
            "net.TCPAddr",
            KIND_STRUCT,
            0,
            vec![("IP", 18, 0), ("Port", 16, 24)],
        );
        add(18, "net.IP", KIND_SLICE, 0, vec![]);
        add(19, "*net.TCPAddr", KIND_PTR, 17, vec![]);
        let cat = TypeCatalog {
            types,
            itabs: HashMap::from([(0x15000, (8, 10)), (0x15020, (8, 19))]),
            secs: ModuleSections {
                data_start: 0,
                data_end: 0,
                bss_start: 0,
                bss_end: 0,
                noptrdata_start: 0,
                noptrdata_end: 0,
                noptrbss_start: 0,
                noptrbss_end: 0,
                types: 0,
                etypes: 0,
                rodata: 0,
                gofunc: 0,
                typedesclen: 0,
                itaboffset: 0,
                itabsize: 0,
                typelinks_ptr: 0,
                typelinks_len: 0,
                itablinks_ptr: 0,
                itablinks_len: 0,
            },
        };
        let objects = [0x10100, 0x10120]
            .into_iter()
            .map(|address| GoDecodedObject {
                address,
                holder: "test".into(),
                kind: "struct".into(),
                type_name: "http.response".into(),
                value: Value::Null,
                fields: None,
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            })
            .collect();
        (file, cat, objects)
    }

    #[test]
    fn current_response_excludes_retained_request_on_reused_connection() {
        let (file, cat, objects) = fixture();
        let core = ElfCore::open(file.path()).unwrap();
        let rows = recover(&core, &cat, &objects, &[(7, 0x11000, 0x11100, 0x11000)]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["request_state"], "current");
        assert_eq!(rows[0]["fd"], 5);
        assert_eq!(rows[0]["goid"], 7);
        assert_eq!(rows[0]["local_endpoint"], "10.0.0.1:8080");
        assert_eq!(rows[0]["remote_endpoint"], "10.0.0.2:4567");
        assert_eq!(rows[1]["request_state"], "not_current");
        assert!(rows[1]["fd"].is_null());
        assert!(rows[1]["goid"].is_null());
    }

    #[test]
    fn ambiguous_or_inactive_stack_words_do_not_assign_a_goroutine() {
        let (file, cat, objects) = fixture();
        let core = ElfCore::open(file.path()).unwrap();
        let rows = recover(
            &core,
            &cat,
            &objects,
            &[
                (7, 0x11000, 0x11100, 0x11000),
                (8, 0x11200, 0x11300, 0x11200),
            ],
        );
        assert!(rows[0]["goid"].is_null());
        assert_eq!(rows[0]["stack_references"].as_array().unwrap().len(), 2);
        let rows = recover(&core, &cat, &objects, &[(7, 0x11000, 0x11100, 0x11020)]);
        assert!(rows[0]["goid"].is_null());
    }

    #[test]
    fn unwraps_tls_conn_unix_addr_persist_conn_and_cri_exec_sync() {
        let mut mem = vec![0u8; 0x8000];
        let base = 0x10000usize;
        let put_u64 = |m: &mut [u8], a: usize, v: u64| {
            m[a - base..a - base + 8].copy_from_slice(&v.to_le_bytes());
        };
        let put_u16 = |m: &mut [u8], a: usize, v: u16| {
            m[a - base..a - base + 2].copy_from_slice(&v.to_le_bytes());
        };
        let put_str = |m: &mut [u8], a: usize, p: usize, s: &str| {
            m[a - base..a - base + 8].copy_from_slice(&(p as u64).to_le_bytes());
            m[a - base + 8..a - base + 16].copy_from_slice(&(s.len() as u64).to_le_bytes());
            m[p - base..p - base + s.len()].copy_from_slice(s.as_bytes());
        };

        // persistConn @ 0x11000 -> conn iface (*tls.Conn @ 0x11100) -> net.UnixConn @ 0x11200 -> net.netFD @ 0x11300
        put_u64(&mut mem, 0x11000, 0x15100); // iface tab for *tls.Conn
        put_u64(&mut mem, 0x11008, 0x11100);
        // tls.Conn @ 0x11100: conn iface (+0) = (*net.UnixConn), isClient (+16)=1, serverName (+24), vers (+40)=0x0304, cipherSuite (+42)=0x1301
        put_u64(&mut mem, 0x11100, 0x15110); // iface tab for *net.UnixConn
        put_u64(&mut mem, 0x11108, 0x11200);
        mem[0x11110 - base] = 1;
        put_str(&mut mem, 0x11118, 0x16000, "updates.example.net");
        put_u16(&mut mem, 0x11128, 0x0304);
        put_u16(&mut mem, 0x1112a, 0x1301);

        // net.UnixConn -> net.conn.fd @ +0 -> 0x11300
        put_u64(&mut mem, 0x11200, 0x11300);
        // net.netFD: pfd.Sysfd (+0)=9, laddr (+8), raddr (+24)
        put_u64(&mut mem, 0x11300, 9);
        put_u64(&mut mem, 0x11318, 0x15120); // *net.UnixAddr
        put_u64(&mut mem, 0x11320, 0x11400);
        // net.UnixAddr @ 0x11400: Name (+0), Net (+16)
        put_str(
            &mut mem,
            0x11400,
            0x16040,
            "/run/containerd/containerd.sock",
        );
        put_str(&mut mem, 0x11410, 0x16080, "unix");

        // Outbound http.Request @ 0x11500: Method(+0), URL(+16)
        put_str(&mut mem, 0x11500, 0x16100, "POST");
        put_u64(&mut mem, 0x11510, 0x11600);
        put_str(&mut mem, 0x11600, 0x16110, "https");
        put_str(&mut mem, 0x11610, 0x16120, "updates.example.net");
        put_str(&mut mem, 0x11620, 0x16140, "/beacon");

        // Stack for goid 11 @ 0x17000 references both persistConn (0x11000) and client Request (0x11500)
        put_u64(&mut mem, 0x17010, 0x11000);
        put_u64(&mut mem, 0x17018, 0x11500);

        let mut elf = vec![0u8; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        for (off, value) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let core = ElfCore::open(file.path()).unwrap();

        let mut types = HashMap::new();
        let mut add = |id, name: &str, kind, elem, fields: Vec<(&str, u64, u64)>| {
            types.insert(
                id,
                AbiTypeInfo {
                    addr: id,
                    size: 64,
                    ptr_bytes: 8,
                    tflag: 0,
                    _align: 8,
                    kind_raw: kind,
                    kind,
                    name: name.into(),
                    elem,
                    array_len: 0,
                    map_layout: None,
                    fields: fields
                        .into_iter()
                        .map(|(n, t, o)| AbiStructField {
                            name: n.into(),
                            typ: t,
                            offset: o,
                        })
                        .collect(),
                },
            );
        };
        add(1, "string", KIND_STRING, 0, vec![]);
        add(2, "bool", KIND_BOOL, 0, vec![]);
        add(3, "uint16", KIND_UINT16, 0, vec![]);
        add(4, "int", KIND_INT, 0, vec![]);
        add(5, "net.Conn", KIND_INTERFACE, 0, vec![]);
        add(6, "net.Addr", KIND_INTERFACE, 0, vec![]);
        add(7, "poll.FD", KIND_STRUCT, 0, vec![("Sysfd", 4, 0)]);
        add(
            8,
            "net.UnixAddr",
            KIND_STRUCT,
            0,
            vec![("Name", 1, 0), ("Net", 1, 16)],
        );
        add(9, "*net.UnixAddr", KIND_PTR, 8, vec![]);
        add(
            10,
            "net.netFD",
            KIND_STRUCT,
            0,
            vec![("pfd", 7, 0), ("laddr", 6, 8), ("raddr", 6, 24)],
        );
        add(11, "*net.netFD", KIND_PTR, 10, vec![]);
        add(12, "net.conn", KIND_STRUCT, 0, vec![("fd", 11, 0)]);
        add(13, "net.UnixConn", KIND_STRUCT, 0, vec![("conn", 12, 0)]);
        add(14, "*net.UnixConn", KIND_PTR, 13, vec![]);
        add(
            15,
            "crypto/tls.Conn",
            KIND_STRUCT,
            0,
            vec![
                ("conn", 5, 0),
                ("isClient", 2, 16),
                ("serverName", 1, 24),
                ("vers", 3, 40),
                ("cipherSuite", 3, 42),
            ],
        );
        add(16, "*crypto/tls.Conn", KIND_PTR, 15, vec![]);
        add(17, "http.persistConn", KIND_STRUCT, 0, vec![("conn", 5, 0)]);
        add(
            18,
            "url.URL",
            KIND_STRUCT,
            0,
            vec![("Scheme", 1, 0), ("Host", 1, 16), ("Path", 1, 32)],
        );
        add(19, "*url.URL", KIND_PTR, 18, vec![]);
        add(
            20,
            "http.Request",
            KIND_STRUCT,
            0,
            vec![("Method", 1, 0), ("URL", 19, 16)],
        );

        let cat = TypeCatalog {
            types,
            itabs: HashMap::from([(0x15100, (5, 16)), (0x15110, (5, 14)), (0x15120, (6, 9))]),
            secs: ModuleSections {
                data_start: 0,
                data_end: 0,
                bss_start: 0,
                bss_end: 0,
                noptrdata_start: 0,
                noptrdata_end: 0,
                noptrbss_start: 0,
                noptrbss_end: 0,
                types: 0,
                etypes: 0,
                rodata: 0,
                gofunc: 0,
                typedesclen: 0,
                itaboffset: 0,
                itabsize: 0,
                typelinks_ptr: 0,
                typelinks_len: 0,
                itablinks_ptr: 0,
                itablinks_len: 0,
            },
        };

        let objects = vec![
            GoDecodedObject {
                address: 0x11000,
                holder: "heap".into(),
                kind: "struct".into(),
                type_name: "http.persistConn".into(),
                value: Value::Null,
                fields: None,
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            },
            GoDecodedObject {
                address: 0x11500,
                holder: "heap".into(),
                kind: "struct".into(),
                type_name: "http.Request".into(),
                value: Value::Null,
                fields: None,
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            },
            GoDecodedObject {
                address: 0x11800,
                holder: "heap".into(),
                kind: "struct".into(),
                type_name: "runtime.ExecSyncRequest".into(),
                value: Value::Null,
                fields: Some(json!({
                    "ContainerId": "abcdef0123456789",
                    "Cmd": ["/bin/sh", "-c", "id"],
                    "Timeout": 5
                })),
                entries: None,
                channel_state: None,
                semantic_summary: None,
                elem_count: None,
            },
        ];

        let res = recover_all(
            &core,
            &cat,
            &objects,
            &[(11, 0x17000, 0x17100, 0x17000)],
            &[],
        );
        assert_eq!(res.clients.len(), 1);
        let cl = &res.clients[0];
        assert_eq!(cl["record_kind"], "http_persist_conn");
        assert_eq!(cl["method"], "POST");
        assert_eq!(cl["url"], "https://updates.example.net/beacon");
        assert_eq!(cl["fd"], 9);
        assert_eq!(
            cl["remote_endpoint"],
            "unix:///run/containerd/containerd.sock"
        );
        assert_eq!(cl["tls"]["server_name"], "updates.example.net");
        assert_eq!(cl["goid"], 11);

        assert_eq!(res.cri_objects.len(), 1);
        assert_eq!(res.cri_objects[0]["cri_method_kind"], "ExecSyncRequest");
        assert_eq!(res.cri_objects[0]["container_id"], "abcdef0123456789");
        assert_eq!(res.cri_objects[0]["cmd"], json!(["/bin/sh", "-c", "id"]));
    }

    #[test]
    fn extracts_tls13_half_conn_and_decrypts_raw_input() {
        let mut mem = vec![0u8; 0x8000];
        let base = 0x10000usize;
        let put_u64 = |m: &mut [u8], a: usize, v: u64| {
            m[a - base..a - base + 8].copy_from_slice(&v.to_le_bytes());
        };
        let put_u16 = |m: &mut [u8], a: usize, v: u16| {
            m[a - base..a - base + 2].copy_from_slice(&v.to_le_bytes());
        };
        let put_str = |m: &mut [u8], a: usize, p: usize, s: &str| {
            put_u64(m, a, p as u64);
            put_u64(m, a + 8, s.len() as u64);
            m[p - base..p - base + s.len()].copy_from_slice(s.as_bytes());
        };

        // Wire TLS 1.3 AES-128-GCM record encrypted by Node/OpenSSL for seq=1, key=feffe992..., mask=cafebabefacedbaddecaf888
        let wire_tls13 = hex::decode(
            "1703030043c255a08f7e8f1ff4438eaa4ca1f7dbf7442903e9b34e2cef117b2da4d3bbebf372fd51bdac606b3e76e34aed8ee076f30cf50c9549240c556eb6327bdf3659b7afecd6",
        )
        .unwrap();

        // tls.Conn @ 0x11000:
        // conn(+0: net.Conn iface), isClient(+16: bool), serverName(+24: string),
        // clientProtocol(+40: string), vers(+56: u16), cipherSuite(+58: u16),
        // in(+64: halfConn), rawInput(+128: bytes.Buffer)
        put_u64(&mut mem, 0x11000, 0x15110); // iface *net.TCPConn
        put_u64(&mut mem, 0x11008, 0x11200);
        mem[0x11010 - base] = 1;
        put_str(&mut mem, 0x11018, 0x16000, "vault.internal");
        put_str(&mut mem, 0x11028, 0x16020, "http/1.1");
        put_u16(&mut mem, 0x11038, 0x0304);
        put_u16(&mut mem, 0x1103a, 0x1301);

        // in halfConn @ 0x11040: version(+0: u16), cipher(+8: eface `any`), seq(+24: [8]byte)
        put_u16(&mut mem, 0x11040, 0x0304);
        put_u64(&mut mem, 0x11048, 30); // eface word0 = *xorNonceAEAD type VA directly! (no itab!)
        put_u64(&mut mem, 0x11050, 0x11300);
        put_u64(&mut mem, 0x11058, 1u64.to_be()); // seq = [0,0,0,0,0,0,0,1] big-endian

        // rawInput bytes.Buffer @ 0x11080: buf(+0: []byte), off(+24: int)
        let buf_ptr = 0x16100usize;
        let off_skip = 5usize;
        mem[buf_ptr - base + off_skip..buf_ptr - base + off_skip + wire_tls13.len()]
            .copy_from_slice(&wire_tls13);
        put_u64(&mut mem, 0x11080, buf_ptr as u64);
        put_u64(&mut mem, 0x11088, (off_skip + wire_tls13.len()) as u64);
        put_u64(&mut mem, 0x11090, 256);
        put_u64(&mut mem, 0x11098, off_skip as u64);

        // net.TCPConn @ 0x11200 -> net.netFD @ 0x11220 -> Sysfd=14
        put_u64(&mut mem, 0x11200, 0x11220);
        put_u64(&mut mem, 0x11220, 14);

        // xorNonceAEAD @ 0x11300: nonceMask(+0: [12]byte), aead(+16: cipher.AEAD iface)
        let mask = hex::decode("cafebabefacedbaddecaf888").unwrap();
        mem[0x11300 - base..0x1130c - base].copy_from_slice(&mask);
        put_u64(&mut mem, 0x11310, 0x15120); // itab for *gcm.GCMWithXORCounterNonce
        put_u64(&mut mem, 0x11318, 0x11400);

        // gcm.GCMWithXORCounterNonce @ 0x11400: g.cipher.block.blockExpanded -> rounds(+0: int)=10, enc(+8: [60]uint32)
        put_u64(&mut mem, 0x11400, 10);
        let aes_key = hex::decode("feffe9928665731c6d6a8f9467308308").unwrap();
        mem[0x11408 - base..0x11418 - base].copy_from_slice(&aes_key);

        let mut elf = vec![0u8; 0x1000];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&4u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        for (off, value) in [
            (72, 0x1000u64),
            (80, 0x10000),
            (96, mem.len() as u64),
            (104, mem.len() as u64),
            (112, 0x1000),
        ] {
            elf[off..off + 8].copy_from_slice(&value.to_le_bytes());
        }
        elf.extend(mem);
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), elf).unwrap();
        let core = ElfCore::open(file.path()).unwrap();

        let mut types = HashMap::new();
        let mut add = |id, name: &str, kind, size: u64, elem, fields: Vec<(&str, u64, u64)>| {
            types.insert(
                id,
                AbiTypeInfo {
                    addr: id,
                    size,
                    ptr_bytes: 8,
                    tflag: 0,
                    _align: 8,
                    kind_raw: kind,
                    kind,
                    name: name.into(),
                    elem,
                    array_len: 0,
                    map_layout: None,
                    fields: fields
                        .into_iter()
                        .map(|(n, t, o)| AbiStructField {
                            name: n.into(),
                            typ: t,
                            offset: o,
                        })
                        .collect(),
                },
            );
        };
        add(1, "string", KIND_STRING, 16, 0, vec![]);
        add(2, "bool", KIND_BOOL, 1, 0, vec![]);
        add(3, "uint16", KIND_UINT16, 2, 0, vec![]);
        add(4, "int", KIND_INT, 8, 0, vec![]);
        add(5, "net.Conn", KIND_INTERFACE, 16, 0, vec![]);
        add(6, "any", KIND_INTERFACE, 16, 0, vec![]);
        add(7, "cipher.AEAD", KIND_INTERFACE, 16, 0, vec![]);
        add(8, "poll.FD", KIND_STRUCT, 8, 0, vec![("Sysfd", 4, 0)]);
        add(9, "net.netFD", KIND_STRUCT, 8, 0, vec![("pfd", 8, 0)]);
        add(10, "*net.netFD", KIND_PTR, 8, 9, vec![]);
        add(11, "net.conn", KIND_STRUCT, 8, 0, vec![("fd", 10, 0)]);
        add(12, "net.TCPConn", KIND_STRUCT, 8, 0, vec![("conn", 11, 0)]);
        add(13, "*net.TCPConn", KIND_PTR, 8, 12, vec![]);
        add(14, "[8]uint8", KIND_ARRAY, 8, 0, vec![]);
        add(15, "[12]uint8", KIND_ARRAY, 12, 0, vec![]);
        add(16, "[60]uint32", KIND_ARRAY, 240, 0, vec![]);
        add(17, "[]uint8", KIND_SLICE, 24, 0, vec![]);
        add(
            18,
            "bytes.Buffer",
            KIND_STRUCT,
            32,
            0,
            vec![("buf", 17, 0), ("off", 4, 24)],
        );
        add(
            19,
            "crypto/internal/fips140/aes.blockExpanded",
            KIND_STRUCT,
            256,
            0,
            vec![("rounds", 4, 0), ("enc", 16, 8)],
        );
        add(
            20,
            "crypto/internal/fips140/aes/gcm.GCMWithXORCounterNonce",
            KIND_STRUCT,
            256,
            0,
            vec![("g", 19, 0)],
        );
        add(
            21,
            "*crypto/internal/fips140/aes/gcm.GCMWithXORCounterNonce",
            KIND_PTR,
            8,
            20,
            vec![],
        );
        add(
            22,
            "crypto/tls.xorNonceAEAD",
            KIND_STRUCT,
            32,
            0,
            vec![("nonceMask", 15, 0), ("aead", 7, 16)],
        );
        add(30, "*crypto/tls.xorNonceAEAD", KIND_PTR, 8, 22, vec![]);
        add(
            23,
            "crypto/tls.halfConn",
            KIND_STRUCT,
            40,
            0,
            vec![("version", 3, 0), ("cipher", 6, 8), ("seq", 14, 24)],
        );
        add(
            24,
            "crypto/tls.Conn",
            KIND_STRUCT,
            160,
            0,
            vec![
                ("conn", 5, 0),
                ("isClient", 2, 16),
                ("serverName", 1, 24),
                ("clientProtocol", 1, 40),
                ("vers", 3, 56),
                ("cipherSuite", 3, 58),
                ("in", 23, 64),
                ("rawInput", 18, 128),
            ],
        );

        let cat = TypeCatalog {
            types,
            itabs: HashMap::from([(0x15110, (5, 13)), (0x15120, (7, 21))]),
            secs: ModuleSections {
                data_start: 0,
                data_end: 0,
                bss_start: 0,
                bss_end: 0,
                noptrdata_start: 0,
                noptrdata_end: 0,
                noptrbss_start: 0,
                noptrbss_end: 0,
                types: 0,
                etypes: 0,
                rodata: 0,
                gofunc: 0,
                typedesclen: 0,
                itaboffset: 0,
                itabsize: 0,
                typelinks_ptr: 0,
                typelinks_len: 0,
                itablinks_ptr: 0,
                itablinks_len: 0,
            },
        };

        let res = recover_all(&core, &cat, &[], &[], &[0x11000]);
        assert_eq!(res.tls_sessions.len(), 1);
        let ts = &res.tls_sessions[0];
        assert_eq!(ts["fd"], 14);
        assert_eq!(ts["server_name"], "vault.internal");
        assert_eq!(ts["alpn"], "http/1.1");

        let hc: TlsHalfConnState = serde_json::from_value(ts["in_cipher"].clone()).unwrap();
        let raw_in = hex::decode(ts["raw_input_hex"].as_str().unwrap()).unwrap();
        let recs = rrudrok_core::tls_crypto::decrypt_tls_stream(&hc, &raw_in, hc.seq, hc.seq + 4);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].inner_type, 23);
        assert_eq!(
            recs[0].plaintext,
            b"GET /secret-tls HTTP/1.1\r\nHost: vault.internal\r\n\r\n"
        );
    }
}
