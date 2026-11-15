//! HTTP/1 server relationships read from typed Go memory, never string proximity.
use super::*;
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
                let (_, concrete) = cat.itabs.get(&tab)?;
                let t = cat.types.get(concrete)?;
                // Non-pointer direct interfaces are not network connection objects.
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
    if cat.types.get(&c.typ)?.name != "net.TCPAddr" {
        return None;
    }
    let ip = field(core, cat, c, "IP")?;
    let ptr = core.read_u64(ip.addr)?;
    let len = core.read_u64(ip.addr + 8)?;
    let ip = match len {
        4 => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(core.read_virt(ptr, 4)?).ok()?,
        )),
        16 => {
            let v = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(core.read_virt(ptr, 16)?).ok()?);
            v.to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(std::net::IpAddr::V6(v))
        }
        _ => return None,
    };
    let port = core.read_u64(field(core, cat, c, "Port")?.addr)?;
    if !(1..=65535).contains(&port) {
        return None;
    }
    Some(std::net::SocketAddr::new(ip, port as u16).to_string())
}

pub(super) fn recover(
    core: &ElfCore,
    cat: &TypeCatalog,
    objects: &[GoDecodedObject],
    stacks: &[(u64, u64, u64, u64)],
) -> Vec<Value> {
    let Some(response_ty) = cat
        .types
        .values()
        .find(|t| t.name == "http.response" && t.kind == KIND_STRUCT)
    else {
        return Vec::new();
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
        let current = path(core, cat, conn, &["curReq", "v"]).and_then(|c| core.read_u64(c.addr));
        let proto = string(core, cat, req, "Proto");
        let active = current == Some(response.addr)
            && matches!(proto.as_deref(), Some("HTTP/1.0" | "HTTP/1.1"));
        let rwc = field(core, cat, conn, "rwc").and_then(|c| resolve(core, cat, c));
        // TLS and HTTP/2 require their own ownership rules; no guessed unwrap.
        let tcp = rwc.filter(|c| {
            cat.types
                .get(&c.typ)
                .is_some_and(|t| t.name == "net.TCPConn")
        });
        let netfd = tcp
            .and_then(|c| path(core, cat, c, &["conn", "fd"]))
            .and_then(|c| resolve(core, cat, c));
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
        out.push(json!({
            "request_address":format!("{:#x}",req.addr),"response_address":format!("{:#x}",response.addr),
            "connection_address":format!("{:#x}",conn.addr),"current_response":current.map(|a|format!("{a:#x}")),
            "request_state":if active {"current"} else {"not_current"},"method":method,"uri":uri,
            "host":string(core,cat,req,"Host"),"protocol":proto,"request_remote":string(core,cat,req,"RemoteAddr"),
            "fd":if active {fd} else {None},"observed_fd":fd,"local_endpoint":local,"remote_endpoint":remote,
            "goid":goid,"stack_references":refs,
            "goroutine_basis":"unique active-stack references to both request and response; not execution history or GC pointer-map proof",
            "basis":"abi.Type field offsets: http.response.req/conn -> http.conn.curReq.v/rwc -> net.TCPConn.conn.fd -> net.netFD.pfd.Sysfd/laddr/raddr",
            "execution_history":false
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
}
