//! Correlate complete copies of an HTTP message in different captured processes.
//! Credentials are compared in memory. Findings retain record IDs and object addresses.
use super::{Observation, Task};
use crate::reader::DbCapabilities;
use anyhow::Result;
use rrudrok_core::api_usage::RequestArtifact;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
    path::Path,
};

pub(super) const IDS: &[&str] = &[
    "T1110.004",
    "T1528",
    "T1550",
    "T1550.001",
    "T1552",
    "T1552.007",
];
#[derive(Clone)]
struct Wire {
    id: String,
    raw: String,
    body: Value,
    auth: Option<String>,
    is_request: bool,
    has_credentials: bool,
}
struct Client {
    id: String,
    uri: String,
    addr: IpAddr,
    authority: String,
    headers: BTreeMap<String, Vec<String>>,
    audit: Option<String>,
    status: u16,
}
struct Peer {
    node: String,
    uid: String,
    key: String,
    ip: IpAddr,
    messages: Vec<Wire>,
    application_tokens: BTreeMap<String, String>,
    clients: Vec<Client>,
}
pub(super) struct Exchanges {
    peers: Vec<Peer>,
}
fn address(s: &str) -> Option<IpAddr> {
    s.parse()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}
fn parse_wire(id: String, v: &Value) -> Option<Wire> {
    if v["protocol"] != "http" {
        return None;
    }
    let raw = v["preview"].as_str()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let request = !first.starts_with("HTTP/1.");
    let mut headers = BTreeMap::new();
    for line in lines {
        let (key, val) = line.split_once(':')?;
        if headers
            .insert(key.trim().to_ascii_lowercase(), val.trim())
            .is_some()
        {
            return None;
        }
    }
    if headers.contains_key("transfer-encoding")
        || headers
            .get("content-encoding")
            .is_some_and(|s| *s != "identity")
    {
        return None;
    }
    let len = match headers.get("content-length") {
        Some(s) => s.parse::<usize>().ok()?,
        None if request => 0,
        _ => return None,
    };
    if body.len() != len || len > 8192 {
        return None;
    }
    if !request && !(first.starts_with("HTTP/1.1 200 ") || first.starts_with("HTTP/1.0 200 ")) {
        return None;
    }
    Some(Wire {
        id,
        raw: raw.into(),
        body: if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).ok()?
        },
        auth: headers.get("authorization").and_then(|s| {
            let (kind, token) = s.split_once(' ')?;
            (kind.eq_ignore_ascii_case("bearer")
                && token.len() >= 8
                && !token.contains(char::is_whitespace))
            .then(|| token.into())
        }),
        is_request: request,
        has_credentials: headers.contains_key("authorization")
            || headers.contains_key("cookie")
            || headers.contains_key("proxy-authorization"),
    })
}
impl Exchanges {
    pub(super) fn load(
        conn: &Connection,
        caps: &DbCapabilities,
        dir: &Path,
        node: &str,
    ) -> Result<Self> {
        Self::load_multi(&[(conn, caps, dir, node)])
    }
    pub(super) fn load_multi(
        sources: &[(&Connection, &DbCapabilities, &Path, &str)],
    ) -> Result<Self> {
        let mut peers = Vec::new();
        for &(conn, caps, dir, node) in sources {
            if !caps.has_table("record_refs") || !caps.has_table("pod_inventory") {
                continue;
            }
            let mut stmt = conn.prepare("SELECT p.process_key,p.target_id,p.core_input_id,p.pod_uid,p.cgroup_path,i.pod_ip,p.host_pid
                FROM processes p JOIN pod_inventory i ON i.node_name=p.node_name AND i.pod_uid=p.pod_uid WHERE p.node_name=?1 AND p.match_status='matched'
                AND p.core_input_id='core:'||p.target_id AND p.starttime_ticks>0 AND p.host_pid>0 AND p.container_id<>'' AND i.pod_ip<>''")?;
            let mut rs = stmt.query([node])?;
            let mut packs = super::Packs::new(conn, dir);
            let mut refs = conn.prepare("SELECT record_id,kind,path,byte_offset,byte_length FROM record_refs WHERE target_id=?1 AND input_id=?2
                AND (kind='go_api_request' OR (kind='runtime_artifact' AND record_id IN (SELECT record_id FROM runtime_artifacts WHERE target_id=?1 AND artifact_kind='session_http')))
                ORDER BY path,byte_offset")?;
            while let Some(r) = rs.next()? {
                let uid: String = r.get(3)?;
                let cg: Option<String> = r.get(4)?;
                let ip: String = r.get(5)?;
                let host_pid: i64 = r.get(6)?;
                let Some(ip) = address(&ip) else { continue };
                if cg
                    .as_deref()
                    .and_then(rrudrok_core::elf_core::extract_pod_uid_from_cgroup)
                    .as_deref()
                    != Some(&uid)
                {
                    continue;
                }
                let mut p = Peer {
                    node: node.to_owned(),
                    uid,
                    key: r.get(0)?,
                    ip,
                    messages: Vec::new(),
                    application_tokens: BTreeMap::new(),
                    clients: Vec::new(),
                };
                let target: String = r.get(1)?;
                let core: String = r.get(2)?;
                let mut rows = refs.query(params![target, core])?;
                while let Some(row) = rows.next()? {
                    let id: String = row.get(0)?;
                    let v = packs.record(row.get_ref(2)?.as_str()?, row.get(3)?, row.get(4)?)?;
                    if row.get_ref(1)?.as_str()? == "runtime_artifact" {
                        if let Some(w) = parse_wire(id, &v) {
                            p.messages.push(w)
                        }
                        continue;
                    }
                    let a: RequestArtifact = serde_json::from_value(v)?;
                    let Some(resp) = a.response else { continue };
                    if a.source != "go_typed_request"
                        || a.request_address.is_none_or(|n| n == 0)
                        || resp.address.is_none_or(|n| n == 0)
                        || ![&a.evidence, &resp.evidence].iter().all(|rs| {
                            !rs.is_empty()
                                && rs
                                    .iter()
                                    .all(|e| e.input_id == core && e.length > 0 && e.address > 0)
                        })
                        || !resp.evidence.iter().any(|e| e.kind == "go_http_status")
                    {
                        continue;
                    }
                    let Some((host, path)) = a
                        .url
                        .strip_prefix("https://")
                        .or_else(|| a.url.strip_prefix("http://"))
                        .and_then(|s| s.split_once('/'))
                    else {
                        continue;
                    };
                    let Some(addr) = address(host) else { continue };
                    let audit = resp
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("audit-id"))
                        .and_then(|(_, vals)| {
                            if let [id] = vals.as_slice() {
                                Some(id.clone())
                            } else {
                                None
                            }
                        });
                    p.clients.push(Client {
                        id,
                        uri: format!("{} /{}", a.method, path),
                        addr,
                        authority: host.into(),
                        headers: resp.headers,
                        audit,
                        status: resp.status,
                    });
                }
                if ["secret_lineage", "secret_sightings", "runtime_objects"]
                    .iter()
                    .all(|table| caps.has_table(table))
                {
                    let values: BTreeSet<String> = p
                        .messages
                        .iter()
                        .flat_map(|w| {
                            tokens(&w.body)
                                .into_iter()
                                .chain(w.auth.as_deref())
                                .map(str::to_owned)
                        })
                        .collect();
                    if !values.is_empty() {
                        let mut s=conn.prepare("SELECT r.record_id,r.path,r.byte_offset,r.byte_length FROM secret_lineage l JOIN secret_sightings s USING(secret_id)
                            JOIN runtime_objects o ON o.target_id=?1 AND o.input_id=?2 AND o.status='observed' AND lower(substr(s.address_or_path,3))=lower(ltrim(hex(o.address),'0'))
                            JOIN record_refs r ON r.record_id=o.record_id AND r.kind='go_object' AND r.target_id=o.target_id AND r.input_id=o.input_id
                            WHERE s.node_name=?3 AND s.pod_uid=?4 AND s.host_pid=?5 AND s.location_kind='go_runtime_object' AND l.raw_value=?6 ORDER BY r.record_id")?;
                        for token in values {
                            let mut rows = s.query(params![
                                r.get_ref(1)?.as_str()?,
                                r.get_ref(2)?.as_str()?,
                                node,
                                p.uid,
                                host_pid,
                                token
                            ])?;
                            while let Some(row) = rows.next()? {
                                let obj = packs.record(
                                    row.get_ref(1)?.as_str()?,
                                    row.get(2)?,
                                    row.get(3)?,
                                )?;
                                if stores_token(&obj["fields"], &token) {
                                    p.application_tokens.insert(token, row.get(0)?);
                                    break;
                                }
                            }
                        }
                    }
                }
                if !p.clients.is_empty() || !p.messages.is_empty() {
                    peers.push(p);
                }
            }
        }
        Ok(Self { peers })
    }
    fn peer(&self, client: &Peer, ip: IpAddr) -> Option<&Peer> {
        let mut found = self
            .peers
            .iter()
            .filter(|p| p.ip == ip && p.uid != client.uid && !p.messages.is_empty());
        let one = found.next()?;
        found.next().is_none().then_some(one)
    }
    pub(super) fn observe(&self, t: &Task, out: &mut Vec<Observation>) {
        let Some(actor) = self.peers.iter().find(|p| {
            p.node == t.node && p.key == t.key && Some(p.uid.as_str()) == t.uid.as_deref()
        }) else {
            return;
        };
        for get in actor
            .clients
            .iter()
            .filter(|r| r.status == 200 && r.uri.starts_with("GET "))
        {
            let Some(issuer) = self.peer(actor, get.addr) else {
                continue;
            };
            let Some((read, server_read)) = request(actor, issuer, get) else {
                continue;
            };
            if let Some((response, server_response)) = response_pairs(actor, issuer, get) {
                let mut credentials = BTreeSet::new();
                pairs(&response.body, &mut credentials);
                let tokens = tokens(&response.body);
                let api_secret = field_secret(&response.body);
                let evidence = [
                    &get.id,
                    &read.id,
                    &server_read.id,
                    &response.id,
                    &server_response.id,
                ];
                if api_secret && !read.has_credentials {
                    let mut kinds = vec!["T1552"];
                    if get.audit.is_some()
                        && get.uri.starts_with("GET /api/v1/")
                        && get.uri.split('/').any(|p| p == "secrets")
                        && response.body["kind"] == "Secret"
                    {
                        kinds.push("T1552.007");
                    }
                    for id in kinds {
                        out.push(Observation{id,english:"A client and peer retained the same credential-bearing response to an unauthenticated read.",
                        korean:crate::attack::patterns::CREDENTIAL_RESPONSE,kind:"credential_response",
                        inputs:json!({"request_has_credentials":read.has_credentials,"response_status":get.status,"response_bytes_match":response.raw==server_response.raw,"credential_fields":api_secret,"server_audit_id_present":get.audit.is_some(),"has_secrets_segment":get.uri.split('/').any(|p|p=="secrets"),"body_kind":response.body["kind"]}),basis:json!({"source_node":issuer.node,"source_pod":issuer.uid,"source_ip":issuer.ip.to_string(),"request":get.uri}),refs:evidence.iter().map(|s|(*s).clone()).collect()});
                    }
                }
                if credentials.len() < 2 && tokens.is_empty() {
                    continue;
                }
                for use_ in actor
                    .clients
                    .iter()
                    .filter(|r| r.addr != get.addr && (200..300).contains(&r.status))
                {
                    if let (Some(t_get), Some(t_use)) = (
                        http_date_epoch(&get.headers),
                        http_date_epoch(&use_.headers),
                    ) {
                        if t_use < t_get {
                            continue;
                        }
                    }
                    let Some(target) = self.peer(actor, use_.addr) else {
                        continue;
                    };
                    if target.uid == issuer.uid {
                        continue;
                    }
                    let submitted = matching_requests(actor, target, use_);
                    if credentials.len() >= 2 && use_.uri.starts_with("POST ") {
                        if let Some((reply, server_reply)) = response_pairs(actor, target, use_) {
                            if let Some((count, attempts)) =
                                repeated_pairs(&credentials, &submitted, &reply.body)
                            {
                                let mut ids =
                                    evidence.iter().map(|s| (*s).clone()).collect::<Vec<_>>();
                                ids.extend([
                                    use_.id.clone(),
                                    reply.id.clone(),
                                    server_reply.id.clone(),
                                ]);
                                ids.extend(attempts);
                                out.push(Observation {
                                    id: "T1110.004",
                                    english: "Two services and the client retained evidence that multiple distinct exported credentials were submitted and one account authenticated.",
                                    korean: crate::attack::patterns::CROSS_SERVICE_CREDENTIAL_REUSE,
                                    kind: "cross_service_credential_reuse",
                                    inputs:json!({"reply_authenticated":reply.body["authenticated"]}),basis: json!({"source_node":issuer.node,"source_pod":issuer.uid,"target_node":target.node,"target_pod":target.uid,"source_request":get.uri,"target_request":use_.uri,"exported_pairs":credentials.len(),"matching_pairs":count}),
                                    refs: ids,
                                });
                            }
                        }
                    }
                    let Some((sent, received)) = unique_request(submitted) else {
                        continue;
                    };
                    let mut refs = evidence.iter().map(|s| (*s).clone()).collect::<Vec<_>>();
                    refs.extend([use_.id.clone(), sent.id.clone(), received.id.clone()]);
                    if let Some(token) = sent
                        .auth
                        .as_deref()
                        .filter(|v| !read.has_credentials && tokens.contains(*v))
                    {
                        let (Some(origin), Some(destination)) = (
                            issuer.application_tokens.get(token),
                            target.application_tokens.get(token),
                        ) else {
                            continue;
                        };
                        refs.extend([origin.clone(), destination.clone()]);
                        for id in ["T1528", "T1550", "T1550.001"] {
                            out.push(Observation{id,english:"An application token obtained from one Pod was presented to a different service in a successful request.",
                                korean:crate::attack::patterns::CROSS_SERVICE_TOKEN_USE,kind:"cross_service_token_use",inputs:json!({"issuer_request_has_credentials":read.has_credentials,"token_in_issuer_response":tokens.contains(token),"token_in_both_services":issuer.application_tokens.contains_key(token) && target.application_tokens.contains_key(token)}),
                                basis:json!({"source_node":issuer.node,"source_pod":issuer.uid,"target_node":target.node,"target_pod":target.uid,"source_request":get.uri,"target_request":use_.uri,"response_status":use_.status}),refs:refs.clone()});
                        }
                    }
                }
            }
        }
    }
}
fn http_date_epoch(headers: &BTreeMap<String, Vec<String>>) -> Option<i64> {
    let (_, vals) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("date"))?;
    let [raw] = vals.as_slice() else {
        return None;
    };
    chrono::DateTime::parse_from_rfc2822(raw.trim())
        .ok()
        .map(|dt| dt.timestamp())
}
// A typed application's credential field is independent from a copy of HTTP headers in transit.
fn stores_token(v: &Value, token: &str) -> bool {
    fn key(k: &str) -> bool {
        matches!(
            k.to_ascii_lowercase().as_str(),
            "access_token"
                | "app_access_token"
                | "api_bearer_token"
                | "accesstoken"
                | "bearertoken"
        )
    }
    match v {
        Value::Object(obj) => {
            obj.iter()
                .any(|(k, value)| key(k) && value.as_str() == Some(token))
                || (obj.get("key").and_then(Value::as_str).is_some_and(key)
                    && obj.get("value").and_then(Value::as_str) == Some(token))
                || obj.values().any(|v| stores_token(v, token))
        }
        Value::Array(a) => a.iter().any(|v| stores_token(v, token)),
        _ => false,
    }
}
fn copies<'a>(actor: &'a Peer, other: &'a Peer, req: bool) -> Vec<(&'a Wire, &'a Wire)> {
    actor
        .messages
        .iter()
        .filter(|w| w.is_request == req)
        .filter_map(|w| {
            Some((
                w,
                other
                    .messages
                    .iter()
                    .find(|r| r.is_request == req && w.raw == r.raw)?,
            ))
        })
        .collect()
}
fn matching_requests<'a>(
    actor: &'a Peer,
    server: &'a Peer,
    c: &Client,
) -> Vec<(&'a Wire, &'a Wire)> {
    copies(actor, server, true)
        .into_iter()
        .filter(|(w, _)| {
            w.raw
                .lines()
                .next()
                .and_then(|s| s.rsplit_once(" HTTP/"))
                .map(|(p, _)| p)
                == Some(&c.uri)
                && w.raw
                    .lines()
                    .skip(1)
                    .take_while(|s| !s.is_empty())
                    .find_map(|s| {
                        let (k, v) = s.split_once(':')?;
                        k.eq_ignore_ascii_case("host").then(|| v.trim())
                    })
                    == Some(c.authority.as_str())
        })
        .collect()
}
fn unique_request<'a>(matches: Vec<(&'a Wire, &'a Wire)>) -> Option<(&'a Wire, &'a Wire)> {
    let mut hits = matches.into_iter();
    let one = hits.next()?;
    hits.all(|(w, _)| w.raw == one.0.raw).then_some(one)
}
fn request<'a>(actor: &'a Peer, server: &'a Peer, c: &Client) -> Option<(&'a Wire, &'a Wire)> {
    unique_request(matching_requests(actor, server, c))
}
fn repeated_pairs(
    exported: &BTreeSet<(&str, &str)>,
    submitted: &[(&Wire, &Wire)],
    response: &Value,
) -> Option<(usize, Vec<String>)> {
    if !response.get("authenticated")?.as_bool()? {
        return None;
    }
    let username = response.get("username")?.as_str()?;
    let mut unique = BTreeMap::new();
    for (sent, received) in submitted {
        // The body must represent one submitted login, rather than a copy of the exported list.
        let p = (
            sent.body["username"].as_str(),
            sent.body["password"].as_str(),
        );
        if let (Some(user), Some(password)) = p {
            if exported.contains(&(user, password)) {
                unique
                    .entry((user, password))
                    .or_insert([sent.id.clone(), received.id.clone()]);
            }
        }
    }
    (unique.len() >= 2 && unique.keys().any(|(u, _)| *u == username))
        .then(|| (unique.len(), unique.into_values().flatten().collect()))
}
fn pairs<'a>(v: &'a Value, out: &mut BTreeSet<(&'a str, &'a str)>) {
    if let (Some(user), Some(pass)) = (v["username"].as_str(), v["password"].as_str()) {
        if !user.is_empty() && !pass.is_empty() {
            out.insert((user, pass));
        }
    }
    if let Some(arr) = v.as_array() {
        for item in arr {
            pairs(item, out)
        }
    }
    if let Some(obj) = v.as_object() {
        for a in obj.values().filter(|v| v.is_array()) {
            pairs(a, out)
        }
    }
}
fn tokens(v: &Value) -> BTreeSet<&str> {
    ["access_token", "app_access_token", "api_bearer_token"]
        .into_iter()
        .filter_map(|k| v[k].as_str())
        .filter(|s| s.len() >= 8 && !s.contains(char::is_whitespace))
        .collect()
}
fn field_secret(v: &Value) -> bool {
    ["password", "db_password", "client_secret", "private_key"]
        .iter()
        .any(|k| v[*k].as_str().is_some_and(|s| !s.is_empty()))
        || (v["kind"] == "Secret"
            && v["apiVersion"] == "v1"
            && v["data"].as_object().is_some_and(|m| {
                m.iter().any(|(k, v)| {
                    matches!(
                        k.as_str(),
                        "password" | "token" | "tls.key" | "ssh-privatekey"
                    ) && v.as_str().is_some_and(|s| !s.is_empty())
                })
            }))
}

fn response_pairs<'a>(
    actor: &'a Peer,
    server: &'a Peer,
    c: &Client,
) -> Option<(&'a Wire, &'a Wire)> {
    if !["content-length", "date", "content-type"]
        .iter()
        .all(|key| c.headers.keys().any(|k| k.eq_ignore_ascii_case(key)))
    {
        return None;
    }
    let mut hits = copies(actor, server, false)
        .into_iter()
        .filter(|(wire, _)| {
            let head = wire
                .raw
                .split_once("\r\n\r\n")
                .map(|(h, _)| h)
                .unwrap_or("");
            c.headers.iter().all(|(k, values)| {
                values.len() == 1
                    && head.lines().skip(1).filter_map(|l| l.split_once(':')).any(
                        |(name, value)| name.eq_ignore_ascii_case(k) && value.trim() == values[0],
                    )
            })
        });
    let first = hits.next()?;
    hits.all(|(w, _)| w.raw == first.0.raw).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stuffing_requires_distinct_submissions_and_a_matching_account() {
        let login = |id: &str, user: &str| Wire {
            id: id.into(),
            raw: String::new(),
            body: json!({"username":user,"password":"sample"}),
            auth: None,
            is_request: true,
            has_credentials: false,
        };
        let a = login("a", "alice");
        let b = login("b", "bob");
        let exported = BTreeSet::from([("alice", "sample"), ("bob", "sample")]);
        let success = json!({"authenticated":true,"username":"bob"});
        assert!(repeated_pairs(&exported, &[(&b, &b), (&b, &b)], &success).is_none());
        assert_eq!(
            repeated_pairs(&exported, &[(&a, &a), (&b, &b)], &success)
                .unwrap()
                .0,
            2
        );
        assert!(repeated_pairs(
            &exported,
            &[(&a, &a), (&b, &b)],
            &json!({"authenticated":true,"username":"other"})
        )
        .is_none());
    }
    #[test]
    fn token_in_transport_is_distinct_from_a_stored_application_credential() {
        assert!(stores_token(
            &json!({"credentials":[{"key":"access_token","value":"example-value"}]}),
            "example-value"
        ));
        assert!(!stores_token(
            &json!({"Header":[{"key":"Authorization","value":["Bearer example-value"]}]}),
            "example-value"
        ));
        assert!(!stores_token(
            &json!({"access_token":"different"}),
            "example-value"
        ));
    }
    #[test]
    fn all_authentication_headers_exclude_anonymous_reads() {
        let request = |extra: &str| json!({"protocol":"http","preview":format!("GET / HTTP/1.1\r\nHost: example.invalid\r\n{extra}\r\n")});
        assert!(
            !parse_wire("r".into(), &request(""))
                .unwrap()
                .has_credentials
        );
        for extra in [
            "Authorization: Basic ZHVtbXk=\r\n",
            "Cookie: id=test\r\n",
            "Proxy-Authorization: fake\r\n",
        ] {
            assert!(
                parse_wire("r".into(), &request(extra))
                    .unwrap()
                    .has_credentials
            );
        }
    }

    #[test]
    fn http_date_rejects_target_call_before_token_issue_response() {
        let mk_headers = |date: &str| {
            BTreeMap::from([
                ("date".to_owned(), vec![date.to_owned()]),
                (
                    "content-type".to_owned(),
                    vec!["application/json".to_owned()],
                ),
                ("content-length".to_owned(), vec!["31".to_owned()]),
            ])
        };
        let t_earlier = http_date_epoch(&mk_headers("Thu, 26 Nov 2026 14:19:59 GMT")).unwrap();
        let t_issue = http_date_epoch(&mk_headers("Thu, 26 Nov 2026 14:20:00 GMT")).unwrap();
        let t_later = http_date_epoch(&mk_headers("Thu, 26 Nov 2026 14:20:01 GMT")).unwrap();
        assert!(t_earlier < t_issue);
        assert!(t_later > t_issue);

        let wire =
            |raw: &str| parse_wire("w".into(), &json!({"protocol":"http","preview":raw})).unwrap();
        let get_req = wire("GET /issue HTTP/1.1\r\nHost: 10.0.0.2\r\n\r\n");
        let get_resp = wire("HTTP/1.1 200 OK\r\nDate: Thu, 26 Nov 2026 14:20:00 GMT\r\nContent-Type: application/json\r\nContent-Length: 31\r\n\r\n{\"access_token\":\"tok-12345678\"}");
        let post_req = wire("POST /use HTTP/1.1\r\nHost: 10.0.0.3\r\nAuthorization: Bearer tok-12345678\r\nContent-Length: 0\r\n\r\n");
        let reversed_use_headers = mk_headers("Thu, 26 Nov 2026 14:19:59 GMT");
        let valid_use_headers = mk_headers("Thu, 26 Nov 2026 14:20:01 GMT");

        let mk_actor = |use_headers| Peer {
            node: "n1".into(),
            uid: "pod-a".into(),
            key: "10:1".into(),
            ip: "10.0.0.1".parse().unwrap(),
            messages: vec![get_req.clone(), get_resp.clone(), post_req.clone()],
            application_tokens: BTreeMap::new(),
            clients: vec![
                Client {
                    id: "c1".into(),
                    uri: "GET /issue".into(),
                    addr: "10.0.0.2".parse().unwrap(),
                    authority: "10.0.0.2".into(),
                    headers: mk_headers("Thu, 26 Nov 2026 14:20:00 GMT"),
                    audit: None,
                    status: 200,
                },
                Client {
                    id: "c2".into(),
                    uri: "POST /use".into(),
                    addr: "10.0.0.3".parse().unwrap(),
                    authority: "10.0.0.3".into(),
                    headers: use_headers,
                    audit: None,
                    status: 200,
                },
            ],
        };
        let issuer = Peer {
            node: "n1".into(),
            uid: "pod-b".into(),
            key: "20:2".into(),
            ip: "10.0.0.2".parse().unwrap(),
            messages: vec![get_req.clone(), get_resp.clone()],
            application_tokens: BTreeMap::from([("tok-12345678".into(), "obj-b".into())]),
            clients: vec![],
        };
        let target = Peer {
            node: "n1".into(),
            uid: "pod-c".into(),
            key: "30:3".into(),
            ip: "10.0.0.3".parse().unwrap(),
            messages: vec![post_req.clone()],
            application_tokens: BTreeMap::from([("tok-12345678".into(), "obj-c".into())]),
            clients: vec![],
        };
        let task = super::Task {
            key: "10:1".into(),
            target: "10:1".into(),
            node: "n1",
            boot: "boot-1",
            run: "run-1",
            uid: Some("pod-a".into()),
            cid: "c".repeat(64),
            name: None,
            pid: 10,
            start: 1,
            core: "core:10:1".into(),
        };

        let mut rev_out = vec![];
        Exchanges {
            peers: vec![mk_actor(reversed_use_headers), issuer, target],
        }
        .observe(&task, &mut rev_out);
        assert!(rev_out.is_empty());

        let actor_ok = mk_actor(valid_use_headers);
        let issuer2 = Peer {
            node: "n1".into(),
            uid: "pod-b".into(),
            key: "20:2".into(),
            ip: "10.0.0.2".parse().unwrap(),
            messages: actor_ok.messages[..2].to_vec(),
            application_tokens: BTreeMap::from([("tok-12345678".into(), "obj-b".into())]),
            clients: vec![],
        };
        let target2 = Peer {
            node: "n1".into(),
            uid: "pod-c".into(),
            key: "30:3".into(),
            ip: "10.0.0.3".parse().unwrap(),
            messages: vec![actor_ok.messages[2].clone()],
            application_tokens: BTreeMap::from([("tok-12345678".into(), "obj-c".into())]),
            clients: vec![],
        };
        let mut ok_out = vec![];
        Exchanges {
            peers: vec![actor_ok, issuer2, target2],
        }
        .observe(&task, &mut ok_out);
        assert_eq!(ok_out.len(), 3);
    }
}
