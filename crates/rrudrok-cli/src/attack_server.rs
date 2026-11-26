//! Read-only HTTP dashboard bound to a numeric loopback address.
use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub struct ServerPayload {
    pub html: String,
    pub json: String,
}

const HEADER_LIMIT: usize = 8192;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

fn remaining_timeout(deadline: Instant) -> Result<Duration> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .context("Deadline exceeded")?;
    // Winsock SO_RCVTIMEO / SO_SNDTIMEO treat sub-millisecond nonzero Durations as 0 ms (infinite).
    Ok(remaining.max(Duration::from_millis(1)))
}

fn respond(
    stream: &mut TcpStream,
    status: &str,
    mime: &str,
    body: &[u8],
    head: bool,
) -> Result<()> {
    let header = format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{}\r\n", body.len(), if status.starts_with("405") {"Allow: GET, HEAD\r\n"} else {""});
    let deadline = Instant::now() + CLIENT_TIMEOUT;
    for mut data in [header.as_bytes(), if head { &[] } else { body }] {
        while !data.is_empty() {
            stream.set_write_timeout(Some(remaining_timeout(deadline)?))?;
            let written = stream.write(data)?;
            if written == 0 {
                bail!("Dashboard connection closed");
            }
            data = &data[written..];
        }
    }
    Ok(())
}

fn route<'a>(
    raw: &[u8],
    local: SocketAddr,
    payload: &'a ServerPayload,
) -> (&'static str, &'static str, &'a [u8], bool) {
    let bad = (
        "400 Bad Request",
        "text/plain",
        &b"Bad request\n"[..],
        false,
    );
    let Ok(request) = std::str::from_utf8(raw) else {
        return bad;
    };
    let mut lines = request.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return bad;
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || !target.starts_with('/')
        || !target.bytes().all(|b| b.is_ascii_graphic())
    {
        return bad;
    }
    let mut host_seen = false;
    let mut content_length_seen = false;
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return bad;
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return bad;
        }
        if name.eq_ignore_ascii_case("Host") {
            let host = value.trim();
            let bare_ip = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(host);
            if host_seen
                || !(host == local.to_string()
                    || host.eq_ignore_ascii_case("localhost")
                    || host.eq_ignore_ascii_case(&format!("localhost:{}", local.port()))
                    || (local.port() == 80
                        && bare_ip.parse::<std::net::IpAddr>().ok() == Some(local.ip())))
            {
                return bad;
            }
            host_seen = true;
        }
        if name.eq_ignore_ascii_case("Transfer-Encoding") {
            return bad;
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            if content_length_seen || value.trim() != "0" {
                return bad;
            }
            content_length_seen = true;
        }
    }
    if version == "HTTP/1.1" && !host_seen {
        return bad;
    }
    let head = method == "HEAD";
    if !head && method != "GET" {
        return (
            "405 Method Not Allowed",
            "text/plain",
            b"Method not allowed\n",
            false,
        );
    }
    match target.split('?').next() {
        Some("/" | "/index.html") => (
            "200 OK",
            "text/html; charset=utf-8",
            payload.html.as_bytes(),
            head,
        ),
        Some("/api/matrix") => (
            "200 OK",
            "application/json; charset=utf-8",
            payload.json.as_bytes(),
            head,
        ),
        Some("/api/health") => ("200 OK", "application/json", br#"{"status":"ok"}"#, head),
        _ => ("404 Not Found", "text/plain", b"Not found\n", head),
    }
}

fn handle_client(mut stream: TcpStream, payload: &ServerPayload) -> Result<()> {
    let deadline = Instant::now() + CLIENT_TIMEOUT;
    let local = stream.local_addr()?;
    let mut raw = Vec::new();
    let mut reader = BufReader::new(&stream);
    loop {
        stream.set_read_timeout(Some(remaining_timeout(deadline)?))?;
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(());
        }
        let used = chunk.len().min(HEADER_LIMIT - raw.len());
        let previous = raw.len();
        raw.extend_from_slice(&chunk[..used]);
        reader.consume(used);
        if let Some(i) = raw[previous.saturating_sub(3)..]
            .windows(4)
            .position(|s| s == b"\r\n\r\n")
        {
            raw.truncate(previous.saturating_sub(3) + i + 4);
            break;
        }
        if raw.len() == HEADER_LIMIT {
            return respond(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                b"Header limit exceeded\n",
                false,
            );
        }
    }
    let (status, mime, body, head) = route(&raw, local, payload);
    respond(&mut stream, status, mime, body, head)
}

pub fn bind_loopback(bind_addr: &str) -> Result<TcpListener> {
    let addr: SocketAddr = bind_addr
        .parse()
        .context("Expected a numeric loopback socket address")?;
    if !addr.ip().is_loopback() {
        bail!("Refusing non-loopback dashboard address {addr}");
    }
    TcpListener::bind(addr).with_context(|| format!("Failed to bind dashboard server on {addr}"))
}

pub fn serve_listener(listener: TcpListener, payload: Arc<ServerPayload>) -> Result<()> {
    let local = listener.local_addr()?;
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(16);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..4 {
        let rx = rx.clone();
        let payload = payload.clone();
        std::thread::Builder::new().spawn(move || loop {
            let stream = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
            let Ok(stream) = stream else { break };
            let _ = handle_client(stream, &payload);
        })?;
    }
    println!(
        "Serving Containers Matrix dashboard at http://{local}/ (read-only; press Ctrl+C to stop)"
    );
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        match tx.try_send(stream) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(mut busy)) => {
                let _ = busy.set_write_timeout(Some(Duration::from_millis(200)));
                let _ = busy.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nServer busy\n",
                );
            }
            Err(mpsc::TrySendError::Disconnected(_)) => bail!("Dashboard workers stopped"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_require_a_complete_local_request() {
        let payload = ServerPayload {
            html: "home".into(),
            json: "{}".into(),
        };
        let addr: SocketAddr = "127.0.0.1:8031".parse().unwrap();
        for (line, host, status) in [
            ("GET /api/health HTTP/1.1", "localhost", "200"),
            ("HEAD /api/matrix HTTP/1.1", "127.0.0.1:8031", "200"),
            ("POST / HTTP/1.1", "localhost", "405"),
            ("GET /missing HTTP/1.1", "localhost", "404"),
            ("GET /", "localhost", "400"),
            ("GET / HTTP/1.1", "example.test", "400"),
        ] {
            let req = format!("{line}\r\nHost: {host}\r\n\r\n");
            assert!(route(req.as_bytes(), addr, &payload).0.starts_with(status));
        }
        let dup_cl =
            b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n";
        assert!(route(dup_cl, addr, &payload).0.starts_with("400"));
        let v6_addr: SocketAddr = "[::1]:80".parse().unwrap();
        let v6_req = b"GET /api/health HTTP/1.1\r\nHost: [::1]\r\n\r\n";
        assert!(route(v6_req, v6_addr, &payload).0.starts_with("200"));
        assert!(remaining_timeout(Instant::now()).is_err());
        assert!(remaining_timeout(Instant::now() + Duration::from_secs(1)).is_ok());
    }
}
