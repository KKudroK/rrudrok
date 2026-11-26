//! Loopback-only read-only HTTP server for interactive Containers Matrix exploration.

use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

pub struct ServerPayload {
    pub html: String,
    pub json: String,
}

fn send_response(
    mut stream: TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

fn handle_client(stream: TcpStream, payload: &ServerPayload) -> Result<()> {
    let read_clone = stream.try_clone()?;
    let mut reader = BufReader::new(read_clone);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");
    if !matches!(method, "GET" | "HEAD") {
        return send_response(
            stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"Method not allowed (read-only dashboard).\n",
        );
    }
    let (status, ctype, bytes): (&str, &str, &[u8]) = match path {
        "/" | "/index.html" => (
            "200 OK",
            "text/html; charset=utf-8",
            payload.html.as_bytes(),
        ),
        "/api/matrix" => (
            "200 OK",
            "application/json; charset=utf-8",
            payload.json.as_bytes(),
        ),
        "/api/health" => (
            "200 OK",
            "application/json; charset=utf-8",
            br#"{"status":"ok"}"#,
        ),
        _ => ("404 Not Found", "text/plain; charset=utf-8", b"Not found\n"),
    };
    if method == "HEAD" {
        send_response(stream, status, ctype, &[])
    } else {
        send_response(stream, status, ctype, bytes)
    }
}

pub fn bind_loopback(bind_addr: &str) -> Result<TcpListener> {
    let addr: SocketAddr = bind_addr.parse().with_context(|| {
        format!("Invalid --serve socket address `{bind_addr}` (expected e.g. 127.0.0.1:8787)")
    })?;
    if !addr.ip().is_loopback() {
        bail!(
            "Refusing to bind read-only dashboard server to non-loopback address `{}` (use 127.0.0.1:<port> or [::1]:<port>)",
            addr.ip()
        );
    }
    TcpListener::bind(addr).with_context(|| format!("Failed to bind dashboard server on {addr}"))
}

pub fn serve_listener(listener: TcpListener, payload: Arc<ServerPayload>) -> Result<()> {
    let local = listener.local_addr()?;
    println!(
        "Serving Containers Matrix dashboard at http://{local}/ (read-only; press Ctrl+C to stop)"
    );
    for stream in listener.incoming() {
        match stream {
            Ok(sock) => {
                let p = Arc::clone(&payload);
                std::thread::spawn(move || {
                    let _ = handle_client(sock, &p);
                });
            }
            Err(err) => {
                eprintln!("Dashboard accept error: {err}");
            }
        }
    }
    Ok(())
}
