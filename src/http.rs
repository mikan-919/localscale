use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::config::{
    KEEPALIVE_IDLE_TIMEOUT_SECS, MAX_BODY_BYTES, MAX_HEADER_LINE_BYTES, MAX_HEADERS,
    MAX_KEEPALIVE_REQUESTS, MAX_REQUEST_LINE_BYTES, MAX_TOTAL_HEADER_BYTES,
};
use crate::crypto::{base64_decode, url_decode};

pub(crate) struct ConnectionSlot<'a> {
    pub(crate) counter: &'a AtomicUsize,
}

impl<'a> ConnectionSlot<'a> {
    pub(crate) fn try_acquire(counter: &'a AtomicUsize, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Relaxed);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return Some(Self { counter }),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ConnectionSlot<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) version: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}

impl HttpRequest {
    pub(crate) fn wants_keep_alive(&self) -> bool {
        let mut saw_keep_alive = false;
        if let Some(conn) = self.headers.get("connection") {
            for token in conn.split(',') {
                let t = token.trim();
                if t.eq_ignore_ascii_case("close") {
                    return false;
                }
                if t.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
        if self.version.eq_ignore_ascii_case("HTTP/1.0") {
            saw_keep_alive
        } else {
            true
        }
    }
}

pub(crate) struct HttpConn<'a, W: Write = TcpStream> {
    pub(crate) writer: &'a mut W,
    pub(crate) keep_alive: bool,
}

fn is_safe_host_value(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '"' | '\'' | '/' | '\\' | '@' | '?' | '#' | ',')
        })
}

pub(crate) fn infer_base_url(
    peer: Option<SocketAddr>,
    req: &HttpRequest,
    config_public_url: Option<&str>,
    bind: &str,
) -> String {
    if let Some(u) = config_public_url {
        return u.to_string();
    }
    let trust_forwarded = peer.is_some_and(|p| p.ip().is_loopback());
    let host = if trust_forwarded {
        req.headers
            .get("x-forwarded-host")
            .map(|s| s.trim())
            .filter(|h| is_safe_host_value(h) && is_allowed_host(h, config_public_url))
            .or_else(|| {
                req.headers
                    .get("host")
                    .map(|s| s.trim())
                    .filter(|h| is_safe_host_value(h))
            })
            .unwrap_or(bind)
    } else {
        req.headers
            .get("host")
            .map(|s| s.trim())
            .filter(|h| is_safe_host_value(h))
            .unwrap_or(bind)
    };
    let forwarded_proto = if trust_forwarded {
        req.headers
            .get("x-forwarded-proto")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|p| p == "http" || p == "https")
    } else {
        None
    };
    let scheme = forwarded_proto.unwrap_or_else(|| {
        if host.to_ascii_lowercase().contains(".ts.net") {
            "https".to_string()
        } else {
            "http".to_string()
        }
    });
    format!("{scheme}://{host}")
}

#[derive(Debug)]
pub(crate) enum HttpReadError {
    IdleTimeout,
    HeadersTooLarge,
    PayloadTooLarge,
    BadRequest(String),
    Io(io::Error),
}

fn read_bounded_line_inner<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    is_request_line: bool,
) -> Result<Option<String>, HttpReadError> {
    let mut buf = Vec::new();
    let n = match reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
    {
        Ok(n) => n,
        Err(e)
            if is_request_line
                && buf.is_empty()
                && matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::ConnectionReset
                ) =>
        {
            return Err(HttpReadError::IdleTimeout);
        }
        Err(e) => return Err(HttpReadError::Io(e)),
    };
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(HttpReadError::HeadersTooLarge);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| HttpReadError::BadRequest("invalid UTF-8 in HTTP header".into()))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, HttpReadError> {
    read_bounded_line_inner(reader, max_bytes, false)
}

#[cfg(test)]
pub(crate) fn read_http_request_from<R: Read>(
    stream: R,
) -> Result<Option<HttpRequest>, HttpReadError> {
    let mut reader = io::BufReader::new(stream);
    read_http_request_buf(&mut reader)
}

pub(crate) fn read_http_request_buf<R: BufRead>(
    reader: &mut R,
) -> Result<Option<HttpRequest>, HttpReadError> {
    let Some(request_line) = read_bounded_line_inner(reader, MAX_REQUEST_LINE_BYTES, true)? else {
        return Ok(None);
    };

    let parts: Vec<&str> = request_line
        .trim_end_matches(&['\r', '\n'][..])
        .split_whitespace()
        .collect();
    if parts.len() < 2 {
        return Err(HttpReadError::BadRequest("malformed request line".into()));
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let version = parts
        .get(2)
        .copied()
        .unwrap_or("HTTP/1.1")
        .to_ascii_uppercase();
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    let mut total_header_bytes = request_line.len();
    let mut header_count = 0usize;
    while let Some(line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_TOTAL_HEADER_BYTES {
            return Err(HttpReadError::HeadersTooLarge);
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(HttpReadError::HeadersTooLarge);
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        read_chunked_body(reader)?
    } else if let Some(len_str) = headers.get("content-length") {
        let len: usize = len_str
            .parse()
            .map_err(|_| HttpReadError::BadRequest("invalid Content-Length".into()))?;
        if len > MAX_BODY_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(HttpReadError::Io)?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        version,
        headers,
        body,
    }))
}

pub(crate) fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpReadError> {
    let mut out = Vec::new();
    loop {
        let size_line = match read_bounded_line(reader, 256) {
            Ok(Some(l)) => l,
            Ok(None) => {
                return Err(HttpReadError::BadRequest(
                    "unexpected EOF in chunked body".into(),
                ));
            }
            Err(HttpReadError::HeadersTooLarge) => {
                return Err(HttpReadError::BadRequest("chunk size line too long".into()));
            }
            Err(e) => return Err(e),
        };
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::BadRequest("invalid chunk size".into()))?;
        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            let mut trailer_count = 0usize;
            while let Some(trailer) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                trailer_count += 1;
                if trailer_bytes > MAX_TOTAL_HEADER_BYTES || trailer_count > MAX_HEADERS {
                    return Err(HttpReadError::HeadersTooLarge);
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(HttpReadError::PayloadTooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(HttpReadError::Io)?;
        match read_bounded_line(reader, 8) {
            Ok(Some(crlf)) if crlf == "\r\n" || crlf == "\n" => {}
            Ok(_) | Err(HttpReadError::HeadersTooLarge) => {
                return Err(HttpReadError::BadRequest(
                    "missing CRLF after chunk payload".into(),
                ));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

pub(crate) fn write_http_response<W: Write>(
    conn: &mut HttpConn<'_, W>,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let has_explicit_conn = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n",
        body.len()
    );
    if !has_explicit_conn {
        if conn.keep_alive {
            head.push_str(&format!(
                "Connection: keep-alive\r\nKeep-Alive: timeout={KEEPALIVE_IDLE_TIMEOUT_SECS}, max={MAX_KEEPALIVE_REQUESTS}\r\n"
            ));
        } else {
            head.push_str("Connection: close\r\n");
        }
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    conn.writer.write_all(head.as_bytes())?;
    if !body.is_empty() {
        conn.writer.write_all(body)?;
    }
    conn.writer.flush()
}

pub(crate) fn write_http_close_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut conn = HttpConn {
        writer,
        keep_alive: false,
    };
    write_http_response(&mut conn, status, reason, content_type, extra_headers, body)
}

/// Chunked HTTP/1.1 Server-Sent Events (SSE) stream writer.
///
/// Flushes each SSE event or comment immediately as an HTTP chunk and writes
/// the terminating `0\r\n\r\n` chunk on `finish()`, preserving Keep-Alive framing
/// for bounded `POST /mcp` streams while also supporting long-lived `GET /mcp` streams.
pub(crate) struct SseWriter<'a, W: Write = TcpStream> {
    writer: &'a mut W,
    next_event_id: u64,
}

impl<'a, W: Write> SseWriter<'a, W> {
    pub(crate) fn start(
        conn: &'a mut HttpConn<'_, W>,
        extra_headers: &[(&str, &str)],
    ) -> io::Result<Self> {
        let mut head = String::from(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/event-stream\r\n\
             Cache-Control: no-cache\r\n\
             Transfer-Encoding: chunked\r\n\
             X-Content-Type-Options: nosniff\r\n",
        );
        if conn.keep_alive {
            head.push_str(&format!(
                "Connection: keep-alive\r\nKeep-Alive: timeout={KEEPALIVE_IDLE_TIMEOUT_SECS}, max={MAX_KEEPALIVE_REQUESTS}\r\n"
            ));
        } else {
            head.push_str("Connection: close\r\n");
        }
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        conn.writer.write_all(head.as_bytes())?;
        conn.writer.flush()?;
        Ok(Self {
            writer: conn.writer,
            next_event_id: 1,
        })
    }

    fn write_chunk(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let prefix = format!("{:x}\r\n", payload.len());
        self.writer.write_all(prefix.as_bytes())?;
        self.writer.write_all(payload)?;
        self.writer.write_all(b"\r\n")?;
        self.writer.flush()
    }

    pub(crate) fn send_message(&mut self, json_payload: &str) -> io::Result<()> {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        let mut frame = format!("id: {id}\nevent: message\n");
        for line in json_payload.split('\n') {
            frame.push_str("data: ");
            frame.push_str(line);
            frame.push('\n');
        }
        frame.push('\n');
        self.write_chunk(frame.as_bytes())
    }

    pub(crate) fn send_comment(&mut self, comment: &str) -> io::Result<()> {
        let clean = comment.replace(['\r', '\n'], " ");
        let frame = format!(": {clean}\n\n");
        self.write_chunk(frame.as_bytes())
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        self.writer.write_all(b"0\r\n\r\n")?;
        self.writer.flush()
    }
}

pub(crate) fn is_tailscale_ip(hostname: &str) -> bool {
    if let Ok(ip) = hostname.parse::<Ipv4Addr>() {
        let octets = ip.octets();
        // Tailscale IPv4 uses RFC 6598 CGNAT space: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
        return octets[0] == 100 && (64..=127).contains(&octets[1]);
    }
    if let Ok(ip) = hostname.parse::<Ipv6Addr>() {
        let segs = ip.segments();
        // Tailscale IPv6 uses ULA prefix fd7a:115c:a1e0::/48
        return segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0;
    }
    false
}

pub(crate) fn is_allowed_host(host_header: &str, public_url: Option<&str>) -> bool {
    let trimmed = host_header.trim();
    if !is_safe_host_value(trimmed) {
        return false;
    }
    let host = trimmed.to_ascii_lowercase();
    let hostname = if host.starts_with('[') {
        host.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or("")
    };
    if hostname == "localhost"
        || hostname == "127.0.0.1"
        || hostname == "::1"
        || hostname.ends_with(".ts.net")
        || is_tailscale_ip(hostname)
    {
        return true;
    }
    if let Some(pub_url) = public_url {
        let stripped = pub_url
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        let pub_host = stripped
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if !pub_host.is_empty() && hostname == pub_host {
            return true;
        }
    }
    false
}

pub(crate) fn parse_basic_auth(header: Option<&String>) -> (Option<String>, Option<String>) {
    let Some(h) = header else {
        return (None, None);
    };
    let Some(encoded) = h
        .strip_prefix("Basic ")
        .or_else(|| h.strip_prefix("basic "))
    else {
        return (None, None);
    };
    let Ok(bytes) = base64_decode(encoded.trim()) else {
        return (None, None);
    };
    let Ok(decoded) = String::from_utf8(bytes) else {
        return (None, None);
    };
    match decoded.split_once(':') {
        Some((id, sec)) => (Some(url_decode(id)), Some(url_decode(sec))),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;

    #[test]
    fn infer_base_url_rejects_untrusted_and_poisoned_forwarded_headers() {
        let loopback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50000));
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 50000));

        let mut req = HttpRequest::default();
        req.headers.insert("host".into(), "127.0.0.1:8787".into());
        req.headers
            .insert("x-forwarded-host".into(), "evil.example.com".into());
        req.headers
            .insert("x-forwarded-proto".into(), "javascript".into());

        // Loopback rejects disallowed X-Forwarded-Host and invalid X-Forwarded-Proto
        assert_eq!(
            infer_base_url(Some(loopback), &req, None, "127.0.0.1:8787"),
            "http://127.0.0.1:8787"
        );

        // Remote peer ignores forwarded headers completely even if host is allowed
        req.headers
            .insert("x-forwarded-host".into(), "box.tail12345.ts.net".into());
        req.headers
            .insert("x-forwarded-proto".into(), "https".into());
        assert_eq!(
            infer_base_url(Some(remote), &req, None, "127.0.0.1:8787"),
            "http://127.0.0.1:8787"
        );

        // Loopback accepts allowed X-Forwarded-Host and valid http/https proto
        assert_eq!(
            infer_base_url(Some(loopback), &req, None, "127.0.0.1:8787"),
            "https://box.tail12345.ts.net"
        );

        // Host/XFH containing quotes, slash, whitespace, or control chars are rejected
        for bad in [
            "127.0.0.1\"injected",
            "127.0.0.1/path",
            "127.0.0.1 evil",
            "127.0.0.1\r\nX: y",
            "127.0.0.1,evil.com",
            "user@127.0.0.1",
        ] {
            assert!(!is_allowed_host(bad, None), "expected reject for {bad:?}");
        }

        // Configured public_url always wins
        assert_eq!(
            infer_base_url(
                Some(loopback),
                &req,
                Some("https://cfg.example.com"),
                "127.0.0.1:8787"
            ),
            "https://cfg.example.com"
        );
    }
}
