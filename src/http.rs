use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::config::{Config, MAX_BODY_BYTES};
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

pub(crate) struct HttpRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: String,
    pub(crate) headers: HashMap<String, String>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn infer_base_url(req: &HttpRequest, config: &Config) -> String {
    if let Some(ref u) = config.public_url {
        return u.clone();
    }
    let host = req
        .headers
        .get("x-forwarded-host")
        .or_else(|| req.headers.get("host"))
        .map(|s| s.trim())
        .unwrap_or(config.bind.as_str());
    let scheme = req
        .headers
        .get("x-forwarded-proto")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| {
            if host.to_ascii_lowercase().contains(".ts.net") {
                "https".to_string()
            } else {
                "http".to_string()
            }
        });
    format!("{scheme}://{host}")
}

pub(crate) enum HttpReadError {
    PayloadTooLarge,
    BadRequest(String),
    Io(io::Error),
}

pub(crate) fn read_http_request(
    stream: &mut TcpStream,
) -> Result<Option<HttpRequest>, HttpReadError> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .map_err(HttpReadError::Io)?;
    if n == 0 {
        return Ok(None);
    }

    let parts: Vec<&str> = request_line
        .trim_end_matches(&['\r', '\n'][..])
        .split_whitespace()
        .collect();
    if parts.len() < 2 {
        return Err(HttpReadError::BadRequest("malformed request line".into()));
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(HttpReadError::Io)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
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
        read_chunked_body(&mut reader)?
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
        headers,
        body,
    }))
}

pub(crate) fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpReadError> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(HttpReadError::Io)?;
        if n == 0 {
            return Err(HttpReadError::BadRequest(
                "unexpected EOF in chunked body".into(),
            ));
        }
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| HttpReadError::BadRequest("invalid chunk size".into()))?;
        if chunk_size == 0 {
            loop {
                let mut trailer = String::new();
                let m = reader.read_line(&mut trailer).map_err(HttpReadError::Io)?;
                if m == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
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
        let mut crlf = String::new();
        reader.read_line(&mut crlf).map_err(HttpReadError::Io)?;
    }
    Ok(out)
}

pub(crate) fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

pub(crate) fn is_allowed_host(host_header: &str, public_url: Option<&str>) -> bool {
    let host = host_header.trim().to_ascii_lowercase();
    let hostname = if host.starts_with('[') {
        host.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or("")
    };
    if hostname == "localhost"
        || hostname == "127.0.0.1"
        || hostname == "::1"
        || hostname.ends_with(".ts.net")
        || hostname.starts_with("100.")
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
