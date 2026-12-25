//! Bounded, loopback-only HTTP framing for the registered HTTPS ingress.
//! Cloudflare (or another owner-controlled HTTPS frontend) terminates TLS. This
//! module has no signing/approval/queue/execution logic; every allowed route
//! still requires the independent service's authorization and receipt checks.
//! One request per socket, no redirects, no chunked input, no pipelining.
//! Closing the origin socket avoids framing ambiguity without preventing the
//! client's TLS session from being reused at the HTTPS frontend.

use serde_json::{json, Value};
use crate::https_ingress_crypto::{MAX_HELLO_BYTES,MAX_REQUEST_WIRE,MAX_RESPONSE_WIRE};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

pub const PORT: u16 = 8767;
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_BODY_BYTES: usize = 16 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
const POLL: Duration = Duration::from_millis(50);
const READ_DEADLINE: Duration = Duration::from_secs(3);
const WRITE_DEADLINE: Duration = Duration::from_secs(2);
const RATE_REFILL: Duration = Duration::from_millis(500); // 120/minute sustainable
const RATE_BURST: u32 = 20;
const DENIED_WRITE: Duration = Duration::from_millis(100);

/// The explicit production loopback port. Does not bind a public interface.
pub fn bind() -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT))
}

/// Serial bounded transport with a single active origin connection. The
/// handler must return promptly; it must only perform bounded ingress,
/// challenge, and status work, never wait for or execute a registered command.
pub fn serve(
    listener: TcpListener,
    stop: &AtomicBool,
    handler: impl FnMut(&str, &str, &[u8]) -> (u16, Value),
) -> io::Result<()> {
    serve_with_limits(listener, stop, handler, Limits::normal())
}

#[derive(Clone, Copy)]
struct Limits {
    read: Duration,
    write: Duration,
    burst: u32,
    refill: Duration,
}
impl Limits {
    fn normal() -> Self {
        Self { read: READ_DEADLINE, write: WRITE_DEADLINE, burst: RATE_BURST, refill: RATE_REFILL }
    }
}

struct Rate {
    tokens: u32,
    last_refill: Instant,
    burst: u32,
    refill: Duration,
}
impl Rate {
    fn new(limits: Limits) -> Self {
        Self { tokens: limits.burst, last_refill: Instant::now(), burst: limits.burst, refill: limits.refill }
    }
    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let units = (elapsed.as_nanos() / self.refill.as_nanos()).min(u32::MAX as u128) as u32;
        if units > 0 {
            self.tokens = self.tokens.saturating_add(units).min(self.burst);
            // Discard fractional refill when saturated, but otherwise preserve
            // it; a client cannot speed up replenishment by repeated attempts.
            if self.tokens == self.burst {
                self.last_refill = now;
            } else {
                self.last_refill += self.refill.saturating_mul(units);
            }
        }
        if self.tokens == 0 { false } else { self.tokens -= 1; true }
    }
}

fn serve_with_limits(
    listener: TcpListener,
    stop: &AtomicBool,
    mut handler: impl FnMut(&str, &str, &[u8]) -> (u16, Value),
    limits: Limits,
) -> io::Result<()> {
    if listener.local_addr()?.ip() != std::net::IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv4 localhost required"));
    }
    listener.set_nonblocking(true)?;
    let mut rate = Rate::new(limits);
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                if !matches!(peer, SocketAddr::V4(addr) if *addr.ip() == Ipv4Addr::LOCALHOST) { continue; }
                // Explicitly use blocking sockets with short I/O polls. Do not
                // assume accepted-socket flags inherit the listener's flags.
                if stream.set_nonblocking(false).is_err() { continue; }
                if !rate.take(Instant::now()) {
                    // One small bounded response; do not parse or call service.
                    let _ = respond(&mut stream, 429, &json!({"status":"rate_limited"}), stop, DENIED_WRITE, MAX_RESPONSE_BYTES);
                    // Prevent flood traffic from consuming unlimited CPU.
                    thread::sleep(POLL);
                    continue;
                }
                let _ = stream.set_nodelay(true);
                match read_request(&mut stream, stop, limits.read) {
                    Ok(request) if !stop.load(Ordering::Acquire) => {
                        let (status, value) = handler(&request.method, &request.path, &request.body);
                        let _ = respond(&mut stream, status, &value, stop, limits.write, response_cap(&request.path));
                    }
                    Ok(_) => {}
                    Err(error) => {
                        let _ = respond(&mut stream, error.code, &json!({"status":error.label}), stop, limits.write, MAX_RESPONSE_BYTES);
                    }
                }
                // Drop closes the socket; never parse a second request.
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted => {
                thread::sleep(POLL);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Debug)]
struct WireError { code: u16, label: &'static str }
const BAD: WireError = WireError { code: 400, label: "invalid_request" };
const NOT_FOUND: WireError = WireError { code: 404, label: "not_found" };
const LENGTH_REQUIRED: WireError = WireError { code: 411, label: "length_required" };
const TOO_LARGE: WireError = WireError { code: 413, label: "payload_too_large" };
const TYPE_REFUSED: WireError = WireError { code: 415, label: "content_type_refused" };
const TIMEOUT: WireError = WireError { code: 408, label: "request_timeout" };
struct Request { method: String, path: String, body: Vec<u8> }
struct Head { method: String, path: String, length: usize, end: usize }
fn request_cap(path:&str)->usize{match path{"/v2/hello"=>MAX_HELLO_BYTES,"/v2/submit"|"/v2/status"=>MAX_REQUEST_WIRE,_=>MAX_BODY_BYTES}}
fn response_cap(path:&str)->usize{match path{"/v2/hello"=>MAX_HELLO_BYTES,"/v2/submit"|"/v2/status"=>MAX_RESPONSE_WIRE,_=>MAX_RESPONSE_BYTES}}

// httparse determines request line/header boundaries. Deliberately stricter
// local policy then limits HTTP syntax and routing to the exact known endpoints.
fn parse_head(raw: &[u8]) -> Result<Option<Head>, WireError> {
    let mut slots = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut slots);
    let end = match parsed.parse(raw) {
        Ok(httparse::Status::Partial) => return Ok(None),
        Ok(httparse::Status::Complete(n)) => n,
        Err(_) => return Err(BAD),
    };
    if end > MAX_HEADER_BYTES { return Err(TOO_LARGE); }
    // Reject bare LF/bare CR even if accepted by a tolerant parser. Require
    // HTTP/1.1 and non-folded headers, not alternative framing conventions.
    let head = &raw[..end];
    if !head.ends_with(b"\r\n\r\n")
        || head.iter().enumerate().any(|(i, b)| {
            (*b == b'\n' && (i == 0 || head[i - 1] != b'\r'))
                || (*b == b'\r' && head.get(i + 1) != Some(&b'\n'))
        }) {
        return Err(BAD);
    }
    if parsed.version != Some(1) { return Err(BAD); }
    let method = parsed.method.ok_or(BAD)?;
    let path = parsed.path.ok_or(BAD)?;
    let post = match (method, path) {
        ("GET", "/health") => false,
        ("POST", "/v1/challenge" | "/v1/submit" | "/v1/status" | "/v2/hello" | "/v2/submit" | "/v2/status") => true,
        _ => return Err(NOT_FOUND),
    };
    let mut host = false;
    let mut length = None;
    let mut content_type = false;
    let mut content_type_seen = false;
    for header in parsed.headers {
        let name = header.name;
        // No control bytes in metadata; no encoded/alternate request bodies.
        let raw_value = std::str::from_utf8(header.value).map_err(|_| BAD)?;
        if raw_value.bytes().any(|b| b < 0x20 || b == 0x7f) { return Err(BAD); }
        let value = raw_value.trim_matches(' ');
        if name.eq_ignore_ascii_case("host") {
            if host || value.is_empty() || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b)) { return Err(BAD); }
            host = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) { return Err(BAD); }
            let size = value.parse::<usize>().map_err(|_| TOO_LARGE)?;
            if size > request_cap(path) { return Err(TOO_LARGE); }
            length = Some(size);
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type_seen { return Err(BAD); }
            content_type_seen = true;
            content_type = value.eq_ignore_ascii_case("application/json");
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-encoding")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("trailer")
            || name.eq_ignore_ascii_case("te")
            || name.eq_ignore_ascii_case("proxy-connection") {
            return Err(BAD);
        } else if name.eq_ignore_ascii_case("connection") {
            // Only close/keep-alive tokens: no nominated framing headers,
            // upgrades, etc. We always close regardless of their preference.
            if value.split(',').any(|v| !v.trim().eq_ignore_ascii_case("close") && !v.trim().eq_ignore_ascii_case("keep-alive")) {
                return Err(BAD);
            }
        }
    }
    if !host { return Err(BAD); }
    let length = if post {
        let n = length.ok_or(LENGTH_REQUIRED)?;
        if n == 0 { return Err(BAD); }
        if !content_type { return Err(TYPE_REFUSED); }
        n
    } else {
        if length.unwrap_or(0) != 0 { return Err(BAD); }
        0
    };
    Ok(Some(Head { method: method.to_owned(), path: path.to_owned(), length, end }))
}

fn read_some(stream: &mut TcpStream, buf: &mut [u8], stop: &AtomicBool, end: Instant) -> Result<usize, WireError> {
    loop {
        if stop.load(Ordering::Acquire) || Instant::now() >= end { return Err(TIMEOUT); }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(TIMEOUT); }
        stream.set_read_timeout(Some(left.min(POLL))).map_err(|_| BAD)?;
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(_) => return Err(BAD),
        }
    }
}
fn read_request(stream: &mut TcpStream, stop: &AtomicBool, deadline: Duration) -> Result<Request, WireError> {
    let end = Instant::now() + deadline;
    let mut bytes = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    let head = loop {
        if let Some(head) = parse_head(&bytes)? { break head; }
        if bytes.len() == MAX_HEADER_BYTES { return Err(TOO_LARGE); }
        let limit = buf.len().min(MAX_HEADER_BYTES - bytes.len());
        let n = read_some(stream, &mut buf[..limit], stop, end)?;
        if n == 0 { return Err(BAD); }
        bytes.extend_from_slice(&buf[..n]);
    };
    let mut body = bytes.split_off(head.end);
    // Refuse buffered trailing bytes (including pipelined requests). Any
    // delayed bytes not read are discarded when the connection closes.
    if body.len() > head.length { return Err(BAD); }
    body.reserve(head.length - body.len());
    while body.len() < head.length {
        let limit = buf.len().min(head.length - body.len());
        let n = read_some(stream, &mut buf[..limit], stop, end)?;
        if n == 0 { return Err(BAD); }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(Request { method: head.method, path: head.path, body })
}

struct Bounded(Vec<u8>,usize);
impl Write for Bounded {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.1.saturating_sub(self.0.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "response too large"));
        }
        self.0.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
fn status_text(code: u16) -> Option<&'static str> {
    Some(match code {
        200 => "OK", 201 => "Created", 202 => "Accepted",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden",
        404 => "Not Found", 405 => "Method Not Allowed", 408 => "Request Timeout",
        409 => "Conflict", 410 => "Gone", 411 => "Length Required",
        413 => "Payload Too Large", 415 => "Unsupported Media Type",
        422 => "Unprocessable Content", 429 => "Too Many Requests",
        500 => "Internal Server Error", 503 => "Service Unavailable",
        _ => return None,
    })
}
fn write_until(stream: &mut TcpStream, mut bytes: &[u8], stop: &AtomicBool, end: Instant) -> io::Result<()> {
    while !bytes.is_empty() {
        if stop.load(Ordering::Acquire) { return Err(io::Error::new(io::ErrorKind::Interrupted, "stopping")); }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(io::Error::new(io::ErrorKind::TimedOut, "response deadline")); }
        stream.set_write_timeout(Some(left.min(POLL)))?;
        match stream.write(bytes) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "response closed")),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn respond(stream: &mut TcpStream, code: u16, value: &Value, stop: &AtomicBool, deadline: Duration, cap:usize) -> io::Result<()> {
    let mut body = Bounded(Vec::new(),cap);
    let code = if status_text(code).is_some() && serde_json::to_writer(&mut body, value).is_ok() { code } else {
        body.0 = br#"{"status":"response_refused"}"#.to_vec();
        500
    };
    let header = format!("HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", status_text(code).unwrap(), body.0.len());
    let end = Instant::now() + deadline;
    write_until(stream, header.as_bytes(), stop, end)?;
    write_until(stream, &body.0, stop, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, atomic::AtomicUsize};

    struct Fixture { stop: Arc<AtomicBool>, calls: Arc<AtomicUsize>, addr: SocketAddr, join: Option<thread::JoinHandle<io::Result<()>>> }
    impl Fixture {
        fn start(limits: Limits) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let calls = Arc::new(AtomicUsize::new(0));
            let (s, c) = (stop.clone(), calls.clone());
            let join = thread::spawn(move || serve_with_limits(listener, &s, |method,path,body| {
                c.fetch_add(1, Ordering::SeqCst);
                let response = if path == "/v1/status" && body == b"large" { json!({"large":"x".repeat(MAX_RESPONSE_BYTES+1)}) }
                    else { json!({"method":method,"path":path,"length":body.len()}) };
                (200,response)
            }, limits));
            Self { stop, calls, addr, join: Some(join) }
        }
        fn socket(&self) -> TcpStream {
            let stream = TcpStream::connect(self.addr).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            stream
        }
        fn request(&self, data: &[u8]) -> String {
            let mut s = self.socket();
            s.write_all(data).unwrap();
            // Client half-closes input after one request; no second request is
            // necessary to cause the response. RST from deliberately refused
            // input may arrive after the small complete error response.
            s.shutdown(std::net::Shutdown::Write).unwrap();
            read_response(s)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.join.take().unwrap().join().unwrap().unwrap();
        }
    }
    fn read_response(mut s: TcpStream) -> String {
        let mut b = Vec::new();
        match s.read_to_end(&mut b) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset && !b.is_empty() => {}
            Err(e) => panic!("response failed: {e:?}"),
        }
        String::from_utf8(b).unwrap()
    }
    fn post(headers: &str, body: &str) -> Vec<u8> {
        format!("POST /v1/submit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{headers}\r\n{body}").into_bytes()
    }
    fn code(s: &str, expected: u16) {
        assert!(s.starts_with(&format!("HTTP/1.1 {expected} ")), "unexpected response: {s}");
    }

    #[test]
    fn real_tcp_exact_routes_and_fragmented_request() {
        let f = Fixture::start(Limits::normal());
        let health = f.request(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        code(&health, 200);
        assert!(health.contains("Cache-Control: no-store") && health.contains("Connection: close"));
        let mut s = f.socket();
        s.write_all(b"POST /v1/challenge HTTP/1.1\r\nHost: local").unwrap();
        thread::sleep(Duration::from_millis(20));
        s.write_all(b"host\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{").unwrap();
        s.write_all(b"}").unwrap();
        code(&read_response(s), 200);
        for p in ["/v1/submit", "/v1/status"] {
            let r = f.request(format!("POST {p} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes());
            code(&r, 200);
        }
        assert_eq!(f.calls.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn real_tcp_rejects_ambiguous_framing_before_handler() {
        let f = Fixture::start(Limits::normal());
        for request in [
            post("Content-Length: 2\r\nContent-Length: 2\r\n", "{}"),
            post("Content-Length: 2\r\nTransfer-Encoding: chunked\r\n", "{}"),
            post("Transfer-Encoding: chunked\r\n", "2\r\n{}\r\n0\r\n\r\n"),
            post("Content-Length: 2,2\r\n", "{}"),
            post("Content-Length: +2\r\n", "{}"),
            post("Content-Length: 2\r\nConnection: Content-Length\r\n", "{}"),
            post("Content-Length: 2\r\nContent-Encoding: gzip\r\n", "{}"),
            post("Content-Length: 2\r\nExpect: 100-continue\r\n", "{}"),
            post("Content-Length: 2\r\n", "{}GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            post("Content-Length: 3\r\n", "{}"),
            post("Content-Length: 2\r\nContent-Type: application/json\r\n", "{}"),
            b"GET /health HTTP/1.1\nHost: localhost\n\n".to_vec(),
            b"GET /health HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET /health HTTP/1.1\r\n\r\n".to_vec(),
            b"GET /health HTTP/1.0\r\n\r\n".to_vec(),
        ] {
            code(&f.request(&request), 400);
        }
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn real_tcp_scope_and_limits() {
        let f = Fixture::start(Limits::normal());
        for target in ["/health?key=not-read", "/v1/submit?x=1", "/v1/../health", "/%68ealth", "http://localhost/health", "/anything"] {
            code(&f.request(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes()), 404);
        }
        code(&f.request(&post("", "{}")), 411);
        code(&f.request(&post(&format!("Content-Length: {}\r\n", MAX_BODY_BYTES + 1), "")), 413);
        code(&f.request(b"POST /v1/status HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}"),415);
        code(&f.request(format!("GET /health HTTP/1.1\r\nHost: localhost\r\nX-Large: {}\r\n\r\n", "x".repeat(MAX_HEADER_BYTES)).as_bytes()),413);
        code(&f.request(b"POST /v1/status HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nlarge"),500);
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn absolute_timeout_and_stop_during_slow_headers() {
        let limits = Limits { read: Duration::from_millis(250), ..Limits::normal() };
        let f = Fixture::start(limits);
        let mut s = f.socket();
        s.write_all(b"GET /health HTTP/1.1\r\n").unwrap();
        let start = Instant::now();
        for _ in 0..3 {
            thread::sleep(Duration::from_millis(60));
            s.write_all(b"x").unwrap();
        }
        code(&read_response(s), 408);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
        let mut s = f.socket();
        s.write_all(b"GET /health ").unwrap();
        thread::sleep(Duration::from_millis(80));
        let start = Instant::now();
        drop(f);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn accepted_connection_budget_refuses_without_handler() {
        let limits = Limits { burst: 1, refill: Duration::from_secs(10), ..Limits::normal() };
        let f = Fixture::start(limits);
        code(&f.request(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"), 200);
        code(&read_response(f.socket()), 429);
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn v2_wire_caps_are_separate_and_exact_routes_only(){
        let f=Fixture::start(Limits::normal());
        for (p,limit) in [("/v2/hello",MAX_HELLO_BYTES),("/v2/submit",MAX_REQUEST_WIRE),("/v2/status",MAX_REQUEST_WIRE)]{
            let raw=format!("POST {p} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}");
            code(&f.request(raw.as_bytes()),200);
            let raw=format!("POST {p} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",limit+1);
            code(&f.request(raw.as_bytes()),413);
        }
        let body="x".repeat(MAX_BODY_BYTES+1);
        let raw=format!("POST /v2/submit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        code(&f.request(raw.as_bytes()),200);
        assert_eq!(f.calls.load(Ordering::SeqCst),4);
    }

    #[test]
    fn non_loopback_listener_is_rejected() {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        let stop = AtomicBool::new(true);
        let result = serve(listener, &stop, |_,_,_| unreachable!());
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }
}
