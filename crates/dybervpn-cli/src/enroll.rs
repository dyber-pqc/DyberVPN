//! `dybervpn enroll` client (security audit BRK-3 / H6, CRYPTO-3, DESK-5).
//!
//! * `https://` URLs use real TLS (rustls + ring) with certificate and
//!   hostname verification against the Mozilla roots (webpki-roots) or a
//!   private CA given with `--ca-cert`. There is no "skip verification" mode.
//! * `http://` (or scheme-less) URLs are refused unless `--insecure` is given.
//! * The HTTP exchange is bounded (1 MiB), time-limited, requires a `200`
//!   status and honours `Content-Length` / chunked / connection-close framing.
//! * The server-supplied `client_config` is treated as untrusted: only
//!   `[interface]` and `[[peer]]` are accepted, it must parse as a DyberVPN
//!   [`Config`], its address must match the assigned IP, and the private keys
//!   generated locally (including the ML-DSA key in pq-only mode) are
//!   injected and verified before the file is written owner-only.

use anyhow::{anyhow, bail, Context, Result};
use dybervpn_protocol::{select_backend, Config, OperatingMode};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::peers::{parse_cidr, toml_string, validate_peer_name};
use crate::secure_fs::write_secret_file;

/// Maximum accepted size of the whole HTTP response (headers + body).
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Maximum accepted size of the response status line + headers.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Maximum accepted size of a `--ca-cert` PEM file.
const MAX_CA_FILE_BYTES: u64 = 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Top-level sections a server may put in an issued client config.
const ALLOWED_SECTIONS: [&str; 2] = ["interface", "peer"];

/// Arguments of `dybervpn enroll`.
pub struct EnrollArgs<'a> {
    /// Enrollment server URL.
    pub server_url: &'a str,
    /// Bearer token.
    pub token: &'a str,
    /// Client name (also the output file stem).
    pub name: &'a str,
    /// Requested operating mode.
    pub mode: &'a str,
    /// Output directory.
    pub output: &'a Path,
    /// Allow plaintext HTTP.
    pub insecure: bool,
    /// PEM file with the CA certificate(s) to trust instead of the public roots.
    pub ca_cert: Option<&'a Path>,
    /// Print a machine-readable JSON summary on stdout.
    pub json: bool,
}

/// Parsed enrollment server URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollUrl {
    /// `https://`
    pub tls: bool,
    /// Host name or IP literal (IPv6 without brackets).
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Path prefix without trailing slash (`""` or `"/a/b"`).
    pub path: String,
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl EnrollUrl {
    /// Parse `https://host[:port][/path]`, `http://…`, or scheme-less
    /// `host:port` (treated as plaintext HTTP).
    pub fn parse(input: &str) -> Result<Self> {
        let s = input.trim();
        let (tls, rest) = if let Some(r) = strip_prefix_ci(s, "https://") {
            (true, r)
        } else if let Some(r) = strip_prefix_ci(s, "http://") {
            (false, r)
        } else if s.contains("://") {
            bail!(
                "Unsupported URL scheme in '{}': use https:// (or http:// with --insecure)",
                input
            );
        } else {
            (false, s)
        };
        if rest.contains(['?', '#']) {
            bail!("Query strings and fragments are not supported in the server URL");
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            bail!("Server URL '{}' has no host", input);
        }
        if authority.contains('@') {
            bail!(
                "Credentials in the server URL are not supported; use --token or \
                 DYBERVPN_ENROLL_TOKEN"
            );
        }
        let default_port = if tls { 443 } else { 80 };
        let parse_port = |p: &str| -> Result<u16> {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                bail!("Invalid port '{}' in server URL", p);
            }
            let port: u16 = p
                .parse()
                .with_context(|| format!("Invalid port '{}' in server URL", p))?;
            if port == 0 {
                bail!("Port 0 is not valid in the server URL");
            }
            Ok(port)
        };
        let (host, port) = if let Some(after) = authority.strip_prefix('[') {
            let end = after
                .find(']')
                .context("Unterminated IPv6 literal in server URL")?;
            let host = &after[..end];
            host.parse::<Ipv6Addr>()
                .with_context(|| format!("Invalid IPv6 address '{}' in server URL", host))?;
            let tail = &after[end + 1..];
            let port = if tail.is_empty() {
                default_port
            } else {
                parse_port(
                    tail.strip_prefix(':')
                        .context("Unexpected characters after IPv6 literal")?,
                )?
            };
            (host.to_string(), port)
        } else {
            let (h, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h, parse_port(p)?),
                None => (authority, default_port),
            };
            if !valid_hostname(h) {
                bail!("Invalid host '{}' in server URL", h);
            }
            (h.to_ascii_lowercase(), port)
        };
        let path = path.trim_end_matches('/').to_string();
        if !path.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~' | b'%')
        }) {
            bail!("Unsupported characters in server URL path '{}'", path);
        }
        Ok(Self {
            tls,
            host,
            port,
            path,
        })
    }

    fn host_header(&self) -> String {
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.tls { 443 } else { 80 };
        if self.port == default_port {
            h
        } else {
            format!("{}:{}", h, self.port)
        }
    }

    fn display(&self) -> String {
        format!(
            "{}://{}{}",
            if self.tls { "https" } else { "http" },
            self.host_header(),
            self.path
        )
    }
}

/// Build the rustls client configuration: verify certificates against the
/// Mozilla root store, or — with `--ca-cert` — only against the given CA(s).
pub fn tls_client_config(ca_cert: Option<&Path>) -> Result<Arc<rustls::ClientConfig>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    let mut roots = rustls::RootCertStore::empty();
    match ca_cert {
        Some(path) => {
            let mut pem = Vec::new();
            std::fs::File::open(path)
                .with_context(|| format!("Failed to open CA certificate {}", path.display()))?
                .take(MAX_CA_FILE_BYTES + 1)
                .read_to_end(&mut pem)
                .with_context(|| format!("Failed to read CA certificate {}", path.display()))?;
            if pem.len() as u64 > MAX_CA_FILE_BYTES {
                bail!("CA certificate file {} is too large", path.display());
            }
            let mut count = 0usize;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert
                    .map_err(|e| anyhow!("Invalid PEM in CA file {}: {:?}", path.display(), e))?;
                roots
                    .add(cert)
                    .map_err(|e| anyhow!("Unusable CA certificate in {}: {}", path.display(), e))?;
                count += 1;
            }
            if count == 0 {
                bail!(
                    "No PEM certificates (-----BEGIN CERTIFICATE-----) found in {}",
                    path.display()
                );
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }

    // The *ring* provider is deprecated upstream only because it lacks the
    // hybrid X25519MLKEM768 key exchange; the aws-lc-rs provider that has it
    // breaks the musl / aarch64 cross builds. The enrollment channel carries
    // the bearer token and public keys only (private keys never leave this
    // machine), so classical ECDHE is acceptable here.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to configure TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn connect(url: &EnrollUrl) -> Result<TcpStream> {
    let addrs: Vec<_> = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .with_context(|| format!("Failed to resolve {}", url.host))?
        .collect();
    if addrs.is_empty() {
        bail!("{} did not resolve to any address", url.host);
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(IO_TIMEOUT))?;
                stream.set_write_timeout(Some(IO_TIMEOUT))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some((addr, e)),
        }
    }
    let (addr, e) = last_err.expect("at least one address was tried");
    Err(e).with_context(|| format!("Failed to connect to enrollment server at {}", addr))
}

fn validate_token(token: &str) -> Result<()> {
    if token.is_empty() || token.len() > 4096 {
        bail!("Enrollment token must be 1-4096 characters");
    }
    if !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        bail!("Enrollment token contains whitespace or control characters");
    }
    Ok(())
}

fn build_request(url: &EnrollUrl, token: &str, body: &[u8]) -> Result<Vec<u8>> {
    validate_token(token)?;
    let mut req = format!(
        "POST {}/enroll HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: Bearer {}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json\r\n\
         User-Agent: dybervpn/{}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        url.path,
        url.host_header(),
        token,
        env!("CARGO_PKG_VERSION"),
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    Ok(req)
}

// ── Minimal, bounded HTTP/1.x response parsing ─────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Head {
    status: u16,
    header_len: usize,
    framing: Framing,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parse the status line and headers once the blank line has arrived.
fn parse_head(buf: &[u8]) -> Result<Option<Head>> {
    let crlf = find(buf, b"\r\n\r\n").map(|i| (i, i + 4));
    let lf = find(buf, b"\n\n").map(|i| (i, i + 2));
    let (head_end, body_start) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return Ok(None),
    };
    let head = std::str::from_utf8(&buf[..head_end]).context("Non-UTF-8 HTTP response headers")?;
    let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));

    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        bail!("Not an HTTP/1.x response from the enrollment server");
    }
    let code = parts.next().unwrap_or("");
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        bail!("Malformed HTTP status line from the enrollment server");
    }
    let status: u16 = code.parse().context("Malformed HTTP status code")?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            bail!("Folded HTTP headers are not supported");
        }
        let (name, value) = line
            .split_once(':')
            .context("Malformed HTTP header from the enrollment server")?;
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                bail!("Invalid Content-Length header");
            }
            let n: usize = value.parse().context("Invalid Content-Length header")?;
            if let Some(prev) = content_length {
                if prev != n {
                    bail!("Conflicting Content-Length headers");
                }
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if !value.eq_ignore_ascii_case("identity") {
                bail!("Unsupported Transfer-Encoding '{}'", value);
            }
        }
    }
    let framing = match (chunked, content_length) {
        (true, Some(_)) => bail!("Response has both Content-Length and chunked encoding"),
        (true, None) => Framing::Chunked,
        (false, Some(n)) => {
            if n > MAX_RESPONSE_BYTES {
                bail!(
                    "Enrollment response too large ({} bytes, limit {})",
                    n,
                    MAX_RESPONSE_BYTES
                );
            }
            Framing::Length(n)
        }
        (false, None) => Framing::Close,
    };
    Ok(Some(Head {
        status,
        header_len: body_start,
        framing,
    }))
}

/// Decode a chunked body. `Ok(None)` means more data is needed.
fn decode_chunked(mut data: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = find(data, b"\r\n") else {
            return Ok(None);
        };
        let size_line = std::str::from_utf8(&data[..line_end]).context("Bad chunk header")?;
        let size_str = size_line.split(';').next().unwrap_or("").trim();
        if size_str.is_empty()
            || size_str.len() > 8
            || !size_str.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!("Bad chunk size in enrollment response");
        }
        let size = usize::from_str_radix(size_str, 16).context("Bad chunk size")?;
        data = &data[line_end + 2..];
        if size == 0 {
            // Skip optional trailers up to the final blank line.
            loop {
                let Some(e) = find(data, b"\r\n") else {
                    return Ok(None);
                };
                if e == 0 {
                    return Ok(Some(out));
                }
                data = &data[e + 2..];
            }
        }
        if out.len() + size > MAX_RESPONSE_BYTES {
            bail!("Enrollment response too large");
        }
        if data.len() < size + 2 {
            return Ok(None);
        }
        if &data[size..size + 2] != b"\r\n" {
            bail!("Malformed chunk in enrollment response");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Try to extract a complete response from `buf`. `Ok(None)` = need more data.
fn try_complete(buf: &[u8], head: &Head) -> Result<Option<Vec<u8>>> {
    let body = &buf[head.header_len..];
    match head.framing {
        Framing::Length(n) if body.len() >= n => Ok(Some(body[..n].to_vec())),
        Framing::Length(_) => Ok(None),
        Framing::Chunked => decode_chunked(body),
        Framing::Close => Ok(None),
    }
}

/// Read one HTTP response (bounded to [`MAX_RESPONSE_BYTES`]) and return
/// `(status, body)`. `tls` tells whether an EOF without TLS close_notify must
/// be treated as possible truncation.
fn read_response<S: Read>(stream: &mut S, tls: bool) -> Result<(u16, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    let mut head: Option<Head> = None;
    let clean_eof = loop {
        if head.is_none() {
            head = parse_head(&buf)?;
            if head.is_none() && buf.len() > MAX_HEADER_BYTES {
                bail!(
                    "Enrollment response headers exceed {} bytes",
                    MAX_HEADER_BYTES
                );
            }
        }
        if let Some(h) = &head {
            if let Some(body) = try_complete(&buf, h)? {
                return Ok((h.status, body));
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => break true,
            Ok(n) => {
                if buf.len() + n > MAX_RESPONSE_BYTES {
                    bail!(
                        "Enrollment response exceeds {} bytes — aborting",
                        MAX_RESPONSE_BYTES
                    );
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // rustls reports a TCP close without close_notify as UnexpectedEof.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break !tls,
            Err(e) => return Err(e).context("Failed to read enrollment response"),
        }
    };

    let h = head.context("Enrollment server closed the connection before sending a response")?;
    match h.framing {
        Framing::Length(n) => bail!(
            "Enrollment response truncated ({} of {} body bytes)",
            buf.len() - h.header_len,
            n
        ),
        Framing::Chunked => bail!("Enrollment response truncated (incomplete chunked body)"),
        Framing::Close if !clean_eof => {
            bail!("TLS connection closed without close_notify; the response may be truncated")
        }
        Framing::Close => Ok((h.status, buf[h.header_len..].to_vec())),
    }
}

fn exchange<S: Read + Write>(stream: &mut S, request: &[u8], tls: bool) -> Result<(u16, Vec<u8>)> {
    stream
        .write_all(request)
        .context("Failed to send enrollment request (TLS handshake or write failed)")?;
    stream
        .flush()
        .context("Failed to send enrollment request")?;
    read_response(stream, tls)
}

/// POST the enrollment request and return `(status, body)`.
fn post_enroll(
    url: &EnrollUrl,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    token: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let request = build_request(url, token, body)?;
    let tcp = connect(url)?;
    match tls_config {
        Some(cfg) => {
            let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
                .map_err(|e| anyhow!("Invalid TLS server name '{}': {}", url.host, e))?;
            let conn = rustls::ClientConnection::new(cfg, server_name)
                .context("Failed to set up TLS connection")?;
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            exchange(&mut stream, &request, true)
        }
        None => {
            let mut stream = tcp;
            exchange(&mut stream, &request, false)
        }
    }
}

// ── Server-supplied config handling ───────────────────────────────────────

/// Private keys generated locally, base64-encoded.
#[derive(Debug, Clone)]
pub struct ClientKeys {
    /// X25519 private key.
    pub x25519: String,
    /// ML-KEM-768 decapsulation key (hybrid / pq-only).
    pub mlkem: Option<String>,
    /// ML-DSA-65 signing key (pq-only).
    pub mldsa: Option<String>,
}

const KEY_NAMES: [&str; 3] = ["private_key", "pq_private_key", "mldsa_private_key"];

impl ClientKeys {
    fn get(&self, slot: usize) -> Option<&str> {
        match slot {
            0 => Some(self.x25519.as_str()),
            1 => self.mlkem.as_deref(),
            2 => self.mldsa.as_deref(),
            _ => None,
        }
    }
}

/// Reject any server-supplied config with a top-level key other than
/// `interface` / `peer` (e.g. `[enrollment]`, `[connector]`, `[audit]`,
/// `[security]`, `[access_control]`, `[metrics]`).
pub fn check_allowed_sections(text: &str) -> Result<()> {
    let table: toml::Table =
        toml::from_str(text).context("Server-supplied client_config is not valid TOML")?;
    for key in table.keys() {
        if !ALLOWED_SECTIONS.contains(&key.as_str()) {
            bail!(
                "Refusing server-supplied config: unexpected top-level section/key `{}` \
                 (only [interface] and [[peer]] are allowed)",
                key.escape_debug()
            );
        }
    }
    if !table
        .get("interface")
        .map(|v| v.is_table())
        .unwrap_or(false)
    {
        bail!("Server-supplied config has no [interface] table");
    }
    if let Some(peer) = table.get("peer") {
        let ok = peer
            .as_array()
            .map(|a| a.iter().all(|p| p.is_table()))
            .unwrap_or(false);
        if !ok {
            bail!("Server-supplied config: `peer` must be an array of [[peer]] tables");
        }
    }
    Ok(())
}

/// If `line` assigns (or is a commented-out placeholder for) one of the
/// private-key fields, return its index into [`KEY_NAMES`].
fn key_slot(line: &str) -> Option<usize> {
    let s = line.trim_start().trim_start_matches('#').trim_start();
    let key_end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(s.len());
    let (key, rest) = s.split_at(key_end);
    if !rest.trim_start().starts_with('=') {
        return None;
    }
    KEY_NAMES.iter().position(|k| *k == key)
}

fn is_placeholder_banner(line: &str) -> bool {
    line.trim()
        .eq_ignore_ascii_case("# IMPORTANT: Add your private keys below")
}

/// Put the locally generated private keys into the `[interface]` section.
///
/// Any existing assignment or commented placeholder for `private_key`,
/// `pq_private_key` or `mldsa_private_key` (e.g.
/// `# mldsa_private_key = "YOUR_MLDSA_PRIVATE_KEY"`) is replaced in place;
/// duplicates are dropped. A key with no placeholder is inserted after the
/// preceding key (`pq_private_key` after `private_key`, `mldsa_private_key`
/// after `pq_private_key`), or at the end of `[interface]`.
pub fn inject_private_keys(template: &str, keys: &ClientKeys) -> Result<String> {
    let lines: Vec<&str> = template.lines().collect();
    let mut start = None;
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim();
        let t = t.split('#').next().unwrap_or("").trim();
        if t.strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .map(|inner| inner.trim() == "interface")
            .unwrap_or(false)
        {
            if start.is_some() {
                bail!("Server-supplied config has more than one [interface] section");
            }
            start = Some(i);
        }
    }
    let start = start.context("Server-supplied config has no [interface] section")?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with('['))
        .map(|p| p + start + 1)
        .unwrap_or(lines.len());

    enum Entry<'a> {
        Line(&'a str),
        Slot(usize),
    }
    let mut body: Vec<Entry> = Vec::new();
    let mut seen = [false; 3];
    for l in &lines[start + 1..end] {
        if is_placeholder_banner(l) {
            continue;
        }
        if let Some(k) = key_slot(l) {
            if !seen[k] {
                seen[k] = true;
                body.push(Entry::Slot(k));
            }
            continue;
        }
        body.push(Entry::Line(l));
    }

    let end_of_section = |body: &Vec<Entry>| {
        let mut pos = body.len();
        while pos > 0 && matches!(body[pos - 1], Entry::Line(l) if l.trim().is_empty()) {
            pos -= 1;
        }
        pos
    };
    if !seen[0] {
        let pos = end_of_section(&body);
        body.insert(pos, Entry::Slot(0));
    }
    for k in 1..KEY_NAMES.len() {
        if seen[k] || keys.get(k).is_none() {
            continue;
        }
        let anchor = body
            .iter()
            .position(|e| matches!(e, Entry::Slot(s) if *s == k - 1));
        let pos = match anchor {
            Some(p) => p + 1,
            None => end_of_section(&body),
        };
        body.insert(pos, Entry::Slot(k));
    }

    let mut out = String::with_capacity(template.len() + 8192);
    for l in &lines[..=start] {
        out.push_str(l);
        out.push('\n');
    }
    for e in &body {
        match e {
            Entry::Line(l) => {
                out.push_str(l);
                out.push('\n');
            }
            Entry::Slot(k) => {
                if let Some(v) = keys.get(*k) {
                    out.push_str(KEY_NAMES[*k]);
                    out.push_str(" = ");
                    out.push_str(&toml_string(v));
                    out.push('\n');
                }
            }
        }
    }
    for l in &lines[end..] {
        out.push_str(l);
        out.push('\n');
    }
    Ok(out)
}

/// Structural validation of the final (key-injected) config.
pub fn validate_enrolled_config(
    text: &str,
    assigned_ip: IpAddr,
    keys: &ClientKeys,
) -> Result<Config> {
    check_allowed_sections(text)?;
    let cfg: Config =
        toml::from_str(text).context("Server-supplied config is not a valid DyberVPN config")?;
    if !dybervpn_protocol::config::is_valid_interface_name(&cfg.interface.name) {
        bail!(
            "Server-supplied config has an invalid interface name {:?}",
            cfg.interface.name
        );
    }
    let (addr_ip, _) = parse_cidr(&cfg.interface.address)
        .context("Server-supplied config has an invalid interface address")?;
    if addr_ip != assigned_ip {
        bail!(
            "Server-supplied config address {} does not match the assigned IP {}",
            addr_ip,
            assigned_ip
        );
    }
    if cfg.interface.private_key != keys.x25519
        || cfg.interface.pq_private_key.as_deref() != keys.mlkem.as_deref()
        || cfg.interface.mldsa_private_key.as_deref() != keys.mldsa.as_deref()
    {
        bail!("Server-supplied config overrides the locally generated private keys — refusing it");
    }
    if cfg.peer.is_empty() {
        bail!("Server-supplied config contains no [[peer]]");
    }
    Ok(cfg)
}

#[derive(serde::Deserialize)]
struct EnrollResponseBody {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    assigned_ip: Option<String>,
    #[serde(default)]
    client_config: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// Make a server-provided message safe to print (bounded, no control chars).
fn sanitize(s: &str) -> String {
    s.chars()
        .take(200)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Canonical config spelling of a mode (`hybrid`, `pqonly`, `classic`).
fn mode_str(mode: OperatingMode) -> String {
    serde_json::to_value(mode)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", mode).to_lowercase())
}

/// `dybervpn enroll`.
pub fn run(args: &EnrollArgs) -> Result<()> {
    validate_peer_name(args.name)?;
    let url = EnrollUrl::parse(args.server_url)?;

    // H6 / BRK-3: real TLS for https://, explicit opt-in for plaintext.
    let tls_config = if url.tls {
        Some(tls_client_config(args.ca_cert)?)
    } else {
        if args.ca_cert.is_some() {
            bail!("--ca-cert requires an https:// server URL");
        }
        if !args.insecure {
            bail!(
                "Refusing to enroll over plaintext HTTP ({}). Use an https:// URL (add \
                 --ca-cert <pem> for a private CA), or pass --insecure to allow cleartext \
                 on a trusted network.",
                url.display()
            );
        }
        eprintln!(
            "\x1b[1;33m⚠  Enrolling over plaintext HTTP — the token and issued config are \
             sent unencrypted. Use only on a trusted network.\x1b[0m"
        );
        None
    };

    let mode: OperatingMode = args.mode.parse().context("Invalid mode")?;
    let backend = select_backend();

    eprintln!("Generating client keys...");
    let (x25519_pub, x25519_priv) = backend.x25519_keygen().context("X25519 keygen failed")?;
    let mut keys = ClientKeys {
        x25519: dybervpn_protocol::b64::encode(x25519_priv),
        mlkem: None,
        mldsa: None,
    };
    let mut request = serde_json::json!({
        "name": args.name,
        "public_key": dybervpn_protocol::b64::encode(x25519_pub),
    });
    if mode.uses_pq_kex() {
        let (pk, sk) = backend.mlkem_keygen().context("ML-KEM keygen failed")?;
        request["pq_public_key"] =
            serde_json::Value::String(dybervpn_protocol::b64::encode(pk.as_bytes()));
        keys.mlkem = Some(dybervpn_protocol::b64::encode(sk.as_bytes()));
    }
    if mode.uses_pq_auth() {
        // CRYPTO-3: keep the ML-DSA private key — it goes into the config.
        let (pk, sk) = backend.mldsa_keygen().context("ML-DSA keygen failed")?;
        request["mldsa_public_key"] =
            serde_json::Value::String(dybervpn_protocol::b64::encode(pk.as_bytes()));
        keys.mldsa = Some(dybervpn_protocol::b64::encode(sk.as_bytes()));
    }
    let body = serde_json::to_vec(&request).context("Failed to encode enrollment request")?;

    eprintln!("Enrolling '{}' with {} ...", args.name, url.display());
    let (status, resp_body) = post_enroll(&url, tls_config, args.token, &body)?;

    let parsed: Option<EnrollResponseBody> = serde_json::from_slice(&resp_body).ok();
    if status != 200 {
        let detail = parsed
            .as_ref()
            .and_then(|r| r.error.as_deref())
            .map(sanitize)
            .unwrap_or_else(|| "no error details".to_string());
        bail!("Enrollment failed (HTTP {}): {}", status, detail);
    }
    let resp = parsed.context("Enrollment server returned an invalid JSON response")?;
    if !resp.success {
        bail!(
            "Enrollment failed: {}",
            resp.error
                .as_deref()
                .map(sanitize)
                .unwrap_or_else(|| "unknown error".into())
        );
    }

    let assigned_ip: IpAddr = resp
        .assigned_ip
        .as_deref()
        .map(str::trim)
        .context("Enrollment response is missing assigned_ip")?
        .parse()
        .context("Enrollment server returned an invalid assigned_ip")?;
    let template = resp
        .client_config
        .as_deref()
        .context("Enrollment response is missing client_config")?;

    check_allowed_sections(template)?;
    let final_config = inject_private_keys(template, &keys)?;
    let config = validate_enrolled_config(&final_config, assigned_ip, &keys)?;
    let validation_warning = config.validate().err();

    let config_path = args.output.join(format!("{}.toml", args.name));
    write_secret_file(&config_path, final_config.as_bytes())
        .with_context(|| format!("Failed to write config: {}", config_path.display()))?;

    if let Some(e) = validation_warning {
        eprintln!(
            "\x1b[1;33m⚠  The issued config does not pass validation yet: {}\n   \
             Fix {} before running `dybervpn up`.\x1b[0m",
            e,
            config_path.display()
        );
    }

    let mode_name = mode_str(config.interface.mode);
    if args.json {
        let abs_path: PathBuf = if config_path.is_absolute() {
            config_path.clone()
        } else {
            std::env::current_dir()
                .map(|d| d.join(&config_path))
                .unwrap_or_else(|_| config_path.clone())
        };
        // Drop "." components (default --output is ".").
        let abs_path: PathBuf = abs_path
            .components()
            .filter(|c| !matches!(c, std::path::Component::CurDir))
            .collect();
        let out = serde_json::json!({
            "name": args.name,
            "assigned_ip": assigned_ip.to_string(),
            "config_path": abs_path.to_string_lossy(),
            "mode": mode_name,
        });
        println!("{}", out);
    } else {
        println!("\x1b[1;32m\u{2713} Enrolled successfully!\x1b[0m");
        println!();
        println!("  Name:        {}", args.name);
        println!("  Assigned IP: {}", assigned_ip);
        println!("  Config:      {}", config_path.display());
        println!("  Mode:        {}", mode_name);
        println!();
        println!("Next steps:");
        println!("  sudo dybervpn up -c {} -f", config_path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const X25519: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn keys(mlkem: bool, mldsa: bool) -> ClientKeys {
        ClientKeys {
            x25519: X25519.to_string(),
            mlkem: mlkem.then(|| "TUxLRU0=".to_string()),
            mldsa: mldsa.then(|| "TUxEU0E=".to_string()),
        }
    }

    /// Template as produced by the enrollment server (pq-only variant with
    /// the ML-DSA placeholder the updated server emits).
    const PQ_ONLY_TEMPLATE: &str = "# DyberVPN Client Configuration — laptop\n\
# Enrolled: 2026-01-01T00:00:00Z\n\
# Server: 203.0.113.1:51820\n\
\n\
[interface]\n\
name = \"dvpn0\"\n\
address = \"10.0.0.2/24\"\n\
mode = \"pqonly\"\n\
# IMPORTANT: Add your private keys below\n\
# private_key = \"YOUR_X25519_PRIVATE_KEY\"\n\
# pq_private_key = \"YOUR_MLKEM_PRIVATE_KEY\"\n\
# mldsa_private_key = \"YOUR_MLDSA_PRIVATE_KEY\"\n\
\n\
[[peer]]\n\
public_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n\
pq_public_key = \"UFE=\"\n\
mldsa_public_key = \"TURTQQ==\"\n\
allowed_ips = \"10.0.0.0/24\"\n\
endpoint = \"203.0.113.1:51820\"\n\
persistent_keepalive = 25\n";

    #[test]
    fn placeholders_are_replaced_including_mldsa() {
        let k = keys(true, true);
        let out = inject_private_keys(PQ_ONLY_TEMPLATE, &k).unwrap();
        assert!(!out.contains("YOUR_"));
        assert!(!out.contains("IMPORTANT"));
        let cfg: Config = toml::from_str(&out).unwrap();
        assert_eq!(cfg.interface.private_key, X25519);
        assert_eq!(cfg.interface.pq_private_key.as_deref(), Some("TUxLRU0="));
        assert_eq!(cfg.interface.mldsa_private_key.as_deref(), Some("TUxEU0E="));
        assert_eq!(cfg.peer[0].mldsa_public_key.as_deref(), Some("TURTQQ=="));
        validate_enrolled_config(&out, "10.0.0.2".parse().unwrap(), &k).unwrap();
    }

    #[test]
    fn mldsa_key_inserted_after_pq_key_when_no_placeholder() {
        // Current server output: no ML-DSA placeholder at all.
        let template =
            PQ_ONLY_TEMPLATE.replace("# mldsa_private_key = \"YOUR_MLDSA_PRIVATE_KEY\"\n", "");
        let out = inject_private_keys(&template, &keys(true, true)).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        let pq = lines
            .iter()
            .position(|l| l.starts_with("pq_private_key"))
            .unwrap();
        assert!(lines[pq + 1].starts_with("mldsa_private_key = \"TUxEU0E=\""));
        // Still inside [interface] (before the [[peer]] header).
        let peer = lines.iter().position(|l| *l == "[[peer]]").unwrap();
        assert!(pq + 1 < peer);
        let cfg: Config = toml::from_str(&out).unwrap();
        assert_eq!(cfg.interface.mldsa_private_key.as_deref(), Some("TUxEU0E="));
    }

    #[test]
    fn keys_inserted_when_template_has_no_placeholders_and_server_keys_overridden() {
        // Placeholders in odd formatting, plus a server-chosen private key
        // that must be replaced by ours.
        let template = "[interface]\n\
address = \"10.0.0.7/24\"\n\
private_key   =   \"U0VSVkVSQ0hPU0VO\"\n\
##pq_private_key=\"X\"\n\
mode = \"hybrid\"\n\
\n\
[[peer]]\n\
public_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n\
allowed_ips = \"10.0.0.0/24\"\n";
        let k = keys(true, false);
        let out = inject_private_keys(template, &k).unwrap();
        assert!(!out.contains("U0VSVkVSQ0hPU0VO"));
        let cfg = validate_enrolled_config(&out, "10.0.0.7".parse().unwrap(), &k).unwrap();
        assert_eq!(cfg.interface.private_key, X25519);
        assert_eq!(cfg.interface.pq_private_key.as_deref(), Some("TUxLRU0="));
        assert!(cfg.interface.mldsa_private_key.is_none());

        // Completely absent keys are appended to the end of [interface].
        let bare = "[interface]\naddress = \"10.0.0.7/24\"\n\n[[peer]]\npublic_key = \"k\"\nallowed_ips = \"10.0.0.0/24\"\n";
        let out = inject_private_keys(bare, &k).unwrap();
        let cfg: Config = toml::from_str(&out).unwrap();
        assert_eq!(cfg.interface.private_key, X25519);
        assert_eq!(cfg.interface.pq_private_key.as_deref(), Some("TUxLRU0="));
        assert_eq!(cfg.peer.len(), 1);
    }

    #[test]
    fn classic_mode_drops_unused_placeholders() {
        let template = "[interface]\naddress = \"10.0.0.2/24\"\nmode = \"classic\"\n\
# private_key = \"YOUR_X25519_PRIVATE_KEY\"\n# pq_private_key = \"YOUR_MLKEM_PRIVATE_KEY\"\n\
\n[[peer]]\npublic_key = \"k\"\nallowed_ips = \"10.0.0.0/24\"\n";
        let out = inject_private_keys(template, &keys(false, false)).unwrap();
        assert!(!out.contains("pq_private_key"));
        let cfg: Config = toml::from_str(&out).unwrap();
        assert!(cfg.interface.pq_private_key.is_none());
    }

    #[test]
    fn config_section_rejection() {
        for extra in [
            "[enrollment]\nenabled = true\ntoken = \"x\"\n",
            "[connector]\nbroker_endpoint = \"1.2.3.4:1\"\nbroker_control = \"1.2.3.4:2\"\nbroker_public_key = \"k\"\n",
            "[audit]\nenabled = false\n",
            "[security]\ncrl_path = \"/dev/null\"\n",
            "[access_control]\nenabled = false\n",
            "[metrics]\nenabled = true\n",
            "[hardware]\nbackend = \"software\"\n",
        ] {
            let text = format!("{}\n{}", PQ_ONLY_TEMPLATE, extra);
            let err = check_allowed_sections(&text).unwrap_err();
            assert!(
                err.to_string().contains("unexpected top-level"),
                "{}: {}",
                extra,
                err
            );
            // Also rejected after key injection.
            let k = keys(true, true);
            let out = inject_private_keys(&text, &k).unwrap();
            assert!(validate_enrolled_config(&out, "10.0.0.2".parse().unwrap(), &k).is_err());
        }
        // Top-level bare keys / dotted tables are rejected too.
        assert!(check_allowed_sections(&format!("foo = 1\n{}", PQ_ONLY_TEMPLATE)).is_err());
        assert!(check_allowed_sections(PQ_ONLY_TEMPLATE).is_ok());
        assert!(check_allowed_sections("[[peer]]\npublic_key = \"k\"\n").is_err());
    }

    #[test]
    fn enrolled_config_must_match_assigned_ip_and_iface_name() {
        let k = keys(true, true);
        let out = inject_private_keys(PQ_ONLY_TEMPLATE, &k).unwrap();
        assert!(validate_enrolled_config(&out, "10.0.0.3".parse().unwrap(), &k).is_err());
        let bad_name = out.replace("name = \"dvpn0\"", "name = \"../../x\"");
        assert!(validate_enrolled_config(&bad_name, "10.0.0.2".parse().unwrap(), &k).is_err());
    }

    #[test]
    fn url_parsing() {
        let u = EnrollUrl::parse("https://vpn.example.com:8443").unwrap();
        assert_eq!(
            u,
            EnrollUrl {
                tls: true,
                host: "vpn.example.com".into(),
                port: 8443,
                path: String::new()
            }
        );
        let u = EnrollUrl::parse("HTTPS://VPN.example.com/dybervpn/").unwrap();
        assert_eq!((u.port, u.path.as_str()), (443, "/dybervpn"));
        assert_eq!(u.host, "vpn.example.com");
        let u = EnrollUrl::parse("http://[2001:db8::1]:8443").unwrap();
        assert_eq!(
            (u.tls, u.host.as_str(), u.port),
            (false, "2001:db8::1", 8443)
        );
        assert_eq!(u.host_header(), "[2001:db8::1]:8443");
        let u = EnrollUrl::parse("10.0.0.1:8443").unwrap();
        assert!(!u.tls, "scheme-less URLs are plaintext and need --insecure");
        for bad in [
            "ftp://x:1",
            "https://user:pw@host",
            "https://host:0",
            "https://host:99999",
            "https://host:12ab",
            "https://ho st",
            "https://host/a?b",
            "https://",
            "https://[::1",
            "https://host\r\nX: y",
        ] {
            assert!(
                EnrollUrl::parse(bad).is_err(),
                "{:?} should be rejected",
                bad
            );
        }
    }

    #[test]
    fn request_rejects_header_injection_in_token() {
        let u = EnrollUrl::parse("https://h").unwrap();
        assert!(build_request(&u, "abc\r\nX-Evil: 1", b"{}").is_err());
        assert!(build_request(&u, "", b"{}").is_err());
        let r = build_request(&u, "tok", b"{}").unwrap();
        let r = String::from_utf8(r).unwrap();
        assert!(r.starts_with("POST /enroll HTTP/1.1\r\nHost: h\r\n"));
        assert!(r.contains("Authorization: Bearer tok\r\n"));
        assert!(r.ends_with("\r\n\r\n{}"));
    }

    fn read_all(raw: &[u8], tls: bool) -> Result<(u16, Vec<u8>)> {
        read_response(&mut std::io::Cursor::new(raw.to_vec()), tls)
    }

    #[test]
    fn http_response_parsing() {
        let (s, b) = read_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}trailing-junk",
            true,
        )
        .unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"{}"[..]));

        let (s, b) = read_all(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 5\r\n\r\nnope!",
            true,
        )
        .unwrap();
        assert_eq!((s, b.as_slice()), (401, &b"nope!"[..]));

        let (s, b) = read_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
            true,
        )
        .unwrap();
        assert_eq!((s, b.as_slice()), (200, &b"abcde"[..]));

        // Connection-close framing on plain TCP.
        let (_, b) = read_all(b"HTTP/1.0 200 OK\r\n\r\nhello", false).unwrap();
        assert_eq!(b, b"hello");

        // Truncated bodies, bad framing and oversize responses are errors.
        assert!(read_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", true).is_err());
        assert!(read_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            true
        )
        .is_err());
        assert!(read_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nab",
            true
        )
        .is_err());
        assert!(read_all(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", true).is_err());
        assert!(read_all(b"SSH-2.0-OpenSSH\r\n\r\n", true).is_err());
        assert!(read_all(b"HTTP/1.1 200 OK\r\n", true).is_err());
        let huge = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RESPONSE_BYTES + 1
        );
        assert!(read_all(huge.as_bytes(), true).is_err());
        let mut flood = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        flood.resize(MAX_RESPONSE_BYTES + 10, b'a');
        assert!(read_all(&flood, false).is_err());
    }

    #[test]
    fn tls_config_builds_with_public_roots_and_rejects_bad_ca_file() {
        assert!(tls_client_config(None).is_ok());
        let dir = std::env::temp_dir().join(format!("dybervpn-enroll-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.pem");
        std::fs::write(&bad, b"not a certificate").unwrap();
        assert!(tls_client_config(Some(&bad)).is_err());
        assert!(tls_client_config(Some(&dir.join("missing.pem"))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plaintext_requires_insecure_and_bad_names_rejected_before_network() {
        let out = std::env::temp_dir();
        let mk = |server: &'static str, name: &'static str, insecure: bool| EnrollArgs {
            server_url: server,
            token: "t",
            name,
            mode: "hybrid",
            output: &out,
            insecure,
            ca_cert: None,
            json: false,
        };
        let e = run(&mk("http://127.0.0.1:1", "laptop", false)).unwrap_err();
        assert!(e.to_string().contains("plaintext"), "{}", e);
        let e = run(&mk("127.0.0.1:1", "laptop", false)).unwrap_err();
        assert!(e.to_string().contains("plaintext"), "{}", e);
        let e = run(&mk("https://127.0.0.1:1", "../evil", false)).unwrap_err();
        assert!(e.to_string().contains("Invalid name"), "{}", e);
    }

    // ── End-to-end against the in-tree enrollment server (loopback HTTP) ──

    struct TestServer {
        addr: std::net::SocketAddr,
        dir: PathBuf,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn start_server(mode: &str, token: &str) -> TestServer {
        start_server_with(mode, token, None)
    }

    /// Self-signed certificate for localhost / 127.0.0.1 / ::1 and its key.
    const TEST_CERT: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dybervpn-tunnel/testdata/enroll-test-cert.pem"
    );
    const TEST_KEY: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../dybervpn-tunnel/testdata/enroll-test-key.pem"
    );

    fn start_server_with(
        mode: &str,
        token: &str,
        tls: Option<dybervpn_tunnel::enrollment::EnrollmentTls>,
    ) -> TestServer {
        use dybervpn_tunnel::enrollment::{EnrollmentConfig, EnrollmentServer};
        use std::sync::atomic::AtomicBool;

        let backend = select_backend();
        let (_, x_priv) = backend.x25519_keygen().unwrap();
        let (_, pq_priv) = backend.mlkem_keygen().unwrap();
        let (mldsa_pub, mldsa_priv) = backend.mldsa_keygen().unwrap();
        let mldsa_pub_b64 = dybervpn_protocol::b64::encode(mldsa_pub.as_bytes());

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let dir = std::env::temp_dir().join(format!(
            "dybervpn-enroll-e2e-{}-{}",
            std::process::id(),
            addr.port()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let server_config_path = dir.join("server.toml");
        std::fs::write(
            &server_config_path,
            format!(
                "[interface]\nprivate_key = \"{}\"\npq_private_key = \"{}\"\n\
                 mldsa_private_key = \"{}\"\nlisten_port = 51820\n\
                 address = \"10.77.0.1/24\"\nmode = \"{}\"\n",
                dybervpn_protocol::b64::encode(x_priv),
                dybervpn_protocol::b64::encode(pq_priv.as_bytes()),
                dybervpn_protocol::b64::encode(mldsa_priv.as_bytes()),
                mode
            ),
        )
        .unwrap();

        let shutdown = Arc::new(AtomicBool::new(false));
        let config = EnrollmentConfig {
            listen_addr: addr,
            token: token.to_string(),
            server_config_path,
            server_endpoint: "10.77.0.1:51820".to_string(),
            reload_flag: Arc::new(AtomicBool::new(false)),
        };
        let sd = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            let mut server = EnrollmentServer::new(config, sd);
            // As `dybervpn up` does: pq-only clients get the server's ML-DSA key.
            server.set_server_mldsa_public_key(Some(mldsa_pub_b64));
            server.set_tls(tls);
            server.run();
        });
        for _ in 0..200 {
            if TcpStream::connect(addr).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        TestServer {
            addr,
            dir,
            shutdown,
            handle: Some(handle),
        }
    }

    #[test]
    fn e2e_enroll_hybrid_and_pq_only_over_loopback() {
        for (server_mode, client_mode) in [("hybrid", "hybrid"), ("pqonly", "pq-only")] {
            let server = start_server(server_mode, "e2e-token-0123456789abcdef0123456789");
            let url = format!("http://{}", server.addr);
            let out = server.dir.join("out");
            std::fs::create_dir_all(&out).unwrap();

            // Wrong token: HTTP 401 surfaces as an error, nothing written.
            let bad = run(&EnrollArgs {
                server_url: &url,
                token: "wrong-token",
                name: "e2e-laptop",
                mode: client_mode,
                output: &out,
                insecure: true,
                ca_cert: None,
                json: true,
            })
            .unwrap_err();
            assert!(bad.to_string().contains("HTTP 401"), "{}", bad);
            assert!(!out.join("e2e-laptop.toml").exists());

            run(&EnrollArgs {
                server_url: &url,
                token: "e2e-token-0123456789abcdef0123456789",
                name: "e2e-laptop",
                mode: client_mode,
                output: &out,
                insecure: true,
                ca_cert: None,
                json: true,
            })
            .unwrap();

            let text = std::fs::read_to_string(out.join("e2e-laptop.toml")).unwrap();
            assert!(
                !text.contains("YOUR_"),
                "placeholders must be filled:\n{}",
                text
            );
            let cfg: Config = toml::from_str(&text).unwrap();
            assert_eq!(cfg.interface.address, "10.77.0.2/24");
            assert_eq!(
                dybervpn_protocol::b64::decode(&cfg.interface.private_key)
                    .unwrap()
                    .len(),
                32
            );
            let pq = cfg.interface.pq_private_key.as_deref().expect("pq key");
            assert_eq!(
                dybervpn_protocol::b64::decode(pq).unwrap().len(),
                dybervpn_protocol::types::mlkem768::SECRET_KEY_SIZE
            );
            if client_mode == "pq-only" {
                // CRYPTO-3: the ML-DSA private key is kept and written.
                let k = cfg
                    .interface
                    .mldsa_private_key
                    .as_deref()
                    .expect("mldsa_private_key must be written in pq-only mode");
                assert_eq!(
                    dybervpn_protocol::b64::decode(k).unwrap().len(),
                    dybervpn_protocol::types::mldsa65::SECRET_KEY_SIZE
                );
            } else {
                assert!(cfg.interface.mldsa_private_key.is_none());
                cfg.validate().unwrap();
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(out.join("e2e-laptop.toml"))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn e2e_enroll_over_tls_with_ca_cert() {
        use dybervpn_tunnel::enrollment::EnrollmentTls;

        let token = "e2e-tls-token-0123456789abcdef0123456789";
        let tls = EnrollmentTls::from_pem_files(Path::new(TEST_CERT), Path::new(TEST_KEY)).unwrap();
        let server = start_server_with("pqonly", token, Some(tls));
        let url = format!("https://127.0.0.1:{}", server.addr.port());
        let out = server.dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let ca = PathBuf::from(TEST_CERT);

        // Without --ca-cert the self-signed certificate is not trusted.
        let err = run(&EnrollArgs {
            server_url: &url,
            token,
            name: "tls-laptop",
            mode: "pq-only",
            output: &out,
            insecure: false,
            ca_cert: None,
            json: true,
        })
        .unwrap_err();
        let msg = format!("{:#}", err);
        assert!(
            msg.to_lowercase().contains("certificate"),
            "expected a certificate error: {}",
            msg
        );
        assert!(!out.join("tls-laptop.toml").exists());

        // Plaintext against the TLS listener fails too.
        let plain = format!("http://127.0.0.1:{}", server.addr.port());
        assert!(run(&EnrollArgs {
            server_url: &plain,
            token,
            name: "tls-laptop",
            mode: "pq-only",
            output: &out,
            insecure: true,
            ca_cert: None,
            json: true,
        })
        .is_err());
        assert!(!out.join("tls-laptop.toml").exists());

        run(&EnrollArgs {
            server_url: &url,
            token,
            name: "tls-laptop",
            mode: "pq-only",
            output: &out,
            insecure: false,
            ca_cert: Some(&ca),
            json: true,
        })
        .unwrap();
        let text = std::fs::read_to_string(out.join("tls-laptop.toml")).unwrap();
        let cfg: Config = toml::from_str(&text).unwrap();
        assert_eq!(cfg.interface.mode, dybervpn_protocol::OperatingMode::PqOnly);
        assert!(cfg.interface.mldsa_private_key.is_some());
        cfg.validate().unwrap();
    }
}
