//! Helpers for editing server configs: `add-peer` / `remove-peer` / key
//! lifecycle commands (security audit BRK-11, BRK-14, BRK-16).

use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Parse `ip/prefix` CIDR notation, enforcing prefix bounds (≤32 for IPv4,
/// ≤128 for IPv6).
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8)> {
    let s = s.trim();
    let (ip_str, prefix_str) = s
        .split_once('/')
        .with_context(|| format!("Invalid CIDR format: {}", s))?;
    if prefix_str.contains('/') {
        bail!("Invalid CIDR format: {}", s);
    }
    let ip: IpAddr = ip_str
        .parse()
        .with_context(|| format!("Invalid IP address in CIDR: {}", s))?;
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("Invalid prefix length in CIDR: {}", s);
    }
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("Invalid prefix length in CIDR: {}", s))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        bail!(
            "Invalid prefix length /{} in CIDR {} (maximum is /{})",
            prefix,
            s,
            max
        );
    }
    Ok((ip, prefix))
}

/// Validate a peer / client name: `^[A-Za-z0-9._-]{1,64}$` without a leading
/// dot. The name is used as an output file name and in config comments, so
/// this blocks path traversal and TOML/comment injection.
pub fn validate_peer_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        bail!(
            "Invalid name '{}': use 1-64 characters of [A-Za-z0-9._-], not starting with '.'",
            name.escape_debug()
        )
    }
}

/// Parse a server endpoint for a client config. The tunnel daemon parses
/// `endpoint` as a socket address, so require `IP:port` (`[v6]:port`).
pub fn parse_endpoint(s: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = s.trim().parse().with_context(|| {
        format!(
            "Invalid endpoint '{}': expected IP:port, e.g. 203.0.113.10:51820 or [2001:db8::1]:51820",
            s.escape_debug()
        )
    })?;
    if addr.port() == 0 {
        bail!("Invalid endpoint '{}': port must not be 0", s);
    }
    Ok(addr)
}

/// Encode `s` as a TOML basic string literal (quoted, fully escaped).
pub fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Derive the ML-KEM-768 encapsulation (public) key from a FIPS 203
/// decapsulation key: `dk = dk_pke (1152) || ek (1184) || H(ek) (32) || z (32)`.
pub fn mlkem_public_from_secret(sk: &[u8]) -> Result<Vec<u8>> {
    use dybervpn_protocol::types::mlkem768::{PUBLIC_KEY_SIZE, SECRET_KEY_SIZE};
    const DK_PKE_LEN: usize = 1152;
    if sk.len() != SECRET_KEY_SIZE {
        bail!(
            "pq_private_key has wrong size: {} bytes (expected {})",
            sk.len(),
            SECRET_KEY_SIZE
        );
    }
    Ok(sk[DK_PKE_LEN..DK_PKE_LEN + PUBLIC_KEY_SIZE].to_vec())
}

/// Inclusive IPv4 range covered by a CIDR.
fn v4_range(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    let net = u32::from(ip) & mask;
    (net, net | !mask)
}

/// Collect the IPv4 ranges already assigned inside the server subnet from a
/// list of peers' `allowed_ips` strings (each may hold several
/// comma-separated CIDRs). Ranges wider than the VPN subnet (e.g. a
/// `0.0.0.0/0` route) are routes, not address assignments, and are ignored.
pub fn used_v4_ranges<'a>(
    allowed_ips: impl IntoIterator<Item = &'a str>,
    server_prefix: u8,
) -> Result<Vec<(u32, u32)>> {
    let mut used = Vec::new();
    for (i, list) in allowed_ips.into_iter().enumerate() {
        for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
            let (ip, prefix) = parse_cidr(entry)
                .with_context(|| format!("peer[{}] has an invalid allowed_ips entry", i))?;
            if let IpAddr::V4(v4) = ip {
                if prefix >= server_prefix {
                    used.push(v4_range(v4, prefix));
                }
            }
        }
    }
    Ok(used)
}

/// Pick the first free host address in the server's subnet, starting after
/// the server's own address. All arithmetic is checked.
pub fn allocate_ipv4(server: Ipv4Addr, prefix: u8, used: &[(u32, u32)]) -> Result<Ipv4Addr> {
    if prefix > 30 {
        bail!(
            "Server subnet /{} is too small to assign client addresses",
            prefix
        );
    }
    let (net, bcast) = v4_range(server, prefix);
    let srv = u32::from(server);
    let first = net.checked_add(1).context("address overflow")?;
    let last = bcast.checked_sub(1).context("address underflow")?;
    let after = srv.saturating_add(1);
    let candidates = (after.max(first)..=last).chain(first..=srv.min(last));
    for c in candidates {
        if c == srv || used.iter().any(|&(lo, hi)| c >= lo && c <= hi) {
            continue;
        }
        return Ok(Ipv4Addr::from(c));
    }
    bail!("No free IP addresses in {}/{}", Ipv4Addr::from(net), prefix)
}

/// Network address string (`a.b.c.d/p`) for the server's subnet.
pub fn v4_subnet_string(server: Ipv4Addr, prefix: u8) -> String {
    let (net, _) = v4_range(server, prefix);
    format!("{}/{}", Ipv4Addr::from(net), prefix)
}

// ── Raw-text config editing ────────────────────────────────────────────────

/// True if the trimmed line opens any TOML table / array-of-tables.
pub fn is_section_boundary(line: &str) -> bool {
    line.trim_start().starts_with('[')
}

/// True if the line is a `[[peer]]` header (whitespace / trailing comment ok).
pub fn is_peer_header(line: &str) -> bool {
    let t = line.trim();
    let t = match t.find('#') {
        Some(i) => t[..i].trim_end(),
        None => t,
    };
    t.strip_prefix("[[")
        .and_then(|r| r.strip_suffix("]]"))
        .map(|inner| inner.trim() == "peer")
        .unwrap_or(false)
}

/// A `[[peer]]` block located in the raw text of a config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerBlock {
    /// First line to delete (leading `# Peer:` comments / one blank line).
    pub start: usize,
    /// Index of the `[[peer]]` header line.
    pub header: usize,
    /// One past the last line of the block.
    pub end: usize,
    /// Name from a `name = "..."` field or a `# Peer: <name>` comment.
    pub name: String,
    /// `public_key` value.
    pub public_key: String,
    /// `allowed_ips` value.
    pub allowed_ips: String,
}

/// Parse `key = value` on one line as TOML and return the string value.
fn line_string_value(line: &str, key: &str) -> Option<String> {
    let t = line.trim();
    let (k, _) = t.split_once('=')?;
    if k.trim() != key {
        return None;
    }
    let table: toml::Table = toml::from_str(t).ok()?;
    table.get(key)?.as_str().map(str::to_string)
}

/// Locate every `[[peer]]` block. A block ends at the next line that starts
/// a table (`[` after trimming) — any section, not only `[[peer]]` — so that
/// `[security]`, `[audit]`, … following a peer are never swallowed. Comment
/// lines directly above the next header belong to that header.
pub fn find_peer_blocks(lines: &[&str]) -> Vec<PeerBlock> {
    let mut blocks = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !is_peer_header(line) {
            continue;
        }
        let mut start = i;
        while start > 0 && lines[start - 1].trim().starts_with('#') {
            start -= 1;
        }
        if start > 0 && lines[start - 1].trim().is_empty() {
            start -= 1;
        }

        let mut end = lines[i + 1..]
            .iter()
            .position(|l| is_section_boundary(l))
            .map(|p| p + i + 1)
            .unwrap_or(lines.len());
        if end < lines.len() {
            while end > i + 1 && lines[end - 1].trim().starts_with('#') {
                end -= 1;
            }
        }

        let mut name = String::new();
        let mut field_name = None;
        let mut public_key = String::new();
        let mut allowed_ips = String::new();
        for l in &lines[start..i] {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("# Peer:") {
                name = rest
                    .trim()
                    .split('(')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
            }
        }
        for l in &lines[i + 1..end] {
            if let Some(v) = line_string_value(l, "name") {
                field_name = Some(v);
            } else if let Some(v) = line_string_value(l, "public_key") {
                public_key = v;
            } else if let Some(v) = line_string_value(l, "allowed_ips") {
                allowed_ips = v;
            }
        }
        if let Some(n) = field_name {
            name = n;
        }

        blocks.push(PeerBlock {
            start,
            header: i,
            end,
            name,
            public_key,
            allowed_ips,
        });
    }
    blocks
}

/// True if `identifier` exactly equals one of the CIDRs in `allowed_ips` or
/// the address part of one (no substring matching: `10.0.0.2` must not
/// match `10.0.0.20/32`).
pub fn allowed_ips_match(allowed_ips: &str, identifier: &str) -> bool {
    let id = identifier.trim();
    !id.is_empty()
        && allowed_ips
            .split(',')
            .map(str::trim)
            .any(|cidr| cidr == id || cidr.split('/').next() == Some(id))
}

/// Find the peer blocks matching `identifier`: exact name / public key / IP
/// first; only if none match exactly, a case-insensitive name substring or
/// public-key prefix.
pub fn match_peer_blocks<'a>(blocks: &'a [PeerBlock], identifier: &str) -> Vec<&'a PeerBlock> {
    let id = identifier.trim();
    if id.is_empty() {
        return Vec::new();
    }
    let exact: Vec<&PeerBlock> = blocks
        .iter()
        .filter(|b| {
            (!b.name.is_empty() && b.name.eq_ignore_ascii_case(id))
                || (!b.public_key.is_empty() && b.public_key == id)
                || allowed_ips_match(&b.allowed_ips, id)
        })
        .collect();
    if !exact.is_empty() {
        return exact;
    }
    let lower = id.to_lowercase();
    blocks
        .iter()
        .filter(|b| {
            (!b.name.is_empty() && b.name.to_lowercase().contains(&lower))
                || (!b.public_key.is_empty() && b.public_key.to_lowercase().starts_with(&lower))
        })
        .collect()
}

/// Return the config text with lines `[start, end)` removed (trailing blank
/// lines trimmed, final newline kept).
pub fn remove_line_range(lines: &[&str], start: usize, end: usize) -> String {
    let mut kept: Vec<&str> = lines
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx < start || *idx >= end)
        .map(|(_, l)| *l)
        .collect();
    while kept.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        kept.pop();
    }
    kept.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cidr_enforces_prefix_bounds() {
        assert_eq!(
            parse_cidr("10.0.0.1/24").unwrap(),
            ("10.0.0.1".parse().unwrap(), 24)
        );
        assert!(parse_cidr("10.0.0.1/32").is_ok());
        assert!(parse_cidr("10.0.0.1/33").is_err());
        assert!(parse_cidr("10.0.0.1/255").is_err());
        assert!(parse_cidr("fd00::1/128").is_ok());
        assert!(parse_cidr("fd00::1/129").is_err());
        assert!(parse_cidr("10.0.0.1").is_err());
        assert!(parse_cidr("10.0.0.1/").is_err());
        assert!(parse_cidr("10.0.0.1/+8").is_err());
        assert!(parse_cidr("10.0.0.1/8/8").is_err());
        assert!(parse_cidr("nope/8").is_err());
    }

    #[test]
    fn peer_name_validation() {
        for ok in ["laptop", "alice-laptop", "a.b_c-1", "A", &"x".repeat(64)] {
            assert!(validate_peer_name(ok).is_ok(), "{} should be valid", ok);
        }
        for bad in [
            "",
            ".hidden",
            "..",
            "../etc/passwd",
            "a/b",
            "a\\b",
            "evil\n[[peer]]",
            "with space",
            "quote\"",
            "semi;colon",
            &"x".repeat(65),
            "ünïcode",
        ] {
            assert!(
                validate_peer_name(bad).is_err(),
                "{:?} should be rejected",
                bad
            );
        }
    }

    #[test]
    fn endpoint_must_be_socket_addr() {
        assert!(parse_endpoint("203.0.113.10:51820").is_ok());
        assert!(parse_endpoint("[2001:db8::1]:51820").is_ok());
        assert!(parse_endpoint("203.0.113.10").is_err());
        assert!(parse_endpoint("203.0.113.10:0").is_err());
        assert!(parse_endpoint("1.2.3.4:5\"\n[[peer]]").is_err());
    }

    #[test]
    fn toml_string_round_trips_hostile_input() {
        for s in [
            "plain",
            "quote\" and \\ backslash",
            "line\nbreak\r\n[[peer]]\nallowed_ips = \"0.0.0.0/0\"",
            "tab\tand \u{1} ctrl \u{7f}",
            "unicode ✓",
        ] {
            let doc = format!("v = {}\n", toml_string(s));
            let t: toml::Table = toml::from_str(&doc).unwrap();
            assert_eq!(t.len(), 1, "no injected keys for {:?}", s);
            assert_eq!(t["v"].as_str().unwrap(), s);
        }
    }

    #[test]
    fn mlkem_public_key_derivation_matches_keygen() {
        let backend = dybervpn_protocol::select_backend();
        let (pk, sk) = backend.mlkem_keygen().unwrap();
        assert_eq!(
            mlkem_public_from_secret(sk.as_bytes()).unwrap(),
            pk.as_bytes()
        );
        assert!(mlkem_public_from_secret(&[0u8; 100]).is_err());
    }

    #[test]
    fn allocator_considers_every_cidr_and_never_duplicates() {
        let server: Ipv4Addr = "10.0.0.1".parse().unwrap();
        // .2 is hidden as the *second* entry of a multi-CIDR list.
        let used = used_v4_ranges(
            ["192.168.50.0/24, 10.0.0.2/32", "10.0.0.3/32", "0.0.0.0/0"],
            24,
        )
        .unwrap();
        assert_eq!(
            allocate_ipv4(server, 24, &used).unwrap(),
            "10.0.0.4".parse::<Ipv4Addr>().unwrap()
        );

        // A sub-range routed to a peer is treated as used.
        let used = used_v4_ranges(["10.0.0.0/30"], 24).unwrap();
        assert_eq!(
            allocate_ipv4(server, 24, &used).unwrap(),
            "10.0.0.4".parse::<Ipv4Addr>().unwrap()
        );

        // Server at the top of the range wraps to the bottom; no u8 overflow.
        let server: Ipv4Addr = "10.0.0.254".parse().unwrap();
        assert_eq!(
            allocate_ipv4(server, 24, &[]).unwrap(),
            "10.0.0.1".parse::<Ipv4Addr>().unwrap()
        );

        // Full /30: only .1 and .2 are hosts; server is .1, peer is .2.
        let server: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let used = used_v4_ranges(["10.0.0.2/32"], 30).unwrap();
        assert!(allocate_ipv4(server, 30, &used).is_err());
        assert!(allocate_ipv4(server, 31, &[]).is_err());

        // Larger subnets work beyond the last octet.
        let server: Ipv4Addr = "10.1.0.1".parse().unwrap();
        let used = used_v4_ranges(["10.1.0.0/24"], 16).unwrap();
        assert_eq!(
            allocate_ipv4(server, 16, &used).unwrap(),
            "10.1.1.0".parse::<Ipv4Addr>().unwrap()
        );
        assert_eq!(v4_subnet_string(server, 16), "10.1.0.0/16");

        assert!(used_v4_ranges(["10.0.0.2/33"], 24).is_err());
    }

    const SERVER_CFG: &str = r#"[interface]
name = "dvpn0"
private_key = "AAAA"
address = "10.0.0.1/24"

# Peer: alice (added 2026-01-01 00:00)
[[peer]]
public_key = "ALICEKEY"
allowed_ips = "10.0.0.2/32"
persistent_keepalive = 25

# Peer: bob (added 2026-01-01 00:00)
[[peer]]
public_key = "BOBKEY"
allowed_ips = "10.0.0.20/32"

# Revocation settings
[security]
crl_path = "/etc/dybervpn/revoked-keys.json"

[audit]
enabled = true

[[peer]]
name = "carol"
public_key = "CAROLKEY"
allowed_ips = "10.0.0.3/32, 192.168.7.0/24"

[enrollment]
enabled = true
"#;

    #[test]
    fn peer_blocks_end_at_any_section_header() {
        let lines: Vec<&str> = SERVER_CFG.lines().collect();
        let blocks = find_peer_blocks(&lines);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].name, "alice");
        assert_eq!(blocks[1].name, "bob");
        assert_eq!(blocks[1].public_key, "BOBKEY");
        assert_eq!(blocks[2].name, "carol");

        // Removing bob (followed by [security]/[audit]) keeps those sections
        // and the comment that introduces [security].
        let out = remove_line_range(&lines, blocks[1].start, blocks[1].end);
        let t: toml::Table = toml::from_str(&out).unwrap();
        assert!(!out.contains("BOBKEY"));
        assert!(out.contains("# Revocation settings\n[security]"));
        assert_eq!(
            t["security"]["crl_path"].as_str(),
            Some("/etc/dybervpn/revoked-keys.json")
        );
        assert_eq!(t["audit"]["enabled"].as_bool(), Some(true));
        assert_eq!(t["enrollment"]["enabled"].as_bool(), Some(true));
        assert_eq!(t["peer"].as_array().unwrap().len(), 2);

        // Removing the last peer keeps the trailing [enrollment] section.
        let out = remove_line_range(&lines, blocks[2].start, blocks[2].end);
        let t: toml::Table = toml::from_str(&out).unwrap();
        assert!(!out.contains("CAROLKEY"));
        assert_eq!(t["enrollment"]["enabled"].as_bool(), Some(true));
        assert_eq!(t["peer"].as_array().unwrap().len(), 2);

        // Removing the first peer leaves the others intact.
        let out = remove_line_range(&lines, blocks[0].start, blocks[0].end);
        assert!(!out.contains("ALICEKEY"));
        assert!(out.contains("# Peer: bob"));
        let t: toml::Table = toml::from_str(&out).unwrap();
        assert_eq!(t["peer"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn peer_matching_is_exact_for_ips() {
        let lines: Vec<&str> = SERVER_CFG.lines().collect();
        let blocks = find_peer_blocks(&lines);

        // "10.0.0.2" must match alice only, never bob's 10.0.0.20.
        let m = match_peer_blocks(&blocks, "10.0.0.2");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "alice");
        let m = match_peer_blocks(&blocks, "10.0.0.20/32");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "bob");
        // Second CIDR of a multi-entry list.
        let m = match_peer_blocks(&blocks, "192.168.7.0/24");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].name, "carol");
        // Exact name wins; substring fallback still works.
        assert_eq!(match_peer_blocks(&blocks, "BOB")[0].name, "bob");
        assert_eq!(match_peer_blocks(&blocks, "aro")[0].name, "carol");
        assert!(match_peer_blocks(&blocks, "10.0.0.9").is_empty());
        assert!(match_peer_blocks(&blocks, "").is_empty());
    }

    #[test]
    fn peer_header_detection() {
        assert!(is_peer_header("[[peer]]"));
        assert!(is_peer_header("  [[ peer ]]  # comment"));
        assert!(!is_peer_header("[peer]"));
        assert!(!is_peer_header("[[peers]]"));
        assert!(!is_peer_header("# [[peer]]"));
    }
}
