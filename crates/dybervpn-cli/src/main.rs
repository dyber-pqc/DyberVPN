//! DyberVPN CLI — Post-Quantum VPN Command Line Interface

#![allow(
    clippy::redundant_closure,
    clippy::needless_borrows_for_generic_args,
    clippy::ptr_arg,
    clippy::collapsible_if,
    clippy::needless_range_loop,
    clippy::absurd_extreme_comparisons,
    unreachable_code,
    unused_imports,
    unused_variables,
    unused_mut,
    dead_code
)]

mod enroll;
mod peers;
mod pidfile;
mod protect;
mod secure_fs;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use dybervpn_protocol::{select_backend, Config, OperatingMode};
use dybervpn_tunnel::{Daemon, PeerConfig, TunnelConfig};
use peers::parse_cidr;
use pidfile::{remove_pid_file, write_pid_file};
use secure_fs::write_secret_file;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

/// DyberVPN — Post-Quantum VPN for Infrastructure You Control
#[derive(Parser)]
#[command(name = "dybervpn")]
#[command(author = "Dyber, Inc.")]
#[command(version)]
#[command(about = "A WireGuard-compatible post-quantum VPN", long_about = None)]
struct Cli {
    /// Enable verbose logging
    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new key pair (classical + post-quantum)
    Genkey {
        /// Operating mode (pq-only, hybrid, classic). pq-only, the default
        /// since v0.4, adds ML-DSA-65 signing keys.
        #[arg(short, long, default_value = "pq-only")]
        mode: String,

        /// Output format (toml, wg)
        #[arg(short, long, default_value = "toml")]
        format: String,
    },

    /// Derive public key from private key (reads from stdin)
    Pubkey,

    /// Start the VPN tunnel
    Up {
        /// Configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Run in foreground (don't daemonize)
        #[arg(short, long)]
        foreground: bool,

        /// Allow the enrollment API to serve plaintext HTTP on a non-loopback
        /// address (same as `insecure = true` in [enrollment]). Without this,
        /// and without tls_cert / tls_key, the daemon refuses to start.
        #[arg(long)]
        insecure: bool,

        #[command(flatten)]
        protection: protect::ProtectionArgs,
    },

    /// Stop the VPN tunnel
    Down {
        /// Interface name (e.g., dvpn0)
        interface: String,
    },

    /// Show tunnel status
    Status {
        /// Interface name (optional, shows all if not specified)
        interface: Option<String>,

        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },

    /// Validate configuration file
    Check {
        /// Configuration file path
        #[arg(short, long)]
        config: PathBuf,
    },

    /// Interactive setup wizard
    Init {
        /// Initialize as server
        #[arg(long)]
        server: bool,

        /// Initialize as client (specify server IP)
        #[arg(long)]
        client: Option<String>,

        /// Output directory
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },

    /// Show version and crypto backend info
    Version,

    /// Show benchmark information
    Benchmark {
        /// Number of iterations
        #[arg(short, long, default_value = "1000")]
        iterations: usize,
    },

    /// Generate an ML-DSA-65 signing keypair for release/artifact signing
    SignKeygen {
        /// Output directory for the keypair files
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Key name prefix (creates <name>.mldsa.key and <name>.mldsa.pub)
        #[arg(short, long, default_value = "release-signing")]
        name: String,
    },

    /// Sign a file with ML-DSA-65 (post-quantum digital signature)
    Sign {
        /// File to sign
        file: PathBuf,

        /// Path to ML-DSA-65 private key (.mldsa.key)
        #[arg(short, long)]
        key: PathBuf,

        /// Output signature file path (default: <file>.sig.mldsa)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Verify an ML-DSA-65 signature on a file
    Verify {
        /// File to verify
        file: PathBuf,

        /// Path to ML-DSA-65 public key (.mldsa.pub)
        #[arg(short, long)]
        key: PathBuf,

        /// Signature file path (default: <file>.sig.mldsa)
        #[arg(short, long)]
        sig: Option<PathBuf>,
    },

    /// Add a new peer to a server config and generate client config
    AddPeer {
        /// Server configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Client name (used for output filename; 1-64 characters of
        /// [A-Za-z0-9._-], not starting with '.')
        #[arg(short, long)]
        name: String,

        /// Server endpoint for the client config, as IP:port
        /// (e.g. 203.0.113.10:51820 or [2001:db8::1]:51820)
        #[arg(short, long)]
        endpoint: String,

        /// Output directory for client config
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },

    /// Remove a peer from a server config
    RemovePeer {
        /// Server configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Peer to remove (name, public key prefix, or VPN IP)
        #[arg(short, long)]
        peer: String,

        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// List all peers in a server config
    ListPeers {
        /// Configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },

    /// Send SIGHUP to a running tunnel to reload its config
    Reload {
        /// Interface name (e.g., dvpn0)
        interface: String,
    },

    /// Enroll this client with a DyberVPN server's enrollment API
    Enroll {
        /// Server enrollment URL (e.g., https://vpn.example.com:8443). The
        /// server certificate and host name are verified; plaintext http://
        /// URLs require --insecure.
        #[arg(short, long)]
        server: String,

        /// Enrollment token. If omitted, the DYBERVPN_ENROLL_TOKEN environment
        /// variable is used. Prefer the environment variable: a token passed
        /// on the command line is visible to other local users via the
        /// process list (security audit M11). --token takes precedence if
        /// both are set.
        #[arg(short, long)]
        token: Option<String>,

        /// Client name (1-64 characters of [A-Za-z0-9._-]; also the output
        /// file name)
        #[arg(short, long)]
        name: String,

        /// Operating mode (pq-only, hybrid, classic); must match the
        /// server's. pq-only is the default since v0.4.
        #[arg(short, long, default_value = "pq-only")]
        mode: String,

        /// Output directory for client config
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Allow enrolling over plaintext HTTP. Without this, a non-HTTPS
        /// server URL is refused because the token and issued config would
        /// travel in the clear (security audit H6). Has no effect on https://
        /// URLs: certificate verification is never disabled.
        #[arg(long)]
        insecure: bool,

        /// PEM file with the CA certificate(s) that issued the enrollment
        /// server's TLS certificate (private PKI). When given, only these CAs
        /// are trusted instead of the public web roots.
        #[arg(long, value_name = "PEM_FILE")]
        ca_cert: Option<PathBuf>,

        /// Print a single JSON object {name, assigned_ip, config_path, mode}
        /// on stdout instead of the human-readable summary.
        #[arg(long)]
        json: bool,
    },

    /// Revoke a peer's key (add to CRL, optionally disconnect immediately)
    RevokeKey {
        /// Server configuration file path (to locate CRL path)
        #[arg(short, long)]
        config: PathBuf,

        /// Peer to revoke (name, public key prefix, or VPN IP)
        #[arg(short, long)]
        peer: String,

        /// Reason for revocation
        #[arg(short, long, default_value = "administrative")]
        reason: String,

        /// Your identifier (admin email/name for audit trail)
        #[arg(short = 'b', long)]
        revoked_by: Option<String>,

        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Temporarily suspend a peer's key
    SuspendKey {
        /// Server configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Peer to suspend (name, public key prefix, or VPN IP)
        #[arg(short, long)]
        peer: String,

        /// Suspension expiry (RFC 3339 timestamp, or duration like "24h", "7d")
        #[arg(short, long)]
        expires: Option<String>,

        /// Your identifier (admin email/name)
        #[arg(short = 'b', long)]
        revoked_by: Option<String>,
    },

    /// Reinstate a previously revoked or suspended key
    ReinstateKey {
        /// Server configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Peer to reinstate (name, public key prefix, or VPN IP)
        #[arg(short, long)]
        peer: String,

        /// Skip confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// List all revoked and suspended keys
    ListRevoked {
        /// Server configuration file path
        #[arg(short, long)]
        config: PathBuf,

        /// Output as JSON
        #[arg(short, long)]
        json: bool,
    },

    /// Run the cryptographic self-tests: NIST known-answer tests, in-memory
    /// handshakes in every mode, and downgrade/tamper checks
    SelfTest {
        /// Output as JSON
        #[arg(short, long)]
        json: bool,

        /// Also run the full NIST ACVP test files in this directory
        /// (fetch them with scripts/fetch-acvp-vectors.sh)
        #[arg(long, value_name = "DIR")]
        acvp_dir: Option<PathBuf>,
    },

    /// Run as a ZTNA Connector (outbound tunnel to a Broker)
    Connect {
        /// Connector configuration file path (TOML with [connector] section)
        #[arg(short, long)]
        config: PathBuf,

        /// Operating mode override (hybrid, pq-only, classic)
        #[arg(short, long)]
        mode: Option<String>,
    },

    /// Run as a ZTNA Broker (relay between Clients and Connectors)
    Broker {
        /// Broker configuration file path
        #[arg(short, long)]
        config: PathBuf,
    },

    /// Lockdown mode: block all traffic outside DyberVPN tunnels, even while
    /// no tunnel is connected
    Lockdown {
        #[command(subcommand)]
        action: protect::LockdownAction,
    },

    /// Audit log tools
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Verify the hash chain of an audit log (security audit TUN-12).
    ///
    /// Exits non-zero and names the first broken record if a record was
    /// edited, or records were deleted, inserted or reordered.
    Verify {
        /// Audit log file(s) in chain order, oldest first
        /// (e.g. audit.jsonl.2 audit.jsonl.1 audit.jsonl)
        #[arg(required = true, value_name = "FILE")]
        files: Vec<PathBuf>,

        /// Also check the rotated files FILE.N ... FILE.1 before FILE
        /// (give a single FILE)
        #[arg(long)]
        rotated: bool,

        /// Output the report as JSON
        #[arg(short, long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging
    let filter = if cli.verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::new("info")
    };

    tracing_subscriber::registry()
        .with(fmt::layer().with_writer(std::io::stderr))
        .with(filter)
        .init();

    match cli.command {
        Commands::Genkey { mode, format } => cmd_genkey(&mode, &format),
        Commands::Pubkey => cmd_pubkey(),
        Commands::Up {
            config,
            foreground,
            insecure,
            protection,
        } => cmd_up(&config, foreground, insecure, protection),
        Commands::Lockdown { action } => protect::cmd_lockdown(action),
        Commands::Down { interface } => cmd_down(&interface),
        Commands::Status { interface, json } => cmd_status(interface.as_deref(), json),
        Commands::Check { config } => cmd_check(&config),
        Commands::Init {
            server,
            client,
            output,
        } => cmd_init(server, client.as_deref(), &output),
        Commands::Version => cmd_version(),
        Commands::Benchmark { iterations } => cmd_benchmark(iterations),
        Commands::SignKeygen { output, name } => cmd_sign_keygen(&output, &name),
        Commands::Sign { file, key, output } => cmd_sign(&file, &key, output.as_deref()),
        Commands::Verify { file, key, sig } => cmd_verify(&file, &key, sig.as_deref()),
        Commands::AddPeer {
            config,
            name,
            endpoint,
            output,
        } => cmd_add_peer(&config, &name, &endpoint, &output),
        Commands::RemovePeer { config, peer, yes } => cmd_remove_peer(&config, &peer, yes),
        Commands::ListPeers { config, json } => cmd_list_peers(&config, json),
        Commands::Reload { interface } => cmd_reload(&interface),
        Commands::Enroll {
            server,
            token,
            name,
            mode,
            output,
            insecure,
            ca_cert,
            json,
        } => {
            // M11: --token takes precedence; otherwise fall back to the
            // DYBERVPN_ENROLL_TOKEN environment variable, which keeps the
            // secret out of argv (and therefore out of the process list).
            let from_cli = token.as_deref().map(|t| !t.is_empty()).unwrap_or(false);
            let token = token
                .filter(|t| !t.is_empty())
                .or_else(|| std::env::var("DYBERVPN_ENROLL_TOKEN").ok())
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "enrollment token required: set DYBERVPN_ENROLL_TOKEN or pass --token"
                    )
                })?;
            if from_cli {
                eprintln!(
                    "Warning: a token given on the command line is visible to other local \
                     users in the process list; prefer the DYBERVPN_ENROLL_TOKEN environment \
                     variable."
                );
            }
            enroll::run(&enroll::EnrollArgs {
                server_url: &server,
                token: &token,
                name: &name,
                mode: &mode,
                output: &output,
                insecure,
                ca_cert: ca_cert.as_deref(),
                json,
            })
        }
        Commands::RevokeKey {
            config,
            peer,
            reason,
            revoked_by,
            yes,
        } => cmd_revoke_key(&config, &peer, &reason, revoked_by.as_deref(), yes),
        Commands::SuspendKey {
            config,
            peer,
            expires,
            revoked_by,
        } => cmd_suspend_key(&config, &peer, expires.as_deref(), revoked_by.as_deref()),
        Commands::ReinstateKey { config, peer, yes } => cmd_reinstate_key(&config, &peer, yes),
        Commands::ListRevoked { config, json } => cmd_list_revoked(&config, json),
        Commands::SelfTest { json, acvp_dir } => cmd_self_test(json, acvp_dir.as_deref()),
        Commands::Connect { config, mode } => cmd_connect(&config, mode.as_deref()),
        Commands::Broker { config } => cmd_broker(&config),
        Commands::Audit {
            command:
                AuditCommand::Verify {
                    files,
                    rotated,
                    json,
                },
        } => cmd_audit_verify(&files, rotated, json),
    }
}

/// `dybervpn audit verify`: check an audit log's hash chain (TUN-12).
fn cmd_audit_verify(files: &[PathBuf], rotated: bool, json: bool) -> Result<()> {
    use dybervpn_tunnel::audit::{chain_files, verify_chain};

    let files = if rotated {
        if files.len() != 1 {
            anyhow::bail!("--rotated takes a single audit log file");
        }
        chain_files(&files[0])
    } else {
        files.to_vec()
    };
    let report = verify_chain(&files).context("Failed to read the audit log")?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("Failed to encode the report")?
        );
    } else {
        let span = match (report.first_seq, report.last_seq) {
            (Some(a), Some(b)) => format!(" (seq {}..{})", a, b),
            _ => String::new(),
        };
        if report.is_ok() {
            println!(
                "\u{2713} Audit log hash chain intact: {} record(s){} in {} file(s)",
                report.records,
                span,
                files.len()
            );
            if let (Some(seq), Some(hash)) = (report.last_seq, report.head_hash.as_deref()) {
                println!("  head: seq {}  sha256 {}", seq, hash);
                println!(
                    "  Keep the head hash (or the records) off this host: records removed \
                     from the end of the log leave no other trace."
                );
            }
        } else {
            println!("\u{2717} Audit log hash chain BROKEN");
            if report.records > 0 {
                println!(
                    "  {} record(s){} verified before the break",
                    report.records, span
                );
            }
        }
        for note in &report.notes {
            println!("  note: {}", note);
        }
    }

    if let Some(err) = &report.error {
        let seq = err.seq.map(|s| format!(" (seq {})", s)).unwrap_or_default();
        anyhow::bail!(
            "first broken record: {} line {}{}: {}",
            err.file,
            err.line,
            seq,
            err.reason
        );
    }
    Ok(())
}

/// Generate a new key pair
/// `mode` as written in config files (the serde form).
fn config_mode_name(mode: OperatingMode) -> &'static str {
    match mode {
        OperatingMode::Hybrid => "hybrid",
        OperatingMode::PqOnly => "pqonly",
        OperatingMode::Classic => "classic",
    }
}

fn cmd_genkey(mode: &str, format: &str) -> Result<()> {
    let mode: OperatingMode = mode.parse().context("Invalid mode")?;
    let backend = select_backend();

    // Generate classical X25519 key. No Ed25519 key: the handshake never
    // used one (audit CRYPTO-9). Hybrid mode authenticates with the X25519
    // static key, pq-only mode adds the ML-DSA-65 key below.
    let (x25519_pub, x25519_priv) = backend
        .x25519_keygen()
        .context("Failed to generate X25519 key")?;

    match format {
        "toml" => {
            println!("# DyberVPN Key Pair");
            println!("# Mode: {:?}", mode);
            println!("# Generated: {}", chrono::Utc::now().to_rfc3339());
            println!();
            println!("[interface]");
            println!("mode = \"{}\"", config_mode_name(mode));
            println!(
                "private_key = \"{}\"",
                dybervpn_protocol::b64::encode(x25519_priv)
            );
            println!(
                "# public_key = \"{}\"",
                dybervpn_protocol::b64::encode(x25519_pub)
            );
        }
        "wg" => {
            // WireGuard-compatible format
            println!("{}", dybervpn_protocol::b64::encode(x25519_priv));
        }
        _ => {
            anyhow::bail!("Unknown format: {}. Use 'toml' or 'wg'", format);
        }
    }

    // Generate PQ keys if needed
    if mode.uses_pq_kex() && format == "toml" {
        println!();
        println!("# Post-Quantum Keys (ML-KEM-768)");

        let (mlkem_pub, mlkem_priv) = backend
            .mlkem_keygen()
            .context("Failed to generate ML-KEM key")?;

        println!(
            "pq_private_key = \"{}\"",
            dybervpn_protocol::b64::encode(mlkem_priv.as_bytes())
        );
        println!(
            "# pq_public_key = \"{}\"",
            dybervpn_protocol::b64::encode(mlkem_pub.as_bytes())
        );
    }

    // Generate ML-DSA keys if in pq-only mode (for authentication)
    if mode.uses_pq_auth() && format == "toml" {
        println!();
        println!("# Post-Quantum Signing Keys (ML-DSA-65)");

        let (mldsa_pub, mldsa_priv) = backend
            .mldsa_keygen()
            .context("Failed to generate ML-DSA key")?;

        println!(
            "mldsa_private_key = \"{}\"",
            dybervpn_protocol::b64::encode(mldsa_priv.as_bytes())
        );
        println!(
            "# mldsa_public_key = \"{}\"",
            dybervpn_protocol::b64::encode(mldsa_pub.as_bytes())
        );
    }

    eprintln!();
    eprintln!("Keys generated successfully.");
    eprintln!("Save the private keys securely and share only the public keys.");

    Ok(())
}

/// Add a new peer to server config and generate client config
/// How long add-peer / remove-peer wait for the server config lock that the
/// enrollment server also takes (TUN-6), so concurrent writers never lose a
/// peer.
const CONFIG_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn lock_server_config(path: &Path) -> Result<dybervpn_tunnel::enrollment::ConfigLock> {
    dybervpn_tunnel::enrollment::ConfigLock::acquire(path, CONFIG_LOCK_TIMEOUT).with_context(|| {
        format!(
            "Could not lock {} (another dybervpn command or the enrollment API is writing it)",
            path.display()
        )
    })
}

/// The server's ML-DSA-65 public key, derived from `interface.mldsa_private_key`
/// (CRYPTO-3/CRYPTO-5). pq-only clients need it to authenticate the server.
fn server_mldsa_public_b64(config: &Config) -> Result<Option<String>> {
    let Some(sk_b64) = config.interface.mldsa_private_key.as_deref() else {
        return Ok(None);
    };
    let sk_bytes = dybervpn_protocol::b64::decode(sk_b64.trim())
        .context("interface.mldsa_private_key is not valid base64")?;
    let sk = dybervpn_protocol::MlDsaSecretKey::from_bytes(&sk_bytes)
        .map_err(|e| anyhow::anyhow!("Invalid interface.mldsa_private_key: {}", e))?;
    let pk = select_backend()
        .mldsa_public_from_secret(&sk)
        .map_err(|e| anyhow::anyhow!("Cannot derive the server's ML-DSA public key: {}", e))?;
    Ok(Some(dybervpn_protocol::b64::encode(pk.as_bytes())))
}

fn cmd_add_peer(
    server_config_path: &Path,
    client_name: &str,
    endpoint: &str,
    output_dir: &Path,
) -> Result<()> {
    use peers::toml_string;

    // BRK-14: validate every user-supplied value before it reaches a file.
    // The name becomes a file name and a config comment; the endpoint is
    // re-rendered from its parsed form, so nothing unvalidated is written.
    peers::validate_peer_name(client_name)?;
    let endpoint = peers::parse_endpoint(endpoint)?.to_string();

    let backend = select_backend();

    // Hold the config lock from the read until the append (TUN-6).
    let _config_lock = lock_server_config(server_config_path)?;

    // Read and parse server config
    let server_config_str = fs::read_to_string(server_config_path).with_context(|| {
        format!(
            "Failed to read server config: {}",
            server_config_path.display()
        )
    })?;

    let server_config: Config =
        toml::from_str(&server_config_str).context("Failed to parse server config")?;

    let lines: Vec<&str> = server_config_str.lines().collect();
    if peers::find_peer_blocks(&lines)
        .iter()
        .any(|b| b.name.eq_ignore_ascii_case(client_name))
    {
        anyhow::bail!(
            "A peer named '{}' already exists in {}",
            client_name,
            server_config_path.display()
        );
    }

    // Extract server's public keys from private keys
    let server_priv_bytes = dybervpn_protocol::b64::decode(&server_config.interface.private_key)
        .context("Invalid server private_key base64")?;
    let server_priv_arr: [u8; 32] = server_priv_bytes.as_slice().try_into().map_err(|_| {
        anyhow::anyhow!(
            "Server private_key must be 32 bytes (got {})",
            server_priv_bytes.len()
        )
    })?;
    let server_secret = x25519_dalek::StaticSecret::from(server_priv_arr);
    let server_public = x25519_dalek::PublicKey::from(&server_secret);
    let server_public_b64 = dybervpn_protocol::b64::encode(server_public.as_bytes());

    // The ML-KEM-768 decapsulation key embeds the encapsulation (public) key.
    let server_pq_public_b64 = match server_config.interface.pq_private_key {
        Some(ref pq_priv) => {
            let pq_priv_bytes = dybervpn_protocol::b64::decode(pq_priv)
                .context("Invalid server pq_private_key base64")?;
            Some(dybervpn_protocol::b64::encode(
                peers::mlkem_public_from_secret(&pq_priv_bytes)
                    .context("Cannot derive the server's ML-KEM public key")?,
            ))
        }
        None => None,
    };

    // Determine next available IP: every CIDR of every peer is considered and
    // all address arithmetic is checked (BRK-14).
    let (server_ip, prefix) = parse_cidr(&server_config.interface.address)?;
    let server_v4 = match server_ip {
        IpAddr::V4(v4) => v4,
        _ => anyhow::bail!("Only IPv4 supported for auto-IP assignment"),
    };
    let used = peers::used_v4_ranges(
        server_config.peer.iter().map(|p| p.allowed_ips.as_str()),
        prefix,
    )?;
    let client_ip = peers::allocate_ipv4(server_v4, prefix, &used)?.to_string();
    let client_cidr = format!("{}/{}", client_ip, prefix);
    let subnet = peers::v4_subnet_string(server_v4, prefix);

    // Generate client keys
    let mode = server_config.interface.mode;
    let (client_x25519_pub, client_x25519_priv) = backend
        .x25519_keygen()
        .context("Failed to generate X25519 key")?;

    let mut client_pq = None; // (public, private) base64
    if mode.uses_pq_kex() {
        let (mlkem_pub, mlkem_priv) = backend
            .mlkem_keygen()
            .context("Failed to generate ML-KEM key")?;
        client_pq = Some((
            dybervpn_protocol::b64::encode(mlkem_pub.as_bytes()),
            dybervpn_protocol::b64::encode(mlkem_priv.as_bytes()),
        ));
    }
    let mut client_mldsa = None; // (public, private) base64
    if mode.uses_pq_auth() {
        let (mldsa_pub, mldsa_priv) = backend
            .mldsa_keygen()
            .context("Failed to generate ML-DSA key")?;
        client_mldsa = Some((
            dybervpn_protocol::b64::encode(mldsa_pub.as_bytes()),
            dybervpn_protocol::b64::encode(mldsa_priv.as_bytes()),
        ));
    }

    // Build the [[peer]] block to append to server config (all values quoted
    // and escaped as TOML strings).
    let mut peer_block = format!(
        "\n# Peer: {} (added {})\n[[peer]]\npublic_key = {}\n",
        client_name,
        chrono::Utc::now().format("%Y-%m-%d %H:%M"),
        toml_string(&dybervpn_protocol::b64::encode(client_x25519_pub)),
    );
    if let Some((ref pk, _)) = client_pq {
        peer_block.push_str(&format!("pq_public_key = {}\n", toml_string(pk)));
    }
    if let Some((ref pk, _)) = client_mldsa {
        peer_block.push_str(&format!("mldsa_public_key = {}\n", toml_string(pk)));
    }
    peer_block.push_str(&format!(
        "allowed_ips = {}\n",
        toml_string(&format!("{}/32", client_ip))
    ));
    peer_block.push_str("persistent_keepalive = 25\n");

    // Build client config
    let mode_str = format!("{:?}", mode).to_lowercase();
    let mut client_config = format!(
        "# DyberVPN Client Configuration — {}\n\
         # Generated: {}\n\
         # Server: {}\n\n\
         [interface]\n\
         name = \"dvpn0\"\n\
         address = {}\n\
         mode = {}\n\
         private_key = {}\n",
        client_name,
        chrono::Utc::now().to_rfc3339(),
        endpoint,
        toml_string(&client_cidr),
        toml_string(&mode_str),
        toml_string(&dybervpn_protocol::b64::encode(client_x25519_priv)),
    );
    if let Some((_, ref sk)) = client_pq {
        client_config.push_str(&format!("pq_private_key = {}\n", toml_string(sk)));
    }
    if let Some((_, ref sk)) = client_mldsa {
        client_config.push_str(&format!("mldsa_private_key = {}\n", toml_string(sk)));
    }

    client_config.push_str(&format!(
        "\n[[peer]]\npublic_key = {}\n",
        toml_string(&server_public_b64),
    ));
    if let Some(ref pk) = server_pq_public_b64 {
        client_config.push_str(&format!("pq_public_key = {}\n", toml_string(pk)));
    }
    if mode.uses_pq_auth() {
        match server_mldsa_public_b64(&server_config)? {
            Some(pk) => {
                client_config.push_str(&format!("mldsa_public_key = {}\n", toml_string(&pk)))
            }
            None => client_config.push_str(
                "# pq-only: set the server's ML-DSA-65 public key before connecting\n\
                 # mldsa_public_key = \"SERVER_MLDSA_PUBLIC_KEY\"\n",
            ),
        }
    }
    client_config.push_str(&format!(
        "allowed_ips = {}\nendpoint = {}\npersistent_keepalive = 25\n",
        toml_string(&subnet),
        toml_string(&endpoint),
    ));

    // Write the client config first, so a peer is never registered on the
    // server whose private keys failed to be saved.
    let client_config_path = output_dir.join(format!("{}.toml", client_name));
    write_secret_file(&client_config_path, client_config.as_bytes()).with_context(|| {
        format!(
            "Failed to write client config: {}",
            client_config_path.display()
        )
    })?;

    // Append to server config
    let append_result = fs::OpenOptions::new()
        .append(true)
        .open(server_config_path)
        .and_then(|mut f| {
            if !server_config_str.is_empty() && !server_config_str.ends_with('\n') {
                f.write_all(b"\n")?;
            }
            f.write_all(peer_block.as_bytes())?;
            f.sync_all()
        });
    if let Err(e) = append_result {
        let _ = fs::remove_file(&client_config_path);
        return Err(e).with_context(|| {
            format!(
                "Failed to append peer to server config {}",
                server_config_path.display()
            )
        });
    }

    // Summary
    println!(
        "\x1b[1;32m✓ Peer '{}' added successfully\x1b[0m",
        client_name
    );
    println!();
    println!("  Client IP:     {}", client_ip);
    println!("  Client config: {}", client_config_path.display());
    println!(
        "  Server config: {} (updated)",
        server_config_path.display()
    );
    println!("  Mode:          {}", mode_str);
    if mode.uses_pq_auth() {
        println!();
        println!(
            "  NOTE: pq-only mode — edit {} and set the server's ML-DSA-65",
            client_config_path.display()
        );
        println!("        public key (mldsa_public_key in [[peer]]) before connecting.");
    }
    println!();
    println!("  Peers in server config: {}", server_config.peer.len() + 1);
    println!();
    println!("Next steps:");
    println!(
        "  1. Copy {} to the client machine",
        client_config_path.display()
    );
    println!(
        "  2. On the client: sudo dybervpn up -c {} -f",
        client_config_path.file_name().unwrap().to_string_lossy()
    );
    println!("  3. Apply changes to a running server (no restart needed):");
    println!(
        "     dybervpn reload {}",
        interface_name_hint(server_config_path)
    );
    println!(
        "     — or restart: sudo dybervpn down dvpn0 && sudo dybervpn up -c {} -f",
        server_config_path.display()
    );

    Ok(())
}

/// Derive public key from private key
fn cmd_pubkey() -> Result<()> {
    use std::io::{self, Read};
    use x25519_dalek::{PublicKey, StaticSecret};

    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let input = input.trim();

    let private_bytes = dybervpn_protocol::b64::decode(input).context("Invalid base64")?;

    match private_bytes.len() {
        32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&private_bytes);
            let secret = StaticSecret::from(arr);
            let public = PublicKey::from(&secret);
            println!("{}", dybervpn_protocol::b64::encode(public.as_bytes()));
        }
        _ => {
            anyhow::bail!("Unknown key format (length: {})", private_bytes.len());
        }
    }

    Ok(())
}

/// Build an AuditLogger from a server config's `[audit]` section so key
/// lifecycle commands leave a tamper-evident record (security audit M5). It
/// extends the running daemon's hash chain under the log's lock file (TUN-12).
/// Returns a disabled logger if audit is off or the config can't be read.
fn audit_logger_for(config_path: &Path) -> dybervpn_tunnel::audit::AuditLogger {
    use dybervpn_tunnel::audit::{AuditConfig, AuditLogger, EventCategory};

    let config = match Config::from_file(config_path) {
        Ok(c) => c,
        Err(_) => return AuditLogger::disabled(),
    };
    if !config.audit.enabled {
        return AuditLogger::disabled();
    }

    let categories: Vec<EventCategory> = config
        .audit
        .events
        .iter()
        .filter_map(|s| match s.to_lowercase().as_str() {
            "connection" => Some(EventCategory::Connection),
            "handshake" => Some(EventCategory::Handshake),
            "policy" => Some(EventCategory::Policy),
            "key_management" => Some(EventCategory::KeyManagement),
            "admin" => Some(EventCategory::Admin),
            "enrollment" => Some(EventCategory::Enrollment),
            "data_plane" | "dataplane" => Some(EventCategory::DataPlane),
            "system" => Some(EventCategory::System),
            _ => None,
        })
        .collect();

    AuditLogger::new(AuditConfig {
        enabled: true,
        path: std::path::PathBuf::from(&config.audit.path),
        max_size_bytes: config.audit.max_size_mb * 1024 * 1024,
        rotate_count: config.audit.rotate_count,
        log_data_packets: config.audit.log_data_packets,
        categories,
        interface_name: config.interface.name.clone(),
    })
}

/// Check if tunnel is already running
fn check_already_running(interface: &str) -> Result<()> {
    use pidfile::ProcessState;

    let Some(pid_path) = pidfile::find_pid_file(interface) else {
        return Ok(());
    };
    match pidfile::read_pid_file(&pid_path) {
        Ok(pid) => match pidfile::process_state(pid) {
            ProcessState::Dybervpn | ProcessState::Unknown => anyhow::bail!(
                "Tunnel '{}' is already running (PID {}). \
                 Use 'dybervpn down {}' to stop it first.",
                interface,
                pid,
                interface
            ),
            ProcessState::NotRunning | ProcessState::Other(_) => {
                tracing::warn!("Removing stale PID file for '{}'", interface);
                remove_pid_file(&pid_path);
            }
        },
        Err(e) => {
            tracing::warn!("Ignoring unusable PID file {}: {:#}", pid_path.display(), e);
            remove_pid_file(&pid_path);
        }
    }
    Ok(())
}

/// Daemonize the process (Unix only)
#[cfg(unix)]
fn daemonize() -> Result<bool> {
    use nix::sys::stat::umask;
    use nix::sys::stat::Mode;
    use nix::unistd::{fork, setsid, ForkResult};

    // First fork
    match unsafe { fork() } {
        Ok(ForkResult::Parent { .. }) => {
            // Parent exits successfully
            return Ok(false); // Signal parent to exit
        }
        Ok(ForkResult::Child) => {
            // Child continues
        }
        Err(e) => {
            anyhow::bail!("First fork failed: {}", e);
        }
    }

    // Create new session (detach from terminal)
    setsid().context("Failed to create new session")?;

    // Owner-only by default: anything the daemon creates (logs, CRL updates,
    // generated tokens) must not be readable by other users (BRK-12). Files
    // meant to be world-readable (PID files) set their mode explicitly.
    umask(Mode::from_bits_truncate(0o077));

    // Second fork (prevent acquiring a controlling terminal)
    match unsafe { fork() } {
        Ok(ForkResult::Parent { .. }) => {
            // Intermediate parent exits
            std::process::exit(0);
        }
        Ok(ForkResult::Child) => {
            // Grandchild continues as daemon
        }
        Err(e) => {
            anyhow::bail!("Second fork failed: {}", e);
        }
    }

    // Change to root directory to avoid holding directory handles
    std::env::set_current_dir("/").ok();

    // Redirect standard file descriptors to /dev/null
    use std::os::unix::io::AsRawFd;
    let dev_null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("Failed to open /dev/null")?;

    let null_fd = dev_null.as_raw_fd();
    unsafe {
        libc::dup2(null_fd, libc::STDIN_FILENO);
        libc::dup2(null_fd, libc::STDOUT_FILENO);
        libc::dup2(null_fd, libc::STDERR_FILENO);
    }

    Ok(true) // Signal daemon to continue
}

#[cfg(not(unix))]
fn daemonize() -> Result<bool> {
    anyhow::bail!("Daemonization is not supported on this platform. Use -f/--foreground.");
}

/// The enrollment API's TLS identity from `[enrollment] tls_cert` /
/// `tls_key` (relative paths are relative to the config file), or `None`
/// when the API is disabled or serves plaintext HTTP.
fn enrollment_tls_for(
    config: &Config,
    config_path: &Path,
) -> Result<Option<dybervpn_tunnel::enrollment::EnrollmentTls>> {
    if !config.enrollment.enabled {
        return Ok(None);
    }
    let (cert, key) = match (&config.enrollment.tls_cert, &config.enrollment.tls_key) {
        (None, None) => return Ok(None),
        (Some(c), Some(k)) => (c, k),
        _ => anyhow::bail!("[enrollment] tls_cert and tls_key must be set together"),
    };
    let base = config_path.parent().unwrap_or_else(|| Path::new("."));
    let cert = base.join(cert);
    let key = base.join(key);
    let tls = dybervpn_tunnel::enrollment::EnrollmentTls::from_pem_files(&cert, &key)
        .map_err(|e| anyhow::anyhow!("Invalid [enrollment] TLS identity: {}", e))?;
    Ok(Some(tls))
}

/// The interface name configured in `config_path`, for "run this next"
/// hints. Falls back to the default name if the config cannot be read.
fn interface_name_hint(config_path: &Path) -> String {
    std::fs::read_to_string(config_path)
        .ok()
        .and_then(|s| toml::from_str::<Config>(&s).ok())
        .map(|c| c.interface.name)
        .unwrap_or_else(|| "dvpn0".to_string())
}

/// Start the VPN tunnel
fn cmd_up(
    config_path: &PathBuf,
    foreground: bool,
    insecure: bool,
    protection: protect::ProtectionArgs,
) -> Result<()> {
    let config_str = std::fs::read_to_string(config_path).context("Failed to read config file")?;

    let config: Config = toml::from_str(&config_str).context("Failed to parse config file")?;

    config.validate().context("Invalid configuration")?;

    let interface_name = config.interface.name.clone();

    // Kill switch / DNS leak protection: checked before daemonizing.
    let protection_plan = protect::plan_up(&config, protection)?;

    // BRK-15: an unparseable enrollment listen address is a hard error (it
    // used to silently become 0.0.0.0:8443). Checked before daemonizing.
    let enrollment_listen: Option<SocketAddr> = if config.enrollment.enabled {
        Some(config.enrollment.listen.trim().parse().with_context(|| {
            format!(
                "Invalid [enrollment] listen address '{}': expected IP:port, e.g. 127.0.0.1:8443",
                config.enrollment.listen
            )
        })?)
    } else {
        None
    };
    if config.enrollment.enabled {
        if let Some(ref t) = config.enrollment.token {
            if t.is_empty() || !t.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                anyhow::bail!(
                    "Invalid [enrollment] token: it must be non-empty printable ASCII without \
                     whitespace"
                );
            }
        }
    }
    // BRK-3 / DESK-2: load the TLS identity and refuse a plaintext
    // non-loopback enrollment API before daemonizing.
    let enrollment_tls = enrollment_tls_for(&config, config_path)?;
    let enrollment_insecure = config.enrollment.insecure || insecure;
    if let Some(listen) = enrollment_listen {
        dybervpn_tunnel::enrollment::check_transport_security(
            listen,
            enrollment_tls.is_some(),
            enrollment_insecure,
        )
        .map_err(|e| anyhow::anyhow!(e))?;
    }

    // Check if already running
    check_already_running(&interface_name)?;

    // Get PID file path before potential daemonization (creates and verifies
    // a private runtime directory — no world-writable fallback, BRK-13).
    let pid_path = pidfile::pid_path_for_write(&interface_name)?;

    if !foreground {
        // Daemonize before initializing the tunnel
        println!(
            "Starting DyberVPN tunnel '{}' in background...",
            interface_name
        );
        println!("PID file: {}", pid_path.display());
        println!("Use 'dybervpn status' to check tunnel status");
        println!("Use 'dybervpn down {}' to stop the tunnel", interface_name);

        if !daemonize()? {
            // Parent process - exit successfully
            // The child will continue and write the PID file
            std::process::exit(0);
        }

        // We're now the daemon process
        // Re-initialize logging for daemon mode (log to syslog or file)
        // For now, we'll just continue with the existing setup
        // In production, you'd configure file-based logging here
    } else {
        tracing::info!(
            "Starting DyberVPN tunnel '{}' in foreground",
            interface_name
        );
    }

    tracing::info!("Mode: {:?}", config.interface.mode);

    // Write PID file
    let current_pid = std::process::id();
    write_pid_file(&pid_path, current_pid)?;
    tracing::info!("PID {} written to {}", current_pid, pid_path.display());

    // Set up cleanup on exit
    let pid_path_clone = pid_path.clone();

    // Convert config to TunnelConfig
    let tunnel_config = convert_config(&config)?;

    // Create and run daemon
    let mut daemon = Daemon::new(tunnel_config).context("Failed to create daemon")?;

    // Set config path for hot-reload via SIGHUP
    daemon.set_config_path(config_path.to_path_buf());

    // ── Enterprise: Policy Engine ──────────────────────────────────────
    if config.access_control.enabled {
        use dybervpn_tunnel::policy::{PolicyConfig, RoleConfig, RuleConfig};
        let policy_cfg = PolicyConfig {
            enabled: true,
            default_action: config.access_control.default_action.clone(),
            policy_path: config.access_control.policy_path.clone(),
            role: config
                .access_control
                .role
                .iter()
                .map(|r| RoleConfig {
                    name: r.name.clone(),
                    peers: r.peers.clone(),
                    peer_keys: r.peer_keys.clone(),
                    rule: r
                        .rule
                        .iter()
                        .map(|ru| RuleConfig {
                            action: ru.action.clone(),
                            network: ru.network.clone(),
                            ports: ru.ports.clone(),
                            protocol: ru.protocol.clone(),
                            description: ru.description.clone(),
                        })
                        .collect(),
                })
                .collect(),
        };
        daemon.set_policy(policy_cfg);
        tracing::info!("Access control policy engine enabled");
    }

    // ── Enterprise: Revocation Engine ──────────────────────────────────
    {
        use dybervpn_tunnel::revocation::SecurityConfig as RevSecConfig;
        let rev_cfg = RevSecConfig {
            crl_path: config.security.crl_path.clone(),
            key_max_age_hours: config.security.key_max_age_hours,
            session_max_age_hours: config.security.session_max_age_hours,
            check_interval_secs: config.security.check_interval_secs,
            auto_disconnect_revoked: config.security.auto_disconnect_revoked,
        };
        daemon.set_revocation(rev_cfg);
        if config.security.crl_path.is_some() {
            tracing::info!(
                "Key revocation engine enabled (CRL: {})",
                config.security.crl_path.as_deref().unwrap_or("none")
            );
        }
    }

    // ── Enterprise: Audit Logger ───────────────────────────────────────
    if config.audit.enabled {
        use dybervpn_tunnel::audit::{AuditConfig, EventCategory};
        let categories: Vec<EventCategory> = config
            .audit
            .events
            .iter()
            .filter_map(|s| {
                match s.to_lowercase().as_str() {
                    "connection" => Some(EventCategory::Connection),
                    "handshake" => Some(EventCategory::Handshake),
                    "policy" => Some(EventCategory::Policy),
                    "key_management" => Some(EventCategory::KeyManagement),
                    "admin" => Some(EventCategory::Admin),
                    "enrollment" => Some(EventCategory::Enrollment),
                    "data_plane" | "dataplane" => Some(EventCategory::DataPlane),
                    "system" => Some(EventCategory::System),
                    "all" => None, // empty vec = all categories
                    _ => {
                        tracing::warn!("Unknown audit event category: {}", s);
                        None
                    }
                }
            })
            .collect();

        let audit_cfg = AuditConfig {
            enabled: true,
            path: std::path::PathBuf::from(&config.audit.path),
            max_size_bytes: config.audit.max_size_mb * 1024 * 1024,
            rotate_count: config.audit.rotate_count,
            log_data_packets: config.audit.log_data_packets,
            categories,
            interface_name: config.interface.name.clone(),
        };
        daemon.set_audit(audit_cfg);
        tracing::info!("Audit logging enabled: {}", config.audit.path);
    }

    // Get shutdown flag for signal handling
    let shutdown_flag = daemon.shutdown_flag();
    let reload_flag = daemon.reload_flag();

    // Set up Ctrl+C handler (and SIGTERM in daemon mode)
    let shutdown_flag_clone = shutdown_flag.clone();
    ctrlc::set_handler(move || {
        tracing::info!("Received shutdown signal");
        shutdown_flag_clone.store(true, Ordering::Relaxed);
    })
    .context("Failed to set signal handler")?;

    // Set up SIGHUP handler for config reload
    #[cfg(unix)]
    {
        let reload_flag_clone = reload_flag.clone();
        unsafe {
            libc::signal(
                libc::SIGHUP,
                sighup_handler as *const () as libc::sighandler_t,
            );
        }
        // Store the reload flag in a static so the signal handler can access it
        RELOAD_FLAG.store(
            Box::into_raw(Box::new(reload_flag_clone)) as usize,
            Ordering::SeqCst,
        );
    }

    // Initialize the daemon
    match daemon.init() {
        Ok(_) => {}
        Err(e) => {
            remove_pid_file(&pid_path_clone);
            return Err(e).context("Failed to initialize daemon");
        }
    }

    // Kill switch / DNS leak protection; prints the DYBERVPN_READY line.
    if let Err(e) = protect::on_tunnel_up(&protection_plan, daemon.interface_name()) {
        remove_pid_file(&pid_path_clone);
        return Err(e).context("Failed to enable network protection");
    }

    // Start enrollment API if enabled
    if let Some(enrollment_listen) = enrollment_listen {
        // Use the configured token, or generate a strong one. Generation uses
        // the vetted CSPRNG and fails hard on RNG error rather than falling
        // back to a weak/all-zero token (security audit H4).
        let (enrollment_token, generated) = match config.enrollment.token.clone() {
            Some(t) => (t, false),
            None => {
                let backend = select_backend();
                let mut buf = [0u8; 32];
                backend
                    .random_bytes(&mut buf)
                    .map_err(|e| anyhow::anyhow!("Failed to generate enrollment token: {}", e))?;
                (hex::encode(buf), true)
            }
        };

        let server_endpoint = config
            .enrollment
            .server_endpoint
            .clone()
            .unwrap_or_else(|| {
                format!("0.0.0.0:{}", config.interface.listen_port.unwrap_or(51820))
            });

        let enrollment_config = dybervpn_tunnel::enrollment::EnrollmentConfig {
            listen_addr: enrollment_listen,
            token: enrollment_token.clone(),
            server_config_path: config_path.to_path_buf(),
            server_endpoint,
            reload_flag: reload_flag.clone(),
        };

        // pq-only clients need the server's ML-DSA public key; the enrollment
        // server checks it against the private key before handing it out.
        let server_mldsa_public_key = match server_mldsa_public_b64(&config) {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!("{:#}; pq-only enrollment will be refused", e);
                None
            }
        };

        let enrollment_shutdown = shutdown_flag.clone();
        // Share the daemon's logger: one writer per process keeps one hash
        // chain (TUN-12).
        let enrollment_audit = daemon.audit_logger().clone();
        std::thread::spawn(move || {
            let mut server = dybervpn_tunnel::enrollment::EnrollmentServer::new(
                enrollment_config,
                enrollment_shutdown,
            );
            server.set_audit(enrollment_audit);
            server.set_server_mldsa_public_key(server_mldsa_public_key);
            server.set_tls(enrollment_tls);
            server.set_allow_insecure(enrollment_insecure);
            server.run();
        });

        // Never log the token or anything derived from it (security audit
        // H5 / BRK-18): an unsalted hash of a low-entropy token can be
        // brute-forced from the logs. A generated token is delivered
        // out-of-band via an owner-only sidecar file; only its location is
        // logged.
        if generated {
            let token_path = config_path.with_extension("enroll-token");
            match write_secret_file(&token_path, enrollment_token.as_bytes()) {
                Ok(()) => tracing::warn!(
                    "Enrollment API had no token configured; a random 256-bit token was \
                     generated and written to {}. Distribute it to clients out-of-band.",
                    token_path.display(),
                ),
                Err(e) => {
                    shutdown_flag.store(true, Ordering::Relaxed);
                    remove_pid_file(&pid_path);
                    anyhow::bail!(
                        "Failed to write generated enrollment token to {}: {}",
                        token_path.display(),
                        e
                    );
                }
            }
        } else {
            let len = enrollment_token.chars().count();
            if len < 32 {
                tracing::warn!(
                    "Enrollment API using a configured token that is only {} characters long \
                     (weak). Use at least 32 random characters, e.g. `openssl rand -hex 32`.",
                    len
                );
            } else {
                tracing::info!(
                    "Enrollment API using the configured token (strong: >= 32 characters)"
                );
            }
        }
    }

    // Run the event loop
    let result = daemon.run();
    if result.is_ok() {
        // Clean stop: lift the kill switch and restore DNS. After an error
        // they stay on (fail closed) until `dybervpn down`.
        protect::on_tunnel_stopped(&interface_name);
    }

    // Clean up PID file
    remove_pid_file(&pid_path);
    tracing::info!("PID file removed");

    result.context("Daemon error")?;
    tracing::info!("Tunnel '{}' stopped", interface_name);

    Ok(())
}

/// Convert protocol Config to tunnel TunnelConfig
fn convert_config(config: &Config) -> Result<TunnelConfig> {
    // Decode private key
    let private_key_bytes = dybervpn_protocol::b64::decode(&config.interface.private_key)
        .context("Invalid private_key base64")?;
    let mut private_key = [0u8; 32];
    if private_key_bytes.len() != 32 {
        anyhow::bail!("Private key must be 32 bytes");
    }
    private_key.copy_from_slice(&private_key_bytes);

    // Parse address
    let (address, netmask) = parse_cidr(&config.interface.address)?;

    // Decode PQ private key if present
    let pq_private_key = if let Some(ref pq_key) = config.interface.pq_private_key {
        Some(dybervpn_protocol::b64::decode(pq_key).context("Invalid pq_private_key base64")?)
    } else {
        None
    };

    // Decode ML-DSA private key if present (for pq-only mode)
    let mldsa_private_key = if let Some(ref mldsa_key) = config.interface.mldsa_private_key {
        Some(
            dybervpn_protocol::b64::decode(mldsa_key)
                .context("Invalid mldsa_private_key base64")?,
        )
    } else {
        None
    };

    let listen_port = config.interface.listen_port.unwrap_or(51820);

    // Convert connector section if present
    let connector = if let Some(ref conn) = config.connector {
        use dybervpn_tunnel::ConnectorConfig;
        let broker_endpoint: SocketAddr = conn
            .broker_endpoint
            .parse()
            .context("Invalid connector.broker_endpoint")?;
        let broker_control: SocketAddr = conn
            .broker_control
            .parse()
            .context("Invalid connector.broker_control")?;
        let broker_pk_bytes = dybervpn_protocol::b64::decode(&conn.broker_public_key)
            .context("Invalid connector.broker_public_key base64")?;
        let mut broker_public_key = [0u8; 32];
        if broker_pk_bytes.len() != 32 {
            anyhow::bail!("connector.broker_public_key must be 32 bytes");
        }
        broker_public_key.copy_from_slice(&broker_pk_bytes);
        let broker_pq_public_key = conn
            .broker_pq_public_key
            .as_ref()
            .map(|k| dybervpn_protocol::b64::decode(k))
            .transpose()
            .context("Invalid connector.broker_pq_public_key base64")?;
        let broker_mldsa_public_key = conn
            .broker_mldsa_public_key
            .as_ref()
            .map(|k| dybervpn_protocol::b64::decode(k))
            .transpose()
            .context("Invalid connector.broker_mldsa_public_key base64")?;
        let advertised_routes: Vec<(IpAddr, u8)> = conn
            .advertised_routes
            .iter()
            .map(|r| parse_cidr(r))
            .collect::<Result<Vec<_>>>()?;
        Some(ConnectorConfig {
            broker_endpoint,
            broker_control,
            broker_public_key,
            broker_pq_public_key,
            broker_mldsa_public_key,
            advertised_routes,
            service_name: conn.service_name.clone(),
            heartbeat_interval: std::time::Duration::from_secs(conn.heartbeat_interval),
            auth_token: conn.auth_token.clone(),
        })
    } else {
        None
    };

    let mut tunnel_config = TunnelConfig {
        device_name: config.interface.name.clone(),
        private_key,
        pq_private_key,
        mldsa_private_key,
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), listen_port),
        address,
        netmask,
        mtu: config.interface.mtu,
        mode: config.interface.mode,
        peers: Vec::new(),
        dns: Vec::new(),
        keepalive_interval: Some(std::time::Duration::from_secs(25)),
        handshake_timeout: std::time::Duration::from_secs(5),
        verbose: false,
        connector,
        forwarding: config.interface.forwarding,
    };

    // Convert peers
    for peer_config in &config.peer {
        let public_key_bytes = dybervpn_protocol::b64::decode(&peer_config.public_key)
            .context("Invalid peer public_key base64")?;
        let mut public_key = [0u8; 32];
        if public_key_bytes.len() != 32 {
            anyhow::bail!("Peer public key must be 32 bytes");
        }
        public_key.copy_from_slice(&public_key_bytes);

        let pq_public_key = if let Some(ref pq_key) = peer_config.pq_public_key {
            Some(
                dybervpn_protocol::b64::decode(pq_key)
                    .context("Invalid peer pq_public_key base64")?,
            )
        } else {
            None
        };

        // Decode peer's ML-DSA public key if present (for pq-only mode)
        let mldsa_public_key = if let Some(ref mldsa_key) = peer_config.mldsa_public_key {
            Some(
                dybervpn_protocol::b64::decode(mldsa_key)
                    .context("Invalid peer mldsa_public_key base64")?,
            )
        } else {
            None
        };

        let endpoint = peer_config
            .endpoint
            .as_ref()
            .map(|e| e.parse::<SocketAddr>())
            .transpose()
            .context("Invalid peer endpoint")?;

        // allowed_ips is a comma-separated string like "10.0.0.0/24, 192.168.1.0/24"
        let allowed_ips: Vec<(IpAddr, u8)> = peer_config
            .allowed_ips
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| parse_cidr(s).with_context(|| format!("Invalid allowed_ips entry '{}'", s)))
            .collect::<Result<_>>()?;

        let preshared_key = if let Some(ref psk) = peer_config.preshared_key {
            let psk_bytes =
                dybervpn_protocol::b64::decode(psk).context("Invalid preshared_key base64")?;
            let mut arr = [0u8; 32];
            if psk_bytes.len() != 32 {
                anyhow::bail!("Preshared key must be 32 bytes");
            }
            arr.copy_from_slice(&psk_bytes);
            Some(arr)
        } else {
            None
        };

        let peer = PeerConfig {
            name: peer_config.name.clone(),
            public_key,
            pq_public_key,
            mldsa_public_key,
            endpoint,
            allowed_ips,
            persistent_keepalive: if peer_config.persistent_keepalive > 0 {
                Some(peer_config.persistent_keepalive)
            } else {
                None
            },
            preshared_key,
        };

        tunnel_config.peers.push(peer);
    }

    Ok(tunnel_config)
}

/// Stop the VPN tunnel, then remove the network protections it left behind
/// (they outlive a crashed or killed daemon).
fn cmd_down(interface: &str) -> Result<()> {
    let stopped = cmd_down_process(interface);
    let released = protect::on_down(interface);
    stopped.and(released)
}

fn cmd_down_process(interface: &str) -> Result<()> {
    pidfile::validate_interface_arg(interface)?;

    let pid_file_to_use = match pidfile::find_pid_file(interface) {
        Some(p) => p,
        None => {
            eprintln!("No PID file found for interface '{}'", interface);
            eprintln!("The tunnel may not be running, or was started in foreground mode.");
            eprintln!();
            eprintln!(
                "To stop a foreground tunnel, use Ctrl+C in the terminal where it's running."
            );

            // Try to check if interface exists
            #[cfg(target_os = "linux")]
            {
                use std::process::Command;
                let output = Command::new("ip")
                    .args(["link", "show", interface])
                    .output();

                if let Ok(output) = output {
                    if output.status.success() {
                        eprintln!();
                        eprintln!(
                            "Note: Interface '{}' exists. You may need to remove it manually:",
                            interface
                        );
                        eprintln!("  sudo ip link delete {}", interface);
                    }
                }
            }

            return Ok(());
        }
    };

    stop_tunnel_from_pid(&pid_file_to_use, interface)
}

fn stop_tunnel_from_pid(pid_file: &Path, interface: &str) -> Result<()> {
    use pidfile::ProcessState;

    // BRK-13: O_NOFOLLOW read, plain decimal PID > 1 only.
    let pid = pidfile::read_pid_file(pid_file)?;

    println!("Stopping DyberVPN tunnel '{}' (PID: {})", interface, pid);

    // Send SIGTERM to the process
    #[cfg(unix)]
    {
        match pidfile::process_state(pid) {
            ProcessState::NotRunning => {
                eprintln!("Process {} is not running. Cleaning up PID file.", pid);
                remove_pid_file(pid_file);
                return Ok(());
            }
            ProcessState::Other(what) => {
                eprintln!(
                    "PID {} now belongs to another program ({}); the tunnel is not running. \
                     Cleaning up stale PID file.",
                    pid, what
                );
                remove_pid_file(pid_file);
                return Ok(());
            }
            ProcessState::Unknown => anyhow::bail!(
                "Cannot verify that PID {} is a dybervpn process — refusing to signal it",
                pid
            ),
            ProcessState::Dybervpn => {}
        }

        // SAFETY: pid > 1 and verified to be a dybervpn process above.
        let result = unsafe { libc::kill(pid, libc::SIGTERM) };
        if result != 0 {
            anyhow::bail!(
                "Failed to send SIGTERM to process {}: {}",
                pid,
                std::io::Error::last_os_error()
            );
        }

        println!("Sent SIGTERM to process {}", pid);

        // Wait for process to exit (up to 5 seconds)
        for i in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if pidfile::process_state(pid) != ProcessState::Dybervpn {
                println!("Tunnel '{}' stopped successfully", interface);
                remove_pid_file(pid_file);
                return Ok(());
            }
            if i == 20 {
                println!("Waiting for tunnel to stop...");
            }
        }

        // Process didn't exit, try SIGKILL (re-verified: never kill a reused PID)
        eprintln!("Process didn't exit gracefully, sending SIGKILL");
        pidfile::ensure_signalable(pid)?;
        // SAFETY: as above.
        let result = unsafe { libc::kill(pid, libc::SIGKILL) };
        if result != 0 {
            anyhow::bail!("Failed to send SIGKILL to process {}", pid);
        }

        remove_pid_file(pid_file);
        println!("Tunnel '{}' killed", interface);
    }

    #[cfg(not(unix))]
    {
        eprintln!("Process management not supported on this platform");
    }

    Ok(())
}

/// Show tunnel status
fn cmd_status(interface: Option<&str>, json: bool) -> Result<()> {
    use std::collections::HashSet;

    #[cfg(target_os = "linux")]
    use std::process::Command;

    // If no interface specified, look for all running tunnels
    if interface.is_none() {
        println!("DyberVPN Status");
        println!("===============");
        println!();

        // Track interfaces we've already shown to avoid duplicates
        let mut shown_interfaces: HashSet<String> = HashSet::new();

        // PID files in the trusted runtime directories only (no /tmp, BRK-13)
        for iface in pidfile::list_pid_interfaces() {
            if shown_interfaces.insert(iface.clone()) {
                show_interface_status(&iface, json)?;
            }
        }

        // Check for interfaces without PID files (foreground mode)
        #[cfg(target_os = "linux")]
        {
            let output = Command::new("ip")
                .args(["link", "show", "type", "tun"])
                .output();

            if let Ok(output) = output {
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    if line.contains("dvpn") {
                        // Extract interface name
                        if let Some(name) = line.split(':').nth(1) {
                            let name = name.trim().split('@').next().unwrap_or("").trim();
                            if dybervpn_protocol::config::is_valid_interface_name(name)
                                && shown_interfaces.insert(name.to_string())
                            {
                                show_interface_status(name, json)?;
                            }
                        }
                    }
                }
            }
        }

        if shown_interfaces.is_empty() {
            println!("No DyberVPN tunnels found.");
            println!();
            println!("To start a tunnel:");
            println!("  dybervpn up -c /path/to/config.toml");
        }

        return Ok(());
    }

    let iface = interface.unwrap();
    pidfile::validate_interface_arg(iface)?;
    show_interface_status(iface, json)
}

fn show_interface_status(interface: &str, json: bool) -> Result<()> {
    use std::fs;
    use std::process::Command;

    #[derive(serde::Serialize)]
    struct StatusOutput {
        interface: String,
        state: String,
        mode: String,
        address: Option<String>,
        pid: Option<i32>,
    }

    let mut state = "unknown";
    let mut pid: Option<i32> = None;
    let mut address: Option<String> = None;

    // Check for PID file (trusted runtime directories only, BRK-13)
    if let Some(pf) = pidfile::find_pid_file(interface) {
        match pidfile::read_pid_file(&pf) {
            Ok(p) => match pidfile::process_state(p) {
                pidfile::ProcessState::Dybervpn | pidfile::ProcessState::Unknown => {
                    pid = Some(p);
                    state = "running";
                }
                pidfile::ProcessState::NotRunning | pidfile::ProcessState::Other(_) => {
                    state = "stale (process not found)";
                }
            },
            Err(_) => state = "stale (invalid PID file)",
        }
    }

    // Check if interface exists and get address
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["-4", "addr", "show", interface])
            .output();

        if let Ok(output) = output {
            if output.status.success() {
                if state == "unknown" {
                    state = "running (foreground)";
                }
                let stdout = String::from_utf8_lossy(&output.stdout);
                // Parse inet line
                for line in stdout.lines() {
                    let line = line.trim();
                    if line.starts_with("inet ") {
                        if let Some(addr) = line.split_whitespace().nth(1) {
                            address = Some(addr.to_string());
                        }
                    }
                }
            } else if state == "unknown" {
                state = "not running";
            }
        }
    }

    let status = StatusOutput {
        interface: interface.to_string(),
        state: state.to_string(),
        mode: "hybrid".to_string(), // TODO: Read from config
        address,
        pid,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        println!("interface: {}", status.interface);
        println!("  state: {}", status.state);
        if let Some(p) = status.pid {
            println!("  pid: {}", p);
        }
        if let Some(addr) = &status.address {
            println!("  address: {}", addr);
        }
        println!("  mode: {}", status.mode);
        println!();
    }

    Ok(())
}

/// Validate configuration file
fn cmd_check(config_path: &PathBuf) -> Result<()> {
    let config_str = std::fs::read_to_string(config_path).context("Failed to read config file")?;

    let config: Config = toml::from_str(&config_str).context("Failed to parse config file")?;

    config
        .validate()
        .context("Configuration validation failed")?;
    // The checks `dybervpn up` adds, such as refusing keys that were
    // published in the project's git history (CICD-5).
    convert_config(&config)?
        .validate()
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {}", e))?;

    println!("✓ Configuration is valid");
    println!();
    println!("Summary:");
    println!("  Device: {}", config.interface.name);
    println!("  Mode: {:?}", config.interface.mode);
    println!("  Address: {}", config.interface.address);
    if let Some(port) = config.interface.listen_port {
        println!("  Listen Port: {}", port);
    }
    println!("  Peers: {}", config.peer.len());

    Ok(())
}

/// Interactive setup wizard
fn cmd_init(server: bool, client: Option<&str>, output: &PathBuf) -> Result<()> {
    let backend = select_backend();

    // Generate keys: pq-only, the default mode since v0.4, needs ML-DSA-65
    // signing keys on top of the X25519 and ML-KEM-768 keys.
    let (x25519_pub, x25519_priv) = backend.x25519_keygen()?;
    let (mlkem_pub, mlkem_priv) = backend.mlkem_keygen()?;
    let (mldsa_pub, mldsa_priv) = backend.mldsa_keygen()?;

    let config_name = if server { "server.toml" } else { "client.toml" };
    let config_path = output.join(config_name);

    let config = if server {
        format!(
            r#"# DyberVPN Server Configuration
# Generated: {}

[interface]
name = "dvpn0"
private_key = "{}"
pq_private_key = "{}"
mldsa_private_key = "{}"
listen_port = 51820
address = "10.0.0.1/24"
mode = "pqonly"

# Route between clients and to other networks (off by default; restrict
# it with an [access_control] policy when you turn it on):
# forwarding = true

# Add peers below (pq-only peers need all three public keys):
# [[peer]]
# public_key = "..."
# pq_public_key = "..."
# mldsa_public_key = "..."
# allowed_ips = "10.0.0.2/32"
"#,
            chrono::Utc::now().to_rfc3339(),
            dybervpn_protocol::b64::encode(x25519_priv),
            dybervpn_protocol::b64::encode(mlkem_priv.as_bytes()),
            dybervpn_protocol::b64::encode(mldsa_priv.as_bytes()),
        )
    } else {
        let server_addr = client.unwrap_or("SERVER_IP");
        format!(
            r#"# DyberVPN Client Configuration
# Generated: {}

[interface]
name = "dvpn0"
private_key = "{}"
pq_private_key = "{}"
mldsa_private_key = "{}"
address = "10.0.0.2/24"
mode = "pqonly"

[[peer]]
# Replace with server's public keys
public_key = "SERVER_PUBLIC_KEY"
pq_public_key = "SERVER_PQ_PUBLIC_KEY"
mldsa_public_key = "SERVER_MLDSA_PUBLIC_KEY"
endpoint = "{}:51820"
allowed_ips = "0.0.0.0/0"
persistent_keepalive = 25
"#,
            chrono::Utc::now().to_rfc3339(),
            dybervpn_protocol::b64::encode(x25519_priv),
            dybervpn_protocol::b64::encode(mlkem_priv.as_bytes()),
            dybervpn_protocol::b64::encode(mldsa_priv.as_bytes()),
            server_addr,
        )
    };

    write_secret_file(&config_path, config.as_bytes())?;

    println!("Created: {}", config_path.display());
    println!();
    println!("Your public keys (share these with peers):");
    println!(
        "  X25519:    {}",
        dybervpn_protocol::b64::encode(x25519_pub)
    );
    println!(
        "  ML-KEM:    {}",
        dybervpn_protocol::b64::encode(mlkem_pub.as_bytes())
    );
    println!(
        "  ML-DSA:    {}",
        dybervpn_protocol::b64::encode(mldsa_pub.as_bytes())
    );
    println!();

    if server {
        println!("Next steps:");
        println!("  1. Add peer configurations to {}", config_path.display());
        println!(
            "  2. Start the server: dybervpn up -c {}",
            config_path.display()
        );
    } else {
        println!("Next steps:");
        println!("  1. Replace SERVER_PUBLIC_KEY with the server's X25519 public key");
        println!("  2. Replace SERVER_PQ_PUBLIC_KEY with the server's ML-KEM public key");
        println!("  3. Replace SERVER_MLDSA_PUBLIC_KEY with the server's ML-DSA public key");
        println!("  4. Replace SERVER_IP with the server's IP address");
        println!("  5. Connect: dybervpn up -c {}", config_path.display());
    }

    Ok(())
}

/// Show version info
fn cmd_version() -> Result<()> {
    let backend = select_backend();

    println!("DyberVPN {}", env!("CARGO_PKG_VERSION"));
    println!();
    println!("Protocol: DyberVPN v1 (WireGuard-compatible)");
    println!("Crypto Backend: {}", backend.name());
    println!();
    println!("Algorithms:");
    println!("  Key Exchange: ML-KEM-768 + X25519 (hybrid)");
    println!("  Authentication: X25519 static key (classic, hybrid), ML-DSA-65 (pq-only)");
    println!("  AEAD: ChaCha20-Poly1305");
    println!("  Hash / KDF: BLAKE2s (Noise handshake), SHA-256");
    println!();
    println!("Compliance:");
    println!("  NIST FIPS 203 (ML-KEM)");
    println!("  NIST FIPS 204 (ML-DSA) - pq-only mode");
    println!("  Not FIPS 140-3 validated; not CNSA 2.0 compliant (see docs/security-model.md)");
    println!();
    println!("License: Apache-2.0 (new code), BSD-3-Clause (BoringTun-derived)");

    Ok(())
}

// ════════════════════════════════════════════════════════════════════════════
// SIGHUP Hot-Reload Support
// ════════════════════════════════════════════════════════════════════════════

/// Global atomic to pass the reload flag to the signal handler
static RELOAD_FLAG: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// SIGHUP signal handler — sets the reload flag
#[cfg(unix)]
extern "C" fn sighup_handler(_sig: libc::c_int) {
    let ptr = RELOAD_FLAG.load(Ordering::SeqCst);
    if ptr != 0 {
        let flag = unsafe { &*(ptr as *const Arc<AtomicBool>) };
        flag.store(true, Ordering::Relaxed);
    }
}

// ════════════════════════════════════════════════════════════════════════════
// Peer Management Commands
// ════════════════════════════════════════════════════════════════════════════

/// Remove a peer from server config
fn cmd_remove_peer(config_path: &Path, peer_identifier: &str, skip_confirm: bool) -> Result<()> {
    let config_str = fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read config: {}", config_path.display()))?;

    // Find the peer to remove by matching (exact first, then fuzzy):
    // 1. Name (`name = "..."` field or `# Peer: <name>` comment)
    // 2. Public key (prefix)
    // 3. VPN IP / CIDR in allowed_ips (exact only)
    let lines: Vec<&str> = config_str.lines().collect();

    // BRK-11: a block ends at the next section header of ANY kind, so
    // [security] / [access_control] / [audit] / [enrollment] tables after a
    // peer are never deleted along with it.
    let peer_blocks = peers::find_peer_blocks(&lines);

    if peer_blocks.is_empty() {
        println!("No peers found in config.");
        return Ok(());
    }

    let matched = peers::match_peer_blocks(&peer_blocks, peer_identifier);

    if matched.is_empty() {
        anyhow::bail!(
            "No peer found matching '{}'. Use 'dybervpn list-peers -c {}' to see all peers.",
            peer_identifier,
            config_path.display()
        );
    }

    if matched.len() > 1 {
        println!("Multiple peers match '{}':", peer_identifier);
        for b in &matched {
            let display_name = if b.name.is_empty() {
                "unnamed"
            } else {
                &b.name
            };
            println!(
                "  - {} (key: {}..., ips: {})",
                display_name,
                b.public_key.get(..16).unwrap_or(&b.public_key),
                b.allowed_ips
            );
        }
        anyhow::bail!("Be more specific to match a single peer.");
    }

    let block = matched[0];
    let (start, end) = (&block.start, &block.end);
    let (name, pub_key, allowed_ips) = (&block.name, &block.public_key, &block.allowed_ips);
    let display_name = if name.is_empty() { "unnamed" } else { name };

    // Confirm removal
    if !skip_confirm {
        println!("Removing peer:");
        println!("  Name:        {}", display_name);
        println!(
            "  Public key:  {}...",
            pub_key.get(..16).unwrap_or(pub_key.as_str())
        );
        println!("  Allowed IPs: {}", allowed_ips);
        println!();
        print!("Confirm removal? [y/N] ");
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            anyhow::bail!("Cancelled — no changes made");
        }
    }

    // Lock after the prompt (a slow answer must not make the lock look stale)
    // and make sure nobody changed the file meanwhile (TUN-6).
    let _config_lock = lock_server_config(config_path)?;
    let current = fs::read_to_string(config_path)
        .with_context(|| format!("Failed to re-read config: {}", config_path.display()))?;
    if current != config_str {
        anyhow::bail!(
            "{} changed while waiting for confirmation (a peer was enrolled or edited); \
             no changes made, run the command again",
            config_path.display()
        );
    }

    // Remove the peer block from the config
    let new_config = peers::remove_line_range(&lines, *start, *end);

    // Safety net: never write back something that no longer parses.
    toml::from_str::<toml::Table>(&new_config)
        .context("Refusing to write: the config would no longer be valid TOML")?;

    // The server config holds the server's private key → owner-only (H3);
    // written atomically via temp file + rename.
    write_secret_file(config_path, new_config.as_bytes())
        .with_context(|| format!("Failed to write config: {}", config_path.display()))?;

    let remaining = peer_blocks.len() - 1;

    println!("\x1b[1;32m✓ Peer '{}' removed\x1b[0m", display_name);
    println!();
    println!("  Config: {} (updated)", config_path.display());
    println!("  Remaining peers: {}", remaining);
    println!();
    println!("To apply changes to a running tunnel:");
    println!(
        "  sudo dybervpn reload {}",
        interface_name_hint(config_path)
    );

    Ok(())
}

/// List all peers in a config
fn cmd_list_peers(config_path: &Path, json: bool) -> Result<()> {
    let config_str = fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read config: {}", config_path.display()))?;

    let config: Config = toml::from_str(&config_str).context("Failed to parse config file")?;

    if json {
        #[derive(serde::Serialize)]
        struct PeerInfo {
            index: usize,
            public_key: String,
            pq_public_key: Option<String>,
            allowed_ips: String,
            endpoint: Option<String>,
            keepalive: u16,
        }

        let peers: Vec<PeerInfo> = config
            .peer
            .iter()
            .enumerate()
            .map(|(i, p)| PeerInfo {
                index: i,
                public_key: p.public_key.clone(),
                pq_public_key: p
                    .pq_public_key
                    .as_ref()
                    .map(|k| format!("{}...", &k[..20.min(k.len())])),
                allowed_ips: p.allowed_ips.clone(),
                endpoint: p.endpoint.clone(),
                keepalive: p.persistent_keepalive,
            })
            .collect();

        println!("{}", serde_json::to_string_pretty(&peers)?);
        return Ok(());
    }

    println!(
        "Peers in {} (mode: {:?}):",
        config_path.display(),
        config.interface.mode
    );
    println!();

    if config.peer.is_empty() {
        println!("  (no peers configured)");
        return Ok(());
    }

    // Also scan for comment names
    let lines: Vec<&str> = config_str.lines().collect();
    let mut peer_names: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "[[peer]]" {
            // Look back for # Peer: comment
            let mut name = String::new();
            if i > 0 {
                for j in (0..i).rev() {
                    let l = lines[j].trim();
                    if l.starts_with("# Peer:") {
                        name = l
                            .trim_start_matches("# Peer:")
                            .trim()
                            .split('(')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        break;
                    }
                    if !l.starts_with('#') && !l.is_empty() {
                        break;
                    }
                }
            }
            peer_names.push(name);
        }
    }

    for (i, peer) in config.peer.iter().enumerate() {
        let name = peer_names
            .get(i)
            .and_then(|n| if n.is_empty() { None } else { Some(n.as_str()) });
        let display_name = name.unwrap_or("unnamed");

        println!("  [{}] {}", i + 1, display_name);
        println!(
            "      Public key:  {}...",
            &peer.public_key[..20.min(peer.public_key.len())]
        );
        if let Some(ref pq) = peer.pq_public_key {
            println!(
                "      PQ key:      {}... ({} chars)",
                &pq[..20.min(pq.len())],
                pq.len()
            );
        }
        println!("      Allowed IPs: {}", peer.allowed_ips);
        if let Some(ref ep) = peer.endpoint {
            println!("      Endpoint:    {}", ep);
        }
        if peer.persistent_keepalive > 0 {
            println!("      Keepalive:   {} sec", peer.persistent_keepalive);
        }
        println!();
    }

    println!("Total: {} peers", config.peer.len());

    Ok(())
}

/// Send SIGHUP to a running tunnel to reload config
fn cmd_reload(interface: &str) -> Result<()> {
    pidfile::validate_interface_arg(interface)?;

    // Trusted runtime directories only — no /tmp fallback (BRK-13).
    let pid_file = pidfile::find_pid_file(interface).ok_or_else(|| {
        anyhow::anyhow!(
            "No PID file found for '{}'. Is the tunnel running?",
            interface
        )
    })?;

    let pid = pidfile::read_pid_file(&pid_file)?;

    #[cfg(unix)]
    {
        // Only ever signal a verified dybervpn process (never pid <= 1).
        pidfile::ensure_signalable(pid).context("The tunnel may have stopped (stale PID file)")?;

        // SAFETY: pid > 1 and verified to be a dybervpn process above.
        let result = unsafe { libc::kill(pid, libc::SIGHUP) };
        if result != 0 {
            let err = std::io::Error::last_os_error();
            anyhow::bail!("Failed to send SIGHUP to process {}: {}", pid, err);
        }

        println!(
            "\x1b[1;32m✓ Sent reload signal to '{}' (PID {})\x1b[0m",
            interface, pid
        );
        println!();
        println!("The tunnel will re-read its config file and add/remove peers.");
        println!("Active sessions for unchanged peers are preserved.");
    }

    #[cfg(not(unix))]
    {
        anyhow::bail!("Config reload via signal is only supported on Unix.");
    }

    Ok(())
}

/// Run benchmarks
fn cmd_benchmark(iterations: usize) -> Result<()> {
    use std::time::Instant;

    let backend = select_backend();

    println!("DyberVPN Cryptographic Benchmarks");
    println!("==================================");
    println!("Backend: {}", backend.name());
    println!("Iterations: {}", iterations);
    println!();

    // ML-KEM keygen
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.mlkem_keygen().unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ML-KEM-768 keygen:  {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // ML-KEM encaps
    let (pk, _sk) = backend.mlkem_keygen().unwrap();
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.mlkem_encaps(&pk).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ML-KEM-768 encaps:  {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // ML-KEM decaps
    let (pk, sk) = backend.mlkem_keygen().unwrap();
    let (ct, _) = backend.mlkem_encaps(&pk).unwrap();
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.mlkem_decaps(&sk, &ct).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ML-KEM-768 decaps:  {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // X25519 keygen
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.x25519_keygen().unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "X25519 keygen:      {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // X25519 DH
    let (pk, sk) = backend.x25519_keygen().unwrap();
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.x25519_diffie_hellman(&sk, &pk).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "X25519 DH:          {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // Ed25519 sign
    let (_, sk) = backend.ed25519_keygen().unwrap();
    let msg = b"benchmark message for signing";
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.ed25519_sign(&sk, msg).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "Ed25519 sign:       {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // Ed25519 verify
    let (pk, sk) = backend.ed25519_keygen().unwrap();
    let sig = backend.ed25519_sign(&sk, msg).unwrap();
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.ed25519_verify(&pk, msg, &sig).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "Ed25519 verify:     {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    println!();
    println!("Post-Quantum Signatures (ML-DSA-65):");

    // ML-DSA keygen
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.mldsa_keygen().unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ML-DSA-65 keygen:   {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // ML-DSA sign (as a handshake initiation is signed)
    let mldsa_ctx = dybervpn_protocol::mldsa_context::HANDSHAKE_INIT;
    let (_, mldsa_sk) = backend.mldsa_keygen().unwrap();
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend.mldsa_sign(&mldsa_sk, msg, mldsa_ctx).unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ML-DSA-65 sign:     {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    // ML-DSA verify
    let (mldsa_pk, mldsa_sk) = backend.mldsa_keygen().unwrap();
    let mldsa_sig = backend.mldsa_sign(&mldsa_sk, msg, mldsa_ctx).unwrap();
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = backend
            .mldsa_verify(&mldsa_pk, msg, mldsa_ctx, &mldsa_sig)
            .unwrap();
    }
    let elapsed = start.elapsed();
    println!(
        "ML-DSA-65 verify:   {:>8.2} µs/op",
        elapsed.as_micros() as f64 / iterations as f64
    );

    println!();
    println!("Full hybrid handshake estimate: ~250-300 µs");
    println!("Full PQ-only handshake estimate: ~2-3 ms (includes ML-DSA)");

    Ok(())
}

// ════════════════════════════════════════════════════════════════════════════
// ML-DSA-65 Artifact Signing — Post-Quantum Code Signing
// ════════════════════════════════════════════════════════════════════════════
//
// Signature file format (.sig.mldsa):
//   Bytes 0..9:    Magic "DYBERSIG\x01" (version 1)
//   Bytes 9..41:   SHA-256 hash of the signed file
//   Bytes 41..49:  Timestamp (Unix epoch, big-endian u64)
//   Bytes 49..3358: ML-DSA-65 signature (3309 bytes) over bytes 0..49
//
// Total signature file size: 3358 bytes
// ════════════════════════════════════════════════════════════════════════════

const SIG_MAGIC: &[u8; 9] = b"DYBERSIG\x01";
const SIG_FILE_SIZE: usize = 9 + 32 + 8 + 3309; // 3358 bytes

/// Generate an ML-DSA-65 signing keypair
fn cmd_sign_keygen(output: &Path, name: &str) -> Result<()> {
    use dybervpn_protocol::types::mldsa65;

    let backend = select_backend();

    println!("Generating ML-DSA-65 signing keypair...");
    println!("Algorithm: FIPS 204 (ML-DSA-65, Security Level 3)");
    println!();

    let (pk, sk) = backend
        .mldsa_keygen()
        .context("ML-DSA-65 key generation failed")?;

    // Validate sizes
    assert_eq!(pk.as_bytes().len(), mldsa65::PUBLIC_KEY_SIZE);
    assert_eq!(sk.as_bytes().len(), mldsa65::SECRET_KEY_SIZE);

    let sk_path = output.join(format!("{}.mldsa.key", name));
    let pk_path = output.join(format!("{}.mldsa.pub", name));

    // Write private key (raw bytes) owner-only from the first byte: 0600 at
    // creation on Unix, restricted ACL on Windows, atomic (BRK-12).
    write_secret_file(&sk_path, sk.as_bytes())
        .with_context(|| format!("Failed to write private key to {}", sk_path.display()))?;

    // Write public key (raw bytes)
    fs::write(&pk_path, pk.as_bytes())
        .with_context(|| format!("Failed to write public key to {}", pk_path.display()))?;

    println!(
        "Private key: {} ({} bytes)",
        sk_path.display(),
        mldsa65::SECRET_KEY_SIZE
    );
    println!(
        "Public key:  {} ({} bytes)",
        pk_path.display(),
        mldsa65::PUBLIC_KEY_SIZE
    );
    println!();
    println!("Public key fingerprint (SHA-256):");

    use sha2::{Digest, Sha256};
    let fingerprint = Sha256::digest(pk.as_bytes());
    let fp_hex = hex::encode(&fingerprint);
    println!("  {}:{}", &fp_hex[..32], &fp_hex[32..]);
    println!();
    println!("\x1b[1;33m⚠  KEEP THE PRIVATE KEY SECURE.\x1b[0m");
    println!("   Store it offline or in a hardware security module.");
    println!("   The public key should be distributed with your releases.");
    println!();
    println!("Usage:");
    println!("  Sign:   dybervpn sign <file> --key {}", sk_path.display());
    println!(
        "  Verify: dybervpn verify <file> --key {}",
        pk_path.display()
    );

    Ok(())
}

/// Sign a file with ML-DSA-65
fn cmd_sign(file: &Path, key_path: &Path, output: Option<&Path>) -> Result<()> {
    use dybervpn_protocol::types::mldsa65;
    use dybervpn_protocol::MlDsaSecretKey;
    use sha2::{Digest, Sha256};

    let backend = select_backend();

    // Read private key
    let sk_bytes = fs::read(key_path)
        .with_context(|| format!("Failed to read private key: {}", key_path.display()))?;

    if sk_bytes.len() != mldsa65::SECRET_KEY_SIZE {
        anyhow::bail!(
            "Invalid private key size: {} bytes (expected {} for ML-DSA-65).\n\
             Use 'dybervpn sign-keygen' to generate a valid signing keypair.",
            sk_bytes.len(),
            mldsa65::SECRET_KEY_SIZE
        );
    }

    let sk = MlDsaSecretKey::from_bytes(&sk_bytes).context("Invalid ML-DSA-65 private key")?;

    // Read file to sign
    let file_data =
        fs::read(file).with_context(|| format!("Failed to read file: {}", file.display()))?;

    let file_size = file_data.len();

    // Hash the file
    let file_hash = Sha256::digest(&file_data);

    // Get timestamp
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Build the message to sign: magic + hash + timestamp
    let mut sign_message = Vec::with_capacity(9 + 32 + 8);
    sign_message.extend_from_slice(SIG_MAGIC);
    sign_message.extend_from_slice(&file_hash);
    sign_message.extend_from_slice(&timestamp.to_be_bytes());

    assert_eq!(sign_message.len(), 49);

    // Sign with ML-DSA-65
    eprintln!(
        "Signing {} ({} bytes) with ML-DSA-65...",
        file.display(),
        file_size
    );

    // Detached file signatures keep the empty FIPS 204 context, as in v0.3,
    // so release signatures made by earlier versions still verify.
    let signature = backend
        .mldsa_sign(
            &sk,
            &sign_message,
            dybervpn_protocol::mldsa_context::DETACHED_FILE,
        )
        .context("ML-DSA-65 signing failed")?;

    assert_eq!(signature.as_bytes().len(), mldsa65::SIGNATURE_SIZE);

    // Build signature file: message + signature
    let mut sig_file = Vec::with_capacity(SIG_FILE_SIZE);
    sig_file.extend_from_slice(&sign_message); // 49 bytes
    sig_file.extend_from_slice(signature.as_bytes()); // 3309 bytes

    assert_eq!(sig_file.len(), SIG_FILE_SIZE);

    // Write signature file
    let sig_path = match output {
        Some(p) => p.to_path_buf(),
        None => {
            let mut p = file.as_os_str().to_owned();
            p.push(".sig.mldsa");
            PathBuf::from(p)
        }
    };

    fs::write(&sig_path, &sig_file)
        .with_context(|| format!("Failed to write signature: {}", sig_path.display()))?;

    println!("\x1b[1;32m✓ Signed successfully\x1b[0m");
    println!();
    println!("  File:       {}", file.display());
    println!("  Size:       {} bytes", file_size);
    println!("  SHA-256:    {}", hex::encode(&file_hash));
    println!("  Algorithm:  ML-DSA-65 (FIPS 204)");
    println!(
        "  Timestamp:  {}",
        chrono::DateTime::from_timestamp(timestamp as i64, 0)
            .map(|dt| dt.to_rfc3339())
            .unwrap_or_else(|| timestamp.to_string())
    );
    println!(
        "  Signature:  {} ({} bytes)",
        sig_path.display(),
        SIG_FILE_SIZE
    );
    println!();
    println!("Verify with:");
    println!(
        "  dybervpn verify {} --key <public_key>.mldsa.pub",
        file.display()
    );

    Ok(())
}

/// Verify an ML-DSA-65 signature on a file
fn cmd_verify(file: &Path, key_path: &Path, sig_path: Option<&Path>) -> Result<()> {
    use dybervpn_protocol::types::mldsa65;
    use dybervpn_protocol::{MlDsaPublicKey, MlDsaSignature};
    use sha2::{Digest, Sha256};

    let backend = select_backend();

    // Read public key
    let pk_bytes = fs::read(key_path)
        .with_context(|| format!("Failed to read public key: {}", key_path.display()))?;

    if pk_bytes.len() != mldsa65::PUBLIC_KEY_SIZE {
        anyhow::bail!(
            "Invalid public key size: {} bytes (expected {} for ML-DSA-65).\n\
             Make sure you're using the .mldsa.pub file, not the private key.",
            pk_bytes.len(),
            mldsa65::PUBLIC_KEY_SIZE
        );
    }

    let pk = MlDsaPublicKey::from_bytes(&pk_bytes).context("Invalid ML-DSA-65 public key")?;

    // Read signature file
    let sig_file_path = match sig_path {
        Some(p) => p.to_path_buf(),
        None => {
            let mut p = file.as_os_str().to_owned();
            p.push(".sig.mldsa");
            PathBuf::from(p)
        }
    };

    let sig_data = fs::read(&sig_file_path).with_context(|| {
        format!(
            "Failed to read signature file: {}\n\
            Looked for: {}\n\
            Specify manually with --sig <path>",
            sig_file_path.display(),
            sig_file_path.display()
        )
    })?;

    if sig_data.len() != SIG_FILE_SIZE {
        anyhow::bail!(
            "Invalid signature file size: {} bytes (expected {}).\n\
             The file may be corrupted or not a DyberVPN signature.",
            sig_data.len(),
            SIG_FILE_SIZE
        );
    }

    // Parse signature file
    let magic = &sig_data[0..9];
    if magic != SIG_MAGIC {
        anyhow::bail!("Invalid signature file: bad magic bytes. Not a DyberVPN ML-DSA signature.");
    }

    let stored_hash = &sig_data[9..41];
    let timestamp_bytes: [u8; 8] = sig_data[41..49].try_into().unwrap();
    let timestamp = u64::from_be_bytes(timestamp_bytes);
    let sig_bytes = &sig_data[49..SIG_FILE_SIZE];

    let signature =
        MlDsaSignature::from_bytes(sig_bytes).context("Invalid ML-DSA-65 signature in file")?;

    // Read and hash the original file
    let file_data =
        fs::read(file).with_context(|| format!("Failed to read file: {}", file.display()))?;

    let file_hash = Sha256::digest(&file_data);

    // Check hash matches
    if file_hash.as_slice() != stored_hash {
        println!("\x1b[1;31m✗ VERIFICATION FAILED — file has been modified\x1b[0m");
        println!();
        println!("  Expected SHA-256: {}", hex::encode(stored_hash));
        println!("  Actual SHA-256:   {}", hex::encode(&file_hash));
        println!();
        println!("  The file content does not match the signed hash.");
        println!("  This file may have been tampered with.");
        std::process::exit(1);
    }

    // Verify ML-DSA-65 signature
    let sign_message = &sig_data[0..49]; // magic + hash + timestamp

    let valid = backend
        .mldsa_verify(
            &pk,
            sign_message,
            dybervpn_protocol::mldsa_context::DETACHED_FILE,
            &signature,
        )
        .context("ML-DSA-65 verification error")?;

    if valid {
        println!("\x1b[1;32m✓ Signature verified — file is authentic\x1b[0m");
        println!();
        println!("  File:       {}", file.display());
        println!("  Size:       {} bytes", file_data.len());
        println!("  SHA-256:    {}", hex::encode(&file_hash));
        println!("  Algorithm:  ML-DSA-65 (FIPS 204, NIST Security Level 3)");
        println!(
            "  Signed at:  {}",
            chrono::DateTime::from_timestamp(timestamp as i64, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| timestamp.to_string())
        );
        println!("  Signer key: {}", key_path.display());

        // Show public key fingerprint
        let fingerprint = Sha256::digest(&pk_bytes);
        let fp_hex = hex::encode(&fingerprint);
        println!("  Key SHA-256: {}:{}", &fp_hex[..32], &fp_hex[32..]);
        println!();
        println!("  This file was signed with a valid ML-DSA-65 post-quantum");
        println!("  digital signature and has not been modified since signing.");
    } else {
        println!("\x1b[1;31m✗ VERIFICATION FAILED — invalid signature\x1b[0m");
        println!();
        println!("  The SHA-256 hash matches, but the ML-DSA-65 signature is invalid.");
        println!("  This could mean:");
        println!("    - The file was signed with a different key");
        println!("    - The signature file is corrupted");
        println!("    - The public key does not match the signer");
        std::process::exit(1);
    }

    Ok(())
}

// ════════════════════════════════════════════════════════════════════════════
// Enterprise Key Lifecycle Commands
// ════════════════════════════════════════════════════════════════════════════

/// Resolve a peer identifier (name, key prefix, or IP) to a (public_key_bytes, display_name) pair.
/// Reads the server config and scans [[peer]] blocks + comment names.
fn resolve_peer_from_config(config_path: &Path, identifier: &str) -> Result<([u8; 32], String)> {
    let config_str = fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read config: {}", config_path.display()))?;

    let config: Config = toml::from_str(&config_str).context("Failed to parse config file")?;

    // Also extract comment names by scanning raw lines
    let lines: Vec<&str> = config_str.lines().collect();
    let mut peer_names: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "[[peer]]" {
            let mut name = String::new();
            if i > 0 {
                for j in (0..i).rev() {
                    let l = lines[j].trim();
                    if l.starts_with("# Peer:") {
                        name = l
                            .trim_start_matches("# Peer:")
                            .trim()
                            .split('(')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        break;
                    }
                    if !l.starts_with('#') && !l.is_empty() {
                        break;
                    }
                }
            }
            peer_names.push(name);
        }
    }

    let identifier = identifier.trim();
    if identifier.is_empty() {
        anyhow::bail!("Peer identifier must not be empty");
    }
    let id_lower = identifier.to_lowercase();

    // Exact matches (name, full public key, exact IP/CIDR) win; only if there
    // are none, fall back to name substring / key prefix. IPs never match by
    // substring, so "10.0.0.2" cannot select 10.0.0.20.
    let mut exact: Vec<([u8; 32], String)> = Vec::new();
    let mut fuzzy: Vec<([u8; 32], String)> = Vec::new();

    for (i, peer) in config.peer.iter().enumerate() {
        // Prefer the structured `name` field; fall back to comment-based name
        let name = peer.name.as_deref().or_else(|| {
            peer_names
                .get(i)
                .and_then(|n| if n.is_empty() { None } else { Some(n.as_str()) })
        });

        let Some(pk) = dybervpn_protocol::b64::decode(&peer.public_key)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        else {
            continue;
        };
        let pk_hex = hex::encode(&pk[..4]);
        let display = name.unwrap_or("unnamed").to_string();

        let exact_hit = name
            .map(|n| n.eq_ignore_ascii_case(identifier))
            .unwrap_or(false)
            || peer.public_key == identifier
            || peers::allowed_ips_match(&peer.allowed_ips, identifier);
        let fuzzy_hit = name
            .map(|n| n.to_lowercase().contains(&id_lower))
            .unwrap_or(false)
            || peer.public_key.to_lowercase().starts_with(&id_lower)
            || pk_hex.starts_with(&id_lower);

        if exact_hit {
            exact.push((pk, display));
        } else if fuzzy_hit {
            fuzzy.push((pk, display));
        }
    }
    let matches = if exact.is_empty() { fuzzy } else { exact };

    match matches.len() {
        0 => anyhow::bail!(
            "No peer found matching '{}'. Use 'dybervpn list-peers -c {}' to see all peers.",
            identifier,
            config_path.display()
        ),
        1 => Ok(matches.into_iter().next().unwrap()),
        n => {
            eprintln!(
                "Multiple peers ({}) match '{}'. Be more specific.",
                n, identifier
            );
            for (pk, name) in &matches {
                eprintln!("  - {} (key: {}...)", name, hex::encode(&pk[..4]));
            }
            anyhow::bail!("Ambiguous peer identifier");
        }
    }
}

/// Parse a revocation reason string into the enum
fn parse_revocation_reason(s: &str) -> dybervpn_tunnel::revocation::RevocationReason {
    use dybervpn_tunnel::revocation::RevocationReason;
    match s.to_lowercase().as_str() {
        "employee_departed" | "departed" | "left" => RevocationReason::EmployeeDeparted,
        "key_compromised" | "compromised" => RevocationReason::KeyCompromised,
        "device_lost" | "lost" | "stolen" => RevocationReason::DeviceLost,
        "key_superseded" | "superseded" | "rotated" => RevocationReason::KeySuperseded,
        "policy_violation" | "violation" => RevocationReason::PolicyViolation,
        "administrative" | "admin" => RevocationReason::Administrative,
        "suspended" | "suspend" => RevocationReason::Suspended,
        other => RevocationReason::Other(other.to_string()),
    }
}

/// The CRL path configured in `[security] crl_path`, if any.
fn configured_crl_path(config_path: &Path) -> Result<Option<PathBuf>> {
    let config_str = fs::read_to_string(config_path)
        .with_context(|| format!("Failed to read config: {}", config_path.display()))?;
    let config: Config = toml::from_str(&config_str).context("Failed to parse config file")?;
    Ok(config
        .security
        .crl_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from))
}

/// The CRL path the tunnel daemon actually enforces. There is deliberately no
/// default: the daemon only reads `[security] crl_path`, so writing a
/// revocation anywhere else would report success while never being enforced
/// (security audit BRK-8).
fn get_crl_path(config_path: &Path) -> Result<PathBuf> {
    let Some(path) = configured_crl_path(config_path)? else {
        anyhow::bail!(
            "No CRL configured: `[security] crl_path` is not set in {}.\n\
             The tunnel only enforces revocations listed in that file, so a revocation \
             written anywhere else would never take effect. Add, for example:\n\n  \
             [security]\n  crl_path = \"/etc/dybervpn/revoked-keys.json\"\n\n\
             to the server config, reload the tunnel (`dybervpn reload <interface>`), \
             and run this command again.",
            config_path.display()
        );
    };
    if path.is_relative() {
        eprintln!(
            "Warning: crl_path '{}' is relative. This command resolves it against the \
             current directory, but the daemon resolves it against its own working \
             directory ('/' when running in the background). Use an absolute path.",
            path.display()
        );
    }
    Ok(path)
}

/// Revoke a peer's key — adds to CRL, optionally triggers live disconnect via reload
fn cmd_revoke_key(
    config_path: &Path,
    peer_identifier: &str,
    reason: &str,
    revoked_by: Option<&str>,
    skip_confirm: bool,
) -> Result<()> {
    use dybervpn_tunnel::revocation::{RevocationEngine, SecurityConfig as RevSecConfig};

    let crl_path = get_crl_path(config_path)?;
    let (peer_key, peer_name) = resolve_peer_from_config(config_path, peer_identifier)?;
    let reason_enum = parse_revocation_reason(reason);

    if !skip_confirm {
        println!("Revoking key for peer:");
        println!("  Name:        {}", peer_name);
        println!("  Public key:  {}...", hex::encode(&peer_key[..8]));
        println!("  Reason:      {}", reason);
        println!("  CRL file:    {}", crl_path.display());
        if let Some(by) = revoked_by {
            println!("  Revoked by:  {}", by);
        }
        println!();
        print!("Confirm revocation? [y/N] ");
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            anyhow::bail!("Revocation cancelled — no changes made");
        }
    }

    // Create engine pointing at CRL file
    let rev_cfg = RevSecConfig {
        crl_path: Some(crl_path.to_string_lossy().to_string()),
        ..RevSecConfig::default()
    };
    let mut engine = RevocationEngine::try_new(rev_cfg).map_err(|e| {
        anyhow::anyhow!(
            "Cannot use the revocation list {}: {}",
            crl_path.display(),
            e
        )
    })?;

    engine
        .revoke_key(&peer_key, Some(&peer_name), reason_enum, revoked_by)
        .map_err(|e| anyhow::anyhow!("Revocation failed: {}", e))?;

    audit_logger_for(config_path).log_key_revoked(&peer_key, Some(&peer_name), reason);

    println!("\x1b[1;32m✓ Key revoked for peer '{}'\x1b[0m", peer_name);
    println!();
    println!("  Fingerprint: {}", hex::encode(&peer_key[..8]));
    println!("  Reason:      {}", reason);
    println!("  CRL file:    {}", crl_path.display());
    println!();
    println!("The revocation takes effect:");
    println!("  • Within about 5 seconds: a running daemon re-reads the CRL file when it changes");
    println!("  • Immediately if you send a config reload:");
    println!("      dybervpn reload {}", interface_name_hint(config_path));
    println!();
    println!("To also remove the peer from the config entirely:");
    println!(
        "  dybervpn remove-peer -c {} -p {}",
        config_path.display(),
        peer_identifier
    );

    Ok(())
}

/// Temporarily suspend a peer's key
fn cmd_suspend_key(
    config_path: &Path,
    peer_identifier: &str,
    expires: Option<&str>,
    revoked_by: Option<&str>,
) -> Result<()> {
    use dybervpn_tunnel::revocation::{RevocationEngine, SecurityConfig as RevSecConfig};

    let crl_path = get_crl_path(config_path)?;
    let (peer_key, peer_name) = resolve_peer_from_config(config_path, peer_identifier)?;

    // Parse expiry: accept RFC 3339 or durations like "24h", "7d", "1w"
    let expires_rfc3339 = expires.map(|e| {
        // Try RFC 3339 first
        if chrono::DateTime::parse_from_rfc3339(e).is_ok() {
            return e.to_string();
        }
        // Parse duration shortcuts
        let now = chrono::Utc::now();
        let e_lower = e.to_lowercase();
        let duration = if let Some(h) = e_lower.strip_suffix('h') {
            h.parse::<i64>()
                .ok()
                .and_then(|n| chrono::TimeDelta::try_hours(n))
        } else if let Some(d) = e_lower.strip_suffix('d') {
            d.parse::<i64>()
                .ok()
                .and_then(|n| chrono::TimeDelta::try_days(n))
        } else if let Some(w) = e_lower.strip_suffix('w') {
            w.parse::<i64>()
                .ok()
                .and_then(|n| chrono::TimeDelta::try_weeks(n))
        } else {
            None
        };
        match duration {
            Some(d) => (now + d).to_rfc3339(),
            None => {
                eprintln!(
                    "Warning: could not parse expiry '{}', suspension will be indefinite",
                    e
                );
                String::new()
            }
        }
    });

    let expires_str = expires_rfc3339.as_deref().filter(|s| !s.is_empty());

    let rev_cfg = RevSecConfig {
        crl_path: Some(crl_path.to_string_lossy().to_string()),
        ..RevSecConfig::default()
    };
    let mut engine = RevocationEngine::try_new(rev_cfg).map_err(|e| {
        anyhow::anyhow!(
            "Cannot use the revocation list {}: {}",
            crl_path.display(),
            e
        )
    })?;

    engine
        .suspend_key(&peer_key, Some(&peer_name), expires_str, revoked_by)
        .map_err(|e| anyhow::anyhow!("Suspension failed: {}", e))?;

    audit_logger_for(config_path).log_key_suspended(
        &peer_key,
        Some(&peer_name),
        expires_str.unwrap_or("indefinite"),
    );

    println!("\x1b[1;33m⏸ Key suspended for peer '{}'\x1b[0m", peer_name);
    println!();
    println!("  Fingerprint: {}", hex::encode(&peer_key[..8]));
    if let Some(exp) = expires_str {
        println!("  Expires:     {}", exp);
    } else {
        println!("  Expires:     indefinite (manual reinstatement required)");
    }
    println!("  CRL file:    {}", crl_path.display());
    println!();
    println!("To reinstate:");
    println!(
        "  dybervpn reinstate-key -c {} -p {}",
        config_path.display(),
        peer_identifier
    );

    Ok(())
}

/// Reinstate a previously revoked or suspended key
fn cmd_reinstate_key(config_path: &Path, peer_identifier: &str, skip_confirm: bool) -> Result<()> {
    use dybervpn_tunnel::revocation::{RevocationEngine, SecurityConfig as RevSecConfig};

    let crl_path = get_crl_path(config_path)?;
    let (peer_key, peer_name) = resolve_peer_from_config(config_path, peer_identifier)?;

    // M5: reinstating un-revokes a key (a revocation rollback). Require explicit
    // confirmation so it cannot happen silently.
    if !skip_confirm {
        println!("Reinstating (un-revoking) key for peer:");
        println!("  Name:        {}", peer_name);
        println!("  Public key:  {}...", hex::encode(&peer_key[..8]));
        println!("  CRL file:    {}", crl_path.display());
        println!();
        print!("Confirm reinstatement? [y/N] ");
        std::io::stdout().flush()?;

        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
        if !input.trim().eq_ignore_ascii_case("y") {
            anyhow::bail!("Reinstatement cancelled — no changes made");
        }
    }

    let rev_cfg = RevSecConfig {
        crl_path: Some(crl_path.to_string_lossy().to_string()),
        ..RevSecConfig::default()
    };
    let mut engine = RevocationEngine::try_new(rev_cfg).map_err(|e| {
        anyhow::anyhow!(
            "Cannot use the revocation list {}: {}",
            crl_path.display(),
            e
        )
    })?;

    if !engine.is_revoked(&peer_key) {
        println!(
            "Peer '{}' ({}) is not currently revoked or suspended.",
            peer_name,
            hex::encode(&peer_key[..4])
        );
        return Ok(());
    }

    engine
        .reinstate_key(&peer_key)
        .map_err(|e| anyhow::anyhow!("Reinstatement failed: {}", e))?;

    audit_logger_for(config_path).log_key_reinstated(&peer_key, Some(&peer_name));

    println!("\x1b[1;32m✓ Key reinstated for peer '{}'\x1b[0m", peer_name);
    println!();
    println!("  Fingerprint: {}", hex::encode(&peer_key[..8]));
    println!("  CRL file:    {} (updated)", crl_path.display());
    println!();
    println!("The peer can now reconnect. To force immediate effect:");
    println!("  dybervpn reload {}", interface_name_hint(config_path));

    Ok(())
}

/// List all revoked and suspended keys
fn cmd_list_revoked(config_path: &Path, json: bool) -> Result<()> {
    use dybervpn_tunnel::revocation::{RevocationEngine, SecurityConfig as RevSecConfig};

    // Without `[security] crl_path` nothing is enforced, so there is nothing
    // to list (and no default file is consulted — BRK-8).
    let Some(crl_path) = configured_crl_path(config_path)? else {
        if json {
            println!("[]");
        } else {
            println!(
                "No CRL configured (`[security] crl_path` is not set in {}).",
                config_path.display()
            );
            println!("Key revocation is not enforced for this server.");
        }
        return Ok(());
    };

    if !crl_path.exists() {
        if json {
            println!("[]");
        } else {
            println!("No CRL file found at {}", crl_path.display());
            println!("No keys have been revoked yet.");
        }
        return Ok(());
    }

    let rev_cfg = RevSecConfig {
        crl_path: Some(crl_path.to_string_lossy().to_string()),
        ..RevSecConfig::default()
    };
    let engine = RevocationEngine::try_new(rev_cfg).map_err(|e| {
        anyhow::anyhow!(
            "Cannot use the revocation list {}: {}",
            crl_path.display(),
            e
        )
    })?;
    let revoked = engine.list_revoked();

    if json {
        let entries: Vec<serde_json::Value> = revoked
            .iter()
            .map(|e| {
                serde_json::json!({
                    "fingerprint": e.public_key_fingerprint,
                    "name": e.name,
                    "reason": format!("{}", e.reason),
                    "revoked_at": e.revoked_at,
                    "revoked_by": e.revoked_by,
                    "expires_at": e.expires_at,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    println!("Revoked/Suspended Keys (CRL: {})", crl_path.display());
    println!();

    if revoked.is_empty() {
        println!("  (no revoked keys)");
        return Ok(());
    }

    for (i, entry) in revoked.iter().enumerate() {
        let status_icon = match entry.reason {
            dybervpn_tunnel::revocation::RevocationReason::Suspended => "⏸",
            _ => "✗",
        };
        let name_display = entry.name.as_deref().unwrap_or("unnamed");

        println!("  {} [{}] {}", status_icon, i + 1, name_display);
        println!("      Fingerprint: {}", entry.public_key_fingerprint);
        println!("      Reason:      {}", entry.reason);
        println!("      Revoked at:  {}", entry.revoked_at);
        if let Some(ref by) = entry.revoked_by {
            println!("      Revoked by:  {}", by);
        }
        if let Some(ref exp) = entry.expires_at {
            println!("      Expires:     {}", exp);
        }
        println!();
    }

    println!("Total: {} entries", revoked.len());

    Ok(())
}

/// Run the cryptographic self-tests
fn cmd_self_test(json: bool, acvp_dir: Option<&Path>) -> Result<()> {
    let backend = dybervpn_protocol::select_backend();
    let report = dybervpn_protocol::fips::run_on_demand_self_tests(backend.as_ref());
    // The negative checks make boringtun log rejections at warn/error level.
    // Those are the expected outcome and are reported below, so keep them out
    // of the log.
    let handshakes = tracing::subscriber::with_default(
        tracing::subscriber::NoSubscriber::default(),
        boringtun::noise::selftest::run_handshake_checks,
    );
    let acvp = acvp_dir.map(|dir| dybervpn_protocol::acvp::run_dir(dir, backend.as_ref()));

    let handshakes_ok = handshakes.iter().all(|c| c.passed);
    let acvp_ok = acvp.as_ref().map(|r| r.ok()).unwrap_or(true);
    let passed = report.passed && handshakes_ok && acvp_ok;

    if json {
        let tests: Vec<serde_json::Value> = report
            .results
            .iter()
            .map(|r| {
                serde_json::json!({
                    "name": r.name,
                    "passed": r.passed,
                    "duration_us": r.duration.as_micros(),
                    "error": r.error,
                })
            })
            .collect();
        let checks: Vec<serde_json::Value> = handshakes
            .iter()
            .map(|c| {
                serde_json::json!({
                    "name": c.name,
                    "passed": c.passed,
                    "detail": c.detail,
                    "messages": c.messages.iter().map(|m| serde_json::json!({
                        "type": m.msg_type,
                        "len": m.len,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let acvp_json = acvp.as_ref().map(|r| {
            serde_json::json!({
                "passed": r.ok(),
                "cases_passed": r.passed(),
                "cases_failed": r.failed(),
                "cases_skipped": r.skipped(),
                "cases_via_backend": r.via_backend(),
                "missing_files": r.missing_files,
                "groups": r.groups,
            })
        });
        let output = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "passed": passed,
            "backend": report.backend,
            "module_state": format!("{}", report.module_state),
            "timestamp": report.timestamp,
            "self_tests": {
                "passed": report.passed,
                "duration_us": report.duration.as_micros() as u64,
                "tests": tests,
            },
            "handshake_checks": {
                "passed": handshakes_ok,
                "checks": checks,
            },
            "nist_acvp": acvp_json,
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!(
            "DyberVPN {} cryptographic self-test",
            env!("CARGO_PKG_VERSION")
        );
        println!("Backend: {}", backend.name());
        println!("Not a FIPS 140-3 validated module; the tests follow its structure.\n");
        println!("{}", report);

        println!("Handshake checks (in memory, real wire messages)");
        for c in &handshakes {
            println!("  [{}] {}", if c.passed { "PASS" } else { "FAIL" }, c.name);
            println!("         {}", c.detail);
        }

        match &acvp {
            None => println!(
                "\nNIST ACVP vectors: not run (fetch them with scripts/fetch-acvp-vectors.sh, then pass --acvp-dir)"
            ),
            Some(r) => {
                println!("\nNIST ACVP vectors from {}", acvp_dir.unwrap_or(Path::new("")).display());
                for g in r.groups.iter().filter(|g| g.skip_reason.is_none()) {
                    let status = if g.failed == 0 { "PASS" } else { "FAIL" };
                    println!(
                        "  [{}] {:<52} {:>3}/{:<3} ({} via backend)",
                        status,
                        g.description,
                        g.passed,
                        g.passed + g.failed,
                        g.via_backend
                    );
                    for f in &g.failures {
                        println!("         tc {}: {}", f.tc_id, f.detail);
                    }
                }
                for m in &r.missing_files {
                    println!("  [FAIL] missing {}", m);
                }
                println!(
                    "  {} passed, {} failed, {} skipped (other parameter sets / HashML-DSA); {} also through the DyberVPN backend",
                    r.passed(),
                    r.failed(),
                    r.skipped(),
                    r.via_backend()
                );
            }
        }
        println!("\nOverall: {}", if passed { "PASS" } else { "FAIL" });
    }

    if passed {
        Ok(())
    } else {
        anyhow::bail!("cryptographic self-test FAILED")
    }
}

// ─── ZTNA Commands ──────────────────────────────────────────────────────────

/// Run as a ZTNA Connector
fn cmd_connect(config_path: &PathBuf, mode_override: Option<&str>) -> Result<()> {
    let config_str = std::fs::read_to_string(config_path).context("Failed to read config file")?;

    let config: Config = toml::from_str(&config_str).context("Failed to parse config file")?;

    config.validate().context("Invalid configuration")?;

    if config.connector.is_none() {
        anyhow::bail!(
            "Config file has no [connector] section. \
             Use 'dybervpn up' for normal tunnel mode."
        );
    }

    let mut tunnel_config = convert_config(&config)?;

    // Apply mode override if specified
    if let Some(mode_str) = mode_override {
        let mode: OperatingMode = mode_str.parse().context("Invalid mode")?;
        tunnel_config.mode = mode;
    }

    tracing::info!(
        "Starting ZTNA Connector (mode={:?}, service={})",
        tunnel_config.mode,
        tunnel_config
            .connector
            .as_ref()
            .map(|c| c.service_name.as_str())
            .unwrap_or("?"),
    );

    let mut daemon = Daemon::new(tunnel_config).context("Failed to create connector daemon")?;

    daemon.set_config_path(config_path.to_path_buf());

    // Enterprise subsystems (same as cmd_up)
    if config.access_control.enabled {
        use dybervpn_tunnel::policy::{PolicyConfig, RoleConfig, RuleConfig};
        let policy_cfg = PolicyConfig {
            enabled: true,
            default_action: config.access_control.default_action.clone(),
            policy_path: config.access_control.policy_path.clone(),
            role: config
                .access_control
                .role
                .iter()
                .map(|r| RoleConfig {
                    name: r.name.clone(),
                    peers: r.peers.clone(),
                    peer_keys: r.peer_keys.clone(),
                    rule: r
                        .rule
                        .iter()
                        .map(|ru| RuleConfig {
                            action: ru.action.clone(),
                            network: ru.network.clone(),
                            ports: ru.ports.clone(),
                            protocol: ru.protocol.clone(),
                            description: ru.description.clone(),
                        })
                        .collect(),
                })
                .collect(),
        };
        daemon.set_policy(policy_cfg);
    }

    {
        use dybervpn_tunnel::revocation::SecurityConfig as RevSecConfig;
        let rev_cfg = RevSecConfig {
            crl_path: config.security.crl_path.clone(),
            key_max_age_hours: config.security.key_max_age_hours,
            session_max_age_hours: config.security.session_max_age_hours,
            check_interval_secs: config.security.check_interval_secs,
            auto_disconnect_revoked: config.security.auto_disconnect_revoked,
        };
        daemon.set_revocation(rev_cfg);
    }

    if config.audit.enabled {
        use dybervpn_tunnel::audit::{AuditConfig, EventCategory};
        let categories: Vec<EventCategory> = config
            .audit
            .events
            .iter()
            .filter_map(|s| match s.to_lowercase().as_str() {
                "connection" => Some(EventCategory::Connection),
                "handshake" => Some(EventCategory::Handshake),
                "policy" => Some(EventCategory::Policy),
                "key_management" => Some(EventCategory::KeyManagement),
                "admin" => Some(EventCategory::Admin),
                "enrollment" => Some(EventCategory::Enrollment),
                "data_plane" | "dataplane" => Some(EventCategory::DataPlane),
                "system" => Some(EventCategory::System),
                "all" => None,
                _ => {
                    tracing::warn!("Unknown audit event category: {}", s);
                    None
                }
            })
            .collect();

        let audit_cfg = AuditConfig {
            enabled: true,
            path: std::path::PathBuf::from(&config.audit.path),
            max_size_bytes: config.audit.max_size_mb * 1024 * 1024,
            rotate_count: config.audit.rotate_count,
            log_data_packets: config.audit.log_data_packets,
            categories,
            interface_name: config.interface.name.clone(),
        };
        daemon.set_audit(audit_cfg);
    }

    // Signal handling
    let shutdown_flag = daemon.shutdown_flag();
    let shutdown_flag_clone = shutdown_flag.clone();
    ctrlc::set_handler(move || {
        tracing::info!("Received shutdown signal");
        shutdown_flag_clone.store(true, Ordering::Relaxed);
    })
    .context("Failed to set signal handler")?;

    // Init and run (connector mode)
    daemon.init().context("Failed to initialize connector")?;
    daemon.run().context("Connector event loop failed")?;

    Ok(())
}

/// Run as a ZTNA Broker
/// Refuse broker, connector and client keys that were published in the
/// project's git history (security audit CICD-5).
fn check_broker_leaked_keys(config: &dybervpn_broker::config::BrokerConfig) -> Result<(), String> {
    use dybervpn_tunnel::leaked_keys::{check_peer_keys, check_private_keys};

    check_private_keys(
        &config.private_key,
        config.pq_private_key.as_deref(),
        config.mldsa_private_key.as_deref(),
    )?;
    for (i, c) in config.authorized_connectors.iter().enumerate() {
        check_peer_keys(
            &format!("authorized connector {}", i),
            &c.public_key,
            None,
            c.mldsa_public_key.as_deref(),
        )?;
    }
    for (i, key) in config.authorized_clients.iter().enumerate() {
        check_peer_keys(&format!("authorized client {}", i), key, None, None)?;
    }
    for (i, c) in config.authorized_client_entries.iter().enumerate() {
        check_peer_keys(
            &format!("[[broker.authorized_client]] {}", i),
            &c.public_key,
            None,
            c.mldsa_public_key.as_deref(),
        )?;
    }
    Ok(())
}

fn cmd_broker(config_path: &PathBuf) -> Result<()> {
    use dybervpn_broker::broker::Broker;
    use dybervpn_broker::config::{BrokerConfig, BrokerConfigFile};
    use dybervpn_tunnel::audit::AuditLogger;
    use dybervpn_tunnel::policy::PolicyEngine;
    use dybervpn_tunnel::revocation::RevocationEngine;

    tracing::info!(
        "Starting ZTNA Broker with config: {}",
        config_path.display()
    );

    let config_str =
        fs::read_to_string(config_path).context("Failed to read broker config file")?;
    let config_file: BrokerConfigFile =
        toml::from_str(&config_str).context("Failed to parse broker config TOML")?;

    // The broker crate decodes and validates the section itself: strict key
    // and address decoding, the client allowlist (or explicit
    // `allow_any_client`), a policy file (or explicit `allow_all_traffic`) and
    // the keys the operating mode needs (security audit BRK-1).
    let mut section = config_file.broker;
    section.policy_file = section
        .policy_file
        .take()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    let broker_config = BrokerConfig::from_section(&section)
        .map_err(|e| anyhow::anyhow!("Invalid broker config {}: {}", config_path.display(), e))?;
    check_broker_leaked_keys(&broker_config)
        .map_err(|e| anyhow::anyhow!("Broker config {} rejected: {}", config_path.display(), e))?;
    // `BrokerConfig::validate`, in two parts so each error gets its own hint.
    broker_config
        .validate_client_access()
        .and_then(|()| broker_config.validate_policy_presence())
        .map_err(|e| {
            anyhow::anyhow!(
                "Broker config {} rejected: {}\n\nSet `policy_file = \"/etc/dybervpn/broker-policy.json\"` \
                 and list clients in `authorized_clients` / `[[broker.authorized_client]]`; \
                 `allow_all_traffic = true` and `allow_any_client = true` deliberately disable \
                 those checks.",
                config_path.display(),
                e
            )
        })?;
    // The keys the operating mode needs (pq-only unless `mode` says
    // otherwise); the error names what is missing and the way out.
    broker_config
        .validate_mode_keys()
        .map_err(|e| anyhow::anyhow!("Broker config {} rejected: {}", config_path.display(), e))?;
    if broker_config.authorized_connectors.is_empty() {
        tracing::warn!(
            "No [[authorized_connector]] entries configured — the Broker will reject ALL \
             connector registrations (fail-closed). Add authorized connectors to enable ZTNA."
        );
    }

    // Build enterprise subsystems
    let policy = if let Some(ref path) = broker_config.policy_file {
        use dybervpn_tunnel::policy::PolicyConfig;
        PolicyEngine::new(&PolicyConfig {
            enabled: true,
            default_action: "deny".to_string(),
            policy_path: Some(path.to_string_lossy().to_string()),
            role: Vec::new(),
        })
    } else {
        PolicyEngine::disabled()
    };

    // The CRL (if any) and `key_max_age_hours`, with first-seen times kept
    // in `<crl_file>.seen.json`, or next to the config file without a CRL,
    // as the daemon does (security audit BRK-8).
    let mut revocation = RevocationEngine::try_new(broker_config.revocation_config())
        .map_err(|e| anyhow::anyhow!("Cannot use the revocation list: {}", e))?;
    if revocation.seen_path().is_none() {
        revocation.set_seen_path(dybervpn_tunnel::daemon::default_key_seen_path(config_path));
    }
    if broker_config.key_max_age_hours > 0 {
        tracing::info!(
            "Key age limit: {} hours (first-seen times in {})",
            broker_config.key_max_age_hours,
            revocation
                .seen_path()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        );
    }

    let audit = if let Some(ref dir) = broker_config.audit_dir {
        use dybervpn_tunnel::audit::AuditConfig;
        fs::create_dir_all(dir).context("Failed to create audit directory")?;
        AuditLogger::new(AuditConfig {
            enabled: true,
            path: dir.join("broker-audit.ndjson"),
            ..AuditConfig::default()
        })
    } else {
        AuditLogger::disabled()
    };

    // Run the Broker in a tokio runtime
    let rt = tokio::runtime::Runtime::new().context("Failed to create tokio runtime")?;

    rt.block_on(async {
        let mut broker = Broker::new(broker_config)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to create Broker: {}", e))?;

        broker.set_policy(policy);
        broker.set_revocation(revocation);
        broker.set_audit(audit);

        tracing::info!("ZTNA Broker running");
        broker
            .run()
            .await
            .map_err(|e| anyhow::anyhow!("Broker error: {}", e))?;

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::{cmd_add_peer, cmd_remove_peer, get_crl_path, Config};
    use std::path::{Path, PathBuf};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dybervpn-cli-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A valid hybrid-mode server config with one existing (multi-CIDR) peer
    /// followed by [security] and [audit] sections. Returns (config text,
    /// server ML-KEM public key b64).
    fn hybrid_server_config() -> (String, String) {
        let backend = dybervpn_protocol::select_backend();
        let (_, x_priv) = backend.x25519_keygen().unwrap();
        let (pq_pub, pq_priv) = backend.mlkem_keygen().unwrap();
        let (peer_x_pub, _) = backend.x25519_keygen().unwrap();
        let (peer_pq_pub, _) = backend.mlkem_keygen().unwrap();
        let cfg = format!(
            "[interface]\n\
             name = \"dvpn0\"\n\
             private_key = \"{}\"\n\
             pq_private_key = \"{}\"\n\
             listen_port = 51820\n\
             address = \"10.0.0.1/24\"\n\
             mode = \"hybrid\"\n\
             \n\
             # Peer: alice (added 2026-01-01 00:00)\n\
             [[peer]]\n\
             public_key = \"{}\"\n\
             pq_public_key = \"{}\"\n\
             allowed_ips = \"192.168.9.0/24, 10.0.0.2/32\"\n\
             \n\
             [security]\n\
             crl_path = \"/etc/dybervpn/revoked-keys.json\"\n\
             \n\
             [audit]\n\
             enabled = false\n",
            dybervpn_protocol::b64::encode(x_priv),
            dybervpn_protocol::b64::encode(pq_priv.as_bytes()),
            dybervpn_protocol::b64::encode(peer_x_pub),
            dybervpn_protocol::b64::encode(peer_pq_pub.as_bytes()),
        );
        (cfg, dybervpn_protocol::b64::encode(pq_pub.as_bytes()))
    }

    #[test]
    fn add_then_remove_peer_round_trip_keeps_other_sections() {
        let dir = temp_dir("addrm");
        let server = dir.join("server.toml");
        let (cfg, server_pq_pub) = hybrid_server_config();
        std::fs::write(&server, &cfg).unwrap();

        cmd_add_peer(&server, "laptop", "203.0.113.5:51820", &dir).unwrap();

        // Server config: still valid, new peer got the first free IP (.2 is
        // taken via the second CIDR of alice's allowed_ips), sections kept.
        let s = Config::from_file(&server).unwrap();
        assert_eq!(s.peer.len(), 2);
        assert_eq!(s.peer[1].allowed_ips, "10.0.0.3/32");
        assert_eq!(
            s.security.crl_path.as_deref(),
            Some("/etc/dybervpn/revoked-keys.json")
        );

        // Client config: valid, and carries the server's real ML-KEM public key.
        let client_path = dir.join("laptop.toml");
        let c = Config::from_file(&client_path).unwrap();
        assert_eq!(c.interface.address, "10.0.0.3/24");
        assert_eq!(
            c.peer[0].pq_public_key.as_deref(),
            Some(server_pq_pub.as_str())
        );
        assert_eq!(c.peer[0].endpoint.as_deref(), Some("203.0.113.5:51820"));
        assert_eq!(c.peer[0].allowed_ips, "10.0.0.0/24");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&client_path)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Duplicate names are refused.
        assert!(cmd_add_peer(&server, "laptop", "203.0.113.5:51820", &dir).is_err());

        // Remove the new peer (the last [[peer]] before EOF) and then alice
        // (followed by [security]/[audit]): those sections must survive.
        cmd_remove_peer(&server, "laptop", true).unwrap();
        cmd_remove_peer(&server, "10.0.0.2", true).unwrap();
        let s = Config::from_file(&server).unwrap();
        assert!(s.peer.is_empty());
        assert_eq!(
            s.security.crl_path.as_deref(),
            Some("/etc/dybervpn/revoked-keys.json")
        );
        let text = std::fs::read_to_string(&server).unwrap();
        assert!(text.contains("[audit]"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&server).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "rewritten server config must be 0600");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_peer_rejects_injection_and_traversal() {
        let dir = temp_dir("addbad");
        let server = dir.join("server.toml");
        let (cfg, _) = hybrid_server_config();
        std::fs::write(&server, &cfg).unwrap();

        for name in [
            "evil\n[[peer]]\npublic_key = \"x\"",
            "../escape",
            ".hidden",
            "a b",
        ] {
            assert!(cmd_add_peer(&server, name, "203.0.113.5:51820", &dir).is_err());
        }
        for endpoint in [
            "1.2.3.4:51820\"\nallowed_ips = \"0.0.0.0/0",
            "vpn.example.com",
            "1.2.3.4",
        ] {
            assert!(cmd_add_peer(&server, "ok-name", endpoint, &dir).is_err());
        }
        // Nothing was written.
        assert_eq!(std::fs::read_to_string(&server).unwrap(), cfg);
        assert!(!dir.join("ok-name.toml").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_lifecycle_requires_configured_crl_path() {
        let dir = temp_dir("crl");
        let with = dir.join("with.toml");
        let without = dir.join("without.toml");
        let (cfg, _) = hybrid_server_config();
        std::fs::write(&with, &cfg).unwrap();
        std::fs::write(
            &without,
            cfg.replace("crl_path = \"/etc/dybervpn/revoked-keys.json\"\n", ""),
        )
        .unwrap();

        assert_eq!(
            get_crl_path(&with).unwrap(),
            PathBuf::from("/etc/dybervpn/revoked-keys.json")
        );
        let err = get_crl_path(&without).unwrap_err().to_string();
        assert!(err.contains("crl_path"), "{}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn broker_refuses_published_keys() {
        use dybervpn_broker::config::{AuthorizedClient, BrokerConfig};

        let fixture = include_str!("../../dybervpn-tunnel/testdata/cicd5-leaked-keys.txt");
        let key = |kind: &str| -> Vec<u8> {
            fixture
                .lines()
                .find_map(|l| l.strip_prefix(kind))
                .and_then(|rest| rest.split_whitespace().nth(1))
                .map(|b64| dybervpn_protocol::b64::decode(b64).unwrap())
                .unwrap()
        };
        let fresh = || dybervpn_protocol::select_backend().x25519_keygen().unwrap();

        let mut config = BrokerConfig {
            private_key: fresh().1,
            ..BrokerConfig::default()
        };
        super::check_broker_leaked_keys(&config).unwrap();

        config.authorized_clients = vec![fresh().0, key("x25519-public ").try_into().unwrap()];
        let err = super::check_broker_leaked_keys(&config).unwrap_err();
        assert!(err.contains("authorized client 1"), "{}", err);
        assert!(err.contains("git history"), "{}", err);

        config.authorized_clients.clear();
        config.authorized_client_entries = vec![AuthorizedClient {
            public_key: fresh().0,
            mldsa_public_key: Some(key("mldsa65-public ")),
            allowed_ips: Vec::new(),
        }];
        let err = super::check_broker_leaked_keys(&config).unwrap_err();
        assert!(err.contains("mldsa_public_key"), "{}", err);

        config.authorized_client_entries.clear();
        config.private_key = key("x25519-private ").try_into().unwrap();
        let err = super::check_broker_leaked_keys(&config).unwrap_err();
        assert!(err.contains("interface private_key"), "{}", err);
    }

    #[test]
    fn init_writes_pq_only_configs_with_mldsa_keys() {
        use dybervpn_protocol::OperatingMode;

        let dir = temp_dir("init");
        super::cmd_init(true, None, &dir).unwrap();
        let server: Config =
            toml::from_str(&std::fs::read_to_string(dir.join("server.toml")).unwrap()).unwrap();
        assert_eq!(server.interface.mode, OperatingMode::PqOnly);
        assert!(!server.interface.forwarding);
        server.validate().unwrap();

        super::cmd_init(false, Some("203.0.113.7"), &dir).unwrap();
        let client: Config =
            toml::from_str(&std::fs::read_to_string(dir.join("client.toml")).unwrap()).unwrap();
        assert_eq!(client.interface.mode, OperatingMode::PqOnly);
        assert!(client.interface.mldsa_private_key.is_some());
        assert_eq!(
            client.peer[0].mldsa_public_key.as_deref(),
            Some("SERVER_MLDSA_PUBLIC_KEY")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrollment_tls_paths_are_relative_to_the_config() {
        let dir = temp_dir("enroll-tls");
        let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../dybervpn-tunnel/testdata");
        std::fs::copy(testdata.join("enroll-test-cert.pem"), dir.join("cert.pem")).unwrap();
        std::fs::copy(testdata.join("enroll-test-key.pem"), dir.join("key.pem")).unwrap();
        let config_path = dir.join("server.toml");

        let mut config: Config = toml::from_str(
            "[interface]\nprivate_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n\
             address = \"10.0.0.1/24\"\nmode = \"classic\"\n\
             [enrollment]\nenabled = true\ntls_cert = \"cert.pem\"\ntls_key = \"key.pem\"\n",
        )
        .unwrap();
        assert!(super::enrollment_tls_for(&config, &config_path)
            .unwrap()
            .is_some());

        config.enrollment.tls_key = None;
        let err = super::enrollment_tls_for(&config, &config_path).unwrap_err();
        assert!(err.to_string().contains("together"), "{}", err);

        config.enrollment.tls_cert = None;
        assert!(super::enrollment_tls_for(&config, &config_path)
            .unwrap()
            .is_none());

        config.enrollment.tls_cert = Some("missing.pem".into());
        config.enrollment.tls_key = Some("key.pem".into());
        let err = super::enrollment_tls_for(&config, &config_path).unwrap_err();
        assert!(format!("{:#}", err).contains("missing.pem"), "{:#}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_verify_accepts_intact_log_and_names_first_broken_record() {
        use dybervpn_tunnel::audit::{AuditConfig, AuditLogger, EventType};

        let dir = temp_dir("audit-verify");
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::new(AuditConfig {
            enabled: true,
            path: path.clone(),
            ..AuditConfig::default()
        });
        for i in 0..4 {
            logger.log_admin_action(EventType::PeerAdded, &format!("peer {} added", i));
        }
        drop(logger);
        super::cmd_audit_verify(std::slice::from_ref(&path), false, false).unwrap();
        super::cmd_audit_verify(std::slice::from_ref(&path), true, true).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("peer 1 added", "peer 9 added")).unwrap();
        let err = super::cmd_audit_verify(std::slice::from_ref(&path), false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 3 (seq 3)"), "{}", err);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
