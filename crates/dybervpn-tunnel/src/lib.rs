//! DyberVPN Tunnel Management
//!
//! Cross-platform TUN/TAP device management for DyberVPN.

#![warn(missing_docs)]
// Platform-specific code paths differ between Linux/macOS/Windows;
// allow common warnings that only appear on specific targets.
#![allow(
    unused_imports,
    unused_variables,
    dead_code,
    unused_mut,
    unreachable_code,
    clippy::needless_borrows_for_generic_args,
    clippy::redundant_closure,
    clippy::collapsible_if
)]

pub mod audit;
pub mod config;
pub mod connector;
pub mod daemon;
pub mod device;
pub mod dns;
pub mod enrollment;
pub mod error;
pub mod firewall;
pub mod leaked_keys;
pub mod policy;
pub mod revocation;
pub mod routes;
pub mod tunnel;

// Platform-specific modules - only compile on their target
#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

// Re-exports
pub use audit::{AuditConfig, AuditLogger};
pub use config::{ConnectorConfig, PeerConfig, TunnelConfig};
pub use daemon::Daemon;
pub use device::DeviceHandle;
pub use error::{TunnelError, TunnelResult};
pub use policy::{PolicyAction, PolicyConfig, PolicyEngine};
pub use revocation::{KeyStatus, RevocationEngine, RevocationReason, SecurityConfig};
pub use tunnel::{PeerStats, TunnelState, VpnTunnel};

/// Maximum transmission unit (MTU) for WireGuard
pub const DEFAULT_MTU: u16 = 1420;

/// WireGuard default port
pub const DEFAULT_PORT: u16 = 51820;
