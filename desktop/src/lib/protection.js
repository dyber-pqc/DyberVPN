// DyberVPN — network protection helpers (kill switch, DNS, always-on, lockdown)
// Copyright 2026 Dyber, Inc.
//
// Enforcement happens in the privileged `dybervpn` CLI. The UI passes the
// settings to it and shows only what the CLI reported back (the ready report
// of `dybervpn up`, `dybervpn lockdown status`).

/** Protections to ask `dybervpn up` for, from the settings. */
export function protectionRequest(settings) {
  return {
    killSwitch: !!settings?.killSwitch,
    dnsLeakProtection: !!settings?.dnsLeakProtection,
    allowLan: !!settings?.allowLan,
  };
}

/** Tunnel states in which the tunnel (or its protections) is still active. */
export const ACTIVE_STATUSES = ["connected", "blocked", "reconnecting"];

export function isActiveStatus(status) {
  return ACTIVE_STATUSES.includes(status);
}

/**
 * Badges for the protections a ready report confirms. Only what the CLI
 * reported is shown, never what the settings asked for.
 */
export function protectionBadges(report) {
  if (!report) return [];
  const badges = [];
  if (report.kill_switch) badges.push({ id: "kill", label: report.allow_lan ? "KILL SWITCH (LAN ALLOWED)" : "KILL SWITCH" });
  if (report.dns_leak_protection) {
    const servers = (report.dns_servers || []).join(", ");
    badges.push({ id: "dns", label: servers ? `DNS LOCKED: ${servers}` : "DNS LOCKED" });
  }
  if (report.lockdown) badges.push({ id: "lockdown", label: "LOCKDOWN" });
  else if (report.blocking && !report.kill_switch) badges.push({ id: "blocking", label: "BLOCKING (OTHER TUNNEL)" });
  return badges;
}

/** One-line summary of a ready report, for the log. */
export function describeProtection(report) {
  if (!report) return "no network protection";
  const parts = [];
  if (report.kill_switch) parts.push(`kill switch on${report.allow_lan ? " (LAN allowed)" : ""}`);
  if (report.dns_leak_protection) parts.push(`DNS locked to ${(report.dns_servers || []).join(", ") || "the tunnel"}`);
  if (report.lockdown) parts.push("lockdown on");
  if (parts.length === 0) parts.push("no kill switch or DNS leak protection");
  return parts.join(", ");
}

/**
 * Index of the tunnel to connect at launch: the last one connected, else
 * the first. -1 when nothing should be connected.
 */
export function launchTunnelIndex(tunnels, settings) {
  if (!settings?.alwaysOn && !settings?.autoConnect) return -1;
  if (!Array.isArray(tunnels) || tunnels.length === 0) return -1;
  const last = settings.lastTunnelId ? tunnels.findIndex(t => t.id === settings.lastTunnelId) : -1;
  return last >= 0 ? last : 0;
}

/** Tunnels whose protections hold although their process is gone. */
export function heldTunnels(lockdownStatus) {
  return (lockdownStatus?.tunnels || []).filter(t => !t.running && (t.kill_switch || t.dns_leak_protection));
}

/** True on Windows, where start at sign-in is supported. */
export function startAtLoginSupported(userAgent = globalThis.navigator?.userAgent || "") {
  return /Windows/i.test(userAgent);
}
