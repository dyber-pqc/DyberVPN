// DyberVPN — Persistent store wrapper
// Copyright 2026 Dyber, Inc.
//
// In Tauri, settings live in a fixed file managed by the app's own
// `settings_get` / `settings_set` commands (the store plugin let the webview
// pick arbitrary file paths). In a plain browser it falls back to localStorage.

import { invoke, isTauri } from "./tauri";

let _store = null;

async function getStore() {
  if (_store) return _store;
  if (isTauri()) {
    _store = {
      get: async (key) => (await invoke("settings_get", { key })) ?? undefined,
      set: async (key, value) => { await invoke("settings_set", { key, value }); },
      save: async () => {},
    };
    return _store;
  }
  // Fallback: localStorage wrapper with same API shape
  _store = {
    get: async (key) => {
      try { const v = localStorage.getItem(`dybervpn:${key}`); return v ? JSON.parse(v) : undefined; }
      catch (_) { return undefined; }
    },
    set: async (key, value) => {
      localStorage.setItem(`dybervpn:${key}`, JSON.stringify(value));
    },
    save: async () => {},
  };
  return _store;
}

// ─── Settings ────────────────────────────────────────────

const DEFAULT_SETTINGS = {
  // Network protections default to off. The kill switch, DNS leak protection
  // and Allow LAN are passed to `dybervpn up` on the next connect; lockdownMode
  // mirrors `dybervpn lockdown status` and is re-read from it at launch.
  // Settings still marked "NOT YET ENFORCED" in the UI are preferences only.
  killSwitch: false, dnsLeakProtection: false, allowLan: false, splitTunnel: false,
  splitTunnelRules: "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16",
  alwaysOn: false, autoConnect: false, lockdownMode: false,
  // Tunnel connected last (always-on / auto-connect reconnect it at launch).
  lastTunnelId: "",
  mtu: "1420", listenPort: "51820", keepalive: "25",
  cryptoBackend: "auto", preferredMode: "hybrid", keyRotationInterval: "120",
  logLevel: "info", exportFormat: "syslog", autoUpdate: true,
  updateChannel: "stable", startMinimized: false, systemTray: true,
  // Fleet enrollment state
  fleetEnrolled: false, fleetServerUrl: "", fleetDeviceName: "",
  fleetAssignedIp: "", fleetMode: "", fleetConfigPath: "", fleetEnrolledAt: "",
};

export async function loadSettings() {
  try {
    const store = await getStore();
    const saved = await store.get("settings");
    if (saved && typeof saved === "object") {
      return { ...DEFAULT_SETTINGS, ...saved };
    }
  } catch (_) {}
  return { ...DEFAULT_SETTINGS };
}

export async function saveSettings(settings) {
  try {
    const store = await getStore();
    await store.set("settings", settings);
    await store.save();
  } catch (_) {}
}

// ─── Tunnels ─────────────────────────────────────────────

// Sample tunnels shown only in browser demo mode. A real installation starts
// empty: these point at config files that do not exist on the user's machine.
const DEMO_TUNNELS = [
  { id: "production-dc", name: "Production DC", endpoint: "10.200.200.1:51820", mode: "hybrid", status: "disconnected", configPath: "/etc/dybervpn/prod.toml" },
  { id: "dev-staging", name: "Dev Staging", endpoint: "10.200.201.1:51820", mode: "pqonly", status: "disconnected", configPath: "/etc/dybervpn/staging.toml" },
  { id: "office-gw", name: "Office Gateway", endpoint: "10.200.202.1:51820", mode: "hybrid", status: "disconnected", configPath: "/etc/dybervpn/office.toml" },
];

const isDemoTunnel = (t) =>
  DEMO_TUNNELS.some(d => d.id === t?.id && d.configPath === t?.configPath);

export async function loadTunnels() {
  const tauri = !!window.__TAURI_INTERNALS__;
  try {
    const store = await getStore();
    const saved = await store.get("tunnels");
    if (Array.isArray(saved)) {
      // Earlier versions persisted the demo samples into real installs on first
      // launch; drop them so users are not offered tunnels that cannot work.
      const real = tauri ? saved.filter(t => t && typeof t === "object" && !isDemoTunnel(t)) : saved;
      if (real.length > 0 || tauri) {
        // Always reset status to disconnected on load (process isn't running after restart)
        return real.map(t => ({ ...t, status: "disconnected" }));
      }
    }
  } catch (_) {}
  return tauri ? [] : DEMO_TUNNELS.map(t => ({ ...t }));
}

export async function saveTunnels(tunnels) {
  try {
    const store = await getStore();
    // Strip runtime-only fields before saving
    const toSave = tunnels.map(({ status, ...rest }) => rest);
    await store.set("tunnels", toSave);
    await store.save();
  } catch (_) {}
}
